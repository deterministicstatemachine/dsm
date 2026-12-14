# One storage fact opened under a member's ByteCommit, with no entry replayed: the measured piece of build step 1.
#
# The hashes are Core's (dsm/src/storage_cell.rs and dsm/src/merkle/sparse_merkle_tree.rs), every one of them
# H_dom(tag, x) = BLAKE3(tag || 0 || x):
#   d    = H_dom(DSM/storage/cell-entry/v1, entry)             the entry's digest
#   h    = H_dom(DSM/storage/cell-run/v1, h_before || d)       the cell's running hash after the entry
#   leaf = H_dom(DSM/storage/cell-leaf/v1, index || h)         the value the member commits for the cell
#   key  = H_dom(DSM/storage/cell-leaf-key/v1, N || K)         the cell's place in the member's tree
#   root = the 256 siblings folded over Leaf(leaf), the directions from the key, deepest level first
#   X    = H_dom(DSM/storage/bytecommit/v1, len(M) || M || cycle || root || bytes || parent)
# h_before is given: the hash binds it, and nothing before the entry is read. Published: BLAKE3 of X, the key, d and
# the index (its 8 big-endian bytes, then 24 zero bytes), so a proof says which ByteCommit commits which entry where.
#
# What this program fixes, as a measured piece and not the final step: the entry is 390 bytes (the tag and it fill
# whole cells), the member id is at most 16 bytes, and the namespace is the host's constant.
#
# Representations:
# - a 32-byte value is two cells, its bytes little-endian in the limbs (BLAKE3's word order);
# - a byte or a 12-bit window that is looked up is in the exponent, g^w, range-checked wherever it is hinted;
# - a tree node hashes a 13-byte prefix and two children, so a child's 32 bytes fall as 3, 16 and 13 across the
#   block's cells: a child is taken in those three pieces (fo_split), each limb split at its third byte.
from snark_lib import *

Y_TOWER = 18446744073709551616
TWO_32 = 4294967296
B3_IV0 = B3_IV0_PLACEHOLDER
B3_IV1 = B3_IV1_PLACEHOLDER
# The tags' cells, each tag followed by its zero byte: the entry tag is 26 bytes, the running hash's 24, the leaf
# value's 25, the tree's two 13.
FO_ENTRY_C0 = FO_ENTRY_C0_PLACEHOLDER
FO_ENTRY_C1 = FO_ENTRY_C1_PLACEHOLDER
FO_RUN_C0 = FO_RUN_C0_PLACEHOLDER
FO_RUN_C1 = FO_RUN_C1_PLACEHOLDER
FO_LEAF_C0 = FO_LEAF_C0_PLACEHOLDER
FO_LEAF_C1 = FO_LEAF_C1_PLACEHOLDER
FO_SMT_LEAF_C0 = FO_SMT_LEAF_C0_PLACEHOLDER
FO_SMT_NODE_C0 = FO_SMT_NODE_C0_PLACEHOLDER
# The tags hashed byte by byte, with their zero byte; the cell's namespace; the member id's length.
FO_TAG_LEAF_KEY = FO_TAG_LEAF_KEY_PLACEHOLDER
FO_TAG_COMMIT = FO_TAG_COMMIT_PLACEHOLDER
FO_NS = FO_NS_PLACEHOLDER
FO_MEMBER_LEN = FO_MEMBER_LEN_PLACEHOLDER
# Byte 13 of a cell (the first byte after a 13-byte prefix) and byte 10 (after the entry tag's last ten bytes).
FO_AT13 = Y_TOWER * 2 ** 40
FO_AT10 = Y_TOWER * 2 ** 16
# Block metadata: the length, then the flags (1 CHUNK_START, 2 CHUNK_END, 8 ROOT), in the high limb.
FO_MD_64_START = (64 + TWO_32) * Y_TOWER
FO_MD_64 = 64 * Y_TOWER
FO_MD_64_END = (64 + 10 * TWO_32) * Y_TOWER
FO_MD_32_END = (32 + 10 * TWO_32) * Y_TOWER
FO_MD_24_END = (24 + 10 * TWO_32) * Y_TOWER
FO_MD_13_END = (13 + 10 * TWO_32) * Y_TOWER
FO_MD_1_END = (1 + 10 * TWO_32) * Y_TOWER
FO_MD_45_ONLY = (45 + 11 * TWO_32) * Y_TOWER


# T_0, the window table, in main's frame from its first local cell (g^2): T_0[g^w] = w as a bit pattern, w < 4096 (a
# byte or a 12-bit window, by its range check). A lookup TAB[w] is one DEREF from the window itself. The program that
# takes these functions in fills the cells before any lookup (fo_tab_fill here, sx_tab_fill0 in the node).
TAB = GEN ** 2

# ======================================================================== fact opening: functions

@inline
def fo_tab_fill(t):
    # T_0 into the StackBuf t (main's `tabs`).
    for w in unroll(0, 4096):
        t[w] = w
    return


@inline
def fo_limbs(v):
    # The two limbs of a cell, proven: hinted, each in the base field, rebuilding it.
    l = StackBuf(2)
    hint_f128_limbs(l, v)
    assert_in_k(l[0], l[1])
    assert l[0] + Y_TOWER * l[1] == v
    return l


@inline
def fo_bits128(v):
    # The cell's 128 bits, each pinned Boolean, rebuilding it.
    b = StackBuf(128)
    hint_decompose_bits(b, v, 128)
    for k in unroll(0, 128):
        b[k] = b[k] * b[k]
    lo = b[0]
    hi = b[64]
    for k in unroll(1, 64):
        lo = lo + b[k] * GEN ** k
        hi = hi + b[64 + k] * GEN ** k
    assert lo + Y_TOWER * hi == v
    return b


# ------------------------------------------------------------------ messages hashed byte by byte

def fo_put32(m, at: Const, c0, c1):
    # The 32 bytes of the value (c0, c1) at byte `at` of the message m: each byte hinted in the exponent and below
    # 256, the patterns rebuilding both cells.
    d = StackBuf(32)
    hint_windows_exponent(d, c0, 0, 8, 16, 0)
    hint_windows_exponent(d, c1, 0, 8, 16, 16)
    for c in unroll(0, 2):
        lo = 0
        hi = 0
        for k in unroll(0, 8):
            dl = d[16 * c + k]
            dh = d[16 * c + 8 + k]
            assert log(dl) < 256
            assert log(dh) < 256
            pl = TAB[dl]
            ph = TAB[dh]
            m[GEN ** (at + 16 * c + k)] = pl
            m[GEN ** (at + 16 * c + 8 + k)] = ph
            lo = lo + pl * GEN ** (8 * k)
            hi = hi + ph * GEN ** (8 * k)
        if const(c == 0):
            assert lo + Y_TOWER * hi == c0
        else:
            assert lo + Y_TOWER * hi == c1
    return


def fo_put_bytes(m, at: Const, v, n: Const):
    # The n <= 16 bytes of the cell v, which holds no others, at byte `at` of the message m.
    d = StackBuf(16)
    hint_windows_exponent(d, v, 0, 8, n, 0)
    lo = 0
    hi = 0
    for k in unroll(0, n):
        dk = d[k]
        assert log(dk) < 256
        pk = TAB[dk]
        m[GEN ** (at + k)] = pk
        if const(k // 8 == 0):
            lo = lo + pk * GEN ** (8 * k)
        else:
            hi = hi + pk * GEN ** (8 * (k % 8))
    assert lo + Y_TOWER * hi == v
    return


def fo_hash(m, n: Const):
    # BLAKE3 of the n bytes whose patterns m holds, n <= 1024: one chunk, chained compressions.
    cv = StackBuf(2)
    cv[0] = B3_IV0
    cv[1] = B3_IV1
    for blk in unroll(0, (n + 63) // 64):
        mc = StackBuf(4)
        for c in unroll(0, 4):
            lo = 0
            hi = 0
            for k in unroll(0, 8):
                if const((64 * blk + 16 * c + k) // n == 0):
                    lo = lo + m[GEN ** (64 * blk + 16 * c + k)] * GEN ** (8 * k)
                if const((64 * blk + 16 * c + 8 + k) // n == 0):
                    hi = hi + m[GEN ** (64 * blk + 16 * c + 8 + k)] * GEN ** (8 * k)
            mc[c] = lo + Y_TOWER * hi
        nxt = StackBuf(2)
        if const(blk == 0):
            if const((n - 1) // 64 == 0):
                blake3(mc[0:2], mc[2:4], cv, const((n + 11 * TWO_32) * Y_TOWER), nxt)
            else:
                blake3(mc[0:2], mc[2:4], cv, FO_MD_64_START, nxt)
        else:
            if const(blk == (n + 63) // 64 - 1):
                blake3(mc[0:2], mc[2:4], cv, const((n - 64 * blk + 10 * TWO_32) * Y_TOWER), nxt)
            else:
                blake3(mc[0:2], mc[2:4], cv, FO_MD_64, nxt)
        cv = nxt
    return cv[0], cv[1]


# ------------------------------------------------------------------ the member's tree

@inline
def fo_split(d0, d1):
    # The 32 bytes (d0, d1) as they fall after a 13-byte prefix: their first 3 bytes, their next 16 as a whole cell,
    # and their last 13. Each of the four limbs is split at its third byte: six windows a limb, hinted in the
    # exponent and range-checked, the pieces rebuilding both cells.
    w = StackBuf(24)
    hint_windows_exponent(w, d0, 0, 12, 5, 0)
    hint_windows_exponent(w, d0, 60, 4, 1, 5)
    hint_windows_exponent(w, d0, 64, 12, 5, 6)
    hint_windows_exponent(w, d0, 124, 4, 1, 11)
    hint_windows_exponent(w, d1, 0, 12, 5, 12)
    hint_windows_exponent(w, d1, 60, 4, 1, 17)
    hint_windows_exponent(w, d1, 64, 12, 5, 18)
    hint_windows_exponent(w, d1, 124, 4, 1, 23)
    lows = StackBuf(4)
    highs = StackBuf(4)
    for j in unroll(0, 4):
        w0 = w[6 * j]
        w1 = w[6 * j + 1]
        w2 = w[6 * j + 2]
        w3 = w[6 * j + 3]
        w4 = w[6 * j + 4]
        w5 = w[6 * j + 5]
        assert log(w0) < 4096
        assert log(w1) < 4096
        assert log(w2) < 4096
        assert log(w3) < 4096
        assert log(w4) < 4096
        assert log(w5) < 16
        lows[j] = TAB[w0] + TAB[w1] * GEN ** 12
        highs[j] = TAB[w2] + TAB[w3] * GEN ** 12 + TAB[w4] * GEN ** 24 + TAB[w5] * GEN ** 36
    assert lows[0] + highs[0] * GEN ** 24 + Y_TOWER * (lows[1] + highs[1] * GEN ** 24) == d0
    assert lows[2] + highs[2] * GEN ** 24 + Y_TOWER * (lows[3] + highs[3] * GEN ** 24) == d1
    b = highs[0] + lows[1] * GEN ** 40 + Y_TOWER * (highs[1] + lows[2] * GEN ** 40)
    c = highs[2] + lows[3] * GEN ** 40 + Y_TOWER * highs[3]
    return lows[0], b, c


def fo_level(d0, d1, bit):
    # One level: Node(L, R) = BLAKE3("DSM/smt-node" || 0 || L || R), the digest so far on the left when `bit` is 0,
    # else the sibling. The sibling comes in its three pieces, its last 13 bytes as a low limb and a 5-byte high one:
    # the pieces that share a cell with the other child or with the padding are range-checked, the 16-byte middle
    # is a whole cell and needs none.
    a, b, c = fo_split(d0, d1)
    s = StackBuf(4)
    hint_witness(s, "fo_sibling")
    sw = StackBuf(6)
    hint_windows_exponent(sw, s[0], 0, 12, 2, 0)
    hint_windows_exponent(sw, s[3], 0, 12, 3, 2)
    hint_windows_exponent(sw, s[3], 36, 4, 1, 5)
    v0 = sw[0]
    v1 = sw[1]
    v2 = sw[2]
    v3 = sw[3]
    v4 = sw[4]
    v5 = sw[5]
    assert log(v0) < 4096
    assert log(v1) < 4096
    assert log(v2) < 4096
    assert log(v3) < 4096
    assert log(v4) < 4096
    assert log(v5) < 16
    assert TAB[v0] + TAB[v1] * GEN ** 12 == s[0]
    assert TAB[v2] + TAB[v3] * GEN ** 12 + TAB[v4] * GEN ** 24 + TAB[v5] * GEN ** 36 == s[3]
    assert_in_k(s[2], s[2])
    sc = s[2] + Y_TOWER * s[3]
    ta = bit * (a + s[0])
    tb = bit * (b + s[1])
    tc = bit * (c + sc)
    m = StackBuf(4)
    m[0] = FO_SMT_NODE_C0 + (a + ta) * FO_AT13
    m[1] = b + tb
    m[2] = c + tc + (s[0] + ta) * FO_AT13
    m[3] = s[1] + tb
    cv = [B3_IV0, B3_IV1]
    t = StackBuf(2)
    blake3(m[0:2], m[2:4], cv, FO_MD_64_START, t)
    n = [sc + tc, 0]
    zz = [0, 0]
    o = StackBuf(2)
    blake3(n, zz, t, FO_MD_13_END, o)
    return o[0], o[1]


# ------------------------------------------------------------------ the opening

def fo_open():
    iv = [B3_IV0, B3_IV1]
    zz = [0, 0]

    # The entry's digest: the tag's 26 bytes, the entry's first 6, then 24 whole cells of it.
    e = StackBuf(24)
    hint_witness(e, "fo_entry")
    eh = StackBuf(1)
    hint_witness(eh, "fo_entry_head")
    hw = StackBuf(4)
    hint_windows_exponent(hw, eh[0], 0, 12, 4, 0)
    h0 = hw[0]
    h1 = hw[1]
    h2 = hw[2]
    h3 = hw[3]
    assert log(h0) < 4096
    assert log(h1) < 4096
    assert log(h2) < 4096
    assert log(h3) < 4096
    assert TAB[h0] + TAB[h1] * GEN ** 12 + TAB[h2] * GEN ** 24 + TAB[h3] * GEN ** 36 == eh[0]
    f = [FO_ENTRY_C0, FO_ENTRY_C1 + eh[0] * FO_AT10]
    cv = StackBuf(2)
    blake3(f, e[0:2], iv, FO_MD_64_START, cv)
    for k in unroll(1, 6):
        nxt = StackBuf(2)
        blake3(e[4 * k - 2:4 * k], e[4 * k:4 * k + 2], cv, FO_MD_64, nxt)
        cv = nxt
    dg = StackBuf(2)
    blake3(e[22:24], zz, cv, FO_MD_32_END, dg)

    # The running hash: the tag's 24 bytes, the running hash before, the digest; all on limb boundaries.
    hb = StackBuf(4)
    hint_witness(hb, "fo_before")
    assert_in_k(hb[0], hb[1])
    assert_in_k(hb[2], hb[3])
    da = fo_limbs(dg[0])
    db = fo_limbs(dg[1])
    r = StackBuf(4)
    r[0] = FO_RUN_C0
    r[1] = FO_RUN_C1 + Y_TOWER * hb[0]
    r[2] = hb[1] + Y_TOWER * hb[2]
    r[3] = hb[3] + Y_TOWER * da[0]
    rt = StackBuf(2)
    blake3(r[0:2], r[2:4], iv, FO_MD_64_START, rt)
    r2 = [da[1] + Y_TOWER * db[0], db[1]]
    h = StackBuf(2)
    blake3(r2, zz, rt, FO_MD_24_END, h)

    # The leaf value: the tag's 25 bytes, the index's 8 big-endian bytes, the running hash. The instruction places
    # 32 bytes after a 25-byte prefix: here the index and the hash's first 24, then the hash's last 8.
    ha = fo_limbs(h[0])
    hc = fo_limbs(h[1])
    ix = StackBuf(1)
    hint_witness(ix, "fo_index")
    assert_in_k(ix[0], ix[0])
    lm = [FO_LEAF_C0, FO_LEAF_C1, 0, 0]
    x = [ix[0] + Y_TOWER * ha[0], ha[1] + Y_TOWER * hc[0]]
    y = [hc[1], 0]
    lt = StackBuf(2)
    blake3(lm[0:2], lm[2:4], iv, FO_MD_64_START, lt, x=x, y=y)
    lv = StackBuf(2)
    blake3(zz, zz, lt, FO_MD_1_END, lv, w=y)

    # The cell's place in the tree: the tag, the namespace, the key.
    kc = StackBuf(2)
    hint_witness(kc, "fo_key")
    mk = HeapBuf(128)
    for k in unroll(0, len(FO_TAG_LEAF_KEY)):
        mk[GEN ** k] = FO_TAG_LEAF_KEY[k]
    for k in unroll(0, len(FO_NS)):
        mk[GEN ** (len(FO_TAG_LEAF_KEY) + k)] = FO_NS[k]
    fo_put32(mk, len(FO_TAG_LEAF_KEY) + len(FO_NS), kc[0], kc[1])
    lk0, lk1 = fo_hash(mk, len(FO_TAG_LEAF_KEY) + len(FO_NS) + 32)

    # Leaf(v) = BLAKE3("DSM/smt-leaf" || 0 || v): one block of 45 bytes.
    la, lb, lc = fo_split(lv[0], lv[1])
    sl = [FO_SMT_LEAF_C0 + la * FO_AT13, lb, lc, 0]
    n0 = StackBuf(2)
    blake3(sl[0:2], sl[2:4], iv, FO_MD_45_ONLY, n0)

    # The 256 levels, deepest first: sibling j goes with the key's bit 255 - j, counted from the key's first bit.
    kb0 = fo_bits128(lk0)
    kb1 = fo_bits128(lk1)
    a0 = n0[0]
    a1 = n0[1]
    for j in unroll(0, 128):
        a0, a1 = fo_level(a0, a1, kb1[8 * (15 - j // 8) + j % 8])
    for j in unroll(0, 128):
        a0, a1 = fo_level(a0, a1, kb0[8 * (15 - j // 8) + j % 8])

    # The ByteCommit's digest: the tag, the member id's length and bytes, the cycle, the root, the bytes used, the
    # parent's digest. The integers are big-endian; the member id, the cycle and the bytes used come as cells whose
    # bytes are in message order.
    mc = HeapBuf(128)
    for k in unroll(0, len(FO_TAG_COMMIT)):
        mc[GEN ** k] = FO_TAG_COMMIT[k]
    mc[GEN ** len(FO_TAG_COMMIT)] = 0
    mc[GEN ** (len(FO_TAG_COMMIT) + 1)] = FO_MEMBER_LEN
    cf = StackBuf(3)
    hint_witness(cf, "fo_commit")
    fo_put_bytes(mc, len(FO_TAG_COMMIT) + 2, cf[0], FO_MEMBER_LEN)
    fo_put_bytes(mc, len(FO_TAG_COMMIT) + 2 + FO_MEMBER_LEN, cf[1], 8)
    fo_put32(mc, len(FO_TAG_COMMIT) + 10 + FO_MEMBER_LEN, a0, a1)
    fo_put_bytes(mc, len(FO_TAG_COMMIT) + 42 + FO_MEMBER_LEN, cf[2], 8)
    pd = StackBuf(2)
    hint_witness(pd, "fo_parent")
    fo_put32(mc, len(FO_TAG_COMMIT) + 50 + FO_MEMBER_LEN, pd[0], pd[1])
    x0, x1 = fo_hash(mc, len(FO_TAG_COMMIT) + 82 + FO_MEMBER_LEN)

    # The statement: the ByteCommit's digest, the cell's place, the entry's digest, the index.
    sa = [x0, x1]
    sb = [lk0, lk1]
    st = StackBuf(2)
    blake3(sa, sb, iv, FO_MD_64_START, st)
    si = [ix[0], 0]
    so = StackBuf(2)
    blake3(dg, si, st, FO_MD_64_END, so)
    return so[0], so[1]


# ======================================================================== fact opening: main

def main():
    tabs = StackBuf(4096)
    assert addr(tabs) == TAB
    fo_tab_fill(tabs)
    s0, s1 = fo_open()
    p = GEN ** 0
    p[1] = s0
    p[GEN] = s1
    return
