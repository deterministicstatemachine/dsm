# One SPX256f signature check: DSM's device signature scheme (crates/dsm-sphincs, construction version 2, the FIPS 205
# structure over BLAKE3) as a leanVM program over the BLAKE3 instruction. Research build; the Rust reference it must
# agree with is crates/vault_step/src/spx.rs, itself checked against dsm_sphincs::verify.
#
# Representations:
# - a 32-byte value is two cells, its bytes little-endian in the limbs (BLAKE3's word order);
# - an address (ADRS) is two cells: A0 the layer and the tree, A1 the type, the key pair and the two type-specific
#   words. Its words are big-endian, so a field's low byte sits at a fixed bit of its cell: the layer at bit 24 of A0,
#   the type at bit 24 of A1, the key pair at bit 56, word 6 at bit 88, word 7 at bit 120 and its next byte at 112;
# - a digit or a byte that is added or looked up is in the exponent, g^d, range-checked wherever it is hinted;
# - a bit of H_msg's digest is a cell holding 0 or 1, pinned Boolean, the digest rebuilt from its bits.
#
# The BLAKE3 instruction returns a compression's chaining value, 32 bytes. H_msg takes 49 bytes of BLAKE3's extended
# output, so the last compression of H_msg is also computed here step by step (sx_g), for the 17 bytes past the 32.
from snark_lib import *

Y_TOWER = 18446744073709551616
TWO_32 = 4294967296
B3_IV0 = B3_IV0_PLACEHOLDER
B3_IV1 = B3_IV1_PLACEHOLDER
# The keys of the two derive-key contexts, "DSM/sphincs/v2/thash" and "DSM/sphincs/v2/h-msg": two cells each.
SX_CTX_THASH0 = SX_CTX_THASH0_PLACEHOLDER
SX_CTX_THASH1 = SX_CTX_THASH1_PLACEHOLDER
SX_CTX_HMSG0 = SX_CTX_HMSG0_PLACEHOLDER
SX_CTX_HMSG1 = SX_CTX_HMSG1_PLACEHOLDER
# BLAKE3's IV words 0..4, as bytes; each G's six input records; the records of the state words 8..12 at the end.
SX_IVB = SX_IVB_PLACEHOLDER
SX_G_IN = SX_G_IN_PLACEHOLDER
SX_LAST = SX_LAST_PLACEHOLDER
# SPX256f: 35 FORS trees of height 9, 17 layers of height 4, 67 WOTS+ chains.
SX_K = 35
SX_D = 17
SX_LEN = 67
# Metadata cells: the chunk counter in the low limb, block_len | flags << 32 in the high one. The flags: CHUNK_START
# 1, CHUNK_END 2, PARENT 4, ROOT 8, KEYED_HASH 16, DERIVE_KEY_MATERIAL 64.
SX_MD_F = (64 + 27 * TWO_32) * Y_TOWER
SX_MD_H0 = (64 + 17 * TWO_32) * Y_TOWER
SX_MD_H1 = (32 + 26 * TWO_32) * Y_TOWER
SX_MD_PARENT = (64 + 20 * TWO_32) * Y_TOWER
SX_MD_ROOT = (64 + 28 * TWO_32) * Y_TOWER
SX_MD_KEY = (32 + 75 * TWO_32) * Y_TOWER
SX_MD_HM0 = (64 + 65 * TWO_32) * Y_TOWER
SX_MD_HMB = (64 + 64 * TWO_32) * Y_TOWER
SX_MD_PUB0 = (64 + TWO_32) * Y_TOWER
SX_MD_PUB1 = (32 + 10 * TWO_32) * Y_TOWER
# Where an address's fields sit in its cells.
SX_TYPE = 2 ** 24
SX_KP = 2 ** 56
SX_W6 = 2 ** 88
SX_W7 = 2 ** 120
SX_W7H = 2 ** 112
# A chain step's number in BLAKE3's x input: x's byte 6 is the block's byte 31, the address's last byte (SX_W7).
SX_XS = 2 ** 48
# The window tables, in main's frame from its first local cell (cell 2, at g^2): T_i (i < 4) at cells 4096 i + w,
# holding w x^(12 i) for w < 4096 (a byte, a nibble or a 12-bit window as a bit pattern, already shifted to bit 12 i),
# then the SPX constants g^(256 c) (c < 4) and g^(16 n) (n < 16) at TAB_SX. A lookup TAB[w * GEN ** k] is one DEREF
# from the window itself, w g^(2 + k). Main declares the cells first and pins them (`assert addr(tabs) == TAB`); a
# program fills them before any lookup, with SETs (sx_tab_fill0, sx_tab_fill123).
TAB = GEN ** 2
TAB_SX = 16384
TAB_CELLS = 16404


# ======================================================================== spx256f: functions

@inline
def sx_tab_fill0(t):
    # T_0 and the SPX constants into the StackBuf t (main's `tabs`).
    for w in unroll(0, 4096):
        t[w] = w
    for c in unroll(0, 4):
        t[TAB_SX + c] = GEN ** (256 * c)
    for n in unroll(0, 16):
        t[TAB_SX + 4 + n] = GEN ** (16 * n)
    return


@inline
def sx_tab_fill123(t):
    # T_1, T_2 and T_3 into the StackBuf t (main's `tabs`).
    for i in unroll(1, 4):
        for w in unroll(0, 4096):
            t[4096 * i + w] = w * 4096 ** i
    return


# ------------------------------------------------------------------ H_msg's last compression, step by step
#
# A 32-bit word is a record of five cells: its four bytes in the exponent, least significant first, and its bit
# pattern. Adding is multiplying bytes with a carry; XOR is the field's addition on patterns; a rotation is a
# re-reading of the pattern in windows.

@inline
def sx_add_byte(s):
    # s = g^n, n < 1024: n's low byte and its carry, each in the exponent.
    sp = StackBuf(2)
    hint_decompose_digits_exponent(sp, s, 10, 2, 8, 0)
    assert log(sp[0]) < 256
    assert log(sp[1]) < 3
    assert s == sp[0] * TAB[sp[1] * GEN ** TAB_SX]
    return sp[0], sp[1]


@inline
def sx_add(x0, x1, x2, x3, y0, y1, y2, y3):
    # x + y mod 2^32: the sum's bytes and its pattern. A byte of x may be a product of two bytes (a third addend).
    s0 = x0 * y0
    r0, c0 = sx_add_byte(s0)
    s1 = x1 * y1 * c0
    r1, c1 = sx_add_byte(s1)
    s2 = x2 * y2 * c1
    r2, c2 = sx_add_byte(s2)
    s3 = x3 * y3 * c2
    r3, c3 = sx_add_byte(s3)
    p = TAB[r0] + TAB[r1] * GEN ** 8 + TAB[r2] * GEN ** 16 + TAB[r3] * GEN ** 24
    return r0, r1, r2, r3, p


@inline
def sx_ror16(p):
    # The 32-bit pattern p rotated right by 16: its bytes and its pattern.
    e = StackBuf(4)
    hint_windows_exponent(e, p, 0, 8, 4)
    for k in unroll(0, 4):
        assert log(e[k]) < 256
    lo = TAB[e[0]] + TAB[e[1]] * GEN ** 8
    hi = TAB[e[2]] + TAB[e[3]] * GEN ** 8
    assert lo + hi * GEN ** 16 == p
    r = hi + lo * GEN ** 16
    return e[2], e[3], e[0], e[1], r


@inline
def sx_ror8(p):
    e = StackBuf(4)
    hint_windows_exponent(e, p, 0, 8, 4)
    for k in unroll(0, 4):
        assert log(e[k]) < 256
    b0 = TAB[e[0]]
    up = TAB[e[1]] + TAB[e[2]] * GEN ** 8 + TAB[e[3]] * GEN ** 16
    assert b0 + up * GEN ** 8 == p
    r = up + b0 * GEN ** 24
    return e[1], e[2], e[3], e[0], r


@inline
def sx_ror12(p):
    # Windows at bits 0..4, 4..12, 12..20, 20..28, 28..32: the rotated bytes are the third and the fourth, the fifth
    # with the first above it, and the second.
    lo = StackBuf(1)
    mid = StackBuf(3)
    hi = StackBuf(1)
    hint_windows_exponent(lo, p, 0, 4, 1)
    hint_windows_exponent(mid, p, 4, 8, 3)
    hint_windows_exponent(hi, p, 28, 4, 1)
    assert log(lo[0]) < 16
    assert log(hi[0]) < 16
    for k in unroll(0, 3):
        assert log(mid[k]) < 256
    pl = TAB[lo[0]]
    ph = TAB[hi[0]]
    p3 = TAB[mid[0]]
    up = TAB[mid[1]] + TAB[mid[2]] * GEN ** 8
    assert pl + (p3 + up * GEN ** 8) * GEN ** 4 + ph * GEN ** 28 == p
    r = up + ph * GEN ** 16 + pl * GEN ** 20 + p3 * GEN ** 24
    b2 = hi[0] * TAB[lo[0] * GEN ** (TAB_SX + 4)]
    return mid[1], mid[2], b2, mid[0], r


@inline
def sx_ror7(p):
    # Windows at bits 0..7, 7..15, 15..23, 23..31, and bit 31: the rotated bytes are the second, third and fourth,
    # and bit 31 with the first above it.
    lo = StackBuf(1)
    mid = StackBuf(3)
    hi = StackBuf(1)
    hint_windows_exponent(lo, p, 0, 7, 1)
    hint_windows_exponent(mid, p, 7, 8, 3)
    hint_windows_exponent(hi, p, 31, 1, 1)
    assert log(lo[0]) < 128
    assert log(hi[0]) < 2
    for k in unroll(0, 3):
        assert log(mid[k]) < 256
    pl = TAB[lo[0]]
    ph = TAB[hi[0]]
    up = TAB[mid[0]] + TAB[mid[1]] * GEN ** 8 + TAB[mid[2]] * GEN ** 16
    assert pl + up * GEN ** 7 + ph * GEN ** 31 == p
    r = up + ph * GEN ** 24 + pl * GEN ** 25
    b3 = hi[0] * lo[0] * lo[0]
    return mid[0], mid[1], mid[2], b3, r


def sx_g(pa, pb, pc, pd, pmx, pmy, po):
    # BLAKE3's G on the records at pa, pb, pc, pd with the message words at pmx, pmy, its results at po: a's bytes
    # at 0, b's record at 5, c's at 10, d's pattern at 19. A word in a's or c's place is only ever added, one in d's
    # is only ever XORed, so those are what each keeps.
    a0 = pa[1]
    a1 = pa[GEN]
    a2 = pa[GEN ** 2]
    a3 = pa[GEN ** 3]
    b0 = pb[1]
    b1 = pb[GEN]
    b2 = pb[GEN ** 2]
    b3 = pb[GEN ** 3]
    bp = pb[GEN ** 4]
    c0 = pc[1]
    c1 = pc[GEN]
    c2 = pc[GEN ** 2]
    c3 = pc[GEN ** 3]
    dp = pd[GEN ** 4]
    # a = a + b + mx
    t0 = a0 * pmx[1]
    t1 = a1 * pmx[GEN]
    t2 = a2 * pmx[GEN ** 2]
    t3 = a3 * pmx[GEN ** 3]
    e0, e1, e2, e3, ep = sx_add(t0, t1, t2, t3, b0, b1, b2, b3)
    # d = (d ^ a) >>> 16
    q1 = dp + ep
    f0, f1, f2, f3, fp = sx_ror16(q1)
    # c = c + d
    g0, g1, g2, g3, gp = sx_add(c0, c1, c2, c3, f0, f1, f2, f3)
    # b = (b ^ c) >>> 12
    q2 = bp + gp
    h0, h1, h2, h3, hp = sx_ror12(q2)
    # a = a + b + my
    u0 = e0 * pmy[1]
    u1 = e1 * pmy[GEN]
    u2 = e2 * pmy[GEN ** 2]
    u3 = e3 * pmy[GEN ** 3]
    i0, i1, i2, i3, ip = sx_add(u0, u1, u2, u3, h0, h1, h2, h3)
    # d = (d ^ a) >>> 8
    q3 = fp + ip
    j0, j1, j2, j3, jp = sx_ror8(q3)
    # c = c + d
    k0, k1, k2, k3, kp = sx_add(g0, g1, g2, g3, j0, j1, j2, j3)
    # b = (b ^ c) >>> 7
    q4 = hp + kp
    l0, l1, l2, l3, lp = sx_ror7(q4)
    po[1] = i0
    po[GEN] = i1
    po[GEN ** 2] = i2
    po[GEN ** 3] = i3
    po[GEN ** 5] = l0
    po[GEN ** 6] = l1
    po[GEN ** 7] = l2
    po[GEN ** 8] = l3
    po[GEN ** 9] = lp
    po[GEN ** 10] = k0
    po[GEN ** 11] = k1
    po[GEN ** 12] = k2
    po[GEN ** 13] = k3
    po[GEN ** 14] = kp
    po[GEN ** 19] = jp
    return


@inline
def sx_words(cell, st, at: Const, keep: Const):
    # The four words of `cell` as records from st[at]: each byte hinted in the exponent and range-checked, the words'
    # patterns rebuilding the cell, and kept in their records when `keep` is 1.
    hint_windows_exponent(st, cell, 0, 8, 4, at)
    hint_windows_exponent(st, cell, 32, 8, 4, at + 5)
    hint_windows_exponent(st, cell, 64, 8, 4, at + 10)
    hint_windows_exponent(st, cell, 96, 8, 4, at + 15)
    ws = StackBuf(4)
    for j in unroll(0, 4):
        e0 = st[GEN ** (at + 5 * j)]
        e1 = st[GEN ** (at + 5 * j + 1)]
        e2 = st[GEN ** (at + 5 * j + 2)]
        e3 = st[GEN ** (at + 5 * j + 3)]
        assert log(e0) < 256
        assert log(e1) < 256
        assert log(e2) < 256
        assert log(e3) < 256
        ws[j] = TAB[e0] + TAB[e1] * GEN ** 8 + TAB[e2] * GEN ** 16 + TAB[e3] * GEN ** 24
        if const(keep == 1):
            st[GEN ** (at + 5 * j + 4)] = ws[j]
    assert ws[0] + ws[1] * GEN ** 32 + Y_TOWER * (ws[2] + ws[3] * GEN ** 32) == cell
    return


def sx_hmsg_x(xc, nblk: Const, last_len: Const):
    # H_msg(R, PK.seed, PK.root, M) over the whole message: X = R || PK.seed || PK.root || M, its 4 nblk cells from xc,
    # 64 (nblk - 1) + last_len bytes long and zero past them (checked here), one BLAKE3 chunk (2 <= nblk <= 16) under
    # the h-msg context's key. Returned: the digest's bytes 0..16, 16..32 and 32..48 as cells, and the word its byte
    # 48 is the low byte of.
    st = HeapBuf(1280)
    c0 = SX_CTX_HMSG0
    c1 = SX_CTX_HMSG1
    for b in unroll(0, nblk - 1):
        mb = StackBuf(4)
        for k in unroll(0, 4):
            mb[k] = xc[GEN ** (4 * b + k)]
        ci = StackBuf(2)
        ci[0] = c0
        ci[1] = c1
        co = StackBuf(2)
        if const(b == 0):
            blake3(mb[0:2], mb[2:4], ci, SX_MD_HM0, co)
        else:
            blake3(mb[0:2], mb[2:4], ci, SX_MD_HMB, co)
        c0 = co[0]
        c1 = co[1]
    ml = StackBuf(4)
    for k in unroll(0, 4):
        ml[k] = xc[GEN ** (4 * (nblk - 1) + k)]
    cv = StackBuf(2)
    cv[0] = c0
    cv[1] = c1
    low = StackBuf(2)
    blake3(ml[0:2], ml[2:4], cv, const((last_len + 74 * TWO_32) * Y_TOWER), low)
    # The last compression once more, for its output's words 8..12: the state is the chaining value, IV words 0..4,
    # a zero counter, the block's length and the flags CHUNK_END | ROOT | DERIVE_KEY_MATERIAL.
    sx_words(cv[0], st, 0, 1)
    sx_words(cv[1], st, 20, 1)
    for i in unroll(0, 4):
        for k in unroll(0, 4):
            st[GEN ** (40 + 5 * i + k)] = GEN ** SX_IVB[4 * i + k]
    st[GEN ** 64] = 0
    st[GEN ** 69] = 0
    st[GEN ** 74] = last_len
    st[GEN ** 79] = 74
    sx_words(ml[0], st, 80, 0)
    sx_words(ml[1], st, 100, 0)
    sx_words(ml[2], st, 120, 0)
    sx_words(ml[3], st, 140, 0)
    # The block's bytes past the message are zero: X is exactly its bytes.
    for b in unroll(last_len, 64):
        assert st[GEN ** (80 + 5 * (b // 4) + b % 4)] == 1
    for t in unroll(0, 56):
        sx_g(st * GEN ** SX_G_IN[6 * t], st * GEN ** SX_G_IN[6 * t + 1], st * GEN ** SX_G_IN[6 * t + 2], st * GEN ** SX_G_IN[6 * t + 3], st * GEN ** SX_G_IN[6 * t + 4], st * GEN ** SX_G_IN[6 * t + 5], st * GEN ** (160 + 20 * t))
    # Output word 8 + i is state word 8 + i XOR the chaining value's word i.
    w8 = st[GEN ** (SX_LAST[0] + 4)] + st[GEN ** 4]
    w9 = st[GEN ** (SX_LAST[1] + 4)] + st[GEN ** 9]
    w10 = st[GEN ** (SX_LAST[2] + 4)] + st[GEN ** 14]
    w11 = st[GEN ** (SX_LAST[3] + 4)] + st[GEN ** 19]
    w12 = st[GEN ** (SX_LAST[4] + 4)] + st[GEN ** 24]
    d2 = w8 + w9 * GEN ** 32 + Y_TOWER * (w10 + w11 * GEN ** 32)
    return low[0], low[1], d2, w12


def sx_hmsg(r0, r1, s0, s1, p0, p1, m0, m1):
    # H_msg for a 32-byte M: two blocks.
    xc = HeapBuf(8)
    xc[1] = r0
    xc[GEN] = r1
    xc[GEN ** 2] = s0
    xc[GEN ** 3] = s1
    xc[GEN ** 4] = p0
    xc[GEN ** 5] = p1
    xc[GEN ** 6] = m0
    xc[GEN ** 7] = m1
    d0, d1, d2, w12 = sx_hmsg_x(xc, 2, 64)
    return d0, d1, d2, w12


# ------------------------------------------------------------------ the digest's bits

@inline
def sx_bits128(v):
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


@inline
def sx_bits32(v):
    b = StackBuf(32)
    hint_decompose_bits(b, v, 32)
    for k in unroll(0, 32):
        b[k] = b[k] * b[k]
    lo = b[0]
    for k in unroll(1, 32):
        lo = lo + b[k] * GEN ** k
    assert lo == v
    return b


@inline
def sx_dbit(db0, db1, db2, db3, q: Const):
    # Bit q of the digest, q = 8 * byte + bit, from the buffer holding it.
    if const(q // 128 == 0):
        b = db0[q]
    if const(q // 128 == 1):
        b = db1[q - 128]
    if const(q // 128 == 2):
        b = db2[q - 256]
    if const(q // 128 == 3):
        b = db3[q - 384]
    return b


# ------------------------------------------------------------------ the tweakable hash

@inline
def sx_node(n0, n1, bit, a0, a1, key, zz, out, at: Const, sp):
    # H under the address (a0, a1) of the node (n0, n1) and its hinted sibling, into out[at:at + 2]. The two children
    # are hinted in order and the node is checked to be the one `bit` names: the left one at 0, the right one at 1.
    # The sibling, the signature's bytes there, is written at sp.
    kids = StackBuf(4)
    hint_witness(kids, "sx_kids")
    chk = StackBuf(2)
    chk[0] = n0 + kids[0]
    chk[0] = bit * (kids[0] + kids[2])
    chk[1] = n1 + kids[1]
    chk[1] = bit * (kids[1] + kids[3])
    sp[1] = kids[0] + kids[2] + n0
    sp[GEN] = kids[1] + kids[3] + n1
    ad = [a0, a1]
    t = StackBuf(2)
    blake3(ad, kids[0:2], key, SX_MD_H0, t)
    blake3(kids[2:4], zz, t, SX_MD_H1, out[at:at + 2])
    return


@inline
def sx_tl(buf, key, n: Const):
    # T_l: the keyed hash of the n 64-byte blocks in buf, n = 18 or 34. BLAKE3 chunks of 16 blocks, the last chunk of
    # two, each block's chaining value at cvb[2 b] (a buffer's size is fixed at parse time: 68 cells hold either),
    # then the parents above the chunks.
    cvb = StackBuf(68)
    for b in unroll(0, n):
        if const(b % 16 == 0):
            blake3(buf[4 * b:4 * b + 2], buf[4 * b + 2:4 * b + 4], key, const(b // 16 + (64 + 17 * TWO_32) * Y_TOWER), cvb[2 * b:2 * b + 2])
        else:
            blake3(buf[4 * b:4 * b + 2], buf[4 * b + 2:4 * b + 4], cvb[2 * b - 2:2 * b], const(b // 16 + (64 + (16 + 2 * ((b % 16) // 15 + (b + 1) // n)) * TWO_32) * Y_TOWER), cvb[2 * b:2 * b + 2])
    out = StackBuf(2)
    if const(n == 18):
        blake3(cvb[30:32], cvb[34:36], key, SX_MD_ROOT, out)
    else:
        mid = StackBuf(2)
        blake3(cvb[30:32], cvb[62:64], key, SX_MD_PARENT, mid)
        blake3(mid, cvb[66:68], key, SX_MD_ROOT, out)
    return out


# ------------------------------------------------------------------ FORS

@inline
def sx_fors_tree(db0, db1, db2, db3, a0, a1f, key, zz, roots, so, c: Const):
    # FORS tree c: its revealed value hashed to a leaf, then nine levels to the root, into roots[2 + 2 c]. The leaf's
    # index in the tree is nine bits of the digest, most significant first from bit 9 c (bit p of the digest's first
    # 40 bytes, most significant first, is bit 8 (p // 8) + 7 - p % 8). iv[z] is that index shifted right z places.
    top = sx_dbit(db0, db1, db2, db3, 8 * ((9 * c) // 8) + 7 - (9 * c) % 8)
    iv = StackBuf(8)
    iv[7] = sx_dbit(db0, db1, db2, db3, 8 * ((9 * c + 1) // 8) + 7 - (9 * c + 1) % 8) + top * GEN
    for z in unroll(0, 7):
        iv[6 - z] = sx_dbit(db0, db1, db2, db3, 8 * ((9 * c + 2 + z) // 8) + 7 - (9 * c + 2 + z) % 8) + iv[7 - z] * GEN
    # The address's tree index at height z is (c 2^9 + index) >> z, two bytes: the low one at bit 120, the high one
    # at bit 112. Above height 0 the high byte is a constant, c >> (z - 1), and the low one is the constant's bits
    # over iv[z].
    nodes = StackBuf(20)
    sk = StackBuf(2)
    hint_witness(sk, "sx_fors_sk")
    so[GEN ** (3 + 20 * c)] = sk[0]
    so[GEN ** (4 + 20 * c)] = sk[1]
    low = iv[0] + top * GEN ** 8
    ad = [a0, a1f + const(2 * c * SX_W7H) + top * SX_W7H + low * SX_W7]
    blake3(ad, sk, key, SX_MD_F, nodes[0:2])
    for z in unroll(1, 10):
        if const(z // 8 == 0):
            a1 = a1f + const(z * SX_W6 + ((c * 2 ** (9 - z)) % 256) * SX_W7 + (c // 2 ** (z - 1)) * SX_W7H) + iv[z] * SX_W7
        if const(z == 8):
            a1 = a1f + const(z * SX_W6 + ((c * 2 ** (9 - z)) % 256) * SX_W7 + (c // 2 ** (z - 1)) * SX_W7H) + top * SX_W7
        if const(z == 9):
            a1 = a1f + const(z * SX_W6 + ((c * 2 ** (9 - z)) % 256) * SX_W7 + (c // 2 ** (z - 1)) * SX_W7H)
        bit = sx_dbit(db0, db1, db2, db3, 8 * ((9 * c + 9 - z) // 8) + 7 - (9 * c + 9 - z) % 8)
        sx_node(nodes[2 * z - 2], nodes[2 * z - 1], bit, a0, a1, key, zz, nodes, 2 * z, so * GEN ** (3 + 20 * c + 2 * z))
    roots[2 + 2 * c] = nodes[18]
    roots[3 + 2 * c] = nodes[19]
    return


# ------------------------------------------------------------------ the hypertree

@inline
def sx_chain(ad, sg, key, md, xs, tops, j: Const, k: Const):
    # A WOTS+ chain from step k < 15 to its end, in the layer's frame: F fifteen minus k times from the value sg, the
    # chain's address run ad with step s's number XORed into its last byte by BLAKE3's x (the run xs[2s..2s+2]), the
    # address the reference hashes, ad[1] + s * SX_W7. The end goes straight into tops[j..j+2].
    val = sg
    for s in unroll(k, 14):
        nxt = StackBuf(2)
        blake3(ad, val, key, md[0], nxt, x=xs[2 * s:2 * s + 2])
        val = nxt
    blake3(ad, val, key, md[0], tops[j:j + 2], x=xs[28:30])
    return tops[j], tops[j + 1]


@inline
def sx_chain_end(sg):
    # A chain that starts at its end (step 15): its value.
    return sg[0], sg[1]


def sx_layer(a0, k0, k1, v0, v1, b0, b1, b2, b3, sl):
    # One layer: the WOTS+ key pair at leaf b3 b2 b1 b0 of the tree a0 names signs the value (v0, v1); returned, that
    # tree's root. The value's 64 base-16 digits and its checksum's three each say where a chain starts.
    d = HeapBuf(64)
    key = [k0, k1]
    zz = [0, 0]
    # The leaf's index, and its right shifts for the path.
    u3 = b3
    u2 = b2 + u3 * GEN
    u1 = b1 + u2 * GEN
    u0 = b0 + u1 * GEN
    a1w = u0 * SX_KP
    hint_windows_exponent(d, v0, 0, 4, 32)
    hint_windows_exponent(d, v1, 0, 4, 32, 32)
    for c in unroll(0, 2):
        lo = 0
        hi = 0
        for k in unroll(0, 16):
            dl = d[GEN ** (32 * c + k)]
            dh = d[GEN ** (32 * c + 16 + k)]
            assert log(dl) < 16
            assert log(dh) < 16
            lo = lo + TAB[dl] * GEN ** (4 * k)
            hi = hi + TAB[dh] * GEN ** (4 * k)
        if const(c == 0):
            assert lo + Y_TOWER * hi == v0
        else:
            assert lo + Y_TOWER * hi == v1
    # The checksum 960 minus the digits' sum, in the exponent, and its three base-16 digits.
    sm = d[1]
    for k in unroll(1, 64):
        sm = sm * d[GEN ** k]
    gcs = GEN ** 960 / sm
    cs = StackBuf(3)
    hint_decompose_digits_exponent(cs, gcs, 10, 3, 4, 0)
    assert log(cs[0]) < 16
    assert log(cs[1]) < 16
    assert log(cs[2]) < 4
    assert gcs == cs[0] * TAB[cs[1] * GEN ** (TAB_SX + 4)] * TAB[cs[2] * GEN ** TAB_SX]
    # The chains. Digit i of the value is its nibble i + 1 for an even i and i - 1 for an odd one (a byte's high
    # nibble first); the checksum's digits follow, most significant first.
    tops = StackBuf(136)
    tops[0] = a0
    tops[1] = a1w + const(SX_TYPE)
    # Every chain's step numbers as x runs (step s at xs[2s], a zero after it) and F's metadata, set once a layer.
    xs = StackBuf(30)
    for s in unroll(0, 15):
        xs[2 * s] = const(s * SX_XS)
        xs[2 * s + 1] = 0
    md = StackBuf(1)
    md[0] = SX_MD_F
    for i in unroll(0, SX_LEN):
        sg = StackBuf(2)
        hint_witness(sg, "sx_wots")
        sl[GEN ** (2 * i)] = sg[0]
        sl[GEN ** (2 * i + 1)] = sg[1]
        if const(i // 64 == 0):
            dg = d[GEN ** (i + 1 - 2 * (i % 2))]
        else:
            dg = cs[66 - i]
        ad = StackBuf(2)
        ad[0] = a0
        ad[1] = a1w + const(i * SX_W6)
        tops[2 + 2 * i], tops[3 + 2 * i] = match(log(dg), range(0, 15), lambda k: sx_chain(ad, sg, key, md, xs, tops, 2 + 2 * i, k), range(15, 16), lambda k: sx_chain_end(sg))
    wpk = sx_tl(tops, key, 34)
    # The path to the tree's root: the node at height k + 1 has index leaf >> (k + 1).
    path = StackBuf(8)
    t1 = const(2 * SX_TYPE + SX_W6) + u1 * SX_W7
    t2 = const(2 * SX_TYPE + 2 * SX_W6) + u2 * SX_W7
    t3 = const(2 * SX_TYPE + 3 * SX_W6) + u3 * SX_W7
    t4 = const(2 * SX_TYPE + 4 * SX_W6)
    sx_node(wpk[0], wpk[1], b0, a0, t1, key, zz, path, 0, sl * GEN ** 134)
    sx_node(path[0], path[1], b1, a0, t2, key, zz, path, 2, sl * GEN ** 136)
    sx_node(path[2], path[3], b2, a0, t3, key, zz, path, 4, sl * GEN ** 138)
    sx_node(path[4], path[5], b3, a0, t4, key, zz, path, 6, sl * GEN ** 140)
    return path[6], path[7]


def sx_verify(s0, s1, p0, p1, m0, m1, so):
    # FIPS 205 Algorithm 20 over the 32-byte message (m0, m1): the hinted signature is the key (PK.seed (s0, s1),
    # PK.root (p0, p1))'s signature of it, or the run does not complete. The signature's 3,116 cells are written to
    # so[1..3117] as they are read (so[0] and so[3117] the caller's zeros), so its bytes are byte 16 on of so.
    r = StackBuf(2)
    hint_witness(r, "sx_r")
    so[GEN] = r[0]
    so[GEN ** 2] = r[1]
    d0, d1, d2, w12 = sx_hmsg(r[0], r[1], s0, s1, p0, p1, m0, m1)
    sx_verify_digest(p0, p1, s0, s1, d0, d1, d2, w12, so)
    return


def sx_verify_x(s0, s1, p0, p1, xc, so, nblk: Const, last_len: Const):
    # FIPS 205 Algorithm 20 over the whole message M, the cells of X = R || PK.seed || PK.root || M from xc: the
    # caller has placed M's cells from cell 6, zero past its bytes; R, hinted, and the key are placed here. The hinted
    # signature is the key's signature of M, or the run does not complete.
    r = StackBuf(2)
    hint_witness(r, "sx_r")
    xc[1] = r[0]
    xc[GEN] = r[1]
    so[GEN] = r[0]
    so[GEN ** 2] = r[1]
    xc[GEN ** 2] = s0
    xc[GEN ** 3] = s1
    xc[GEN ** 4] = p0
    xc[GEN ** 5] = p1
    d0, d1, d2, w12 = sx_hmsg_x(xc, nblk, last_len)
    sx_verify_digest(p0, p1, s0, s1, d0, d1, d2, w12, so)
    return


def sx_verify_digest(p0, p1, s0, s1, d0, d1, d2, w12, so):
    # The rest of Algorithm 20 from H_msg's digest: FORS and the hypertree end at PK.root.
    db0 = sx_bits128(d0)
    db1 = sx_bits128(d1)
    db2 = sx_bits128(d2)
    db3 = sx_bits32(w12)
    # The tweakable hash's key, derived from PK.seed.
    zz = [0, 0]
    sd = [s0, s1]
    ck = [SX_CTX_THASH0, SX_CTX_THASH1]
    key = StackBuf(2)
    blake3(sd, zz, ck, SX_MD_KEY, key)
    # The tree index is the digest's bytes 40..48, big-endian: its base-16 digit k is four bits from bit
    # 8 (47 - k // 2) + 4 (k % 2). Layer j's tree is the index shifted right 4 j, and in the address its digit n sits
    # at bit 64 + 8 (7 - n // 2) + 4 (n % 2) of A0, under the layer at bit 24.
    tn = StackBuf(16)
    for k in unroll(0, 16):
        tn[k] = sx_dbit(db0, db1, db2, db3, 8 * (47 - k // 2) + 4 * (k % 2)) + sx_dbit(db0, db1, db2, db3, 8 * (47 - k // 2) + 4 * (k % 2) + 1) * GEN + sx_dbit(db0, db1, db2, db3, 8 * (47 - k // 2) + 4 * (k % 2) + 2) * GEN ** 2 + sx_dbit(db0, db1, db2, db3, 8 * (47 - k // 2) + 4 * (k % 2) + 3) * GEN ** 3
    a0s = StackBuf(SX_D)
    for j in unroll(0, SX_D):
        acc = const(j * SX_TYPE)
        for k in unroll(j, 16):
            acc = acc + tn[k] * const(2 ** (64 + 8 * (7 - (k - j) // 2) + 4 * ((k - j) % 2)))
        a0s[j] = acc
    # FORS, under the bottom tree and the leaf the digest's byte 48 names.
    kp = db3[0] + db3[1] * GEN + db3[2] * GEN ** 2 + db3[3] * GEN ** 3
    kp56 = kp * SX_KP
    a1f = kp56 + const(3 * SX_TYPE)
    roots = StackBuf(72)
    roots[0] = a0s[0]
    roots[1] = kp56 + const(4 * SX_TYPE)
    for c in unroll(0, SX_K):
        sx_fors_tree(db0, db1, db2, db3, a0s[0], a1f, key, zz, roots, so, c)
    fpk = sx_tl(roots, key, 18)
    # The hypertree: layer 0 signs the FORS key at the digest's leaf, each later layer the root below it at the leaf
    # the tree index's digit j - 1 names.
    n0 = fpk[0]
    n1 = fpk[1]
    for j in unroll(0, SX_D):
        if const(j == 0):
            lq = 384
        else:
            lq = 8 * (47 - (j - 1) // 2) + 4 * ((j - 1) % 2)
        n0, n1 = sx_layer(a0s[j], key[0], key[1], n0, n1, sx_dbit(db0, db1, db2, db3, lq), sx_dbit(db0, db1, db2, db3, lq + 1), sx_dbit(db0, db1, db2, db3, lq + 2), sx_dbit(db0, db1, db2, db3, lq + 3), so * GEN ** (703 + 142 * j))
    assert n0 == p0
    assert n1 == p1
    return


# ======================================================================== spx256f: main

def main():
    # One signature: the key and the message are hinted, and the public input is BLAKE3 of PK.seed, PK.root and the
    # message, so a proof says which key signed which message.
    tabs = StackBuf(TAB_CELLS)
    assert addr(tabs) == TAB
    sx_tab_fill0(tabs)
    so = HeapBuf(3118)
    pk = StackBuf(4)
    hint_witness(pk, "sx_pk")
    m = StackBuf(2)
    hint_witness(m, "sx_msg")
    sx_verify(pk[0], pk[1], pk[2], pk[3], m[0], m[1], so)
    iv = [B3_IV0, B3_IV1]
    zz = [0, 0]
    t = StackBuf(2)
    blake3(pk[0:2], pk[2:4], iv, SX_MD_PUB0, t)
    o = StackBuf(2)
    blake3(m, zz, t, SX_MD_PUB1, o)
    p = GEN ** 0
    p[1] = o[0]
    p[GEN] = o[1]
    return
