# Research build: the acceptance bundle's facts, decoded as Core decodes it, across segment proofs (DSM no-walk credit,
# step 5). The reference is crates/vault_step/src/bundle_stream.rs; this file is its program.
#
# Coordinates (under 2^20: a bundle is under 1 MiB). The bundle's address hashes M = tag || 0 || bundle, the tag and its zero byte 32 bytes, so bundle byte
# j is byte 32 + j of M and M's cells are the bundle's at cell alignment. A position is a byte of M, carried as g^x.
# The cells a segment reads are M's cells from its first, given as one array; byte y of M is byte y mod 16 of the
# array's cell y div 16 (counted from the segment's first cell).
#
# Streams. Every hash the decode computes over bundle bytes is a BLAKE3 stream with its state explicit, so a segment
# can stop anywhere and the next go on: the address, the receipt's commitment, an EK step's address, the operation's
# cleared digest. A stream absorbs any byte range of any cell array at any alignment (bs_absorb): the range's cells are
# realigned to the stream's own cells (bs_realign, one arm per alignment, every byte range-checked once), its first
# cell merged with the stream's partial cell and its last cell cut at the range's end (bs_merge), and every whole block
# compressed except a last one no byte follows (BLAKE3's own rule: a block is compressed once a byte follows it).
#
# Signatures. Each of the bundle's five is verified where its bytes are, with no hash of its own: its run is one
# piece, so its bytes lie in the segment whose address stream hashes them, and they are realigned from those very
# cells into the cells the SPX256f check writes the signature it verifies to (memory is written once, so the check
# holds only for those bytes), under the key and over the message given ahead (bs_sig). SIG A, over the whole
# operation, is checked at the later of the request's kept signature and operation (bs_rqsig), and a segment never
# ends between them. The acceptance fact names each key and message; the credit step checks they are Core's.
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
# The decode's state, tables and constants (see the decode's section below).
BS_STW = 128
BS_USED = 86
C_P = 0
C_RUN = 1
C_KIND = 2
C_CON = 3
C_CFROM = 4
C_LVL = 5
C_GL = 6
C_GN = 7
C_GH0 = 8
C_GH1 = 9
C_CPTR = 10
C_SPTR = 11
C_XPTR = 12
C_HAVE = 13
BS_FR = 14
BS_GR = 50
G_RS = 0
G_OP = 2
G_DEVA = 6
G_DEVB = 8
G_PT = 10
G_CT = 12
G_CM = 14
G_CA = 16
G_SA = 20
G_CB = 22
G_SB = 26
G_BP = 28
G_BC = 30
G_APR = 32
G_BPR = 33
G_T5 = 34
G_T11 = 35
K_ZS = 0
K_OP0 = 128
K_OPT0 = 192
K_EK0 = 256
K_AH = 320
K_BYTES = 352
K_SG = 384
K_DEF = 512
K_ADDR0 = 448
K_COM0 = 1024
BS_KB = 1088
# A request group's chain: one block, 64 bytes, CHUNK_START | CHUNK_END | ROOT.
BS_MD_GROUP = (64 + 11 * TWO_32) * Y_TOWER
BS_NCF = BS_NCF_PLACEHOLDER
BS_A_END = BS_A_END_PLACEHOLDER
BS_A_RUN = BS_A_RUN_PLACEHOLDER
BS_A_REQ = BS_A_REQ_PLACEHOLDER
BS_NARMS = BS_NARMS_PLACEHOLDER
CF_MSG = CF_MSG_PLACEHOLDER
CF_LVL = CF_LVL_PLACEHOLDER
CF_ORD = CF_ORD_PLACEHOLDER
CF_KIND = CF_KIND_PLACEHOLDER
CF_P1 = CF_P1_PLACEHOLDER
CF_P2 = CF_P2_PLACEHOLDER
CF_P3 = CF_P3_PLACEHOLDER
CF_REQ = CF_REQ_PLACEHOLDER
CF_REP = CF_REP_PLACEHOLDER
CF_COM = CF_COM_PLACEHOLDER
CF_KN = CF_KN_PLACEHOLDER
CF_K0 = CF_K0_PLACEHOLDER
CF_K1 = CF_K1_PLACEHOLDER
END_MSG = END_MSG_PLACEHOLDER
END_LVL = END_LVL_PLACEHOLDER
END_NREQ = END_NREQ_PLACEHOLDER
# A value's slot in what has been read: devid A, devid B, the parent tip, the child tip, (the countersign's), B's
# parent, B's child.
VS_OFF = [6, 8, 10, 12, 0, 28, 30]
# The request's arms: at the top, 5 not kept, 5 kept, 11 not kept, 11 kept, 15, 13, 14, any other field of wire 0, 1,
# 2, 5, 3; inside a group, the group's end and any field of wire 0, 1, 2, 5, 3.
RQ_TOP = [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0]
RQ_FIX = [1, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
RQ_KEY = [42, 42, 90, 90, 122, 104, 112, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
RQ_WIRE = [2, 2, 2, 2, 2, 0, 0, 0, 1, 2, 5, 3, 4, 0, 1, 2, 5, 3]
# 0 a varint passed over, 1 a fixed run, 2 a length-prefixed run, 3 a group begun, 4 a group ended, 5 the signature
# kept, 6 the operation kept.
RQ_ACT = [2, 5, 2, 6, 2, 0, 0, 0, 1, 2, 1, 3, 4, 0, 1, 2, 1, 3]
# Which taken flag must still be clear: 1 field 5's, 2 field 11's.
RQ_LEN = [1, 1, 1, 1, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0, 0]
RQ_TK = [1, 1, 2, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
BS_OP0 = BS_OP0_PLACEHOLDER
BS_OPT0 = BS_OPT0_PLACEHOLDER
BS_EK0 = BS_EK0_PLACEHOLDER
BS_BYTES = BS_BYTES_PLACEHOLDER
BS_DEF = BS_DEF_PLACEHOLDER
BS_FACT0 = BS_FACT0_PLACEHOLDER
BS_FACT1 = BS_FACT1_PLACEHOLDER
BS_ADDR0 = BS_ADDR0_PLACEHOLDER
BS_COM0 = BS_COM0_PLACEHOLDER
# The state's digest: the state's cells (its stream pointers zero), its two streams, the address's stream and the
# values given ahead, 237 cells.
BS_DW = 237


# ======================================================================== bundle segments: functions

def bs_fill(t, i: Const):
    # T_i into the 4,096 cells from t: t[g^w] = w * x^(12 i), w < 4096. One copy of each fill in the program, which
    # the verifier evaluates: every entry is its own constant at its own address.
    for w in unroll(0, 4096):
        t[GEN ** w] = w * 4096 ** i
    return 1


def bs_table():
    # T[g^w] = w as a bit pattern, w < 4096: a byte or a 12-bit window, by its range check.
    t = HeapBuf(4096)
    bs_fill(t, 0)
    return t


def bs_tables5():
    # Four tables of 4,096: T_i[g^w] = w * x^(12 i), w < 4096, at g^(4096 i + w): a 12-bit window's pattern already
    # shifted to bit 12 i, so a window read at that shift needs no multiplication. T_0 is bs_table's table. Windows
    # reach bit 36 only in pieces of at most 48 bits: a realignment by k = 1 or 7 (a 56-bit piece) takes bs_rk.
    t = HeapBuf(4 * 4096)
    bs_fill(t, 0)
    bs_fill(t * GEN ** 4096, 1)
    bs_fill(t * GEN ** 8192, 2)
    bs_fill(t * GEN ** 12288, 3)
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
def bs_piece5(tab5, u, start: Const, nbits: Const):
    # bs_piece over bs_tables5: the same windows, each range-checked as there, the window i read from T_i, which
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
            acc = acc + tab5[wi * GEN ** (4096 * i)]
        else:
            acc = acc + tab5[wi * GEN ** 12288] * GEN ** (12 * (i - 3))
    if const(nbits % 12 != 0):
        wl = w[nbits // 12]
        if const(nbits % 12 == 4):
            assert log(wl) < 16
        if const(nbits % 12 == 8):
            assert log(wl) < 256
        if const(nbits // 48 == 0):
            acc = acc + tab5[wl * GEN ** (4096 * (nbits // 12))]
        else:
            acc = acc + tab5[wl * GEN ** 12288] * GEN ** (12 * (nbits // 12 - 3))
    return acc


@inline
def bs_split5(tab5, u, k: Const):
    # bs_split over bs_tables5, the same four pieces (F, ML, MH, T: bytes 0..k, k..8, 8..8+k, 8+k..16, each from bit
    # 0), and two sums of them: a = ML + Y T and b = F + Y MH, with b + x^(8k) a = u checked (every byte range-checked
    # once, in the pieces). A realigned cell is a sum of these and the next cell's (bs_rkg).
    f = bs_piece5(tab5, u, 0, 8 * k)
    ml = bs_piece5(tab5, u, 8 * k, 64 - 8 * k)
    mh = bs_piece5(tab5, u, 64, 8 * k)
    t = bs_piece5(tab5, u, 64 + 8 * k, 64 - 8 * k)
    a = ml + Y_TOWER * t
    b = f + Y_TOWER * mh
    assert b + a * GEN ** (8 * k) == u
    return f, ml, mh, t, a, b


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


def bs_rkg(tab, src, dst, jq, k: Const, high: Const, g: Const):
    # bs_rk over bs_tables5 (tab), g cells an iteration: dst[j] for j < g Q (jq = g^Q), the 16 bytes from byte
    # 8 * high + k of src cell j, 0 < k < 8. Each src cell (0..g Q) is split once (bs_split5); with c = 64 - 8k,
    # high 0: dst[j] = (ML_j + Y T_j) + x^c (MH_j + Y F_j+1) = a_j + x^c (MH_j + Y F_j+1);
    # high 1: dst[j] = (T_j + Y ML_j+1) + x^c (F_j+1 + Y MH_j+1) = (T_j + Y ML_j+1) + x^c b_j+1.
    # The loop's own work (its frame, counter, carried pieces and pointers) is paid once for g cells.
    cm = HeapBuf(jq * GEN)
    ct = HeapBuf(jq * GEN)
    sp = HeapBuf(jq * GEN)
    dp = HeapBuf(jq * GEN)
    f0, ml0, mh0, t0, a0, b0 = bs_split5(tab, src[1], k)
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
            f1, ml1, mh1, t1, a1, b1 = bs_split5(tab, sb[GEN ** (u + 1)], k)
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


def bs_realign_g(tab, src, dst, jn, jq, s: Const, g: Const):
    # bs_realign for jn = g^(g Q) cells (jq = g^Q), g an iteration, tab bs_tables5: dst[j] for j < g Q, the 16 bytes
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
        # Windows in T_0..T_3 (bs_piece5x).
        bs_rkg(tab, src, dst, jq, s % 8, s // 8, g)
    return 1


@inline
def bs_limb3(tab, u, base: Const, k: Const, kc: Const):
    # One limb of the cell u (its bits from `base`) in pieces at the two byte boundaries a certificate needs, k (its
    # signature's alignment) and k' = (k + 6) mod 8 (its EK step's stream, 10 bytes past a cell): the limb's bytes
    # below k and from k on (sl, sh), below k' and from k' on (el, eh), each from bit 0, and the limb they rebuild.
    # Every byte is range-checked once, in the pieces; both alignments are sums of them. kc: 3 when k >= 3, else k.
    r = StackBuf(5)
    if const(kc == 3):
        p0 = bs_piece(tab, u, base, 8 * (k - 2))
        p1 = bs_piece(tab, u, base + 8 * (k - 2), 16)
        p2 = bs_piece(tab, u, base + 8 * k, 64 - 8 * k)
        sl = p0 + p1 * GEN ** (8 * (k - 2))
        r[0] = sl
        r[1] = p2
        r[2] = p0
        r[3] = p1 + p2 * GEN ** 16
        r[4] = sl + p2 * GEN ** (8 * k)
    if const(kc == 1):
        q0 = bs_piece(tab, u, base, 8)
        q1 = bs_piece(tab, u, base + 8, 48)
        q2 = bs_piece(tab, u, base + 56, 8)
        el = q0 + q1 * GEN ** 8
        r[0] = q0
        r[1] = q1 + q2 * GEN ** 48
        r[2] = el
        r[3] = q2
        r[4] = el + q2 * GEN ** 56
    if const(kc == 2):
        w0 = bs_piece(tab, u, base, 16)
        w1 = bs_piece(tab, u, base + 16, 48)
        r[0] = w0
        r[1] = w1
        r[2] = 0
        r[3] = w0 + w1 * GEN ** 16
        r[4] = w0 + w1 * GEN ** 16
    if const(kc == 0):
        z0 = bs_piece(tab, u, base, 48)
        z1 = bs_piece(tab, u, base + 48, 16)
        r[0] = 0
        r[1] = z0 + z1 * GEN ** 48
        r[2] = z0
        r[3] = z1
        r[4] = z0 + z1 * GEN ** 48
    return r[0], r[1], r[2], r[3], r[4]


@inline
def bs_limb3_5(tab5, u, base: Const, k: Const, kc: Const):
    # bs_limb3 over bs_tables5 (tab5): the same pieces and range checks, window i of a piece read from T_i.
    # One limb of the cell u (its bits from `base`) in pieces at the two byte boundaries a certificate needs, k (its
    # signature's alignment) and k' = (k + 6) mod 8 (its EK step's stream, 10 bytes past a cell): the limb's bytes
    # below k and from k on (sl, sh), below k' and from k' on (el, eh), each from bit 0, and the limb they rebuild.
    # Every byte is range-checked once, in the pieces; both alignments are sums of them. kc: 3 when k >= 3, else k.
    r = StackBuf(5)
    if const(kc == 3):
        p0 = bs_piece5(tab5, u, base, 8 * (k - 2))
        p1 = bs_piece5(tab5, u, base + 8 * (k - 2), 16)
        p2 = bs_piece5(tab5, u, base + 8 * k, 64 - 8 * k)
        sl = p0 + p1 * GEN ** (8 * (k - 2))
        r[0] = sl
        r[1] = p2
        r[2] = p0
        r[3] = p1 + p2 * GEN ** 16
        r[4] = sl + p2 * GEN ** (8 * k)
    if const(kc == 1):
        q0 = bs_piece5(tab5, u, base, 8)
        q1 = bs_piece5(tab5, u, base + 8, 48)
        q2 = bs_piece5(tab5, u, base + 56, 8)
        el = q0 + q1 * GEN ** 8
        r[0] = q0
        r[1] = q1 + q2 * GEN ** 48
        r[2] = el
        r[3] = q2
        r[4] = el + q2 * GEN ** 56
    if const(kc == 2):
        w0 = bs_piece5(tab5, u, base, 16)
        w1 = bs_piece5(tab5, u, base + 16, 48)
        r[0] = w0
        r[1] = w1
        r[2] = 0
        r[3] = w0 + w1 * GEN ** 16
        r[4] = w0 + w1 * GEN ** 16
    if const(kc == 0):
        z0 = bs_piece5(tab5, u, base, 48)
        z1 = bs_piece5(tab5, u, base + 48, 16)
        r[0] = 0
        r[1] = z0 + z1 * GEN ** 48
        r[2] = z0
        r[3] = z1
        r[4] = z0 + z1 * GEN ** 48
    return r[0], r[1], r[2], r[3], r[4]


def bs_rk2(tab, src, dst, d2, jn, k: Const, high: Const, kc: Const, sh: Const):
    # A certificate's two alignments from one split of its cells. dst[j], g^j < jn: the 16 bytes from byte
    # 8 * high + k of src cell j (the signature's cells). d2[i], i <= J: the 16 bytes from 10 bytes before that (the
    # EK step's stream cells, as take gives them at rho = 10); bytes before src cell 0 or past src cell J, which the
    # stream's merge and cut discard, are zero. src cells 0..J are read, each split once.
    # sh = 2 * high + (1 when k >= 2): where the stream's cells begin against src's. 1 and 2: cell i = j + 1 begins in
    # src cell j's upper limb. 3: cell i = j begins in src cell j's lower limb. 0: cell i = j + 1 begins in src cell
    # j's lower limb.
    cs = GEN ** (64 - 8 * k)
    ce = GEN ** (64 - 8 * ((k + 6) % 8))
    u1 = HeapBuf(jn * GEN)
    u2 = HeapBuf(jn * GEN)
    v1 = HeapBuf(jn * GEN)
    v2 = HeapBuf(jn * GEN)
    sla, sha, ela, eha, la = bs_limb3(tab, src[1], 0, k, kc)
    slb, shb, elb, ehb, lb = bs_limb3(tab, src[1], 64, k, kc)
    assert la + Y_TOWER * lb == src[1]
    u1[1] = sha + cs * slb
    u2[1] = shb
    if const(sh == 1):
        v1[1] = ehb
        d2[1] = Y_TOWER * (eha + ce * elb)
    if const(sh == 2):
        v1[1] = ehb
        d2[1] = Y_TOWER * (eha + ce * elb)
    if const(sh == 3):
        v1[1] = eha + ce * elb
        v2[1] = ehb
    if const(sh == 0):
        v1[1] = eha + ce * elb
        v2[1] = ehb
        d2[1] = Y_TOWER * (ce * ela)
    for jg in mul_range(1, jn):
        u = src[jg * GEN]
        sla1, sha1, ela1, eha1, la1 = bs_limb3(tab, u, 0, k, kc)
        slb1, shb1, elb1, ehb1, lb1 = bs_limb3(tab, u, 64, k, kc)
        assert la1 + Y_TOWER * lb1 == u
        if const(high == 0):
            dst[jg] = u1[jg] + Y_TOWER * (u2[jg] + cs * sla1)
        else:
            dst[jg] = u2[jg] + cs * sla1 + Y_TOWER * (sha1 + cs * slb1)
        u1[jg * GEN] = sha1 + cs * slb1
        u2[jg * GEN] = shb1
        if const(sh == 1):
            d2[jg * GEN] = v1[jg] + ce * ela1 + Y_TOWER * (eha1 + ce * elb1)
            v1[jg * GEN] = ehb1
        if const(sh == 2):
            d2[jg * GEN] = v1[jg] + ce * ela1 + Y_TOWER * (eha1 + ce * elb1)
            v1[jg * GEN] = ehb1
        if const(sh == 3):
            d2[jg] = v1[jg] + Y_TOWER * (v2[jg] + ce * ela1)
            v1[jg * GEN] = eha1 + ce * elb1
            v2[jg * GEN] = ehb1
        if const(sh == 0):
            d2[jg * GEN] = v1[jg] + Y_TOWER * (v2[jg] + ce * ela1)
            v1[jg * GEN] = eha1 + ce * elb1
            v2[jg * GEN] = ehb1
    if const(sh == 3):
        d2[jn] = v1[jn] + Y_TOWER * v2[jn]
    return 1


def bs_rk2g(tab, src, dst, d2, jn, jq, k: Const, high: Const, kc: Const, sh: Const, g: Const):
    # bs_rk2 over bs_tables5 (tab), g cells an iteration, jn = g^(g Q), jq = g^Q: the same pieces, sums and
    # checks per cell (bs_limb3_5); what bs_rk2 carries in u1, u2, v1, v2 passes between iterations in cu1, cu2,
    # cv1, cv2, so the loop's own work (frame, counter, carried values, pointers) is paid once for g cells.
    cs = GEN ** (64 - 8 * k)
    ce = GEN ** (64 - 8 * ((k + 6) % 8))
    cu1 = HeapBuf(jq * GEN)
    cu2 = HeapBuf(jq * GEN)
    cv1 = HeapBuf(jq * GEN)
    cv2 = HeapBuf(jq * GEN)
    sp = HeapBuf(jq * GEN)
    dp = HeapBuf(jq * GEN)
    ep = HeapBuf(jq * GEN)
    sla, sha, ela, eha, la = bs_limb3_5(tab, src[1], 0, k, kc)
    slb, shb, elb, ehb, lb = bs_limb3_5(tab, src[1], 64, k, kc)
    assert la + Y_TOWER * lb == src[1]
    cu1[1] = sha + cs * slb
    cu2[1] = shb
    if const(sh == 1):
        cv1[1] = ehb
        cv2[1] = 0
        d2[1] = Y_TOWER * (eha + ce * elb)
    if const(sh == 2):
        cv1[1] = ehb
        cv2[1] = 0
        d2[1] = Y_TOWER * (eha + ce * elb)
    if const(sh == 3):
        cv1[1] = eha + ce * elb
        cv2[1] = ehb
    if const(sh == 0):
        cv1[1] = eha + ce * elb
        cv2[1] = ehb
        d2[1] = Y_TOWER * (ce * ela)
    sp[1] = src
    dp[1] = dst
    ep[1] = d2
    for xi in mul_range(1, jq):
        sb = sp[xi]
        db = dp[xi]
        eb = ep[xi]
        x1 = cu1[xi]
        x2 = cu2[xi]
        y1 = cv1[xi]
        y2 = cv2[xi]
        for w in unroll(0, g):
            u = sb[GEN ** (w + 1)]
            sla1, sha1, ela1, eha1, la1 = bs_limb3_5(tab, u, 0, k, kc)
            slb1, shb1, elb1, ehb1, lb1 = bs_limb3_5(tab, u, 64, k, kc)
            assert la1 + Y_TOWER * lb1 == u
            if const(high == 0):
                db[GEN ** w] = x1 + Y_TOWER * (x2 + cs * sla1)
            else:
                db[GEN ** w] = x2 + cs * sla1 + Y_TOWER * (sha1 + cs * slb1)
            x1 = sha1 + cs * slb1
            x2 = shb1
            if const(sh == 1):
                eb[GEN ** (w + 1)] = y1 + ce * ela1 + Y_TOWER * (eha1 + ce * elb1)
                y1 = ehb1
            if const(sh == 2):
                eb[GEN ** (w + 1)] = y1 + ce * ela1 + Y_TOWER * (eha1 + ce * elb1)
                y1 = ehb1
            if const(sh == 3):
                eb[GEN ** w] = y1 + Y_TOWER * (y2 + ce * ela1)
                y1 = eha1 + ce * elb1
                y2 = ehb1
            if const(sh == 0):
                eb[GEN ** (w + 1)] = y1 + Y_TOWER * (y2 + ce * ela1)
                y1 = eha1 + ce * elb1
                y2 = ehb1
        cu1[xi * GEN] = x1
        cu2[xi * GEN] = x2
        cv1[xi * GEN] = y1
        cv2[xi * GEN] = y2
        sp[xi * GEN] = sb * GEN ** g
        dp[xi * GEN] = db * GEN ** g
        ep[xi * GEN] = eb * GEN ** g
    if const(sh == 3):
        d2[jn] = cv1[jq] + Y_TOWER * cv2[jq]
    return 1


def bs_rk2gs(tab, src, dst, d2, jn, jq, s: Const, g: Const):
    # bs_rk2s for bs_rk2g.
    done = bs_rk2g(tab, src, dst, d2, jn, jq, s % 8, s // 8, (s % 8) * (1 - (s % 8 + 5) // 8) + 3 * ((s % 8 + 5) // 8), 2 * (s // 8) + (s % 8 + 6) // 8, g)
    return 1


def bs_rk2s(tab, src, dst, d2, jn, s: Const):
    # kc = min(s % 8, 3); sh = 2 * (s // 8) + (1 when s % 8 >= 2).
    done = bs_rk2(tab, src, dst, d2, jn, s % 8, s // 8, (s % 8) * (1 - (s % 8 + 5) // 8) + 3 * ((s % 8 + 5) // 8), 2 * (s // 8) + (s % 8 + 6) // 8)
    return 1


def bs_take2(tab, src, x):
    # A certificate's signature at x (49,856 bytes), from one split of its cells: its 3,116 cells from x (what the
    # SPX256f check takes), and the 3,117 cells from x - 10 its EK step's stream takes at rho = 10.
    ds = StackBuf(1)
    hint_decompose_digits_exponent(ds, x, 20, 1, 4, 0)
    sg = ds[0]
    dc = StackBuf(1)
    hint_decompose_digits_exponent(dc, x, 20, 1, 16, 4)
    cg = dc[0]
    assert log(sg) < 16
    assert log(cg) < 65536
    assert bs_p16(cg) * sg == x
    jn = GEN ** 3116
    o = HeapBuf(jn)
    o2 = HeapBuf(jn * GEN)
    done = match(log(sg), range(0, 16), lambda s: bs_rk2gs(tab, src * cg, o, o2, jn, GEN ** 164, s, 19))
    return o, o2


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


def bs_realign_ro(tab, src, dst, jn, s: Const):
    # For a reader only: the cells of bs_realign. At s 0 they are src's own cells, so src is returned and nothing is
    # copied; otherwise dst, realigned.
    r = StackBuf(1)
    if const(s == 0):
        r[0] = src
    else:
        bs_realign(tab, src, dst, jn, s)
        r[0] = dst
    return r[0]


def bs_take_ro(tab, src, x, ln, rho):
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
    oc = match(log(sg), range(0, 16), lambda s: bs_realign_ro(tab, src * cg, o, jn, s))
    return oc, jn, em


def bs_take_sig(tab, src, x):
    # bs_take of a whole SPX256f signature at x (49,856 bytes, rho 0: 3,116 cells) over bs_tables5 (tab), realigned
    # 19 cells an iteration (bs_realign_g). The same checks as bs_take, whose cell count is fixed here.
    ds = StackBuf(1)
    hint_decompose_digits_exponent(ds, x, 20, 1, 4, 0)
    sg = ds[0]
    dc = StackBuf(1)
    hint_decompose_digits_exponent(dc, x, 20, 1, 16, 4)
    cg = dc[0]
    assert log(sg) < 16
    assert log(cg) < 65536
    assert bs_p16(cg) * sg == x
    jn = GEN ** 3116
    o = HeapBuf(jn)
    done = match(log(sg), range(0, 16), lambda s: bs_realign_g(tab, src * cg, o, jn, GEN ** 164, s, 19))
    return o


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
        bs_copy16(ar * GEN, o * GEN, jm / GEN)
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
    o, jn, em = bs_take_ro(tab, src, x, ln, rho)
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



# ======================================================================== the decode
#
# The decode is crates/vault_step/src/bundle_stream.rs's State::step, one step at a time, each step an arm the prover
# names: a canonical message's field (one arm per field the reference's schema names, its tables filled from that
# schema), the end of a message, a piece of a run, or a transfer request field as prost reads it. A step reads the
# state at s and writes the next at t, BS_STW cells apart.
#
# The state, BS_USED cells:
#   0  g^p, the position (a byte of M)          7     the top request group's number (a pattern), 0 at the top
#   1  g^run, a run's bytes left                8, 9  the request groups below it, hashed as a chain
#   2  g^k, the run's code                      10    the receipt's commitment stream (a pointer)
#   3  1 inside a committed stretch of the receipt  11, 12  a run's streams (pointers; the zero state when none)
#   4  g^x, where that stretch began (1 outside one)  13    g^n, the values read of the nine the fact needs once
#   5  g^l, the level of the top frame
#   6  g^l, the request's group level
#   14 + 6 l: level l's frame: g^end, g^last (the last field read, ascending), g^count (its required fields read),
#      its message's code, a height set (two cells; a write's or a path's)
#   50: what has been read (G_*)
# The receipt's commitment takes the committed stretches whole: one runs from the receipt's first field to its first
# field the commitment does not take, the other from field 21 to the receipt's end, and a stretch is absorbed when it
# ends (a step or a segment's end), so the stream sees exactly the bytes the reference's does.
#
# The constants block kb: the zero stream, the initial streams of a plain BLAKE3 and of the cleared digest, the values
# given ahead, small byte cells, an EK step's initial stream, the device tree's defaults.


@inline
def bs_p8(x):
    y = x * x
    y = y * y
    return y * y


@inline
def bs_p128(x):
    y = x * x
    y = y * y
    y = y * y
    y = y * y
    y = y * y
    y = y * y
    return y * y


@inline
def bs_p1024(x):
    y = x * x
    y = y * y
    y = y * y
    y = y * y
    y = y * y
    y = y * y
    y = y * y
    y = y * y
    y = y * y
    return y * y


@inline
def bs_p16384(x):
    y = bs_p128(x)
    return bs_p128(y)


def bs_le(a, b):
    # log a <= log b, the gap under 2^20.
    q = b / a
    dd = StackBuf(2)
    hint_decompose_digits_exponent(dd, q, 20, 2, 10, 0)
    d0 = dd[0]
    d1 = dd[1]
    assert log(d0) < 1024
    assert log(d1) < 1024
    assert d0 * bs_p1024(d1) == q
    return 1


def bs_consts(tab):
    # The constants block, the values given ahead hinted into it (bs_ahead: A's key, B's key, A's prior flag and
    # prior, B's; then the payer's AK, A's EK predecessor, B's, and the messages of cert A, SIG a, cert B and sig b).
    kb = HeapBuf(BS_KB)
    for i in unroll(0, BS_SW):
        kb[GEN ** (K_ZS + i)] = 0
        kb[GEN ** (K_OP0 + i)] = BS_OP0[i]
        kb[GEN ** (K_OPT0 + i)] = BS_OPT0[i]
        kb[GEN ** (K_EK0 + i)] = BS_EK0[i]
        kb[GEN ** (K_ADDR0 + i)] = BS_ADDR0[i]
        kb[GEN ** (K_COM0 + i)] = BS_COM0[i]
    ah = StackBuf(34)
    hint_witness(ah, "bs_ahead")
    # K_AH: 0, A's key (4), 0, B's key (4), A's flag, A's prior (2), B's flag, B's prior (2), 0.
    kb[GEN ** K_AH] = 0
    for i in unroll(0, 4):
        kb[GEN ** (K_AH + 1 + i)] = ah[i]
    kb[GEN ** (K_AH + 5)] = 0
    for i in unroll(0, 4):
        kb[GEN ** (K_AH + 6 + i)] = ah[4 + i]
    for i in unroll(0, 6):
        kb[GEN ** (K_AH + 10 + i)] = ah[8 + i]
    kb[GEN ** (K_AH + 16)] = 0
    # K_SG: the payer's AK (4), A's predecessor (4), B's (4), the four messages (2 each).
    for i in unroll(0, 20):
        kb[GEN ** (K_SG + i)] = ah[14 + i]
    af = ah[8]
    bf = ah[11]
    assert af * af == af
    assert bf * bf == bf
    # K_BYTES: 0, 1a 20, 0, 22 20, 0, 12 c0 85 03, 0.
    for i in unroll(0, 7):
        kb[GEN ** (K_BYTES + i)] = BS_BYTES[i]
    for i in unroll(0, 512):
        kb[GEN ** (K_DEF + i)] = BS_DEF[i]
    return kb


@inline
def bs_keep(s, t, a1: Const, b1: Const, a2: Const, b2: Const, a3: Const, b3: Const):
    # Every used cell past the control cells, outside [a1, b1), [a2, b2) and [a3, b3), as it was.
    for i in unroll(14, 86):
        if const(((i + 256 - a1) // 256) * (1 - (i + 256 - b1) // 256) + ((i + 256 - a2) // 256) * (1 - (i + 256 - b2) // 256) + ((i + 256 - a3) // 256) * (1 - (i + 256 - b3) // 256) == 0):
            t[GEN ** i] = s[GEN ** i]
    return


@inline
def bs_ctl(t, p, run, kind, con, cfrom, lvl, gl, gn, gh0, gh1, cp, xp, have):
    t[1] = p
    t[GEN] = run
    t[GEN ** 2] = kind
    t[GEN ** 3] = con
    t[GEN ** 4] = cfrom
    t[GEN ** 5] = lvl
    t[GEN ** 6] = gl
    t[GEN ** 7] = gn
    t[GEN ** 8] = gh0
    t[GEN ** 9] = gh1
    t[GEN ** 10] = cp
    t[GEN ** 11] = 0
    t[GEN ** 12] = xp
    t[GEN ** 13] = have
    return


@inline
def bs_frame(t, lv: Const, end, last, cnt, id, h0, h1):
    t[GEN ** (BS_FR + 6 * lv)] = end
    t[GEN ** (BS_FR + 6 * lv + 1)] = last
    t[GEN ** (BS_FR + 6 * lv + 2)] = cnt
    t[GEN ** (BS_FR + 6 * lv + 3)] = id
    t[GEN ** (BS_FR + 6 * lv + 4)] = h0
    t[GEN ** (BS_FR + 6 * lv + 5)] = h1
    return


def bs_vbytes(tab, u, d, at: Const):
    # The 16 bytes of the cell u, each as g^(its low 7 bits) at d[at + k] and g^(its high bit) at d[32 + at + k],
    # range-checked and rebuilding u.
    w = StackBuf(32)
    for k in unroll(0, 16):
        hint_windows_exponent(w, u, 8 * k, 7, 1, k)
        hint_windows_exponent(w, u, 8 * k + 7, 1, 1, 16 + k)
    lo = 0
    hi = 0
    for k in unroll(0, 16):
        a = w[k]
        b = w[16 + k]
        assert log(a) < 128
        assert log(b) < 2
        d[GEN ** (at + k)] = a
        d[GEN ** (32 + at + k)] = b
        v = tab[a] + tab[b] * GEN ** 7
        if const(k // 8 == 0):
            lo = lo + v * GEN ** (8 * k)
        else:
            hi = hi + v * GEN ** (8 * (k - 8))
    assert lo + Y_TOWER * hi == u
    return 1


@inline
def bs_cvar(d, a: Const, n: Const):
    # The minimal varint of n bytes (n <= 3) at byte a: its value v as g^v.
    for i in unroll(0, n - 1):
        assert d[GEN ** (32 + a + i)] == GEN
    assert d[GEN ** (32 + a + n - 1)] == 1
    v = d[GEN ** a]
    if const(n // 2 != 0):
        assert d[GEN ** (a + n - 1)] != 1
        v = v * bs_p128(d[GEN ** (a + 1)])
    if const(n // 3 != 0):
        v = v * bs_p16384(d[GEN ** (a + 2)])
    return v


@inline
def bs_cuint(d, a: Const, n: Const, nz: Const):
    # A minimal uint64 varint of n bytes at byte a (its tenth byte at most 1), nonzero when nz.
    for i in unroll(0, n - 1):
        assert d[GEN ** (32 + a + i)] == GEN
    assert d[GEN ** (32 + a + n - 1)] == 1
    if const(n // 2 != 0):
        assert d[GEN ** (a + n - 1)] != 1
    if const(n // 10 != 0):
        l9 = d[GEN ** (a + 9)]
        assert log(l9) < 2
    if const(n == 1):
        if const(nz == 1):
            assert d[GEN ** a] != 1
    return 1


@inline
def bs_rkey(tab, d, n: Const):
    # A request key of n bytes as prost reads it (any varint of at most ten bytes, its value at most u32::MAX): its
    # value as a pattern.
    for i in unroll(0, n - 1):
        assert d[GEN ** (32 + i)] == GEN
    assert d[GEN ** (32 + n - 1)] == 1
    if const(n // 6 != 0):
        for i in unroll(5, n):
            assert d[GEN ** i] == 1
    if const(n // 5 != 0):
        l4 = d[GEN ** 4]
        assert log(l4) < 16
    k = 0
    for i in unroll(0, n):
        if const(i // 5 == 0):
            k = k + tab[d[GEN ** i]] * GEN ** (7 * i)
    return k


@inline
def bs_rskip(d, n: Const):
    # A varint passed over as prost does: at most ten bytes, the tenth at most 1.
    for i in unroll(0, n - 1):
        assert d[GEN ** (32 + i)] == GEN
    assert d[GEN ** (32 + n - 1)] == 1
    if const(n // 10 != 0):
        l9 = d[GEN ** 9]
        assert log(l9) < 2
    return 1


@inline
def bs_rlen(d, n: Const):
    # A length as prost reads it (any varint of at most ten bytes): g^v, v under 2^21 (a longer one exceeds what
    # remains of the request in any case).
    for i in unroll(0, n - 1):
        assert d[GEN ** (32 + i)] == GEN
    assert d[GEN ** (32 + n - 1)] == 1
    if const(n // 4 != 0):
        for i in unroll(3, n):
            assert d[GEN ** i] == 1
    v = d[1]
    if const(n // 2 != 0):
        v = v * bs_p128(d[GEN])
    if const(n // 3 != 0):
        v = v * bs_p16384(d[GEN ** 2])
    return v


def bs_coff(tab, src, s, p):
    # The commitment stream after the committed stretch that ends at p, if one is open.
    cp = s[GEN ** C_CPTR]
    con = s[GEN ** C_CON]
    cf = s[GEN ** C_CFROM]
    r = StackBuf(1)
    if con == 1:
        if cf == p:
            r[0] = cp
        else:
            r[0] = bs_absorb(tab, cp, src, cf, p / cf)
    else:
        r[0] = cp
    return r[0]


def bs_ekpre(tab, kb, a: Const):
    # An EK step address's stream after its tag, the key and the certificate's key and length:
    # H(DSM/ek-cert-step/v1 || 0 || 0a 40 || ek_pk || 12 c0 85 03 || ...).
    st0 = kb * GEN ** K_EK0
    if const(a == 1):
        s1 = bs_absorb(tab, st0, kb * GEN ** K_AH, GEN ** 16, GEN ** 64)
    else:
        s1 = bs_absorb(tab, st0, kb * GEN ** (K_AH + 5), GEN ** 16, GEN ** 64)
    s2 = bs_absorb(tab, s1, kb * GEN ** (K_BYTES + 4), GEN ** 16, GEN ** 4)
    return s2


def bs_ekstep(tab, kb, xs, s, a: Const):
    # An EK step's address: its stream after the certificate, then h_n (the receipt's parent tip) and the prior if
    # one was given: ... || 1a 20 || h_n [|| 22 20 || prior].
    pt = HeapBuf(4)
    pt[1] = 0
    pt[GEN] = s[GEN ** (BS_GR + G_PT)]
    pt[GEN ** 2] = s[GEN ** (BS_GR + G_PT + 1)]
    pt[GEN ** 3] = 0
    s1 = bs_absorb(tab, xs, kb * GEN ** K_BYTES, GEN ** 16, GEN ** 2)
    s2 = bs_absorb(tab, s1, pt, GEN ** 16, GEN ** 32)
    if const(a == 1):
        fl = kb[GEN ** (K_AH + 10)]
    else:
        fl = kb[GEN ** (K_AH + 13)]
    r = StackBuf(1)
    if fl == 1:
        s3 = bs_absorb(tab, s2, kb * GEN ** (K_BYTES + 2), GEN ** 16, GEN ** 2)
        if const(a == 1):
            r[0] = bs_absorb(tab, s3, kb * GEN ** (K_AH + 10), GEN ** 16, GEN ** 32)
        else:
            r[0] = bs_absorb(tab, s3, kb * GEN ** (K_AH + 13), GEN ** 16, GEN ** 32)
    else:
        r[0] = s2
    d = bs_final(tab, r[0])
    return d[0], d[1]


def bs_gh(a0, a1, n):
    # The request groups' chain: H(the chain below || the group's number || 0).
    m = StackBuf(4)
    m[0] = a0
    m[1] = a1
    m[2] = n
    m[3] = 0
    iv = StackBuf(2)
    iv[0] = B3_IV0
    iv[1] = B3_IV1
    o = StackBuf(2)
    blake3(m[0:2], m[2:4], iv, BS_MD_GROUP, o)
    return o[0], o[1]


def bs_sibs(tab, src, kb, h0, h1, v, gl):
    # A siblings field at v of length g^len: one 32-byte sibling for each height the set (h0, h1) names, lowest
    # first, none equal to its height's default. Height x is bit 7 - x mod 8 of the set's byte x div 8.
    b0 = StackBuf(128)
    b1 = StackBuf(128)
    hint_decompose_bits(b0, h0, 128)
    hint_decompose_bits(b1, h1, 128)
    hb = HeapBuf(256)
    pv = HeapBuf(257)
    l0 = 0
    l1 = 0
    u0 = 0
    u1 = 0
    for j in unroll(0, 128):
        x0 = b0[j]
        x1 = b1[j]
        assert x0 * x0 == x0
        assert x1 * x1 == x1
        if const(j // 64 == 0):
            l0 = l0 + x0 * GEN ** j
            l1 = l1 + x1 * GEN ** j
        else:
            u0 = u0 + x0 * GEN ** (j - 64)
            u1 = u1 + x1 * GEN ** (j - 64)
    assert l0 + Y_TOWER * u0 == h0
    assert l1 + Y_TOWER * u1 == h1
    pc = 1
    for x in unroll(0, 256):
        if const(x // 128 == 0):
            bx = b0[8 * ((x // 8) % 16) + 7 - x % 8]
        else:
            bx = b1[8 * ((x // 8) % 16) + 7 - x % 8]
        hb[GEN ** x] = bx
        pc = pc * (1 + bx * (GEN + 1))
    # len = 32 * (the heights named), not zero.
    assert gl != 1
    p2 = pc * pc
    p4 = p2 * p2
    p8 = p4 * p4
    p16 = p8 * p8
    assert gl == p16 * p16
    o, jn, em = bs_take(tab, src, v, gl, 1)
    pv[1] = 1 / GEN
    df = kb * GEN ** K_DEF
    for jg in mul_range(1, pc):
        sx = StackBuf(2)
        hint_witness(sx, "bs_sx")
        xg = sx[0]
        c = sx[1]
        assert log(xg) < 256
        up = xg / (pv[jg] * GEN)
        assert log(up) < 256
        pv[jg * GEN] = xg
        assert hb[xg] == 1
        assert c * c == c
        j2 = jg * jg
        x2 = xg * xg
        a0 = o[j2]
        a1 = o[j2 * GEN]
        e0 = df[x2]
        e1 = df[x2 * GEN]
        assert c * (a0 + e0) + (1 + c) * (a1 + e1) != 0
    return 1



def bs_cf(tab, src, kb, s, t, k: Const):
    # A canonical message's field, arm k: its key and length, then its value unless the value is a run or a message.
    lv = CF_LVL[k]
    fb = BS_FR + 6 * lv
    p = s[1]
    end = s[GEN ** fb]
    last = s[GEN ** (fb + 1)]
    cnt = s[GEN ** (fb + 2)]
    h0 = s[GEN ** (fb + 4)]
    h1 = s[GEN ** (fb + 5)]
    con = s[GEN ** C_CON]
    cf = s[GEN ** C_CFROM]
    have = s[GEN ** C_HAVE]
    assert s[GEN] == 1
    assert s[GEN ** C_LVL] == GEN ** lv
    assert s[GEN ** (fb + 3)] == CF_MSG[k]
    d = HeapBuf(64)
    # Fields ascend; a repeated field may repeat; a write's leaf comes first.
    if const(CF_REP[k] == 1):
        lr = GEN ** CF_ORD[k] / last
        assert log(lr) < 65
    else:
        lr = GEN ** (CF_ORD[k] - 1) / last
        assert log(lr) < 64
    if const(CF_MSG[k] == 5):
        if const(CF_ORD[k] == 1):
            assert last == 1
        else:
            lw = last / GEN
            assert log(lw) < 64
    if const(CF_REQ[k] == 1):
        cn = cnt * GEN
    else:
        cn = cnt
    # The commitment's stretches.
    if const(CF_COM[k] == 0):
        cp = bs_coff(tab, src, s, p)
        con2 = 0
        cf2 = 1
    if const(CF_COM[k] == 1):
        cp = s[GEN ** C_CPTR]
        con2 = 1
        cf2 = p + con * (cf + p)
    if const(CF_COM[k] == 2):
        cp = s[GEN ** C_CPTR]
        con2 = con
        cf2 = cf
    o, jn, em = bs_take(tab, src, p, GEN ** 16, 1)
    bs_vbytes(tab, o[1], d, 0)
    assert d[1] == GEN ** CF_K0[k]
    if const(CF_KN[k] == 1):
        assert d[GEN ** 32] == 1
    else:
        assert d[GEN ** 32] == GEN
        assert d[GEN] == GEN ** CF_K1[k]
        assert d[GEN ** 33] == 1
    nm = hint_witness("bs_n")
    xp = s[GEN ** C_XPTR]
    lvl = s[GEN ** C_LVL]
    gl0 = s[GEN ** C_GL]
    gn0 = s[GEN ** C_GN]
    gh0 = s[GEN ** C_GH0]
    gh1 = s[GEN ** C_GH1]
    if const(CF_KIND[k] == 7):
        # A uint64: its varint.
        assert log(nm) < 10
        done = match(log(nm), range(0, 10), lambda j: bs_cuint(d, CF_KN[k], j + 1, CF_P1[k]))
        pn = p * GEN ** CF_KN[k] * nm * GEN
        bs_le(pn, end)
        bs_ctl(t, pn, 1, 1, con2, cf2, lvl, gl0, gn0, gh0, gh1, cp, xp, have)
        bs_frame(t, lv, end, GEN ** CF_ORD[k], cn, CF_MSG[k], h0, h1)
        bs_keep(s, t, fb, fb + 6, 200, 200, 200, 200)
    else:
        assert log(nm) < 3
        gl = match(log(nm), range(0, 3), lambda j: bs_cvar(d, CF_KN[k], j + 1))
        v = p * GEN ** CF_KN[k] * nm * GEN
        pe = v * gl
        bs_le(pe, end)
        if const(CF_KIND[k] == 0):
            # Opaque: a run.
            if const(CF_P1[k] == CF_P2[k]):
                assert gl == GEN ** CF_P1[k]
            else:
                assert gl != 1
                bs_le(gl, GEN ** CF_P2[k])
            bs_ctl(t, v, gl, 1, con2, cf2, lvl, gl0, gn0, gh0, gh1, cp, xp, have)
            bs_frame(t, lv, end, GEN ** CF_ORD[k], cn, CF_MSG[k], h0, h1)
            bs_keep(s, t, fb, fb + 6, 200, 200, 200, 200)
        if const(CF_KIND[k] == 1):
            # A message: its frame, one level down.
            if const(CF_P2[k] == 1):
                assert gl != 1
            if const(CF_P3[k] != 0):
                bs_le(gl, GEN ** CF_P3[k])
            bs_ctl(t, v, 1, 1, con2, cf2, GEN ** (lv + 1), gl0, gn0, gh0, gh1, cp, xp, have)
            bs_frame(t, lv, end, GEN ** CF_ORD[k], cn, CF_MSG[k], h0, h1)
            bs_frame(t, lv + 1, pe, 1, 1, CF_P1[k], 0, 0)
            bs_keep(s, t, fb, fb + 12, 200, 200, 200, 200)
        if const(CF_KIND[k] == 2):
            # A 32-byte value.
            assert gl == GEN ** 32
            ov, vn, ve = bs_take(tab, src, v, GEN ** 32, 1)
            bs_frame(t, lv, end, GEN ** CF_ORD[k], cn, CF_MSG[k], h0, h1)
            if const(CF_P1[k] == 4):
                assert ov[1] == s[GEN ** (BS_GR + G_CM)]
                assert ov[GEN] == s[GEN ** (BS_GR + G_CM + 1)]
                bs_ctl(t, pe, 1, 1, con2, cf2, lvl, gl0, gn0, gh0, gh1, cp, xp, have * GEN)
                bs_keep(s, t, fb, fb + 6, 200, 200, 200, 200)
            else:
                t[GEN ** (BS_GR + VS_OFF[CF_P1[k]])] = ov[1]
                t[GEN ** (BS_GR + VS_OFF[CF_P1[k]] + 1)] = ov[GEN]
                bs_ctl(t, pe, 1, 1, con2, cf2, lvl, gl0, gn0, gh0, gh1, cp, xp, have)
                bs_keep(s, t, fb, fb + 6, BS_GR + VS_OFF[CF_P1[k]], BS_GR + VS_OFF[CF_P1[k]] + 2, 200, 200)
        if const(CF_KIND[k] == 3):
            # An EK key: the one given ahead.
            assert gl == GEN ** 64
            ok, kn2, ke = bs_take(tab, src, v, GEN ** 64, 1)
            for i in unroll(0, 4):
                if const(CF_P1[k] == 1):
                    assert ok[GEN ** i] == kb[GEN ** (K_AH + 1 + i)]
                else:
                    assert ok[GEN ** i] == kb[GEN ** (K_AH + 6 + i)]
            bs_ctl(t, pe, 1, 1, con2, cf2, lvl, gl0, gn0, gh0, gh1, cp, xp, have * GEN)
            bs_frame(t, lv, end, GEN ** CF_ORD[k], cn, CF_MSG[k], h0, h1)
            bs_keep(s, t, fb, fb + 6, 200, 200, 200, 200)
        if const(CF_KIND[k] == 4):
            # A prior EK step address: the one given ahead.
            assert gl == GEN ** 32
            op, pn2, pe2 = bs_take(tab, src, v, GEN ** 32, 1)
            if const(CF_P1[k] == 1):
                assert kb[GEN ** (K_AH + 10)] == 1
                assert op[1] == kb[GEN ** (K_AH + 11)]
                assert op[GEN] == kb[GEN ** (K_AH + 12)]
                t[GEN ** (BS_GR + G_APR)] = 1
                bs_keep(s, t, fb, fb + 6, BS_GR + G_APR, BS_GR + G_APR + 1, 200, 200)
            else:
                assert kb[GEN ** (K_AH + 13)] == 1
                assert op[1] == kb[GEN ** (K_AH + 14)]
                assert op[GEN] == kb[GEN ** (K_AH + 15)]
                t[GEN ** (BS_GR + G_BPR)] = 1
                bs_keep(s, t, fb, fb + 6, BS_GR + G_BPR, BS_GR + G_BPR + 1, 200, 200)
            bs_ctl(t, pe, 1, 1, con2, cf2, lvl, gl0, gn0, gh0, gh1, cp, xp, have)
            bs_frame(t, lv, end, GEN ** CF_ORD[k], cn, CF_MSG[k], h0, h1)
        if const(CF_KIND[k] == 5):
            # A signature or certificate: a run taken in one piece and verified there; a certificate's EK step stream.
            assert gl == GEN ** 49856
            if const(CF_P1[k] == 3):
                x2 = bs_ekpre(tab, kb, 1)
            if const(CF_P1[k] == 5):
                x2 = bs_ekpre(tab, kb, 0)
            if const(CF_P1[k] % 2 == 0):
                x2 = kb * GEN ** K_ZS
            bs_ctl(t, v, gl, GEN ** CF_P1[k], con2, cf2, lvl, gl0, gn0, gh0, gh1, cp, x2, have)
            bs_frame(t, lv, end, GEN ** CF_ORD[k], cn, CF_MSG[k], h0, h1)
            bs_keep(s, t, fb, fb + 6, 200, 200, 200, 200)
        if const(CF_KIND[k] == 6):
            # The relationship leaf: empty.
            assert gl == 1
            bs_ctl(t, pe, 1, 1, con2, cf2, lvl, gl0, gn0, gh0, gh1, cp, xp, have)
            bs_frame(t, lv, end, GEN ** CF_ORD[k], cn, CF_MSG[k], h0, h1)
            bs_keep(s, t, fb, fb + 6, 200, 200, 200, 200)
        if const(CF_KIND[k] == 8):
            # A height set: kept in the frame.
            assert gl == GEN ** 32
            oh, hn, he = bs_take(tab, src, v, GEN ** 32, 1)
            bs_ctl(t, pe, 1, 1, con2, cf2, lvl, gl0, gn0, gh0, gh1, cp, xp, have)
            bs_frame(t, lv, end, GEN ** CF_ORD[k], cn, CF_MSG[k], oh[1], oh[GEN])
            bs_keep(s, t, fb, fb + 6, 200, 200, 200, 200)
        if const(CF_KIND[k] == 9):
            # Siblings, for the frame's height set.
            done = bs_sibs(tab, src, kb, h0, h1, v, gl)
            bs_ctl(t, pe, 1, 1, con2, cf2, lvl, gl0, gn0, gh0, gh1, cp, xp, have)
            bs_frame(t, lv, end, GEN ** CF_ORD[k], cn, CF_MSG[k], h0, h1)
            bs_keep(s, t, fb, fb + 6, 200, 200, 200, 200)
    return 1


def bs_end(tab, src, kb, s, t, e: Const):
    # The end of the message on top, END_MSG[e]: its required fields read, and what its end decides.
    lv = END_LVL[e]
    fb = BS_FR + 6 * lv
    p = s[1]
    assert s[GEN] == 1
    assert s[GEN ** C_LVL] == GEN ** lv
    assert s[GEN ** (fb + 3)] == END_MSG[e]
    assert s[GEN ** fb] == p
    assert s[GEN ** (fb + 2)] == GEN ** END_NREQ[e]
    last = s[GEN ** (fb + 1)]
    con = s[GEN ** C_CON]
    cf = s[GEN ** C_CFROM]
    have = s[GEN ** C_HAVE]
    xp = s[GEN ** C_XPTR]
    gl0 = s[GEN ** C_GL]
    gn0 = s[GEN ** C_GN]
    gh0 = s[GEN ** C_GH0]
    gh1 = s[GEN ** C_GH1]
    if const(END_MSG[e] == 1):
        # The request: at its top level, its signature and operation taken.
        assert gl0 == 1
        assert s[GEN ** (BS_GR + G_T5)] == 1
        assert s[GEN ** (BS_GR + G_T11)] == 1
    if const(END_MSG[e] == 5):
        # A write without siblings: its height set names no height.
        if last != GEN ** 5:
            assert s[GEN ** (fb + 4)] == 0
            assert s[GEN ** (fb + 5)] == 0
    if const(END_MSG[e] == 8):
        if last != GEN ** 2:
            assert s[GEN ** (fb + 4)] == 0
            assert s[GEN ** (fb + 5)] == 0
    bs_frame(t, lv, 0, 0, 0, 0, 0, 0)
    if const(END_MSG[e] == 2):
        # The receipt: its commitment.
        cp = bs_coff(tab, src, s, p)
        c = bs_final(tab, cp)
        t[GEN ** (BS_GR + G_CM)] = c[0]
        t[GEN ** (BS_GR + G_CM + 1)] = c[1]
        bs_ctl(t, p, 1, 1, 0, 1, GEN ** (lv - 1), gl0, gn0, gh0, gh1, cp, xp, have)
        bs_keep(s, t, fb, fb + 6, BS_GR + G_CM, BS_GR + G_CM + 2, 200, 200)
    else:
        bs_ctl(t, p, 1, 1, con, cf, GEN ** (lv - 1), gl0, gn0, gh0, gh1, s[GEN ** C_CPTR], xp, have)
        bs_keep(s, t, fb, fb + 6, 200, 200, 200, 200)
    return 1


def bs_sig(tab, src, kb, x, k: Const, m: Const):
    # The SPX256f signature at x (49,856 bytes, 3,116 cells) verified in place: its bytes realigned once from the
    # very cells the address's stream hashes, into the cells the check writes the signature it verifies to, under the
    # key at kb cell k over the message at kb cell m.
    stab = sx_tables()
    o = bs_take_sig(tab, src, x)
    sx_verify(stab, kb[GEN ** k], kb[GEN ** (k + 1)], kb[GEN ** (k + 2)], kb[GEN ** (k + 3)], kb[GEN ** m], kb[GEN ** (m + 1)], o / GEN)
    return


def bs_sigc(kb, o, k: Const, m: Const):
    # A certificate's signature verified in the cells `o` take2 realigned it to, under the key at kb cell k over the
    # message at kb cell m.
    stab = sx_tables()
    sx_verify(stab, kb[GEN ** k], kb[GEN ** (k + 1)], kb[GEN ** (k + 2)], kb[GEN ** (k + 3)], kb[GEN ** m], kb[GEN ** (m + 1)], o / GEN)
    return


def bs_rqsig(tab, src, kb, sg, op):
    # SIG A at sg verified in place under the payer's AK over the whole operation at op (213 bytes, 14 cells, the last
    # cut after its 5 bytes): X = R || PK.seed || PK.root || operation, five blocks, its last 53 bytes long.
    stab = sx_tables()
    o = bs_take_sig(tab, src, sg)
    m, mn, me = bs_take(tab, src, op, GEN ** 213, 1)
    xc = HeapBuf(20)
    for i in unroll(0, 13):
        xc[GEN ** (6 + i)] = m[GEN ** i]
    lp = bs_bytes(tab, m[GEN ** 13])
    xc[GEN ** 19] = bs_prefix(lp, 5)
    sx_verify_x(stab, kb[GEN ** K_SG], kb[GEN ** (K_SG + 1)], kb[GEN ** (K_SG + 2)], kb[GEN ** (K_SG + 3)], xc, o / GEN, 5, 53)
    return


def bs_runend(tab, src, kb, s, t, n1, x, p, so, kd: Const):
    # A run's last piece, [x, p): what its stream read, and a signature verified in its bytes (a signature,
    # certificate or the operation is taken in one piece, so x is where it begins).
    zs = kb * GEN ** K_ZS
    have = s[GEN ** C_HAVE]
    if const(kd == 0):
        bs_ctl(t, p, 1, 1, s[GEN ** C_CON], s[GEN ** C_CFROM], s[GEN ** C_LVL], s[GEN ** C_GL], s[GEN ** C_GN], s[GEN ** C_GH0], s[GEN ** C_GH1], s[GEN ** C_CPTR], n1, have)
        bs_keep(s, t, 200, 200, 200, 200, 200, 200)
    else:
        bs_ctl(t, p, 1, 1, s[GEN ** C_CON], s[GEN ** C_CFROM], s[GEN ** C_LVL], s[GEN ** C_GL], s[GEN ** C_GN], s[GEN ** C_GH0], s[GEN ** C_GH1], s[GEN ** C_CPTR], zs, have * GEN)
        if const(kd == 6):
            # The operation: its cleared digest; SIG A checked here if its signature came first.
            b = bs_final(tab, n1)
            t[GEN ** (BS_GR + G_OP)] = b[0]
            t[GEN ** (BS_GR + G_OP + 1)] = b[1]
            t[GEN ** (BS_GR + G_RS + 1)] = x
            sg = s[GEN ** (BS_GR + G_RS)]
            if sg != 0:
                bs_rqsig(tab, src, kb, sg, x)
            bs_keep(s, t, BS_GR + G_OP, BS_GR + G_OP + 2, BS_GR + G_RS + 1, BS_GR + G_RS + 2, 200, 200)
        if const(kd == 1):
            # SIG A: checked here if the operation came first.
            t[GEN ** (BS_GR + G_RS)] = x
            op = s[GEN ** (BS_GR + G_RS + 1)]
            if op != 0:
                bs_rqsig(tab, src, kb, x, op)
            bs_keep(s, t, BS_GR + G_RS, BS_GR + G_RS + 1, 200, 200, 200, 200)
        if const(kd == 3):
            # Cert A, under A's predecessor over its message; A's new EK step's address.
            bs_sigc(kb, so, K_SG + 4, K_SG + 12)
            b0, b1 = bs_ekstep(tab, kb, n1, s, 1)
            t[GEN ** (BS_GR + G_CA + 2)] = b0
            t[GEN ** (BS_GR + G_CA + 3)] = b1
            bs_keep(s, t, BS_GR + G_CA + 2, BS_GR + G_CA + 4, 200, 200, 200, 200)
        if const(kd == 5):
            bs_sigc(kb, so, K_SG + 8, K_SG + 16)
            b0, b1 = bs_ekstep(tab, kb, n1, s, 0)
            t[GEN ** (BS_GR + G_CB + 2)] = b0
            t[GEN ** (BS_GR + G_CB + 3)] = b1
            bs_keep(s, t, BS_GR + G_CB + 2, BS_GR + G_CB + 4, 200, 200, 200, 200)
        if const(kd == 2):
            # SIG a, under A's new key over its message.
            bs_sig(tab, src, kb, x, K_AH + 1, K_SG + 14)
            bs_keep(s, t, 200, 200, 200, 200, 200, 200)
        if const(kd == 4):
            bs_sig(tab, src, kb, x, K_AH + 6, K_SG + 18)
            bs_keep(s, t, 200, 200, 200, 200, 200, 200)
    return 1


def bs_runarm(tab, src, kb, s, t, kd: Const):
    # A piece of a run of code kd: its bytes to the run's stream. A signature, certificate or the operation is one
    # piece, the whole run.
    p = s[1]
    run = s[GEN]
    assert s[GEN ** C_KIND] == GEN ** kd
    tk = hint_witness("bs_take")
    assert tk != 1
    bs_le(tk, run)
    pn = p * tk
    rn = run / tk
    xp = s[GEN ** C_XPTR]
    ns = StackBuf(1)
    so = StackBuf(1)
    if const(kd % 2 == 0):
        so[0] = 0
    if const(kd == 1):
        so[0] = 0
    if const(kd != 0):
        assert rn == 1
    if const(kd == 0):
        ns[0] = xp
    if const(kd == 1):
        ns[0] = xp
    if const(kd == 2):
        ns[0] = xp
    if const(kd == 4):
        ns[0] = xp
    if const(kd % 2 == 1):
        if const(kd != 1):
            # A certificate: 49,856 bytes, one piece, its EK step's stream 10 bytes past a cell (mod 16). One split
            # of its cells gives the cells the SPX256f check takes and the cells its stream takes.
            assert tk == GEN ** 49856
            r = xp[GEN ** 4]
            dr = StackBuf(1)
            hint_decompose_digits_exponent(dr, r, 7, 1, 4, 0)
            assert dr[0] == GEN ** 10
            o, o2 = bs_take2(tab, src, p)
            so[0] = o
            ns[0] = bs_feed(tab, xp, o2, GEN ** 3117, GEN ** 9, tk, GEN ** 10)
    if const(kd == 6):
        ns[0] = bs_absorb(tab, xp, src, p, tk)
    if rn == 1:
        done = bs_runend(tab, src, kb, s, t, ns[0], p, pn, so[0], kd)
    else:
        bs_ctl(t, pn, rn, s[GEN ** C_KIND], s[GEN ** C_CON], s[GEN ** C_CFROM], s[GEN ** C_LVL], s[GEN ** C_GL], s[GEN ** C_GN], s[GEN ** C_GH0], s[GEN ** C_GH1], s[GEN ** C_CPTR], ns[0], s[GEN ** C_HAVE])
        bs_keep(s, t, 200, 200, 200, 200, 200, 200)
    return 1



def bs_req(tab, src, kb, s, t, r: Const):
    # A transfer request field as prost reads it, arm r (RQ_*), or a group's end.
    p = s[1]
    assert s[GEN] == 1
    assert s[GEN ** C_LVL] == GEN
    assert s[GEN ** (BS_FR + 9)] == 1
    end = s[GEN ** (BS_FR + 6)]
    gl = s[GEN ** C_GL]
    gn = s[GEN ** C_GN]
    gh0 = s[GEN ** C_GH0]
    gh1 = s[GEN ** C_GH1]
    t5 = s[GEN ** (BS_GR + G_T5)]
    t11 = s[GEN ** (BS_GR + G_T11)]
    con = s[GEN ** C_CON]
    cf = s[GEN ** C_CFROM]
    cp = s[GEN ** C_CPTR]
    xp = s[GEN ** C_XPTR]
    have = s[GEN ** C_HAVE]
    d = HeapBuf(64)
    if const(RQ_TOP[r] == 1):
        assert gl == 1
    else:
        gm = gl / GEN
        if const(RQ_ACT[r] == 4):
            assert log(gm) < 100
        else:
            # Inside a group a field is skipped at prost's depth 100 - level, which must stay above zero.
            assert log(gm) < 99
    if const(RQ_TK[r] == 1):
        assert t5 == 0
    if const(RQ_TK[r] == 2):
        assert t11 == 0
    o, jn, em = bs_take(tab, src, p, GEN ** 32, 1)
    bs_vbytes(tab, o[1], d, 0)
    bs_vbytes(tab, o[GEN], d, 16)
    # The key: n1 bytes, its value at most u32::MAX; its wire type its low three bits, its number the rest.
    n1 = hint_witness("bs_n")
    assert log(n1) < 10
    kp = match(log(n1), range(0, 10), lambda j: bs_rkey(tab, d, j + 1))
    l0 = d[1]
    dw = StackBuf(1)
    hint_decompose_digits_exponent(dw, l0, 7, 1, 3, 0)
    dh = StackBuf(1)
    hint_decompose_digits_exponent(dh, l0, 7, 1, 4, 3)
    wg = dw[0]
    hg = dh[0]
    assert log(wg) < 8
    assert log(hg) < 16
    assert wg * bs_p8(hg) == l0
    nk = kp + tab[wg]
    assert nk != 0
    if const(RQ_FIX[r] == 1):
        assert kp == RQ_KEY[r]
    else:
        assert wg == GEN ** RQ_WIRE[r]
        if const(RQ_TOP[r] == 1):
            assert nk * (nk + 40) * (nk + 88) * (nk + 104) * (nk + 112) * (nk + 120) != 0
    pk = p * n1 * GEN
    e2 = d * n1 * GEN
    if const(RQ_ACT[r] == 0):
        n2 = hint_witness("bs_n")
        assert log(n2) < 10
        done = match(log(n2), range(0, 10), lambda j: bs_rskip(e2, j + 1))
        pn = pk * n2 * GEN
        bs_le(pn, end)
        bs_ctl(t, pn, 1, 1, con, cf, GEN, gl, gn, gh0, gh1, cp, xp, have)
        bs_keep(s, t, 200, 200, 200, 200, 200, 200)
    if const(RQ_ACT[r] == 1):
        if const(RQ_WIRE[r] == 1):
            bs_le(pk * GEN ** 8, end)
            bs_ctl(t, pk, GEN ** 8, 1, con, cf, GEN, gl, gn, gh0, gh1, cp, xp, have)
        else:
            bs_le(pk * GEN ** 4, end)
            bs_ctl(t, pk, GEN ** 4, 1, con, cf, GEN, gl, gn, gh0, gh1, cp, xp, have)
        bs_keep(s, t, 200, 200, 200, 200, 200, 200)
    if const(RQ_ACT[r] == 3):
        # A group begun: the number below joins the chain.
        c0, c1 = bs_gh(gh0, gh1, gn)
        bs_ctl(t, pk, 1, 1, con, cf, GEN, gl * GEN, nk / GEN ** 3, c0, c1, cp, xp, have)
        bs_keep(s, t, 200, 200, 200, 200, 200, 200)
    if const(RQ_ACT[r] == 4):
        # A group's end: its number's, the chain below given back.
        assert wg == GEN ** 4
        assert nk == gn * GEN ** 3
        pg = StackBuf(3)
        hint_witness(pg, "bs_gpop")
        c0, c1 = bs_gh(pg[1], pg[2], pg[0])
        assert c0 == gh0
        assert c1 == gh1
        bs_ctl(t, pk, 1, 1, con, cf, GEN, gm, pg[0], pg[1], pg[2], cp, xp, have)
        bs_keep(s, t, 200, 200, 200, 200, 200, 200)
    if const(RQ_LEN[r] == 1):
        # A length-prefixed run: passed over (2), or the signature (5) or operation (6) prost keeps.
        n2 = hint_witness("bs_n")
        assert log(n2) < 10
        ln = match(log(n2), range(0, 10), lambda j: bs_rlen(e2, j + 1))
        pv = pk * n2 * GEN
        bs_le(pv * ln, end)
        if const(RQ_ACT[r] == 2):
            bs_ctl(t, pv, ln, 1, con, cf, GEN, gl, gn, gh0, gh1, cp, xp, have)
            bs_keep(s, t, 200, 200, 200, 200, 200, 200)
        if const(RQ_ACT[r] == 5):
            assert ln == GEN ** 49856
            bs_ctl(t, pv, ln, GEN, con, cf, GEN, gl, gn, gh0, gh1, cp, xp, have)
            t[GEN ** (BS_GR + G_T5)] = 1
            bs_keep(s, t, BS_GR + G_T5, BS_GR + G_T5 + 1, 200, 200, 200, 200)
        if const(RQ_ACT[r] == 6):
            assert ln == GEN ** 213
            bs_ctl(t, pv, ln, GEN ** 6, con, cf, GEN, gl, gn, gh0, gh1, cp, kb * GEN ** K_OPT0, have)
            t[GEN ** (BS_GR + G_T11)] = 1
            bs_keep(s, t, BS_GR + G_T11, BS_GR + G_T11 + 1, 200, 200, 200, 200)
    return 1


def bs_steps(tab, src, kb, sts, n):
    # n steps from the state at sts, each writing the next BS_STW cells on.
    for ig in mul_range(1, n):
        i2 = ig * ig
        i4 = i2 * i2
        i8 = i4 * i4
        i16 = i8 * i8
        i32 = i16 * i16
        i64 = i32 * i32
        s = sts * i64 * i64
        t = s * GEN ** BS_STW
        op = hint_witness("bs_op")
        assert log(op) < BS_NARMS
        done = match(log(op), range(0, BS_A_END), lambda k: bs_cf(tab, src, kb, s, t, k), range(BS_A_END, BS_A_RUN), lambda k: bs_end(tab, src, kb, s, t, k - BS_A_END), range(BS_A_RUN, BS_A_REQ), lambda k: bs_runarm(tab, src, kb, s, t, k - BS_A_RUN), range(BS_A_REQ, BS_NARMS), lambda k: bs_req(tab, src, kb, s, t, k - BS_A_REQ))
    return 1



def bs_hash(tab, kb, buf, n):
    # BLAKE3 of the n cells (g^(16 n) bytes) at buf[1..], buf[0] a zero cell: two cells.
    st = bs_absorb(tab, kb * GEN ** K_OP0, buf, GEN ** 16, n)
    d = bs_final(tab, st)
    return d[0], d[1]


def bs_digest(tab, kb, s, ad):
    # The state's digest (BS_DW cells): s's cells, its two streams after them, the address's stream ad, the values
    # given ahead.
    b = HeapBuf(BS_DW + 2)
    b[1] = 0
    for i in unroll(0, BS_USED):
        if const(i == C_CPTR):
            b[GEN ** (1 + i)] = 0
        elif const(i == C_SPTR):
            b[GEN ** (1 + i)] = 0
        elif const(i == C_XPTR):
            b[GEN ** (1 + i)] = 0
        else:
            b[GEN ** (1 + i)] = s[GEN ** i]
    cp = s[GEN ** C_CPTR]
    xp = s[GEN ** C_XPTR]
    for i in unroll(0, BS_SW):
        b[GEN ** (1 + BS_USED + i)] = cp[GEN ** i]
        b[GEN ** (1 + BS_USED + BS_SW + i)] = xp[GEN ** i]
        b[GEN ** (1 + BS_USED + 2 * BS_SW + i)] = ad[GEN ** i]
    for i in unroll(0, 4):
        b[GEN ** (1 + BS_USED + 3 * BS_SW + i)] = kb[GEN ** (K_AH + 1 + i)]
        b[GEN ** (1 + BS_USED + 3 * BS_SW + 4 + i)] = kb[GEN ** (K_AH + 6 + i)]
    for i in unroll(0, 6):
        b[GEN ** (1 + BS_USED + 3 * BS_SW + 8 + i)] = kb[GEN ** (K_AH + 10 + i)]
    for i in unroll(0, 20):
        b[GEN ** (1 + BS_USED + 3 * BS_SW + 14 + i)] = kb[GEN ** (K_SG + i)]
    b[GEN ** (BS_DW + 1)] = 0
    d0, d1 = bs_hash(tab, kb, b, GEN ** (16 * BS_DW))
    return d0, d1


def bs_start(kb, s, len):
    # The state before the bundle's first byte (M byte 32), the bundle len bytes long (g^len).
    for i in unroll(0, BS_USED):
        if const(i == C_P):
            s[GEN ** i] = GEN ** 32
        elif const(i == C_RUN):
            s[GEN ** i] = 1
        elif const(i == C_KIND):
            s[GEN ** i] = 1
        elif const(i == C_CFROM):
            s[GEN ** i] = 1
        elif const(i == C_LVL):
            s[GEN ** i] = 1
        elif const(i == C_GL):
            s[GEN ** i] = 1
        elif const(i == C_CPTR):
            s[GEN ** i] = kb * GEN ** K_COM0
        elif const(i == C_SPTR):
            s[GEN ** i] = 0
        elif const(i == C_XPTR):
            s[GEN ** i] = kb * GEN ** K_ZS
        elif const(i == C_HAVE):
            s[GEN ** i] = 1
        elif const(i == BS_FR):
            s[GEN ** i] = GEN ** 32 * len
        elif const(i == BS_FR + 1):
            s[GEN ** i] = 1
        elif const(i == BS_FR + 2):
            s[GEN ** i] = 1
        else:
            s[GEN ** i] = 0
    return


def bs_fact(tab, kb, s, ad):
    # The bundle read to its end: Core's decode holds, and the acceptance fact (credit_facts::AcceptanceFact::digest).
    b = HeapBuf(60)
    assert s[GEN ** C_RUN] == 1
    assert s[GEN ** C_LVL] == 1
    assert s[1] == s[GEN ** BS_FR]
    assert s[GEN ** (BS_FR + 2)] == GEN ** 3
    assert s[GEN ** C_HAVE] == GEN ** 9
    af = kb[GEN ** (K_AH + 10)]
    bf = kb[GEN ** (K_AH + 13)]
    assert s[GEN ** (BS_GR + G_APR)] == af
    assert s[GEN ** (BS_GR + G_BPR)] == bf
    a = bs_final(tab, ad)
    b[1] = 0
    b[GEN] = BS_FACT0
    b[GEN ** 2] = BS_FACT1
    b[GEN ** 3] = a[0]
    b[GEN ** 4] = a[1]
    # cleared, devid A, devid B, child tip, parent tip, commitment
    b[GEN ** 5] = s[GEN ** (BS_GR + G_OP)]
    b[GEN ** 6] = s[GEN ** (BS_GR + G_OP + 1)]
    b[GEN ** 7] = s[GEN ** (BS_GR + G_DEVA)]
    b[GEN ** 8] = s[GEN ** (BS_GR + G_DEVA + 1)]
    b[GEN ** 9] = s[GEN ** (BS_GR + G_DEVB)]
    b[GEN ** 10] = s[GEN ** (BS_GR + G_DEVB + 1)]
    b[GEN ** 11] = s[GEN ** (BS_GR + G_CT)]
    b[GEN ** 12] = s[GEN ** (BS_GR + G_CT + 1)]
    b[GEN ** 13] = s[GEN ** (BS_GR + G_PT)]
    b[GEN ** 14] = s[GEN ** (BS_GR + G_PT + 1)]
    b[GEN ** 15] = s[GEN ** (BS_GR + G_CM)]
    b[GEN ** 16] = s[GEN ** (BS_GR + G_CM + 1)]
    # the new keys; the keys and messages each signature verified under
    for i in unroll(0, 4):
        b[GEN ** (17 + i)] = kb[GEN ** (K_AH + 1 + i)]
        b[GEN ** (21 + i)] = kb[GEN ** (K_AH + 6 + i)]
    for i in unroll(0, 20):
        b[GEN ** (25 + i)] = kb[GEN ** (K_SG + i)]
    # B's parent, B's child
    b[GEN ** 45] = s[GEN ** (BS_GR + G_BP)]
    b[GEN ** 46] = s[GEN ** (BS_GR + G_BP + 1)]
    b[GEN ** 47] = s[GEN ** (BS_GR + G_BC)]
    b[GEN ** 48] = s[GEN ** (BS_GR + G_BC + 1)]
    # the flags (byte 0 A's prior, byte 1 B's), the priors (zero when absent), the new EK steps' addresses
    b[GEN ** 49] = af + bf * GEN ** 8
    b[GEN ** 50] = 0
    b[GEN ** 51] = kb[GEN ** (K_AH + 11)]
    b[GEN ** 52] = kb[GEN ** (K_AH + 12)]
    b[GEN ** 53] = kb[GEN ** (K_AH + 14)]
    b[GEN ** 54] = kb[GEN ** (K_AH + 15)]
    b[GEN ** 55] = s[GEN ** (BS_GR + G_CA + 2)]
    b[GEN ** 56] = s[GEN ** (BS_GR + G_CA + 3)]
    b[GEN ** 57] = s[GEN ** (BS_GR + G_CB + 2)]
    b[GEN ** 58] = s[GEN ** (BS_GR + G_CB + 3)]
    b[GEN ** 59] = 0
    f0, f1 = bs_hash(tab, kb, b, GEN ** 928)
    return f0, f1


def bs_segment():
    # One segment proof's work: the decode from the state the previous segment's digest names (or the bundle's start)
    # over M's bytes [p, x1), the address's stream taking them. Answers whether it is the first, whether the last,
    # the digest it starts from, and the digest it ends at or, the last, the acceptance fact.
    fi = hint_witness("bs_first")
    la = hint_witness("bs_last")
    x1 = hint_witness("bs_x1")
    c0 = hint_witness("bs_c0")
    nch = hint_witness("bs_nch")
    n = hint_witness("bs_steps")
    assert fi * fi == fi
    assert la * la == la
    assert log(nch) < 4096
    assert log(n) < 65536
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
    sts = HeapBuf(n64 * n64 * GEN ** BS_STW)
    fs = HeapBuf(BS_USED)
    raw = HeapBuf(BS_USED)
    s0c = HeapBuf(BS_SW)
    s2c = HeapBuf(BS_SW)
    s3c = HeapBuf(BS_SW)
    io = StackBuf(2)
    oo = StackBuf(2)
    tab = bs_tables5()
    kb = bs_consts(tab)
    for cg in mul_range(1, nch):
        g2 = cg * cg
        g4 = g2 * g2
        g8 = g4 * g4
        g16 = g8 * g8
        hint_witness(buf[g16 : g16 + 16], "bs_src")
    src = buf / c0
    if fi == 1:
        ln = hint_witness("bs_len")
        assert log(ln) < 1048576
        bs_start(kb, sts, ln)
        io[0] = kb * GEN ** K_ADDR0
    else:
        hint_witness(raw[0:BS_USED], "bs_s0")
        hint_witness(s0c[0:BS_SW], "bs_c0s")
        hint_witness(s2c[0:BS_SW], "bs_c2s")
        hint_witness(s3c[0:BS_SW], "bs_ads")
        for i in unroll(0, BS_USED):
            if const(i == C_CPTR):
                sts[GEN ** i] = s0c
            elif const(i == C_SPTR):
                sts[GEN ** i] = 0
            elif const(i == C_XPTR):
                sts[GEN ** i] = s2c
            else:
                sts[GEN ** i] = raw[GEN ** i]
        io[0] = s3c
    ad0 = io[0]
    i0, i1 = bs_digest(tab, kb, sts, ad0)
    # The segment's bytes: from where the state stands to x1, the address taking them; the decode's steps to x1.
    p0 = sts[1]
    assert x1 != p0
    le = bs_le(p0, x1)
    ad1 = bs_absorb(tab, ad0, src, p0, x1 / p0)
    done = bs_steps(tab, src, kb, sts, n)
    f = sts * n64 * n64
    assert f[1] == x1
    # A committed stretch open at the end is taken up to it, and goes on from there.
    cp = bs_coff(tab, src, f, x1)
    for i in unroll(0, BS_USED):
        if const(i == C_CPTR):
            fs[GEN ** i] = cp
        elif const(i == C_CFROM):
            con = f[GEN ** C_CON]
            fs[GEN ** i] = 1 + con * (x1 + 1)
        else:
            fs[GEN ** i] = f[GEN ** i]
    # A segment never ends between the request's kept signature and operation: SIG A's check read both here.
    rsg = fs[GEN ** (BS_GR + G_RS)]
    rop = fs[GEN ** (BS_GR + G_RS + 1)]
    if rsg == 0:
        assert rop == 0
    else:
        assert rop != 0
    if la == 1:
        a0, a1 = bs_fact(tab, kb, fs, ad1)
        oo[0] = a0
        oo[1] = a1
    else:
        o0, o1 = bs_digest(tab, kb, fs, ad1)
        oo[0] = o0
        oo[1] = o1
    return fi, la, i0, i1, oo[0], oo[1]


# ================================================================== main
