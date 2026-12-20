# Research build: the SoFi cell reader (mark 42), Core's Final reading of one cell a SoFi position reads through
# rely_on_final (route_chain::evaluate over the seats' reads), as crates/vault_step/src/sofi_cell_program.rs's
# `reading` states it, read in segments over M (`read_bytes`). Built from the exercise reader's stream functions
# (ss_run, ss_final, as_take, as_at) and the fact opening's tree functions (fo_level, fo_split, fo_limbs, fo_hash,
# fo_put32, fo_bits128), with this file's constants and functions after them.
#
# M (cell 0 zero, the read from byte 16):
#   head      nsl (1 byte, 1..128), the namespace, the key (32), the seed (32), the four draws' counters (one byte
#             each, i = 4, 3, 2, 1), L (u32 big-endian, 1..MAX_VALUE_LEN), B (u16, the leader's entries before its
#             copy), the pinned set's body as its id hashes it (class, schema, count, then each member's u32 length,
#             id and incarnation)
#   value     the L bytes of the value holding the cell
#   before xB each entry the leader holds before its copy, in arrival order: its proof's class (1 byte), its length n
#             (u32), its n bytes
#   leader    the leader's id; the count (u16) and digests of the leader's entries after its copy; three openings
#             (its own ByteCommit's, then each later seat's view of the leader's)
#   later x2  the route position (1 byte), the seat's id, the leader's id, the namespace; the count and digests of
#             the seat's entries before its copy, the count and digests after it; its ByteCommit's opening
#   opening   the index (u32), the ByteCommit's cycle (u64), root, bytes used (u64), parent digest, a flag, and when
#             the flag is 1 the member's previous ByteCommit's cycle, root, bytes used and parent digest
# The draws: each at the counter M gives (below 256), every word at a lower counter refused (for bounds 5 and 3 the
# only refused word is 0; for bounds 4 and 2 none is, so the counter is 0). The set's id is the hash of the body M
# gives, which the ladder holds to the carry's pinned set: a body that is not the pinned set's is another id. Each
# member id is below 128 bytes and its digest is kept, so a seat's id M repeats is the member's. The value is hashed
# twice as Core hashes it: as the cell's entry id, entry_digest(value), and inside every copy, entry_digest(route
# entry), the copies sharing their bytes up to the value's end and hashed once there.
#
# The leader's entries before its copy (the before-entry arm). Each is given in full and hashed once, into its entry
# digest (a stream of its own, segmented like the value), and the leader's running hash is folded over the digests,
# so the leader's record is at index B + 1 with the running hash after them. The one form a position-0 copy of this
# cell at its leader takes (sofi_cell_program::leader_copy_value) is head || [0x1a varint(l) v] || tail, head =
# 0a varint(nsl) namespace 12 20 key (H bytes), tail = 22 varint(l0) the leader's id (T bytes), l in 1..MAX_VALUE_LEN
# (or no value field at all, l = 0). Each entry carries the class of its proof:
#   0  too short: n < H + T
#   1  the prefix stream state differs: the entry digest's stream after the entry's first H bytes has another digest
#      than after head's (n >= H + T)
#   2  the tail differs: BLAKE3 of the entry's last T bytes is not BLAKE3 of tail (n >= H + T)
#   3  body[0] != 0x1a, body[0] the entry's byte H (n > H + T)
#   4  no canonical varint of 1..3 bytes fits: for each m, either l = n - H - T - 1 - m is below 1 or above
#      MAX_VALUE_LEN, or the canonical varint of l is not the m bytes after body[0] (in length, or in its bytes)
#   5  a copy: the prefix and the tail are head's and tail's (their digests equal), body[0] = 0x1a, the m bytes after
#      it the canonical varint of l = n - H - T - 1 - m, l in 1..MAX_VALUE_LEN; v's entry digest (a second stream, over
#      v's bytes alone) is not the value's id, and is owed refused
#   6  a copy with no value field: n = H + T, the prefix and the tail are head's and tail's; entry_digest of no bytes
#      is not the value's id, and is owed refused
# Refusals owed: o_0 = 32 zero bytes, o_(k+1) = H(DSM/economic-proof/sofi-cell/refused-owed/v2 || 0 || o_k || id_k ||
# head_k), over the refused copies in arrival order, head_k the copy's value's leading bytes (at most two) as 16
# bytes: the bytes, zero past them, their count at byte 2, zeros. The value's bytes are read here once, for its id and
# its head; the ladder's refusal ingest checks each head is one the cell kind's recognizer refuses.
#
# F_cell: H(KFACT, the set's id, H(namespace), key, seed, entry_digest(value), refusals owed): the cell is Final at
# those.
# ======================================================================== sofi cell: constants
CE_P = 0
CE_AT = 1
CE_END = 2
CE_IF = 3
CE_ID = 4
CE_CD = 5
CE_NS = 6
CE_KEY = 8
CE_SEED = 10
CE_SET = 12
CE_LK = 14
CE_H0 = 16
CE_VID = 18
CE_LRH = 20
CE_NSL = 22
CE_PERM = 23
CE_MD = 28
CE_ML = 38
CE_LP = 43
# The before-entry arm's cells: the digest of the entry stream after head, the digest of tail, g^H; the entry
# stream (a pointer, hashed as its cells); the leader's running hash after the entries read; the refusals owed;
# g^(entries left), g^(entries read); in an entry: g^(its end), g^(where its tail starts), g^class, and 1 when the
# value-id stream takes no bytes (0 for a copy); 1, 1, 1, 1 between entries.
CE_HF = 44
CE_TD = 46
CE_HL = 48
CE_EX = 49
CE_RH = 50
CE_OW = 52
CE_BL = 54
CE_BD = 55
CE_EE = 56
CE_EV = 57
CE_EC = 58
CE_NI = 59
# A copy's value's head cell (its first bytes, at most two, and their count), read at the entry's start where the value
# begins: the value-id stream's start (CE_IF) moves to each segment's start, so the head is never read there.
CE_HD = 60
CE_STW = 61
# What the next step reads (g^code).
CT_HEAD = 0
CT_VAL = 1
CT_BEF = 2
CT_LEAD = 3
CT_LATER = 4
CT_LATER2 = 5
CT_DONE = 6
CE_M_OFF = 16
CE_MAXV = 1114112
# The constants block: a plain BLAKE3's stream, then the streams after the tags of the entry digest, the running
# hash's start, the leaf key, the ByteCommit, the storage set and the refusals owed, each after its zero byte; zero
# cells.
XC_E0 = 0
XC_EN = 48
XC_RI = 96
XC_LKS = 144
XC_CM = 192
XC_SET = 240
XC_OW = 288
XC_Z = 336
CE_KB = 344
CE_DW = 2 + CE_STW + 3 * SS_SW
CE_EN0 = CE_EN0_PLACEHOLDER
CE_RI0 = CE_RI0_PLACEHOLDER
CE_LKS0 = CE_LKS0_PLACEHOLDER
CE_CM0 = CE_CM0_PLACEHOLDER
CE_SET0 = CE_SET0_PLACEHOLDER
CE_OW0 = CE_OW0_PLACEHOLDER
CE_TAG_FY = CE_TAG_FY_PLACEHOLDER
CE_STATE0 = CE_STATE0_PLACEHOLDER
CE_STATE1 = CE_STATE1_PLACEHOLDER
CE_START0 = CE_START0_PLACEHOLDER
CE_START1 = CE_START1_PLACEHOLDER
# The fact's key: H(DSM/economic-proof/sofi-cell/v1 || 0).
CE_KFACT0 = CE_KFACT0_PLACEHOLDER
CE_KFACT1 = CE_KFACT1_PLACEHOLDER
# ======================================================================== sofi cell: functions


def ce_consts():
    kb = HeapBuf(CE_KB)
    for i in unroll(0, SS_SW):
        kb[GEN ** (XC_E0 + i)] = SS_E0[i]
        kb[GEN ** (XC_EN + i)] = CE_EN0[i]
        kb[GEN ** (XC_RI + i)] = CE_RI0[i]
        kb[GEN ** (XC_LKS + i)] = CE_LKS0[i]
        kb[GEN ** (XC_CM + i)] = CE_CM0[i]
        kb[GEN ** (XC_SET + i)] = CE_SET0[i]
        kb[GEN ** (XC_OW + i)] = CE_OW0[i]
    for i in unroll(0, 8):
        kb[GEN ** (XC_Z + i)] = 0
    return kb


def ce_runc(st, c, gn):
    # The stream st after the first n (gn = g^n, 1 <= n <= 16) bytes of the cell c.
    b = HeapBuf(4)
    b[1] = 0
    b[GEN] = c
    b[GEN ** 2] = 0
    b[GEN ** 3] = 0
    ns = ss_run(st, b, GEN ** 16, gn)
    return ns


def ce_run32(st, d0, d1):
    # The stream st after the 32 bytes (d0, d1).
    b = HeapBuf(4)
    b[1] = 0
    b[GEN] = d0
    b[GEN ** 2] = d1
    b[GEN ** 3] = 0
    ns = ss_run(st, b, GEN ** 16, GEN ** 32)
    return ns


def ce_vint(gl):
    # The varint of l (gl = g^l, l < 2^21) as a cell from its first byte, and g^(its bytes): the prover gives its
    # three 7-bit groups, which rebuild l; the encoding is the canonical one of that many groups.
    v = StackBuf(3)
    hint_witness(v, "ce_vi")
    a0 = v[0]
    a1 = v[1]
    a2 = v[2]
    assert log(a0) < 128
    assert log(a1) < 128
    assert log(a2) < 128
    assert ss_p128(ss_p128(a2) * a1) * a0 == gl
    o = StackBuf(2)
    if a2 == 1:
        if a1 == 1:
            o[0] = TAB[a0]
            o[1] = GEN
        else:
            o[0] = TAB[a0] + 128 + TAB[a1] * GEN ** 8
            o[1] = GEN ** 2
    else:
        o[0] = TAB[a0] + 128 + (TAB[a1] + 128) * GEN ** 8 + TAB[a2] * GEN ** 16
        o[1] = GEN ** 3
    return o[0], o[1]


def ce_hdr(st, h: Const, gl):
    # The stream st after a field's key byte h and the varint of its length l.
    c, gk = ce_vint(gl)
    ns = ce_runc(st, h + c * GEN ** 8, gk * GEN)
    return ns


def ce_plain(kb, src, x, gn):
    # BLAKE3 of the n bytes from byte x of src.
    d = ss_final(ss_run(kb * GEN ** XC_E0, src, x, gn))
    return d[0], d[1]


@inline
def ce_p8(x):
    y = x * x
    y = y * y
    return y * y


@inline
def ce_p32(x):
    y = x * x
    y = y * y
    y = y * y
    y = y * y
    return y * y


@inline
def ce_u16(w, k: Const):
    a = ss_p256(w[k])
    return w[k + 1] * a


@inline
def ce_u64(w, k: Const):
    # The big-endian u64 at w[k .. k + 8] as g^value.
    hi = so_u32(w, k)
    lo = so_u32(w, k + 4)
    y = ss_p256(ss_p256(ss_p256(ss_p256(hi))))
    return y * lo


def ce_word(sb, i: Const, gc):
    # The low limb of H(fy-prf tag, s || u32be(i) || u32be(c)) (c below 256): its first 8 bytes, the word's bytes in
    # big-endian order from its lowest byte. sb holds the tag's and the seed's patterns.
    m = HeapBuf(64)
    for k in unroll(0, len(CE_TAG_FY) + 32):
        m[GEN ** k] = sb[GEN ** k]
    m[GEN ** (len(CE_TAG_FY) + 32)] = 0
    m[GEN ** (len(CE_TAG_FY) + 33)] = 0
    m[GEN ** (len(CE_TAG_FY) + 34)] = 0
    m[GEN ** (len(CE_TAG_FY) + 35)] = i
    m[GEN ** (len(CE_TAG_FY) + 36)] = 0
    m[GEN ** (len(CE_TAG_FY) + 37)] = 0
    m[GEN ** (len(CE_TAG_FY) + 38)] = 0
    m[GEN ** (len(CE_TAG_FY) + 39)] = TAB[gc]
    w0, w1 = fo_hash(m, len(CE_TAG_FY) + 40)
    l = fo_limbs(w0)
    return l[0]


def ce_nonzero(x):
    w = hint_witness("ce_inv")
    assert x * w == 1
    return 1


def ce_draw(sb, i: Const, gc):
    # Fisher-Yates draw i (bound i + 1) at counter c: g^j for j = w mod (i + 1). 256 is 1 mod 5 and mod 3, so w mod 5
    # and w mod 3 are its bytes' sum's; 4 and 2 divide 256, so w mod 4 and w mod 2 are its last byte's. For bounds 5
    # and 3 the one word below 2^64 mod (i + 1) = 1 is 0, refused: every lower counter's word is 0 and this one is
    # not. For bounds 4 and 2 no word is refused: the counter is 0.
    assert log(gc) < 256
    if const(i % 2 == 0):
        for cg in mul_range(1, gc):
            z = ce_word(sb, i, cg)
            assert z == 0
    else:
        assert gc == 1
    lo = ce_word(sb, i, gc)
    d = StackBuf(8)
    hint_windows_exponent(d, lo, 0, 8, 8, 0)
    pt = 0
    sm = 1
    for k in unroll(0, 8):
        dk = d[k]
        assert log(dk) < 256
        pt = pt + TAB[dk] * GEN ** (8 * k)
        sm = sm * dk
    assert pt == lo
    jt = StackBuf(2)
    hint_witness(jt, "ce_jt")
    j = jt[0]
    t = jt[1]
    if const(i == 4):
        ce_nonzero(sm + 1)
        assert log(j) < 5
        assert log(t) < 512
        assert sm == t * t * t * t * t * j
    if const(i == 3):
        assert log(j) < 4
        assert log(t) < 64
        assert d[7] == t * t * t * t * j
    if const(i == 2):
        ce_nonzero(sm + 1)
        assert log(j) < 3
        assert log(t) < 1024
        assert sm == t * t * t * j
    if const(i == 1):
        assert log(j) < 2
        assert log(t) < 128
        assert d[7] == t * t * j
    return j


def ce_swap(old, i: Const, j):
    # The permutation old (members as g^m by position) with positions i and j (j <= i) swapped.
    new = HeapBuf(5)
    if j == GEN ** i:
        new[GEN ** i] = old[GEN ** i]
    else:
        new[GEN ** i] = old[j]
        new[j] = old[GEN ** i]
    for k in unroll(0, i):
        if j != GEN ** k:
            new[GEN ** k] = old[GEN ** k]
    for k in unroll(i + 1, 5):
        new[GEN ** k] = old[GEN ** k]
    return new


def ce_run(b0, b1, d0, d1):
    # running_hash_next: H(DSM/storage/cell-run/v1, before || digest), the fact opening's arrangement.
    iv = [B3_IV0, B3_IV1]
    zz = [0, 0]
    ba = fo_limbs(b0)
    bb = fo_limbs(b1)
    da = fo_limbs(d0)
    db = fo_limbs(d1)
    r = StackBuf(4)
    r[0] = FO_RUN_C0
    r[1] = FO_RUN_C1 + Y_TOWER * ba[0]
    r[2] = ba[1] + Y_TOWER * bb[0]
    r[3] = bb[1] + Y_TOWER * da[0]
    rt = StackBuf(2)
    blake3(r[0:2], r[2:4], iv, FO_MD_64_START, rt)
    r2 = [da[1] + Y_TOWER * db[0], db[1]]
    h = StackBuf(2)
    blake3(r2, zz, rt, FO_MD_24_END, h)
    return h[0], h[1]


def ce_leaf(ix, h0, h1):
    # Leaf(H(DSM/storage/cell-leaf/v1, u64be(index) || h)), the index's big-endian bytes the low limb of ix.
    iv = [B3_IV0, B3_IV1]
    zz = [0, 0]
    ha = fo_limbs(h0)
    hc = fo_limbs(h1)
    lm = [FO_LEAF_C0, FO_LEAF_C1, 0, 0]
    x = [ix + Y_TOWER * ha[0], ha[1] + Y_TOWER * hc[0]]
    y = [hc[1], 0]
    lt = StackBuf(2)
    blake3(lm[0:2], lm[2:4], iv, FO_MD_64_START, lt, x=x, y=y)
    lv = StackBuf(2)
    blake3(zz, zz, lt, FO_MD_1_END, lv, w=y)
    la, lb, lc = fo_split(lv[0], lv[1])
    sl = [FO_SMT_LEAF_C0 + la * FO_AT13, lb, lc, 0]
    n0 = StackBuf(2)
    blake3(sl[0:2], sl[2:4], iv, FO_MD_45_ONLY, n0)
    return n0[0], n0[1]


def ce_bits(s):
    # The leaf key's 256 bits (the state's CE_LK cells), cell 0's then cell 1's, as a heap table.
    lk0 = s[GEN ** CE_LK]
    lk1 = s[GEN ** (CE_LK + 1)]
    kb0 = fo_bits128(lk0)
    kb1 = fo_bits128(lk1)
    kh = HeapBuf(256)
    for i in unroll(0, 128):
        kh[GEN ** i] = kb0[i]
        kh[GEN ** (128 + i)] = kb1[i]
    return kh


def ce_fold(a0, a1, kh):
    # The 256 levels over the cell's leaf key, deepest first; siblings from stream fo_sibling.
    for j in unroll(0, 128):
        a0, a1 = fo_level(a0, a1, kh[GEN ** (128 + 8 * (15 - j // 8) + j % 8)])
    for j in unroll(0, 128):
        a0, a1 = fo_level(a0, a1, kh[GEN ** (8 * (15 - j // 8) + j % 8)])
    return a0, a1


def ce_chain(src, x, gn, hb):
    # The running hash at hb[1], hb[GEN] folded over the n digests from byte x of src: after digest j (1..n) at
    # hb[g^(2j)], hb[g^(2j + 1)].
    for jg in mul_range(1, gn):
        j2 = jg * jg
        j4 = j2 * j2
        j8 = j4 * j4
        j16 = j8 * j8
        d = as_take(src, x * j16 * j16, GEN ** 2)
        h0, h1 = ce_run(hb[j2], hb[j2 * GEN], d[1], d[GEN])
        hb[j2 * GEN ** 2] = h0
        hb[j2 * GEN ** 3] = h1
    return 1


def ce_commit_digest(kb, src, gml, pseat, x):
    # A ByteCommit's digest: H(bytecommit tag, u16be(len) || member id || cycle || root || bytes used || parent),
    # the member id the seat's (ml bytes from pseat), the 80 bytes from cycle to parent at byte x.
    st = ce_runc(kb * GEN ** XC_CM, TAB[gml] * GEN ** 8, GEN ** 2)
    st2 = ss_run(st, src, pseat, gml)
    st3 = ss_run(st2, src, x, GEN ** 80)
    d = ss_final(st3)
    return d[0], d[1]


def ce_open(kb, src, x, kh, gml, pseat, hb, glo, ghi):
    # One ByteCommit's opening of the cell at byte x of src: the seat's (ml bytes of id from pseat), at an index from
    # lo to hi, whose running hash hb holds at hb[g^(2 index)]; the leaf there folds to the ByteCommit's root, and
    # the ByteCommit follows its member's previous one (cycle 1 with the zero parent, or the previous one's cycle
    # and digest). Returns where the next read begins.
    w = as_at(src, x)
    gix = so_u32(w, 0)
    ss_le(glo, gix)
    ss_le(gix, ghi)
    ix = 0
    for k in unroll(0, 4):
        ix = ix + TAB[w[k]] * GEN ** (8 * (4 + k))
    i2 = gix * gix
    l0, l1 = ce_leaf(ix, hb[i2], hb[i2 * GEN])
    r0, r1 = ce_fold(l0, l1, kh)
    rt = as_take(src, x * GEN ** 12, GEN ** 2)
    assert rt[1] == r0
    assert rt[GEN] == r1
    wc = as_at(src, x * GEN ** 4)
    gcy = ce_u64(wc, 0)
    pd = as_take(src, x * GEN ** 52, GEN ** 2)
    wf = as_at(src, x * GEN ** 84)
    o = StackBuf(1)
    if wf[0] == 1:
        assert gcy == GEN
        assert pd[1] == 0
        assert pd[GEN] == 0
        o[0] = x * GEN ** 85
    else:
        assert wf[0] == GEN
        q0, q1 = ce_commit_digest(kb, src, gml, pseat, x * GEN ** 85)
        assert pd[1] == q0
        assert pd[GEN] == q1
        wp = as_at(src, x * GEN ** 85)
        gpc = ce_u64(wp, 0)
        assert gcy == gpc * GEN
        o[0] = x * GEN ** 165
    return o[0]


@inline
def ce_keep(s, t, a: Const, b: Const):
    # The cells from CE_END on, but the stream pointers and [a, b), as they were.
    for i in unroll(CE_END, CE_STW):
        if const(((i + 256 - CE_IF) // 256) * (1 - (i + 256 - CE_CD - 1) // 256) + ((i + 256 - a) // 256) * (1 - (i + 256 - b) // 256) == 0):
            t[GEN ** i] = s[GEN ** i]
    return


def ce_table(s, base: Const, n: Const, stride: Const, k: Const):
    # The cells s[base + stride m + k], m < n, as a table by g^m.
    tb = HeapBuf(8)
    for m in unroll(0, n):
        tb[GEN ** m] = s[GEN ** (base + stride * m + k)]
    return tb


def ce_seat(kb, src, s, gm, x):
    # The id of member g^m at byte x of src, checked against the member's kept digest: its length (g^len).
    lt = ce_table(s, CE_ML, 5, 1, 0)
    d0t = ce_table(s, CE_MD, 5, 2, 0)
    d1t = ce_table(s, CE_MD, 5, 2, 1)
    gml = lt[gm]
    e0, e1 = ce_plain(kb, src, x, gml)
    assert e0 == d0t[gm]
    assert e1 == d1t[gm]
    return gml


def ce_head(src, kb, s, t):
    # The namespace, key and seed; the route from the counters; the pinned set's members and id; the streams the
    # value's bytes go into: the entry id's, and the copies' after their shared prefix (namespace, key, the value's
    # field key and length).
    p = s[1]
    assert s[GEN ** CE_AT] == GEN ** CT_HEAD
    w = as_at(src, p)
    gnl = w[0]
    assert gnl != 1
    ss_le(gnl, GEN ** 128)
    pns = p * GEN
    pk = pns * gnl
    key = as_take(src, pk, GEN ** 2)
    seed = as_take(src, pk * GEN ** 32, GEN ** 2)
    wc = as_at(src, pk * GEN ** 64)
    gL = so_u32(wc, 4)
    assert gL != 1
    ss_le(gL, GEN ** CE_MAXV)
    gB = ce_u16(wc, 8)
    # The copies' prefix and the entry id's start; head's digest (the entry stream after head, H bytes).
    cn, kn = ce_vint(gnl)
    st = ce_runc(kb * GEN ** XC_EN, 10 + cn * GEN ** 8, kn * GEN)
    st = ss_run(st, src, pns, gnl)
    st = ce_runc(st, 18 + 32 * GEN ** 8, GEN ** 2)
    st = ss_run(st, src, pk, GEN ** 32)
    hf = ss_final(st)
    gh = GEN ** 35 * kn * gnl
    st = ce_hdr(st, 26, gL)
    # The cell's namespace id, running hash start and leaf key.
    n0, n1 = ce_plain(kb, src, pns, gnl)
    hi = ss_final(ss_run(ss_run(kb * GEN ** XC_RI, src, pns, gnl), src, pk, GEN ** 32))
    lk = ss_final(ss_run(ss_run(kb * GEN ** XC_LKS, src, pns, gnl), src, pk, GEN ** 32))
    # The route.
    sb = HeapBuf(64)
    for k in unroll(0, len(CE_TAG_FY)):
        sb[GEN ** k] = CE_TAG_FY[k]
    fo_put32(sb, len(CE_TAG_FY), seed[1], seed[GEN])
    p0 = HeapBuf(5)
    for k in unroll(0, 5):
        p0[GEN ** k] = GEN ** k
    j4 = ce_draw(sb, 4, wc[0])
    p1 = ce_swap(p0, 4, j4)
    j3 = ce_draw(sb, 3, wc[1])
    p2 = ce_swap(p1, 3, j3)
    j2 = ce_draw(sb, 2, wc[2])
    p3 = ce_swap(p2, 2, j2)
    j1 = ce_draw(sb, 1, wc[3])
    p4 = ce_swap(p3, 1, j1)
    # The pinned set: five members, each id below 128 bytes, and the id of the body.
    pb = pk * GEN ** 74
    q = HeapBuf(6)
    q[1] = pb * GEN ** 8
    for m in unroll(0, 5):
        qm = q[GEN ** m]
        wm = as_at(src, qm)
        gml = so_u32(wm, 0)
        assert gml != 1
        ss_le(gml, GEN ** 127)
        m0, m1 = ce_plain(kb, src, qm * GEN ** 4, gml)
        t[GEN ** (CE_MD + 2 * m)] = m0
        t[GEN ** (CE_MD + 2 * m + 1)] = m1
        t[GEN ** (CE_ML + m)] = gml
        q[GEN ** (m + 1)] = qm * GEN ** 36 * gml
    pv = q[GEN ** 5]
    sd = ss_final(ss_run(kb * GEN ** XC_SET, src, pb, pv / pb))
    # tail's digest: BLAKE3(22 || l0 || the leader's id), the leader the member at route position 0.
    m0 = p4[1]
    lt = ce_table(t, CE_ML, 5, 1, 0)
    gl0 = lt[m0]
    q0 = q[m0]
    tst = ce_runc(kb * GEN ** XC_E0, 34 + TAB[gl0] * GEN ** 8, GEN ** 2)
    td = ss_final(ss_run(tst, src, q0 * GEN ** 4, gl0))
    t[1] = pv
    t[GEN ** CE_AT] = GEN ** CT_VAL
    t[GEN ** CE_END] = pv * gL
    t[GEN ** CE_IF] = pv
    t[GEN ** CE_ID] = kb * GEN ** XC_EN
    t[GEN ** CE_CD] = st
    t[GEN ** CE_NS] = n0
    t[GEN ** (CE_NS + 1)] = n1
    t[GEN ** CE_KEY] = key[1]
    t[GEN ** (CE_KEY + 1)] = key[GEN]
    t[GEN ** CE_SEED] = seed[1]
    t[GEN ** (CE_SEED + 1)] = seed[GEN]
    t[GEN ** CE_SET] = sd[0]
    t[GEN ** (CE_SET + 1)] = sd[1]
    t[GEN ** CE_LK] = lk[0]
    t[GEN ** (CE_LK + 1)] = lk[1]
    t[GEN ** CE_H0] = hi[0]
    t[GEN ** (CE_H0 + 1)] = hi[1]
    t[GEN ** CE_VID] = 0
    t[GEN ** (CE_VID + 1)] = 0
    t[GEN ** CE_LRH] = 0
    t[GEN ** (CE_LRH + 1)] = 0
    t[GEN ** CE_NSL] = gnl
    for k in unroll(0, 5):
        t[GEN ** (CE_PERM + k)] = p4[GEN ** k]
    t[GEN ** CE_LP] = 0
    t[GEN ** CE_HF] = hf[0]
    t[GEN ** (CE_HF + 1)] = hf[1]
    t[GEN ** CE_TD] = td[0]
    t[GEN ** (CE_TD + 1)] = td[1]
    t[GEN ** CE_HL] = gh
    t[GEN ** CE_EX] = kb * GEN ** XC_E0
    t[GEN ** CE_RH] = hi[0]
    t[GEN ** (CE_RH + 1)] = hi[1]
    t[GEN ** CE_OW] = 0
    t[GEN ** (CE_OW + 1)] = 0
    t[GEN ** CE_BL] = gB
    t[GEN ** CE_BD] = 1
    t[GEN ** CE_EE] = 1
    t[GEN ** CE_EV] = 1
    t[GEN ** CE_EC] = 1
    t[GEN ** CE_NI] = 1
    t[GEN ** CE_HD] = 0
    return 1


def ce_val(src, kb, s, t):
    # The value's bytes up to the prover's q (the streams take them lazily, at the segment's end or the value's); at
    # the value's end, its entry id, and the copies' stream kept there.
    p = s[1]
    assert s[GEN ** CE_AT] == GEN ** CT_VAL
    end = s[GEN ** CE_END]
    q = hint_witness("ce_q")
    ss_le(q, end)
    t[1] = q
    if q == end:
        fr = s[GEN ** CE_IF]
        sid = ss_flush(s[GEN ** CE_ID], src, fr, end)
        scp = ss_flush(s[GEN ** CE_CD], src, fr, end)
        vd = ss_final(sid)
        if s[GEN ** CE_BL] == 1:
            t[GEN ** CE_AT] = GEN ** CT_LEAD
        else:
            t[GEN ** CE_AT] = GEN ** CT_BEF
        t[GEN ** CE_IF] = 1
        t[GEN ** CE_ID] = kb * GEN ** XC_E0
        t[GEN ** CE_CD] = scp
        t[GEN ** CE_VID] = vd[0]
        t[GEN ** (CE_VID + 1)] = vd[1]
    else:
        ss_le(p * GEN, q)
        t[GEN ** CE_AT] = GEN ** CT_VAL
        t[GEN ** CE_IF] = s[GEN ** CE_IF]
        t[GEN ** CE_ID] = s[GEN ** CE_ID]
        t[GEN ** CE_CD] = s[GEN ** CE_CD]
        t[GEN ** CE_VID] = 0
        t[GEN ** (CE_VID + 1)] = 0
    ce_keep(s, t, CE_VID, CE_VID + 2)
    return 1


def ce_ne2(a0, a1, b0, b1):
    # (a0, a1) != (b0, b1): the prover names the cell they differ at (sel) and gives the difference's inverse there.
    sel = hint_witness("ce_sel")
    assert sel * sel == sel
    ce_nonzero((a0 + b0) * (sel + 1) + (a1 + b1) * sel)
    return 1


def ce_nofit(e1, e2, e3, gb, m: Const):
    # No canonical varint of m bytes fits after body[0] (e1, e2, e3: the patterns of the three bytes after it; gb =
    # g^B, B = n - H - T the body's length): l = B - 1 - m is below 1 (r 0), above MAX_VALUE_LEN (r 1), or the
    # canonical varint of l (l < 2^21) is not the m bytes e1 .. em: another length (sel 0) or other bytes (sel 1;
    # when the lengths differ too, l's varint is not those bytes either way).
    r = hint_witness("ce_r4")
    assert log(r) < 3
    if r == 1:
        ss_le(gb, GEN ** (1 + m))
    elif r == GEN:
        ss_le(GEN ** (CE_MAXV + 2 + m), gb)
    else:
        c, gk = ce_vint(gb / GEN ** (1 + m))
        sel = hint_witness("ce_sel")
        assert sel * sel == sel
        if const(m == 1):
            ce_nonzero((gk + GEN) * (sel + 1) + (c + e1) * sel)
        if const(m == 2):
            ce_nonzero((gk + GEN ** 2) * (sel + 1) + (c + e1 + e2 * GEN ** 8) * sel)
        if const(m == 3):
            ce_nonzero((gk + GEN ** 3) * (sel + 1) + (c + e1 + e2 * GEN ** 8 + e3 * GEN ** 16) * sel)
    return 1


def ce_owe(kb, o0, o1, d0, d1, hd):
    # The refusals owed after one more: H(refused-owed tag || 0 || o || d || hd), hd the copy's head cell.
    st = ce_run32(kb * GEN ** XC_OW, o0, o1)
    st = ce_run32(st, d0, d1)
    b = HeapBuf(3)
    b[1] = 0
    b[GEN] = hd
    b[GEN ** 2] = 0
    st = ss_run(st, b, GEN ** 16, GEN ** 16)
    d = ss_final(st)
    return d[0], d[1]


def ce_ohead(src, fr, ev):
    # The head cell of the value from byte fr to ev (fr = ev for none): its first bytes' patterns (at most two), their
    # count at byte 2. Read at a copy's start (ce_bstart), where fr is the value's first byte.
    gl = ev / fr
    hc = StackBuf(1)
    if gl == 1:
        hc[0] = 0
    else:
        w = as_at(src, fr)
        if gl == GEN:
            hc[0] = w[16] + TAB[GEN] * GEN ** 16
        else:
            hc[0] = w[16] + w[17] * GEN ** 8 + TAB[GEN ** 2] * GEN ** 16
    return hc[0]


def ce_bnext(kb, s, t, d0, d1, o0, o1, xe):
    # An earlier entry read to its end at xe (entry digest d, refusals owed o after it): the leader's running hash
    # folded over d, one entry more read; the leader's link next when none is left.
    r0, r1 = ce_run(s[GEN ** CE_RH], s[GEN ** (CE_RH + 1)], d0, d1)
    bl = s[GEN ** CE_BL] / GEN
    t[1] = xe
    if bl == 1:
        t[GEN ** CE_AT] = GEN ** CT_LEAD
    else:
        t[GEN ** CE_AT] = GEN ** CT_BEF
    t[GEN ** CE_IF] = 1
    t[GEN ** CE_ID] = kb * GEN ** XC_E0
    t[GEN ** CE_CD] = s[GEN ** CE_CD]
    t[GEN ** CE_EX] = kb * GEN ** XC_E0
    t[GEN ** CE_RH] = r0
    t[GEN ** (CE_RH + 1)] = r1
    t[GEN ** CE_OW] = o0
    t[GEN ** (CE_OW + 1)] = o1
    t[GEN ** CE_BL] = bl
    t[GEN ** CE_BD] = s[GEN ** CE_BD] * GEN
    t[GEN ** CE_EE] = 1
    t[GEN ** CE_EV] = 1
    t[GEN ** CE_EC] = 1
    t[GEN ** CE_NI] = 1
    t[GEN ** CE_HD] = 0
    ce_keep(s, t, CE_EX, CE_STW)
    return 1


def ce_bstart(src, kb, s, t):
    # An earlier entry at the leader from its start: its class and length n; the class's proof from the bytes it
    # needs at the start; the entry stream after its first H bytes (H + 1 + m for a copy), the value-id stream started
    # for a copy. A class-0 entry (shorter than H + T) is read whole here.
    p = s[1]
    assert s[GEN ** CE_AT] == GEN ** CT_BEF
    assert s[GEN ** CE_EE] == 1
    w = as_at(src, p)
    gc = w[0]
    assert log(gc) < 7
    gn = so_u32(w, 1)
    x0 = p * GEN ** 5
    xe = x0 * gn
    gh = s[GEN ** CE_HL]
    lt = ce_table(s, CE_ML, 5, 1, 0)
    gt = lt[s[GEN ** CE_PERM]] * GEN ** 2
    ght = gh * gt
    x1 = x0 * gh
    if gc == 1:
        ss_le(gn * GEN, ght)
        de = ss_final(ss_flush(kb * GEN ** XC_EN, src, x0, xe))
        ce_bnext(kb, s, t, de[0], de[1], s[GEN ** CE_OW], s[GEN ** (CE_OW + 1)], xe)
    else:
        ss_le(ght, gn)
        sh = ss_run(kb * GEN ** XC_EN, src, x0, gh)
        hf = ss_final(sh)
        o = StackBuf(5)
        if gc == GEN ** 5:
            assert hf[0] == s[GEN ** CE_HF]
            assert hf[1] == s[GEN ** (CE_HF + 1)]
            w5 = as_at(src, x1)
            assert w5[0] == GEN ** 26
            gv = hint_witness("ce_lv")
            c, gk = ce_vint(gv)
            assert gv != 1
            ss_le(gv, GEN ** CE_MAXV)
            assert gv * gk * GEN * ght == gn
            bm = StackBuf(1)
            if gk == GEN:
                bm[0] = w5[17]
            elif gk == GEN ** 2:
                bm[0] = w5[17] + w5[18] * GEN ** 8
            else:
                bm[0] = w5[17] + w5[18] * GEN ** 8 + w5[19] * GEN ** 16
            assert c == bm[0]
            o[0] = ss_run(sh, src, x1, gk * GEN)
            o[1] = x1 * GEN * gk
            o[2] = 0
            o[3] = kb * GEN ** XC_EN
            o[4] = ce_ohead(src, o[1], o[1] * gv)
        elif gc == GEN ** 6:
            assert gn == ght
            assert hf[0] == s[GEN ** CE_HF]
            assert hf[1] == s[GEN ** (CE_HF + 1)]
            o[0] = sh
            o[1] = x1
            o[2] = 0
            o[3] = kb * GEN ** XC_EN
            o[4] = 0
        else:
            if gc == GEN:
                ce_ne2(hf[0], hf[1], s[GEN ** CE_HF], s[GEN ** (CE_HF + 1)])
            elif gc == GEN ** 3:
                ss_le(ght * GEN, gn)
                w3 = as_at(src, x1)
                ce_nonzero(w3[0] + GEN ** 26)
            elif gc == GEN ** 4:
                ss_le(ght * GEN, gn)
                w4 = as_at(src, x1)
                gb = gn / ght
                ce_nofit(w4[17], w4[18], w4[19], gb, 1)
                ce_nofit(w4[17], w4[18], w4[19], gb, 2)
                ce_nofit(w4[17], w4[18], w4[19], gb, 3)
            else:
                # The tail's proof is at the entry's end.
                assert gc == GEN ** 2
            o[0] = sh
            o[1] = x1
            o[2] = 1
            o[3] = kb * GEN ** XC_E0
            o[4] = 0
        t[1] = o[1]
        t[GEN ** CE_AT] = GEN ** CT_BEF
        t[GEN ** CE_IF] = o[1]
        t[GEN ** CE_ID] = o[3]
        t[GEN ** CE_CD] = s[GEN ** CE_CD]
        t[GEN ** CE_EX] = o[0]
        t[GEN ** CE_RH] = s[GEN ** CE_RH]
        t[GEN ** (CE_RH + 1)] = s[GEN ** (CE_RH + 1)]
        t[GEN ** CE_OW] = s[GEN ** CE_OW]
        t[GEN ** (CE_OW + 1)] = s[GEN ** (CE_OW + 1)]
        t[GEN ** CE_BL] = s[GEN ** CE_BL]
        t[GEN ** CE_BD] = s[GEN ** CE_BD]
        t[GEN ** CE_EE] = xe
        t[GEN ** CE_EV] = xe / gt
        t[GEN ** CE_EC] = gc
        t[GEN ** CE_NI] = o[2]
        t[GEN ** CE_HD] = o[4]
        ce_keep(s, t, CE_EX, CE_STW)
    return 1


def ce_bbody(src, kb, s, t):
    # An earlier entry's bytes up to the prover's q (the entry stream, and a copy's value-id stream, take them
    # lazily); at the tail's start, the tail (T bytes) into the entry stream, the entry's digest, the class's proof
    # from its tail (2: the tail differs; 5, 6: the tail is tail's, the value's id is not the cell's value's and is
    # owed refused), the leader's running hash folded over the digest.
    p = s[1]
    assert s[GEN ** CE_AT] == GEN ** CT_BEF
    xe = s[GEN ** CE_EE]
    assert xe != 1
    ev = s[GEN ** CE_EV]
    q = hint_witness("ce_q")
    ss_le(q, ev)
    if q == ev:
        fr = s[GEN ** CE_IF]
        gt = xe / ev
        sx = ss_flush(s[GEN ** CE_EX], src, fr, ev)
        de = ss_final(ss_run(sx, src, ev, gt))
        gc = s[GEN ** CE_EC]
        ow = StackBuf(2)
        if gc == GEN ** 2:
            u0, u1 = ce_plain(kb, src, ev, gt)
            ce_ne2(u0, u1, s[GEN ** CE_TD], s[GEN ** (CE_TD + 1)])
            ow[0] = s[GEN ** CE_OW]
            ow[1] = s[GEN ** (CE_OW + 1)]
        elif s[GEN ** CE_NI] == 1:
            ow[0] = s[GEN ** CE_OW]
            ow[1] = s[GEN ** (CE_OW + 1)]
        else:
            a0, a1 = ce_plain(kb, src, ev, gt)
            assert a0 == s[GEN ** CE_TD]
            assert a1 == s[GEN ** (CE_TD + 1)]
            vi = ss_final(ss_flush(s[GEN ** CE_ID], src, fr, ev))
            ce_ne2(vi[0], vi[1], s[GEN ** CE_VID], s[GEN ** (CE_VID + 1)])
            o0, o1 = ce_owe(kb, s[GEN ** CE_OW], s[GEN ** (CE_OW + 1)], vi[0], vi[1], s[GEN ** CE_HD])
            ow[0] = o0
            ow[1] = o1
        ce_bnext(kb, s, t, de[0], de[1], ow[0], ow[1], xe)
    else:
        ss_le(p * GEN, q)
        t[1] = q
        t[GEN ** CE_AT] = GEN ** CT_BEF
        t[GEN ** CE_IF] = s[GEN ** CE_IF]
        t[GEN ** CE_ID] = s[GEN ** CE_ID]
        t[GEN ** CE_CD] = s[GEN ** CE_CD]
        ce_keep(s, t, 0, 0)
    return 1


def ce_lead_log(src, kb, s, gn, q, gml, p, d0, d1):
    # The leader's log from its copy (digest d): the B entries before it read (the running hash after them, g^B),
    # the record (index B + 1), the n digests after it from byte q + 2, the three openings after them, each at an
    # index from B + 1 to B + 1 + n. Returns the record's running hash and where the next read begins.
    gn2 = gn * gn
    hb = HeapBuf(gn2 * GEN ** 4)
    hb[1] = s[GEN ** CE_RH]
    hb[GEN] = s[GEN ** (CE_RH + 1)]
    r0, r1 = ce_run(hb[1], hb[GEN], d0, d1)
    hb[GEN ** 2] = r0
    hb[GEN ** 3] = r1
    ce_chain(src, q * GEN ** 2, gn, hb * GEN ** 2)
    kh = ce_bits(s)
    bd = s[GEN ** CE_BD]
    hbo = hb / (bd * bd)
    lo = bd * GEN
    hi = gn * lo
    x = q * GEN ** 2 * ce_p32(gn)
    x1 = ce_open(kb, src, x, kh, gml, p, hbo, lo, hi)
    x2 = ce_open(kb, src, x1, kh, gml, p, hbo, lo, hi)
    x3 = ce_open(kb, src, x2, kh, gml, p, hbo, lo, hi)
    return r0, r1, x3


def ce_lead(src, kb, s, t):
    # The leader's copy: the shared prefix's stream, then its seat field; the leader's record (index B + 1, after
    # the B entries the before-entry arm read); its entries after the copy by their digests; its own ByteCommit's
    # opening and each later seat's view of the leader's, each at an index from B + 1 to the last entry given.
    p = s[1]
    assert s[GEN ** CE_AT] == GEN ** CT_LEAD
    g0 = s[GEN ** CE_PERM]
    gml = ce_seat(kb, src, s, g0, p)
    st = ce_runc(s[GEN ** CE_CD], 34 + TAB[gml] * GEN ** 8, GEN ** 2)
    dc = ss_final(ss_run(st, src, p, gml))
    q = p * gml
    wn = as_at(src, q)
    gn = ce_u16(wn, 0)
    r0, r1, x3 = ce_lead_log(src, kb, s, gn, q, gml, p, dc[0], dc[1])
    t[1] = x3
    t[GEN ** CE_AT] = GEN ** CT_LATER
    t[GEN ** CE_IF] = 1
    t[GEN ** CE_ID] = s[GEN ** CE_ID]
    t[GEN ** CE_CD] = s[GEN ** CE_CD]
    t[GEN ** CE_LRH] = r0
    t[GEN ** (CE_LRH + 1)] = r1
    ce_keep(s, t, CE_LRH, CE_LRH + 2)
    return 1


def ce_later_log(src, kb, s, gb, ga, q, qa, gml, ps, d0, d1):
    # A later seat's log: b digests before its copy from byte q + 2, the copy (digest d), a digests after it from
    # byte qa + 2, its ByteCommit's opening after them at an index from b + 1 to b + 1 + a. Returns where the next
    # read begins.
    gt = gb * ga
    hb = HeapBuf(gt * gt * GEN ** 4)
    hb[1] = s[GEN ** CE_H0]
    hb[GEN] = s[GEN ** (CE_H0 + 1)]
    ce_chain(src, q * GEN ** 2, gb, hb)
    b2 = gb * gb
    r0, r1 = ce_run(hb[b2], hb[b2 * GEN], d0, d1)
    hb[b2 * GEN ** 2] = r0
    hb[b2 * GEN ** 3] = r1
    ce_chain(src, qa * GEN ** 2, ga, hb * b2 * GEN ** 2)
    kh = ce_bits(s)
    x = qa * GEN ** 2 * ce_p32(ga)
    x1 = ce_open(kb, src, x, kh, gml, ps, hb, gb * GEN, gt * GEN)
    return x1


def ce_later(src, kb, s, t):
    # A later route position's link: its copy (the shared prefix's stream, its seat field, its position, the slot
    # holding the leader's record), its entries before and after the copy by their digests, its ByteCommit's
    # opening at an index from its record's to the last entry given. The second is at a later position than the
    # first.
    p = s[1]
    at = s[GEN ** CE_AT]
    w = as_at(src, p)
    gp = w[0]
    assert log(gp) < 5
    if at == GEN ** CT_LATER:
        assert gp != 1
        t[GEN ** CE_AT] = GEN ** CT_LATER2
    else:
        assert at == GEN ** CT_LATER2
        ss_le(s[GEN ** CE_LP] * GEN, gp)
        t[GEN ** CE_AT] = GEN ** CT_DONE
    pt = ce_table(s, CE_PERM, 5, 1, 0)
    gm = pt[gp]
    ps = p * GEN
    gml = ce_seat(kb, src, s, gm, ps)
    p0 = ps * gml
    g0 = s[GEN ** CE_PERM]
    gl0 = ce_seat(kb, src, s, g0, p0)
    pn = p0 * gl0
    gnl = s[GEN ** CE_NSL]
    n0, n1 = ce_plain(kb, src, pn, gnl)
    assert n0 == s[GEN ** CE_NS]
    assert n1 == s[GEN ** (CE_NS + 1)]
    # The copy: [22 len] seat, [28 position], [32 len] slot = [0a len] record, the record
    # [0a len] leader [12 len] namespace [1a 20] key [20 varint(B + 1)] [2a 20] running hash.
    c1, k1 = ce_vint(gnl)
    ci, ki = ce_vint(s[GEN ** CE_BD] * GEN)
    ki8 = ce_p8(ki)
    grec = GEN ** 72 * gl0 * k1 * gnl * ki
    st = ce_runc(s[GEN ** CE_CD], 34 + TAB[gml] * GEN ** 8, GEN ** 2)
    st = ss_run(st, src, ps, gml)
    st = ce_runc(st, 40 + TAB[gp] * GEN ** 8, GEN ** 2)
    cr, kr = ce_vint(grec)
    st = ce_hdr(st, 50, grec * GEN * kr)
    st = ce_runc(st, 10 + cr * GEN ** 8, GEN * kr)
    st = ce_runc(st, 10 + TAB[gl0] * GEN ** 8, GEN ** 2)
    st = ss_run(st, src, p0, gl0)
    st = ce_runc(st, 18 + c1 * GEN ** 8, GEN * k1)
    st = ss_run(st, src, pn, gnl)
    st = ce_runc(st, 26 + 32 * GEN ** 8, GEN ** 2)
    st = ce_run32(st, s[GEN ** CE_KEY], s[GEN ** (CE_KEY + 1)])
    st = ce_runc(st, 32 + ci * GEN ** 8 + (42 + 32 * GEN ** 8) * GEN ** 8 * ki8, GEN ** 3 * ki)
    st = ce_run32(st, s[GEN ** CE_LRH], s[GEN ** (CE_LRH + 1)])
    dc = ss_final(st)
    # The seat's log: before, the copy, after.
    q = pn * gnl
    wb = as_at(src, q)
    gb = ce_u16(wb, 0)
    qa = q * GEN ** 2 * ce_p32(gb)
    wa = as_at(src, qa)
    ga = ce_u16(wa, 0)
    x1 = ce_later_log(src, kb, s, gb, ga, q, qa, gml, ps, dc[0], dc[1])
    t[1] = x1
    t[GEN ** CE_IF] = 1
    t[GEN ** CE_ID] = s[GEN ** CE_ID]
    t[GEN ** CE_CD] = s[GEN ** CE_CD]
    t[GEN ** CE_LP] = gp
    ce_keep(s, t, CE_LP, CE_LP + 1)
    return 1


def ce_steps(src, kb, sts, n):
    # n steps from the state at sts, each writing the next CE_STW cells on (a stride of 64).
    for ig in mul_range(1, n):
        i2 = ig * ig
        i4 = i2 * i2
        i8 = i4 * i4
        i16 = i8 * i8
        i32 = i16 * i16
        s = sts * i32 * i32
        t = s * GEN ** 64
        op = hint_witness("ce_op")
        assert log(op) < 6
        if op == 1:
            ce_head(src, kb, s, t)
        elif op == GEN:
            ce_val(src, kb, s, t)
        elif op == GEN ** 2:
            ce_bstart(src, kb, s, t)
        elif op == GEN ** 3:
            ce_bbody(src, kb, s, t)
        elif op == GEN ** 4:
            ce_lead(src, kb, s, t)
        else:
            ce_later(src, kb, s, t)
    return 1


def ce_digest(kb, s):
    # The digest of the state s: its cells (the stream pointers as zero), the entry id's stream, the copies' stream,
    # the earlier entry's stream.
    b = HeapBuf(CE_DW + 2)
    b[1] = 0
    b[GEN] = CE_STATE0
    b[GEN ** 2] = CE_STATE1
    for i in unroll(0, CE_STW):
        if const(i == CE_ID):
            b[GEN ** (3 + i)] = 0
        elif const(i == CE_CD):
            b[GEN ** (3 + i)] = 0
        elif const(i == CE_EX):
            b[GEN ** (3 + i)] = 0
        else:
            b[GEN ** (3 + i)] = s[GEN ** i]
    si = s[GEN ** CE_ID]
    sc = s[GEN ** CE_CD]
    sx = s[GEN ** CE_EX]
    bi = b * GEN ** (3 + CE_STW)
    bc = bi * GEN ** SS_SW
    bx = bc * GEN ** SS_SW
    for xi in mul_range(1, GEN ** SS_SW):
        bi[xi] = si[xi]
        bc[xi] = sc[xi]
        bx[xi] = sx[xi]
    b[GEN ** (CE_DW + 1)] = 0
    d0, d1 = ss_hash(kb, b, GEN ** (16 * CE_DW))
    return d0, d1


def ce_segment():
    # One segment proof's work: the read from the state the previous segment's digest names (or the read's start)
    # over M's bytes from that state's position, and the digest of the state it ends at or, the last, F_cell.
    fi = hint_witness("ce_first")
    la = hint_witness("ce_last")
    c0 = hint_witness("ce_c0")
    nch = hint_witness("ce_nch")
    n = hint_witness("ce_steps")
    assert fi * fi == fi
    assert la * la == la
    assert log(nch) < 65536
    assert log(n) < 64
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
    raw = HeapBuf(CE_STW)
    swi = HeapBuf(SS_SW)
    swc = HeapBuf(SS_SW)
    swx = HeapBuf(SS_SW)
    fs = HeapBuf(CE_STW)
    fb = HeapBuf(16)
    io = StackBuf(2)
    oo = StackBuf(2)
    kb = ce_consts()
    for cg in mul_range(1, nch):
        g2 = cg * cg
        g4 = g2 * g2
        g8 = g4 * g4
        g16 = g8 * g8
        hint_witness(buf[g16 : g16 + 16], "ce_src")
    src = buf / c0
    if fi == 1:
        for i in unroll(0, CE_STW):
            if const(i == CE_P):
                sts[GEN ** i] = GEN ** CE_M_OFF
            elif const(i == CE_AT):
                sts[GEN ** i] = GEN ** CT_HEAD
            elif const(i == CE_END):
                sts[GEN ** i] = 1
            elif const(i == CE_IF):
                sts[GEN ** i] = 1
            elif const(i == CE_ID):
                sts[GEN ** i] = kb * GEN ** XC_E0
            elif const(i == CE_CD):
                sts[GEN ** i] = kb * GEN ** XC_E0
            elif const(i == CE_EX):
                sts[GEN ** i] = kb * GEN ** XC_E0
            else:
                sts[GEN ** i] = 0
        io[0] = CE_START0
        io[1] = CE_START1
    else:
        hint_witness(raw[0:CE_STW], "ce_s0")
        hint_witness(swi[0:SS_SW], "ce_si")
        hint_witness(swc[0:SS_SW], "ce_sc")
        hint_witness(swx[0:SS_SW], "ce_sx")
        for i in unroll(0, CE_STW):
            if const(i == CE_ID):
                sts[GEN ** i] = swi
            elif const(i == CE_CD):
                sts[GEN ** i] = swc
            elif const(i == CE_EX):
                sts[GEN ** i] = swx
            else:
                sts[GEN ** i] = raw[GEN ** i]
        d0, d1 = ce_digest(kb, sts)
        io[0] = d0
        io[1] = d1
    p0 = sts[1]
    done = ce_steps(src, kb, sts, n)
    f = sts * n64
    x1 = f[1]
    assert x1 != p0
    if la == 1:
        # F_cell: the set's id, the namespace's, key, seed, the value's entry id, the refusals owed.
        assert f[GEN ** CE_AT] == GEN ** CT_DONE
        fb[1] = 0
        fb[GEN] = CE_KFACT0
        fb[GEN ** 2] = CE_KFACT1
        for i in unroll(0, 2):
            fb[GEN ** (3 + i)] = f[GEN ** (CE_SET + i)]
            fb[GEN ** (5 + i)] = f[GEN ** (CE_NS + i)]
            fb[GEN ** (7 + i)] = f[GEN ** (CE_KEY + i)]
            fb[GEN ** (9 + i)] = f[GEN ** (CE_SEED + i)]
            fb[GEN ** (11 + i)] = f[GEN ** (CE_VID + i)]
            fb[GEN ** (13 + i)] = f[GEN ** (CE_OW + i)]
        fb[GEN ** 15] = 0
        e0, e1 = ss_hash(kb, fb, GEN ** (16 * 14))
        oo[0] = e0
        oo[1] = e1
    else:
        # The streams, while they take bytes, take them to the segment's end, and from there in the next: in the
        # value, the entry id's and the copies'; in an earlier entry, its entry stream and, for a copy, its value-id
        # stream.
        fr = f[GEN ** CE_IF]
        if fr == 1:
            fs[GEN ** CE_IF] = 1
            fs[GEN ** CE_ID] = f[GEN ** CE_ID]
            fs[GEN ** CE_CD] = f[GEN ** CE_CD]
            fs[GEN ** CE_EX] = f[GEN ** CE_EX]
        elif f[GEN ** CE_AT] == GEN ** CT_VAL:
            fs[GEN ** CE_IF] = x1
            fs[GEN ** CE_ID] = ss_flush(f[GEN ** CE_ID], src, fr, x1)
            fs[GEN ** CE_CD] = ss_flush(f[GEN ** CE_CD], src, fr, x1)
            fs[GEN ** CE_EX] = f[GEN ** CE_EX]
        else:
            fs[GEN ** CE_IF] = x1
            fs[GEN ** CE_CD] = f[GEN ** CE_CD]
            fs[GEN ** CE_EX] = ss_flush(f[GEN ** CE_EX], src, fr, x1)
            if f[GEN ** CE_NI] == 1:
                fs[GEN ** CE_ID] = f[GEN ** CE_ID]
            else:
                fs[GEN ** CE_ID] = ss_flush(f[GEN ** CE_ID], src, fr, x1)
        for i in unroll(0, CE_EX):
            if const(((i + 256 - CE_IF) // 256) * (1 - (i + 256 - CE_CD - 1) // 256) == 0):
                fs[GEN ** i] = f[GEN ** i]
        for i in unroll(CE_EX + 1, CE_STW):
            fs[GEN ** i] = f[GEN ** i]
        o0, o1 = ce_digest(kb, fs)
        oo[0] = o0
        oo[1] = o1
    return fi, la, io[0], io[1], oo[0], oo[1]
