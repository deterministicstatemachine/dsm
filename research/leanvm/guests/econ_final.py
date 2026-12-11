# Core's Final reading of an economic root cell (economic::register::read_root_cell), as econ_final.rs states it.
#
# This file is appended to fact_open.py's functions (its table, byte placement, tree level and hash of a short
# message); the program is the two together. What it proves, for the claim it hashes and the parent root it is given:
#   - the claim decodes as a single-root claim naming the cell: its fixed fields, its device id H(DSM/devid, pk, att);
#   - the cell key K = H(root-key tag, G, DevID, q) and the route: s = H(position-seed tag, G, DevID, q, rho_prev), four
#     Fisher-Yates draws at counter 0 over the pinned set, whose id the program computes from the members it is given;
#   - the leader's first entry at the cell is the claim's position-0 copy, committed by the leader's ByteCommit;
#   - two later route positions each hold the copy carrying the leader's record, committed by their own seat's
#     ByteCommit, and each seat's view of the leader's ByteCommit (the leader's own, or another of its cycles) commits
#     the leader's record;
#   - every ByteCommit is at cycle 1 with the zero parent, or follows its member's previous one.
# Published: BLAKE3(set id || rho_prev || claim id || anchors), the anchors H(anchors tag, the five ByteCommit
# digests). The claimant's signature, part of recognition, is owed: the merge requires it.
#
# Layout. The claim is 50,137 bytes: 3 header bytes, a 274-byte body, 4 header bytes, a 49,856-byte signature.
#   claim id  I = tag(26) || claim                       50,163 bytes, 49 chunks
#   a copy    E = tag(26) || head(80) || claim || tail    the head ends the value's length, so the claim sits at the same
#                                                         16-byte phase in I and E: E cell k+5 is I cell k from cell 2
# The claim's first 294 bytes are hinted byte by byte (the fields are read there); the next 49,840 as whole cells,
# which only the hashes read; its last 3 bytes byte by byte, where they share a cell with the padding or the tail.
# Every copy's first 49 chunks are the same bytes, hashed once.

EF_TAG_ENTRY = EF_TAG_ENTRY_PLACEHOLDER
EF_TAG_ROOT_KEY = EF_TAG_ROOT_KEY_PLACEHOLDER
EF_TAG_SEED = EF_TAG_SEED_PLACEHOLDER
EF_TAG_FY = EF_TAG_FY_PLACEHOLDER
EF_TAG_SET = EF_TAG_SET_PLACEHOLDER
EF_TAG_DEVID = EF_TAG_DEVID_PLACEHOLDER
EF_TAG_RUN_INIT = EF_TAG_RUN_INIT_PLACEHOLDER
EF_TAG_ANCHORS = EF_TAG_ANCHORS_PLACEHOLDER
EF_TAG_SIGN = EF_TAG_SIGN_PLACEHOLDER
# The step's owed statement's tag (31 bytes and its zero byte), the facts' kind keys and the network's name hash,
# two cells each: the program is built for one network.
EF_TAG_DEBIT = EF_TAG_DEBIT_PLACEHOLDER
EF_TAG_FAUCET = EF_TAG_FAUCET_PLACEHOLDER
FX_KSUCC0 = FX_KSUCC0_PLACEHOLDER
FX_KSUCC1 = FX_KSUCC1_PLACEHOLDER
# Facts (crates/vault_step/src/facts.rs): the empty list's digest and the SPX fact's key, two cells each; a 64-byte
# message hashed alone (CHUNK_START | CHUNK_END | ROOT); a facts node's own signatures and facts children, and the
# most facts a child's list replays.
FX_L0_0 = FX_L0_0_PLACEHOLDER
FX_L0_1 = FX_L0_1_PLACEHOLDER
FX_KSPX0 = FX_KSPX0_PLACEHOLDER
FX_KSPX1 = FX_KSPX1_PLACEHOLDER
FX_MD_64 = (64 + 11 * TWO_32) * Y_TOWER
FX_SPX = 2
FX_KIDS = 2
FX_MAX = 8
# The authority evidence (Core's verify_authority_evidence: one delegation, one transition, the device alone in its
# tree, the program's network), its message being its tag, the zero byte and its 100,294 bytes. Its structure is in
# three regions, from message bytes 0, 50,208 and 100,208 (368, 160 and 128 bytes); the two signatures between them
# only the address hashes. AU_*_AT and AU_*_IS: where a region's bytes are Core's constants, and those constants.
AU_A_AT = AU_A_AT_PLACEHOLDER
AU_A_IS = AU_A_IS_PLACEHOLDER
AU_B_AT = AU_B_AT_PLACEHOLDER
AU_B_IS = AU_B_IS_PLACEHOLDER
AU_C_AT = AU_C_AT_PLACEHOLDER
AU_C_IS = AU_C_IS_PLACEHOLDER
AU_TAG_GEN = AU_TAG_GEN_PLACEHOLDER
AU_TAG_DLG = AU_TAG_DLG_PLACEHOLDER
AU_TAG_DLGS = AU_TAG_DLGS_PLACEHOLDER
AU_TAG_TRN = AU_TAG_TRN_PLACEHOLDER
AU_TAG_TRNS = AU_TAG_TRNS_PLACEHOLDER
AU_TAG_DEVID = AU_TAG_DEVID_PLACEHOLDER
AU_TAG_LEAF = AU_TAG_LEAF_PLACEHOLDER
SU_OH_AT = SU_OH_AT_PLACEHOLDER
SU_OH_IS = SU_OH_IS_PLACEHOLDER
SU_OT_AT = SU_OT_AT_PLACEHOLDER
SU_OT_IS = SU_OT_IS_PLACEHOLDER
SU_TH_AT = SU_TH_AT_PLACEHOLDER
SU_TH_IS = SU_TH_IS_PLACEHOLDER
SU_TT_AT = SU_TT_AT_PLACEHOLDER
SU_TT_IS = SU_TT_IS_PLACEHOLDER
SU_AH_AT = SU_AH_AT_PLACEHOLDER
SU_AH_IS = SU_AH_IS_PLACEHOLDER
SU_AT_AT = SU_AT_AT_PLACEHOLDER
SU_AT_IS = SU_AT_IS_PLACEHOLDER
SU_AL_AT = SU_AL_AT_PLACEHOLDER
SU_AL_IS = SU_AL_IS_PLACEHOLDER
SU_TAG_OP = SU_TAG_OP_PLACEHOLDER
SF_H_AT = SF_H_AT_PLACEHOLDER
SF_H_IS = SF_H_IS_PLACEHOLDER
SF_T_AT = SF_T_AT_PLACEHOLDER
SF_T_IS = SF_T_IS_PLACEHOLDER
SF_TAG_TIP = SF_TAG_TIP_PLACEHOLDER
FX_KFSUCC0 = FX_KFSUCC0_PLACEHOLDER
FX_KFSUCC1 = FX_KFSUCC1_PLACEHOLDER
RL_W1_AT = RL_W1_AT_PLACEHOLDER
RL_W1_IS = RL_W1_IS_PLACEHOLDER
RL_W2_AT = RL_W2_AT_PLACEHOLDER
RL_W2_IS = RL_W2_IS_PLACEHOLDER
RL_W3_AT = RL_W3_AT_PLACEHOLDER
RL_W3_IS = RL_W3_IS_PLACEHOLDER
RL_W4_AT = RL_W4_AT_PLACEHOLDER
RL_W4_IS = RL_W4_IS_PLACEHOLDER
RL_TAG_B = RL_TAG_B_PLACEHOLDER
RL_TAG_C = RL_TAG_C_PLACEHOLDER
RL_TAG_D = RL_TAG_D_PLACEHOLDER
RL_TAG_OUT = RL_TAG_OUT_PLACEHOLDER
RL_R0 = RL_R0_PLACEHOLDER
FX_KREL0 = FX_KREL0_PLACEHOLDER
FX_KREL1 = FX_KREL1_PLACEHOLDER
FX_KAUTH0 = FX_KAUTH0_PLACEHOLDER
FX_KAUTH1 = FX_KAUTH1_PLACEHOLDER
FX_NET0 = FX_NET0_PLACEHOLDER
FX_NET1 = FX_NET1_PLACEHOLDER
# Route position p of the draw code c is member EF_ROUTE[5 c + p] of the sorted set.
EF_ROUTE = EF_ROUTE_PLACEHOLDER
EF_CLAIM_LEN = 50137
EF_PREFIX = 294
EF_WORDS = 3115
# The claim's fixed bytes: its header, the body's envelope, the algorithm and key length, the signature's header.
EF_FIXED_AT = [0, 1, 2, 3, 4, 5, 6, 175, 176, 177, 178, 179, 180, 277, 278, 279, 280]
EF_FIXED = [10, 146, 2, 0, 27, 0, 2, 0, 2, 0, 0, 0, 64, 18, 192, 133, 3]
EF_INDEX_ONE = 72057594037927936


# ======================================================================== finality: functions

def ef_bytes(tab, m, at: Const, n: Const):
    # n hinted bytes (stream ef_bytes, in cells of up to 16) as patterns at byte `at` of m.
    for c in unroll(0, (n + 15) // 16):
        v = hint_witness("ef_bytes")
        if const((16 * c + 15) // n == 0):
            fo_put_bytes(tab, m, at + 16 * c, v, 16)
        else:
            fo_put_bytes(tab, m, at + 16 * c, v, n - 16 * c)
    return


def ef_pow2k(x, k: Const):
    # x^(2^k).
    y = x
    for i in unroll(0, k):
        y = y * y
    return y


def ef_copy(dst, at: Const, src, from_: Const, n: Const):
    for k in unroll(0, n):
        dst[GEN ** (at + k)] = src[GEN ** (from_ + k)]
    return


def ef_cell(m, at: Const):
    # The cell of the 16 bytes whose patterns m holds from byte `at`.
    lo = 0
    hi = 0
    for k in unroll(0, 8):
        lo = lo + m[GEN ** (at + k)] * GEN ** (8 * k)
        hi = hi + m[GEN ** (at + 8 + k)] * GEN ** (8 * k)
    return lo + Y_TOWER * hi


def ef_same32(m, at: Const, d0, d1):
    # The 32 bytes at `at` of m are the value (d0, d1).
    a = ef_cell(m, at)
    b = ef_cell(m, at + 16)
    assert a == d0
    assert b == d1
    return


def ef_nonzero(x):
    # x is not zero: its inverse is hinted.
    w = hint_witness("ef_inv")
    assert x * w == 1
    return


def ef_chunk(pc, ctr, nbk, last_len, endfl):
    # The chaining value of one BLAKE3 chunk of nbk = g^(blocks) blocks, the cells from pc, its last block last_len
    # bytes long, its counter ctr; not the root.
    cb = HeapBuf(34)
    cb[1] = B3_IV0
    cb[GEN] = B3_IV1
    for jg in mul_range(1, nbk):
        pb = pc * ef_pow2k(jg, 2)
        mc = StackBuf(4)
        mc[0] = pb[1]
        mc[1] = pb[GEN]
        mc[2] = pb[GEN ** 2]
        mc[3] = pb[GEN ** 3]
        fl = HeapBuf(3)
        if jg == 1:
            fl[1] = 1
        else:
            fl[1] = 0
        if jg * GEN == nbk:
            fl[GEN] = endfl
            fl[GEN ** 2] = last_len
        else:
            fl[GEN] = 0
            fl[GEN ** 2] = 64
        j2 = jg * jg
        cv = StackBuf(2)
        cv[0] = cb[j2]
        cv[1] = cb[j2 * GEN]
        md = StackBuf(1)
        md[0] = (fl[GEN ** 2] + (fl[1] + fl[GEN]) * TWO_32) * Y_TOWER + ctr
        nxt = StackBuf(2)
        blake3(mc[0:2], mc[2:4], cv, md[0], nxt)
        cb[j2 * GEN ** 2] = nxt[0]
        cb[j2 * GEN ** 3] = nxt[1]
    k2 = nbk * nbk
    o = StackBuf(2)
    o[0] = cb[k2]
    o[1] = cb[k2 * GEN]
    return o


def ef_parent(l0, l1, r0, r1, root: Const):
    m = StackBuf(4)
    m[0] = l0
    m[1] = l1
    m[2] = r0
    m[3] = r1
    cv = StackBuf(2)
    cv[0] = B3_IV0
    cv[1] = B3_IV1
    o = StackBuf(2)
    if const(root == 1):
        blake3(m[0:2], m[2:4], cv, const((64 + 12 * TWO_32) * Y_TOWER), o)
    else:
        blake3(m[0:2], m[2:4], cv, const((64 + 4 * TWO_32) * Y_TOWER), o)
    return o


def ef_subtree(ch, base: Const, k: Const):
    # The BLAKE3 parent over the 2^k chunk values from chunk `base`, not the root.
    lv = StackBuf(128)
    for i in unroll(0, 2 ** (k + 1)):
        lv[i] = ch[GEN ** (2 * base + i)]
    for l in unroll(0, k):
        for i in unroll(0, 2 ** (k - l - 1)):
            o = ef_parent(lv[2 * (2 ** (k + 1) - 2 ** (k - l + 1)) + 4 * i], lv[2 * (2 ** (k + 1) - 2 ** (k - l + 1)) + 4 * i + 1], lv[2 * (2 ** (k + 1) - 2 ** (k - l + 1)) + 4 * i + 2], lv[2 * (2 ** (k + 1) - 2 ** (k - l + 1)) + 4 * i + 3], 0)
            lv[2 * (2 ** (k + 1) - 2 ** (k - l)) + 2 * i] = o[0]
            lv[2 * (2 ** (k + 1) - 2 ** (k - l)) + 2 * i + 1] = o[1]
    t = StackBuf(2)
    t[0] = lv[2 * (2 ** (k + 1) - 2)]
    t[1] = lv[2 * (2 ** (k + 1) - 2) + 1]
    return t


def ef_run(b0, b1, d0, d1):
    # h = H(DSM/storage/cell-run/v1, before || digest), fact_open's arrangement.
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
    return h


def ef_leaf(tab, ix, h0, h1):
    # Leaf(H(DSM/storage/cell-leaf/v1, u64be(index) || h)), the index's big-endian bytes the cell ix's low limb.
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
    la, lb, lc = fo_split(tab, lv[0], lv[1])
    sl = [FO_SMT_LEAF_C0 + la * FO_AT13, lb, lc, 0]
    n0 = StackBuf(2)
    blake3(sl[0:2], sl[2:4], iv, FO_MD_45_ONLY, n0)
    return n0


def ef_fold(tab, a0, a1, kb):
    # The 256 levels over the cell's leaf key, deepest first (fact_open's order); siblings from stream fo_sibling.
    for j in unroll(0, 128):
        a0, a1 = fo_level(tab, a0, a1, kb[GEN ** (128 + 8 * (15 - j // 8) + j % 8)])
    for j in unroll(0, 128):
        a0, a1 = fo_level(tab, a0, a1, kb[GEN ** (8 * (15 - j // 8) + j % 8)])
    o = StackBuf(2)
    o[0] = a0
    o[1] = a1
    return o


def ef_cycle(tab, m, at: Const):
    # A cycle index hinted (stream ef_cycle) as its 8 big-endian bytes at `at` of m; returns g^cycle.
    v = hint_witness("ef_cycle")
    d = StackBuf(8)
    hint_windows_exponent(d, v, 0, 8, 8, 0)
    lo = 0
    g = 1
    for k in unroll(0, 8):
        dk = d[k]
        assert log(dk) < 256
        pk = tab[dk]
        m[GEN ** (at + k)] = pk
        lo = lo + pk * GEN ** (8 * k)
        g = g * ef_pow2k(dk, 8 * (7 - k))
    assert lo == v
    return g


def ef_digest(tab, mp, root0, root1):
    # A ByteCommit's digest (storage_cell::ByteCommit::digest) for the member whose patterns mp holds, with this
    # root, and its chain link: at cycle 1 the zero parent, else a parent ByteCommit of the same member one cycle
    # before, whose digest is the parent digest (flag in stream ef_first).
    mc = HeapBuf(128)
    pm = HeapBuf(128)
    for k in unroll(0, len(FO_TAG_COMMIT)):
        mc[GEN ** (0 + k)] = FO_TAG_COMMIT[k]
    mc[GEN ** len(FO_TAG_COMMIT)] = 0
    mc[GEN ** (len(FO_TAG_COMMIT) + 1)] = FO_MEMBER_LEN
    ef_copy(mc, len(FO_TAG_COMMIT) + 2, mp, 0, FO_MEMBER_LEN)
    gc = ef_cycle(tab, mc, len(FO_TAG_COMMIT) + 2 + FO_MEMBER_LEN)
    fo_put32(tab, mc, len(FO_TAG_COMMIT) + 10 + FO_MEMBER_LEN, root0, root1)
    bu = hint_witness("ef_used")
    fo_put_bytes(tab, mc, len(FO_TAG_COMMIT) + 42 + FO_MEMBER_LEN, bu, 8)
    pd = StackBuf(2)
    hint_witness(pd, "ef_parent")
    fo_put32(tab, mc, len(FO_TAG_COMMIT) + 50 + FO_MEMBER_LEN, pd[0], pd[1])
    x0, x1 = fo_hash(mc, len(FO_TAG_COMMIT) + 82 + FO_MEMBER_LEN)
    first = hint_witness("ef_first")
    if first == 1:
        assert gc == GEN
        assert pd[0] == 0
        assert pd[1] == 0
    else:
        assert first == 0
        for k in unroll(0, len(FO_TAG_COMMIT)):
            pm[GEN ** (0 + k)] = FO_TAG_COMMIT[k]
        pm[GEN ** len(FO_TAG_COMMIT)] = 0
        pm[GEN ** (len(FO_TAG_COMMIT) + 1)] = FO_MEMBER_LEN
        ef_copy(pm, len(FO_TAG_COMMIT) + 2, mp, 0, FO_MEMBER_LEN)
        gp = ef_cycle(tab, pm, len(FO_TAG_COMMIT) + 2 + FO_MEMBER_LEN)
        ef_nonzero(gp + 1)
        ef_nonzero(gc + 1)
        assert gc == gp * GEN
        pr = StackBuf(2)
        hint_witness(pr, "ef_parent")
        fo_put32(tab, pm, len(FO_TAG_COMMIT) + 10 + FO_MEMBER_LEN, pr[0], pr[1])
        pu = hint_witness("ef_used")
        fo_put_bytes(tab, pm, len(FO_TAG_COMMIT) + 42 + FO_MEMBER_LEN, pu, 8)
        pp = StackBuf(2)
        hint_witness(pp, "ef_parent")
        fo_put32(tab, pm, len(FO_TAG_COMMIT) + 50 + FO_MEMBER_LEN, pp[0], pp[1])
        y0, y1 = fo_hash(pm, len(FO_TAG_COMMIT) + 82 + FO_MEMBER_LEN)
        assert y0 == pd[0]
        assert y1 == pd[1]
    o = StackBuf(2)
    o[0] = x0
    o[1] = x1
    return o


def ef_draw(tab, s0, s1, i: Const):
    # Fisher-Yates draw i (bound i + 1) at counter 0: g^j for j = w mod (i + 1), w the first 8 bytes of
    # H(fy-prf tag, s || u32be(i) || u32be(0)), big-endian. 256 is 1 mod 5 and mod 3, so w mod 5 and w mod 3 are the
    # byte sum's; 4 and 2 divide 256, so w mod 4 and w mod 2 are its last byte's. For bounds 5 and 3 a word below
    # 2^64 mod (i + 1) = 1, the word 0, is rejected: refused here.
    m = HeapBuf(64)
    for k in unroll(0, len(EF_TAG_FY)):
        m[GEN ** (0 + k)] = EF_TAG_FY[k]
    fo_put32(tab, m, len(EF_TAG_FY), s0, s1)
    m[GEN ** (len(EF_TAG_FY) + 32 + 0)] = 0
    m[GEN ** (len(EF_TAG_FY) + 32 + 1)] = 0
    m[GEN ** (len(EF_TAG_FY) + 32 + 2)] = 0
    m[GEN ** (len(EF_TAG_FY) + 32 + 3)] = i
    m[GEN ** (len(EF_TAG_FY) + 32 + 4)] = 0
    m[GEN ** (len(EF_TAG_FY) + 32 + 5)] = 0
    m[GEN ** (len(EF_TAG_FY) + 32 + 6)] = 0
    m[GEN ** (len(EF_TAG_FY) + 32 + 7)] = 0
    w0, w1 = fo_hash(m, len(EF_TAG_FY) + 40)
    l = fo_limbs(w0)
    d = StackBuf(8)
    hint_windows_exponent(d, l[0], 0, 8, 8, 0)
    lo = 0
    sm = 1
    for k in unroll(0, 8):
        dk = d[k]
        assert log(dk) < 256
        lo = lo + tab[dk] * GEN ** (8 * k)
        sm = sm * dk
    assert lo == l[0]
    jt = StackBuf(2)
    hint_witness(jt, "ef_draw")
    j = jt[0]
    t = jt[1]
    if const(i == 4):
        ef_nonzero(sm + 1)
        assert log(j) < 5
        assert log(t) < 512
        assert sm == ef_pow2k(t, 2) * t * j
    if const(i == 3):
        assert log(j) < 4
        assert log(t) < 64
        assert d[7] == ef_pow2k(t, 2) * j
    if const(i == 2):
        ef_nonzero(sm + 1)
        assert log(j) < 3
        assert log(t) < 1024
        assert sm == t * t * t * j
    if const(i == 1):
        assert log(j) < 2
        assert log(t) < 128
        assert d[7] == t * t * j
    return j


# ======================================================================== finality: main

def ef_carry(tab, step, sd0, sd1, carry):
    sm = HeapBuf(256)
    mp = HeapBuf(80)
    cm = HeapBuf(EF_PREFIX)
    dm = HeapBuf(128)
    km = HeapBuf(128)
    lkm = HeapBuf(128)
    kb = HeapBuf(256)
    im = HeapBuf(128)
    sd = HeapBuf(160)
    rt = HeapBuf(600)
    ep = HeapBuf(400)
    eb = HeapBuf(3141)
    tl = HeapBuf(16)
    ip = HeapBuf(32)
    ct = HeapBuf(50)
    ich = HeapBuf(98)
    i0 = HeapBuf(64)
    i48 = HeapBuf(64)
    ech = HeapBuf(98)
    lt = HeapBuf(16)
    l49 = HeapBuf(8)
    am = HeapBuf(256)
    tps = HeapBuf(320)
    s49s = HeapBuf(32)
    vws = HeapBuf(4)
    sgm = HeapBuf(320)
    om = HeapBuf(544)
    fab = HeapBuf(28)
    fsb = HeapBuf(32)
    fub = HeapBuf(12)
    fm = HeapBuf(465)
    frb = HeapBuf(24)
    fsr = HeapBuf(16)
    oh = HeapBuf(2)
    ov = HeapBuf(16)
    au = HeapBuf(12)
    # The step it merges: a step, never a carry.
    assert step[GEN ** 0] == 2

    # ---- the pinned set: five members (ids of FO_MEMBER_LEN bytes, patterns in mp at stride 16) and their
    # incarnations; its id. A list that is not the set's ascending order hashes to another id.
    for k in unroll(0, len(EF_TAG_SET)):
        sm[GEN ** (0 + k)] = EF_TAG_SET[k]
    sm[GEN ** (len(EF_TAG_SET) + 0)] = 0
    sm[GEN ** (len(EF_TAG_SET) + 1)] = 2
    sm[GEN ** (len(EF_TAG_SET) + 2)] = 0
    sm[GEN ** (len(EF_TAG_SET) + 3)] = 3
    sm[GEN ** (len(EF_TAG_SET) + 4)] = 0
    sm[GEN ** (len(EF_TAG_SET) + 5)] = 0
    sm[GEN ** (len(EF_TAG_SET) + 6)] = 0
    sm[GEN ** (len(EF_TAG_SET) + 7)] = 5
    for i in unroll(0, 5):
        at = len(EF_TAG_SET) + 8 + i * (4 + FO_MEMBER_LEN + 32)
        sm[GEN ** (at + 0)] = 0
        sm[GEN ** (at + 1)] = 0
        sm[GEN ** (at + 2)] = 0
        sm[GEN ** (at + 3)] = FO_MEMBER_LEN
        mv = hint_witness("ef_member")
        fo_put_bytes(tab, sm, at + 4, mv, FO_MEMBER_LEN)
        ef_copy(mp, 16 * i, sm, at + 4, FO_MEMBER_LEN)
        inc = StackBuf(2)
        hint_witness(inc, "ef_incarnation")
        fo_put32(tab, sm, at + 4 + FO_MEMBER_LEN, inc[0], inc[1])
    set0, set1 = fo_hash(sm, len(EF_TAG_SET) + 8 + 5 * (4 + FO_MEMBER_LEN + 32))
    assert set0 == step[GEN ** 2]
    assert set1 == step[GEN ** 3]

    # ---- the claim's first 294 bytes, byte by byte; its fixed bytes; its device id.
    ef_bytes(tab, cm, 0, EF_PREFIX)
    for f in unroll(0, len(EF_FIXED)):
        assert cm[GEN ** EF_FIXED_AT[f]] == EF_FIXED[f]
    for k in unroll(0, len(EF_TAG_DEVID)):
        dm[GEN ** (0 + k)] = EF_TAG_DEVID[k]
    ef_copy(dm, len(EF_TAG_DEVID), cm, 181, 96)
    dv0, dv1 = fo_hash(dm, len(EF_TAG_DEVID) + 96)
    ef_same32(cm, 39, dv0, dv1)
    # The claim names the step: its network, genesis, device, position, root after and manifest.
    ef_same32(cm, 7, step[GEN ** 4], step[GEN ** 5])
    ef_same32(cm, 39, step[GEN ** 6], step[GEN ** 7])
    ef_same32(cm, 79, step[GEN ** 10], step[GEN ** 11])
    ef_same32(cm, 111, step[GEN ** 22], step[GEN ** 23])
    ef_same32(cm, 143, step[GEN ** 2], step[GEN ** 3])
    qv = 0
    for k in unroll(0, 8):
        qv = qv + cm[GEN ** (71 + k)] * GEN ** (8 * (7 - k))
    assert qv == step[GEN ** 1]

    # ---- the cell: K = H(root-key tag, G || DevID || q), with G, DevID and q the claim's own.
    for k in unroll(0, len(EF_TAG_ROOT_KEY)):
        km[GEN ** (0 + k)] = EF_TAG_ROOT_KEY[k]
    ef_copy(km, len(EF_TAG_ROOT_KEY), cm, 7, 72)
    k0, k1 = fo_hash(km, len(EF_TAG_ROOT_KEY) + 72)
    for k in unroll(0, len(FO_TAG_LEAF_KEY)):
        lkm[GEN ** (0 + k)] = FO_TAG_LEAF_KEY[k]
    for k in unroll(0, len(FO_NS)):
        lkm[GEN ** (len(FO_TAG_LEAF_KEY) + k)] = FO_NS[k]
    fo_put32(tab, lkm, len(FO_TAG_LEAF_KEY) + len(FO_NS), k0, k1)
    lk0, lk1 = fo_hash(lkm, len(FO_TAG_LEAF_KEY) + len(FO_NS) + 32)
    kb0 = fo_bits128(lk0)
    kb1 = fo_bits128(lk1)
    for i in unroll(0, 128):
        kb[GEN ** i] = kb0[i]
        kb[GEN ** (128 + i)] = kb1[i]
    for k in unroll(0, len(EF_TAG_RUN_INIT)):
        im[GEN ** (0 + k)] = EF_TAG_RUN_INIT[k]
    for k in unroll(0, len(FO_NS)):
        im[GEN ** (len(EF_TAG_RUN_INIT) + k)] = FO_NS[k]
    fo_put32(tab, im, len(EF_TAG_RUN_INIT) + len(FO_NS), k0, k1)
    h00, h01 = fo_hash(im, len(EF_TAG_RUN_INIT) + len(FO_NS) + 32)

    # ---- the route: the seed from the parent root, four draws, the permutation they make.
    # The route is seeded from the root the step extends: the root its parent carry proved.
    pr = StackBuf(2)
    pr[0] = step[GEN ** 8]
    pr[1] = step[GEN ** 9]
    for k in unroll(0, len(EF_TAG_SEED)):
        sd[GEN ** (0 + k)] = EF_TAG_SEED[k]
    ef_copy(sd, len(EF_TAG_SEED), cm, 7, 72)
    fo_put32(tab, sd, len(EF_TAG_SEED) + 72, pr[0], pr[1])
    s0, s1 = fo_hash(sd, len(EF_TAG_SEED) + 104)
    j4 = ef_draw(tab, s0, s1, 4)
    j3 = ef_draw(tab, s0, s1, 3)
    j2 = ef_draw(tab, s0, s1, 2)
    j1 = ef_draw(tab, s0, s1, 1)
    code = ef_pow2k(j4, 4) * ef_pow2k(j4, 3) * ef_pow2k(j3, 2) * j3 * j3 * j2 * j2 * j1
    for c in unroll(0, 600):
        rt[GEN ** c] = GEN ** EF_ROUTE[c]
    c5 = ef_pow2k(code, 2) * code
    # The leader's patterns, and the two later positions with theirs.
    ml = mp * ef_pow2k(rt[c5], 4)
    ps = StackBuf(2)
    hint_witness(ps, "ef_positions")
    pa = ps[0]
    pb = ps[1]
    da = hint_witness("ef_gap")
    db = hint_witness("ef_gap")
    assert log(da) < 4
    assert pa == da * GEN
    assert log(db) < 3
    assert pb == pa * db * GEN
    assert log(pb) < 5

    # ---- the claim's cells. eb holds a copy's cells 0 .. 3139: the tag, the head, the claim to its last 3 bytes.
    for k in unroll(0, len(EF_TAG_ENTRY)):
        ep[GEN ** (0 + k)] = EF_TAG_ENTRY[k]
    ep[GEN ** (26 + 0)] = 10
    ep[GEN ** (26 + 1)] = 40
    for k in unroll(0, len(FO_NS)):
        ep[GEN ** (28 + k)] = FO_NS[k]
    ep[GEN ** (68 + 0)] = 18
    ep[GEN ** (68 + 1)] = 32
    fo_put32(tab, ep, 70, k0, k1)
    ep[GEN ** (102 + 0)] = 26
    ep[GEN ** (102 + 1)] = 217
    ep[GEN ** (102 + 2)] = 135
    ep[GEN ** (102 + 3)] = 3
    ef_copy(ep, 106, cm, 0, EF_PREFIX)
    for c in unroll(0, 25):
        eb[GEN ** c] = ef_cell(ep, 16 * c)
    hint_witness(eb[25 : 25 + EF_WORDS], "ef_words")
    ef_bytes(tab, tl, 0, 3)

    # ---- the claim's id: I's 49 chunks. Chunk 0 and chunk 48 are assembled; chunks 1 .. 47 are eb from cell 5.
    for k in unroll(0, len(EF_TAG_ENTRY)):
        ip[GEN ** (0 + k)] = EF_TAG_ENTRY[k]
    ef_copy(ip, 26, cm, 0, 6)
    for c in unroll(0, 50):
        ct[GEN ** c] = c
    i0[1] = ef_cell(ip, 0)
    i0[GEN] = ef_cell(ip, 16)
    for c in unroll(2, 64):
        i0[GEN ** c] = eb[GEN ** (c + 5)]
    o = ef_chunk(i0, 0, GEN ** 16, 64, 2)
    ich[1] = o[0]
    ich[GEN] = o[1]
    ib = eb * GEN ** 5
    for cg in mul_range(GEN, GEN ** 48):
        o = ef_chunk(ib * ef_pow2k(cg, 6), ct[cg], GEN ** 16, 64, 2)
        c2 = cg * cg
        ich[c2] = o[0]
        ich[c2 * GEN] = o[1]
    for c in unroll(0, 63):
        i48[GEN ** c] = eb[GEN ** (3077 + c)]
    for k in unroll(3, 16):
        tl[GEN ** k] = 0
    i48[GEN ** 63] = ef_cell(tl, 0)
    o = ef_chunk(i48, 48, GEN ** 16, 51, 2)
    ich[GEN ** 96] = o[0]
    ich[GEN ** 97] = o[1]
    ia = ef_subtree(ich, 0, 5)
    ibt = ef_subtree(ich, 32, 4)
    ir = ef_parent(ibt[0], ibt[1], ich[GEN ** 96], ich[GEN ** 97], 0)
    cid = ef_parent(ia[0], ia[1], ir[0], ir[1], 1)

    # ---- every copy's first 49 chunks, once.
    for cg in mul_range(1, GEN ** 49):
        o = ef_chunk(eb * ef_pow2k(cg, 6), ct[cg], GEN ** 16, 64, 2)
        c2 = cg * cg
        ech[c2] = o[0]
        ech[c2 * GEN] = o[1]
    ea = ef_subtree(ech, 0, 5)
    ebt = ef_subtree(ech, 32, 4)

    # ---- the leader's copy: its chunk 49 is cells 3136 .. 3139, then the claim's last 3 bytes and its seat field.
    ef_copy(lt, 0, tl, 0, 3)
    lt[GEN ** (3 + 0)] = 34
    lt[GEN ** (3 + 1)] = FO_MEMBER_LEN
    ef_copy(lt, 5, ml, 0, FO_MEMBER_LEN)
    lt[GEN ** (5 + FO_MEMBER_LEN + 0)] = 0
    for c in unroll(0, 4):
        l49[GEN ** c] = eb[GEN ** (3136 + c)]
    l49[GEN ** 4] = ef_cell(lt, 0)
    for c in unroll(5, 8):
        l49[GEN ** c] = 0
    o = ef_chunk(l49, 49, GEN ** 2, 15, 2)
    x = ef_parent(ech[GEN ** 96], ech[GEN ** 97], o[0], o[1], 0)
    r = ef_parent(ebt[0], ebt[1], x[0], x[1], 0)
    d = ef_parent(ea[0], ea[1], r[0], r[1], 1)
    h1 = ef_run(h00, h01, d[0], d[1])
    hl = ef_leaf(tab, EF_INDEX_ONE, h1[0], h1[1])
    rl = ef_fold(tab, hl[0], hl[1], kb)
    xl = ef_digest(tab, ml, rl[0], rl[1])

    # ---- the anchors' message: the leader's ByteCommit, then each later seat's own and its view of the leader's.
    for k in unroll(0, len(EF_TAG_ANCHORS)):
        am[GEN ** (0 + k)] = EF_TAG_ANCHORS[k]
    fo_put32(tab, am, len(EF_TAG_ANCHORS), xl[0], xl[1])

    # ---- the two later copies.
    for s in unroll(0, 2):
        if const(s == 0):
            p = pa
        else:
            p = pb
        mpp = mp * ef_pow2k(rt[c5 * p], 4)
        tp = tps * GEN ** (160 * s)
        ef_copy(tp, 0, tl, 0, 3)
        tp[GEN ** (3 + 0)] = 34
        tp[GEN ** (3 + 1)] = FO_MEMBER_LEN
        ef_copy(tp, 5, mpp, 0, FO_MEMBER_LEN)
        tp[GEN ** (5 + FO_MEMBER_LEN + 0)] = 40
        tp[GEN ** (6 + FO_MEMBER_LEN)] = tab[p]
        tp[GEN ** (7 + FO_MEMBER_LEN + 0)] = 50
        tp[GEN ** (7 + FO_MEMBER_LEN + 1)] = 126
        tp[GEN ** (7 + FO_MEMBER_LEN + 2)] = 10
        tp[GEN ** (7 + FO_MEMBER_LEN + 3)] = 124
        tp[GEN ** (7 + FO_MEMBER_LEN + 4)] = 10
        tp[GEN ** (7 + FO_MEMBER_LEN + 5)] = FO_MEMBER_LEN
        ef_copy(tp, 13 + FO_MEMBER_LEN, ml, 0, FO_MEMBER_LEN)
        tp[GEN ** (13 + 2 * FO_MEMBER_LEN + 0)] = 18
        tp[GEN ** (13 + 2 * FO_MEMBER_LEN + 1)] = 40
        for k in unroll(0, len(FO_NS)):
            tp[GEN ** (15 + 2 * FO_MEMBER_LEN + k)] = FO_NS[k]
        tp[GEN ** (55 + 2 * FO_MEMBER_LEN + 0)] = 26
        tp[GEN ** (55 + 2 * FO_MEMBER_LEN + 1)] = 32
        fo_put32(tab, tp, 57 + 2 * FO_MEMBER_LEN, k0, k1)
        tp[GEN ** (89 + 2 * FO_MEMBER_LEN + 0)] = 32
        tp[GEN ** (89 + 2 * FO_MEMBER_LEN + 1)] = 1
        tp[GEN ** (89 + 2 * FO_MEMBER_LEN + 2)] = 42
        tp[GEN ** (89 + 2 * FO_MEMBER_LEN + 3)] = 32
        fo_put32(tab, tp, 93 + 2 * FO_MEMBER_LEN, h1[0], h1[1])
        for k in unroll(125 + 2 * FO_MEMBER_LEN, 160):
            tp[GEN ** k] = 0
        s49 = s49s * GEN ** (16 * s)
        for c in unroll(0, 4):
            s49[GEN ** c] = eb[GEN ** (3136 + c)]
        for c in unroll(0, 10):
            s49[GEN ** (4 + c)] = ef_cell(tp, 16 * c)
        for c in unroll(14, 16):
            s49[GEN ** c] = 0
        o = ef_chunk(s49, 49, GEN ** 4, 17, 2)
        x = ef_parent(ech[GEN ** 96], ech[GEN ** 97], o[0], o[1], 0)
        r = ef_parent(ebt[0], ebt[1], x[0], x[1], 0)
        d = ef_parent(ea[0], ea[1], r[0], r[1], 1)
        # Its index at the seat: 1 after the cell's initial hash, or a later index after a hinted running hash.
        ix = hint_witness("ef_index")
        assert_in_k(ix, ix)
        bf = StackBuf(2)
        hint_witness(bf, "ef_before")
        one = hint_witness("ef_first")
        if one == 1:
            assert ix == EF_INDEX_ONE
            assert bf[0] == h00
            assert bf[1] == h01
        else:
            assert one == 0
            ef_nonzero(ix + EF_INDEX_ONE)
            ef_nonzero(ix)
        hs = ef_run(bf[0], bf[1], d[0], d[1])
        lf = ef_leaf(tab, ix, hs[0], hs[1])
        rs = ef_fold(tab, lf[0], lf[1], kb)
        xs = ef_digest(tab, mpp, rs[0], rs[1])
        fo_put32(tab, am, len(EF_TAG_ANCHORS) + 32 + 64 * s, xs[0], xs[1])
        # Its view of the leader: the leader's own ByteCommit, or another of the leader's opening the same leaf.
        seen = hint_witness("ef_first")
        vw = vws * GEN ** (2 * s)
        if seen == 1:
            vw[1] = xl[0]
            vw[GEN] = xl[1]
        else:
            assert seen == 0
            rv = ef_fold(tab, hl[0], hl[1], kb)
            xv = ef_digest(tab, ml, rv[0], rv[1])
            vw[1] = xv[0]
            vw[GEN] = xv[1]
        fo_put32(tab, am, len(EF_TAG_ANCHORS) + 64 + 64 * s, vw[1], vw[GEN])
    an0, an1 = fo_hash(am, len(EF_TAG_ANCHORS) + 160)

    # ---- what stays owed, as a list of facts. The claimant's signing digest of the claim's body:
    for k in unroll(0, len(EF_TAG_SIGN)):
        sgm[GEN ** k] = EF_TAG_SIGN[k]
    ef_copy(sgm, len(EF_TAG_SIGN), cm, 3, 274)
    sg0, sg1 = fo_hash(sgm, len(EF_TAG_SIGN) + 274)
    # The step's owed statement, opened: Core's fields, the hinted ones bound by the hash equal to the step's cell.
    # ov: C, the substrate signing digest, the successor's address, the authority evidence's address, the witness's
    # address (two cells each); then a transfer's cleared digest, recipient device and genesis, or a faucet claim's
    # release address, release signing digest and entry signing digest. The kind is the statement's tag's.
    hint_witness(ov[0:16], "ef_owed")
    assert ov[GEN ** 8] == step[GEN ** 18]
    assert ov[GEN ** 9] == step[GEN ** 19]
    kind = hint_witness("ef_kind")
    assert kind * kind == kind
    # The claim's key, as cells; the authority's root key, delegated key and the two signing digests, hinted (au)
    # and bound by the authority fact.
    hint_witness(au[0:12], "ef_authority")
    ky = StackBuf(4)
    for k in unroll(0, 4):
        ky[k] = ef_cell(cm, 181 + 16 * k)
    # F_auth: the evidence at the authority address proves the claim's key for G, DevID at the authority position.
    fab[1] = FX_KAUTH0
    fab[GEN] = FX_KAUTH1
    fab[GEN ** 2] = ov[GEN ** 6]
    fab[GEN ** 3] = ov[GEN ** 7]
    for i in unroll(4, 8):
        fab[GEN ** i] = step[GEN ** i]
    fab[GEN ** 8] = step[GEN ** 24]
    fab[GEN ** 9] = step[GEN ** 25]
    fab[GEN ** 10] = FX_NET0
    fab[GEN ** 11] = FX_NET1
    for k in unroll(0, 4):
        fab[GEN ** (12 + k)] = ky[k]
    for k in unroll(0, 12):
        fab[GEN ** (16 + k)] = au[GEN ** k]
    fa = ef_chunk(fab, 0, GEN ** 7, 64, 10)
    # F_spx: the root key's delegation, the delegated key's transition, the device's successor, the claim.
    for k in unroll(0, 4):
        fsb[GEN ** (2 + k)] = au[GEN ** k]
        fsb[GEN ** (10 + k)] = au[GEN ** (4 + k)]
        fsb[GEN ** (18 + k)] = ky[k]
        fsb[GEN ** (26 + k)] = ky[k]
    fsb[GEN ** 6] = au[GEN ** 8]
    fsb[GEN ** 7] = au[GEN ** 9]
    fsb[GEN ** 14] = au[GEN ** 10]
    fsb[GEN ** 15] = au[GEN ** 11]
    fsb[GEN ** 22] = ov[GEN ** 2]
    fsb[GEN ** 23] = ov[GEN ** 3]
    fsb[GEN ** 30] = sg0
    fsb[GEN ** 31] = sg1
    for f in unroll(0, 4):
        fsb[GEN ** (8 * f)] = FX_KSPX0
        fsb[GEN ** (8 * f + 1)] = FX_KSPX1
    f1 = ef_chunk(fsb, 0, GEN ** 2, 64, 10)
    f2 = ef_chunk(fsb * GEN ** 8, 0, GEN ** 2, 64, 10)
    f3 = ef_chunk(fsb * GEN ** 16, 0, GEN ** 2, 64, 10)
    f4 = ef_chunk(fsb * GEN ** 24, 0, GEN ** 2, 64, 10)
    # The authority is proven once per authority fact: when the parent carry's (the step's cells 20-21) is this one,
    # the same evidence at the same address proved this key for this register, and its three facts are not owed
    # again. Otherwise they are listed first.
    inh = hint_witness("ef_inherit")
    assert inh * inh == inh
    if kind == 1:
        # A faucet claim's statement (es_faucet).
        for k in unroll(0, 33):
            fm[GEN ** k] = EF_TAG_FAUCET[k]
        fo_put32(tab, fm, 33, step[GEN ** 4], step[GEN ** 5])
        fo_put32(tab, fm, 65, step[GEN ** 6], step[GEN ** 7])
        ef_copy(fm, 97, cm, 71, 8)
        fo_put32(tab, fm, 105, step[GEN ** 8], step[GEN ** 9])
        fo_put32(tab, fm, 137, step[GEN ** 10], step[GEN ** 11])
        fo_put32(tab, fm, 169, step[GEN ** 22], step[GEN ** 23])
        fo_put32(tab, fm, 201, step[GEN ** 16], step[GEN ** 17])
        fo_put32(tab, fm, 233, ov[1], ov[GEN])
        fo_put32(tab, fm, 265, ov[GEN ** 2], ov[GEN ** 3])
        fo_put32(tab, fm, 297, ov[GEN ** 4], ov[GEN ** 5])
        fo_put32(tab, fm, 329, step[GEN ** 24], step[GEN ** 25])
        fo_put32(tab, fm, 361, ov[GEN ** 6], ov[GEN ** 7])
        fo_put32(tab, fm, 393, step[GEN ** 18], step[GEN ** 19])
        gen = hint_witness("ef_generation")
        fo_put_bytes(tab, fm, 425, gen, 8)
        fo_put32(tab, fm, 433, ov[GEN ** 10], ov[GEN ** 11])
        fs0, fs1 = fo_hash(fm, 465)
        assert fs0 == step[GEN ** 32]
        assert fs1 == step[GEN ** 33]
        # F_succ of a faucet claim: the evidence at the successor address carries C and the step's operation digest,
        # the faucet claim of the network's reserve at the generation the step names.
        fub[1] = FX_KFSUCC0
        fub[GEN] = FX_KFSUCC1
        fub[GEN ** 2] = ov[GEN ** 4]
        fub[GEN ** 3] = ov[GEN ** 5]
        fub[GEN ** 4] = ov[1]
        fub[GEN ** 5] = ov[GEN]
        fub[GEN ** 6] = step[GEN ** 16]
        fub[GEN ** 7] = step[GEN ** 17]
        fub[GEN ** 8] = gen
        fub[GEN ** 9] = 0
        fub[GEN ** 10] = 0
        fub[GEN ** 11] = 0
        f5 = ef_chunk(fub, 0, GEN ** 3, 32, 10)
        # F_rel: the release at the address the step names releases the payout to this register at this position
        # for its operation, its claimant the claim's key, its entry's authority evidence the step's authority
        # evidence at the step's authority position (Core's own case for proving it once); its two signing digests.
        frb[1] = FX_KREL0
        frb[GEN] = FX_KREL1
        frb[GEN ** 2] = ov[GEN ** 10]
        frb[GEN ** 3] = ov[GEN ** 11]
        for i in unroll(4, 8):
            frb[GEN ** i] = step[GEN ** i]
        frb[GEN ** 8] = step[GEN ** 16]
        frb[GEN ** 9] = step[GEN ** 17]
        frb[GEN ** 10] = step[GEN ** 2]
        frb[GEN ** 11] = step[GEN ** 3]
        for k in unroll(0, 4):
            frb[GEN ** (12 + k)] = ky[k]
        frb[GEN ** 16] = ov[GEN ** 6]
        frb[GEN ** 17] = ov[GEN ** 7]
        frb[GEN ** 18] = step[GEN ** 24]
        frb[GEN ** 19] = step[GEN ** 25]
        frb[GEN ** 20] = ov[GEN ** 12]
        frb[GEN ** 21] = ov[GEN ** 13]
        frb[GEN ** 22] = ov[GEN ** 14]
        frb[GEN ** 23] = ov[GEN ** 15]
        f6 = ef_chunk(frb, 0, GEN ** 6, 64, 10)
        # The claimant's key signed the release and the entry.
        for f in unroll(0, 2):
            fsr[GEN ** (8 * f)] = FX_KSPX0
            fsr[GEN ** (8 * f + 1)] = FX_KSPX1
            for k in unroll(0, 4):
                fsr[GEN ** (8 * f + 2 + k)] = ky[k]
        fsr[GEN ** 6] = ov[GEN ** 12]
        fsr[GEN ** 7] = ov[GEN ** 13]
        fsr[GEN ** 14] = ov[GEN ** 14]
        fsr[GEN ** 15] = ov[GEN ** 15]
        f7 = ef_chunk(fsr, 0, GEN ** 2, 64, 10)
        f8 = ef_chunk(fsr * GEN ** 8, 0, GEN ** 2, 64, 10)
        if inh == 1:
            assert fa[0] == step[GEN ** 20]
            assert fa[1] == step[GEN ** 21]
            b0, b1 = fx_append(FX_L0_0, FX_L0_1, f3[0], f3[1])
            b0, b1 = fx_append(b0, b1, f4[0], f4[1])
            b0, b1 = fx_append(b0, b1, f5[0], f5[1])
            b0, b1 = fx_append(b0, b1, f6[0], f6[1])
            b0, b1 = fx_append(b0, b1, f7[0], f7[1])
            b0, b1 = fx_append(b0, b1, f8[0], f8[1])
            oh[1] = b0
            oh[GEN] = b1
        else:
            a0, a1 = fx_append(FX_L0_0, FX_L0_1, fa[0], fa[1])
            a0, a1 = fx_append(a0, a1, f1[0], f1[1])
            a0, a1 = fx_append(a0, a1, f2[0], f2[1])
            a0, a1 = fx_append(a0, a1, f3[0], f3[1])
            a0, a1 = fx_append(a0, a1, f4[0], f4[1])
            a0, a1 = fx_append(a0, a1, f5[0], f5[1])
            a0, a1 = fx_append(a0, a1, f6[0], f6[1])
            a0, a1 = fx_append(a0, a1, f7[0], f7[1])
            a0, a1 = fx_append(a0, a1, f8[0], f8[1])
            oh[1] = a0
            oh[GEN] = a1
    else:
        for k in unroll(0, 32):
            om[GEN ** k] = EF_TAG_DEBIT[k]
        fo_put32(tab, om, 32, step[GEN ** 4], step[GEN ** 5])
        fo_put32(tab, om, 64, step[GEN ** 6], step[GEN ** 7])
        ef_copy(om, 96, cm, 71, 8)
        fo_put32(tab, om, 104, step[GEN ** 8], step[GEN ** 9])
        fo_put32(tab, om, 136, step[GEN ** 10], step[GEN ** 11])
        fo_put32(tab, om, 168, step[GEN ** 22], step[GEN ** 23])
        fo_put32(tab, om, 200, step[GEN ** 16], step[GEN ** 17])
        fo_put32(tab, om, 232, ov[GEN ** 10], ov[GEN ** 11])
        fo_put32(tab, om, 264, ov[1], ov[GEN])
        fo_put32(tab, om, 296, ov[GEN ** 2], ov[GEN ** 3])
        fo_put32(tab, om, 328, ov[GEN ** 4], ov[GEN ** 5])
        fo_put32(tab, om, 360, step[GEN ** 24], step[GEN ** 25])
        fo_put32(tab, om, 392, ov[GEN ** 6], ov[GEN ** 7])
        fo_put32(tab, om, 424, step[GEN ** 18], step[GEN ** 19])
        fo_put32(tab, om, 456, ov[GEN ** 12], ov[GEN ** 13])
        fo_put32(tab, om, 488, ov[GEN ** 14], ov[GEN ** 15])
        amt = hint_witness("ef_amount")
        fo_put_bytes(tab, om, 520, amt, 8)
        st0, st1 = fo_hash(om, 528)
        assert st0 == step[GEN ** 32]
        assert st1 == step[GEN ** 33]
        # F_succ: the evidence at the successor address carries C, the step's operation digest and its cleared
        # digest.
        fub[1] = FX_KSUCC0
        fub[GEN] = FX_KSUCC1
        fub[GEN ** 2] = ov[GEN ** 4]
        fub[GEN ** 3] = ov[GEN ** 5]
        fub[GEN ** 4] = ov[1]
        fub[GEN ** 5] = ov[GEN]
        fub[GEN ** 6] = step[GEN ** 16]
        fub[GEN ** 7] = step[GEN ** 17]
        fub[GEN ** 8] = ov[GEN ** 10]
        fub[GEN ** 9] = ov[GEN ** 11]
        fub[GEN ** 10] = 0
        fub[GEN ** 11] = 0
        f5 = ef_chunk(fub, 0, GEN ** 3, 32, 10)
        if inh == 1:
            assert fa[0] == step[GEN ** 20]
            assert fa[1] == step[GEN ** 21]
            b0, b1 = fx_append(FX_L0_0, FX_L0_1, f3[0], f3[1])
            b0, b1 = fx_append(b0, b1, f4[0], f4[1])
            b0, b1 = fx_append(b0, b1, f5[0], f5[1])
            oh[1] = b0
            oh[GEN] = b1
        else:
            a0, a1 = fx_append(FX_L0_0, FX_L0_1, fa[0], fa[1])
            a0, a1 = fx_append(a0, a1, f1[0], f1[1])
            a0, a1 = fx_append(a0, a1, f2[0], f2[1])
            a0, a1 = fx_append(a0, a1, f3[0], f3[1])
            a0, a1 = fx_append(a0, a1, f4[0], f4[1])
            a0, a1 = fx_append(a0, a1, f5[0], f5[1])
            oh[1] = a0
            oh[GEN] = a1
    ow0 = oh[1]
    ow1 = oh[GEN]

    # ---- the carry: the step's statement, its own digest as the proof, the claim Final at its cell, the anchors.
    carry[1] = 3
    for i in unroll(1, 20):
        carry[GEN ** i] = step[GEN ** i]
    carry[GEN ** 20] = an0
    carry[GEN ** 21] = an1
    for i in unroll(22, 24):
        carry[GEN ** i] = step[GEN ** i]
    carry[GEN ** 24] = fa[0]
    carry[GEN ** 25] = fa[1]
    carry[GEN ** 26] = step[GEN ** 26]
    carry[GEN ** 27] = step[GEN ** 27]
    carry[GEN ** 28] = sd0
    carry[GEN ** 29] = sd1
    carry[GEN ** 30] = cid[0]
    carry[GEN ** 31] = cid[1]
    carry[GEN ** 32] = ow0
    carry[GEN ** 33] = ow1
    return


# ======================================================================== facts

def fx_append(l0, l1, f0, f1):
    # A list's digest after appending the fact (f0, f1): BLAKE3 of the 64 bytes L || f.
    iv = [B3_IV0, B3_IV1]
    a = [l0, l1]
    b = [f0, f1]
    o = StackBuf(2)
    blake3(a, b, iv, FX_MD_64, o)
    return o[0], o[1]


def fx_parent(l0, l1, r0, r1, root: Const):
    # A BLAKE3 parent node over two chaining values, flagged the root at the top.
    m = StackBuf(4)
    m[0] = l0
    m[1] = l1
    m[2] = r0
    m[3] = r1
    cv = StackBuf(2)
    cv[0] = B3_IV0
    cv[1] = B3_IV1
    o = StackBuf(2)
    if const(root == 1):
        blake3(m[0:2], m[2:4], cv, const((64 + 12 * TWO_32) * Y_TOWER), o)
    else:
        blake3(m[0:2], m[2:4], cv, const((64 + 4 * TWO_32) * Y_TOWER), o)
    return o


def fx_tree(ch, base: Const, k: Const):
    # The BLAKE3 parent over the 2^k chunk values from chunk `base` (1 <= k <= 5), not the root. Level l of the tree
    # sits at cell 2 (2^(k+1) - 2^(k-l+1)) of one buffer.
    lv = StackBuf(126)
    for i in unroll(0, 2 ** (k + 1)):
        lv[i] = ch[GEN ** (2 * base + i)]
    for l in unroll(0, k):
        for i in unroll(0, 2 ** (k - l - 1)):
            o = fx_parent(lv[2 * (2 ** (k + 1) - 2 ** (k - l + 1)) + 4 * i], lv[2 * (2 ** (k + 1) - 2 ** (k - l + 1)) + 4 * i + 1], lv[2 * (2 ** (k + 1) - 2 ** (k - l + 1)) + 4 * i + 2], lv[2 * (2 ** (k + 1) - 2 ** (k - l + 1)) + 4 * i + 3], 0)
            lv[2 * (2 ** (k + 1) - 2 ** (k - l)) + 2 * i] = o[0]
            lv[2 * (2 ** (k + 1) - 2 ** (k - l)) + 2 * i + 1] = o[1]
    t = StackBuf(2)
    t[0] = lv[2 * (2 ** (k + 1) - 2)]
    t[1] = lv[2 * (2 ** (k + 1) - 2) + 1]
    return t


def fx_bytes(tab, d, e, n: Const):
    # The n bytes hinted in d, each in the exponent and below 256, as patterns in e.
    for xi in mul_range(1, GEN ** n):
        v = d[xi]
        assert log(v) < 256
        e[xi] = tab[v]
    return


def fx_chunks(oc, ch, ct, nfull: Const, last_blocks: Const, last_len: Const):
    # The chaining values of a message's chunks: nfull whole ones, then one of last_blocks blocks, its last
    # last_len bytes long.
    for cg in mul_range(1, GEN ** nfull):
        o = ef_chunk(oc * ef_pow2k(cg, 6), ct[cg], GEN ** 16, 64, 2)
        c2 = cg * cg
        ch[c2] = o[0]
        ch[c2 * GEN] = o[1]
    o = ef_chunk(oc * GEN ** (64 * nfull), nfull, GEN ** last_blocks, last_len, 2)
    ch[GEN ** (2 * nfull)] = o[0]
    ch[GEN ** (2 * nfull + 1)] = o[1]
    return


def fx_authority():
    # The fact F_auth of the authority evidence at its address: its bytes hashed (the address), its structure
    # Core's, and what verify_authority_evidence checks of it: the genesis its parameters recompute to (P0), the
    # delegation and transition bound to it, chained from the sentinels, the transition to the delegation (P1, P2),
    # the position the transition is (P3), the device id of the key and AttA, alone in the tree the transition
    # installs (P5, P4). Its two signatures are owed as facts by the merge, over the digests it states.
    tab = fo_table()
    da = HeapBuf(368)
    db = HeapBuf(160)
    dc = HeapBuf(128)
    ea = HeapBuf(368)
    eb = HeapBuf(160)
    ec = HeapBuf(128)
    oc = HeapBuf(6272)
    ch = HeapBuf(196)
    ct = HeapBuf(98)
    gm = HeapBuf(140)
    dm = HeapBuf(205)
    dsm = HeapBuf(210)
    tm = HeapBuf(163)
    tsm = HeapBuf(168)
    im = HeapBuf(106)
    lm = HeapBuf(45)
    fab = HeapBuf(28)
    hint_witness(da[0:368], "au_a")
    hint_witness(db[0:160], "au_b")
    hint_witness(dc[0:128], "au_c")
    fx_bytes(tab, da, ea, 368)
    fx_bytes(tab, db, eb, 160)
    fx_bytes(tab, dc, ec, 128)
    for i in unroll(0, len(AU_A_AT)):
        assert ea[GEN ** AU_A_AT[i]] == AU_A_IS[i]
    for i in unroll(0, len(AU_B_AT)):
        assert eb[GEN ** AU_B_AT[i]] == AU_B_IS[i]
    for i in unroll(0, len(AU_C_AT)):
        assert ec[GEN ** AU_C_AT[i]] == AU_C_IS[i]
    # The inclusion proof's direction byte, with no siblings: 0 or 1.
    fl = ec[GEN ** 16]
    assert fl * fl == fl
    # P0: the genesis.
    for i in unroll(0, 15):
        gm[GEN ** i] = AU_TAG_GEN[i]
    ef_copy(gm, 15, ea, 37, 125)
    g0, g1 = fo_hash(gm, 140)
    # P1, P2: the delegation's and the transition's genesis; the transition names the delegation's digest.
    ef_same32(ea, 173, g0, g1)
    ef_same32(eb, 14, g0, g1)
    for i in unroll(0, 23):
        dm[GEN ** i] = AU_TAG_DLG[i]
        tm[GEN ** i] = AU_TAG_TRN[i]
    for i in unroll(0, 28):
        dsm[GEN ** i] = AU_TAG_DLGS[i]
        tsm[GEN ** i] = AU_TAG_TRNS[i]
    ef_copy(dm, 23, ea, 169, 182)
    ef_copy(dsm, 28, ea, 169, 182)
    ef_copy(tm, 23, eb, 10, 140)
    ef_copy(tsm, 28, eb, 10, 140)
    l0, l1 = fo_hash(dm, 205)
    ef_same32(eb, 118, l0, l1)
    dd0, dd1 = fo_hash(dsm, 210)
    # P3: the position is the transition's digest.
    ps0, ps1 = fo_hash(tm, 163)
    td0, td1 = fo_hash(tsm, 168)
    # P5, P4: the device id of the key and AttA is the tree's one leaf, the root the transition installs.
    for i in unroll(0, 10):
        im[GEN ** i] = AU_TAG_DEVID[i]
    ef_copy(im, 10, ec, 23, 64)
    ef_copy(im, 74, ec, 89, 32)
    dv0, dv1 = fo_hash(im, 106)
    for i in unroll(0, 13):
        lm[GEN ** i] = AU_TAG_LEAF[i]
    fo_put32(tab, lm, 13, dv0, dv1)
    lf0, lf1 = fo_hash(lm, 45)
    ef_same32(eb, 78, lf0, lf1)
    # The address: the regions' cells, the signatures' hinted (only this hash reads them), 98 chunks.
    for i in unroll(0, 23):
        oc[GEN ** i] = ef_cell(ea, 16 * i)
    hint_witness(oc[23:3138], "au_sig")
    for i in unroll(0, 10):
        oc[GEN ** (3138 + i)] = ef_cell(eb, 16 * i)
    hint_witness(oc[3148:6263], "au_sig")
    for i in unroll(0, 8):
        oc[GEN ** (6263 + i)] = ef_cell(ec, 16 * i)
    oc[GEN ** 6271] = 0
    for c in unroll(0, 98):
        ct[GEN ** c] = c
    fx_chunks(oc, ch, ct, 97, 16, 41)
    ta = fx_tree(ch, 0, 5)
    tb = fx_tree(ch, 32, 5)
    tc = fx_tree(ch, 64, 5)
    s64 = fx_parent(ta[0], ta[1], tb[0], tb[1], 0)
    s2 = fx_parent(ch[GEN ** 192], ch[GEN ** 193], ch[GEN ** 194], ch[GEN ** 195], 0)
    s34 = fx_parent(tc[0], tc[1], s2[0], s2[1], 0)
    ad = fx_parent(s64[0], s64[1], s34[0], s34[1], 1)
    # F_auth, as the merge computes it.
    fab[1] = FX_KAUTH0
    fab[GEN] = FX_KAUTH1
    fab[GEN ** 2] = ad[0]
    fab[GEN ** 3] = ad[1]
    fab[GEN ** 4] = g0
    fab[GEN ** 5] = g1
    fab[GEN ** 6] = dv0
    fab[GEN ** 7] = dv1
    fab[GEN ** 8] = ps0
    fab[GEN ** 9] = ps1
    fab[GEN ** 10] = FX_NET0
    fab[GEN ** 11] = FX_NET1
    for k in unroll(0, 4):
        fab[GEN ** (12 + k)] = ef_cell(ec, 23 + 16 * k)
        fab[GEN ** (16 + k)] = ef_cell(ea, 98 + 16 * k)
        fab[GEN ** (20 + k)] = ef_cell(ea, 215 + 16 * k)
    fab[GEN ** 24] = dd0
    fab[GEN ** 25] = dd1
    fab[GEN ** 26] = td0
    fab[GEN ** 27] = td1
    f = ef_chunk(fab, 0, GEN ** 7, 64, 10)
    return f


@inline
def fx_unit(tab, u):
    # The 16 bytes of the cell u (a cell of the operation digest's message) in six pieces, cut where the other two
    # messages' cells begin: the chain tip's 3 bytes in (a cut at 3, and at 11 in the high limb), the address's 4 in
    # (at 4 and 12), and at 8, between the limbs. Pieces: bytes 0-3, 3, 4-8, 8-11, 11, 12-16, each range-checked once
    # in 12-bit or 8-bit windows and rebuilding u. Returned: the first 3 bytes (p0), bytes 3-16 moved to 0 (r3), the
    # first 4 (q4), bytes 4-16 moved to 0 (r4).
    w = StackBuf(12)
    hint_windows_exponent(w, u, 0, 12, 2, 0)
    hint_windows_exponent(w, u, 24, 8, 1, 2)
    hint_windows_exponent(w, u, 32, 12, 2, 3)
    hint_windows_exponent(w, u, 56, 8, 1, 5)
    hint_windows_exponent(w, u, 64, 12, 2, 6)
    hint_windows_exponent(w, u, 88, 8, 1, 8)
    hint_windows_exponent(w, u, 96, 12, 2, 9)
    hint_windows_exponent(w, u, 120, 8, 1, 11)
    w0 = w[0]
    w1 = w[1]
    w2 = w[2]
    w3 = w[3]
    w4 = w[4]
    w5 = w[5]
    w6 = w[6]
    w7 = w[7]
    w8 = w[8]
    w9 = w[9]
    w10 = w[10]
    w11 = w[11]
    assert log(w0) < 4096
    assert log(w1) < 4096
    assert log(w2) < 256
    assert log(w3) < 4096
    assert log(w4) < 4096
    assert log(w5) < 256
    assert log(w6) < 4096
    assert log(w7) < 4096
    assert log(w8) < 256
    assert log(w9) < 4096
    assert log(w10) < 4096
    assert log(w11) < 256
    p0 = tab[w0] + tab[w1] * GEN ** 12
    p1 = tab[w2]
    p2 = tab[w3] + tab[w4] * GEN ** 12 + tab[w5] * GEN ** 24
    p3 = tab[w6] + tab[w7] * GEN ** 12
    p4 = tab[w8]
    p5 = tab[w9] + tab[w10] * GEN ** 12 + tab[w11] * GEN ** 24
    assert p0 + p1 * GEN ** 24 + p2 * GEN ** 32 + Y_TOWER * (p3 + p4 * GEN ** 24 + p5 * GEN ** 32) == u
    r3 = p1 + p2 * GEN ** 8 + p3 * GEN ** 40 + Y_TOWER * (p4 + p5 * GEN ** 8)
    q4 = p0 + p1 * GEN ** 24
    r4 = p2 + p3 * GEN ** 32 + p4 * GEN ** 56 + Y_TOWER * p5
    return p0, r3, q4, r4


def fx_value(m, at: Const, n: Const):
    # The value of the n <= 16 bytes at `at` of m, as they begin a cell.
    lo = 0
    hi = 0
    for k in unroll(0, n):
        if const(k // 8 == 0):
            lo = lo + m[GEN ** (at + k)] * GEN ** (8 * k)
        else:
            hi = hi + m[GEN ** (at + k)] * GEN ** (8 * (k - 8))
    return lo + Y_TOWER * hi


def fx_successor():
    # The fact F_succ of the successor evidence at its address: its bytes hashed (the address), the relationship
    # chain tip over its fields equal to the C it carries (Core's successor()), the operation's digest and its
    # cleared digest, the operation a native transfer of Core's encoding with a 49,856-byte signature. The
    # operation's signature is read by three hashes at three alignments: its 3,115 whole cells of the digest's
    # message are cut once into pieces (fx_unit) that make all three. The device's signature after it is read
    # only by the address.
    tab = fo_table()
    doh = HeapBuf(256)
    dot = HeapBuf(16)
    dth = HeapBuf(352)
    dtt = HeapBuf(64)
    dah = HeapBuf(368)
    dat = HeapBuf(96)
    dal = HeapBuf(16)
    oh = HeapBuf(256)
    ot = HeapBuf(16)
    th = HeapBuf(352)
    tt = HeapBuf(64)
    ah = HeapBuf(368)
    at_ = HeapBuf(96)
    al = HeapBuf(16)
    od = HeapBuf(3132)
    tp = HeapBuf(3140)
    ad = HeapBuf(6260)
    up0 = HeapBuf(3115)
    ur3 = HeapBuf(3115)
    uq4 = HeapBuf(3115)
    ur4 = HeapBuf(3115)
    cm = HeapBuf(250)
    ch = HeapBuf(196)
    ch2 = HeapBuf(100)
    ch3 = HeapBuf(196)
    ct = HeapBuf(98)
    fub = HeapBuf(12)
    hint_witness(doh[0:256], "su_od_head")
    hint_witness(dot[0:16], "su_od_tail")
    hint_witness(dth[0:352], "su_tip_head")
    hint_witness(dtt[0:64], "su_tip_tail")
    hint_witness(dah[0:368], "su_addr_head")
    hint_witness(dat[0:96], "su_addr_tail")
    hint_witness(dal[0:16], "su_addr_last")
    fx_bytes(tab, doh, oh, 256)
    fx_bytes(tab, dot, ot, 16)
    fx_bytes(tab, dth, th, 352)
    fx_bytes(tab, dtt, tt, 64)
    fx_bytes(tab, dah, ah, 368)
    fx_bytes(tab, dat, at_, 96)
    fx_bytes(tab, dal, al, 16)
    for i in unroll(0, len(SU_OH_AT)):
        assert oh[GEN ** SU_OH_AT[i]] == SU_OH_IS[i]
    for i in unroll(0, len(SU_OT_AT)):
        assert ot[GEN ** SU_OT_AT[i]] == SU_OT_IS[i]
    for i in unroll(0, len(SU_TH_AT)):
        assert th[GEN ** SU_TH_AT[i]] == SU_TH_IS[i]
    for i in unroll(0, len(SU_TT_AT)):
        assert tt[GEN ** SU_TT_AT[i]] == SU_TT_IS[i]
    for i in unroll(0, len(SU_AH_AT)):
        assert ah[GEN ** SU_AH_AT[i]] == SU_AH_IS[i]
    for i in unroll(0, len(SU_AT_AT)):
        assert at_[GEN ** SU_AT_AT[i]] == SU_AT_IS[i]
    for i in unroll(0, len(SU_AL_AT)):
        assert al[GEN ** SU_AL_AT[i]] == SU_AL_IS[i]
    # One operation in all three: its first 219 bytes (fields and the signature's first 6), its last 10; one
    # relationship key, parent and counterparty, one entropy, in the tip's message and the evidence.
    for o in unroll(0, 219):
        assert th[GEN ** (130 + o)] == oh[GEN ** (37 + o)]
        assert ah[GEN ** (145 + o)] == oh[GEN ** (37 + o)]
    for o in unroll(0, 10):
        assert tt[GEN ** (13 + o)] == ot[GEN ** o]
        assert at_[GEN ** (12 + o)] == ot[GEN ** o]
    for i in unroll(0, 32):
        assert th[GEN ** (30 + i)] == ah[GEN ** (41 + i)]
        assert th[GEN ** (62 + i)] == ah[GEN ** (75 + i)]
        assert th[GEN ** (94 + i)] == ah[GEN ** (109 + i)]
        assert tt[GEN ** (27 + i)] == at_[GEN ** (24 + i)]
    # The signature's whole cells of the digest's message, cut once.
    hint_witness(od[16:3131], "su_unit")
    ub = od * GEN ** 16
    for xi in mul_range(1, GEN ** 3115):
        p0, r3, q4, r4 = fx_unit(tab, ub[xi])
        up0[xi] = p0
        ur3[xi] = r3
        uq4[xi] = q4
        ur4[xi] = r4
    # Where the heads and tails meet the pieces.
    assert fx_value(th, 349, 3) == up0[1]
    assert fx_value(ah, 364, 4) == uq4[1]
    assert fx_value(tt, 0, 13) == ur3[GEN ** 3114]
    assert fx_value(at_, 0, 12) == ur4[GEN ** 3114]
    # The digest's message: 37 + 50,069 bytes, 49 chunks.
    for i in unroll(0, 16):
        od[GEN ** i] = ef_cell(oh, 16 * i)
    od[GEN ** 3131] = ef_cell(ot, 0)
    for c in unroll(0, 98):
        ct[GEN ** c] = c
    fx_chunks(od, ch, ct, 48, 15, 58)
    oa = fx_tree(ch, 0, 5)
    ob = fx_tree(ch, 32, 4)
    oc_ = fx_parent(ob[0], ob[1], ch[GEN ** 96], ch[GEN ** 97], 0)
    dg = fx_parent(oa[0], oa[1], oc_[0], oc_[1], 1)
    # The tip's message: 30 + 96 + 4 + 50,069 + 4 + 32 + 1 bytes, 50 chunks.
    for i in unroll(0, 22):
        tp[GEN ** i] = ef_cell(th, 16 * i)
    tb = tp * GEN ** 22
    for xi in mul_range(1, GEN ** 3114):
        tb[xi] = ur3[xi] + Y_TOWER * GEN ** 40 * up0[xi * GEN]
    for i in unroll(0, 4):
        tp[GEN ** (3136 + i)] = ef_cell(tt, 16 * i)
    fx_chunks(tp, ch2, ct, 49, 1, 60)
    ta = fx_tree(ch2, 0, 5)
    tb2 = fx_tree(ch2, 32, 4)
    tc2 = fx_parent(ch2[GEN ** 96], ch2[GEN ** 97], ch2[GEN ** 98], ch2[GEN ** 99], 0)
    td2 = fx_parent(tb2[0], tb2[1], tc2[0], tc2[1], 0)
    tip = fx_parent(ta[0], ta[1], td2[0], td2[1], 1)
    ef_same32(at_, 58, tip[0], tip[1])
    # The evidence's message: 39 + 100,103 bytes, 98 chunks.
    for i in unroll(0, 23):
        ad[GEN ** i] = ef_cell(ah, 16 * i)
    abb = ad * GEN ** 23
    for xi in mul_range(1, GEN ** 3114):
        abb[xi] = ur4[xi] + Y_TOWER * GEN ** 32 * uq4[xi * GEN]
    for i in unroll(0, 6):
        ad[GEN ** (3137 + i)] = ef_cell(at_, 16 * i)
    hint_witness(ad[3143:6258], "su_s2")
    ad[GEN ** 6258] = ef_cell(al, 0)
    ad[GEN ** 6259] = 0
    fx_chunks(ad, ch3, ct, 97, 13, 46)
    aa = fx_tree(ch3, 0, 5)
    ab = fx_tree(ch3, 32, 5)
    ac = fx_tree(ch3, 64, 5)
    a64 = fx_parent(aa[0], aa[1], ab[0], ab[1], 0)
    a2 = fx_parent(ch3[GEN ** 192], ch3[GEN ** 193], ch3[GEN ** 194], ch3[GEN ** 195], 0)
    a34 = fx_parent(ac[0], ac[1], a2[0], a2[1], 0)
    addr = fx_parent(a64[0], a64[1], a34[0], a34[1], 1)
    # The cleared digest: the operation up to its signature's length, then four zero bytes.
    for i in unroll(0, 37):
        cm[GEN ** i] = SU_TAG_OP[i]
    ef_copy(cm, 37, oh, 37, 209)
    for i in unroll(246, 250):
        cm[GEN ** i] = 0
    cl0, cl1 = fo_hash(cm, 250)
    # F_succ.
    fub[1] = FX_KSUCC0
    fub[GEN] = FX_KSUCC1
    fub[GEN ** 2] = addr[0]
    fub[GEN ** 3] = addr[1]
    fub[GEN ** 4] = tip[0]
    fub[GEN ** 5] = tip[1]
    fub[GEN ** 6] = dg[0]
    fub[GEN ** 7] = dg[1]
    fub[GEN ** 8] = cl0
    fub[GEN ** 9] = cl1
    fub[GEN ** 10] = 0
    fub[GEN ** 11] = 0
    f = ef_chunk(fub, 0, GEN ** 3, 32, 10)
    return f


def fx_faucet_successor():
    # Research build: the fact F_succ of a faucet claim's successor evidence: from the one copy of its bytes, its
    # address, the relationship chain tip (Core's successor(): equal to the C it carries) and the operation digest,
    # the operation FaucetClaim(the network's reserve, generation) by the template; the generation stated. The
    # device's signature is read only by the address: its 3,115 whole cells as they are hinted.
    tab = fo_table()
    dh = HeapBuf(272)
    dt = HeapBuf(16)
    hh = HeapBuf(272)
    ht = HeapBuf(16)
    hint_witness(dh[0:272], "sf_head")
    hint_witness(dt[0:16], "sf_tail")
    fx_bytes(tab, dh, hh, 272)
    fx_bytes(tab, dt, ht, 16)
    for i in unroll(0, len(SF_H_AT)):
        assert hh[GEN ** SF_H_AT[i]] == SF_H_IS[i]
    for i in unroll(0, len(SF_T_AT)):
        assert ht[GEN ** SF_T_AT[i]] == SF_T_IS[i]
    # The address: 39 + 50,077 bytes, 49 chunks.
    ad = HeapBuf(3136)
    for i in unroll(0, 17):
        ad[GEN ** i] = ef_cell(hh, 16 * i)
    hint_witness(ad[17:3132], "sf_sig")
    ad[GEN ** 3132] = ef_cell(ht, 0)
    for i in unroll(3133, 3136):
        ad[GEN ** i] = 0
    ch = HeapBuf(98)
    ct = HeapBuf(49)
    for c in unroll(0, 49):
        ct[GEN ** c] = c
    fx_chunks(ad, ch, ct, 48, 16, 4)
    oa = fx_tree(ch, 0, 5)
    ob = fx_tree(ch, 32, 4)
    oc_ = fx_parent(ob[0], ob[1], ch[GEN ** 96], ch[GEN ** 97], 0)
    addr = fx_parent(oa[0], oa[1], oc_[0], oc_[1], 1)
    # The chain tip over the fields, from the same bytes: equal to C.
    tm = HeapBuf(212)
    for i in unroll(0, 30):
        tm[GEN ** i] = SF_TAG_TIP[i]
    ef_copy(tm, 30, hh, 41, 32)
    ef_copy(tm, 62, hh, 75, 32)
    ef_copy(tm, 94, hh, 109, 32)
    tm[GEN ** 126] = 45
    for i in unroll(127, 130):
        tm[GEN ** i] = 0
    ef_copy(tm, 130, hh, 143, 45)
    tm[GEN ** 175] = 32
    for i in unroll(176, 179):
        tm[GEN ** i] = 0
    ef_copy(tm, 179, hh, 190, 32)
    tm[GEN ** 211] = 0
    t0, t1 = fo_hash(tm, 212)
    ef_same32(hh, 224, t0, t1)
    # The operation digest, once.
    om = HeapBuf(82)
    for i in unroll(0, 37):
        om[GEN ** i] = SU_TAG_OP[i]
    ef_copy(om, 37, hh, 143, 45)
    d0, d1 = fo_hash(om, 82)
    # The generation, big-endian in 32 bytes.
    gb = HeapBuf(32)
    for k in unroll(0, 8):
        gb[GEN ** k] = hh[GEN ** (187 - k)]
    for k in unroll(8, 32):
        gb[GEN ** k] = 0
    fub = HeapBuf(12)
    fub[1] = FX_KFSUCC0
    fub[GEN] = FX_KFSUCC1
    fub[GEN ** 2] = addr[0]
    fub[GEN ** 3] = addr[1]
    fub[GEN ** 4] = t0
    fub[GEN ** 5] = t1
    fub[GEN ** 6] = d0
    fub[GEN ** 7] = d1
    fub[GEN ** 8] = ef_cell(gb, 0)
    fub[GEN ** 9] = ef_cell(gb, 16)
    fub[GEN ** 10] = 0
    fub[GEN ** 11] = 0
    f = ef_chunk(fub, 0, GEN ** 3, 32, 10)
    return f


@inline
def fx_cut(tab, u):
    # The 16 bytes of the cell u (a cell of the release's address message) in six pieces, cut where the other three
    # messages' cells and limbs begin: at 5 and 13 (the evidence address's), at 7 and 15 (the two signing digests'),
    # and at 8, between the limbs. Pieces: bytes 0-5, 5-7, 7-8, 8-13, 13-15, 15-16, each range-checked once in 12-bit
    # or 8-bit windows and rebuilding u. Returned: bytes 7-15 moved to 0 (x); byte 15 (p5); bytes 0-7 moved to 1
    # (wv); bytes 5-8 and 8-13 moved to 0, then 13-16 moved to 0 in the high limb (f); bytes 0-5 moved to 3 (v).
    w = StackBuf(14)
    hint_windows_exponent(w, u, 0, 12, 2, 0)
    hint_windows_exponent(w, u, 24, 8, 5, 2)
    hint_windows_exponent(w, u, 64, 12, 2, 7)
    hint_windows_exponent(w, u, 88, 8, 5, 9)
    w0 = w[0]
    w1 = w[1]
    w2 = w[2]
    w3 = w[3]
    w4 = w[4]
    w5 = w[5]
    w6 = w[6]
    w7 = w[7]
    w8 = w[8]
    w9 = w[9]
    w10 = w[10]
    w11 = w[11]
    w12 = w[12]
    w13 = w[13]
    assert log(w0) < 4096
    assert log(w1) < 4096
    assert log(w2) < 256
    assert log(w3) < 256
    assert log(w4) < 256
    assert log(w5) < 256
    assert log(w6) < 256
    assert log(w7) < 4096
    assert log(w8) < 4096
    assert log(w9) < 256
    assert log(w10) < 256
    assert log(w11) < 256
    assert log(w12) < 256
    assert log(w13) < 256
    p0 = tab[w0] + tab[w1] * GEN ** 12 + tab[w2] * GEN ** 24 + tab[w3] * GEN ** 32
    p1 = tab[w4] + tab[w5] * GEN ** 8
    p2 = tab[w6]
    p3 = tab[w7] + tab[w8] * GEN ** 12 + tab[w9] * GEN ** 24 + tab[w10] * GEN ** 32
    p4 = tab[w11] + tab[w12] * GEN ** 8
    p5 = tab[w13]
    assert p0 + p1 * GEN ** 40 + p2 * GEN ** 56 + Y_TOWER * (p3 + p4 * GEN ** 40 + p5 * GEN ** 56) == u
    x = p2 + p3 * GEN ** 8 + p4 * GEN ** 48
    wv = p0 * GEN ** 8 + p1 * GEN ** 48
    f = p1 + p2 * GEN ** 16 + p3 * GEN ** 24 + Y_TOWER * (p4 + p5 * GEN ** 16)
    v = p0 * GEN ** 24
    return x, p5, wv, f, v


def fx_differ(a0, a1, a2, a3, b0, b1, b2, b3):
    # The 64-byte values (a0..a3) and (b0..b3) differ: in the cell the hinted bits name, its difference inverted.
    s = StackBuf(4)
    hint_witness(s[0:4], "rl_sel")
    for k in unroll(0, 4):
        assert s[k] * s[k] == s[k]
    assert s[0] + s[1] + s[2] + s[3] == 1
    t = s[0] * (a0 + b0) + s[1] * (a1 + b1) + s[2] * (a2 + b2) + s[3] * (a3 + b3)
    iv = hint_witness("rl_inv")
    assert t * iv == 1
    return


def fx_release():
    # Research build: the fact F_rel of a faucet claimant's reserve release at its address. From one copy of its
    # 201,868 bytes, as the cells of its address's message: that address, the digest the claimant signs (the body),
    # the digest the entry's AK signs (the entry's body) and the entry's authority evidence's address. The cells
    # the other three messages read are cut once into pieces (fx_cut) that make all three; the release's signature,
    # which only the address reads, is not cut. The fields as Core's encoding places them, by the template: the
    # network's reserve, generation 1, the payout, position 1, a counter of 1, the lengths. Checked as
    # release_constructible and claimant_entitled check them from R_0 of the reserve under the set it names: the
    # parent root R_0, the claimant's device id the recipient's, the entry naming the recipient and the claimant's
    # key and AttA, the entry's three keys distinct. Its two signatures are owed, and the entry's authority evidence.
    tab = fo_table()
    d1 = HeapBuf(1776)
    d2 = HeapBuf(192)
    d3 = HeapBuf(32)
    d4 = HeapBuf(16)
    w1e = HeapBuf(1776)
    w2e = HeapBuf(192)
    w3e = HeapBuf(32)
    w4e = HeapBuf(16)
    u = HeapBuf(12672)
    xb = HeapBuf(9500)
    pb = HeapBuf(9500)
    wb = HeapBuf(9500)
    fb = HeapBuf(9500)
    vb = HeapBuf(9500)
    bm = HeapBuf(9536)
    cm = HeapBuf(6400)
    dm = HeapBuf(6272)
    cha = HeapBuf(396)
    chb = HeapBuf(298)
    chc = HeapBuf(200)
    chd = HeapBuf(196)
    ct = HeapBuf(198)
    hbb = HeapBuf(48)
    hbc = HeapBuf(32)
    hbd = HeapBuf(48)
    hlb = HeapBuf(16)
    hlc = HeapBuf(16)
    hld = HeapBuf(16)
    om = HeapBuf(80)
    im = HeapBuf(106)
    r0m = HeapBuf(172)
    fab = HeapBuf(24)
    hint_witness(d1[0:1776], "rl_w1")
    hint_witness(d2[0:192], "rl_w2")
    hint_witness(d3[0:32], "rl_w3")
    hint_witness(d4[0:16], "rl_w4")
    fx_bytes(tab, d1, w1e, 1776)
    fx_bytes(tab, d2, w2e, 192)
    fx_bytes(tab, d3, w3e, 32)
    fx_bytes(tab, d4, w4e, 16)
    for i in unroll(0, len(RL_W1_AT)):
        assert w1e[GEN ** RL_W1_AT[i]] == RL_W1_IS[i]
    for i in unroll(0, len(RL_W2_AT)):
        assert w2e[GEN ** RL_W2_AT[i]] == RL_W2_IS[i]
    for i in unroll(0, len(RL_W3_AT)):
        assert w3e[GEN ** RL_W3_AT[i]] == RL_W3_IS[i]
    for i in unroll(0, len(RL_W4_AT)):
        assert w4e[GEN ** RL_W4_AT[i]] == RL_W4_IS[i]
    # The address's message: the windows' cells, and the cells between them hinted.
    for i in unroll(0, 111):
        u[GEN ** i] = ef_cell(w1e, 16 * i)
    hint_witness(u[111:6376], "rl_cells")
    for i in unroll(0, 12):
        u[GEN ** (6376 + i)] = ef_cell(w2e, 16 * i)
    hint_witness(u[6388:9501], "rl_cells")
    u[GEN ** 9501] = ef_cell(w3e, 0)
    u[GEN ** 9502] = ef_cell(w3e, 16)
    hint_witness(u[9503:12618], "rl_cells")
    u[GEN ** 12618] = ef_cell(w4e, 0)
    for i in unroll(12619, 12672):
        u[GEN ** i] = 0
    # Cells 2 to 9501, cut once.
    ub = u * GEN ** 2
    for xi in mul_range(1, GEN ** 9500):
        x, p5, wv, f, v = fx_cut(tab, ub[xi])
        xb[xi] = x
        pb[xi] = p5
        wb[xi] = wv
        fb[xi] = f
        vb[xi] = v
    # The body's signing message: 35 + 152,004 bytes, 149 chunks; its byte b is the address message's b - 1.
    for i in unroll(0, 35):
        hbb[GEN ** i] = RL_TAG_B[i]
    for i in unroll(35, 48):
        hbb[GEN ** i] = w1e[GEN ** (i - 1)]
    for i in unroll(0, 3):
        bm[GEN ** i] = ef_cell(hbb, 16 * i)
    bb = bm * GEN ** 3
    for xi in mul_range(1, GEN ** 9499):
        bb[xi] = pb[xi] + wb[xi * GEN] + Y_TOWER * xb[xi * GEN]
    for i in unroll(0, 7):
        hlb[GEN ** i] = w3e[GEN ** (15 + i)]
    for i in unroll(7, 16):
        hlb[GEN ** i] = 0
    bm[GEN ** 9502] = ef_cell(hlb, 0)
    for i in unroll(9503, 9536):
        bm[GEN ** i] = 0
    # The entry's signing message: 30 + 101,821 bytes, 100 chunks; its byte c is the address message's c + 327.
    for i in unroll(0, 30):
        hbc[GEN ** i] = RL_TAG_C[i]
    hbc[GEN ** 30] = w1e[GEN ** 357]
    hbc[GEN ** 31] = w1e[GEN ** 358]
    cm[GEN ** 0] = ef_cell(hbc, 0)
    cm[GEN ** 1] = ef_cell(hbc, 16)
    cb = cm * GEN ** 2
    x20 = xb * GEN ** 20
    p20 = pb * GEN ** 20
    w20 = wb * GEN ** 20
    for xi in mul_range(1, GEN ** 6363):
        cb[xi] = x20[xi] + Y_TOWER * (p20[xi] + w20[xi * GEN])
    for i in unroll(0, 11):
        hlc[GEN ** i] = w2e[GEN ** (151 + i)]
    for i in unroll(11, 16):
        hlc[GEN ** i] = 0
    cm[GEN ** 6365] = ef_cell(hlc, 0)
    for i in unroll(6366, 6400):
        cm[GEN ** i] = 0
    # The entry's evidence's address message: 35 + 100,294 bytes, 98 chunks; its byte d is the address message's
    # d + 1,717.
    for i in unroll(0, 35):
        hbd[GEN ** i] = RL_TAG_D[i]
    for i in unroll(35, 48):
        hbd[GEN ** i] = w1e[GEN ** (i + 1717)]
    for i in unroll(0, 3):
        dm[GEN ** i] = ef_cell(hbd, 16 * i)
    db = dm * GEN ** 3
    f108 = fb * GEN ** 108
    v108 = vb * GEN ** 108
    for xi in mul_range(1, GEN ** 6267):
        db[xi] = f108[xi] + Y_TOWER * v108[xi * GEN]
    for i in unroll(0, 9):
        hld[GEN ** i] = w2e[GEN ** (21 + i)]
    for i in unroll(9, 16):
        hld[GEN ** i] = 0
    dm[GEN ** 6270] = ef_cell(hld, 0)
    dm[GEN ** 6271] = 0
    # The four hashes.
    for c in unroll(0, 198):
        ct[GEN ** c] = c
    fx_chunks(u, cha, ct, 197, 3, 42)
    fx_chunks(bm, chb, ct, 148, 8, 39)
    fx_chunks(cm, chc, ct, 99, 8, 27)
    fx_chunks(dm, chd, ct, 97, 16, 41)
    a0 = fx_tree(cha, 0, 5)
    a1 = fx_tree(cha, 32, 5)
    a2 = fx_tree(cha, 64, 5)
    a3 = fx_tree(cha, 96, 5)
    a4 = fx_tree(cha, 128, 5)
    a5 = fx_tree(cha, 160, 5)
    a6 = fx_tree(cha, 192, 2)
    a7 = fx_tree(cha, 196, 1)
    a01 = fx_parent(a0[0], a0[1], a1[0], a1[1], 0)
    a23 = fx_parent(a2[0], a2[1], a3[0], a3[1], 0)
    a03 = fx_parent(a01[0], a01[1], a23[0], a23[1], 0)
    a45 = fx_parent(a4[0], a4[1], a5[0], a5[1], 0)
    a67 = fx_parent(a6[0], a6[1], a7[0], a7[1], 0)
    a47 = fx_parent(a45[0], a45[1], a67[0], a67[1], 0)
    inner = fx_parent(a03[0], a03[1], a47[0], a47[1], 1)
    b0 = fx_tree(chb, 0, 5)
    b1 = fx_tree(chb, 32, 5)
    b2 = fx_tree(chb, 64, 5)
    b3 = fx_tree(chb, 96, 5)
    b4 = fx_tree(chb, 128, 4)
    b5 = fx_tree(chb, 144, 2)
    b01 = fx_parent(b0[0], b0[1], b1[0], b1[1], 0)
    b23 = fx_parent(b2[0], b2[1], b3[0], b3[1], 0)
    b03 = fx_parent(b01[0], b01[1], b23[0], b23[1], 0)
    b56 = fx_parent(b5[0], b5[1], chb[GEN ** 296], chb[GEN ** 297], 0)
    b46 = fx_parent(b4[0], b4[1], b56[0], b56[1], 0)
    rsd = fx_parent(b03[0], b03[1], b46[0], b46[1], 1)
    c0 = fx_tree(chc, 0, 5)
    c1 = fx_tree(chc, 32, 5)
    c2 = fx_tree(chc, 64, 5)
    c3 = fx_tree(chc, 96, 2)
    c01 = fx_parent(c0[0], c0[1], c1[0], c1[1], 0)
    c23 = fx_parent(c2[0], c2[1], c3[0], c3[1], 0)
    esd = fx_parent(c01[0], c01[1], c23[0], c23[1], 1)
    e0 = fx_tree(chd, 0, 5)
    e1 = fx_tree(chd, 32, 5)
    e2 = fx_tree(chd, 64, 5)
    e01 = fx_parent(e0[0], e0[1], e1[0], e1[1], 0)
    e3 = fx_parent(chd[GEN ** 192], chd[GEN ** 193], chd[GEN ** 194], chd[GEN ** 195], 0)
    e23 = fx_parent(e2[0], e2[1], e3[0], e3[1], 0)
    eaddr = fx_parent(e01[0], e01[1], e23[0], e23[1], 1)
    # The release's address: immutable_addr over the namespace and that digest.
    for i in unroll(0, 48):
        om[GEN ** i] = RL_TAG_OUT[i]
    fo_put32(tab, om, 48, inner[0], inner[1])
    ad0, ad1 = fo_hash(om, 80)
    # release_constructible from R_0 of the reserve under the set the release names.
    for i in unroll(0, 108):
        r0m[GEN ** i] = RL_R0[i]
    ef_copy(r0m, 108, w1e, 213, 32)
    for i in unroll(140, 172):
        r0m[GEN ** i] = RL_R0[i]
    q0, q1 = fo_hash(r0m, 172)
    ef_same32(w1e, 70, q0, q1)
    # The claimant's device id is the recipient's; the entry names the recipient, the key and the AttA.
    for i in unroll(0, 10):
        im[GEN ** i] = AU_TAG_DEVID[i]
    ef_copy(im, 10, w1e, 251, 64)
    ef_copy(im, 74, w1e, 317, 32)
    dv0, dv1 = fo_hash(im, 106)
    ef_same32(w1e, 143, dv0, dv1)
    for i in unroll(0, 32):
        assert w1e[GEN ** (359 + i)] == w1e[GEN ** (109 + i)]
        assert w1e[GEN ** (393 + i)] == w1e[GEN ** (143 + i)]
        assert w1e[GEN ** (493 + i)] == w1e[GEN ** (317 + i)]
    for i in unroll(0, 64):
        assert w1e[GEN ** (427 + i)] == w1e[GEN ** (251 + i)]
    # The entry's three keys distinct: the first-inbox lock and the cell lock from the AK, and from each other.
    k0 = ef_cell(w1e, 427)
    k1 = ef_cell(w1e, 443)
    k2 = ef_cell(w1e, 459)
    k3 = ef_cell(w1e, 475)
    i0 = ef_cell(w2e, 32)
    i1 = ef_cell(w2e, 48)
    i2 = ef_cell(w2e, 64)
    i3 = ef_cell(w2e, 80)
    l0 = ef_cell(w2e, 98)
    l1 = ef_cell(w2e, 114)
    l2 = ef_cell(w2e, 130)
    l3 = ef_cell(w2e, 146)
    fx_differ(i0, i1, i2, i3, k0, k1, k2, k3)
    fx_differ(l0, l1, l2, l3, k0, k1, k2, k3)
    fx_differ(l0, l1, l2, l3, i0, i1, i2, i3)
    # F_rel.
    fab[1] = FX_KREL0
    fab[GEN] = FX_KREL1
    fab[GEN ** 2] = ad0
    fab[GEN ** 3] = ad1
    fab[GEN ** 4] = ef_cell(w1e, 109)
    fab[GEN ** 5] = ef_cell(w1e, 125)
    fab[GEN ** 6] = ef_cell(w1e, 143)
    fab[GEN ** 7] = ef_cell(w1e, 159)
    fab[GEN ** 8] = ef_cell(w1e, 179)
    fab[GEN ** 9] = ef_cell(w1e, 195)
    fab[GEN ** 10] = ef_cell(w1e, 213)
    fab[GEN ** 11] = ef_cell(w1e, 229)
    fab[GEN ** 12] = k0
    fab[GEN ** 13] = k1
    fab[GEN ** 14] = k2
    fab[GEN ** 15] = k3
    fab[GEN ** 16] = eaddr[0]
    fab[GEN ** 17] = eaddr[1]
    fab[GEN ** 18] = ef_cell(w1e, 1716)
    fab[GEN ** 19] = ef_cell(w1e, 1732)
    fab[GEN ** 20] = rsd[0]
    fab[GEN ** 21] = rsd[1]
    fab[GEN ** 22] = esd[0]
    fab[GEN ** 23] = esd[1]
    f = ef_chunk(fab, 0, GEN ** 6, 64, 10)
    return f


def fx_facts(cv, ncg, own, stride: Const, off: Const):
    # A facts node: the lists of up to FX_KIDS facts children (each child's facts hinted and replayed from the empty
    # list to the digest it states), then up to FX_SPX signatures it verifies; it states the list of them all.
    lb = HeapBuf(2 * (FX_KIDS + FX_SPX) + 10)
    rbs = HeapBuf(FX_KIDS * 2 * (FX_MAX + 1))
    cbs = HeapBuf(FX_KIDS * 2 * (FX_MAX + 1))
    sb = HeapBuf(FX_SPX * 8)
    lb[1] = FX_L0_0
    lb[GEN] = FX_L0_1
    for c in unroll(0, FX_KIDS):
        on = hint_witness("fx_kid_on")
        assert on * on == on
        rb = rbs * GEN ** (c * 2 * (FX_MAX + 1))
        cb = cbs * GEN ** (c * 2 * (FX_MAX + 1))
        if on == 1:
            xc = hint_witness("fx_kid")
            assert ncg != 1
            assert log(xc) < log(ncg)
            kid = cv * xc ** stride * GEN ** off
            assert kid[GEN ** 0] == 4
            nk = hint_witness("fx_count")
            assert log(nk) < FX_MAX + 1
            rb[1] = FX_L0_0
            rb[GEN] = FX_L0_1
            cb[1] = lb[GEN ** (2 * c)]
            cb[GEN] = lb[GEN ** (2 * c + 1)]
            for jg in mul_range(1, nk):
                f = StackBuf(2)
                hint_witness(f, "fx_fact")
                j2 = jg * jg
                r0, r1 = fx_append(rb[j2], rb[j2 * GEN], f[0], f[1])
                rb[j2 * GEN ** 2] = r0
                rb[j2 * GEN ** 3] = r1
                c0, c1 = fx_append(cb[j2], cb[j2 * GEN], f[0], f[1])
                cb[j2 * GEN ** 2] = c0
                cb[j2 * GEN ** 3] = c1
            k2 = nk * nk
            assert rb[k2] == kid[GEN ** 2]
            assert rb[k2 * GEN] == kid[GEN ** 3]
            lb[GEN ** (2 * c + 2)] = cb[k2]
            lb[GEN ** (2 * c + 3)] = cb[k2 * GEN]
        else:
            lb[GEN ** (2 * c + 2)] = lb[GEN ** (2 * c)]
            lb[GEN ** (2 * c + 3)] = lb[GEN ** (2 * c + 1)]
    tab = sx_tables()
    for s in unroll(0, FX_SPX):
        on = hint_witness("fx_spx_on")
        assert on * on == on
        at = 2 * (FX_KIDS + s)
        if on == 1:
            pk = StackBuf(4)
            hint_witness(pk, "sx_pk")
            m = StackBuf(2)
            hint_witness(m, "sx_msg")
            sx_verify(tab, pk[0], pk[1], pk[2], pk[3], m[0], m[1])
            b = sb * GEN ** (8 * s)
            b[1] = FX_KSPX0
            b[GEN] = FX_KSPX1
            for k in unroll(0, 4):
                b[GEN ** (2 + k)] = pk[k]
            b[GEN ** 6] = m[0]
            b[GEN ** 7] = m[1]
            o = ef_chunk(b, 0, GEN ** 2, 64, 10)
            n0, n1 = fx_append(lb[GEN ** at], lb[GEN ** (at + 1)], o[0], o[1])
            lb[GEN ** (at + 2)] = n0
            lb[GEN ** (at + 3)] = n1
        else:
            lb[GEN ** (at + 2)] = lb[GEN ** at]
            lb[GEN ** (at + 3)] = lb[GEN ** (at + 1)]
    # The authority evidence's fact, last.
    au = hint_witness("fx_auth_on")
    assert au * au == au
    if au == 1:
        fa = fx_authority()
        a0, a1 = fx_append(lb[GEN ** (2 * (FX_KIDS + FX_SPX))], lb[GEN ** (2 * (FX_KIDS + FX_SPX) + 1)], fa[0], fa[1])
        lb[GEN ** (2 * (FX_KIDS + FX_SPX) + 2)] = a0
        lb[GEN ** (2 * (FX_KIDS + FX_SPX) + 3)] = a1
    else:
        lb[GEN ** (2 * (FX_KIDS + FX_SPX) + 2)] = lb[GEN ** (2 * (FX_KIDS + FX_SPX))]
        lb[GEN ** (2 * (FX_KIDS + FX_SPX) + 3)] = lb[GEN ** (2 * (FX_KIDS + FX_SPX) + 1)]
    # The successor evidence's fact, after it.
    su = hint_witness("fx_succ_on")
    assert su * su == su
    if su == 1:
        fs = fx_successor()
        s0, s1 = fx_append(lb[GEN ** (2 * (FX_KIDS + FX_SPX) + 2)], lb[GEN ** (2 * (FX_KIDS + FX_SPX) + 3)], fs[0], fs[1])
        lb[GEN ** (2 * (FX_KIDS + FX_SPX) + 4)] = s0
        lb[GEN ** (2 * (FX_KIDS + FX_SPX) + 5)] = s1
    else:
        lb[GEN ** (2 * (FX_KIDS + FX_SPX) + 4)] = lb[GEN ** (2 * (FX_KIDS + FX_SPX) + 2)]
        lb[GEN ** (2 * (FX_KIDS + FX_SPX) + 5)] = lb[GEN ** (2 * (FX_KIDS + FX_SPX) + 3)]
    # A faucet claim's successor evidence's fact, after it.
    fs_on = hint_witness("fx_fsucc_on")
    assert fs_on * fs_on == fs_on
    if fs_on == 1:
        ff = fx_faucet_successor()
        q0, q1 = fx_append(lb[GEN ** (2 * (FX_KIDS + FX_SPX) + 4)], lb[GEN ** (2 * (FX_KIDS + FX_SPX) + 5)], ff[0], ff[1])
        lb[GEN ** (2 * (FX_KIDS + FX_SPX) + 6)] = q0
        lb[GEN ** (2 * (FX_KIDS + FX_SPX) + 7)] = q1
    else:
        lb[GEN ** (2 * (FX_KIDS + FX_SPX) + 6)] = lb[GEN ** (2 * (FX_KIDS + FX_SPX) + 4)]
        lb[GEN ** (2 * (FX_KIDS + FX_SPX) + 7)] = lb[GEN ** (2 * (FX_KIDS + FX_SPX) + 5)]
    # A reserve release's fact, after it.
    rl_on = hint_witness("fx_rel_on")
    assert rl_on * rl_on == rl_on
    if rl_on == 1:
        fr = fx_release()
        q0, q1 = fx_append(lb[GEN ** (2 * (FX_KIDS + FX_SPX) + 6)], lb[GEN ** (2 * (FX_KIDS + FX_SPX) + 7)], fr[0], fr[1])
        lb[GEN ** (2 * (FX_KIDS + FX_SPX) + 8)] = q0
        lb[GEN ** (2 * (FX_KIDS + FX_SPX) + 9)] = q1
    else:
        lb[GEN ** (2 * (FX_KIDS + FX_SPX) + 8)] = lb[GEN ** (2 * (FX_KIDS + FX_SPX) + 6)]
        lb[GEN ** (2 * (FX_KIDS + FX_SPX) + 9)] = lb[GEN ** (2 * (FX_KIDS + FX_SPX) + 7)]
    own[GEN ** 0] = 4
    own[GEN ** 1] = 0
    own[GEN ** 2] = lb[GEN ** (2 * (FX_KIDS + FX_SPX) + 8)]
    own[GEN ** 3] = lb[GEN ** (2 * (FX_KIDS + FX_SPX) + 9)]
    for i in unroll(4, 34):
        own[GEN ** i] = 0
    return


def fx_discharge(cv, ncg, own, stride: Const, off: Const):
    # A carry child and a facts child whose list is exactly what the carry owes: the carry, owing nothing.
    xc = hint_witness("dc_carry")
    xf = hint_witness("dc_facts")
    assert ncg != 1
    assert log(xc) < log(ncg)
    assert log(xf) < log(ncg)
    car = cv * xc ** stride * GEN ** off
    fac = cv * xf ** stride * GEN ** off
    assert car[GEN ** 0] == 3
    assert fac[GEN ** 0] == 4
    assert fac[GEN ** 2] == car[GEN ** 32]
    assert fac[GEN ** 3] == car[GEN ** 33]
    for i in unroll(0, 32):
        own[GEN ** i] = car[GEN ** i]
    own[GEN ** 32] = 0
    own[GEN ** 33] = 0
    return


def main():
    # The carry alone, its step's statement and digest given: published, BLAKE3 of the carry's 34 cells.
    step = HeapBuf(34)
    carry = HeapBuf(36)
    hint_witness(step[0:34], "ef_step")
    sd = StackBuf(2)
    hint_witness(sd, "ef_step_digest")
    tab = fo_table()
    ef_carry(tab, step, sd[0], sd[1], carry)
    carry[GEN ** 34] = 0
    carry[GEN ** 35] = 0
    o = ef_chunk(carry, 0, GEN ** 9, 32, 10)
    pub = GEN ** 0
    pub[1] = o[0]
    pub[GEN] = o[1]
    return

