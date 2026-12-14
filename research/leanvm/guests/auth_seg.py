# Research build: authority evidence read as a stream, in segments (DSM no-walk acceptance). The reference is
# crates/vault_step/src/authority_seg_program.rs (its resolver is Core's resolve_owner_authority_at_position, its
# image the state this program holds); this file is its program, built from this file's constants and functions,
# the SPX256f program's, the stream functions of guests/bundle_seg.py and the successor segment program's
# (guests/succ_seg.py: ss_run, ss_final, ss_take, ss_cell, ss_head, ss_bytes, ss_le, ss_flush, ss_hash; read, not
# changed).
#
# Core's verify_authority_evidence decodes AuthorityEvidenceV1 strictly (prost, re-encode equality), so the bytes
# are one canonical layout: field 1 the genesis parameters, then every delegation (field 2), then every transition
# (field 3), each a SignedAuthorityObjectV1 (its CCB, then its signature unless empty), then the inclusion proof
# (field 4), the key (field 5, 64 bytes) and the attestation (field 6, 32 bytes). The resolver then folds the
# transitions from the sentinel to the bound position, consulting delegations as their activations resolve.
#
# The walk. The prover names the walk the resolver takes (W, hinted in every segment and bound by its digest in the
# state): the ladder D_0..D_k and the chain T_1..T_m, of each its digest, its signing digest and the digest of its
# signature's transcript, of a delegation its key and the chain position it activates at (a_j), of a transition its
# version, its new root and the delegation it binds (J_i). The first segment checks the walk is one the resolver
# takes: a_0 = 0 < a_1 < .. < a_k <= m - 1, J_i the ladder's top at T_i (the largest j with a_j <= i - 1), the
# versions strictly ascending. Every entry of the evidence is then read where it lies, and is one of:
# - a walked object (a delegation numbered j <= k, a transition whose predecessor is the sentinel or T_1..T_{m-1}):
#   its bytes are the walk's (its digest W's), its fields what the resolver checks of a consulted delegation or a
#   walked transition, and its signature verified here, in the proof that holds its bytes, under the key the
#   resolver verifies it with. Every copy is verified and its transcript (R, the FORS key and the layer roots) must
#   be W's: two copies are the same bytes, or SPX256f's hashes collide. Each walked object is seen at least once;
# - a delegation numbered k + 1 activating on no digest the resolver resolves before T_m (the sentinel,
#   T_1..T_{m-1}): never consulted;
# - a delegation numbered past k + 1, or a transition whose predecessor is none of the walked edges: never read.
# Every entry decodes as Core's decoders require (the envelopes, a delegation's algorithm and key length, the
# lengths). Then the inclusion proof folds the device's leaf to T_m's root (leaf to root forward from the leaf;
# root to leaf back from the root, each level's lower node hinted), and the key and attestation hash to the device.
#
# Coordinates: M = tag || 0 || evidence (35 + at most 1,048,576 bytes), a position g^x, x < 2^21; the cells of one
# hinted array; the address's stream takes M's bytes lazily, from AQ_AF, when a step needs it (a signature's
# check) or the segment ends.

# ======================================================================== authority segments: constants
# The state between two steps, AS_STW cells (authority_seg_program.rs, Image::cells):
AQ_P = 0
AQ_AT = 1
AQ_RUN = 2
AQ_RET = 3
AQ_AF = 4
AQ_AD = 5
AQ_BITS = 6
AQ_PSD = 7
AQ_PKEY = 9
AQ_PTAU = 13
AQ_G = 15
AQ_GRK = 17
AQ_N = 21
AQ_FLAG = 22
AQ_J = 23
AQ_DEVID = 24
AQ_ACC = 26
AQ_AK = 28
AQ_WD = 32
AQ_SD = 34
AQ_ST = 54
AS_STW = 74
AS_WMAX = 20
# What the next step reads (g^code): the genesis parameters; an entry while delegations may still come; an entry
# after a transition; a walked object's signature; a run of bytes nothing reads; siblings; the key and the end.
AT_GEN = 0
AT_D = 1
AT_T = 2
AT_SIGV = 3
AT_RUN = 4
AT_SIB = 5
AT_AK = 6
AT_DONE = 7
AS_NARMS = 8
# The walk W, AW cells: g^(k + 1), g^m, then AS_WMAX delegations of 11 cells (digest, key, signing digest, g^a,
# transcript digest) and AS_WMAX transitions of 17 (digest, signing digest, g^J, transcript digest, new root,
# version's eight bytes big-endian, each g^byte).
AW_D = 2
AW_T = 222
AW = 562
# The inclusion proof's direction bits, as the evidence packs them: at most 4,096 bytes, 257 cells.
AS_BC = 257
# The evidence's first byte in M, and the longest evidence a storage node holds: its end in M.
AS_M_OFF = 35
AS_M_END = 1048611
AS_SIG = 49856
# The constants block: a plain BLAKE3's stream, and the streams the address, the genesis, a delegation's digest and
# signing digest, a transition's digest and signing digest and the device id begin from; eight zero cells.
AK_E0 = 0
AK_ADDR0 = 48
AK_GEN0 = 96
AK_DLG0 = 144
AK_DLGS0 = 192
AK_TRN0 = 240
AK_TRNS0 = 288
AK_DEV0 = 336
AK_Z = 384
AS_KB = 392
AS_ADDR0 = AS_ADDR0_PLACEHOLDER
AS_GEN0 = AS_GEN0_PLACEHOLDER
AS_DLG0 = AS_DLG0_PLACEHOLDER
AS_DLGS0 = AS_DLGS0_PLACEHOLDER
AS_TRN0 = AS_TRN0_PLACEHOLDER
AS_TRNS0 = AS_TRNS0_PLACEHOLDER
AS_DEV0 = AS_DEV0_PLACEHOLDER
# A state's digest: BLAKE3 of the tag's two cells, the state's cells (its pointers as zero), the address's stream's
# cells and the direction bits' cells.
AS_DW = 2 + AS_STW + SS_SW + AS_BC
AS_STATE0 = AS_STATE0_PLACEHOLDER
AS_STATE1 = AS_STATE1_PLACEHOLDER
AS_START0 = AS_START0_PLACEHOLDER
AS_START1 = AS_START1_PLACEHOLDER
# The sentinels: the delegation chain's and the transition chain's.
AS_DSENT0 = AS_DSENT0_PLACEHOLDER
AS_DSENT1 = AS_DSENT1_PLACEHOLDER
AS_TSENT0 = AS_TSENT0_PLACEHOLDER
AS_TSENT1 = AS_TSENT1_PLACEHOLDER
# The fact's tag (facts.rs, authority: H(tag || 0)) and the network's digest (facts::network).
AS_KAUTH0 = AS_KAUTH0_PLACEHOLDER
AS_KAUTH1 = AS_KAUTH1_PLACEHOLDER
AS_NET0 = AS_NET0_PLACEHOLDER
AS_NET1 = AS_NET1_PLACEHOLDER
# The network's 11 bytes, as the genesis parameters carry them.
AS_NETB = AS_NETB_PLACEHOLDER
# The device tree's tags with their zero byte, placed for a shifted read: H(DSM/dev-merkle || 0 || l || r) reads
# from byte 1 of [AS_MERKLE_C, l, r]; H(DSM/dev-leaf || 0 || d) from byte 3 of [AS_LEAF_C, d].
AS_MERKLE_C = AS_MERKLE_C_PLACEHOLDER
AS_LEAF_C = AS_LEAF_C_PLACEHOLDER

# ======================================================================== authority segments: functions


def as_take(src, x, jn):
    # J realigned cells (jn = g^J) of the bytes from byte x of src: cell j holds bytes x + 16 j .. x + 16 j + 16.
    sg, cg = ss_cell(x)
    o = HeapBuf(jn)
    oc = match(log(sg), range(0, 16), lambda s: bs_realign_ro(src * cg, o, jn, s))
    return oc


@inline
def as_at(src, x):
    # The 16 bytes from byte x of src: g^(byte k) at w[k], its pattern at w[16 + k] (ss_bytes).
    o = as_take(src, x, GEN)
    w = ss_bytes(o[1])
    return w


def as_d(kb, k: Const, src, x, n: Const):
    # BLAKE3 of the stream at the constants block's cell k, after the n bytes from byte x of src.
    st = ss_run(kb * GEN ** k, src, x, GEN ** n)
    d = ss_final(st)
    return d


def as_node(l0, l1, r0, r1):
    # H(DSM/dev-merkle || 0 || l || r): 79 bytes, two blocks, each read from byte 1 of its cells.
    m = StackBuf(10)
    m[0] = AS_MERKLE_C
    m[1] = l0
    m[2] = l1
    m[3] = r0
    m[4] = r1
    for i in unroll(5, 10):
        m[i] = 0
    cv = StackBuf(6)
    cv[0] = B3_IV0
    cv[1] = B3_IV1
    blake3(m[8:10], m[8:10], cv[0:2], const((64 + BS_SHSEL[1] + TWO_32) * Y_TOWER), cv[2:4], x=m[2:4], y=m[4:6], w=m[0:2])
    blake3(m[8:10], m[8:10], cv[2:4], const((15 + BS_SHSEL[1] + 10 * TWO_32) * Y_TOWER), cv[4:6], x=m[6:8], y=m[8:10], w=m[4:6])
    return cv[4], cv[5]


def as_leaf(d0, d1):
    # H(DSM/dev-leaf || 0 || d): 45 bytes, one block, read from byte 3 of its cells.
    m = StackBuf(8)
    m[0] = AS_LEAF_C
    m[1] = d0
    m[2] = d1
    for i in unroll(3, 8):
        m[i] = 0
    cv = StackBuf(4)
    cv[0] = B3_IV0
    cv[1] = B3_IV1
    blake3(m[6:8], m[6:8], cv[0:2], const((45 + BS_SHSEL[3] + 11 * TWO_32) * Y_TOWER), cv[2:4], x=m[2:4], y=m[4:6], w=m[0:2])
    return cv[2], cv[3]


def as_pow2(r: Const):
    return GEN ** (2 ** r)


def as_verify_t(s0, s1, p0, p1, m0, m1, so, kb):
    # sx_verify (FIPS 205 Algorithm 20 over the 32-byte message (m0, m1)), its signature's cells written to so as
    # it reads them, answering the digest of its transcript: R, the FORS key and the roots of layers 0..15, the
    # nodes the check computes. Two signatures with one transcript are one signature, or a hash collides.
    tb = HeapBuf(38)
    r = StackBuf(2)
    hint_witness(r, "sx_r")
    so[GEN] = r[0]
    so[GEN ** 2] = r[1]
    d0, d1, d2, w12 = sx_hmsg(r[0], r[1], s0, s1, p0, p1, m0, m1)
    db0 = sx_bits128(d0)
    db1 = sx_bits128(d1)
    db2 = sx_bits128(d2)
    db3 = sx_bits32(w12)
    zz = [0, 0]
    sd = [s0, s1]
    ck = [SX_CTX_THASH0, SX_CTX_THASH1]
    key = StackBuf(2)
    blake3(sd, zz, ck, SX_MD_KEY, key)
    tn = StackBuf(16)
    for k in unroll(0, 16):
        tn[k] = sx_dbit(db0, db1, db2, db3, 8 * (47 - k // 2) + 4 * (k % 2)) + sx_dbit(db0, db1, db2, db3, 8 * (47 - k // 2) + 4 * (k % 2) + 1) * GEN + sx_dbit(db0, db1, db2, db3, 8 * (47 - k // 2) + 4 * (k % 2) + 2) * GEN ** 2 + sx_dbit(db0, db1, db2, db3, 8 * (47 - k // 2) + 4 * (k % 2) + 3) * GEN ** 3
    a0s = StackBuf(SX_D)
    for j in unroll(0, SX_D):
        acc = const(j * SX_TYPE)
        for k in unroll(j, 16):
            acc = acc + tn[k] * const(2 ** (64 + 8 * (7 - (k - j) // 2) + 4 * ((k - j) % 2)))
        a0s[j] = acc
    kp = db3[0] + db3[1] * GEN + db3[2] * GEN ** 2 + db3[3] * GEN ** 3
    kp56 = kp * SX_KP
    a1f = kp56 + const(3 * SX_TYPE)
    roots = StackBuf(72)
    roots[0] = a0s[0]
    roots[1] = kp56 + const(4 * SX_TYPE)
    for c in unroll(0, SX_K):
        sx_fors_tree(db0, db1, db2, db3, a0s[0], a1f, key, zz, roots, so, c)
    fpk = sx_tl(roots, key, 18)
    tb[1] = 0
    tb[GEN] = r[0]
    tb[GEN ** 2] = r[1]
    tb[GEN ** 3] = fpk[0]
    tb[GEN ** 4] = fpk[1]
    tb[GEN ** 37] = 0
    n0 = fpk[0]
    n1 = fpk[1]
    for j in unroll(0, SX_D):
        if const(j == 0):
            lq = 384
        else:
            lq = 8 * (47 - (j - 1) // 2) + 4 * ((j - 1) % 2)
        n0, n1 = sx_layer(a0s[j], key[0], key[1], n0, n1, sx_dbit(db0, db1, db2, db3, lq), sx_dbit(db0, db1, db2, db3, lq + 1), sx_dbit(db0, db1, db2, db3, lq + 2), sx_dbit(db0, db1, db2, db3, lq + 3), so * GEN ** (703 + 142 * j))
        if const(j // (SX_D - 1) == 0):
            tb[GEN ** (5 + 2 * j)] = n0
            tb[GEN ** (6 + 2 * j)] = n1
    assert n0 == p0
    assert n1 == p1
    t0, t1 = ss_hash(kb, tb, GEN ** (16 * 36))
    return t0, t1


def as_lt8(a, b):
    # The eight bytes at a (g^byte, most significant first) are below those at b: the first byte they differ in.
    hg = hint_witness("as_vd")
    assert log(hg) < 8
    for ig in mul_range(1, hg):
        assert a[ig] == b[ig]
    ss_le(a[hg] * GEN, b[hg])
    return


def as_wcheck(w, kd, mt):
    # The walk is one Core's resolver takes (the file's head): its counts, the ladder's activations, each
    # transition's delegation the ladder's top at it, the versions ascending.
    assert kd != 1
    assert log(kd) < AS_WMAX + 1
    assert mt != 1
    assert log(mt) < AS_WMAX + 1
    wd = w * GEN ** AW_D
    wt = w * GEN ** AW_T
    assert wd[GEN ** 8] == 1
    mm = mt / GEN
    for jg in mul_range(GEN, kd):
        cur = wd * jg ** 11
        prv = cur / GEN ** 11
        ss_le(prv[GEN ** 8] * GEN, cur[GEN ** 8])
        ss_le(cur[GEN ** 8], mm)
    for ig in mul_range(1, mt):
        e = wt * ig ** 17
        jj = e[GEN ** 4]
        ss_le(jj * GEN, kd)
        aj = wd * jj ** 11
        ss_le(aj[GEN ** 8], ig)
        zz = StackBuf(2)
        if jj * GEN == kd:
            zz[0] = 0
        else:
            ss_le(ig * GEN, aj[GEN ** 19])
            zz[0] = 1
        if ig == 1:
            zz[1] = 0
        else:
            pv = e / GEN ** 17
            as_lt8(pv * GEN ** 9, e * GEN ** 9)
            zz[1] = 1
    return


def as_notin(x0, x1, tdl, mt):
    # (x0, x1) is none of the walked edges' digests: the sentinel and T_1..T_{m-1} (tdl's first m). For each, the
    # cell that differs, hinted, and its difference's inverse.
    for ig in mul_range(1, mt):
        h = StackBuf(2)
        hint_witness(h, "as_nm")
        sl = h[0]
        assert sl * sl == sl
        e = tdl * ig * ig
        d = (1 + sl) * (x0 + e[1]) + sl * (x1 + e[GEN])
        assert d * h[1] == 1
    return


def as_seen(s, t, base: Const, ig):
    # The seen flags at base: flag i set when it was, or when i is the index ig (g^i), which the hinted one-hot
    # vector names.
    e = StackBuf(AS_WMAX)
    hint_witness(e, "as_seen")
    sm = 0
    pm = 0
    for i in unroll(0, AS_WMAX):
        assert e[i] * e[i] == e[i]
        sm = sm + e[i]
        pm = pm + e[i] * GEN ** i
        a = s[GEN ** (base + i)]
        t[GEN ** (base + i)] = a + e[i] + a * e[i]
    assert sm == 1
    assert pm == ig
    return


def as_unseen(s, t, base: Const):
    # The seen flags at base as they were.
    for i in unroll(0, AS_WMAX):
        t[GEN ** (base + i)] = s[GEN ** (base + i)]
    return


@inline
def as_ctl(t, p, at, run, ret, af, ad):
    t[1] = p
    t[GEN ** AQ_AT] = at
    t[GEN ** AQ_RUN] = run
    t[GEN ** AQ_RET] = ret
    t[GEN ** AQ_AF] = af
    t[GEN ** AQ_AD] = ad
    return


@inline
def as_keep(s, t, a1: Const, b1: Const, a2: Const, b2: Const, a3: Const, b3: Const):
    # The cells from AQ_BITS on, outside [a1, b1), [a2, b2) and [a3, b3), as they were.
    for i in unroll(AQ_BITS, AS_STW):
        if const(((i + 256 - a1) // 256) * (1 - (i + 256 - b1) // 256) + ((i + 256 - a2) // 256) * (1 - (i + 256 - b2) // 256) + ((i + 256 - a3) // 256) * (1 - (i + 256 - b3) // 256) == 0):
            t[GEN ** i] = s[GEN ** i]
    return


@inline
def as_pend(s, t, k0, k1, k2, k3, d0, d1, u0, u1):
    t[GEN ** AQ_PKEY] = k0
    t[GEN ** (AQ_PKEY + 1)] = k1
    t[GEN ** (AQ_PKEY + 2)] = k2
    t[GEN ** (AQ_PKEY + 3)] = k3
    t[GEN ** AQ_PSD] = d0
    t[GEN ** (AQ_PSD + 1)] = d1
    t[GEN ** AQ_PTAU] = u0
    t[GEN ** (AQ_PTAU + 1)] = u1
    return


def as_sighead(src, e, ln, base: Const):
    # An entry's end after its CCB, at e: no signature (the entry is base bytes long), or the signature field's key
    # and length (S >= 1; proto3 leaves an empty one out). Answers g^S (1 for none) and where its bytes begin.
    hs = hint_witness("as_hs")
    assert hs * hs == hs
    r = StackBuf(2)
    if hs == 1:
        oh = as_take(src, e, GEN)
        k2, sl, hb2, pat2 = ss_head(oh[1])
        assert k2 == 18
        assert sl != 1
        assert ln == GEN ** base * hb2 * sl
        r[0] = sl
        r[1] = e * hb2
    else:
        assert ln == GEN ** base
        r[0] = 1
        r[1] = e
    return r[0], r[1]


def as_after(s, t, sl, sp, ret, keep_af, keep_ad):
    # An entry no walk reads: its signature (if any) is a run nothing reads, then the next entry.
    p = s[1]
    if sl == 1:
        as_ctl(t, sp, ret, 1, 1, keep_af, keep_ad)
    else:
        as_ctl(t, sp, GEN ** AT_RUN, sl, ret, keep_af, keep_ad)
    return


def as_gen(src, kb, w, tdl, ddl, s, t):
    # Field 1, the genesis parameters (decode_genesis_params): 125 bytes of the network's; the root key; g their
    # digest (P0: the fact names g, which the step that owes it requires to be the register's).
    p = s[1]
    assert s[GEN ** AQ_AT] == GEN ** AT_GEN
    b = as_at(src, p)
    assert b[0] == GEN ** 10
    assert b[1] == GEN ** 125
    assert b[2] == 1
    assert b[3] == GEN ** 24
    assert b[4] == 1
    assert b[5] == GEN
    c = as_at(src, p * GEN ** 38)
    assert c[0] == 1
    assert c[1] == 1
    assert c[2] == 1
    assert c[3] == GEN ** 11
    for i in unroll(0, 11):
        assert c[4 + i] == GEN ** AS_NETB[i]
    d = as_at(src, p * GEN ** 57)
    assert d[0] == 1
    assert d[1] == GEN ** 2
    assert d[2] == 1
    assert d[3] == 1
    assert d[4] == 1
    assert d[5] == GEN ** 64
    grk = as_take(src, p * GEN ** 63, GEN ** 4)
    g = as_d(kb, AK_GEN0, src, p * GEN ** 2, 125)
    t[GEN ** AQ_G] = g[0]
    t[GEN ** (AQ_G + 1)] = g[1]
    for i in unroll(0, 4):
        t[GEN ** (AQ_GRK + i)] = grk[GEN ** i]
    as_ctl(t, p * GEN ** 127, GEN ** AT_D, 1, 1, s[GEN ** AQ_AF], s[GEN ** AQ_AD])
    as_keep(s, t, AQ_G, AQ_GRK + 4, 0, 0, 0, 0)
    return 1


def as_del(src, kb, w, tdl, ddl, s, t):
    # A delegation entry (field 2): its CCB decodes (decode_delegation: the envelope, the SPX256f algorithm, a
    # 64-byte key), then it is one of: walked (numbered j <= k: W's D_j, the fields the ladder checks, its
    # signature next); numbered k + 1 activating on no walked edge; numbered past k + 1.
    p = s[1]
    assert s[GEN ** AQ_AT] == GEN ** AT_D
    kd = w[1]
    mt = w[GEN]
    o = as_take(src, p, GEN)
    key, ln, hb, pat = ss_head(o[1])
    assert key == 18
    q = p * hb
    b0 = as_at(src, q)
    assert b0[0] == GEN ** 10
    assert b0[1] == GEN ** 182
    assert b0[2] == GEN
    assert b0[3] == 1
    assert b0[4] == GEN ** 25
    assert b0[5] == 1
    assert b0[6] == GEN
    b1 = as_at(src, q * GEN ** 39)
    assert b1[4] == 1
    assert b1[5] == GEN ** 2
    assert b1[6] == 1
    assert b1[7] == 1
    assert b1[8] == 1
    assert b1[9] == GEN ** 64
    bn = as_at(src, q * GEN ** 113)
    sl, sp = as_sighead(src, q * GEN ** 185, ln, 185)
    act = as_take(src, q * GEN ** 153, GEN ** 2)
    cls = hint_witness("as_cls")
    assert log(cls) < 3
    if cls == 1:
        # Walked: D_j, j < k + 1 the number.
        jg = hint_witness("as_idx")
        ss_le(jg * GEN, kd)
        for i in unroll(0, 7):
            assert bn[i] == 1
        assert bn[7] == jg
        wd = w * GEN ** AW_D * jg ** 11
        dg = as_d(kb, AK_DLG0, src, q * GEN ** 3, 182)
        assert dg[0] == wd[1]
        assert dg[1] == wd[GEN]
        sd = as_d(kb, AK_DLGS0, src, q * GEN ** 3, 182)
        assert sd[0] == wd[GEN ** 6]
        assert sd[1] == wd[GEN ** 7]
        gc = as_take(src, q * GEN ** 7, GEN ** 2)
        assert gc[1] == s[GEN ** AQ_G]
        assert gc[GEN] == s[GEN ** (AQ_G + 1)]
        # The role and its version (P1).
        assert b1[0] == 1
        assert b1[1] == GEN
        assert b1[2] == 1
        assert b1[3] == GEN
        pk = as_take(src, q * GEN ** 49, GEN ** 4)
        for i in unroll(0, 4):
            assert pk[GEN ** i] == wd[GEN ** (2 + i)]
        par = as_take(src, q * GEN ** 121, GEN ** 2)
        dp = ddl * jg * jg
        assert par[1] == dp[1]
        assert par[GEN] == dp[GEN]
        ta = tdl * wd[GEN ** 8] * wd[GEN ** 8]
        assert act[1] == ta[1]
        assert act[GEN] == ta[GEN]
        # Its signature: SPX256f's length, verified next under the root key.
        assert sl == GEN ** AS_SIG
        as_pend(s, t, s[GEN ** AQ_GRK], s[GEN ** (AQ_GRK + 1)], s[GEN ** (AQ_GRK + 2)], s[GEN ** (AQ_GRK + 3)], wd[GEN ** 6], wd[GEN ** 7], wd[GEN ** 9], wd[GEN ** 10])
        as_ctl(t, sp, GEN ** AT_SIGV, 1, GEN ** AT_D, s[GEN ** AQ_AF], s[GEN ** AQ_AD])
        as_seen(s, t, AQ_SD, jg)
    else:
        as_pend(s, t, s[GEN ** AQ_PKEY], s[GEN ** (AQ_PKEY + 1)], s[GEN ** (AQ_PKEY + 2)], s[GEN ** (AQ_PKEY + 3)], s[GEN ** AQ_PSD], s[GEN ** (AQ_PSD + 1)], s[GEN ** AQ_PTAU], s[GEN ** (AQ_PTAU + 1)])
        if cls == GEN:
            # Numbered k + 1: its activation is none the resolver resolves before T_m.
            for i in unroll(0, 7):
                assert bn[i] == 1
            assert bn[7] == kd
            as_notin(act[1], act[GEN], tdl, mt)
        else:
            # Numbered past k + 1: a high byte not zero, or the low byte past k + 1.
            hz = hint_witness("as_hi")
            assert hz * hz == hz
            if hz == 1:
                e = StackBuf(7)
                hint_witness(e, "as_hix")
                sm = 0
                xv = 0
                for i in unroll(0, 7):
                    assert e[i] * e[i] == e[i]
                    sm = sm + e[i]
                    xv = xv + e[i] * (bn[i] + 1)
                assert sm == 1
                iv = hint_witness("as_inv")
                assert xv * iv == 1
            else:
                for i in unroll(0, 7):
                    assert bn[i] == 1
                ss_le(kd * GEN, bn[7])
        as_after(s, t, sl, sp, GEN ** AT_D, s[GEN ** AQ_AF], s[GEN ** AQ_AD])
        as_unseen(s, t, AQ_SD)
    as_keep(s, t, AQ_PSD, AQ_PTAU + 2, AQ_SD, AQ_SD + AS_WMAX, 0, 0)
    return 1


def as_trn(src, kb, w, tdl, ddl, s, t):
    # A transition entry (field 3): its CCB decodes (the envelope; 140 bytes), then it is walked (its predecessor
    # the sentinel or T_{i-1}, i <= m: W's T_i, the fields the fold checks, its signature next under the key of the
    # delegation it binds) or its predecessor is none of the walked edges.
    p = s[1]
    at = s[GEN ** AQ_AT]
    assert (at + GEN ** AT_D) * (at + GEN ** AT_T) == 0
    mt = w[GEN]
    o = as_take(src, p, GEN)
    key, ln, hb, pat = ss_head(o[1])
    assert key == 26
    q = p * hb
    b0 = as_at(src, q)
    assert b0[0] == GEN ** 10
    assert b0[1] == GEN ** 140
    assert b0[2] == GEN
    assert b0[3] == 1
    assert b0[4] == GEN ** 26
    assert b0[5] == 1
    assert b0[6] == GEN
    sl, sp = as_sighead(src, q * GEN ** 143, ln, 143)
    pred = as_take(src, q * GEN ** 39, GEN ** 2)
    cls = hint_witness("as_cls")
    assert cls * cls == cls
    if cls == 1:
        # Walked: T_i, g^(i - 1) the index.
        xg = hint_witness("as_idx")
        ss_le(xg * GEN, mt)
        tp = tdl * xg * xg
        assert pred[1] == tp[1]
        assert pred[GEN] == tp[GEN]
        wt = w * GEN ** AW_T * xg ** 17
        dg = as_d(kb, AK_TRN0, src, q * GEN ** 3, 140)
        assert dg[0] == wt[1]
        assert dg[1] == wt[GEN]
        sd = as_d(kb, AK_TRNS0, src, q * GEN ** 3, 140)
        assert sd[0] == wt[GEN ** 2]
        assert sd[1] == wt[GEN ** 3]
        gc = as_take(src, q * GEN ** 7, GEN ** 2)
        assert gc[1] == s[GEN ** AQ_G]
        assert gc[GEN] == s[GEN ** (AQ_G + 1)]
        rt = as_take(src, q * GEN ** 71, GEN ** 2)
        assert rt[1] == wt[GEN ** 7]
        assert rt[GEN] == wt[GEN ** 8]
        bv = as_at(src, q * GEN ** 103)
        for i in unroll(0, 8):
            assert bv[i] == wt[GEN ** (9 + i)]
        jj = wt[GEN ** 4]
        wd = w * GEN ** AW_D * jj ** 11
        dd = as_take(src, q * GEN ** 111, GEN ** 2)
        assert dd[1] == wd[1]
        assert dd[GEN] == wd[GEN]
        assert sl == GEN ** AS_SIG
        as_pend(s, t, wd[GEN ** 2], wd[GEN ** 3], wd[GEN ** 4], wd[GEN ** 5], wt[GEN ** 2], wt[GEN ** 3], wt[GEN ** 5], wt[GEN ** 6])
        as_ctl(t, sp, GEN ** AT_SIGV, 1, GEN ** AT_T, s[GEN ** AQ_AF], s[GEN ** AQ_AD])
        as_seen(s, t, AQ_ST, xg)
    else:
        as_pend(s, t, s[GEN ** AQ_PKEY], s[GEN ** (AQ_PKEY + 1)], s[GEN ** (AQ_PKEY + 2)], s[GEN ** (AQ_PKEY + 3)], s[GEN ** AQ_PSD], s[GEN ** (AQ_PSD + 1)], s[GEN ** AQ_PTAU], s[GEN ** (AQ_PTAU + 1)])
        as_notin(pred[1], pred[GEN], tdl, mt)
        as_after(s, t, sl, sp, GEN ** AT_T, s[GEN ** AQ_AF], s[GEN ** AQ_AD])
        as_unseen(s, t, AQ_ST)
    as_keep(s, t, AQ_PSD, AQ_PTAU + 2, AQ_ST, AQ_ST + AS_WMAX, 0, 0)
    return 1


def as_sigv(src, kb, w, tdl, ddl, s, t):
    # A walked object's signature: verified here, where its bytes are, under the pending key over the pending
    # signing digest, its transcript W's. The address's stream takes the bytes before it from the evidence's cells
    # and the signature's from the cells the check wrote, so the bytes verified are the bytes the address hashes.
    p = s[1]
    assert s[GEN ** AQ_AT] == GEN ** AT_SIGV
    ad1 = ss_flush(s[GEN ** AQ_AD], src, s[GEN ** AQ_AF], p)
    so = bs_sigbuf()
    u0, u1 = as_verify_t(s[GEN ** AQ_PKEY], s[GEN ** (AQ_PKEY + 1)], s[GEN ** (AQ_PKEY + 2)], s[GEN ** (AQ_PKEY + 3)], s[GEN ** AQ_PSD], s[GEN ** (AQ_PSD + 1)], so / GEN, kb)
    assert u0 == s[GEN ** AQ_PTAU]
    assert u1 == s[GEN ** (AQ_PTAU + 1)]
    ad2 = ss_run(ad1, so / GEN ** 4, GEN ** 64, GEN ** AS_SIG)
    p2 = p * GEN ** AS_SIG
    as_ctl(t, p2, s[GEN ** AQ_RET], 1, 1, p2, ad2)
    as_keep(s, t, 0, 0, 0, 0, 0, 0)
    return 1


def as_run(src, kb, w, tdl, ddl, s, t):
    # A piece of a run nothing reads (an unread entry's signature): the prover's count of its bytes, one at least
    # and no more than are left.
    p = s[1]
    run = s[GEN ** AQ_RUN]
    assert s[GEN ** AQ_AT] == GEN ** AT_RUN
    tk = hint_witness("as_take")
    ss_le(GEN, tk)
    ss_le(tk, run)
    r2 = run / tk
    if r2 == 1:
        as_ctl(t, p * tk, s[GEN ** AQ_RET], 1, 1, s[GEN ** AQ_AF], s[GEN ** AQ_AD])
    else:
        as_ctl(t, p * tk, GEN ** AT_RUN, r2, s[GEN ** AQ_RET], s[GEN ** AQ_AF], s[GEN ** AQ_AD])
    as_keep(s, t, 0, 0, 0, 0, 0, 0)
    return 1


def as_proof(src, kb, w, tdl, ddl, s, t):
    # Field 4, the inclusion proof (DevTreeProof::from_bytes): n (four bytes, little-endian), the order (0 root to
    # leaf, 1 leaf to root), n again, ceil(n / 8) bytes of direction bits whose bits past n are zero, 32 n bytes of
    # siblings. Every walked object has been seen (the entries are behind). The device id is hinted here and
    # checked against the key and attestation at the end; the fold starts from its leaf (leaf to root) or from
    # T_m's root (root to leaf).
    bits = HeapBuf(AS_BC)
    p = s[1]
    at = s[GEN ** AQ_AT]
    assert (at + GEN ** AT_D) * (at + GEN ** AT_T) == 0
    kd = w[1]
    mt = w[GEN]
    o = as_take(src, p, GEN)
    key, ln, hb, pat = ss_head(o[1])
    assert key == 34
    q = p * hb
    h = as_at(src, q)
    assert h[2] == 1
    assert h[3] == 1
    for i in unroll(0, 4):
        assert h[5 + i] == h[i]
    fb = h[4]
    assert (fb + 1) * (fb + GEN) == 0
    fl = (fb + 1) / (GEN + 1)
    ng = h[0] * ss_p256(h[1])
    dr = StackBuf(1)
    hint_decompose_digits_exponent(dr, ng, 16, 1, 3, 0)
    rr = dr[0]
    dq = StackBuf(1)
    hint_decompose_digits_exponent(dq, ng, 16, 1, 13, 3)
    qq = dq[0]
    assert log(rr) < 8
    assert log(qq) < 8192
    q2 = qq * qq
    q4 = q2 * q2
    assert q4 * q4 * rr == ng
    bq = StackBuf(1)
    if rr == 1:
        bq[0] = qq
    else:
        bq[0] = qq * GEN
        lb = as_at(src, q * GEN ** 9 * qq)
        pw = match(log(rr), range(0, 8), lambda r: as_pow2(r))
        ss_le(lb[0] * GEN, pw)
    bg = bq[0]
    assert log(bg) < 4097
    n2 = ng * ng
    n4 = n2 * n2
    n8 = n4 * n4
    n16 = n8 * n8
    assert ln == GEN ** 9 * bg * n16 * n16
    # The bits, B = 16 c + e bytes: c whole cells and e bytes of one more, the cells after them zero.
    de = StackBuf(1)
    hint_decompose_digits_exponent(de, bg, 13, 1, 4, 0)
    eg = de[0]
    dc = StackBuf(1)
    hint_decompose_digits_exponent(dc, bg, 13, 1, 9, 4)
    cg = dc[0]
    assert log(eg) < 16
    assert log(cg) < 257
    assert bs_p16(cg) * eg == bg
    ob = as_take(src, q * GEN ** 9, cg * GEN)
    for ig in mul_range(1, cg):
        bits[ig] = ob[ig]
    bits[cg] = bs_merge(ob[cg], 0, eg)
    bz = bits * cg * GEN
    for ig in mul_range(1, GEN ** (AS_BC - 1) / cg):
        bz[ig] = 0
    # Every walked object seen.
    sdp = s * GEN ** AQ_SD
    for jg in mul_range(1, kd):
        assert sdp[jg] == 1
    stp = s * GEN ** AQ_ST
    for ig in mul_range(1, mt):
        assert stp[ig] == 1
    dv = StackBuf(2)
    hint_witness(dv, "as_devid")
    wm = w * GEN ** AW_T * (mt / GEN) ** 17
    ac = StackBuf(2)
    if fl == 1:
        l0, l1 = as_leaf(dv[0], dv[1])
        ac[0] = l0
        ac[1] = l1
    else:
        ac[0] = wm[GEN ** 7]
        ac[1] = wm[GEN ** 8]
    t[GEN ** AQ_BITS] = bits
    t[GEN ** AQ_N] = ng
    t[GEN ** AQ_FLAG] = fl
    t[GEN ** AQ_J] = 1
    t[GEN ** AQ_DEVID] = dv[0]
    t[GEN ** (AQ_DEVID + 1)] = dv[1]
    t[GEN ** AQ_ACC] = ac[0]
    t[GEN ** (AQ_ACC + 1)] = ac[1]
    p2 = q * GEN ** 9 * bg
    if ng == 1:
        as_ctl(t, p2, GEN ** AT_AK, 1, 1, s[GEN ** AQ_AF], s[GEN ** AQ_AD])
    else:
        as_ctl(t, p2, GEN ** AT_SIB, 1, 1, s[GEN ** AQ_AF], s[GEN ** AQ_AD])
    as_keep(s, t, AQ_BITS, AQ_BITS + 1, AQ_N, AQ_ACC + 2, 0, 0)
    return 1


def as_sib(src, kb, w, tdl, ddl, s, t):
    # The prover's count of siblings, one at least and no more than are left. Sibling j (stored order) is level j
    # leaf to root, level n - 1 - j root to leaf (Core reverses the stored order and zips the bits in order). Leaf to
    # root: acc' = node(acc, sib) or node(sib, acc) by the level's bit. Root to leaf: the lower node hinted, its
    # node with the sibling the node above. The bits of the levels read are the bits of their cells, hinted and
    # rebuilt.
    p = s[1]
    assert s[GEN ** AQ_AT] == GEN ** AT_SIB
    ng = s[GEN ** AQ_N]
    jg = s[GEN ** AQ_J]
    fl = s[GEN ** AQ_FLAG]
    tg = hint_witness("as_take")
    ss_le(GEN, tg)
    j2 = jg * tg
    ss_le(j2, ng)
    lw = StackBuf(1)
    if fl == 1:
        lw[0] = jg
    else:
        lw[0] = ng / j2
    lo = lw[0]
    hi = lo * tg / GEN
    da = StackBuf(1)
    hint_decompose_digits_exponent(da, lo, 16, 1, 9, 7)
    c0 = da[0]
    db = StackBuf(1)
    hint_decompose_digits_exponent(db, lo, 16, 1, 7, 0)
    b0 = db[0]
    assert log(c0) < 512
    assert log(b0) < 128
    dc = StackBuf(1)
    hint_decompose_digits_exponent(dc, hi, 16, 1, 9, 7)
    c1 = dc[0]
    dd = StackBuf(1)
    hint_decompose_digits_exponent(dd, hi, 16, 1, 7, 0)
    b1 = dd[0]
    assert log(c1) < 512
    assert log(b1) < 128
    x0 = c0 * c0
    x0 = x0 * x0
    x0 = x0 * x0
    x0 = x0 * x0
    x0 = x0 * x0
    x0 = x0 * x0
    x0 = x0 * x0
    assert x0 * b0 == lo
    x1 = c1 * c1
    x1 = x1 * x1
    x1 = x1 * x1
    x1 = x1 * x1
    x1 = x1 * x1
    x1 = x1 * x1
    x1 = x1 * x1
    assert x1 * b1 == hi
    nc = c1 / c0 * GEN
    y = nc * nc
    y = y * y
    y = y * y
    y = y * y
    y = y * y
    y = y * y
    y = y * y
    bb = HeapBuf(y)
    t2 = tg * tg
    acs = HeapBuf(t2 * GEN ** 2)
    bits = s[GEN ** AQ_BITS] * c0
    for cg in mul_range(1, nc):
        c2 = cg * cg
        c4 = c2 * c2
        c8 = c4 * c4
        c16 = c8 * c8
        c32 = c16 * c16
        c64 = c32 * c32
        bc = bb * c64 * c64
        hint_witness(bc[0:128], "as_bits")
        lo_ = 0
        hi_ = 0
        for i in unroll(0, 64):
            u = bc[GEN ** i]
            v = bc[GEN ** (64 + i)]
            assert u * u == u
            assert v * v == v
            lo_ = lo_ + u * GEN ** i
            hi_ = hi_ + v * GEN ** i
        assert lo_ + Y_TOWER * hi_ == bits[cg]
    acs[1] = s[GEN ** AQ_ACC]
    acs[GEN] = s[GEN ** (AQ_ACC + 1)]
    for ug in mul_range(1, tg):
        u2 = ug * ug
        u4 = u2 * u2
        u8 = u4 * u4
        u16 = u8 * u8
        sb = as_take(src, p * u16 * u16, GEN ** 2)
        lv = StackBuf(1)
        if fl == 1:
            lv[0] = jg * ug
        else:
            lv[0] = ng / (jg * ug * GEN)
        bt = bb * (lv[0] / x0)
        bit = bt[1]
        cur = acs * u2
        nx = cur * GEN ** 2
        inp = StackBuf(2)
        if fl == 1:
            inp[0] = cur[1]
            inp[1] = cur[GEN]
        else:
            hint_witness(inp, "as_acc")
        l0 = inp[0] + bit * (inp[0] + sb[1])
        l1 = inp[1] + bit * (inp[1] + sb[GEN])
        r0 = sb[1] + bit * (sb[1] + inp[0])
        r1 = sb[GEN] + bit * (sb[GEN] + inp[1])
        o0, o1 = as_node(l0, l1, r0, r1)
        if fl == 1:
            nx[1] = o0
            nx[GEN] = o1
        else:
            assert o0 == cur[1]
            assert o1 == cur[GEN]
            nx[1] = inp[0]
            nx[GEN] = inp[1]
    fin = acs * t2
    t[GEN ** AQ_J] = j2
    t[GEN ** AQ_ACC] = fin[1]
    t[GEN ** (AQ_ACC + 1)] = fin[GEN]
    t2_ = tg * tg
    t4 = t2_ * t2_
    t8 = t4 * t4
    t16 = t8 * t8
    p2 = p * t16 * t16
    if j2 == ng:
        as_ctl(t, p2, GEN ** AT_AK, 1, 1, s[GEN ** AQ_AF], s[GEN ** AQ_AD])
    else:
        as_ctl(t, p2, GEN ** AT_SIB, 1, 1, s[GEN ** AQ_AF], s[GEN ** AQ_AD])
    as_keep(s, t, AQ_J, AQ_J + 1, AQ_ACC, AQ_ACC + 2, 0, 0)
    return 1


def as_ak(src, kb, w, tdl, ddl, s, t):
    # Fields 5 and 6, the key (64 bytes: every consumer of the proven key takes SPX256f's) and the attestation (32),
    # and the evidence's end: the device id is H(DSM/devid || key || attestation) (P5), the fold has reached T_m's
    # root from its leaf, or its leaf from the root (P4), and the evidence is no longer than a storage node holds.
    p = s[1]
    assert s[GEN ** AQ_AT] == GEN ** AT_AK
    mt = w[GEN]
    b = as_at(src, p)
    assert b[0] == GEN ** 42
    assert b[1] == GEN ** 64
    c = as_at(src, p * GEN ** 66)
    assert c[0] == GEN ** 50
    assert c[1] == GEN ** 32
    ak = as_take(src, p * GEN ** 2, GEN ** 4)
    st = ss_run(kb * GEN ** AK_DEV0, src, p * GEN ** 2, GEN ** 64)
    st2 = ss_run(st, src, p * GEN ** 68, GEN ** 32)
    dv = ss_final(st2)
    assert dv[0] == s[GEN ** AQ_DEVID]
    assert dv[1] == s[GEN ** (AQ_DEVID + 1)]
    p2 = p * GEN ** 100
    ss_le(p2, GEN ** AS_M_END)
    wm = w * GEN ** AW_T * (mt / GEN) ** 17
    if s[GEN ** AQ_FLAG] == 1:
        assert s[GEN ** AQ_ACC] == wm[GEN ** 7]
        assert s[GEN ** (AQ_ACC + 1)] == wm[GEN ** 8]
    else:
        l0, l1 = as_leaf(dv[0], dv[1])
        assert s[GEN ** AQ_ACC] == l0
        assert s[GEN ** (AQ_ACC + 1)] == l1
    for i in unroll(0, 4):
        t[GEN ** (AQ_AK + i)] = ak[GEN ** i]
    as_ctl(t, p2, GEN ** AT_DONE, 1, 1, s[GEN ** AQ_AF], s[GEN ** AQ_AD])
    as_keep(s, t, AQ_AK, AQ_AK + 4, 0, 0, 0, 0)
    return 1


def as_steps(src, kb, w, tdl, ddl, sts, n):
    # n steps from the state at sts, each writing the next AS_STW cells on (a stride of 128).
    for ig in mul_range(1, n):
        i2 = ig * ig
        i4 = i2 * i2
        i8 = i4 * i4
        i16 = i8 * i8
        i32 = i16 * i16
        i64 = i32 * i32
        s = sts * i64 * i64
        t = s * GEN ** 128
        op = hint_witness("as_op")
        assert log(op) < AS_NARMS
        done = match(log(op), range(0, 1), lambda k: as_gen(src, kb, w, tdl, ddl, s, t), range(1, 2), lambda k: as_del(src, kb, w, tdl, ddl, s, t), range(2, 3), lambda k: as_trn(src, kb, w, tdl, ddl, s, t), range(3, 4), lambda k: as_sigv(src, kb, w, tdl, ddl, s, t), range(4, 5), lambda k: as_run(src, kb, w, tdl, ddl, s, t), range(5, 6), lambda k: as_proof(src, kb, w, tdl, ddl, s, t), range(6, 7), lambda k: as_sib(src, kb, w, tdl, ddl, s, t), range(7, 8), lambda k: as_ak(src, kb, w, tdl, ddl, s, t))
    return 1


def as_consts():
    kb = HeapBuf(AS_KB)
    for i in unroll(0, SS_SW):
        kb[GEN ** (AK_E0 + i)] = SS_E0[i]
        kb[GEN ** (AK_ADDR0 + i)] = AS_ADDR0[i]
        kb[GEN ** (AK_GEN0 + i)] = AS_GEN0[i]
        kb[GEN ** (AK_DLG0 + i)] = AS_DLG0[i]
        kb[GEN ** (AK_DLGS0 + i)] = AS_DLGS0[i]
        kb[GEN ** (AK_TRN0 + i)] = AS_TRN0[i]
        kb[GEN ** (AK_TRNS0 + i)] = AS_TRNS0[i]
        kb[GEN ** (AK_DEV0 + i)] = AS_DEV0[i]
    for i in unroll(0, 8):
        kb[GEN ** (AK_Z + i)] = 0
    return kb


def as_digest(kb, s, ad, bits):
    # The digest of the state s with the address's stream ad and the direction bits: every cell of each.
    b = HeapBuf(AS_DW + 2)
    b[1] = 0
    b[GEN] = AS_STATE0
    b[GEN ** 2] = AS_STATE1
    for i in unroll(0, AS_STW):
        if const(i == AQ_AD):
            b[GEN ** (3 + i)] = 0
        elif const(i == AQ_BITS):
            b[GEN ** (3 + i)] = 0
        else:
            b[GEN ** (3 + i)] = s[GEN ** i]
    for i in unroll(0, SS_SW):
        b[GEN ** (3 + AS_STW + i)] = ad[GEN ** i]
    for i in unroll(0, AS_BC):
        b[GEN ** (3 + AS_STW + SS_SW + i)] = bits[GEN ** i]
    b[GEN ** (AS_DW + 1)] = 0
    d0, d1 = ss_hash(kb, b, GEN ** (16 * AS_DW))
    return d0, d1


def as_segment():
    # One segment proof's work: the walk W (its digest the state's), then the read from the state the previous
    # segment's digest names (or the evidence's start, checking W) over M's bytes from that state's position, and
    # the digest of the state it ends at or, the last, the fact.
    fi = hint_witness("as_first")
    la = hint_witness("as_last")
    c0 = hint_witness("as_c0")
    nch = hint_witness("as_nch")
    n = hint_witness("as_steps")
    assert fi * fi == fi
    assert la * la == la
    assert log(nch) < 8192
    assert log(n) < 8192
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
    n128 = n64 * n64
    sts = HeapBuf(n128 * GEN ** 128)
    raw = HeapBuf(AS_STW)
    sa = HeapBuf(SS_SW)
    sb = HeapBuf(AS_BC)
    fs = HeapBuf(AS_STW)
    wb = HeapBuf(AW + 2)
    tdl = HeapBuf(2 * AS_WMAX + 2)
    ddl = HeapBuf(2 * AS_WMAX + 2)
    fb = HeapBuf(30)
    io = StackBuf(2)
    oo = StackBuf(2)
    kb = as_consts()
    for cg in mul_range(1, nch):
        g2 = cg * cg
        g4 = g2 * g2
        g8 = g4 * g4
        g16 = g8 * g8
        hint_witness(buf[g16 : g16 + 16], "as_src")
    src = buf / c0
    # The walk, its digest, and the lists of the walked edges' digests (the sentinel, then T_1..T_20) and of the
    # parents the ladder requires (the delegation sentinel, then D_0..D_19).
    wb[1] = 0
    hint_witness(wb[1 : AW + 1], "as_w")
    wb[GEN ** (AW + 1)] = 0
    w = wb * GEN
    wg0, wg1 = ss_hash(kb, wb, GEN ** (16 * AW))
    tdl[1] = AS_TSENT0
    tdl[GEN] = AS_TSENT1
    ddl[1] = AS_DSENT0
    ddl[GEN] = AS_DSENT1
    for i in unroll(0, AS_WMAX):
        tdl[GEN ** (2 + 2 * i)] = w[GEN ** (AW_T + 17 * i)]
        tdl[GEN ** (3 + 2 * i)] = w[GEN ** (AW_T + 17 * i + 1)]
        ddl[GEN ** (2 + 2 * i)] = w[GEN ** (AW_D + 11 * i)]
        ddl[GEN ** (3 + 2 * i)] = w[GEN ** (AW_D + 11 * i + 1)]
    if fi == 1:
        as_wcheck(w, w[1], w[GEN])
        for i in unroll(0, AS_STW):
            if const(i == AQ_P):
                sts[GEN ** i] = GEN ** AS_M_OFF
            elif const(i == AQ_AF):
                sts[GEN ** i] = GEN ** AS_M_OFF
            elif const(i == AQ_AD):
                sts[GEN ** i] = kb * GEN ** AK_ADDR0
            elif const(i == AQ_BITS):
                sts[GEN ** i] = sb
            elif const(i == AQ_WD):
                sts[GEN ** i] = wg0
            elif const(i == AQ_WD + 1):
                sts[GEN ** i] = wg1
            elif const(i // AQ_PSD == 0):
                sts[GEN ** i] = 1
            elif const(i == AQ_N):
                sts[GEN ** i] = 1
            elif const(i == AQ_J):
                sts[GEN ** i] = 1
            else:
                sts[GEN ** i] = 0
        for i in unroll(0, AS_BC):
            sb[GEN ** i] = 0
        io[0] = AS_START0
        io[1] = AS_START1
    else:
        hint_witness(raw[0:AS_STW], "as_s0")
        hint_witness(sa[0:SS_SW], "as_sa")
        hint_witness(sb[0:AS_BC], "as_sb")
        for i in unroll(0, AS_STW):
            if const(i == AQ_AD):
                sts[GEN ** i] = sa
            elif const(i == AQ_BITS):
                sts[GEN ** i] = sb
            else:
                sts[GEN ** i] = raw[GEN ** i]
        assert raw[GEN ** AQ_WD] == wg0
        assert raw[GEN ** (AQ_WD + 1)] == wg1
        d0, d1 = as_digest(kb, sts, sa, sb)
        io[0] = d0
        io[1] = d1
    p0 = sts[1]
    done = as_steps(src, kb, w, tdl, ddl, sts, n)
    f = sts * n128
    x1 = f[1]
    assert x1 != p0
    ad1 = ss_flush(f[GEN ** AQ_AD], src, f[GEN ** AQ_AF], x1)
    if la == 1:
        assert f[GEN ** AQ_AT] == GEN ** AT_DONE
        a = ss_final(ad1)
        mt = w[GEN]
        wm = w * GEN ** AW_T * (mt / GEN) ** 17
        wd = w * GEN ** AW_D * wm[GEN ** 4] ** 11
        fb[1] = 0
        fb[GEN] = AS_KAUTH0
        fb[GEN ** 2] = AS_KAUTH1
        fb[GEN ** 3] = a[0]
        fb[GEN ** 4] = a[1]
        fb[GEN ** 5] = f[GEN ** AQ_G]
        fb[GEN ** 6] = f[GEN ** (AQ_G + 1)]
        fb[GEN ** 7] = f[GEN ** AQ_DEVID]
        fb[GEN ** 8] = f[GEN ** (AQ_DEVID + 1)]
        fb[GEN ** 9] = wm[1]
        fb[GEN ** 10] = wm[GEN]
        fb[GEN ** 11] = AS_NET0
        fb[GEN ** 12] = AS_NET1
        for i in unroll(0, 4):
            fb[GEN ** (13 + i)] = f[GEN ** (AQ_AK + i)]
            fb[GEN ** (17 + i)] = f[GEN ** (AQ_GRK + i)]
            fb[GEN ** (21 + i)] = wd[GEN ** (2 + i)]
        fb[GEN ** 25] = wd[GEN ** 6]
        fb[GEN ** 26] = wd[GEN ** 7]
        fb[GEN ** 27] = wm[GEN ** 2]
        fb[GEN ** 28] = wm[GEN ** 3]
        fb[GEN ** 29] = 0
        e0, e1 = ss_hash(kb, fb, GEN ** (16 * 28))
        oo[0] = e0
        oo[1] = e1
    else:
        for i in unroll(0, AS_STW):
            if const(i == AQ_AF):
                fs[GEN ** i] = x1
            elif const(i == AQ_AD):
                fs[GEN ** i] = ad1
            else:
                fs[GEN ** i] = f[GEN ** i]
        o0, o1 = as_digest(kb, fs, ad1, f[GEN ** AQ_BITS])
        oo[0] = o0
        oo[1] = o1
    return fi, la, io[0], io[1], oo[0], oo[1]


def as_statement(o):
    # A segment's statement cells at o (eight): 10, the mark of an authority segment; 0; the digest it starts from;
    # the digest it ends at or, the last, the fact; first; last.
    fi, la, i0, i1, o0, o1 = as_segment()
    o[1] = 10
    o[GEN] = 0
    o[GEN ** 2] = i0
    o[GEN ** 3] = i1
    o[GEN ** 4] = o0
    o[GEN ** 5] = o1
    o[GEN ** 6] = fi
    o[GEN ** 7] = la
    return
