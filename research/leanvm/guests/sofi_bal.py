# Research build: SoFi trader balances (piece 7 of V3's port of sofi::validation, mark 29): Core's trader_posts, behind
# trader_post_states and trader_balance_changes. The reference is crates/vault_step/src/sofi_bal_program.rs: `rule`
# (checked against Core's trader_balance_changes on every row of research/reserve_vectors/vectors/sofi_balance.bin)
# and `walk` (this program's hints, in the order it pops them). This file is its program, built from the exercise
# reader's source (ss_run, ss_final, ss_hash) with this file's constants and functions after it.
#
# Inputs, all hinted, none read from bytes here:
# - P's trader (G, DevID), which balance_key takes (the reader compares them with P's);
# - the trader balances' items, as the exercise reader streams them (ex_pek, ex_tc): the settlement's movement source
#   (a swap's intent; a close's vault and reserves; a release's vault and amount), then each mutation and read entry of
#   T° (kind, key, pre, post); the program states their plain BLAKE3, which the reader equates with the exercise's;
# - a close's market policy fact (F_obj, mark 25, class g^0) or a release's escrow terms fact (F_terms, mark 26): the
#   movement's tokens; and for each entry whose stated pre value is present, the pre-balance fact (F_obj, class g^3)
#   keyed to it (its trader P's, balance_key(G, DevID, commit) the entry's key). Each fact's digest is recomputed here
#   from its hinted cells and streamed, in the order used, into the facts' digest the program states.
#
# The rule, per entry in T°'s order, stopping at the first Invalid (a `?` chain): the first movement whose balance key
# is the entry's (none: WriteSetNotExact); the balance before, zero for a stated pre absent, else the fact's amount
# when its commit is the movement's token (else LeafPreValueMismatch); after = before + credit - debit, never wrapped
# (CheckedArithmetic); its leaf value (none for zero, else EconomicLeafState::Balance's) the stated post (else
# LeafPostValueMismatch); each change (key, token, before, after) an item of the changes' digest. What decides the
# pre-balance set (count, decoding, trader, keys) is piece 3's and piece 4's: an input whose pre-balance fact is not
# this trader's or not keyed to its entry has no proof here.
# ======================================================================== sofi bal: constants
# The constants block: a plain BLAKE3's stream, the balance key's (after its tag), the balance leaf value's (after its
# tag and the class 0x001F, version 1), zero cells.
XB_E0 = 0
XB_BK = 48
XB_LV = 96
XB_Z = 144
BL_KB = 152
BL_BK0 = BL_BK0_PLACEHOLDER
BL_LV0 = BL_LV0_PLACEHOLDER
BL_START0 = BL_START0_PLACEHOLDER
BL_START1 = BL_START1_PLACEHOLDER
# The fact's key: H(DSM/economic-proof/sofi-balance/v1 || 0); F_obj's and F_terms's keys.
BL_KFACT0 = BL_KFACT0_PLACEHOLDER
BL_KFACT1 = BL_KFACT1_PLACEHOLDER
BL_OKF0 = BL_OKF0_PLACEHOLDER
BL_OKF1 = BL_OKF1_PLACEHOLDER
BL_TKF0 = BL_TKF0_PLACEHOLDER
BL_TKF1 = BL_TKF1_PLACEHOLDER
# Core's Invalid discriminants (sofi/validation.rs, declaration order).
BC_WRITE_SET = 8
BC_LEAF_PRE = 9
BC_LEAF_POST = 10
BC_CHECKED = 23
# The bound on the entries' count: MAX_CORE_ENTRIES.
BL_MAX_ENTRIES = 32
# ======================================================================== sofi bal: functions


def bl_consts():
    kb = HeapBuf(BL_KB)
    for i in unroll(0, SS_SW):
        kb[GEN ** (XB_E0 + i)] = SS_E0[i]
        kb[GEN ** (XB_BK + i)] = BL_BK0[i]
        kb[GEN ** (XB_LV + i)] = BL_LV0[i]
    for i in unroll(0, 8):
        kb[GEN ** (XB_Z + i)] = 0
    return kb


def bl_eq2(a0, a1, b0, b1):
    # [(a0, a1) == (b0, b1)]: the prover's bit, held to the values (unequal: the prover names the cell that differs).
    e = hint_witness("bl_b")
    assert e * e == e
    if e == 1:
        assert a0 == b0
        assert a1 == b1
    else:
        k = hint_witness("bl_b")
        assert k * k == k
        assert a0 + b0 + k * (a0 + b0 + a1 + b1) != 0
    return e


def bl_ne2(a0, a1, b0, b1):
    # (a0, a1) != (b0, b1): the prover names the cell that differs.
    k = hint_witness("bl_b")
    assert k * k == k
    assert a0 + b0 + k * (a0 + b0 + a1 + b1) != 0
    return 1


def bl_dig(c):
    # The 16 nibble digits (g^d, least significant first) of the u64 whose bit pattern is c, checked.
    d = HeapBuf(16)
    hint_windows_exponent(d, c, 0, 4, 16, 0)
    v = 0
    for k in unroll(0, 16):
        dk = d[GEN ** k]
        assert log(dk) < 16
        v = v + TAB[dk] * GEN ** (4 * k)
    assert v == c
    return d


def bl_add(a, b, cin, o):
    # o = a + b + cin (cin g^0 or g^1), 16 digits: the carry out of the top digit (g^0 or g^1).
    carry = cin
    for k in unroll(0, 16):
        s = carry * a[GEN ** k] * b[GEN ** k]
        sp = StackBuf(2)
        hint_decompose_digits_exponent(sp, s, 5, 2, 4, 0)
        assert log(sp[0]) < 16
        assert log(sp[1]) < 2
        c2 = sp[1] * sp[1]
        c4 = c2 * c2
        c8 = c4 * c4
        assert s == sp[0] * c8 * c8
        o[GEN ** k] = sp[0]
        carry = sp[1]
    return carry


def bl_not(b):
    # The digits of 2^64 - 1 - b.
    o = HeapBuf(16)
    for k in unroll(0, 16):
        o[GEN ** k] = GEN ** 15 / b[GEN ** k]
    return o


def bl_pat(d):
    # The bit pattern of the digits' u64.
    v = 0
    for k in unroll(0, 16):
        v = v + TAB[d[GEN ** k]] * GEN ** (4 * k)
    return v


def bl_be(d):
    # A cell whose first 8 bytes are the digits' u64, big-endian.
    v = 0
    for p in unroll(0, 8):
        v = v + (TAB[d[GEN ** (2 * (7 - p))]] + TAB[d[GEN ** (2 * (7 - p) + 1)]] * GEN ** 4) * GEN ** (8 * p)
    return v


def bl_int(c):
    # The u64 whose big-endian bytes are the cell's first 8, as its bit pattern.
    w = ss_bytes(c)
    x = 0
    for i in unroll(0, 8):
        x = x + w[16 + i] * GEN ** (8 * (7 - i))
    return x


def bl_cbit(c):
    # A carry (g^0 or g^1) as a bit.
    return (c + 1) / (GEN + 1)


def bl_bkey(kb, g0, g1, d0, d1, t0, t1):
    # balance_key(G, DevID, policy commit).
    b = HeapBuf(8)
    b[1] = 0
    b[GEN] = g0
    b[GEN ** 2] = g1
    b[GEN ** 3] = d0
    b[GEN ** 4] = d1
    b[GEN ** 5] = t0
    b[GEN ** 6] = t1
    b[GEN ** 7] = 0
    d = ss_final(ss_run(kb * GEN ** XB_BK, b, GEN ** 16, GEN ** 96))
    return d[0], d[1]


def bl_bval(kb, t0, t1, be):
    # EconomicLeafState::Balance(token, amount).leaf_value(), the amount's big-endian cell given.
    b = HeapBuf(5)
    b[1] = 0
    b[GEN] = t0
    b[GEN ** 2] = t1
    b[GEN ** 3] = be
    b[GEN ** 4] = 0
    d = ss_final(ss_run(kb * GEN ** XB_LV, b, GEN ** 16, GEN ** 40))
    return d[0], d[1]


def bl_obj(kb, cl, a0, a1, c):
    # F_obj of a decoding object of class g^cl at the address (a0, a1), its eight content cells at c[0..8].
    b = HeapBuf(16)
    b[1] = 0
    b[GEN] = BL_OKF0
    b[GEN ** 2] = BL_OKF1
    b[GEN ** 3] = cl
    b[GEN ** 4] = a0
    b[GEN ** 5] = a1
    b[GEN ** 6] = 1
    for i in unroll(0, 8):
        b[GEN ** (7 + i)] = c[GEN ** i]
    b[GEN ** 15] = 0
    d0, d1 = ss_hash(kb, b, GEN ** (16 * 14))
    return d0, d1


def bl_terms(kb, tm):
    # F_terms of decoding escrow terms, its 17 hinted cells: the address, g^(1 + computed), the token, the verdict
    # cell's key, the query's four cells and g^length, whether a recipient is named, its G and DevID.
    b = HeapBuf(22)
    b[1] = 0
    b[GEN] = BL_TKF0
    b[GEN ** 2] = BL_TKF1
    b[GEN ** 3] = tm[1]
    b[GEN ** 4] = tm[GEN]
    b[GEN ** 5] = 1
    for i in unroll(2, 17):
        b[GEN ** (4 + i)] = tm[GEN ** i]
    b[GEN ** 21] = 0
    d0, d1 = ss_hash(kb, b, GEN ** (16 * 20))
    return d0, d1


def bl_fact(fs, d0, d1):
    # The facts' stream after one fact's digest.
    b = HeapBuf(4)
    b[1] = 0
    b[GEN] = d0
    b[GEN ** 2] = d1
    b[GEN ** 3] = 0
    o = ss_run(fs, b, GEN ** 16, GEN ** 32)
    return o


def bl_entry(kb, hd, mv, nm, mk, row, st):
    # One entry of trader_posts, its state st (failed bit, code, the changes' stream, the facts' stream): the state
    # after it. Nothing is read once an Invalid is kept.
    o = StackBuf(4)
    pf = HeapBuf(9)
    cb = HeapBuf(8)
    s1 = HeapBuf(16)
    s2 = HeapBuf(16)
    cg = HeapBuf(8)
    if st[1] == 0:
        k0 = row[GEN]
        k1 = row[GEN ** 2]
        # The first movement whose key is the entry's: g^j, or nm when none is (each differs).
        j = hint_witness("bl_j")
        assert log(j) < log(nm * GEN)
        if j != 1:
            for ig in mul_range(1, j):
                kr = mk * ig ** 2
                bl_ne2(kr[1], kr[GEN], k0, k1)
        if j == nm:
            o[0] = 1
            o[1] = BC_WRITE_SET
            o[2] = st[GEN ** 2]
            o[3] = st[GEN ** 3]
        else:
            kr = mk * j ** 2
            assert kr[1] == k0
            assert kr[GEN] == k1
            m = mv * j ** 4
            t0 = m[1]
            t1 = m[GEN]
            pa = bl_eq2(row[GEN ** 3], row[GEN ** 4], 0, 0)
            bf = StackBuf(3)
            if pa == 1:
                bf[0] = 1
                bf[1] = 0
                bf[2] = st[GEN ** 3]
            else:
                # The pre-balance fact keyed to the entry: P's trader's, its key the entry's.
                hint_witness(pf[0:9], "bl_p")
                assert pf[GEN ** 2] == hd[GEN]
                assert pf[GEN ** 3] == hd[GEN ** 2]
                assert pf[GEN ** 4] == hd[GEN ** 3]
                assert pf[GEN ** 5] == hd[GEN ** 4]
                q0, q1 = bl_bkey(kb, hd[GEN], hd[GEN ** 2], hd[GEN ** 3], hd[GEN ** 4], pf[GEN ** 6], pf[GEN ** 7])
                assert q0 == k0
                assert q1 == k1
                for i in unroll(0, 6):
                    cb[GEN ** i] = pf[GEN ** (2 + i)]
                cb[GEN ** 6] = pf[GEN ** 8]
                cb[GEN ** 7] = 0
                f0, f1 = bl_obj(kb, GEN ** 3, pf[1], pf[GEN], cb)
                bf[0] = bl_eq2(pf[GEN ** 6], pf[GEN ** 7], t0, t1)
                bf[1] = bl_int(pf[GEN ** 8])
                bf[2] = bl_fact(st[GEN ** 3], f0, f1)
            if bf[0] == 1:
                hb = bl_dig(bf[1])
                c1 = bl_add(hb, bl_dig(m[GEN ** 2]), 1, s1)
                c2 = bl_add(s1, bl_not(bl_dig(m[GEN ** 3])), GEN, s2)
                bad = bl_cbit(c1) + (1 + bl_cbit(c1)) * (1 + bl_cbit(c2))
                if bad == 1:
                    o[0] = 1
                    o[1] = BC_CHECKED
                    o[2] = st[GEN ** 2]
                    o[3] = bf[2]
                else:
                    az = hint_witness("bl_b")
                    assert az * az == az
                    af = bl_pat(s2)
                    w = StackBuf(2)
                    if az == 1:
                        assert af == 0
                        w[0] = 0
                        w[1] = 0
                    else:
                        assert af != 0
                        w0, w1 = bl_bval(kb, t0, t1, bl_be(s2))
                        w[0] = w0
                        w[1] = w1
                    qe = bl_eq2(row[GEN ** 5], row[GEN ** 6], w[0], w[1])
                    if qe == 1:
                        cg[1] = 0
                        cg[GEN] = k0
                        cg[GEN ** 2] = k1
                        cg[GEN ** 3] = t0
                        cg[GEN ** 4] = t1
                        cg[GEN ** 5] = bf[1]
                        cg[GEN ** 6] = af
                        cg[GEN ** 7] = 0
                        o[0] = 0
                        o[1] = 0
                        o[2] = ss_run(st[GEN ** 2], cg, GEN ** 16, GEN ** 96)
                        o[3] = bf[2]
                    else:
                        o[0] = 1
                        o[1] = BC_LEAF_POST
                        o[2] = st[GEN ** 2]
                        o[3] = bf[2]
            else:
                o[0] = 1
                o[1] = BC_LEAF_PRE
                o[2] = st[GEN ** 2]
                o[3] = bf[2]
    else:
        o[0] = st[1]
        o[1] = st[GEN]
        o[2] = st[GEN ** 2]
        o[3] = st[GEN ** 3]
    return o[0], o[1], o[2], o[3]


def bl_segment():
    # One proof: the items, the facts, trader_posts over them, F_bal.
    hd = HeapBuf(6)
    sr = HeapBuf(6)
    tm = HeapBuf(17)
    mf = HeapBuf(6)
    cm = HeapBuf(8)
    hint_witness(hd[0:6], "bl_h")
    hint_witness(sr[0:6], "bl_src")
    ne = hd[GEN ** 5]
    assert log(ne) < BL_MAX_ENTRIES
    en = HeapBuf(ne ** 7 * GEN ** 2)
    st = HeapBuf(ne ** 4 * GEN ** 4)
    mv = HeapBuf(8)
    mk = HeapBuf(4)
    hb = HeapBuf(9)
    fb = HeapBuf(16)
    assert log(hd[1]) < 3
    k = hd[1]
    isw = (k + GEN) * (k + GEN ** 2) / ((1 + GEN) * (1 + GEN ** 2))
    icl = (k + 1) * (k + GEN ** 2) / ((GEN + 1) * (GEN + GEN ** 2))
    irl = (k + 1) * (k + GEN) / ((GEN ** 2 + 1) * (GEN ** 2 + GEN))
    # The entries: (kind, key, pre, post), seven cells each, contiguous after a zero cell.
    en[1] = 0
    for ig in mul_range(1, ne):
        e = GEN * ig ** 7
        hint_witness(en[e : e + 7], "bl_e")
        r = en * e
        assert r[1] * r[1] == r[1]
    en[GEN * ne ** 7] = 0
    kb = bl_consts()
    # The items' head, the movements (token, credit, debit; stride 4) and their keys, the terms' fact.
    hb[1] = 0
    o = StackBuf(4)
    if isw == 1:
        hb[GEN] = 0
        for i in unroll(0, 6):
            hb[GEN ** (2 + i)] = sr[GEN ** i]
        hb[GEN ** 8] = 0
        o[0] = ss_run(kb * GEN ** XB_E0, hb, GEN ** 16, GEN ** 112)
        mv[1] = sr[GEN ** 3]
        mv[GEN] = sr[GEN ** 4]
        mv[GEN ** 2] = sr[GEN ** 5]
        mv[GEN ** 3] = 0
        mv[GEN ** 4] = sr[1]
        mv[GEN ** 5] = sr[GEN]
        mv[GEN ** 6] = 0
        mv[GEN ** 7] = sr[GEN ** 2]
        o[1] = GEN ** 2
        o[2] = kb * GEN ** XB_E0
    elif icl == 1:
        # A close: the market policy fact's tokens a and b, each credited its reserve.
        hint_witness(mf[0:6], "bl_mk")
        hb[GEN] = 1
        for i in unroll(0, 4):
            hb[GEN ** (2 + i)] = sr[GEN ** i]
        hb[GEN ** 6] = 0
        o[0] = ss_run(kb * GEN ** XB_E0, hb, GEN ** 16, GEN ** 80)
        mv[1] = mf[GEN ** 2]
        mv[GEN] = mf[GEN ** 3]
        mv[GEN ** 2] = sr[GEN ** 2]
        mv[GEN ** 3] = 0
        mv[GEN ** 4] = mf[GEN ** 4]
        mv[GEN ** 5] = mf[GEN ** 5]
        mv[GEN ** 6] = sr[GEN ** 3]
        mv[GEN ** 7] = 0
        for i in unroll(0, 4):
            cm[GEN ** i] = mf[GEN ** (2 + i)]
        for i in unroll(4, 8):
            cm[GEN ** i] = 0
        f0, f1 = bl_obj(kb, 1, mf[1], mf[GEN], cm)
        o[1] = GEN ** 2
        o[2] = bl_fact(kb * GEN ** XB_E0, f0, f1)
    else:
        # A release: the escrow terms fact's token, credited the amount.
        hint_witness(tm[0:17], "bl_tm")
        assert (tm[GEN ** 2] + GEN) * (tm[GEN ** 2] + GEN ** 2) == 0
        assert tm[GEN ** 12] * tm[GEN ** 12] == tm[GEN ** 12]
        hb[GEN] = 2
        for i in unroll(0, 3):
            hb[GEN ** (2 + i)] = sr[GEN ** i]
        hb[GEN ** 5] = 0
        o[0] = ss_run(kb * GEN ** XB_E0, hb, GEN ** 16, GEN ** 64)
        mv[1] = tm[GEN ** 3]
        mv[GEN] = tm[GEN ** 4]
        mv[GEN ** 2] = sr[GEN ** 2]
        mv[GEN ** 3] = 0
        f0, f1 = bl_terms(kb, tm)
        o[1] = GEN
        o[2] = bl_fact(kb * GEN ** XB_E0, f0, f1)
    nm = o[1]
    for ig in mul_range(1, nm):
        m = mv * ig ** 4
        kr = mk * ig ** 2
        q0, q1 = bl_bkey(kb, hd[GEN], hd[GEN ** 2], hd[GEN ** 3], hd[GEN ** 4], m[1], m[GEN])
        kr[1] = q0
        kr[GEN] = q1
    it = ss_final(ss_run(o[0], en, GEN ** 16, ne ** 112))
    # trader_posts over the entries, a `?` chain.
    st[1] = 0
    st[GEN] = 0
    st[GEN ** 2] = kb * GEN ** XB_E0
    st[GEN ** 3] = o[2]
    for ig in mul_range(1, ne):
        s = st * ig ** 4
        t = s * GEN ** 4
        row = en * GEN * ig ** 7
        a0, a1, a2, a3 = bl_entry(kb, hd, mv, nm, mk, row, s)
        t[1] = a0
        t[GEN] = a1
        t[GEN ** 2] = a2
        t[GEN ** 3] = a3
    f = st * ne ** 4
    fd = ss_final(f[GEN ** 3])
    ch = StackBuf(2)
    if f[1] == 0:
        cd = ss_final(f[GEN ** 2])
        ch[0] = cd[0]
        ch[1] = cd[1]
    else:
        ch[0] = 0
        ch[1] = 0
    fb[1] = 0
    fb[GEN] = BL_KFACT0
    fb[GEN ** 2] = BL_KFACT1
    for i in unroll(0, 4):
        fb[GEN ** (3 + i)] = hd[GEN ** (1 + i)]
    fb[GEN ** 7] = it[0]
    fb[GEN ** 8] = it[1]
    fb[GEN ** 9] = fd[0]
    fb[GEN ** 10] = fd[1]
    fb[GEN ** 11] = 1 + f[1]
    fb[GEN ** 12] = f[GEN]
    fb[GEN ** 13] = ch[0]
    fb[GEN ** 14] = ch[1]
    fb[GEN ** 15] = 0
    e0, e1 = ss_hash(kb, fb, GEN ** (16 * 14))
    return 1, 1, BL_START0, BL_START1, e0, e1
