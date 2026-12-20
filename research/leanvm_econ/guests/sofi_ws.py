# Research build: the vault side of SoFi validation (piece 5 of V3's port of sofi::validation::validate, mark 31): one
# DLV core's `swap_vault_post` (a swap) or `retire_vault_post` (a close or a release), then `check_vault_write_set`
# over the post state, as validate_swap, validate_close and validate_release run them. The reference is
# crates/vault_step/src/sofi_ws_program.rs: `rule` (checked against Core's verdict on every row of
# research/reserve_vectors/vectors/sofi_ws.bin) and `walk` (this program's hints, in the order it pops them). This
# file is its program, built on the validation program's source (sofi_val.py: va_eq1, va_eq2, va_dig, va_add, va_be,
# ...; and through it ss_run, ss_final, ss_hash, TAB) with this file's constants and functions after it.
#
# Every input is hinted: B's branch, the swap's hop (index, vault, parent, setup, token in, amount in, token out,
# amount out), the core (index, vault, pre-root, G, DevID, relationship base, c_V) and its entries, the vault's state
# at its parent root and, in a swap, its market (token a, token b, fee). The program states, in one proof, F_ws =
# H(key || F's identity (z, al) || g^branch || FP_op || FP_ev || the vault || g^code): FP_op the product of
# (z + element) over the operation's elements it read (tag 4 the hop, as piece 4's; tag 8 the core, as piece 4's;
# tag 10 each core entry: g^j, g^k, g^kind, four values), FP_ev over the evidence's (tag 16 the state and, in a swap,
# tag 17 the market, as piece 4's). (20, the vault, g^code) is piece 4's vault-side element; the carry compares the
# rest (inventory, piece 5).
#
# The rule: Core's checks in Core's order, the first Invalid kept. A comparison is a bit the prover names (va_b) and
# the program holds to the values. The price is Core's one arithmetic (dlv::route_commit), in digits: the quotient
# and remainder hinted (ws_d) and checked by multiplication. The vault state key and both leaf values are hashed here.
# Core's decode invariants the program relies on (S1's inputs): the state's status is Active or Retired; the market's
# fee is under 10,000 (FeePolicy refuses more); a core has at most MAX_CORE_ENTRIES entries.
# ======================================================================== sofi ws: constants
# The constants block: a plain BLAKE3's stream, the vault state key's (after its tag), the vault leaf value's (after
# its tag and the state leaf's envelope 0x004B, schema 1).
XW_E0 = 0
XW_SK = 48
XW_LS = 96
WS_KB = 144
WS_SK0 = WS_SK0_PLACEHOLDER
WS_LS0 = WS_LS0_PLACEHOLDER
WS_START0 = WS_START0_PLACEHOLDER
WS_START1 = WS_START1_PLACEHOLDER
# The fact's key: H(DSM/economic-proof/sofi-ws/v1 || 0).
WS_KFACT0 = WS_KFACT0_PLACEHOLDER
WS_KFACT1 = WS_KFACT1_PLACEHOLDER
# Core's Invalid discriminants the side reaches (the rest are sofi_val.py's VC_*).
VC_PRICE = 11
VC_PAIR = 14
VC_REL_ID = 27
# 10,000 = 0x2710, as digits.
WS_BPS = [0, 1, 7, 2]
# ======================================================================== sofi ws: functions


def ws_consts():
    kb = HeapBuf(WS_KB)
    for i in unroll(0, SS_SW):
        kb[GEN ** (XW_E0 + i)] = SS_E0[i]
        kb[GEN ** (XW_SK + i)] = WS_SK0[i]
        kb[GEN ** (XW_LS + i)] = WS_LS0[i]
    return kb


def ws_mt():
    # MT[g^(a + 16 b)] = g^(a b).
    t = HeapBuf(256)
    for a in unroll(0, 16):
        for b in unroll(0, 16):
            t[GEN ** (a + 16 * b)] = GEN ** (a * b)
    return t


def ws_si(d, gc, ok, g):
    # A `?` chain: the Invalid whose g^code is g unless ok, when nothing failed before (gc g^0 until then).
    f = (1 + d) * (1 + ok)
    return d + f, gc + f * (g + 1)


def ws_digits(n: Const):
    # The next integer of the stream ws_d, n digits, each range-checked.
    d = HeapBuf(GEN ** n)
    hint_witness(d[0:n], "ws_d")
    for k in unroll(0, n):
        assert log(d[GEN ** k]) < 16
    return d


def ws_add(a, na: Const, b, nb: Const, out, n: Const, cin):
    # out = a + b + cin (cin g^0 or g^1), n digits: the carry out of the top digit (g^0 or g^1). Digits past a run
    # are 0.
    carry = cin
    for k in unroll(0, n):
        s = carry
        if const(k // na == 0):
            s = s * a[GEN ** k]
        if const(k // nb == 0):
            s = s * b[GEN ** k]
        sp = StackBuf(2)
        hint_decompose_digits_exponent(sp, s, 5, 2, 4, 0)
        assert log(sp[0]) < 16
        assert log(sp[1]) < 2
        c2 = sp[1] * sp[1]
        c4 = c2 * c2
        c8 = c4 * c4
        assert s == sp[0] * c8 * c8
        out[GEN ** k] = sp[0]
        carry = sp[1]
    return carry


def ws_mul(a, na: Const, b, nb: Const, out, mt):
    # out = a * b, na + nb digits.
    b16 = StackBuf(32)
    for j in unroll(0, nb):
        x = b[GEN ** j]
        x2 = x * x
        x4 = x2 * x2
        x8 = x4 * x4
        b16[j] = x8 * x8
    carry = 1
    for k in unroll(0, na + nb):
        s = carry
        for i in unroll(0, na):
            if const(i // (k + 1) == 0):
                if const((k - i) // nb == 0):
                    s = s * mt[a[GEN ** i] * b16[k - i]]
        sp = StackBuf(3)
        hint_decompose_digits_exponent(sp, s, 12, 3, 4, 0)
        assert log(sp[0]) < 16
        assert log(sp[1]) < 16
        assert log(sp[2]) < 16
        h2 = sp[2] * sp[2]
        h4 = h2 * h2
        h8 = h4 * h4
        c = sp[1] * h8 * h8
        c2 = c * c
        c4 = c2 * c2
        c8 = c4 * c4
        assert s == sp[0] * c8 * c8
        out[GEN ** k] = sp[0]
        carry = c
    assert carry == 1
    return


def ws_mux(bit, x, y):
    # bit ? x : y, 16 digits.
    o = HeapBuf(16)
    for k in unroll(0, 16):
        yk = y[GEN ** k]
        o[GEN ** k] = yk + bit * (x[GEN ** k] + yk)
    return o


def ws_price(ain, rin, rout, aout, fee, mt):
    # constant_product_output_classified(ain, rin, rout, fee) == aout: 1 when Core prices the hop at aout, 0 when it
    # refuses (a zero input or reserve, a product past 2^128, a zero output) or prices it otherwise. The fee is under
    # 10,000 (a market's FeePolicy decodes no other).
    bps = HeapBuf(4)
    fs = HeapBuf(16)
    af = HeapBuf(20)
    rb = HeapBuf(20)
    dn = HeapBuf(21)
    nm = HeapBuf(36)
    pq = HeapBuf(37)
    tt = HeapBuf(37)
    dc = HeapBuf(21)
    zi = va_eq1(va_pat(ain), 0)
    zr = va_eq1(va_pat(rin), 0)
    zo = va_eq1(va_pat(rout), 0)
    r = StackBuf(1)
    if (1 + zi) * (1 + zr) * (1 + zo) == 1:
        # 10^4 - fee: fee + fee_c = 10^4, fee_c nonzero.
        fc = ws_digits(4)
        for k in unroll(0, 4):
            bps[GEN ** k] = GEN ** WS_BPS[k]
        cf = ws_add(fee, 16, fc, 4, fs, 16, 1)
        assert cf == 1
        for k in unroll(0, 4):
            assert fs[GEN ** k] == bps[GEN ** k]
        for k in unroll(4, 16):
            assert fs[GEN ** k] == 1
        fcl = 0
        for k in unroll(0, 4):
            fcl = fcl + TAB[fc[GEN ** k]] * GEN ** (4 * k)
        assert fcl != 0
        # den = rin 10^4 + ain fee_c, num = rout ain fee_c.
        ws_mul(ain, 16, fc, 4, af, mt)
        ws_mul(rin, 16, bps, 4, rb, mt)
        cd = ws_add(rb, 20, af, 20, dn, 21, 1)
        assert cd == 1
        ws_mul(rout, 16, af, 20, nm, mt)
        hi = 0
        for k in unroll(0, 4):
            hi = hi + TAB[nm[GEN ** (32 + k)]] * GEN ** (4 * k)
        nov = va_eq1(hi, 0)
        # num = q den + rem, rem < den (rem + slack + 1 = den).
        q = ws_digits(16)
        rm = ws_digits(21)
        sl = ws_digits(21)
        ws_mul(q, 16, dn, 21, pq, mt)
        ct = ws_add(pq, 37, rm, 21, tt, 37, 1)
        assert ct == 1
        for k in unroll(0, 36):
            assert tt[GEN ** k] == nm[GEN ** k]
        assert tt[GEN ** 36] == 1
        cc = ws_add(rm, 21, sl, 21, dc, 21, GEN)
        assert cc == 1
        for k in unroll(0, 21):
            assert dc[GEN ** k] == dn[GEN ** k]
        qp = va_pat(q)
        qz = va_eq1(qp, 0)
        qe = va_eq1(qp, va_pat(aout))
        r[0] = nov * (1 + qz) * qe
    else:
        r[0] = 0
    return r[0]


def ws_skey(kb, v0, v1):
    # vault_state_key(v).
    b = HeapBuf(4)
    b[1] = 0
    b[GEN] = v0
    b[GEN ** 2] = v1
    b[GEN ** 3] = 0
    d = ss_final(ss_run(kb * GEN ** XW_SK, b, GEN ** 16, GEN ** 32))
    return d[0], d[1]


def ws_leaf(kb, st, gb, ab, bb, sc):
    # vault_state_leaf_value: H(vault-leaf-state/v1 || 0 || 0x004B 0001 || G || DevID || u64be(create) || the three
    # slots || storage set || u64be(generation) || u64be(reserve a) || u64be(reserve b) || u16be(status)), the state's
    # row st (its first 13 cells), the generation's, reserves' and status's big-endian cells given.
    b1 = HeapBuf(7)
    b2 = HeapBuf(10)
    b3 = HeapBuf(4)
    b1[1] = 0
    for i in unroll(0, 4):
        b1[GEN ** (1 + i)] = st[GEN ** i]
    b1[GEN ** 5] = va_be(va_dig(st[GEN ** 4]))
    b1[GEN ** 6] = 0
    s1 = ss_run(kb * GEN ** XW_LS, b1, GEN ** 16, GEN ** 72)
    b2[1] = 0
    for i in unroll(0, 8):
        b2[GEN ** (1 + i)] = st[GEN ** (5 + i)]
    b2[GEN ** 9] = 0
    s2 = ss_run(s1, b2, GEN ** 16, GEN ** 128)
    b3[1] = 0
    b3[GEN] = gb + Y_TOWER * ab
    b3[GEN ** 2] = bb + Y_TOWER * sc
    b3[GEN ** 3] = 0
    d = ss_final(ss_run(s2, b3, GEN ** 16, GEN ** 26))
    return d[0], d[1]


def ws_entry(row, d, gc, sk0, sk1, co, pv0, pv1, qv0, qv1):
    # One entry of check_vault_write_set: the vault's state mutation (pre and post the leaf values), or its own
    # relationship (the core's trader), or WriteSetNotExact. (d, g^code, saw the state, saw the relationship).
    i0, i1, i2 = va_bits3(row[1])
    ek = va_eq2(row[GEN], row[GEN ** 2], sk0, sk1)
    ev = va_eq2(row[GEN ** 5], row[GEN ** 6], co[GEN], co[GEN ** 2])
    ep = va_eq2(row[GEN ** 3], row[GEN ** 4], pv0, pv1)
    eq = va_eq2(row[GEN ** 5], row[GEN ** 6], qv0, qv1)
    eg = va_eq2(row[GEN], row[GEN ** 2], co[GEN ** 5], co[GEN ** 6])
    ed = va_eq2(row[GEN ** 3], row[GEN ** 4], co[GEN ** 7], co[GEN ** 8])
    ms = i0 * ek
    ro = i2 * ev
    d1, g1 = ws_si(d, gc, 1 + ms * (1 + ep), GEN ** VC_LEAF_PRE)
    d2, g2 = ws_si(d1, g1, 1 + ms * (1 + eq), GEN ** VC_LEAF_POST)
    d3, g3 = ws_si(d2, g2, 1 + ro * (1 + eg * ed), GEN ** VC_REL_ID)
    d4, g4 = ws_si(d3, g3, ms + ro, GEN ** VC_WRITE_SET)
    return d4, g4, ms, ro


def ws_segment():
    # One proof: one core's vault side and F_ws.
    ns = HeapBuf(2)
    hint_witness(ns[0:2], "ws_n")
    ne = ns[1]
    br = ns[GEN]
    assert log(ne) < VA_MAX_ENTRIES
    assert log(br) < 3
    zz = HeapBuf(2)
    co = HeapBuf(13)
    st = HeapBuf(17)
    hp = HeapBuf(13)
    tm = HeapBuf(5)
    en = HeapBuf(ne ** 16 * GEN ** 16)
    fb = HeapBuf(23)
    pe = HeapBuf(ne * GEN)
    zero = HeapBuf(16)
    g2 = HeapBuf(16)
    ni = HeapBuf(16)
    no = HeapBuf(16)
    isw, icl, irl = va_bits3(br)
    hint_witness(zz[0:2], "ws_z")
    hint_witness(co[0:13], "ws_c")
    hint_witness(st[0:17], "ws_s")
    hint_witness(hp[0:13], "ws_h")
    hint_witness(tm[0:5], "ws_t")
    for kg in mul_range(1, ne):
        e = kg ** 16
        hint_witness(en[e : e + 9], "ws_e")
        assert log(en[e]) < 3
    z = zz[1]
    al = zz[GEN]
    al2 = al * al
    al4 = al2 * al2
    v0 = co[GEN]
    v1 = co[GEN ** 2]
    # The state's status is Active or Retired (Core's decode).
    stat = st[GEN ** 16]
    assert (stat + 1) * (stat + 2) == 0
    kw = ws_consts()
    # FP_op: the hop (a swap's, through the core's vault), the core, each entry.
    hx = StackBuf(2)
    if isw == 1:
        assert hp[GEN] == v0
        assert hp[GEN ** 2] == v1
        hx[0] = z + 4 + al * va_hr(al, hp, 13)
        hx[1] = z + 17 + al * v0 + al2 * v1 + al2 * al + al4 * va_hr(al, tm, 5)
    else:
        hx[0] = 1
        hx[1] = 1
    pe[1] = (z + 8 + al * va_hr(al, co, 13)) * hx[0]
    for kg in mul_range(1, ne):
        row = en * kg ** 16
        pe[kg * GEN] = pe[kg] * (z + 10 + al * co[1] + al2 * (kg + al * va_hr(al, row, 9)))
    fo = pe[ne]
    # FP_ev: the state (vault, 0, its fields), a swap's market (vault, g^0, token a, token b, fee).
    fe = (z + 16 + al * v0 + al2 * v1 + al4 * va_hr(al, st, 17)) * hx[1]
    # The post state: swap_vault_post or retire_vault_post. (d, gc): whether an Invalid was found, g^its code.
    mt = ws_mt()
    gd = va_dig(st[GEN ** 13])
    for k in unroll(0, 16):
        zero[GEN ** k] = 1
    c3 = va_add(gd, zero, GEN, g2)
    po = StackBuf(5)
    if isw == 1:
        d0, gc0 = ws_si(0, 1, va_eq1(stat, 1), GEN ** VC_ACTIVE)
        eio = va_eq2(hp[GEN ** 7], hp[GEN ** 8], hp[GEN ** 10], hp[GEN ** 11])
        eia = va_eq2(hp[GEN ** 7], hp[GEN ** 8], tm[1], tm[GEN])
        eib = va_eq2(hp[GEN ** 7], hp[GEN ** 8], tm[GEN ** 2], tm[GEN ** 3])
        eoa = va_eq2(hp[GEN ** 10], hp[GEN ** 11], tm[1], tm[GEN])
        eob = va_eq2(hp[GEN ** 10], hp[GEN ** 11], tm[GEN ** 2], tm[GEN ** 3])
        pair = (1 + eio) * (eia + eib + eia * eib) * (eoa + eob + eoa * eob)
        d1, gc1 = ws_si(d0, gc0, pair, GEN ** VC_PAIR)
        ra = va_dig(st[GEN ** 14])
        rb = va_dig(st[GEN ** 15])
        ain = va_dig(hp[GEN ** 9])
        aout = va_dig(hp[GEN ** 12])
        rin = ws_mux(eia, ra, rb)
        rout = ws_mux(eia, rb, ra)
        pr = ws_price(ain, rin, rout, aout, va_dig(tm[GEN ** 4]), mt)
        d2, gc2 = ws_si(d1, gc1, pr, GEN ** VC_PRICE)
        c1 = va_add(rin, ain, 1, ni)
        c2 = va_add(rout, va_not(aout), GEN, no)
        zn = va_eq1(va_pat(no), 0)
        ck = (1 + va_cbit(c1)) * va_cbit(c2) * (1 + zn) * (1 + va_cbit(c3))
        d3, gc3 = ws_si(d2, gc2, ck, GEN ** VC_CHECKED)
        po[0] = d3
        po[1] = gc3
        po[2] = va_be(ws_mux(eia, ni, no))
        po[3] = va_be(ws_mux(eia, no, ni))
        po[4] = stat * GEN ** 8
    else:
        d3, gc3 = ws_si(0, 1, 1 + va_cbit(c3), GEN ** VC_CHECKED)
        po[0] = d3
        po[1] = gc3
        po[2] = 0
        po[3] = 0
        po[4] = GEN ** 9
    # check_vault_write_set over the post state: exactly two entries, the state mutation and the relationship.
    ws = StackBuf(2)
    if po[0] == 0:
        d4, gc4 = ws_si(po[0], po[1], va_eq1(ne, GEN ** 2), GEN ** VC_WRITE_SET)
        wx = StackBuf(2)
        if d4 == 0:
            sk0, sk1 = ws_skey(kw, v0, v1)
            pv0, pv1 = ws_leaf(kw, st, va_be(gd), va_be(va_dig(st[GEN ** 14])), va_be(va_dig(st[GEN ** 15])), stat * GEN ** 8)
            qv0, qv1 = ws_leaf(kw, st, va_be(g2), po[2], po[3], po[4])
            d5, gc5, ms0, ro0 = ws_entry(en, d4, gc4, sk0, sk1, co, pv0, pv1, qv0, qv1)
            d6, gc6, ms1, ro1 = ws_entry(en * GEN ** 16, d5, gc5, sk0, sk1, co, pv0, pv1, qv0, qv1)
            ss = ms0 + ms1 + ms0 * ms1
            sr = ro0 + ro1 + ro0 * ro1
            d7, gc7 = ws_si(d6, gc6, ss * sr, GEN ** VC_WRITE_SET)
            wx[0] = d7
            wx[1] = gc7
        else:
            wx[0] = d4
            wx[1] = gc4
        ws[0] = wx[0]
        ws[1] = wx[1]
    else:
        ws[0] = po[0]
        ws[1] = po[1]
    fb[1] = 0
    fb[GEN] = WS_KFACT0
    fb[GEN ** 2] = WS_KFACT1
    fb[GEN ** 3] = z
    fb[GEN ** 4] = al
    fb[GEN ** 5] = br
    fb[GEN ** 6] = fo
    fb[GEN ** 7] = fe
    fb[GEN ** 8] = v0
    fb[GEN ** 9] = v1
    fb[GEN ** 10] = ws[1]
    # The state's three slots and a swap's market (token a, token b, fee; zeros otherwise), for the carry's ladder to
    # hold to the policy objects' or the escrow terms' facts.
    for i in unroll(0, 6):
        fb[GEN ** (11 + i)] = st[GEN ** (5 + i)]
    for i in unroll(0, 5):
        fb[GEN ** (17 + i)] = tm[GEN ** i] * isw
    fb[GEN ** 22] = 0
    e0, e1 = ss_hash(kw, fb, GEN ** (16 * 21))
    return 1, 1, WS_START0, WS_START1, e0, e1
