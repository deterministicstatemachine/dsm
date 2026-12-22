# Research build: a realized trade, tied to its vault steps (DSM Core's `sofi::validation`: validate_swap,
# validate_close, validate_release, check_trader_balances and realize_root). The Rust reference it must agree with is
# crates/vault_step/src/econ_trade_program.rs (`trade`).
#
# It runs in the node that proves the trade's vault steps (guests/vault_step.py, one for each vault of the route),
# inside the trader's position (guests/econ_resolved.py), over what each step proved: its trader, its E, its vault and
# parent root, its amounts and tokens, the relationship leaf before and after. The trader's signature fixes P, P fixes
# E, and E is opened once:
# - E = H(atomic-ext/v4 ‖ v ‖ R_n ‖ rho ‖ c_T° ‖ c_V° ‖ b° ‖ X_route) for one vault, H(atomic-ext/multivault/v5 ‖ c_T° ‖
#   b° ‖ X_route ‖ H(Gamma)) for two; c_V°, X_route and H(Gamma) stay as E holds them;
# - B°, the settlement (b°): its vaults, parent roots, tokens and amounts are the steps'; a route's hops chain or split
#   to the intent exactly; a close pays the owner both reserves, a release the recipient the whole amount;
# - T°, the trader's write set (c_T°): the trader's, at q, over the root before; exactly the settlement's movements and
#   one relationship entry a vault, at the base the vault step advanced; each balance after is the one before plus or
#   minus the amount, never wrapped, so a debit the trader could not cover has no proof;
# - its fold from the root before is P's realize root.

TR_BCELLS = TR_BCELLS_PLACEHOLDER
TR_TCELLS = TR_TCELLS_PLACEHOLDER
# The streams the hashes begin from: 0 the trader core, 1 the settlement core, 2 and 3 E of one vault and of a route, 4
# a balance key, 5 a balance leaf's value (its tag and envelope), 6 a relationship leaf's, 7 a release's operation.
TR_S0 = TR_S0_PLACEHOLDER
TR_S1 = TR_S1_PLACEHOLDER
TR_S2 = TR_S2_PLACEHOLDER
TR_S3 = TR_S3_PLACEHOLDER
TR_S4 = TR_S4_PLACEHOLDER
TR_S5 = TR_S5_PLACEHOLDER
TR_S6 = TR_S6_PLACEHOLDER
TR_S7 = TR_S7_PLACEHOLDER
TR_ENV_CORE = TR_ENV_CORE_PLACEHOLDER
TR_ENV_MUT = TR_ENV_MUT_PLACEHOLDER
TR_ENV_REL = TR_ENV_REL_PLACEHOLDER
TR_ENV_SWAP = TR_ENV_SWAP_PLACEHOLDER
TR_ENV_CLOSE = TR_ENV_CLOSE_PLACEHOLDER
TR_ENV_RELEASE = TR_ENV_RELEASE_PLACEHOLDER
TR_ENV_ORIGIN = TR_ENV_ORIGIN_PLACEHOLDER
TR_PATH_COUNT = TR_PATH_COUNT_PLACEHOLDER
# What a vault step leaves for the trade, in the cells of its output after its statement's (VS_OUT cells a step).
VX_TERM = 16
VX_REL = 17
VX_G = 18
VX_DEV = 20
VX_BASE = 22
VX_IN = 24
VX_OUT = 26
VX_AIN = 28
VX_AOUT = 29
VX_TA = 30
VX_TB = 32
VX_RA = 34
VX_RB = 35
VX_KEY = 36
VX_NEXT = 38
VX_TOKEN = 40

# ---- body ----


def tr_start(t: Const):
    k = HeapBuf(SS_SW)
    for i in unroll(0, SS_SW):
        if const(t == 0):
            k[GEN ** i] = TR_S0[i]
        if const(t == 1):
            k[GEN ** i] = TR_S1[i]
        if const(t == 2):
            k[GEN ** i] = TR_S2[i]
        if const(t == 3):
            k[GEN ** i] = TR_S3[i]
        if const(t == 4):
            k[GEN ** i] = TR_S4[i]
        if const(t == 5):
            k[GEN ** i] = TR_S5[i]
        if const(t == 6):
            k[GEN ** i] = TR_S6[i]
        if const(t == 7):
            k[GEN ** i] = TR_S7[i]
    return k


def tr_hash(t: Const, src, x, ln):
    # The digest of stream t after the bytes [x, x + L) of the cells src, ln = g^L.
    st = ss_run(tr_start(t), src, x, ln)
    d = ss_final(st)
    return d[0], d[1]


def tr_pair(t: Const, a0, a1, b0, b1):
    # The digest of stream t after two digests.
    b = HeapBuf(6)
    b[1] = 0
    b[GEN] = a0
    b[GEN ** 2] = a1
    b[GEN ** 3] = b0
    b[GEN ** 4] = b1
    b[GEN ** 5] = 0
    d0, d1 = tr_hash(t, b, GEN ** 16, GEN ** 64)
    return d0, d1


def tr_key(g0, g1, dv0, dv1, t0, t1):
    # Core's balance_key(G, DevID, token).
    b = HeapBuf(8)
    b[1] = 0
    b[GEN] = g0
    b[GEN ** 2] = g1
    b[GEN ** 3] = dv0
    b[GEN ** 4] = dv1
    b[GEN ** 5] = t0
    b[GEN ** 6] = t1
    b[GEN ** 7] = 0
    d0, d1 = tr_hash(4, b, GEN ** 16, GEN ** 96)
    return d0, d1


def tr_be(d):
    # A cell whose first 8 bytes are the digits' u64, big-endian.
    v = 0
    for p in unroll(0, 8):
        v = v + (TAB[d[GEN ** (2 * (7 - p))]] + TAB[d[GEN ** (2 * (7 - p) + 1)]] * GEN ** 4) * GEN ** (8 * p)
    return v


def tr_balance(k0, k1, t0, t1, d, nib, leaf_m):
    # A balance leaf of token t at key k holding the integer d: its value and its node; zero is the absent leaf.
    o = HeapBuf(4)
    b = HeapBuf(5)
    if int_limb(d, nib, 16) == 0:
        for i in unroll(0, 4):
            o[GEN ** i] = 0
    else:
        b[1] = 0
        b[GEN] = t0
        b[GEN ** 2] = t1
        b[GEN ** 3] = tr_be(d)
        b[GEN ** 4] = 0
        v0, v1 = tr_hash(5, b, GEN ** 16, GEN ** 40)
        l = tree_node(0, k0, k1, v0, v1, leaf_m)
        o[1] = v0
        o[GEN] = v1
        o[GEN ** 2] = l[0]
        o[GEN ** 3] = l[1]
    return o


def tr_after(cr, before, amt):
    # The balance after a credit (cr 1) or a debit (cr 0) of amt: checked, a debit past the balance has no digits.
    o = HeapBuf(16)
    c = HeapBuf(16)
    if cr == 1:
        add_digits(before, 16, amt, 16, o, 16, 1)
    else:
        a = es_digits(16)
        add_digits(a, 16, amt, 16, c, 16, 1)
        assert_digits_equal(c, before, 16)
        for k in unroll(0, 16):
            o[GEN ** k] = a[GEN ** k]
    return o


def tr_fold(rb, own, a0, a1, b0, b1, q, node_m):
    # The first entry: its leaf before (a) and after (b) folded over its own path. The root before; the nodes after in q.
    p = HeapBuf(514)
    p[1] = a0
    p[GEN] = a1
    q[1] = b0
    q[GEN] = b1
    for xi in mul_range(1, GEN ** 256):
        x2 = xi * xi
        b = rb[xi]
        s0 = own[x2]
        s1 = own[x2 * GEN]
        a = tree_node(b, p[x2], p[x2 * GEN], s0, s1, node_m)
        p[x2 * GEN ** 2] = a[0]
        p[x2 * GEN ** 3] = a[1]
        c = tree_node(b, q[x2], q[x2 * GEN], s0, s1, node_m)
        q[x2 * GEN ** 2] = c[0]
        q[x2 * GEN ** 3] = c[1]
    return p[GEN ** 512], p[GEN ** 513]


def tr_fold_next(rb, own, a0, a1, b0, b1, q, up, rbp, qp, upp, node_m):
    # An entry after another (key bits rbp, nodes after qp, siblings upp): its key above the other's, meeting it at the
    # one level the hinted one-hot `es_meet` marks (es_order's check). Its leaf before folds over its own path to the
    # root before. Its leaf after folds in the tree the entries before it left: below the meeting no entry before it
    # is under its siblings, at the meeting its sibling is the other's node after, above it the siblings are the other's.
    p = HeapBuf(514)
    e = HeapBuf(256)
    f = HeapBuf(257)
    hint_witness(e[0:256], "es_meet")
    p[1] = a0
    p[GEN] = a1
    q[1] = b0
    q[GEN] = b1
    f[1] = 0
    for xi in mul_range(1, GEN ** 256):
        x2 = xi * xi
        ei = e[xi]
        assert ei * ei == ei
        fp = f[xi]
        assert fp * ei == 0
        f[xi * GEN] = fp + ei
        b = rb[xi]
        bp = rbp[xi]
        assert fp * (b + bp) == 0
        assert ei * bp == 0
        assert ei * (b + 1) == 0
        o0 = own[x2]
        o1 = own[x2 * GEN]
        s0 = o0 + ei * (o0 + qp[x2]) + fp * (o0 + upp[x2])
        s1 = o1 + ei * (o1 + qp[x2 * GEN]) + fp * (o1 + upp[x2 * GEN])
        up[x2] = s0
        up[x2 * GEN] = s1
        a = tree_node(b, p[x2], p[x2 * GEN], o0, o1, node_m)
        p[x2 * GEN ** 2] = a[0]
        p[x2 * GEN ** 3] = a[1]
        c = tree_node(b, q[x2], q[x2 * GEN], s0, s1, node_m)
        q[x2 * GEN ** 2] = c[0]
        q[x2 * GEN ** 3] = c[1]
    assert f[GEN ** 256] == 1
    return p[GEN ** 512], p[GEN ** 513]


def tr_movement(src, x, m, nd, nib, leaf_m):
    # The mutation entry at x is the movement m's: its key, the balance before (hinted, held to the stated value) and
    # the balance after, computed.
    assert rv_head(src, x, 4) == TR_ENV_MUT
    k0 = m[GEN ** 4]
    k1 = m[GEN ** 5]
    ss_d32(src, x * GEN ** 4, k0, k1)
    before = es_digits(16)
    after = tr_after(m[GEN ** 3], before, m[GEN ** 2])
    a = tr_balance(k0, k1, m[1], m[GEN], before, nib, leaf_m)
    b = tr_balance(k0, k1, m[1], m[GEN], after, nib, leaf_m)
    ss_d32(src, x * GEN ** 36, a[1], a[GEN])
    ss_d32(src, x * GEN ** 68, b[1], b[GEN])
    nd[1] = k0
    nd[GEN] = k1
    nd[GEN ** 2] = a[GEN ** 2]
    nd[GEN ** 3] = a[GEN ** 3]
    nd[GEN ** 4] = b[GEN ** 2]
    nd[GEN ** 5] = b[GEN ** 3]
    nd[GEN ** 6] = x * GEN ** 100
    return


def tr_relation(src, x, s, nd, leaf_m):
    # The relationship entry at x is the step s's: the trader, the vault, the base the vault advanced; its leaf after
    # the one the vault wrote.
    assert rv_head(src, x, 4) == TR_ENV_REL
    ss_d32(src, x * GEN ** 4, s[GEN ** VX_G], s[GEN ** (VX_G + 1)])
    ss_d32(src, x * GEN ** 36, s[GEN ** VX_DEV], s[GEN ** (VX_DEV + 1)])
    ss_d32(src, x * GEN ** 68, s[1], s[GEN])
    ss_d32(src, x * GEN ** 100, s[GEN ** VX_BASE], s[GEN ** (VX_BASE + 1)])
    k0 = s[GEN ** VX_KEY]
    k1 = s[GEN ** (VX_KEY + 1)]
    v0, v1 = tr_pair(6, s[1], s[GEN], s[GEN ** VX_BASE], s[GEN ** (VX_BASE + 1)])
    w0, w1 = tr_pair(6, s[1], s[GEN], s[GEN ** VX_NEXT], s[GEN ** (VX_NEXT + 1)])
    a = tree_node(0, k0, k1, v0, v1, leaf_m)
    b = tree_node(0, k0, k1, w0, w1, leaf_m)
    nd[1] = k0
    nd[GEN] = k1
    nd[GEN ** 2] = a[0]
    nd[GEN ** 3] = a[1]
    nd[GEN ** 4] = b[0]
    nd[GEN ** 5] = b[1]
    nd[GEN ** 6] = x * GEN ** 132
    return


def tr_entry(src, ig, xs, rbs, qs, ups, r0, r1, marks, mv, nm, vx, nl, nib, bt, node_m, leaf_m):
    # Entry i (ig = g^i) of T°: a movement's or a vault's relationship, each taken once (a mark is written once), its
    # key above the entry's before; its leaf before in the root before (r0, r1) by its own path, its leaf after folded
    # in the tree the entries before it left.
    nd = HeapBuf(7)
    up = HeapBuf(512)
    q = HeapBuf(514)
    x = xs[ig]
    cl = hint_witness("tr_class")
    assert cl * cl == cl
    jg = hint_witness("tr_to")
    if cl == 0:
        assert log(jg) < log(nm)
        tr_movement(src, x, mv * jg ** 8, nd, nib, leaf_m)
        marks[jg] = ig
    else:
        assert log(jg) < log(nl)
        tr_relation(src, x, vx * jg ** VS_OUT, nd, leaf_m)
        marks[jg * GEN ** 2] = ig
    xc = nd[GEN ** 6]
    assert rv_head(src, xc, 4) == TR_PATH_COUNT
    path, jn, em = ss_takel(src, xc * GEN ** 4, GEN ** 8192)
    kp, kd = value_nibbles(nd[1], nd[GEN], nib)
    rb = es_key_bits(kd, bt)
    rbs[ig] = rb
    qs[ig] = q
    if ig == 1:
        ups[ig] = path
        o0, o1 = tr_fold(rb, path, nd[GEN ** 2], nd[GEN ** 3], nd[GEN ** 4], nd[GEN ** 5], q, node_m)
        assert o0 == r0
        assert o1 == r1
    else:
        ih = ig / GEN
        ups[ig] = up
        o0, o1 = tr_fold_next(rb, path, nd[GEN ** 2], nd[GEN ** 3], nd[GEN ** 4], nd[GEN ** 5], q, up, rbs[ih], qs[ih], ups[ih], node_m)
        assert o0 == r0
        assert o1 == r1
    xs[ig * GEN] = xc * GEN ** 8196
    return


def tr_hop(src, x, s, nib):
    # The hop at x is the step s's: its vault, its parent root, its tokens and amounts.
    ss_d32(src, x, s[1], s[GEN])
    ss_d32(src, x * GEN ** 32, s[GEN ** 2], s[GEN ** 3])
    ss_d32(src, x * GEN ** 96, s[GEN ** VX_IN], s[GEN ** (VX_IN + 1)])
    rv_u64(src, x * GEN ** 128, s[GEN ** VX_AIN], nib)
    ss_d32(src, x * GEN ** 136, s[GEN ** VX_OUT], s[GEN ** (VX_OUT + 1)])
    rv_u64(src, x * GEN ** 168, s[GEN ** VX_AOUT], nib)
    return


def tr_same(a, b, i: Const, j: Const):
    # The digest at cell i of a is the one at cell j of b.
    assert a[GEN ** i] == b[GEN ** j]
    assert a[GEN ** (i + 1)] == b[GEN ** (j + 1)]
    return


def tr_move(m, s, at: Const, amt, cr: Const):
    m[1] = s[GEN ** at]
    m[GEN] = s[GEN ** (at + 1)]
    m[GEN ** 2] = amt
    m[GEN ** 3] = cr
    return


def tr_swap(src, vx, two, nl, mv, nib):
    # A swap's settlement: its hops the steps' in their order, the intent the ends of a chain or the sums of a split.
    # The movements: the output credited, the input debited. Where the trader core's digest is.
    x0 = GEN ** 16
    assert rv_head(src, x0, 4) == TR_ENV_SWAP
    assert rv_u32(src, x0 * GEN ** 84) == nl
    xh = x0 * GEN ** 88
    for jg in mul_range(1, nl):
        tr_hop(src, xh * jg ** 176, vx * jg ** VS_OUT, nib)
    s1 = vx * GEN ** VS_OUT
    am = HeapBuf(2)
    lt = HeapBuf(1)
    si = HeapBuf(16)
    so = HeapBuf(16)
    if two == 0:
        am[1] = vx[GEN ** VX_AIN]
        am[GEN] = vx[GEN ** VX_AOUT]
        lt[1] = vx
    else:
        lt[1] = s1
        split = hint_witness("tr_split")
        assert split * split == split
        if split == 1:
            tr_same(vx, s1, VX_IN, VX_IN)
            tr_same(vx, s1, VX_OUT, VX_OUT)
            add_digits(vx[GEN ** VX_AIN], 16, s1[GEN ** VX_AIN], 16, si, 16, 1)
            add_digits(vx[GEN ** VX_AOUT], 16, s1[GEN ** VX_AOUT], 16, so, 16, 1)
            am[1] = si
            am[GEN] = so
        else:
            tr_same(vx, s1, VX_OUT, VX_IN)
            assert_digits_equal(vx[GEN ** VX_AOUT], s1[GEN ** VX_AIN], 16)
            am[1] = vx[GEN ** VX_AIN]
            am[GEN] = s1[GEN ** VX_AOUT]
    last = lt[1]
    ss_d32(src, x0 * GEN ** 4, vx[GEN ** VX_IN], vx[GEN ** (VX_IN + 1)])
    rv_u64(src, x0 * GEN ** 36, am[1], nib)
    ss_d32(src, x0 * GEN ** 44, last[GEN ** VX_OUT], last[GEN ** (VX_OUT + 1)])
    rv_u64(src, x0 * GEN ** 76, am[GEN], nib)
    tr_move(mv, last, VX_OUT, am[GEN], 1)
    tr_move(mv * GEN ** 8, vx, VX_IN, am[1], 0)
    return xh * nl ** 176


def tr_terminal(src, s, rel, mv, nib):
    # A close's or a release's settlement over the one step s: the vault's reserves out, credited to the trader. Where
    # the trader core's digest is.
    x0 = GEN ** 16
    assert rv_head(src, x0, 4) == TR_ENV_CLOSE + rel * (TR_ENV_RELEASE + TR_ENV_CLOSE)
    ss_d32(src, x0 * GEN ** 4, s[1], s[GEN])
    ss_d32(src, x0 * GEN ** 36, s[GEN ** 2], s[GEN ** 3])
    xt = HeapBuf(1)
    if rel == 0:
        assert rv_head(src, x0 * GEN ** 100, 4) == TR_ENV_ORIGIN
        rv_u64(src, x0 * GEN ** 104, s[GEN ** VX_RA], nib)
        rv_u64(src, x0 * GEN ** 112, s[GEN ** VX_RB], nib)
        tr_move(mv, s, VX_TA, s[GEN ** VX_RA], 1)
        tr_move(mv * GEN ** 8, s, VX_TB, s[GEN ** VX_RB], 1)
        xt[1] = x0 * GEN ** 120
    else:
        # The verdict cell and the outcome are those the step's operation digest names.
        ol = rv_u32(src, x0 * GEN ** 132)
        o0, o1 = tr_hash(7, src, x0 * GEN ** 100, GEN ** 36 * ol)
        assert o0 == s[GEN ** 12]
        assert o1 == s[GEN ** 13]
        rv_u64(src, x0 * GEN ** 136 * ol, s[GEN ** VX_RA], nib)
        tr_move(mv, s, VX_TOKEN, s[GEN ** VX_RA], 1)
        xt[1] = x0 * GEN ** 144 * ol
    return xt[1]


def tr_party(s, pv, e0, e1):
    # The step is of this trader's and of this E.
    assert s[GEN ** 6] == e0
    assert s[GEN ** 7] == e1
    tr_same(s, pv, VX_G, 4)
    tr_same(s, pv, VX_DEV, 6)
    return


def tr_trade(pv, vx, two, e0, e1, z0, z1, qd, nib):
    # The trade of E = (e0, e1) over the parent carry pv (its trader, the root before), at q (its digits qd), its vault
    # steps at vx (the second there when two is 1): its root after is P's realize root (z0, z1).
    bt = bit_table()
    node_m = HeapBuf(4)
    leaf_m = HeapBuf(4)
    for c in unroll(0, 4):
        node_m[GEN ** c] = NODE_M[c]
        leaf_m[GEN ** c] = LEAF_M[c]
    s1 = vx * GEN ** VS_OUT
    term = vx[GEN ** VX_TERM]
    rel = vx[GEN ** VX_REL]
    tr_party(vx, pv, e0, e1)
    if two == 1:
        tr_party(s1, pv, e0, e1)
        assert term == 0
        assert s1[GEN ** VX_TERM] == 0
    nl = GEN + two * (GEN + GEN ** 2)
    nm = GEN ** 2 + rel * (GEN ** 2 + GEN)

    # ---- B°: the movements ----
    x0 = GEN ** 16
    sb = HeapBuf(TR_BCELLS)
    hint_witness(sb[0:TR_BCELLS], "tr_settlement")
    assert sb[1] == 0
    gb = hint_witness("tr_settlement_len")
    ss_le(x0 * gb, GEN ** (16 * TR_BCELLS - 16))
    mv = HeapBuf(16)
    at = HeapBuf(2)
    if term == 0:
        xt = tr_swap(sb, vx, two, nl, mv, nib)
        at[1] = xt
        at[GEN] = xt * GEN ** 36
    else:
        xt = tr_terminal(sb, vx, rel, mv, nib)
        at[1] = xt
        at[GEN] = xt * GEN ** 32
    # What is read of B° is in the bytes b° is the digest of.
    ss_le(at[GEN] * GEN ** 32, x0 * gb)
    for jg in mul_range(1, nm):
        m = mv * jg ** 8
        k0, k1 = tr_key(pv[GEN ** 4], pv[GEN ** 5], pv[GEN ** 6], pv[GEN ** 7], m[1], m[GEN])
        m[GEN ** 4] = k0
        m[GEN ** 5] = k1

    # ---- T°: the trader's write set, folded ----
    tc = HeapBuf(TR_TCELLS)
    hint_witness(tc[0:TR_TCELLS], "tr_core")
    assert tc[1] == 0
    assert rv_head(tc, x0, 4) == TR_ENV_CORE
    ss_d32(tc, x0 * GEN ** 4, pv[GEN ** 4], pv[GEN ** 5])
    ss_d32(tc, x0 * GEN ** 36, pv[GEN ** 6], pv[GEN ** 7])
    rv_u64(tc, x0 * GEN ** 68, qd, nib)
    ss_d32(tc, x0 * GEN ** 76, pv[GEN ** 10], pv[GEN ** 11])
    n = nm * nl
    assert rv_u32(tc, x0 * GEN ** 108) == n
    xs = HeapBuf(5)
    rbs = HeapBuf(4)
    qs = HeapBuf(4)
    ups = HeapBuf(4)
    marks = HeapBuf(4)
    xs[1] = x0 * GEN ** 112
    for ig in mul_range(1, n):
        tr_entry(tc, ig, xs, rbs, qs, ups, pv[GEN ** 10], pv[GEN ** 11], marks, mv, nm, vx, nl, nib, bt, node_m, leaf_m)
    # The last entry's nodes after end at the root the whole write set leaves.
    qn = qs[n / GEN]
    assert qn[GEN ** 512] == z0
    assert qn[GEN ** 513] == z1
    ss_le(xs[n], GEN ** (16 * TR_TCELLS - 16))
    c0, c1 = tr_hash(0, tc, x0, xs[n] / x0)
    ss_d32(sb, at[1], c0, c1)

    # ---- E ----
    b0, b1 = tr_hash(1, sb, x0, gb)
    rt = StackBuf(2)
    hint_witness(rt, "tr_route")
    eb = HeapBuf(16)
    eb[1] = 0
    if two == 0:
        cv0, cv1 = rv_d32(sb, at[GEN])
        # The setup: a swap's hop's third field, a close's and a release's.
        u0, u1 = rv_d32(sb, x0 * GEN ** 68 * (GEN ** 84 + term * (GEN ** 84 + 1)))
        for i in unroll(0, 4):
            eb[GEN ** (1 + i)] = vx[GEN ** i]
        eb[GEN ** 5] = u0
        eb[GEN ** 6] = u1
        eb[GEN ** 7] = c0
        eb[GEN ** 8] = c1
        eb[GEN ** 9] = cv0
        eb[GEN ** 10] = cv1
        eb[GEN ** 11] = b0
        eb[GEN ** 12] = b1
        eb[GEN ** 13] = rt[0]
        eb[GEN ** 14] = rt[1]
        eb[GEN ** 15] = 0
        x, y = tr_hash(2, eb, x0, GEN ** 224)
        assert x == e0
        assert y == e1
    else:
        lg = StackBuf(2)
        hint_witness(lg, "tr_legs")
        eb[GEN] = c0
        eb[GEN ** 2] = c1
        eb[GEN ** 3] = b0
        eb[GEN ** 4] = b1
        eb[GEN ** 5] = rt[0]
        eb[GEN ** 6] = rt[1]
        eb[GEN ** 7] = lg[0]
        eb[GEN ** 8] = lg[1]
        eb[GEN ** 9] = 0
        x, y = tr_hash(3, eb, x0, GEN ** 128)
        assert x == e0
        assert y == e1
    return
