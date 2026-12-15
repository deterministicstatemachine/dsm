# Research build: the trader fold at a SoFi conditional position, Core's validation::realize_root(T°, E) =
# fold_core(trader_fold_entries(T°, E), T°.pre_root) (merkle::batch_fold::verify_batch over the economic tree's
# hashes), read in segments over CCB(T°), with T°'s digest c_T° = H(trader-core/v3 || 0 || CCB(T°)) streamed over the
# same bytes. It runs inside the node program beside the economic step guest, whose tree functions it calls (vault_step.py:
# tree_node, value_nibbles, bit_table, nib_table; econ_step.py: es_key_bits, es_fold, es_order).
#
# The bytes (Core's Cursor, big-endian):
#   T°:      00 51 00 01, G, DevID, position u64, pre_root, n (1..31, MAX_CORE_ENTRIES), n entries
#   entry:   00 4e 00 01 key pre post | 00 4f 00 01 key value | 00 50 00 01 G' DevID' vault base, then 256 (u32) and
#            256 siblings (Core's read_path takes exactly ECONOMIC_SMT_HEIGHT)
# The entries' keys strictly ascending (check_entries), a relationship's key H(rel-key/v1 || G' || DevID' || vault).
# Leaves (trader_fold_entries, stated): a mutation's pre and post, a read's value both, each the absent leaf (32 zero
# bytes, not a hash) when it is 32 zero bytes, else H(economic-smt-leaf/v1 || key || value); a relationship's pre
# H_leaf(key, H(economic-leaf-state/v1 || CCB(TraderRelationshipLeaf{vault, base}))), its post the same over
# relationship_leaf_next(base, E) = H(rel-leaf/v1 || base || E). Core does not compare a relationship entry's G' and
# DevID' with T°'s here, and neither does this program.
#
# The fold. Core's batch fold accepts the entries when each one's own path folds its pre leaf to T°.pre_root (every
# path is checked at every depth: alone by its own siblings, at a split against the other side's subtree), and gives
# the tree after every entry's post leaf. The program checks the first with each entry's own path, and gives the
# second by updating one entry at a time: each entry's path in the tree after the entries before it is hinted, folds
# its pre leaf to the running root, and its post leaf to the next. Both readings name one tree of the same leaves
# under collision resistance, the assumption every tree check in these programs rests on.

# ======================================================================== sofi fold: constants
# The state between two steps: the position, what the next step reads, the entries left, T°'s digest stream (where its
# bytes not yet taken begin, and its state), the previous key and whether there is one, the running root, then the
# head's fields and E (hinted at the first segment, stated in the fact).
SF_P = 0
SF_AT = 1
SF_RUN = 2
SF_CF = 3
SF_CD = 4
SF_PV = 5
SF_HAS = 7
SF_RR = 8
SF_G = 10
SF_DEV = 12
SF_POS = 14
SF_PRE = 15
SF_E = 17
SF_STW = 19
FT_HEAD = 0
FT_ENTRY = 1
FT_DONE = 2
SF_NARMS = 2
# T°'s first byte in M (its digest's tag and zero byte first); Core's MAX_CORE_ENTRIES.
SF_M_OFF = 24
SF_MAXN = 31
# The constants block: T°'s digest's stream, the relationship key's, the relationship leaf value's (after its tag, its
# zero byte and the leaf's envelope 00 4d 00 01), relationship_leaf_next's; eight zero cells.
FK_CORE0 = 0
FK_RKEY0 = 48
FK_RLS0 = 96
FK_RNX0 = 144
FK_E0 = 192
FK_Z = 240
SF_KB = 248
SF_CORE0 = SF_CORE0_PLACEHOLDER
SF_RKEY0 = SF_RKEY0_PLACEHOLDER
SF_RLS0 = SF_RLS0_PLACEHOLDER
SF_RNX0 = SF_RNX0_PLACEHOLDER
SF_DW = 2 + SF_STW + SS_SW
SF_STATE0 = SF_STATE0_PLACEHOLDER
SF_STATE1 = SF_STATE1_PLACEHOLDER
SF_START0 = SF_START0_PLACEHOLDER
SF_START1 = SF_START1_PLACEHOLDER
SF_KFACT0 = SF_KFACT0_PLACEHOLDER
SF_KFACT1 = SF_KFACT1_PLACEHOLDER

# ======================================================================== sofi fold: functions


def sf_at(src, x):
    # as_at, called rather than inlined: one copy of its byte split for every arm.
    w = as_at(src, x)
    return w


@inline
def sf_keep(s, t, a1: Const, b1: Const, a2: Const, b2: Const):
    # The cells from SF_CF on, outside [a1, b1) and [a2, b2), as they were.
    for i in unroll(SF_CF, SF_STW):
        if const(((i + 256 - a1) // 256) * (1 - (i + 256 - b1) // 256) + ((i + 256 - a2) // 256) * (1 - (i + 256 - b2) // 256) == 0):
            t[GEN ** i] = s[GEN ** i]
    return


def sf_leaf(key, v, leaf_m):
    # Core's leaf_node(key, absent_or(v)): the absent leaf (zero) for a value of 32 zero bytes, else
    # H(economic-smt-leaf/v1 || key || v). The prover says which; a zero said not to be fails the cell it names.
    za = hint_witness("sf_absent")
    assert za * za == za
    o = StackBuf(2)
    if za == 1:
        assert v[1] == 0
        assert v[GEN] == 0
        o[0] = 0
        o[1] = 0
    else:
        sel = hint_witness("sf_nz")
        assert sel * sel == sel
        nzv = v[1] + sel * (v[1] + v[GEN])
        assert nzv != 0
        l = tree_node(0, key[1], key[GEN], v[1], v[GEN], leaf_m)
        o[0] = l[0]
        o[1] = l[1]
    return o[0], o[1]


def sf_rel(src, kb, x, e, leaf_m):
    # A relationship entry's key and leaves, its fields at x (G', DevID', vault, base): the key over the 96 bytes from
    # x; the pre value over the leaf's envelope, the vault and the base (64 bytes from x + 64); the next leaf
    # H(rel-leaf/v1 || base || E), and the post value over the envelope, the vault and the next leaf.
    k0 = ss_run(kb * GEN ** FK_RKEY0, src, x, GEN ** 96)
    kk = ss_final(k0)
    v0 = ss_run(kb * GEN ** FK_RLS0, src, x * GEN ** 64, GEN ** 64)
    vp = ss_final(v0)
    base = as_take(src, x * GEN ** 96, GEN ** 2)
    mb = HeapBuf(6)
    mb[1] = 0
    mb[GEN] = base[1]
    mb[GEN ** 2] = base[GEN]
    mb[GEN ** 3] = e[1]
    mb[GEN ** 4] = e[GEN]
    mb[GEN ** 5] = 0
    n0 = ss_run(kb * GEN ** FK_RNX0, mb, GEN ** 16, GEN ** 64)
    nx = ss_final(n0)
    pb = HeapBuf(4)
    pb[1] = 0
    pb[GEN] = nx[0]
    pb[GEN ** 2] = nx[1]
    pb[GEN ** 3] = 0
    q0 = ss_run(kb * GEN ** FK_RLS0, src, x * GEN ** 64, GEN ** 32)
    q1 = ss_run(q0, pb, GEN ** 16, GEN ** 32)
    vq = ss_final(q1)
    p0 = tree_node(0, kk[0], kk[1], vp[0], vp[1], leaf_m)
    p1 = tree_node(0, kk[0], kk[1], vq[0], vq[1], leaf_m)
    return kk[0], kk[1], p0[0], p0[1], p1[0], p1[1]


def sf_entry_at(src, kb, p, e, leaf_m, c: Const):
    # The entry of class 0x004e + c at p: its key, its pre and post leaves, where its path's count is.
    o = StackBuf(7)
    if const(c == 0):
        key = as_take(src, p * GEN ** 4, GEN ** 2)
        pre = as_take(src, p * GEN ** 36, GEN ** 2)
        post = as_take(src, p * GEN ** 68, GEN ** 2)
        a0, a1 = sf_leaf(key, pre, leaf_m)
        b0, b1 = sf_leaf(key, post, leaf_m)
        o[0] = key[1]
        o[1] = key[GEN]
        o[2] = a0
        o[3] = a1
        o[4] = b0
        o[5] = b1
        o[6] = p * GEN ** 100
    if const(c == 1):
        key = as_take(src, p * GEN ** 4, GEN ** 2)
        val = as_take(src, p * GEN ** 36, GEN ** 2)
        a0, a1 = sf_leaf(key, val, leaf_m)
        o[0] = key[1]
        o[1] = key[GEN]
        o[2] = a0
        o[3] = a1
        o[4] = a0
        o[5] = a1
        o[6] = p * GEN ** 68
    if const(c == 2):
        k0, k1, a0, a1, b0, b1 = sf_rel(src, kb, p * GEN ** 4, e, leaf_m)
        o[0] = k0
        o[1] = k1
        o[2] = a0
        o[3] = a1
        o[4] = b0
        o[5] = b1
        o[6] = p * GEN ** 132
    return o[0], o[1], o[2], o[3], o[4], o[5], o[6]


def sf_head(src, kb, s, t):
    # T°'s head: its envelope, G, DevID, the position, the pre-root, the entries' count (one at least, at most Core's);
    # the running root begins at the pre-root.
    p = s[1]
    assert s[GEN ** SF_AT] == GEN ** FT_HEAD
    w = sf_at(src, p)
    assert w[0] == 1
    assert w[1] == GEN ** 81
    assert w[2] == 1
    assert w[3] == GEN
    g = as_take(src, p * GEN ** 4, GEN ** 2)
    dv = as_take(src, p * GEN ** 36, GEN ** 2)
    w2 = sf_at(src, p * GEN ** 68)
    pos = 0
    for i in unroll(0, 8):
        pos = pos + w2[16 + i] * GEN ** (8 * (7 - i))
    pr = as_take(src, p * GEN ** 76, GEN ** 2)
    w3 = sf_at(src, p * GEN ** 108)
    n = sc_count(w3, 0, SF_MAXN)
    t[1] = p * GEN ** 112
    t[GEN ** SF_AT] = GEN ** FT_ENTRY
    t[GEN ** SF_RUN] = n
    t[GEN ** SF_PV] = 0
    t[GEN ** (SF_PV + 1)] = 0
    t[GEN ** SF_HAS] = 0
    t[GEN ** SF_RR] = pr[1]
    t[GEN ** (SF_RR + 1)] = pr[GEN]
    t[GEN ** SF_G] = g[1]
    t[GEN ** (SF_G + 1)] = g[GEN]
    t[GEN ** SF_DEV] = dv[1]
    t[GEN ** (SF_DEV + 1)] = dv[GEN]
    t[GEN ** SF_POS] = pos
    t[GEN ** SF_PRE] = pr[1]
    t[GEN ** (SF_PRE + 1)] = pr[GEN]
    sf_keep(s, t, SF_PV, SF_PRE + 2, 0, 0)
    return 1


def sf_entry(src, kb, s, t):
    # One entry: its class, its key above the one before it, its 256 siblings; its pre leaf folds by them to the
    # pre-root; by its path in the tree after the entries before it (hinted) its pre leaf folds to the running root
    # and its post leaf to the next.
    p = s[1]
    assert s[GEN ** SF_AT] == GEN ** FT_ENTRY
    nib = nib_table()
    bt = bit_table()
    node_m = HeapBuf(4)
    leaf_m = HeapBuf(4)
    for c in unroll(0, 4):
        node_m[GEN ** c] = NODE_M[c]
        leaf_m[GEN ** c] = LEAF_M[c]
    w = sf_at(src, p)
    cg = hint_witness("sf_class")
    assert log(cg) < 3
    assert w[0] == 1
    assert w[1] == GEN ** 78 * cg
    assert w[2] == 1
    assert w[3] == GEN
    e = HeapBuf(2)
    e[1] = s[GEN ** SF_E]
    e[GEN] = s[GEN ** (SF_E + 1)]
    k0, k1, a0, a1, b0, b1, pc = match(log(cg), range(0, 3), lambda c: sf_entry_at(src, kb, p, e, leaf_m, c))
    wc = sf_at(src, pc)
    assert wc[0] == 1
    assert wc[1] == 1
    assert wc[2] == GEN
    assert wc[3] == 1
    path = as_take(src, pc * GEN ** 4, GEN ** 512)
    kp, kd = value_nibbles(k0, k1, nib)
    rb = es_key_bits(kd, bt)
    if s[GEN ** SF_HAS] == GEN:
        qp, qd = value_nibbles(s[GEN ** SF_PV], s[GEN ** (SF_PV + 1)], nib)
        rq = es_key_bits(qd, bt)
        es_order(rq, rb)
    r0, r1, x0, x1 = es_fold(rb, path, a0, a1, b0, b1, node_m)
    assert r0 == s[GEN ** SF_PRE]
    assert r1 == s[GEN ** (SF_PRE + 1)]
    up = HeapBuf(512)
    hint_witness(up[0:512], "sf_upd")
    u0, u1, n0, n1 = es_fold(rb, up, a0, a1, b0, b1, node_m)
    assert u0 == s[GEN ** SF_RR]
    assert u1 == s[GEN ** (SF_RR + 1)]
    run = s[GEN ** SF_RUN] / GEN
    if run == 1:
        t[GEN ** SF_AT] = GEN ** FT_DONE
    else:
        t[GEN ** SF_AT] = GEN ** FT_ENTRY
    t[1] = pc * GEN ** 8196
    t[GEN ** SF_RUN] = run
    t[GEN ** SF_PV] = k0
    t[GEN ** (SF_PV + 1)] = k1
    t[GEN ** SF_HAS] = GEN
    t[GEN ** SF_RR] = n0
    t[GEN ** (SF_RR + 1)] = n1
    sf_keep(s, t, SF_PV, SF_RR + 2, 0, 0)
    return 1


def sf_steps(src, kb, sts, n):
    # n steps from the state at sts, each writing the next SF_STW cells on (a stride of 32).
    for ig in mul_range(1, n):
        i2 = ig * ig
        i4 = i2 * i2
        i8 = i4 * i4
        i16 = i8 * i8
        s = sts * i16 * i16
        t = s * GEN ** 32
        op = hint_witness("sf_op")
        assert log(op) < SF_NARMS
        done = match(log(op), range(0, 1), lambda k: sf_head(src, kb, s, t), range(1, 2), lambda k: sf_entry(src, kb, s, t))
    return 1


def sf_consts():
    kb = HeapBuf(SF_KB)
    for i in unroll(0, SS_SW):
        kb[GEN ** (FK_CORE0 + i)] = SF_CORE0[i]
        kb[GEN ** (FK_RKEY0 + i)] = SF_RKEY0[i]
        kb[GEN ** (FK_RLS0 + i)] = SF_RLS0[i]
        kb[GEN ** (FK_RNX0 + i)] = SF_RNX0[i]
        kb[GEN ** (FK_E0 + i)] = SS_E0[i]
    for i in unroll(0, 8):
        kb[GEN ** (FK_Z + i)] = 0
    return kb


def sf_digest(kb, s):
    # The digest of the state s: its cells (the stream pointer as zero) and the stream's cells.
    b = HeapBuf(SF_DW + 2)
    b[1] = 0
    b[GEN] = SF_STATE0
    b[GEN ** 2] = SF_STATE1
    for i in unroll(0, SF_STW):
        if const(i == SF_CD):
            b[GEN ** (3 + i)] = 0
        else:
            b[GEN ** (3 + i)] = s[GEN ** i]
    sc = s[GEN ** SF_CD]
    bc = b * GEN ** (3 + SF_STW)
    for xi in mul_range(1, GEN ** SS_SW):
        bc[xi] = sc[xi]
    b[GEN ** (SF_DW + 1)] = 0
    d0, d1 = ss_hash(kb * GEN ** FK_E0, b, GEN ** (16 * SF_DW))
    return d0, d1


def sf_segment():
    # One segment proof's work, as the other segment programs': from the start (E hinted, stated in the fact) or from
    # the state the previous segment's digest names, to the digest of the state it ends at or, the last, the fact:
    # c_T°, G, DevID, the position, the pre-root, E and the realize root the fold gives.
    fi = hint_witness("sf_first")
    la = hint_witness("sf_last")
    c0 = hint_witness("sf_c0")
    nch = hint_witness("sf_nch")
    n = hint_witness("sf_steps")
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
    sts = HeapBuf(n32 * GEN ** 32)
    raw = HeapBuf(SF_STW)
    sw = HeapBuf(SS_SW)
    fs = HeapBuf(SF_STW)
    fb = HeapBuf(20)
    io = StackBuf(2)
    oo = StackBuf(2)
    kb = sf_consts()
    for cg in mul_range(1, nch):
        g2 = cg * cg
        g4 = g2 * g2
        g8 = g4 * g4
        g16 = g8 * g8
        hint_witness(buf[g16 : g16 + 16], "sf_src")
    src = buf / c0
    if fi == 1:
        ev = StackBuf(2)
        hint_witness(ev, "sf_e")
        for i in unroll(0, SF_STW):
            if const(i == SF_P):
                sts[GEN ** i] = GEN ** SF_M_OFF
            elif const(i == SF_AT):
                sts[GEN ** i] = GEN ** FT_HEAD
            elif const(i == SF_RUN):
                sts[GEN ** i] = 1
            elif const(i == SF_CF):
                sts[GEN ** i] = GEN ** SF_M_OFF
            elif const(i == SF_CD):
                sts[GEN ** i] = kb * GEN ** FK_CORE0
            elif const(i == SF_E):
                sts[GEN ** i] = ev[0]
            elif const(i == SF_E + 1):
                sts[GEN ** i] = ev[1]
            else:
                sts[GEN ** i] = 0
        io[0] = SF_START0
        io[1] = SF_START1
    else:
        hint_witness(raw[0:SF_STW], "sf_s0")
        hint_witness(sw[0:SS_SW], "sf_sw")
        for i in unroll(0, SF_STW):
            if const(i == SF_CD):
                sts[GEN ** i] = sw
            else:
                sts[GEN ** i] = raw[GEN ** i]
        d0, d1 = sf_digest(kb, sts)
        io[0] = d0
        io[1] = d1
    p0 = sts[1]
    done = sf_steps(src, kb, sts, n)
    f = sts * n32
    x1 = f[1]
    assert x1 != p0
    if la == 1:
        assert f[GEN ** SF_AT] == GEN ** FT_DONE
        cd = ss_flush(f[GEN ** SF_CD], src, f[GEN ** SF_CF], x1)
        ct = ss_final(cd)
        fb[1] = 0
        fb[GEN] = SF_KFACT0
        fb[GEN ** 2] = SF_KFACT1
        fb[GEN ** 3] = ct[0]
        fb[GEN ** 4] = ct[1]
        for i in unroll(0, 9):
            fb[GEN ** (5 + i)] = f[GEN ** (SF_G + i)]
        fb[GEN ** 14] = f[GEN ** SF_RR]
        fb[GEN ** 15] = f[GEN ** (SF_RR + 1)]
        fb[GEN ** 16] = 0
        e0, e1 = ss_hash(kb * GEN ** FK_E0, fb, GEN ** (16 * 15))
        oo[0] = e0
        oo[1] = e1
    else:
        fr = f[GEN ** SF_CF]
        st = f[GEN ** SF_CD]
        if fr == 1:
            fs[GEN ** SF_CF] = 1
            fs[GEN ** SF_CD] = st
        else:
            nf = ss_flush(st, src, fr, x1)
            fs[GEN ** SF_CF] = x1
            fs[GEN ** SF_CD] = nf
        for i in unroll(0, SF_STW):
            if const(((i + 256 - SF_CF) // 256) * (1 - (i + 256 - SF_PV) // 256) == 0):
                fs[GEN ** i] = f[GEN ** i]
        o0, o1 = sf_digest(kb, fs)
        oo[0] = o0
        oo[1] = o1
    return fi, la, io[0], io[1], oo[0], oo[1]
