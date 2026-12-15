# The SoFi conditional carry (mark 18, research build, design (b)), in two nodes of the third program that read no
# bytes of their own (a node verifying three children is past 2^24 committed words, two fit). The carry's facts
# (mark 19) takes two whole runs (started and ended) whose ends are facts: F_claim (mark 16, the 0x007A claim at
# K_root(G, DevID, q)) and the exercise at the first leg's attempt cell (mark 20); it opens each fact with its cells
# (hinted, hashed to the fact the child states), compares them and states the cells the carry reads. The carry
# (mark 18) takes that node and the whole run of the setups the validation fetches (mark 21), opens the setups' fact,
# compares, and states the carry. Each fact is opened once. Together they compare what
# `vault_step::sofi_carry_program::check` compares.
#
# Nothing here verifies a proof of the second program: the trader's parent at p = q - 1 (DSM Amendment A14, one hop)
# is named by its fields, which acceptance compares with the parent carry it checks beside this one (root, history,
# claim reference, authority fact). The authority fact is opened here so that F's key is the device key it proves.
#
# The carry's cells (the second program's carry layout, so the second program's step extends either alike):
#   0 mark 18, 1 q, 2 network, 4 G, 6 DevID, 8 the root before (the parent's, C_q's void root), 10 the root after
#   (C_q's realize root or its void root, as the prover says), 12 P's parent reference digest (C_q's parent digest),
#   14 zero, 16 the exercise's cell-entry id, 18 W (the legs' vaults' creations, below), 20 the parent's
#   history root, 22 F's identity, 24 the authority fact, 26 zero, 28 zero, 30 the claim's cell-entry id, 32 owed
#   (the ladder's facts, never zero: acceptance takes no carry owing anything), 34 the history root with q's leaf
#   written, 36 zero (reserved for an AttemptLive section; none is built).
#
# Each leg's vault is bound to its creation (S1b, vault_creation_interface.md 2 and 2a), in a third node (mark 32,
# `ca_vnode`) over the setups' run, which the carry takes in that run's place: the creation step's statement
# T (the anchors of the owner's carry after it) opened with its preimage, the values digest X inside it opened with
# its preimage (the head's own fields, each in its own cells, hashed where X lays it); the leg's vault is X's; the
# genesis state is generation zero, active and pinned to the set the prover names (Core's genesis acceptance; the
# creation step does not check them). W = BLAKE3 of its key, the pinned set and each leg's T (zeros for an absent
# second leg): acceptance holds each T to the anchors of an owner carry it verifies and the set to the network's.
#
# A carry exists only for a position that resolves Realized or Void (Core's `effect_of`: Invalid installs nothing),
# so the setups' conformance and validation bits must both be clear.
# ======================================================================== sofi carry: constants
# The owed digest's key: H(DSM/economic-proof/sofi-carry/owed/v1 || 0); the authority fact's key.
CA_KOWED0 = CA_KOWED0_PLACEHOLDER
CA_KOWED1 = CA_KOWED1_PLACEHOLDER
CA_KAUTH0 = CA_KAUTH0_PLACEHOLDER
CA_KAUTH1 = CA_KAUTH1_PLACEHOLDER
# P's parent reference's first four bytes as a cell: 00 3E 00 01 (a single-root claim), 00 3F 00 01 (conditional).
CA_PREF_SINGLE = 16793088
CA_PREF_COND = 16793344
# W's key; X's tags (m, e) and T's, each with its zero byte, zero-padded to two cells.
CA_KCRE0 = CA_KCRE0_PLACEHOLDER
CA_KCRE1 = CA_KCRE1_PLACEHOLDER
CA_XM0 = CA_XM0_PLACEHOLDER
CA_XM1 = CA_XM1_PLACEHOLDER
CA_XE0 = CA_XE0_PLACEHOLDER
CA_XE1 = CA_XE1_PLACEHOLDER
CA_TS0 = CA_TS0_PLACEHOLDER
CA_TS1 = CA_TS1_PLACEHOLDER
# A vault state's envelope 00 4B 00 01 as a cell; status ACTIVE (00 01) as a cell.
CA_ENV_STATE = 16796416
CA_ACTIVE = 256
# ======================================================================== sofi carry: functions


def ca_child(cv, ncg, x, mark):
    # The child x's economic cells: a whole run of the piece `mark`, its fact at cells 4, 5.
    assert ncg != 1
    assert log(x) < log(ncg)
    c = cv * x ** VS_ALL * GEN ** EC_OFF
    assert c[GEN ** 0] == mark
    assert c[GEN ** 6] == 1
    assert c[GEN ** 7] == 1
    return c


def ca_open(kb, c, f, n: Const, k0, k1):
    # The fact the child c states is the plain BLAKE3 of the n cells f[1 ..= n] (f[0] and f[n + 1] zero), its key
    # (k0, k1) first.
    f[1] = 0
    f[GEN ** (n + 1)] = 0
    assert f[GEN] == k0
    assert f[GEN ** 2] == k1
    d0, d1 = ss_hash(kb, f, GEN ** (16 * n))
    assert d0 == c[GEN ** 4]
    assert d1 == c[GEN ** 5]
    return 1


def ca_be8(v):
    # The cell of v's eight bytes big-endian (v below 2^64, a cell of its integer bits), each byte pinned below 256.
    d = StackBuf(8)
    hint_windows_exponent(d, v, 0, 8, 8, 0)
    lo = 0
    be = 0
    for k in unroll(0, 8):
        dk = d[k]
        assert log(dk) < 256
        pk = TAB[dk]
        lo = lo + pk * GEN ** (8 * k)
        be = be + pk * GEN ** (8 * (7 - k))
    assert lo == v
    return be


def ca_parent_ref(kb, fc):
    # The plain BLAKE3 of P's parent reference as the closure index encodes it (`TraderPrecommitBody::
    # parent_reference`), from F_claim's cells: a single-root claim's 00 3E 00 01 || claim_ref, a conditional claim's
    # 00 3F 00 01 || G || DevID || u64be(p) || fulfillment id.
    b = HeapBuf(11)
    b[1] = 0
    b[GEN ** 2] = fc[GEN ** 18]
    b[GEN ** 3] = fc[GEN ** 19]
    b[GEN ** 10] = 0
    st = kb * GEN ** SK_E0
    o = StackBuf(2)
    if fc[GEN ** 17] == 1:
        b[GEN] = CA_PREF_SINGLE
        for i in unroll(4, 10):
            b[GEN ** i] = 0
        s1 = ss_run(st, b, GEN ** 16, GEN ** 4)
        s2 = ss_run(s1, b, GEN ** 32, GEN ** 32)
        d = ss_final(s2)
        o[0] = d[0]
        o[1] = d[1]
    else:
        assert fc[GEN ** 17] == GEN
        b[GEN] = CA_PREF_COND
        for i in unroll(0, 4):
            b[GEN ** (4 + i)] = fc[GEN ** (6 + i)]
        b[GEN ** 8] = ca_be8(fc[GEN ** 16])
        b[GEN ** 9] = 0
        s1 = ss_run(st, b, GEN ** 16, GEN ** 4)
        s2 = ss_run(s1, b, GEN ** 64, GEN ** 64)
        s3 = ss_run(s2, b, GEN ** 128, GEN ** 8)
        s4 = ss_run(s3, b, GEN ** 32, GEN ** 32)
        d = ss_final(s4)
        o[0] = d[0]
        o[1] = d[1]
    return o[0], o[1]


def ca_xhead(st, xb):
    # The stream st after X's first 476 bytes, the same for both kinds: the tag (30), G, D, p, v, R_0, a, b, the funded
    # commits, then the genesis state (envelope, G, D, p, the three slots, the storage set, generation, the reserves a
    # and b, status), its owner, position and reserves the cells X's own fields are in.
    s1 = ss_run(st, xb, GEN ** 16, GEN ** 30)
    s2 = ss_run(s1, xb, GEN ** 48, GEN ** 32)
    s3 = ss_run(s2, xb, GEN ** 80, GEN ** 32)
    s4 = ss_run(s3, xb, GEN ** 112, GEN ** 8)
    s5 = ss_run(s4, xb, GEN ** 128, GEN ** 32)
    s6 = ss_run(s5, xb, GEN ** 160, GEN ** 32)
    s7 = ss_run(s6, xb, GEN ** 192, GEN ** 8)
    s8 = ss_run(s7, xb, GEN ** 208, GEN ** 8)
    s9 = ss_run(s8, xb, GEN ** 224, GEN ** 32)
    s10 = ss_run(s9, xb, GEN ** 256, GEN ** 32)
    s11 = ss_run(s10, xb, GEN ** 288, GEN ** 4)
    s12 = ss_run(s11, xb, GEN ** 48, GEN ** 32)
    s13 = ss_run(s12, xb, GEN ** 80, GEN ** 32)
    s14 = ss_run(s13, xb, GEN ** 112, GEN ** 8)
    s15 = ss_run(s14, xb, GEN ** 304, GEN ** 32)
    s16 = ss_run(s15, xb, GEN ** 336, GEN ** 32)
    s17 = ss_run(s16, xb, GEN ** 368, GEN ** 32)
    s18 = ss_run(s17, xb, GEN ** 400, GEN ** 32)
    s19 = ss_run(s18, xb, GEN ** 432, GEN ** 8)
    s20 = ss_run(s19, xb, GEN ** 192, GEN ** 8)
    s21 = ss_run(s20, xb, GEN ** 208, GEN ** 8)
    s22 = ss_run(s21, xb, GEN ** 448, GEN ** 2)
    return s22


def ca_vault(kb, lb, at: Const, ps0, ps1):
    # The leg whose items are lb's cells at + 1 .. at + 6 bound to its vault's creation: X opened from its fields
    # (cells of xb: 1-2 the tag, 3-4 G, 5-6 D, 7 p, 8-9 v, 10-11 R_0, 12 a, 13 b, 14-17 the funded commits, 18 the
    # state's envelope, 19-24 the three slots, 25-26 the storage set, 27 generation, 28 status, 29 an escrow's class,
    # 30-31 its Y, 32-33 the leaf value, 34-35 the state leaf value), then T from X and its other fields. Returns T.
    km = hint_witness("ca_vk")
    assert km * km == km
    xb = HeapBuf(37)
    xb[1] = 0
    hint_witness(xb[3:18], "ca_vx")
    xb[GEN ** 18] = CA_ENV_STATE
    hint_witness(xb[19:36], "ca_vy")
    xb[GEN ** 36] = 0
    # The leg's vault is the creation's; the genesis state generation zero, active, pinned to the set named.
    assert xb[GEN ** 8] == lb[GEN ** (at + 1)]
    assert xb[GEN ** 9] == lb[GEN ** (at + 2)]
    assert xb[GEN ** 27] == 0
    assert xb[GEN ** 28] == CA_ACTIVE
    assert xb[GEN ** 25] == ps0
    assert xb[GEN ** 26] == ps1
    st = kb * GEN ** SK_E0
    xd = StackBuf(2)
    if km == 1:
        xb[GEN] = CA_XM0
        xb[GEN ** 2] = CA_XM1
        for i in unroll(29, 32):
            assert xb[GEN ** i] == 0
        m1 = ca_xhead(st, xb)
        m2 = ss_run(m1, xb, GEN ** 512, GEN ** 32)
        m3 = ss_run(m2, xb, GEN ** 544, GEN ** 32)
        dm = ss_final(m3)
        xd[0] = dm[0]
        xd[1] = dm[1]
    else:
        xb[GEN] = CA_XE0
        xb[GEN ** 2] = CA_XE1
        e1 = ca_xhead(st, xb)
        e2 = ss_run(e1, xb, GEN ** 464, GEN ** 4)
        e3 = ss_run(e2, xb, GEN ** 480, GEN ** 32)
        e4 = ss_run(e3, xb, GEN ** 512, GEN ** 32)
        e5 = ss_run(e4, xb, GEN ** 544, GEN ** 32)
        de = ss_final(e5)
        xd[0] = de[0]
        xd[1] = de[1]
    # T (econ_sofi_program::sofi_statement): its tag, G, D, the position, root_prev, root, manifest, od, X, C, signed,
    # successor_addr, authority_position, authority_addr, witness_addr (tb's cells 3-22 the ten after the position, X
    # at 23-24).
    tb = HeapBuf(26)
    tb[1] = 0
    tb[GEN] = CA_TS0
    tb[GEN ** 2] = CA_TS1
    hint_witness(tb[3:23], "ca_vt")
    tb[GEN ** 23] = xd[0]
    tb[GEN ** 24] = xd[1]
    tb[GEN ** 25] = 0
    t1 = ss_run(st, tb, GEN ** 16, GEN ** 31)
    t2 = ss_run(t1, xb, GEN ** 48, GEN ** 32)
    t3 = ss_run(t2, xb, GEN ** 80, GEN ** 32)
    t4 = ss_run(t3, xb, GEN ** 112, GEN ** 8)
    t5 = ss_run(t4, tb, GEN ** 48, GEN ** 32)
    t6 = ss_run(t5, tb, GEN ** 80, GEN ** 32)
    t7 = ss_run(t6, tb, GEN ** 112, GEN ** 32)
    t8 = ss_run(t7, tb, GEN ** 144, GEN ** 32)
    t9 = ss_run(t8, tb, GEN ** 368, GEN ** 32)
    t10 = ss_run(t9, tb, GEN ** 176, GEN ** 32)
    t11 = ss_run(t10, tb, GEN ** 208, GEN ** 32)
    t12 = ss_run(t11, tb, GEN ** 240, GEN ** 32)
    t13 = ss_run(t12, tb, GEN ** 272, GEN ** 32)
    t14 = ss_run(t13, tb, GEN ** 304, GEN ** 32)
    t15 = ss_run(t14, tb, GEN ** 336, GEN ** 32)
    dt = ss_final(t15)
    return dt[0], dt[1]


def ca_vaults(kb, fs):
    # P's legs (one or two, the setups' count), their items opened to the setups' legs digest (the carry holds it to
    # F_claim's), each leg's vault bound to its creation; W.
    lb = HeapBuf(14)
    lb[1] = 0
    hint_witness(lb[1:13], "ca_legs")
    lb[GEN ** 13] = 0
    ps = StackBuf(2)
    hint_witness(ps, "ca_pin")
    wb = HeapBuf(10)
    wb[1] = 0
    wb[GEN] = CA_KCRE0
    wb[GEN ** 2] = CA_KCRE1
    wb[GEN ** 3] = ps[0]
    wb[GEN ** 4] = ps[1]
    wb[GEN ** 9] = 0
    ta, tb = ca_vault(kb, lb, 0, ps[0], ps[1])
    wb[GEN ** 5] = ta
    wb[GEN ** 6] = tb
    if fs[GEN ** 18] == GEN:
        la, lb1 = ss_hash(kb, lb, GEN ** (16 * 6))
        assert la == fs[GEN ** 16]
        assert lb1 == fs[GEN ** 17]
        wb[GEN ** 7] = 0
        wb[GEN ** 8] = 0
    else:
        assert fs[GEN ** 18] == GEN ** 2
        lc, ld = ss_hash(kb, lb, GEN ** (16 * 12))
        assert lc == fs[GEN ** 16]
        assert ld == fs[GEN ** 17]
        tc, td = ca_vault(kb, lb, 6, ps[0], ps[1])
        wb[GEN ** 7] = tc
        wb[GEN ** 8] = td
    w0, w1 = ss_hash(kb, wb, GEN ** (16 * 8))
    return w0, w1


def ca_vnode(cv, ncg, own):
    # The setups and the legs' vaults (mark 32): the setups' whole run (mark 21), its fact opened, each leg's vault
    # bound to its creation. States the fact's cells 3 ..= 25 at their own indices and W at 26, 27 (one child: the
    # carry, which verifies this node and the carry's facts, would be past 2^24 committed words doing this itself).
    kb = HeapBuf(SS_SW)
    for i in unroll(0, SS_SW):
        kb[GEN ** (SK_E0 + i)] = SS_E0[i]
    xs = hint_witness("ca_setups")
    cs = ca_child(cv, ncg, xs, 21)
    # The setups' 25 cells (sofi_setups_program::Resolved::fact_cells): 3 network, 5 G, 7 DevID, 9 position, 10 key
    # (4), 14 history, 16 legs, 18 g^legs, 19 conformance invalid, 20 validation invalid, 21 setups digest, 23 z,
    # 24 al, 25 fingerprint.
    fs = HeapBuf(27)
    hint_witness(fs[1:26], "ca_fsetups")
    ca_open(kb, cs, fs, 25, SU_KFACT0, SU_KFACT1)
    cw0, cw1 = ca_vaults(kb, fs)
    own[GEN ** 0] = 32
    own[GEN ** 1] = 0
    own[GEN ** 2] = 0
    for i in unroll(3, 26):
        own[GEN ** i] = fs[GEN ** i]
    own[GEN ** 26] = cw0
    own[GEN ** 27] = cw1
    for i in unroll(28, EC_CELLS):
        own[GEN ** i] = 0
    return


def ca_pair(cv, ncg, own):
    # The carry's facts (mark 19): F_claim's run and the exercise's run, each fact opened once, compared, and the
    # cells the carry reads stated as they are (vault_step::sofi_carry_program::pair_cells).
    kb = HeapBuf(SS_SW)
    for i in unroll(0, SS_SW):
        kb[GEN ** (SK_E0 + i)] = SS_E0[i]
    xc = hint_witness("ca_claim")
    xx = hint_witness("ca_exercise")
    cc = ca_child(cv, ncg, xc, 16)
    cx = ca_child(cv, ncg, xx, 20)
    # F_claim's 41 cells (sofi_claim_program::Resolved::fact_cells): 3 claim id, 5 q, 6 G, 8 DevID, 10 F's identity,
    # 12 realize root, 14 void root, 16 p, 17 g^(parent conditional), 18 parent digest, 20 E, 22 legs, 24 set,
    # 26 attempts, 28 set id, 30 first vault, 32 first parent root, 34 P's identity, 36 key (4), 40 AttA.
    fc = HeapBuf(43)
    hint_witness(fc[1:42], "ca_fclaim")
    ca_open(kb, cc, fc, 41, SC_KFACT0, SC_KFACT1)
    # The exercise's 39 cells (sofi_exercise_program::Resolved::fact_cells): 3 exercise id, 5 F's identity, 7 P's,
    # 9 E, 11 witness legs, 13 record legs, 15 record attempts, 17 record digests, 19 chains, 21 op digest, 23 first
    # attempt, 24 g^records, 25 g^witnesses, 26 T° genesis, 28 T° device, 30 T° position, 31 T° pre-root, 33 realize
    # root, 35 parent reference, 37 conditional claims, 39 closure setups' fingerprint.
    fx = HeapBuf(41)
    hint_witness(fx[1:40], "ca_fexercise")
    ca_open(kb, cx, fx, 39, EX_KFACT0, EX_KFACT1)
    # The exercise is the claim's: the same F and P, E, the witnesses P's legs, and with records the records P's legs
    # at F's attempts (`sofi_exercise_program::Resolved::binds`).
    for i in unroll(0, 2):
        assert fx[GEN ** (5 + i)] == fc[GEN ** (10 + i)]
        assert fx[GEN ** (7 + i)] == fc[GEN ** (34 + i)]
        assert fx[GEN ** (9 + i)] == fc[GEN ** (20 + i)]
        assert fx[GEN ** (11 + i)] == fc[GEN ** (22 + i)]
    if fx[GEN ** 24] != 1:
        for i in unroll(0, 2):
            assert fx[GEN ** (13 + i)] == fc[GEN ** (22 + i)]
            assert fx[GEN ** (15 + i)] == fc[GEN ** (26 + i)]
    # The closure's parent reference is P's (conformance item 1).
    pr0, pr1 = ca_parent_ref(kb, fc)
    assert fx[GEN ** 35] == pr0
    assert fx[GEN ** 36] == pr1
    # T° is P's trader at q (Core validation: CoreIdentityMismatch), its pre-root C_q's void root, the parent's root
    # (VoidRootIsNotThePreRoot), and the fold's root C_q's realize root.
    for i in unroll(0, 4):
        assert fx[GEN ** (26 + i)] == fc[GEN ** (6 + i)]
    assert fx[GEN ** 30] == fc[GEN ** 5]
    for i in unroll(0, 2):
        assert fx[GEN ** (31 + i)] == fc[GEN ** (14 + i)]
        assert fx[GEN ** (33 + i)] == fc[GEN ** (12 + i)]
    own[GEN ** 0] = 19
    own[GEN ** 1] = fc[GEN ** 5]
    own[GEN ** 2] = fc[GEN ** 3]
    own[GEN ** 3] = fc[GEN ** 4]
    for i in unroll(0, 10):
        own[GEN ** (4 + i)] = fc[GEN ** (6 + i)]
    for i in unroll(0, 2):
        own[GEN ** (14 + i)] = fc[GEN ** (18 + i)]
        own[GEN ** (16 + i)] = fc[GEN ** (20 + i)]
        own[GEN ** (18 + i)] = fc[GEN ** (22 + i)]
        own[GEN ** (20 + i)] = fc[GEN ** (26 + i)]
        own[GEN ** (26 + i)] = fx[GEN ** (3 + i)]
    for i in unroll(0, 4):
        own[GEN ** (22 + i)] = fc[GEN ** (36 + i)]
    own[GEN ** 28] = fc[GEN ** 16]
    own[GEN ** 29] = fx[GEN ** 39]
    own[GEN ** 30] = fc[GEN ** 17]
    for i in unroll(31, EC_CELLS):
        own[GEN ** i] = 0
    return


def ca_carry(cv, ncg, own):
    # The conditional carry (mark 18) from its two children: the carry's facts (mark 19) and the setups and the legs'
    # vaults (mark 32, the setups' fact's cells at their own indices, W at 26, 27).
    # The facts' cells: 1 q, 2 claim id, 4 G, 6 DevID, 8 F's identity, 10 realize root, 12 void root, 14 parent digest,
    # 16 E, 18 legs, 20 attempts, 22 key (4), 26 exercise id, 28 p, 29 the closure setups' fingerprint.
    kb = HeapBuf(SS_SW)
    for i in unroll(0, SS_SW):
        kb[GEN ** (SK_E0 + i)] = SS_E0[i]
    xp = hint_witness("ca_pair")
    xs = hint_witness("ca_vnode")
    assert ncg != 1
    assert log(xp) < log(ncg)
    cp = cv * xp ** VS_ALL * GEN ** EC_OFF
    assert cp[GEN ** 0] == 19
    assert log(xs) < log(ncg)
    fs = cv * xs ** VS_ALL * GEN ** EC_OFF
    assert fs[GEN ** 0] == 32
    # The setups are of P's trader, position, key and legs (`sofi_setups_program::Resolved::binds`).
    for i in unroll(0, 4):
        assert fs[GEN ** (5 + i)] == cp[GEN ** (4 + i)]
        assert fs[GEN ** (10 + i)] == cp[GEN ** (22 + i)]
    assert fs[GEN ** 9] == cp[GEN ** 28]
    assert fs[GEN ** 16] == cp[GEN ** 18]
    assert fs[GEN ** 17] == cp[GEN ** 19]
    # The closure setups' fingerprint (an S1 obligation): z and al F's identity's cells, the fetch's product the
    # exercise's.
    assert fs[GEN ** 23] == cp[GEN ** 8]
    assert fs[GEN ** 24] == cp[GEN ** 9]
    assert fs[GEN ** 25] == cp[GEN ** 29]
    # Realized or Void only: neither conformance nor the validation's setup checks Invalid.
    assert fs[GEN ** 19] == 0
    assert fs[GEN ** 20] == 0
    # The trader's parent, named by its fields: its history root (the one the setups' claims were read under) and its
    # authority fact, opened: the key it proves is F's, for this register on this network.
    hp = StackBuf(2)
    hint_witness(hp, "ca_history")
    assert hp[0] == fs[GEN ** 14]
    assert hp[1] == fs[GEN ** 15]
    fa = HeapBuf(30)
    hint_witness(fa[1:29], "ca_fauth")
    fa[1] = 0
    fa[GEN ** 29] = 0
    assert fa[GEN] == CA_KAUTH0
    assert fa[GEN ** 2] == CA_KAUTH1
    for i in unroll(0, 4):
        assert fa[GEN ** (5 + i)] == cp[GEN ** (4 + i)]
        assert fa[GEN ** (13 + i)] == cp[GEN ** (22 + i)]
    assert fa[GEN ** 11] == fs[GEN ** 3]
    assert fa[GEN ** 12] == fs[GEN ** 4]
    au0, au1 = ss_hash(kb, fa, GEN ** (16 * 28))
    # The root after: C_q's realize root or its void root, as the prover says; the ladder's facts that decide which
    # are owed.
    rl = hint_witness("ca_realized")
    assert rl * rl == rl
    r0 = cp[GEN ** 12] + rl * (cp[GEN ** 10] + cp[GEN ** 12])
    r1 = cp[GEN ** 13] + rl * (cp[GEN ** 11] + cp[GEN ** 13])
    ow = HeapBuf(13)
    ow[1] = 0
    ow[GEN] = CA_KOWED0
    ow[GEN ** 2] = CA_KOWED1
    ow[GEN ** 3] = rl
    for i in unroll(0, 2):
        ow[GEN ** (4 + i)] = cp[GEN ** (16 + i)]
        ow[GEN ** (6 + i)] = cp[GEN ** (26 + i)]
        ow[GEN ** (8 + i)] = cp[GEN ** (20 + i)]
        ow[GEN ** (10 + i)] = cp[GEN ** (18 + i)]
    ow[GEN ** 12] = 0
    ow0, ow1 = ss_hash(kb, ow, GEN ** (16 * 11))
    # The history: q's leaf (network, G, DevID, q, the claim's cell-entry id, the root after) into the empty leaf q of
    # the parent's history root.
    he = HeapBuf(11)
    he[GEN ** 0] = fs[GEN ** 3]
    he[GEN ** 1] = fs[GEN ** 4]
    for i in unroll(0, 4):
        he[GEN ** (2 + i)] = cp[GEN ** (4 + i)]
    he[GEN ** 6] = cp[GEN ** 1]
    he[GEN ** 7] = cp[GEN ** 2]
    he[GEN ** 8] = cp[GEN ** 3]
    he[GEN ** 9] = r0
    he[GEN ** 10] = r1
    h0, h1 = hx_fixed(he, hp[0], hp[1])
    own[GEN ** 0] = 18
    own[GEN ** 1] = cp[GEN ** 1]
    own[GEN ** 2] = fs[GEN ** 3]
    own[GEN ** 3] = fs[GEN ** 4]
    for i in unroll(0, 4):
        own[GEN ** (4 + i)] = cp[GEN ** (4 + i)]
    own[GEN ** 8] = cp[GEN ** 12]
    own[GEN ** 9] = cp[GEN ** 13]
    own[GEN ** 10] = r0
    own[GEN ** 11] = r1
    own[GEN ** 12] = cp[GEN ** 14]
    own[GEN ** 13] = cp[GEN ** 15]
    own[GEN ** 14] = 0
    own[GEN ** 15] = 0
    own[GEN ** 16] = cp[GEN ** 26]
    own[GEN ** 17] = cp[GEN ** 27]
    own[GEN ** 18] = fs[GEN ** 26]
    own[GEN ** 19] = fs[GEN ** 27]
    own[GEN ** 20] = hp[0]
    own[GEN ** 21] = hp[1]
    own[GEN ** 22] = cp[GEN ** 8]
    own[GEN ** 23] = cp[GEN ** 9]
    own[GEN ** 24] = au0
    own[GEN ** 25] = au1
    for i in unroll(26, 30):
        own[GEN ** i] = 0
    own[GEN ** 30] = cp[GEN ** 2]
    own[GEN ** 31] = cp[GEN ** 3]
    own[GEN ** 32] = ow0
    own[GEN ** 33] = ow1
    own[GEN ** 34] = h0
    own[GEN ** 35] = h1
    for i in unroll(36, EC_CELLS):
        own[GEN ** i] = 0
    return
