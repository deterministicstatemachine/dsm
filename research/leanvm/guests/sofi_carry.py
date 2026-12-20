# The SoFi conditional carry (mark 18, research build, design (b)), in two nodes of the third program that read no
# bytes of their own (a node verifying three children is past 2^24 committed words, two fit). The carry's facts
# (mark 19) takes two whole runs (started and ended) whose ends are facts: F_claim (mark 16, the 0x007A claim at
# K_root(G, DevID, q)) and the exercise at the first leg's attempt cell (mark 20); it opens each fact with its cells
# (hinted, hashed to the fact the child states), compares them and states the cells the carry reads.
# The carry (mark 18) takes that node and the end of the legs' creations chain (below), opens the setups' fact the
# chain took from the setups' whole run (mark 21) and P's legs, compares, and states the carry. Each fact is opened
# once. Together they compare what `vault_step::sofi_carry_program::check` compares.
#
# Nothing here verifies a proof of the second program: the trader's parent at p = q - 1 (DSM Amendment A14, one hop)
# is named by its fields, which acceptance compares with the parent carry it checks beside this one (root, history,
# claim reference, authority fact). The authority fact is opened here so that F's key is the device key it proves.
#
# The carry's cells (the second program's carry layout, so the second program's step extends either alike):
#   0 mark 18, 1 q, 2 network, 4 G, 6 DevID, 8 the root before (the parent's, C_q's void root), 10 the root after
#   (C_q's realize root or its void root, as the prover says), 12 P's parent reference digest (C_q's parent digest),
#   14 zero, 16 the exercise's cell-entry id, 18 W (the legs' vaults' creations, below), 20 the parent's
#   history root, 22 F's identity, 24 the authority fact, 26 and 27 the chain's link products (S1c, 1 and 1 without a
#   computed leg), 28 zero, 30 the claim's cell-entry id, 32 owed
#   (the ladder's facts, never zero: acceptance takes no carry owing anything), 34 the history root with q's leaf
#   written, 36 Dv (a signed escrow leg's verdict digest, sofi_ladder_program::verdict_digest: the leg's statement node
#   states it at 17-18, the ladder holds it to the signed terms it takes; zeros without a signed leg); 14 the ladder's anchor (sofi_ladder.py). The chain carries Dc, the computed leg's F_terms
#   digest: the consumer states it (cells 23-24), its binding takes it (36-37, no computed leg before), the statement
#   node at 32-33, the next values node at 36-37; the carry puts it in the anchor.
#
# Each leg's vault is bound to its creation (S1b, vault_creation_interface.md 2 and 2a) in the legs' creations chain,
# each node verifying one child (a node per leg was about 3% under 2^19 memory cells; Core's worst case is
# ROUTE_MAX_LEGS escrow legs): leg j's values node (mark 32, `ca_xnode`) opens the values digest X from the head's own
# fields, each in its own cells, hashed where X lays it, and checks the genesis state generation zero, active and
# pinned to the set the chain names (Core's genesis acceptance; the creation step does not check them), an escrow's
# class signed or computed (a computed leg owes its consumer, S1c); its child is the setups' whole run (the first leg:
# the setups' fact taken from it, the pinned set named) or the statement node of the leg before. Leg j's statement node
# (mark 33, `ca_tnode`) opens the creation step's statement T (the anchors of the owner's carry after it) over the
# values node's X, G, D and p and T's other fields, and is refused while a consumer is owed. The carry holds each leg's
# vault to X's, and states W = BLAKE3 of its key, the pinned set and each leg's T (zeros for an absent second leg):
# acceptance holds each T to the anchors of an owner carry it verifies and the set to the network's.
#
# A carry exists only for a position that resolves Realized or Void (Core's `effect_of`: Invalid installs nothing),
# so the setups' conformance and validation bits must both be clear.
# ======================================================================== sofi carry: constants
# The owed digest's key: H(DSM/economic-proof/sofi-carry/owed/v1 || 0); the authority fact's key.
CA_KOWED0 = CA_KOWED0_PLACEHOLDER
CA_KOWED1 = CA_KOWED1_PLACEHOLDER
CA_KAUTH0 = CA_KAUTH0_PLACEHOLDER
CA_KAUTH1 = CA_KAUTH1_PLACEHOLDER
CA_NET0 = CA_NET0_PLACEHOLDER
CA_NET1 = CA_NET1_PLACEHOLDER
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
# An escrow's class and schema as a cell: signed 00 63 00 01, computed 00 67 00 02.
CA_CL_SIGNED = 16802560
CA_CL_COMP = 33580800
# S1c, a computed escrow leg's consumer: K_start's tag (DSM/escrow/computed-start/v1, its zero byte) zero-padded to two
# cells; the first cell of each wildstate-duel label (a-wins, b-wins, void) zero-padded, as F_terms holds a query.
CA_KST0 = CA_KST0_PLACEHOLDER
CA_KST1 = CA_KST1_PLACEHOLDER
CA_LAW = CA_LAW_PLACEHOLDER
CA_LBW = CA_LBW_PLACEHOLDER
CA_LVD = CA_LVD_PLACEHOLDER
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


def ca_xnode(cv, ncg, own):
    # A leg's vault's values (mark 32): X opened from the head's own fields (cells of xb: 1-2 the tag, 3-4 G, 5-6 D,
    # 7 p, 8-9 v, 10-11 R_0, 12 a, 13 b, 14-17 the funded commits, 18 the state's envelope, 19-24 the three slots,
    # 25-26 the storage set, 27 generation, 28 status, 29 an escrow's class, 30-31 its Y, 32-33 the leaf value, 34-35
    # the state leaf value); the genesis state generation zero, active, pinned to the set the chain names. Its child is
    # the setups' whole run (the chain's first: the setups' fact taken from it, the pinned set named) or the statement
    # node of the leg before (one leg done). States the chain (cells 2-3 the setups' fact, 4 g^(legs done), 5-6 the
    # pinned set, 7-10 the legs' vaults, 11-14 the done legs' T, 28-29 z and al, F's identity's cells as the first leg's
    # prover says and the carry checks, 30-31 the link products of the computed legs done, S1c) and this leg's pending
    # values: 15 whether a computed escrow's consumer is owed, 16-17 X, 18-22 X's G, D and p (T's), 23 the escrow's
    # class, 24-25 its Y, 26-27 its terms address (the market slot; the read holds all three slots to it), 32-35 the
    # other two slots.
    kb = HeapBuf(SS_SW)
    for i in unroll(0, SS_SW):
        kb[GEN ** (SK_E0 + i)] = SS_E0[i]
    xc = hint_witness("ca_xprev")
    assert ncg != 1
    assert log(xc) < log(ncg)
    c = cv * xc ** VS_ALL * GEN ** EC_OFF
    km = hint_witness("ca_vk")
    assert km * km == km
    xb = HeapBuf(37)
    xb[1] = 0
    hint_witness(xb[3:18], "ca_vx")
    xb[GEN ** 18] = CA_ENV_STATE
    hint_witness(xb[19:36], "ca_vy")
    xb[GEN ** 36] = 0
    # Core's genesis acceptance (`creation_accepted`): generation zero, active, the pinned set.
    assert xb[GEN ** 27] == 0
    assert xb[GEN ** 28] == CA_ACTIVE
    pv = StackBuf(2)
    own[GEN ** 0] = 32
    own[GEN ** 1] = 0
    if c[GEN ** 0] == 21:
        assert c[GEN ** 6] == 1
        assert c[GEN ** 7] == 1
        hint_witness(pv, "ca_pin")
        own[GEN ** 2] = c[GEN ** 4]
        own[GEN ** 3] = c[GEN ** 5]
        own[GEN ** 4] = 1
        own[GEN ** 7] = xb[GEN ** 8]
        own[GEN ** 8] = xb[GEN ** 9]
        own[GEN ** 9] = 0
        own[GEN ** 10] = 0
        for i in unroll(11, 15):
            own[GEN ** i] = 0
        za = StackBuf(2)
        hint_witness(za, "ca_zal")
        own[GEN ** 28] = za[0]
        own[GEN ** 29] = za[1]
        own[GEN ** 30] = 1
        own[GEN ** 31] = 1
        own[GEN ** 36] = 0
        own[GEN ** 37] = 0
    else:
        assert c[GEN ** 0] == 33
        assert c[GEN ** 4] == GEN
        pv[0] = c[GEN ** 5]
        pv[1] = c[GEN ** 6]
        for i in unroll(2, 5):
            own[GEN ** i] = c[GEN ** i]
        own[GEN ** 7] = c[GEN ** 7]
        own[GEN ** 8] = c[GEN ** 8]
        own[GEN ** 9] = xb[GEN ** 8]
        own[GEN ** 10] = xb[GEN ** 9]
        own[GEN ** 11] = c[GEN ** 11]
        own[GEN ** 12] = c[GEN ** 12]
        own[GEN ** 13] = 0
        own[GEN ** 14] = 0
        for i in unroll(28, 32):
            own[GEN ** i] = c[GEN ** i]
        own[GEN ** 36] = c[GEN ** 32]
        own[GEN ** 37] = c[GEN ** 33]
    assert xb[GEN ** 25] == pv[0]
    assert xb[GEN ** 26] == pv[1]
    own[GEN ** 5] = pv[0]
    own[GEN ** 6] = pv[1]
    # An escrow's class: signed (00 63 00 01) or computed (00 67 00 02, whose consumer is owed); a market vault's none.
    cb = hint_witness("ca_vcomp")
    assert cb * cb == cb
    st = kb * GEN ** SK_E0
    xd = StackBuf(2)
    if km == 1:
        assert cb == 0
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
        assert xb[GEN ** 29] == CA_CL_SIGNED + cb * (CA_CL_COMP + CA_CL_SIGNED)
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
    own[GEN ** 15] = cb
    own[GEN ** 16] = xd[0]
    own[GEN ** 17] = xd[1]
    for i in unroll(0, 5):
        own[GEN ** (18 + i)] = xb[GEN ** (3 + i)]
    own[GEN ** 23] = xb[GEN ** 29]
    own[GEN ** 24] = xb[GEN ** 30]
    own[GEN ** 25] = xb[GEN ** 31]
    own[GEN ** 26] = xb[GEN ** 19]
    own[GEN ** 27] = xb[GEN ** 20]
    for i in unroll(0, 4):
        own[GEN ** (32 + i)] = xb[GEN ** (21 + i)]
    return


def ca_tnode(cv, ncg, own):
    # A leg's creation statement (mark 33): T (econ_sofi_program::sofi_statement: its tag, G, D, the position,
    # root_prev, root, manifest, od, X, C, signed, successor_addr, authority_position, authority_addr, witness_addr)
    # from the values node of the same leg (no computed escrow's consumer owed) and T's ten other fields; the leg done.
    kb = HeapBuf(SS_SW)
    for i in unroll(0, SS_SW):
        kb[GEN ** (SK_E0 + i)] = SS_E0[i]
    xc = hint_witness("ca_tprev")
    assert ncg != 1
    assert log(xc) < log(ncg)
    c = cv * xc ** VS_ALL * GEN ** EC_OFF
    assert (c[GEN ** 0] + 32) * (c[GEN ** 0] + 34) == 0
    assert c[GEN ** 15] == 0
    gb = HeapBuf(9)
    for i in unroll(0, 3):
        gb[GEN ** i] = 0
    for i in unroll(0, 5):
        gb[GEN ** (3 + i)] = c[GEN ** (18 + i)]
    gb[GEN ** 8] = 0
    tb = HeapBuf(26)
    tb[1] = 0
    tb[GEN] = CA_TS0
    tb[GEN ** 2] = CA_TS1
    hint_witness(tb[3:23], "ca_vt")
    tb[GEN ** 23] = c[GEN ** 16]
    tb[GEN ** 24] = c[GEN ** 17]
    tb[GEN ** 25] = 0
    st = kb * GEN ** SK_E0
    t1 = ss_run(st, tb, GEN ** 16, GEN ** 31)
    t2 = ss_run(t1, gb, GEN ** 48, GEN ** 32)
    t3 = ss_run(t2, gb, GEN ** 80, GEN ** 32)
    t4 = ss_run(t3, gb, GEN ** 112, GEN ** 8)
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
    # Dv, a signed escrow leg's verdict digest (the ladder holds it to the signed terms it takes): the prover's for a
    # signed leg (class 00 63 00 01), zeros for any other.
    dv = StackBuf(2)
    hint_witness(dv, "ca_tdv")
    assert (c[GEN ** 23] + CA_CL_SIGNED) * dv[0] == 0
    assert (c[GEN ** 23] + CA_CL_SIGNED) * dv[1] == 0
    own[GEN ** 0] = 33
    own[GEN ** 1] = 0
    own[GEN ** 2] = c[GEN ** 2]
    own[GEN ** 3] = c[GEN ** 3]
    own[GEN ** 4] = c[GEN ** 4] * GEN
    for i in unroll(5, 11):
        own[GEN ** i] = c[GEN ** i]
    if c[GEN ** 4] == 1:
        own[GEN ** 11] = dt[0]
        own[GEN ** 12] = dt[1]
        own[GEN ** 13] = 0
        own[GEN ** 14] = 0
    else:
        assert c[GEN ** 4] == GEN
        own[GEN ** 11] = c[GEN ** 11]
        own[GEN ** 12] = c[GEN ** 12]
        own[GEN ** 13] = dt[0]
        own[GEN ** 14] = dt[1]
    for i in unroll(15, 17):
        own[GEN ** i] = 0
    own[GEN ** 17] = dv[0]
    own[GEN ** 18] = dv[1]
    for i in unroll(19, 28):
        own[GEN ** i] = 0
    for i in unroll(28, 32):
        own[GEN ** i] = c[GEN ** i]
    own[GEN ** 32] = c[GEN ** 36]
    own[GEN ** 33] = c[GEN ** 37]
    for i in unroll(34, EC_CELLS):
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
    # F_claim's 43 cells (sofi_claim_program::Resolved::fact_cells): 3 claim id, 5 q, 6 G, 8 DevID, 10 F's identity,
    # 12 realize root, 14 void root, 16 p, 17 g^(parent conditional), 18 parent digest, 20 E, 22 legs, 24 set,
    # 26 attempts, 28 set id, 30 first vault, 32 first parent root, 34 P's identity, 36 key (4), 40 AttA, 42 F's
    # envelope's cell-entry id (the ladder's, not the carry's).
    fc = HeapBuf(45)
    hint_witness(fc[1:44], "ca_fclaim")
    ca_open(kb, cc, fc, 43, SC_KFACT0, SC_KFACT1)
    # The exercise's 47 cells (sofi_exercise_program::Resolved::fact_cells): 3 exercise id, 5 F's identity, 7 P's,
    # 9 E, 11 witness legs, 13 record legs, 15 record attempts, 17 record digests, 19 chains, 21 op digest, 23 first
    # attempt, 24 g^records, 25 g^witnesses, 26 T° genesis, 28 T° device, 30 T° position, 31 T° pre-root, 33 realize
    # root, 35 parent reference, 37 conditional claims, 39 closure setups' fingerprint, 40 DLV folds, 42 balances,
    # 44 FP_op, 45 cores' products, 47 parent bit.
    fx = HeapBuf(49)
    hint_witness(fx[1:48], "ca_fexercise")
    ca_open(kb, cx, fx, 47, EX_KFACT0, EX_KFACT1)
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
    # For the ladder (S1): F_val's FP_op less P's legs' elements (tag 2, which the ladder multiplies in from the legs'
    # items the carry states), (z + E1) FP_op(exercise) (z + 11 + al), E1 = horner(al, [1, G, D, p, the void root, P's
    # storage set, the realize root, g^legs]) from the claim and the exercise; the parent bit's element is a member's
    # the exercise's bit (its 47th cell), so F_val's member is the exercise's: F_val with a clear bit is Invalid
    # (ParentReferenceNotInClosure), and no Valid F_val's FP_op matches a clear bit. Then the exercise's DLV folds,
    # balances and cores' products, which the ladder opens.
    z = fc[GEN ** 10]
    al = fc[GEN ** 11]
    eb = HeapBuf(14)
    eb[1] = 1
    for i in unroll(0, 4):
        eb[GEN ** (1 + i)] = fc[GEN ** (6 + i)]
    eb[GEN ** 5] = fc[GEN ** 16]
    for i in unroll(0, 2):
        eb[GEN ** (6 + i)] = fc[GEN ** (14 + i)]
        eb[GEN ** (8 + i)] = fc[GEN ** (28 + i)]
        eb[GEN ** (10 + i)] = fc[GEN ** (12 + i)]
    eb[GEN ** 12] = fx[GEN ** 25]
    ac = StackBuf(13)
    ac[0] = eb[GEN ** 12]
    for i in unroll(0, 12):
        ac[i + 1] = eb[GEN ** (11 - i)] + al * ac[i]
    own[GEN ** 31] = (z + ac[12]) * fx[GEN ** 44] * (z + 11 + al * fx[GEN ** 47])
    for i in unroll(0, 2):
        own[GEN ** (32 + i)] = fx[GEN ** (40 + i)]
        own[GEN ** (34 + i)] = fx[GEN ** (42 + i)]
        own[GEN ** (36 + i)] = fx[GEN ** (45 + i)]
    return


def ca_carry(cv, ncg, own):
    # The conditional carry (mark 18) from its two children: the carry's facts (mark 19) and the end of the legs'
    # creations chain (mark 33: the setups' fact, every leg done, the legs' vaults, the pinned set, each leg's T).
    # The facts' cells: 1 q, 2 claim id, 4 G, 6 DevID, 8 F's identity, 10 realize root, 12 void root, 14 parent digest,
    # 16 E, 18 legs, 20 attempts, 22 key (4), 26 exercise id, 28 p, 29 the closure setups' fingerprint.
    kb = HeapBuf(SS_SW)
    an = HeapBuf(28)
    for i in unroll(0, SS_SW):
        kb[GEN ** (SK_E0 + i)] = SS_E0[i]
    xp = hint_witness("ca_pair")
    xs = hint_witness("ca_chain")
    assert ncg != 1
    assert log(xp) < log(ncg)
    cp = cv * xp ** VS_ALL * GEN ** EC_OFF
    assert cp[GEN ** 0] == 19
    assert log(xs) < log(ncg)
    ch = cv * xs ** VS_ALL * GEN ** EC_OFF
    assert ch[GEN ** 0] == 33
    # The chain's link products (S1c) are over F's identity's cells as z and al, as piece 4's fingerprints are.
    assert ch[GEN ** 28] == cp[GEN ** 8]
    assert ch[GEN ** 29] == cp[GEN ** 9]
    # The setups' fact the chain took from the setups' whole run, opened (sofi_setups_program::Resolved::fact_cells):
    # 3 network, 5 G, 7 DevID, 9 position, 10 key (4), 14 history, 16 legs, 18 g^legs, 19 conformance invalid,
    # 20 validation invalid, 21 setups digest, 23 z, 24 al, 25 fingerprint.
    fs = HeapBuf(27)
    hint_witness(fs[1:26], "ca_fsetups")
    fs[1] = 0
    fs[GEN ** 26] = 0
    assert fs[GEN] == SU_KFACT0
    assert fs[GEN ** 2] == SU_KFACT1
    sd0, sd1 = ss_hash(kb, fs, GEN ** (16 * 25))
    assert sd0 == ch[GEN ** 2]
    assert sd1 == ch[GEN ** 3]
    # P's legs (one or two, the setups' count), their items opened to the setups' legs digest; the chain did every
    # leg, each leg's vault the one its creation's X names; W.
    lb = HeapBuf(14)
    lb[1] = 0
    hint_witness(lb[1:13], "ca_legs")
    lb[GEN ** 13] = 0
    assert ch[GEN ** 4] == fs[GEN ** 18]
    assert lb[GEN] == ch[GEN ** 7]
    assert lb[GEN ** 2] == ch[GEN ** 8]
    if fs[GEN ** 18] == GEN:
        la, lb1 = ss_hash(kb, lb, GEN ** (16 * 6))
        assert la == fs[GEN ** 16]
        assert lb1 == fs[GEN ** 17]
    else:
        assert fs[GEN ** 18] == GEN ** 2
        lc, ld = ss_hash(kb, lb, GEN ** (16 * 12))
        assert lc == fs[GEN ** 16]
        assert ld == fs[GEN ** 17]
        assert lb[GEN ** 7] == ch[GEN ** 9]
        assert lb[GEN ** 8] == ch[GEN ** 10]
    wb = HeapBuf(10)
    wb[1] = 0
    wb[GEN] = CA_KCRE0
    wb[GEN ** 2] = CA_KCRE1
    for i in unroll(0, 2):
        wb[GEN ** (3 + i)] = ch[GEN ** (5 + i)]
    for i in unroll(0, 4):
        wb[GEN ** (5 + i)] = ch[GEN ** (11 + i)]
    wb[GEN ** 9] = 0
    cw0, cw1 = ss_hash(kb, wb, GEN ** (16 * 8))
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
    # The setups' network (the register's history's, its claims' set) is the chain's pinned set, the set every leg's
    # vault state is pinned to: Core's claim binds the canonical set of the committed network (economic/claim.rs
    # `root_register_storage_set_id` 177, 234; economic/peer_lineage.rs 1244), the position's cells are under the
    # register's pinned set (sofi/registration.rs `PositionCells::new`, `committed_set_id` 109-132), and a leg's vault
    # state is pinned to P's set (sofi/validation.rs 2534, 2678, 2804).
    assert fs[GEN ** 3] == ch[GEN ** 5]
    assert fs[GEN ** 4] == ch[GEN ** 6]
    # The trader's parent, named by its fields: its history root (the one the setups' claims were read under) and its
    # authority fact, opened: the key it proves is F's, for this register, on the network the build is for, named by
    # its name's digest (Core's authority evidence names the network by name, `AuthorityFacts::network_id`; the
    # register's history names it by its pinned set, the setups' network).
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
    assert fa[GEN ** 11] == CA_NET0
    assert fa[GEN ** 12] == CA_NET1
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
    # The ladder's anchor (sofi_ladder.py): its key, P*, g^legs, P's legs' items, the DLV folds, balances, cores'
    # products, Dc (the chain's) and F's attempts.
    an[1] = 0
    an[GEN] = LD_KANC0
    an[GEN ** 2] = LD_KANC1
    an[GEN ** 3] = cp[GEN ** 31]
    an[GEN ** 4] = fs[GEN ** 18]
    for i in unroll(0, 12):
        an[GEN ** (5 + i)] = lb[GEN ** (1 + i)]
    for i in unroll(0, 6):
        an[GEN ** (17 + i)] = cp[GEN ** (32 + i)]
    an[GEN ** 23] = ch[GEN ** 32]
    an[GEN ** 24] = ch[GEN ** 33]
    an[GEN ** 25] = cp[GEN ** 20]
    an[GEN ** 26] = cp[GEN ** 21]
    an[GEN ** 27] = 0
    n0, n1 = ss_hash(kb, an, GEN ** (16 * 26))
    own[GEN ** 14] = n0
    own[GEN ** 15] = n1
    own[GEN ** 16] = cp[GEN ** 26]
    own[GEN ** 17] = cp[GEN ** 27]
    own[GEN ** 18] = cw0
    own[GEN ** 19] = cw1
    own[GEN ** 20] = hp[0]
    own[GEN ** 21] = hp[1]
    own[GEN ** 22] = cp[GEN ** 8]
    own[GEN ** 23] = cp[GEN ** 9]
    own[GEN ** 24] = au0
    own[GEN ** 25] = au1
    own[GEN ** 26] = ch[GEN ** 30]
    own[GEN ** 27] = ch[GEN ** 31]
    own[GEN ** 28] = 0
    own[GEN ** 29] = 0
    own[GEN ** 30] = cp[GEN ** 2]
    own[GEN ** 31] = cp[GEN ** 3]
    own[GEN ** 32] = ow0
    own[GEN ** 33] = ow1
    own[GEN ** 34] = h0
    own[GEN ** 35] = h1
    # Dv, the chain's end's (a signed leg's verdict digest, zeros without one).
    own[GEN ** 36] = ch[GEN ** 17]
    own[GEN ** 37] = ch[GEN ** 18]
    return


# ======================================================================== S1c: a computed escrow leg's consumer
# A computed escrow leg (its values node owing its consumer, cell 15) is done only through three nodes reading no bytes
# of their own, each child a whole run or a node of this program:
# - the duel pair (mark 35, `ca_dpair`): the start cell's F_duel (mark 24) and, after a Start, the match cell's. Core's
#   `standing_for`: a Withdraw (kind 3) settles `void`; a Start (kind 2) lets the match cell decide, its fact (kind 0
#   a transcript, 1 an equivocation proof) naming the same K_match, its winner `a-wins` or `b-wins`; a match-cell fact
#   counts for nothing without a Start, so the first child is always a start-cell fact. K_start =
#   H(computed-start || K_match) is computed, never read. States K_match, K_start, both cell-entry ids (the match's
#   zeros after a Withdraw) and the label as F_terms holds a query (four cells, g^len).
# - the consumer (mark 36, `ca_cons`): the duel pair and the terms' whole run (mark 26) whose F_terms decodes as
#   computed terms (kind g^2), its K_match the pair's, the branch of its query found (the query is the release's
#   outcome, held there by the ladder's head; it need not be the pair's label, which the ladder compares with it).
#   States the terms' address, the token, the pair's cells and the branch's recipient.
# - the binding (mark 34, `ca_bind`): the leg's values node (cell 15 set, the class computed) and the consumer, the
#   terms' address the genesis state's three slots. States the values node's cells with cell 15 cleared, so the leg's
#   statement node takes it, and multiplies the chain's link products (cells 30, 31 over z, al at 28, 29) by
#   (z + piece 4's terms element of the leg's vault, Ev tag 17) and (z + the outcome element, tag 64: the vault, the
#   label, K_start and both entry ids), for the ladder to hold to F_val's FP_ev and to the release's outcome and the
#   cells' readings.


def ca_horner(al, e, n: Const):
    # e's cells 0 .. n - 1 as x0 + al x1 + .. + al^(n - 1) x(n - 1) (piece 4's `horner`).
    acc = 0
    for i in unroll(0, n):
        acc = acc * al + e[GEN ** (n - 1 - i)]
    return acc


def ca_dpair(cv, ncg, own):
    kb = HeapBuf(SS_SW)
    for i in unroll(0, SS_SW):
        kb[GEN ** (SK_E0 + i)] = SS_E0[i]
    wd = hint_witness("ca_dwd")
    assert wd * wd == wd
    xs = hint_witness("ca_dstart")
    cs = ca_child(cv, ncg, xs, 24)
    # F_duel's 8 cells (sofi_duel_program::Resolved::fact_cells): 1 key, 3 cell-entry id, 5 K_match, 7 kind, 8 side.
    fs = HeapBuf(10)
    hint_witness(fs[1:9], "ca_fds")
    ca_open(kb, cs, fs, 8, DQ_KFACT0, DQ_KFACT1)
    fm = HeapBuf(10)
    lb = StackBuf(4)
    if wd == 1:
        assert fs[GEN ** 7] == 3
        lb[0] = CA_LVD
        lb[1] = GEN ** 4
        lb[2] = 0
        lb[3] = 0
    else:
        assert fs[GEN ** 7] == 2
        xm = hint_witness("ca_dmatch")
        cm = ca_child(cv, ncg, xm, 24)
        hint_witness(fm[1:9], "ca_fdm")
        ca_open(kb, cm, fm, 8, DQ_KFACT0, DQ_KFACT1)
        assert fm[GEN ** 5] == fs[GEN ** 5]
        assert fm[GEN ** 6] == fs[GEN ** 6]
        mk = fm[GEN ** 7]
        assert mk * mk == mk
        sd = fm[GEN ** 8]
        assert sd * sd == sd
        lb[0] = CA_LAW + sd * (CA_LBW + CA_LAW)
        lb[1] = GEN ** 6
        lb[2] = fm[GEN ** 3]
        lb[3] = fm[GEN ** 4]
    # K_start = H(computed-start/v1 || K_match).
    kt = HeapBuf(6)
    kt[1] = 0
    kt[GEN] = CA_KST0
    kt[GEN ** 2] = CA_KST1
    kt[GEN ** 3] = fs[GEN ** 5]
    kt[GEN ** 4] = fs[GEN ** 6]
    kt[GEN ** 5] = 0
    st = kb * GEN ** SK_E0
    k1 = ss_run(st, kt, GEN ** 16, GEN ** 29)
    k2 = ss_run(k1, kt, GEN ** 48, GEN ** 32)
    ks = ss_final(k2)
    own[GEN ** 0] = 35
    own[GEN ** 1] = 0
    own[GEN ** 2] = fs[GEN ** 5]
    own[GEN ** 3] = fs[GEN ** 6]
    own[GEN ** 4] = ks[0]
    own[GEN ** 5] = ks[1]
    own[GEN ** 6] = fs[GEN ** 3]
    own[GEN ** 7] = fs[GEN ** 4]
    own[GEN ** 8] = lb[2]
    own[GEN ** 9] = lb[3]
    own[GEN ** 10] = lb[0]
    for i in unroll(11, 14):
        own[GEN ** i] = 0
    own[GEN ** 14] = lb[1]
    for i in unroll(15, EC_CELLS):
        own[GEN ** i] = 0
    return


def ca_cons(cv, ncg, own):
    kb = HeapBuf(SS_SW)
    for i in unroll(0, SS_SW):
        kb[GEN ** (SK_E0 + i)] = SS_E0[i]
    xd = hint_witness("ca_cpair")
    assert ncg != 1
    assert log(xd) < log(ncg)
    cd = cv * xd ** VS_ALL * GEN ** EC_OFF
    assert cd[GEN ** 0] == 35
    xt = hint_witness("ca_cterms")
    ct = ca_child(cv, ncg, xt, 26)
    # F_terms's 20 cells (sofi_terms_program::Resolved::fact_cells): 1 key, 3 address, 5 decodes, 6 g^(decodes +
    # computed), 7 token, 9 K_verdict (K_match for computed terms), 11 the query (four cells), 15 g^|query|, 16 found,
    # 17 the recipient's G, 19 its DevID.
    ft = HeapBuf(22)
    hint_witness(ft[1:21], "ca_fterms")
    ca_open(kb, ct, ft, 20, TE_KFACT0, TE_KFACT1)
    assert ft[GEN ** 5] == 1
    assert ft[GEN ** 6] == GEN ** 2
    assert ft[GEN ** 9] == cd[GEN ** 2]
    assert ft[GEN ** 10] == cd[GEN ** 3]
    # The terms are queried at the release's outcome, which need not be the duel's label: Core reads a release on
    # another outcome than the label as lost (`ComputedCellRead::standing_for`, rung 5). The consumer states both, the
    # label (cells 14-18) and the terms (Dc); the ladder's head decides the branch from them.
    assert ft[GEN ** 16] == 1
    own[GEN ** 0] = 36
    own[GEN ** 1] = 0
    own[GEN ** 2] = ft[GEN ** 3]
    own[GEN ** 3] = ft[GEN ** 4]
    own[GEN ** 4] = ft[GEN ** 7]
    own[GEN ** 5] = ft[GEN ** 8]
    for i in unroll(0, 8):
        own[GEN ** (6 + i)] = cd[GEN ** (2 + i)]
    for i in unroll(0, 5):
        own[GEN ** (14 + i)] = cd[GEN ** (10 + i)]
    for i in unroll(0, 4):
        own[GEN ** (19 + i)] = ft[GEN ** (17 + i)]
    # F_terms's digest, which the binding carries as Dc for the ladder.
    own[GEN ** 23] = ct[GEN ** 4]
    own[GEN ** 24] = ct[GEN ** 5]
    for i in unroll(25, EC_CELLS):
        own[GEN ** i] = 0
    return


def ca_bind(cv, ncg, own):
    xv = hint_witness("ca_bvalues")
    assert ncg != 1
    assert log(xv) < log(ncg)
    c = cv * xv ** VS_ALL * GEN ** EC_OFF
    assert c[GEN ** 0] == 32
    assert c[GEN ** 15] == 1
    assert c[GEN ** 23] == CA_CL_COMP
    xk = hint_witness("ca_bcons")
    assert log(xk) < log(ncg)
    k = cv * xk ** VS_ALL * GEN ** EC_OFF
    assert k[GEN ** 0] == 36
    # The terms' address is the genesis state's three slots.
    for i in unroll(0, 2):
        assert k[GEN ** (2 + i)] == c[GEN ** (26 + i)]
        assert k[GEN ** (2 + i)] == c[GEN ** (32 + i)]
        assert k[GEN ** (2 + i)] == c[GEN ** (34 + i)]
    vv = StackBuf(2)
    if c[GEN ** 4] == 1:
        vv[0] = c[GEN ** 7]
        vv[1] = c[GEN ** 8]
    else:
        assert c[GEN ** 4] == GEN
        vv[0] = c[GEN ** 9]
        vv[1] = c[GEN ** 10]
    z = c[GEN ** 28]
    al = c[GEN ** 29]
    # Piece 4's terms element (Ev tag 17): the vault, g^1 (escrow), the token, the cell (K_match), 0, found, the
    # recipient's G and DevID.
    e = HeapBuf(15)
    e[1] = 17
    e[GEN] = vv[0]
    e[GEN ** 2] = vv[1]
    e[GEN ** 3] = GEN
    e[GEN ** 4] = k[GEN ** 4]
    e[GEN ** 5] = k[GEN ** 5]
    e[GEN ** 6] = k[GEN ** 6]
    e[GEN ** 7] = k[GEN ** 7]
    e[GEN ** 8] = 0
    e[GEN ** 9] = 1
    for i in unroll(0, 4):
        e[GEN ** (10 + i)] = k[GEN ** (19 + i)]
    h1 = ca_horner(al, e, 14)
    # The outcome element (tag 64): the vault, the label (four cells, g^len), K_start, both cell-entry ids.
    o = HeapBuf(15)
    o[1] = 64
    o[GEN] = vv[0]
    o[GEN ** 2] = vv[1]
    for i in unroll(0, 5):
        o[GEN ** (3 + i)] = k[GEN ** (14 + i)]
    for i in unroll(0, 6):
        o[GEN ** (8 + i)] = k[GEN ** (8 + i)]
    h2 = ca_horner(al, o, 14)
    own[GEN ** 0] = 34
    own[GEN ** 1] = 0
    for i in unroll(2, 15):
        own[GEN ** i] = c[GEN ** i]
    own[GEN ** 15] = 0
    for i in unroll(16, 30):
        own[GEN ** i] = c[GEN ** i]
    own[GEN ** 30] = c[GEN ** 30] * (z + h1)
    own[GEN ** 31] = c[GEN ** 31] * (z + h2)
    for i in unroll(32, 36):
        own[GEN ** i] = c[GEN ** i]
    # Dc: this leg's F_terms digest, no computed leg before it.
    assert c[GEN ** 36] == 0
    assert c[GEN ** 37] == 0
    own[GEN ** 36] = k[GEN ** 23]
    own[GEN ** 37] = k[GEN ** 24]
    return
