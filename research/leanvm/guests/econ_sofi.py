# Research build: a SoFi setup, a market vault's creation and an escrow vault's creation (DSM Core's SofiSetup,
# SofiVaultCreate, EscrowVaultCreate), as one leanVM step program over the BLAKE3 instruction. The Rust reference it
# must agree with is crates/vault_step/src/econ.rs (`sofi_step_unsigned`), held to the steps Core made and judged
# (research/reserve_vectors/vectors/sofi_range.bin).
#
# It is compiled into the economic node program after the creation program (guests/econ_create.py), whose functions
# it calls, and the stream functions (guests/succ_seg.py: ss_run, ss_final, ss_takel); the node fills the window
# tables before it runs (crates/aggregation/src/guest.rs).
#
# The operation's head (its bytes from its tag through its fixed-layout fields) is laid out here again from the
# values this program checks and from constants, and its digest H = H(DSM/research/sofi-operation-head/v1 ‖ 0 ‖ head)
# is named in the statement: the successor evidence's own proof states the same H of the evidence's bytes
# (facts::sofi_successor), so every byte of the head is the operation's. What the head's values must satisfy is then
# proven here by construction or by check:
# - the envelopes and lengths are constants; the owner (the preimage's and the state's) is the register; the
#   creation position (the preimage's and the state's) is the position the step lands at; a setup's position is the
#   one it advances from and its R_T^setup the root its own transition produces;
# - a creation's vault is H(DSM/sofi/vault-id/v1 ‖ 0 ‖ G ‖ D ‖ p), its genesis root the one-leaf tree of its state; the
#   status is 1 or 2; the reserves are the funded amounts (an escrow's b zero, a not); a market vault's policy is
#   the canonical constant-product object of its funded pair, at the address the state's market slot names, its pair
#   strictly ordered and both amounts non-zero;
# - the write set is Core's: each funded balance down by exactly its amount (its leaf removed exactly when it reaches
#   zero), the record (a setup's relationship leaf, a creation's record) inserted from absent, exactly these
#   mutations, in Core's strictly ascending key order, each pre-state in the root standing before it, the last
#   post-root the root after; no credit source;
# - the manifest's address, the operation id, the digest the device's key signs for its successor.
# What the evidence holds beyond the head (a vault's funding policies, each transferable, their count; an escrow's
# terms, strictly decoded, their address the state's three slots) the successor read proves. Not checked, as Core's
# peer check does not: a setup's claim reference and key, a creation's generation, storage set and the operation's
# own signature.

SF_TAG_STATEMENT = SF_TAG_STATEMENT_PLACEHOLDER
SF_TAG_HEAD = SF_TAG_HEAD_PLACEHOLDER
SF_TAG_SETUP_ID = SF_TAG_SETUP_ID_PLACEHOLDER
SF_TAG_REL_GENESIS = SF_TAG_REL_GENESIS_PLACEHOLDER
SF_TAG_REL_KEY = SF_TAG_REL_KEY_PLACEHOLDER
SF_TAG_VAULT_ID = SF_TAG_VAULT_ID_PLACEHOLDER
SF_TAG_STATE_KEY = SF_TAG_STATE_KEY_PLACEHOLDER
SF_TAG_STATE_LEAF = SF_TAG_STATE_LEAF_PLACEHOLDER
SF_TAG_CREATION_KEY = SF_TAG_CREATION_KEY_PLACEHOLDER
SF_NS_MARKET = SF_NS_MARKET_PLACEHOLDER
SF_TAG_OBJECT = SF_TAG_OBJECT_PLACEHOLDER
# The head's fixed bytes: a creation's first 9 after its tag byte (the preimage's length and envelope), the state's
# envelope, the record's length and envelope; a market vault's bytes 399..411 (the policy's length, envelope, family
# and version) and the funded commits' lengths; a setup's first 9 after its tag and its key's algorithm and length.
SF_CR_HEAD = [50, 1, 0, 0, 0, 90, 0, 1]
SF_ENV_STATE = [0, 75, 0, 1]
SF_CR_REC = [84, 0, 0, 0, 0, 91, 0, 1]
SF_MK_HEAD = [72, 0, 0, 0, 0, 7, 0, 1, 0, 1, 0, 1]
SF_LEN32 = [32, 0, 0, 0]
SF_SU_HEAD = [242, 0, 0, 0, 0, 54, 0, 1]
SF_SU_KEY = [0, 2, 0, 0, 0, 64]
SF_ENV_REL = [0, 77, 0, 1]
SF_ENV_CREATION = [0, 91, 0, 1]
# The head's bytes in its digest's message start after the tag and the zero byte.
SF_H0 = 36

# ---- body ----


def sf_tag(m, at: Const, t: Const):
    # A tag (one of the program's tag lists, by number) and the zero byte at byte `at`.
    if const(t == 0):
        for i in unroll(0, len(SF_TAG_HEAD)):
            es_nib(m, at + i, const(SF_TAG_HEAD[i]))
        es_nib(m, at + len(SF_TAG_HEAD), 0)
    if const(t == 1):
        for i in unroll(0, len(SF_TAG_SETUP_ID)):
            es_nib(m, at + i, const(SF_TAG_SETUP_ID[i]))
        es_nib(m, at + len(SF_TAG_SETUP_ID), 0)
    if const(t == 2):
        for i in unroll(0, len(SF_TAG_REL_GENESIS)):
            es_nib(m, at + i, const(SF_TAG_REL_GENESIS[i]))
        es_nib(m, at + len(SF_TAG_REL_GENESIS), 0)
    if const(t == 3):
        for i in unroll(0, len(SF_TAG_REL_KEY)):
            es_nib(m, at + i, const(SF_TAG_REL_KEY[i]))
        es_nib(m, at + len(SF_TAG_REL_KEY), 0)
    if const(t == 4):
        for i in unroll(0, len(SF_TAG_VAULT_ID)):
            es_nib(m, at + i, const(SF_TAG_VAULT_ID[i]))
        es_nib(m, at + len(SF_TAG_VAULT_ID), 0)
    if const(t == 5):
        for i in unroll(0, len(SF_TAG_STATE_KEY)):
            es_nib(m, at + i, const(SF_TAG_STATE_KEY[i]))
        es_nib(m, at + len(SF_TAG_STATE_KEY), 0)
    if const(t == 6):
        for i in unroll(0, len(SF_TAG_STATE_LEAF)):
            es_nib(m, at + i, const(SF_TAG_STATE_LEAF[i]))
        es_nib(m, at + len(SF_TAG_STATE_LEAF), 0)
    if const(t == 7):
        for i in unroll(0, len(SF_TAG_CREATION_KEY)):
            es_nib(m, at + i, const(SF_TAG_CREATION_KEY[i]))
        es_nib(m, at + len(SF_TAG_CREATION_KEY), 0)
    if const(t == 8):
        for i in unroll(0, len(SF_NS_MARKET)):
            es_nib(m, at + i, const(SF_NS_MARKET[i]))
        es_nib(m, at + len(SF_NS_MARKET), 0)
    if const(t == 9):
        for i in unroll(0, len(SF_TAG_OBJECT)):
            es_nib(m, at + i, const(SF_TAG_OBJECT[i]))
        es_nib(m, at + len(SF_TAG_OBJECT), 0)
    if const(t == 10):
        for i in unroll(0, len(ES_TAG_LEAF_STATE)):
            es_nib(m, at + i, const(ES_TAG_LEAF_STATE[i]))
        es_nib(m, at + len(ES_TAG_LEAF_STATE), 0)
    if const(t == 11):
        for i in unroll(0, len(SF_TAG_STATEMENT)):
            es_nib(m, at + i, const(SF_TAG_STATEMENT[i]))
        es_nib(m, at + len(SF_TAG_STATEMENT), 0)
    return


def sf_copy(dst, at: Const, src, from_: Const, n: Const):
    # The n bytes of the nibble patterns src from byte from_ to dst at byte at, in a loop.
    d = dst * GEN ** (2 * at)
    s = src * GEN ** (2 * from_)
    for xi in mul_range(1, GEN ** (2 * n)):
        d[xi] = s[xi]
    return


def sf_put(m, at: Const, d, n: Const, nib):
    # n bytes whose 2 n nibble digits (low first) d holds, at byte `at`.
    for j in unroll(0, 2 * n):
        m[GEN ** (2 * at + j)] = nib[d[GEN ** j]]
    return


def sf_dkey(tg: Const, tl: Const, gp, dvp, vp):
    # H(tag ‖ 0 ‖ G ‖ D ‖ v): its two cells.
    km = HeapBuf(GEN ** (2 * (tl + 97)))
    sf_tag(km, 0, tg)
    put_value(km, tl + 1, gp)
    put_value(km, tl + 33, dvp)
    put_value(km, tl + 65, vp)
    k = es_hash(km, tl + 97)
    return k[0], k[1]


def sf_fold1(rb, path, p0, p1, node_m):
    # The leaf p folded over 256 siblings: the root.
    p = HeapBuf(514)
    p[1] = p0
    p[GEN] = p1
    for xi in mul_range(1, GEN ** 256):
        x2 = xi * xi
        a1 = tree_node(rb[xi], p[x2], p[x2 * GEN], path[x2], path[x2 * GEN], node_m)
        p[x2 * GEN ** 2] = a1[0]
        p[x2 * GEN ** 3] = a1[1]
    return p[GEN ** 512], p[GEN ** 513]


def es_sofi(out):
    # The step's cells in `out`, as es_create's.
    nib = nib_table()
    bt = bit_table()
    node_m = HeapBuf(4)
    leaf_m = HeapBuf(4)
    for c in unroll(0, 4):
        node_m[GEN ** c] = NODE_M[c]
        leaf_m[GEN ** c] = LEAF_M[c]
    kb = ss_consts()

    # ---- the kind: ks a setup, kv a market vault's creation, ke an escrow vault's ----
    kd = HeapBuf(3)
    hint_witness(kd[0:3], "sf_kind")
    ks = kd[1]
    kv = kd[GEN]
    ke = kd[GEN ** 2]
    assert ks * ks == ks
    assert kv * kv == kv
    assert ke * ke == ke
    assert ks * kv == 0
    assert ks * ke == 0
    assert kv * ke == 0
    assert ks + kv + ke == 1
    kc = kv + ke  # a creation

    # ---- the values ----
    g0, g1, gp, gd_ = es_value(nib)  # the genesis
    dv0, dv1, dvp, dvd = es_value(nib)  # the device
    rp0, rp1, rpp, rpd = es_value(nib)  # the root before
    cp0, cp1, cpp, cpd = es_value(nib)  # the relationship commitment C
    ap0, ap1, app, apd = es_value(nib)  # the authority position
    aa0, aa1, aap, aad = es_value(nib)  # the authority evidence's address
    sa0, sa1, sap, sad = es_value(nib)  # the successor evidence's address
    wa0, wa1, wap, wad = es_value(nib)  # the witness's address
    nw0, nw1, nwp, nwd = es_value(nib)  # the network: the register's storage set
    od0, od1, odp, odd = es_value(nib)  # the operation digest, owed
    ta0, ta1, tap, tad = es_value(nib)  # the funded commit a (a market vault's, an escrow's terms' token)
    tb0, tb1, tbp, tbd = es_value(nib)  # the funded commit b (a market vault's)
    v0, v1, vp, vd = es_value(nib)  # the vault
    cf0, cf1, cfp, cfd = es_value(nib)  # a setup's claim reference
    ka0, ka1, kap, kad = es_value(nib)  # a setup's key, its first 32 bytes
    kz0, kz1, kzp, kzd = es_value(nib)  # and its last
    ms0, ms1, msp, msd = es_value(nib)  # the state's market slot (an escrow's terms' address)
    fs0, fs1, fsp, fsd = es_value(nib)  # the state's fee slot
    rs0, rs1, rsp, rsd = es_value(nib)  # the state's release slot
    st0, st1, stp, std = es_value(nib)  # the state's storage set
    y0, y1, yp, yd = es_value(nib)  # an escrow's terms' external commitment
    position = es_digits(16)  # the position before
    amount_a = es_digits(16)
    amount_b = es_digits(16)
    after_a = es_digits(16)  # the funded balances after
    after_b = es_digits(16)
    generation = es_digits(16)
    tlen = es_digits(8)  # an escrow's terms' length, a vault's funding policies' count, the terms' class and schema:
    fcount = es_digits(8)  # bytes as the operation carries them, two digits a byte, the low one first
    tclass = es_digits(8)
    gl = HeapBuf(2)
    hint_witness(gl[0:2], "sf_gone")  # the funded balance a, b is spent whole and its leaf removed
    gone_a = gl[1]
    gone_b = gl[GEN]
    assert gone_a * gone_a == gone_a
    assert gone_b * gone_b == gone_b
    status = hint_witness("sf_status")  # the state's status: 0 ACTIVE, 1 RETIRED
    assert status * status == status

    # ---- the order of the mutations: e[3 k + r] is 1 when the mutation at place k is role r (0 the debit of a, 1
    # the debit of b, 2 the record). A setup writes the record alone, an escrow's creation a and the record, a market
    # vault's all three: place k is written (q_k) and role r is written (p_r) as the kind says.
    q1 = kc
    q2 = kv
    p0 = kc
    p1 = kv
    e = HeapBuf(9)
    hint_witness(e[0:9], "sf_order")
    for k in unroll(0, 3):
        for r in unroll(0, 3):
            assert e[GEN ** (3 * k + r)] * e[GEN ** (3 * k + r)] == e[GEN ** (3 * k + r)]
        assert e[GEN ** (3 * k)] * e[GEN ** (3 * k + 1)] == 0
        assert e[GEN ** (3 * k)] * e[GEN ** (3 * k + 2)] == 0
        assert e[GEN ** (3 * k + 1)] * e[GEN ** (3 * k + 2)] == 0
        assert e[GEN ** k] * e[GEN ** (3 + k)] == 0
        assert e[GEN ** k] * e[GEN ** (6 + k)] == 0
        assert e[GEN ** (3 + k)] * e[GEN ** (6 + k)] == 0
    # At most one in each place and each role: then a sum is 1 exactly when one is set.
    assert e[1] + e[GEN] + e[GEN ** 2] == 1
    assert e[GEN ** 3] + e[GEN ** 4] + e[GEN ** 5] == q1
    assert e[GEN ** 6] + e[GEN ** 7] + e[GEN ** 8] == q2
    assert e[1] + e[GEN ** 3] + e[GEN ** 6] == p0
    assert e[GEN] + e[GEN ** 4] + e[GEN ** 7] == p1
    assert e[GEN ** 2] + e[GEN ** 5] + e[GEN ** 8] == 1

    # ---- the amounts: each funded balance falls by exactly its amount ----
    before_a = HeapBuf(16)
    add_digits(after_a, 16, amount_a, 16, before_a, 16, 1)
    before_b = HeapBuf(16)
    add_digits(after_b, 16, amount_b, 16, before_b, 16, 1)
    la = gval(after_a, 16)
    assert gone_a * (la + 1) == 0
    assert la + 1 + gone_a != 0
    lb = gval(after_b, 16)
    assert gone_b * (lb + 1) == 0
    assert lb + 1 + gone_b != 0
    # A creation funds a non-zero a; a market vault a non-zero b; an escrow no b.
    va = gval(amount_a, 16)
    vb = gval(amount_b, 16)
    assert ks + va + 1 != 0
    assert kv + vb != 0
    assert ke * (vb + 1) == 0
    one = HeapBuf(1)
    one[1] = GEN
    position2 = HeapBuf(16)
    add_digits(position, 16, one, 1, position2, 16, 1)

    # ---- a creation's vault: H(DSM/sofi/vault-id/v1 ‖ 0 ‖ G ‖ D ‖ p), p the position it lands at ----
    im = HeapBuf(186)
    sf_tag(im, 0, 4)
    put_value(im, 21, gp)
    put_value(im, 53, dvp)
    put_u64_be(im, 85, position2, nib)
    vid = es_hash(im, 93)
    assert kc * (vid[0] + v0) == 0
    assert kc * (vid[1] + v1) == 0

    # ---- a creation's head (its bytes 0..551 at SF_H0: a market vault's all, an escrow's first 471) ----
    hd = HeapBuf(2 * (SF_H0 + 551))
    sf_tag(hd, 0, 0)
    hd[GEN ** (2 * SF_H0)] = kv * 3 + ke * 6
    hd[GEN ** (2 * SF_H0 + 1)] = 2
    for i in unroll(0, 8):
        es_nib(hd, SF_H0 + 1 + i, const(SF_CR_HEAD[i]))
    put_value(hd, SF_H0 + 9, gp)
    put_value(hd, SF_H0 + 41, dvp)
    put_u64_be(hd, SF_H0 + 73, position2, nib)
    for i in unroll(0, 4):
        es_nib(hd, SF_H0 + 81 + i, const(SF_ENV_STATE[i]))
    put_value(hd, SF_H0 + 85, gp)
    put_value(hd, SF_H0 + 117, dvp)
    put_u64_be(hd, SF_H0 + 149, position2, nib)
    put_value(hd, SF_H0 + 157, msp)
    put_value(hd, SF_H0 + 189, fsp)
    put_value(hd, SF_H0 + 221, rsp)
    put_value(hd, SF_H0 + 253, stp)
    put_u64_be(hd, SF_H0 + 285, generation, nib)
    put_u64_be(hd, SF_H0 + 293, amount_a, nib)
    put_u64_be(hd, SF_H0 + 301, amount_b, nib)
    es_nib(hd, SF_H0 + 309, 0)
    hd[GEN ** (2 * (SF_H0 + 310))] = 1 + status * 3
    hd[GEN ** (2 * (SF_H0 + 310) + 1)] = 0
    for i in unroll(0, 8):
        es_nib(hd, SF_H0 + 311 + i, const(SF_CR_REC[i]))
    put_value(hd, SF_H0 + 319, vp)
    # The genesis root at 351, written below.
    put_u64_be(hd, SF_H0 + 383, amount_a, nib)
    put_u64_be(hd, SF_H0 + 391, amount_b, nib)
    # 399..471: a market vault's policy length, envelope, family, version and pair; an escrow's terms' length, class
    # and schema, token and external commitment.
    x0 = GEN ** (2 * (SF_H0 + 399))
    for j in unroll(0, 8):
        hd[x0 * GEN ** j] = kv * const(SF_MK_HEAD[j // 2] // (1 + 15 * (j % 2)) % 16) + ke * nib[tlen[GEN ** j]]
        hd[x0 * GEN ** (8 + j)] = kv * const(SF_MK_HEAD[4 + j // 2] // (1 + 15 * (j % 2)) % 16) + ke * nib[tclass[GEN ** j]]
        hd[x0 * GEN ** (16 + j)] = kv * const(SF_MK_HEAD[8 + j // 2] // (1 + 15 * (j % 2)) % 16) + ke * tap[GEN ** j]
    for j in unroll(0, 56):
        hd[x0 * GEN ** (24 + j)] = kv * tap[GEN ** j] + ke * tap[GEN ** (8 + j)]
    for j in unroll(0, 8):
        hd[x0 * GEN ** (80 + j)] = kv * tap[GEN ** (56 + j)] + ke * yp[GEN ** j]
    for j in unroll(0, 56):
        hd[x0 * GEN ** (88 + j)] = kv * tbp[GEN ** j] + ke * yp[GEN ** (8 + j)]
    for j in unroll(0, 8):
        hd[x0 * GEN ** (144 + j)] = tbp[GEN ** (56 + j)]
    # 475..551, a market vault's alone: the funded commits, each after its length, and the policies' count.
    for i in unroll(0, 4):
        es_nib(hd, SF_H0 + 475 + i, const(SF_LEN32[i]))
        es_nib(hd, SF_H0 + 511 + i, const(SF_LEN32[i]))
    put_value(hd, SF_H0 + 479, tap)
    put_value(hd, SF_H0 + 515, tbp)
    sf_put(hd, SF_H0 + 547, fcount, 4, nib)

    # A market vault's policy: at the address its state's market slot names, its pair strictly ordered.
    nm = HeapBuf(2 * (28 + 72))
    om = HeapBuf(2 * (19 + 27 + 32))
    if kv == 1:
        sf_tag(nm, 0, 8)
        sf_copy(nm, 28, hd, SF_H0 + 403, 72)
        inner = es_hash(nm, 100)
        ip_, id_ = value_nibbles(inner[0], inner[1], nib)
        sf_tag(om, 0, 9)
        for i in unroll(0, len(SF_NS_MARKET)):
            es_nib(om, 19 + i, const(SF_NS_MARKET[i]))
        put_value(om, 46, ip_)
        ma = es_hash(om, 78)
        assert ma[0] == ms0
        assert ma[1] == ms1
        tka = es_key_bits(tad, bt)
        tkb = es_key_bits(tbd, bt)
        es_order(tka, tkb)

    # ---- a creation's genesis root: the one-leaf tree of key H(vault-state-key ‖ 0 ‖ v), value H(vault-leaf-state
    # ‖ 0 ‖ the state's 230 bytes, the head's 81..311), over the default siblings ----
    r0c = HeapBuf(2)
    skm = HeapBuf(2 * 60)
    svm = HeapBuf(2 * 259)
    dp = HeapBuf(512)
    if kc == 1:
        sf_tag(skm, 0, 5)
        put_value(skm, 28, vp)
        sk = es_hash(skm, 60)
        skp, skd = value_nibbles(sk[0], sk[1], nib)
        sf_tag(svm, 0, 6)
        sf_copy(svm, 29, hd, SF_H0 + 81, 230)
        sv = es_hash(svm, 259)
        sl = tree_node(0, sk[0], sk[1], sv[0], sv[1], leaf_m)
        for i in unroll(0, 512):
            dp[GEN ** i] = ES_DEF[i]
        skb = es_key_bits(skd, bt)
        g0r, g1r = sf_fold1(skb, dp, sl[0], sl[1], node_m)
        r0c[1] = g0r
        r0c[GEN] = g1r
    else:
        r0c[1] = 0
        r0c[GEN] = 0
    r0p, r0d = value_nibbles(r0c[1], r0c[GEN], nib)
    put_value(hd, SF_H0 + 351, r0p)

    # ---- the record: a setup's relationship leaf (the vault, h0 = H(rel-genesis ‖ 0 ‖ H(setup-id ‖ 0 ‖ G ‖ D ‖ p ‖
    # v))), or a creation's record (the vault, its genesis root, the amounts), at its key ----
    rk = HeapBuf(2)
    rv = HeapBuf(2)
    # The record's mutation bytes before its siblings: from absent, to the leaf (74 bytes of a setup's, 90 of a
    # creation's).
    hr = HeapBuf(2 * 90)
    for i in unroll(0, 4):
        es_nib(hr, i, const(ES_ENV_MUTATION[i]))
    es_nib(hr, 4, 0)
    es_nib(hr, 5, 1)
    sim = HeapBuf(2 * 133)
    hm0 = HeapBuf(2 * 56)
    lm = HeapBuf(2 * 111)
    if ks == 1:
        sf_tag(sim, 0, 1)
        put_value(sim, 21, gp)
        put_value(sim, 53, dvp)
        put_u64_be(sim, 85, position, nib)
        put_value(sim, 93, vp)
        sid = es_hash(sim, 125)
        sip, sidd = value_nibbles(sid[0], sid[1], nib)
        sf_tag(hm0, 0, 2)
        put_value(hm0, 24, sip)
        h0 = es_hash(hm0, 56)
        h0p, h0d = value_nibbles(h0[0], h0[1], nib)
        k0, k1 = sf_dkey(3, len(SF_TAG_REL_KEY), gp, dvp, vp)
        rk[1] = k0
        rk[GEN] = k1
        sf_tag(lm, 0, 10)
        for i in unroll(0, 4):
            es_nib(lm, 27 + i, const(SF_ENV_REL[i]))
        put_value(lm, 31, vp)
        put_value(lm, 63, h0p)
        lv = es_hash(lm, 95)
        rv[1] = lv[0]
        rv[GEN] = lv[1]
        sf_copy(hr, 6, lm, 27, 68)
    else:
        k0, k1 = sf_dkey(7, len(SF_TAG_CREATION_KEY), gp, dvp, vp)
        rk[1] = k0
        rk[GEN] = k1
        sf_tag(lm, 0, 10)
        for i in unroll(0, 4):
            es_nib(lm, 27 + i, const(SF_ENV_CREATION[i]))
        put_value(lm, 31, vp)
        put_value(lm, 63, r0p)
        put_u64_be(lm, 95, amount_a, nib)
        put_u64_be(lm, 103, amount_b, nib)
        lv = es_hash(lm, 111)
        rv[1] = lv[0]
        rv[GEN] = lv[1]
        sf_copy(hr, 6, lm, 27, 84)
    rkp, rkd = value_nibbles(rk[1], rk[GEN], nib)
    lr_post = tree_node(0, rk[1], rk[GEN], rv[1], rv[GEN], leaf_m)

    # ---- the balances' keys and leaves ----
    ka_0, ka_1, kad_ = cr_key(0, len(ES_TAG_BALANCE_KEY), gp, dvp, tap, nib)
    kb_0, kb_1, kbd_ = cr_key(0, len(ES_TAG_BALANCE_KEY), gp, dvp, tbp, nib)
    rba = es_key_bits(kad_, bt)
    rbb = es_key_bits(kbd_, bt)
    rbr = es_key_bits(rkd, bt)
    av0, av1 = cr_value(0, tap, before_a, nib)
    aw0, aw1 = cr_value(0, tap, after_a, nib)
    bv0, bv1 = cr_value(0, tbp, before_b, nib)
    bw0, bw1 = cr_value(0, tbp, after_b, nib)
    la_pre = tree_node(0, ka_0, ka_1, av0, av1, leaf_m)
    la_post = tree_node(0, ka_0, ka_1, aw0, aw1, leaf_m)
    lb_pre = tree_node(0, kb_0, kb_1, bv0, bv1, leaf_m)
    lb_post = tree_node(0, kb_0, kb_1, bw0, bw1, leaf_m)

    # ---- the witness: one copy of its message's bytes, every field read from it ----
    wb = HeapBuf(CR_WCELLS)
    hint_witness(wb[0:CR_WCELLS], "sf_wit")
    assert wb[1] == 0
    # Where each mutation begins (x = g^(16 + its byte in the message)): the first after the 171 bytes of the tag,
    # the zero byte and the header; each after the one before it, by the bytes its role's shape has; a place not
    # written moves nothing.
    fa = GEN ** (6 + 44 + 44 + 8192) + gone_a * (GEN ** (6 + 44 + 44 + 8192) + GEN ** (6 + 44 + 8192))
    fb = GEN ** (6 + 44 + 44 + 8192) + gone_b * (GEN ** (6 + 44 + 44 + 8192) + GEN ** (6 + 44 + 8192))
    fr = ks * GEN ** (74 + 8192) + kc * GEN ** (90 + 8192)
    qs = HeapBuf(3)
    qs[1] = 1
    qs[GEN] = q1
    qs[GEN ** 2] = q2
    xs = HeapBuf(4)
    xs[1] = GEN ** (16 + 171)
    for k in unroll(0, 3):
        xs[GEN ** (k + 1)] = xs[GEN ** k] * (e[GEN ** (3 * k)] * fa + e[GEN ** (3 * k + 1)] * fb + e[GEN ** (3 * k + 2)] * fr + qs[GEN ** k] + 1)
    xa = e[1] * xs[1] + e[GEN ** 3] * xs[GEN] + e[GEN ** 6] * xs[GEN ** 2]
    xb = e[GEN] * xs[1] + e[GEN ** 4] * xs[GEN] + e[GEN ** 7] * xs[GEN ** 2]
    xr = e[GEN ** 2] * xs[1] + e[GEN ** 5] * xs[GEN] + e[GEN ** 8] * xs[GEN ** 2]
    # Each role's roots before and after (a role not written: zero, never read).
    fo = HeapBuf(12)
    sa = StackBuf(1)
    sb = StackBuf(1)
    if p0 == 1:
        if gone_a == 1:
            sa[0] = cr_hdr_bal(wb, xa, 0, 1, 0, tap, before_a, after_a, nib)
        else:
            sa[0] = cr_hdr_bal(wb, xa, 0, 1, 1, tap, before_a, after_a, nib)
        pa, ja, ea_ = ss_takel(wb, sa[0], GEN ** 8192)
        a0, a1, b0, b1 = es_fold(rba, pa, la_pre[0], la_pre[1], (gone_a + 1) * la_post[0], (gone_a + 1) * la_post[1], node_m)
        fo[1] = a0
        fo[GEN] = a1
        fo[GEN ** 2] = b0
        fo[GEN ** 3] = b1
    else:
        for i in unroll(0, 4):
            fo[GEN ** i] = 0
    if p1 == 1:
        if gone_b == 1:
            sb[0] = cr_hdr_bal(wb, xb, 0, 1, 0, tbp, before_b, after_b, nib)
        else:
            sb[0] = cr_hdr_bal(wb, xb, 0, 1, 1, tbp, before_b, after_b, nib)
        pb, jb, eb_ = ss_takel(wb, sb[0], GEN ** 8192)
        c0, c1, d0, d1 = es_fold(rbb, pb, lb_pre[0], lb_pre[1], (gone_b + 1) * lb_post[0], (gone_b + 1) * lb_post[1], node_m)
        fo[GEN ** 4] = c0
        fo[GEN ** 5] = c1
        fo[GEN ** 6] = d0
        fo[GEN ** 7] = d1
    else:
        for i in unroll(4, 8):
            fo[GEN ** i] = 0
    sr = StackBuf(1)
    if ks == 1:
        cr_cmp(wb, xr, hr, 74)
        sr[0] = xr * GEN ** 74
    else:
        cr_cmp(wb, xr, hr, 90)
        sr[0] = xr * GEN ** 90
    pr, jr, er_ = ss_takel(wb, sr[0], GEN ** 8192)
    r0_, r1_, s0_, s1_ = es_fold(rbr, pr, 0, 0, lr_post[0], lr_post[1], node_m)
    fo[GEN ** 8] = r0_
    fo[GEN ** 9] = r1_
    fo[GEN ** 10] = s0_
    fo[GEN ** 11] = s1_

    # ---- the tree: the roles' roots chained in the witness's order ----
    ch = HeapBuf(8)
    ch[1] = rp0
    ch[GEN] = rp1
    for k in unroll(0, 3):
        ea = e[GEN ** (3 * k)]
        eb = e[GEN ** (3 * k + 1)]
        er = e[GEN ** (3 * k + 2)]
        stay = qs[GEN ** k] + 1
        assert ea * fo[1] + eb * fo[GEN ** 4] + er * fo[GEN ** 8] + stay * ch[GEN ** (2 * k)] == ch[GEN ** (2 * k)]
        assert ea * fo[GEN] + eb * fo[GEN ** 5] + er * fo[GEN ** 9] + stay * ch[GEN ** (2 * k + 1)] == ch[GEN ** (2 * k + 1)]
        ch[GEN ** (2 * k + 2)] = ea * fo[GEN ** 2] + eb * fo[GEN ** 6] + er * fo[GEN ** 10] + stay * ch[GEN ** (2 * k)]
        ch[GEN ** (2 * k + 3)] = ea * fo[GEN ** 3] + eb * fo[GEN ** 7] + er * fo[GEN ** 11] + stay * ch[GEN ** (2 * k + 1)]
    rn0 = ch[GEN ** 6]
    rn1 = ch[GEN ** 7]
    rnp, rnd = value_nibbles(rn0, rn1, nib)
    # Core's strictly ascending key order: each written place's key before the next's.
    kbits = HeapBuf(768)
    for k in unroll(0, 3):
        kk = kbits * GEN ** (256 * k)
        for xi in mul_range(1, GEN ** 256):
            kk[xi] = e[GEN ** (3 * k)] * rba[xi] + e[GEN ** (3 * k + 1)] * rbb[xi] + e[GEN ** (3 * k + 2)] * rbr[xi]
    if q1 == 1:
        es_order(kbits, kbits * GEN ** 256)
    if q2 == 1:
        es_order(kbits * GEN ** 256, kbits * GEN ** 512)

    # ---- the operation id: H(DSM/economic-operation-id/dsm/v2 ‖ G ‖ DevID ‖ C) ----
    om2 = HeapBuf(258)
    for i in unroll(0, 32):
        es_nib(om2, i, const(ES_TAG_OPID[i]))
    es_nib(om2, 32, 0)
    put_value(om2, 33, gp)
    put_value(om2, 65, dvp)
    put_value(om2, 97, cpp)
    oid = es_hash(om2, 129)
    oip, oidd = value_nibbles(oid[0], oid[1], nib)

    # ---- the witness's header (its mutations' count the kind's), no credit source, its bytes hashed to the address
    # the step names ----
    wh = HeapBuf(342)
    for i in unroll(0, 34):
        es_nib(wh, i, const(ES_TAG_WITNESS[i]))
    es_nib(wh, 34, 0)
    for i in unroll(0, 4):
        es_nib(wh, 35 + i, const(ES_W_ENV[i]))
    put_value(wh, 39, rpp)
    put_value(wh, 71, rnp)
    put_value(wh, 103, oip)
    put_value(wh, 135, odp)
    for i in unroll(0, 3):
        es_nib(wh, 167 + i, 0)
    wh[GEN ** 340] = ks + ke * 2 + kv * 3
    wh[GEN ** 341] = 0
    for c in unroll(0, 10):
        assert wb[GEN ** (1 + c)] == es_pcell(wh, 16 * c, 0, 16)
    assert ss_head_of(wb[GEN ** 11], 11) == es_pcell(wh, 160, 0, 11)
    xt = xs[GEN ** 3]
    tm = HeapBuf(8)
    for i in unroll(0, 4):
        es_nib(tm, i, 0)
    cr_cmp(wb, xt, tm, 4)
    st = ss_run(kb * GEN ** SK_E0, wb, GEN ** 16, xt * GEN ** 4 / GEN ** 16)
    wd = ss_final(st)
    assert wd[0] == wa0
    assert wd[1] == wa1

    # ---- a setup's head (247 bytes at SF_H0): its position the one it advances from, R_T^setup the root after ----
    sh = HeapBuf(2 * (SF_H0 + 247))
    sf_tag(sh, 0, 0)
    es_nib(sh, SF_H0, 34)
    for i in unroll(0, 8):
        es_nib(sh, SF_H0 + 1 + i, const(SF_SU_HEAD[i]))
    put_value(sh, SF_H0 + 9, gp)
    put_value(sh, SF_H0 + 41, dvp)
    put_u64_be(sh, SF_H0 + 73, position, nib)
    put_value(sh, SF_H0 + 81, vp)
    put_value(sh, SF_H0 + 113, cfp)
    put_value(sh, SF_H0 + 145, rnp)
    for i in unroll(0, 6):
        es_nib(sh, SF_H0 + 177 + i, const(SF_SU_KEY[i]))
    put_value(sh, SF_H0 + 183, kap)
    put_value(sh, SF_H0 + 215, kzp)
    # The head's digest, of the kind's head.
    hh = HeapBuf(2)
    if ks == 1:
        h1 = es_hash(sh, SF_H0 + 247)
        hh[1] = h1[0]
        hh[GEN] = h1[1]
    else:
        if ke == 1:
            h2 = es_hash(hd, SF_H0 + 471)
            hh[1] = h2[0]
            hh[GEN] = h2[1]
        else:
            h3 = es_hash(hd, SF_H0 + 551)
            hh[1] = h3[0]
            hh[GEN] = h3[1]
    hhp, hhd = value_nibbles(hh[1], hh[GEN], nib)

    # ---- the manifest's address: the authority position, the witness, the authority evidence, the successor ----
    mm = HeapBuf(346)
    for i in unroll(0, len(ES_TAG_MANIFEST)):
        es_nib(mm, i, const(ES_TAG_MANIFEST[i]))
    es_nib(mm, 34, 0)
    for i in unroll(0, 4):
        es_nib(mm, 35 + i, const(ES_ENV_MANIFEST[i]))
    put_value(mm, 39, app)
    put_value(mm, 71, wap)
    put_value(mm, 103, aap)
    es_nib(mm, 135, 1)
    put_value(mm, 136, sap)
    for i in unroll(336, 346):
        mm[GEN ** i] = 0
    manifest = es_hash(mm, 173)
    mfp, mfd = value_nibbles(manifest[0], manifest[1], nib)

    # ---- what the device's key signs for its successor ----
    sm = HeapBuf(318)
    for i in unroll(0, len(ES_TAG_SUBSTRATE)):
        es_nib(sm, i, const(ES_TAG_SUBSTRATE[i]))
    es_nib(sm, 30, 0)
    put_value(sm, 31, gp)
    put_value(sm, 63, dvp)
    put_value(sm, 95, cpp)
    put_value(sm, 127, odp)
    signed = es_hash(sm, 159)
    sgp, sgd = value_nibbles(signed[0], signed[1], nib)

    # ---- the statement (econ_sofi_program::sofi_statement) ----
    sb2 = HeapBuf(2 * 455)
    sf_tag(sb2, 0, 11)
    put_value(sb2, 31, gp)
    put_value(sb2, 63, dvp)
    put_u64_be(sb2, 95, position2, nib)
    put_value(sb2, 103, rpp)
    put_value(sb2, 135, rnp)
    put_value(sb2, 167, mfp)
    put_value(sb2, 199, odp)
    put_value(sb2, 231, hhp)
    put_value(sb2, 263, cpp)
    put_value(sb2, 295, sgp)
    put_value(sb2, 327, sap)
    put_value(sb2, 359, app)
    put_value(sb2, 391, aap)
    put_value(sb2, 423, wap)
    statement = es_hash(sb2, 455)

    out[GEN ** 0] = g0
    out[GEN ** 1] = g1
    out[GEN ** 2] = dv0
    out[GEN ** 3] = dv1
    out[GEN ** 4] = rp0
    out[GEN ** 5] = rp1
    out[GEN ** 6] = rn0
    out[GEN ** 7] = rn1
    out[GEN ** 8] = int_limb(position, nib, 16)
    out[GEN ** 9] = int_limb(position2, nib, 16)
    out[GEN ** 10] = statement[0]
    out[GEN ** 11] = statement[1]
    out[GEN ** 12] = ap0
    out[GEN ** 13] = ap1
    out[GEN ** 14] = od0
    out[GEN ** 15] = od1
    out[GEN ** 16] = wa0
    out[GEN ** 17] = wa1
    out[GEN ** 18] = manifest[0]
    out[GEN ** 19] = manifest[1]
    out[GEN ** 20] = nw0
    out[GEN ** 21] = nw1
    out[GEN ** 22] = 0
    out[GEN ** 23] = 0
    out[GEN ** 24] = 0
    return
