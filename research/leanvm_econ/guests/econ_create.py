# Research build: a token creation step (DSM Core's CreateToken), as a leanVM program over the BLAKE3 instruction. The
# Rust reference it must agree with is crates/vault_step/src/econ.rs (`create_step_unsigned`), held to the creations
# Core made and judged (research/reserve_vectors/vectors/token_range.bin).
#
# It is compiled into the economic node program after the step program (guests/econ_step.py), the merge
# (guests/econ_final.py) and the stream functions it reads (guests/succ_seg.py: ss_run, ss_final, ss_takel); the node
# fills the window tables before it runs (crates/aggregation/src/guest.rs).
#
# From the creator, the state before, the token, the supply, the digests of the step's other objects and the
# transition witness's bytes (one hinted copy, hashed to the address the step names, every field read from it), it
# proves:
# - the supply is not zero, the position is the successor;
# - the write set is Core's CreateToken effect: the creator's ERA balance down by exactly the protocol's fee of 1,000
#   (its leaf removed exactly when it reaches zero), the creation record inserted from absent, the creator's balance
#   of the token up by exactly the supply (from absent exactly when it was zero); three mutations in Core's strictly
#   ascending key order, each pre-state in the root standing before it, the last post-root the root after;
# - the witness's one credit source is a genesis release funding the credit (its index the credit's place);
# - the manifest's address over the authority position and the three evidence addresses; the operation id; the
#   digest the device's key signs for its successor.
# What it takes as given, and names in its statement for other proofs to hold: C and the operation digest, the
# token's commit and the supply as the successor evidence's own proof reads them (create_successor fact: the fee the
# operation carries is the protocol's); the successor evidence's address, the authority position and the address of
# its evidence. That the anchored policy re-hashes to the commit, releases all its supply at creation, names this
# creator, admits its device and funds exactly the supply is Core's own check (verify_genesis_release).

CR_TAG_STATEMENT = CR_TAG_STATEMENT_PLACEHOLDER
CR_TAG_CREATE_KEY = CR_TAG_CREATE_KEY_PLACEHOLDER
# The envelopes of a creation record (0x0060 v1) and of a genesis-release source (0x005F v1).
CR_ENV_RECORD = [0, 96, 0, 1]
CR_ENV_RELEASE = [0, 95, 0, 1]
# The witness message's cells the program holds: the zero cell, then its bytes (tag, zero byte, witness) with room
# for its longest shape (24,989 bytes) and the cell a read past its end touches.
CR_WCELLS = 1600

# ---- body ----


def cr_cmp(src, x, p, n: Const):
    # The n bytes of the cells src from byte x (x = g^byte) are the n bytes whose nibble patterns p holds.
    o, jn, em = ss_takel(src, x, GEN ** n)
    for c in unroll(0, n // 16):
        assert o[GEN ** c] == es_pcell(p, 16 * c, 0, 16)
    if const(n % 16 != 0):
        assert ss_head_of(o[GEN ** (n // 16)], n % 16) == es_pcell(p, 16 * (n // 16), 0, n % 16)
    return


def cr_key(rec: Const, tl: Const, gp, dvp, cmp, nib):
    # H(tag ‖ 0 ‖ G ‖ DevID ‖ commit), its two cells and its digits: the balance key's tag (rec 0, tl 27), or the
    # creation record key's (rec 1, tl 34).
    km = HeapBuf(GEN ** (2 * (tl + 97)))
    for i in unroll(0, tl):
        if const(rec == 1):
            es_nib(km, i, const(CR_TAG_CREATE_KEY[i]))
        else:
            es_nib(km, i, const(ES_TAG_BALANCE_KEY[i]))
    km[GEN ** (2 * tl)] = 0
    km[GEN ** (2 * tl + 1)] = 0
    put_value(km, tl + 1, gp)
    put_value(km, tl + 33, dvp)
    put_value(km, tl + 65, cmp)
    k = es_hash(km, tl + 97)
    kp, kd = value_nibbles(k[0], k[1], nib)
    return k[0], k[1], kd


def cr_era(m, at: Const):
    # The native token's commit at byte `at`.
    for i in unroll(0, 32):
        es_nib(m, at + i, const(ES_COMMIT[i]))
    return


def cr_bal(m, at: Const, era: Const, pcp, amount, nib):
    # A balance leaf (0x001F v1, the asset, the amount big-endian) at byte `at`: 44 bytes. The asset is ERA when era is
    # 1, else the commit pcp.
    for i in unroll(0, 4):
        es_nib(m, at + i, const(ES_ENV_BALANCE[i]))
    if const(era == 1):
        cr_era(m, at + 4)
    else:
        put_value(m, at + 4, pcp)
    put_u64_be(m, at + 36, amount, nib)
    return


def cr_value(era: Const, pcp, amount, nib):
    # The balance leaf's value: H(DSM/economic-leaf-state/v1 ‖ 0 ‖ leaf).
    lm = HeapBuf(142)
    for i in unroll(0, len(ES_TAG_LEAF_STATE)):
        es_nib(lm, i, const(ES_TAG_LEAF_STATE[i]))
    es_nib(lm, 26, 0)
    cr_bal(lm, 27, era, pcp, amount, nib)
    v = es_hash(lm, 71)
    return v[0], v[1]


def cr_hdr_bal(src, x, era: Const, pre: Const, post: Const, pcp, before, after, nib):
    # A balance mutation's bytes before its siblings, compared at x: its envelope; the balance before when present;
    # the balance after when present. Answers where its siblings begin.
    hm = HeapBuf(GEN ** (2 * (6 + 44 * pre + 44 * post)))
    for i in unroll(0, 4):
        es_nib(hm, i, const(ES_ENV_MUTATION[i]))
    es_nib(hm, 4, pre)
    if const(pre == 1):
        cr_bal(hm, 5, era, pcp, before, nib)
    es_nib(hm, 5 + 44 * pre, post)
    if const(post == 1):
        cr_bal(hm, 6 + 44 * pre, era, pcp, after, nib)
    cr_cmp(src, x, hm, 6 + 44 * pre + 44 * post)
    return x * GEN ** (6 + 44 * pre + 44 * post)


def es_create(out):
    # The step's cells in `out`, as es_debit's: 0 the genesis, 2 the device, 4 the root before, 6 the root after,
    # 8 and 9 the position before and after, 10 the statement, 12 the authority position, 14 the operation digest,
    # 16 the witness's address, 18 the manifest's address, 20 the network, 24 0 (a creation pays a fee from a balance
    # it already holds: it is never the first step).
    nib = nib_table()
    bt = bit_table()
    node_m = HeapBuf(4)
    leaf_m = HeapBuf(4)
    for c in unroll(0, 4):
        node_m[GEN ** c] = NODE_M[c]
        leaf_m[GEN ** c] = LEAF_M[c]
    kb = ss_consts()

    # ---- the values ----
    g0, g1, gp, gd_ = es_value(nib)  # the genesis
    dv0, dv1, dvp, dvd = es_value(nib)  # the device
    rp0, rp1, rpp, rpd = es_value(nib)  # the root before
    cp0, cp1, cpp, cpd = es_value(nib)  # the relationship commitment C
    pc0, pc1, pcp, pcd = es_value(nib)  # the token created: its policy commit
    ap0, ap1, app, apd = es_value(nib)  # the authority position
    aa0, aa1, aap, aad = es_value(nib)  # the authority evidence's address
    sa0, sa1, sap, sad = es_value(nib)  # the successor evidence's address
    wa0, wa1, wap, wad = es_value(nib)  # the witness's address
    nw0, nw1, nwp, nwd = es_value(nib)  # the network: the register's storage set
    od0, od1, odp, odd = es_value(nib)  # the operation digest, owed
    position = es_digits(16)  # the position before
    supply = es_digits(16)
    fee_after = es_digits(16)  # the ERA balance after the fee
    credit_before = es_digits(16)  # the token's balance before the credit
    fgone = hint_witness("cr_fgone")  # the ERA balance is spent whole and its leaf removed
    assert fgone * fgone == fgone
    cnew = hint_witness("cr_cnew")  # the token's balance was absent
    assert cnew * cnew == cnew
    # The order of the mutations: e[3 k + r] is 1 when the mutation at place k is role r (0 the fee, 1 the record,
    # 2 the credit); a permutation.
    e = HeapBuf(9)
    hint_witness(e[0:9], "cr_order")
    # Each a bit; no two in one place or one role (the products of each pair zero), one in each place: then one
    # in each role too.
    for k in unroll(0, 3):
        for r in unroll(0, 3):
            assert e[GEN ** (3 * k + r)] * e[GEN ** (3 * k + r)] == e[GEN ** (3 * k + r)]
        assert e[GEN ** (3 * k)] + e[GEN ** (3 * k + 1)] + e[GEN ** (3 * k + 2)] == 1
        assert e[GEN ** (3 * k)] * e[GEN ** (3 * k + 1)] == 0
        assert e[GEN ** (3 * k)] * e[GEN ** (3 * k + 2)] == 0
        assert e[GEN ** (3 * k + 1)] * e[GEN ** (3 * k + 2)] == 0
        assert e[GEN ** k] * e[GEN ** (3 + k)] == 0
        assert e[GEN ** k] * e[GEN ** (6 + k)] == 0
        assert e[GEN ** (3 + k)] * e[GEN ** (6 + k)] == 0

    # ---- the amounts: the fee exactly the protocol's, the credit exactly the supply ----
    assert gval(supply, 16) != 1
    fee = HeapBuf(3)
    fee[1] = GEN ** 8
    fee[GEN] = GEN ** 14
    fee[GEN ** 2] = GEN ** 3
    fee_before = HeapBuf(16)
    add_digits(fee_after, 16, fee, 3, fee_before, 16, 1)
    left = gval(fee_after, 16)
    assert fgone * (left + 1) == 0
    assert left + 1 + fgone != 0
    credit_after = HeapBuf(16)
    add_digits(credit_before, 16, supply, 16, credit_after, 16, 1)
    had = gval(credit_before, 16)
    assert cnew * (had + 1) == 0
    assert had + 1 + cnew != 0
    one = HeapBuf(1)
    one[1] = GEN
    position2 = HeapBuf(16)
    add_digits(position, 16, one, 1, position2, 16, 1)

    # ---- the keys and the leaves ----
    era_cells = HeapBuf(64)
    for i in unroll(0, 32):
        era_cells[GEN ** (2 * i)] = const(ES_COMMIT[i] % 16)
        era_cells[GEN ** (2 * i + 1)] = const(ES_COMMIT[i] // 16)
    kf0, kf1, kfd = cr_key(0, len(ES_TAG_BALANCE_KEY), gp, dvp, era_cells, nib)
    kr0, kr1, krd = cr_key(1, len(CR_TAG_CREATE_KEY), gp, dvp, pcp, nib)
    kc0, kc1, kcd = cr_key(0, len(ES_TAG_BALANCE_KEY), gp, dvp, pcp, nib)
    rbf = es_key_bits(kfd, bt)
    rbr = es_key_bits(krd, bt)
    rbc = es_key_bits(kcd, bt)
    fv0, fv1 = cr_value(1, pcp, fee_before, nib)
    fw0, fw1 = cr_value(1, pcp, fee_after, nib)
    cv0, cv1 = cr_value(0, pcp, credit_before, nib)
    cw0, cw1 = cr_value(0, pcp, credit_after, nib)
    rm = HeapBuf(126)
    for i in unroll(0, len(ES_TAG_LEAF_STATE)):
        es_nib(rm, i, const(ES_TAG_LEAF_STATE[i]))
    es_nib(rm, 26, 0)
    for i in unroll(0, 4):
        es_nib(rm, 27 + i, const(CR_ENV_RECORD[i]))
    put_value(rm, 31, pcp)
    rv = es_hash(rm, 63)
    lf_pre = tree_node(0, kf0, kf1, fv0, fv1, leaf_m)
    lf_post = tree_node(0, kf0, kf1, fw0, fw1, leaf_m)
    lc_pre = tree_node(0, kc0, kc1, cv0, cv1, leaf_m)
    lc_post = tree_node(0, kc0, kc1, cw0, cw1, leaf_m)
    lr_post = tree_node(0, kr0, kr1, rv[0], rv[1], leaf_m)

    # ---- the witness: one copy of its message's bytes, every field read from it ----
    wb = HeapBuf(CR_WCELLS)
    hint_witness(wb[0:CR_WCELLS], "cr_wit")
    assert wb[1] == 0
    # Where each mutation begins (x = g^(16 + its byte in the message)): the first after the 171 bytes of the tag,
    # the zero byte and the header; each after the one before it, by the bytes its role's shape has.
    ff = GEN ** (6 + 44 + 44 + 8192) + fgone * (GEN ** (6 + 44 + 44 + 8192) + GEN ** (6 + 44 + 8192))
    fr = GEN ** (6 + 36 + 8192)
    fc = GEN ** (6 + 44 + 44 + 8192) + cnew * (GEN ** (6 + 44 + 44 + 8192) + GEN ** (6 + 44 + 8192))
    xs = HeapBuf(4)
    xs[1] = GEN ** (16 + 171)
    for k in unroll(0, 3):
        xs[GEN ** (k + 1)] = xs[GEN ** k] * (e[GEN ** (3 * k)] * ff + e[GEN ** (3 * k + 1)] * fr + e[GEN ** (3 * k + 2)] * fc)
    xf = e[1] * xs[1] + e[GEN ** 3] * xs[GEN] + e[GEN ** 6] * xs[GEN ** 2]
    xr = e[GEN] * xs[1] + e[GEN ** 4] * xs[GEN] + e[GEN ** 7] * xs[GEN ** 2]
    xc = e[GEN ** 2] * xs[1] + e[GEN ** 5] * xs[GEN] + e[GEN ** 8] * xs[GEN ** 2]
    # The fee's mutation: from its balance before, to its balance after or removed.
    sf = StackBuf(1)
    if fgone == 1:
        sf[0] = cr_hdr_bal(wb, xf, 1, 1, 0, pcp, fee_before, fee_after, nib)
    else:
        sf[0] = cr_hdr_bal(wb, xf, 1, 1, 1, pcp, fee_before, fee_after, nib)
    # The record's: from absent, to the record of the token.
    hr = HeapBuf(84)
    for i in unroll(0, 4):
        es_nib(hr, i, const(ES_ENV_MUTATION[i]))
    es_nib(hr, 4, 0)
    es_nib(hr, 5, 1)
    for i in unroll(0, 4):
        es_nib(hr, 6 + i, const(CR_ENV_RECORD[i]))
    put_value(hr, 10, pcp)
    cr_cmp(wb, xr, hr, 42)
    # The credit's: from absent or its balance before, to its balance after.
    sc = StackBuf(1)
    if cnew == 1:
        sc[0] = cr_hdr_bal(wb, xc, 0, 0, 1, pcp, credit_before, credit_after, nib)
    else:
        sc[0] = cr_hdr_bal(wb, xc, 0, 1, 1, pcp, credit_before, credit_after, nib)
    pf, jf, ef = ss_takel(wb, sf[0], GEN ** 8192)
    pr, jr, er = ss_takel(wb, xr * GEN ** 42, GEN ** 8192)
    pq, jq, eq = ss_takel(wb, sc[0], GEN ** 8192)

    # ---- the tree: each role's leaves over its siblings, chained in the witness's order ----
    fa0, fa1, fb0, fb1 = es_fold(rbf, pf, lf_pre[0], lf_pre[1], (fgone + 1) * lf_post[0], (fgone + 1) * lf_post[1], node_m)
    ra0, ra1, rb0, rb1 = es_fold(rbr, pr, 0, 0, lr_post[0], lr_post[1], node_m)
    ca0, ca1, cb0, cb1 = es_fold(rbc, pq, (cnew + 1) * lc_pre[0], (cnew + 1) * lc_pre[1], lc_post[0], lc_post[1], node_m)
    ch = HeapBuf(8)
    ch[1] = rp0
    ch[GEN] = rp1
    for k in unroll(0, 3):
        ef_ = e[GEN ** (3 * k)]
        er_ = e[GEN ** (3 * k + 1)]
        ec_ = e[GEN ** (3 * k + 2)]
        assert ef_ * fa0 + er_ * ra0 + ec_ * ca0 == ch[GEN ** (2 * k)]
        assert ef_ * fa1 + er_ * ra1 + ec_ * ca1 == ch[GEN ** (2 * k + 1)]
        ch[GEN ** (2 * k + 2)] = ef_ * fb0 + er_ * rb0 + ec_ * cb0
        ch[GEN ** (2 * k + 3)] = ef_ * fb1 + er_ * rb1 + ec_ * cb1
    rn0 = ch[GEN ** 6]
    rn1 = ch[GEN ** 7]
    rnp, rnd = value_nibbles(rn0, rn1, nib)
    # Core's strictly ascending key order: each place's key before the next's.
    kbits = HeapBuf(768)
    for k in unroll(0, 3):
        kk = kbits * GEN ** (256 * k)
        for xi in mul_range(1, GEN ** 256):
            kk[xi] = e[GEN ** (3 * k)] * rbf[xi] + e[GEN ** (3 * k + 1)] * rbr[xi] + e[GEN ** (3 * k + 2)] * rbc[xi]
    es_order(kbits, kbits * GEN ** 256)
    es_order(kbits * GEN ** 256, kbits * GEN ** 512)

    # ---- the operation id: H(DSM/economic-operation-id/dsm/v2 ‖ G ‖ DevID ‖ C) ----
    im = HeapBuf(258)
    for i in unroll(0, 32):
        es_nib(im, i, const(ES_TAG_OPID[i]))
    es_nib(im, 32, 0)
    put_value(im, 33, gp)
    put_value(im, 65, dvp)
    put_value(im, 97, cpp)
    oid = es_hash(im, 129)
    oip, oidd = value_nibbles(oid[0], oid[1], nib)

    # ---- the witness's header, its credit source, and its bytes hashed to the address the step names ----
    hm = HeapBuf(342)
    es_wprefix(hm, rpp, rnp, oip, odp, 3)
    for c in unroll(0, 10):
        assert wb[GEN ** (1 + c)] == es_pcell(hm, 16 * c, 0, 16)
    assert ss_head_of(wb[GEN ** 11], 11) == es_pcell(hm, 160, 0, 11)
    xt = xs[GEN ** 3]
    tm = HeapBuf(24)
    for i in unroll(0, 3):
        es_nib(tm, i, 0)
    es_nib(tm, 3, 1)
    for i in unroll(0, 4):
        es_nib(tm, 4 + i, const(CR_ENV_RELEASE[i]))
    for i in unroll(0, 3):
        es_nib(tm, 8 + i, 0)
    # The source's credit mutation index: the credit's place, 0, 1 or 2.
    tm[GEN ** 22] = e[GEN ** 5] + 2 * e[GEN ** 8]
    tm[GEN ** 23] = 0
    cr_cmp(wb, xt, tm, 12)
    st = ss_run(kb * GEN ** SK_E0, wb, GEN ** 16, xt * GEN ** 12 / GEN ** 16)
    wd = ss_final(st)
    assert wd[0] == wa0
    assert wd[1] == wa1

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

    # ---- the statement (econ_program::create_statement) ----
    sb = HeapBuf(930)
    for i in unroll(0, len(CR_TAG_STATEMENT)):
        es_nib(sb, i, const(CR_TAG_STATEMENT[i]))
    es_nib(sb, 32, 0)
    put_value(sb, 33, gp)
    put_value(sb, 65, dvp)
    put_u64_be(sb, 97, position2, nib)
    put_value(sb, 105, rpp)
    put_value(sb, 137, rnp)
    put_value(sb, 169, mfp)
    put_value(sb, 201, odp)
    put_value(sb, 233, pcp)
    put_value(sb, 265, cpp)
    put_value(sb, 297, sgp)
    put_value(sb, 329, sap)
    put_value(sb, 361, app)
    put_value(sb, 393, aap)
    put_value(sb, 425, wap)
    put_u64_be(sb, 457, supply, nib)
    statement = es_hash(sb, 465)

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
