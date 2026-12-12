# Research build: a key-sync node (DSM no-walk credit, step 6): one EK step made outside a credit, such as a
# relationship's ESTABLISH step (DSM Amendment A33), taken into a register's authenticated keys once, as
# crates/vault_step/src/credit_facts.rs `ek_sync_step` states it. The second program takes this file in after the
# economic step's, the merge's and the bundle segment program's, whose functions it uses.
#
# What the node proves, for the step's bytes it hashes:
#   - the bytes are an ordinary canonical EkCertStepV1 as Core decodes it: 0a 40 || ek_pk || 12 c0 85 03 || cert ||
#     1a 20 || h_n [|| 22 20 || prior] (a certificate of any other length is no SPX256f signature, and Core's check of
#     it fails too), and its address is H(DSM/ek-cert-step/v1 || 0 || bytes);
#   - its predecessor key is the signer's AK when it names no prior, else the key the register's keys e hold under
#     the signer, the relationship H(DSM/smt-key || 0 || lower device || higher device) and the prior's address;
#   - the certificate is that key's SPX256f signature of H(DSM/ek-cert || 0 || ek_pk || h_n), and its bytes are the
#     ones the address hashed: the check writes out the signature it verified, and the address takes those cells;
#   - the step's key is appended at e's count, giving the keys after.
# It states one fact, ek_sync_fact(signer, ak, counterparty, addr, e, after), as a facts list.

# The streams after H(DSM/smt-key || 0) and H(DSM/ek-cert || 0) have taken their tags.
EKS_SMT0 = EKS_SMT0_PLACEHOLDER
EKS_CERT0 = EKS_CERT0_PLACEHOLDER


def ek_take():
    # The values (ekt_vals): signer 0, counterparty 2, AK 4, keys before 8, the step's key 10, h_n 14, its prior 16
    # (zero when it names none, ekt_has).
    v = HeapBuf(18)
    kc = HeapBuf(192)
    rb = HeapBuf(6)
    mb = HeapBuf(8)
    pb = HeapBuf(6)
    hb = HeapBuf(4)
    qb = HeapBuf(4)
    so = HeapBuf(3118)
    sa = HeapBuf(64)
    fm = HeapBuf(16)
    r1 = HeapBuf(256)
    r2 = HeapBuf(256)
    st = StackBuf(1)
    hint_witness(v[0:18], "ekt_vals")
    has = hint_witness("ekt_has")
    assert has * has == has
    assert (has + 1) * v[GEN ** 16] == 0
    assert (has + 1) * v[GEN ** 17] == 0
    lo = hint_witness("ekt_lo")
    assert lo * lo == lo
    for i in unroll(0, BS_SW):
        kc[GEN ** i] = BS_EK0[i]
        kc[GEN ** (64 + i)] = EKS_SMT0[i]
        kc[GEN ** (128 + i)] = EKS_CERT0[i]
    for i in unroll(0, 7):
        kc[GEN ** (176 + i)] = BS_BYTES[i]
    tab = bs_table()
    stb = sx_tables()

    # ---- the relationship: the devices' bits in fold order (entry i is level 255 - i: bit 7 - level % 8 of byte
    # level / 8), the lower one first ----
    for c in unroll(0, 2):
        bs = sx_bits128(v[GEN ** c])
        bc = sx_bits128(v[GEN ** (2 + c)])
        for k in unroll(0, 128):
            r1[GEN ** (255 - (8 * (16 * c + k // 8) + 7 - k % 8))] = bs[k]
            r2[GEN ** (255 - (8 * (16 * c + k // 8) + 7 - k % 8))] = bc[k]
    rb[1] = 0
    rb[GEN ** 5] = 0
    if lo == 1:
        ek_order(r1, r2)
        rb[GEN] = v[1]
        rb[GEN ** 2] = v[GEN]
        rb[GEN ** 3] = v[GEN ** 2]
        rb[GEN ** 4] = v[GEN ** 3]
    else:
        ek_order(r2, r1)
        rb[GEN] = v[GEN ** 2]
        rb[GEN ** 2] = v[GEN ** 3]
        rb[GEN ** 3] = v[1]
        rb[GEN ** 4] = v[GEN]
    rs = bs_absorb(tab, kc * GEN ** 64, rb, GEN ** 16, GEN ** 64)
    rel = bs_final(tab, rs)
    r0 = rel[0]
    r1c = rel[1]

    # ---- the predecessor key, and the certificate checked under it, written out ----
    pk = ek_prev(has, v[1], v[GEN], r0, r1c, v[GEN ** 16], v[GEN ** 17], v * GEN ** 4, v[GEN ** 8], v[GEN ** 9], v[GEN ** 8], v[GEN ** 9])
    mb[1] = 0
    for i in unroll(0, 6):
        mb[GEN ** (1 + i)] = v[GEN ** (10 + i)]
    mb[GEN ** 7] = 0
    ms = bs_absorb(tab, kc * GEN ** 128, mb, GEN ** 16, GEN ** 96)
    m = bs_final(tab, ms)
    so[1] = 0
    so[GEN ** 3117] = 0
    sx_verify(stb, pk[1], pk[GEN], pk[GEN ** 2], pk[GEN ** 3], m[0], m[1], so)

    # ---- the step's address over its bytes, the certificate's the cells the check wrote out ----
    pb[1] = 0
    for i in unroll(0, 4):
        pb[GEN ** (1 + i)] = v[GEN ** (10 + i)]
    pb[GEN ** 5] = 0
    hb[1] = 0
    hb[GEN] = v[GEN ** 14]
    hb[GEN ** 2] = v[GEN ** 15]
    hb[GEN ** 3] = 0
    qb[1] = 0
    qb[GEN] = v[GEN ** 16]
    qb[GEN ** 2] = v[GEN ** 17]
    qb[GEN ** 3] = 0
    a1 = bs_absorb(tab, kc, pb, GEN ** 16, GEN ** 64)
    a2 = bs_absorb(tab, a1, kc * GEN ** 180, GEN ** 16, GEN ** 4)
    a3 = bs_absorb(tab, a2, so, GEN ** 16, GEN ** 49856)
    a4 = bs_absorb(tab, a3, kc * GEN ** 176, GEN ** 16, GEN ** 2)
    a5 = bs_absorb(tab, a4, hb, GEN ** 16, GEN ** 32)
    if has == 1:
        a6 = bs_absorb(tab, a5, kc * GEN ** 178, GEN ** 16, GEN ** 2)
        st[0] = bs_absorb(tab, a6, qb, GEN ** 16, GEN ** 32)
    else:
        st[0] = a5
    ad = bs_final(tab, st[0])
    d0 = ad[0]
    d1 = ad[1]

    # ---- the step's key appended at the count ----
    nb = ek_bits()
    hint_witness(sa[0:64], "ekt_sib")
    l0, l1 = ek_leaf(v[1], v[GEN], r0, r1c, d0, d1, v * GEN ** 10)
    e0, e1, nb1 = ek_append(v[GEN ** 8], v[GEN ** 9], nb, sa, l0, l1)

    # ---- the sync fact ----
    fm[1] = EK_KSYNC0
    fm[GEN] = EK_KSYNC1
    fm[GEN ** 2] = v[1]
    fm[GEN ** 3] = v[GEN]
    for i in unroll(0, 4):
        fm[GEN ** (4 + i)] = v[GEN ** (4 + i)]
    fm[GEN ** 8] = v[GEN ** 2]
    fm[GEN ** 9] = v[GEN ** 3]
    fm[GEN ** 10] = d0
    fm[GEN ** 11] = d1
    fm[GEN ** 12] = v[GEN ** 8]
    fm[GEN ** 13] = v[GEN ** 9]
    fm[GEN ** 14] = e0
    fm[GEN ** 15] = e1
    f0, f1 = ek_hcells(fm, 16)
    return f0, f1
