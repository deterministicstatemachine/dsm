# Research build: a resolved SoFi position (DSM Core's `sofi::lineage::derive_resolved`), the trader's register at q
# = p + 1, as one leanVM program over the BLAKE3 instruction. The Rust reference it must agree with is
# crates/vault_step/src/econ_resolved_program.rs (`resolved`), held to the positions Core made and judged
# (research/reserve_vectors/vectors/sofi_resolved.bin).
#
# It is compiled into the economic node program after the SoFi step program (guests/econ_sofi.py), whose functions
# it calls with the creation program's and the step program's, and the stream functions (guests/succ_seg.py: ss_run,
# ss_final, ss_take); the node runs it over the parent carry among its children (crates/aggregation/src/guest.rs,
# `ec_resolve`) and states the carry at q.
#
# A position is Realized when the node proves its vault steps, and only then: its root is the one the trade's own
# settlement gives the trader over the parent's root, tied to those steps (guests/econ_trade.py). Without a vault step
# it is Void, and leaves the parent's root.
#
# What Core establishes when the position is current, and this program does not read: the trader's signature on F, the
# verdicts and route facts that select the outcome, the setups, finality, adoption. What it proves is the position's
# place in the register's history, from the parent carry at p, the same for a swap, a close and a release:
# - C_q, K_root(q)'s value (F in its signed envelope and P, SoFi Amendment S40), hashed to the claim entry the carry
#   states and the next claim names (DSM Amendment A48);
# - F names this P (its precommit id P's) at q; P names the parent's genesis, device and position p, the parent's root
#   as its void root, and the parent's claim as its parent: a conditional parent by the claim entry the parent carry
#   states, a single-root parent by its envelope digest, the parent claim's bytes hinted once and hashed both ways (its
#   entry digest the parent carry's claim, its envelope digest P's reference);
# - the root installed: Void the parent's, Realized P's realize root, which is the trade's (`tr_trade`).
# The carry inherits the parent's authority fact and writes q's leaf into the parent's history. A Realized position
# states its vaults' creations (`or_trade`), in its step's statement as in its carry's, so the next step, which names
# this step's digest as its proof before, names them too.

RV_HCELLS = RV_HCELLS_PLACEHOLDER
RV_PCELLS = RV_PCELLS_PLACEHOLDER
RV_PLEN = RV_PLEN_PLACEHOLDER
# The streams the program's hashes begin from, by number: 0 the storage cell entry, 1 the claim envelope, 2 the
# precommit id.
RV_ENT0 = RV_ENT0_PLACEHOLDER
RV_ENV0 = RV_ENV0_PLACEHOLDER
RV_PID0 = RV_PID0_PLACEHOLDER
# The envelopes the program reads, each as the cell holding its bytes (zero after them): C_q's (4 bytes), F's signed
# envelope with its body class (6), F's body (4), P (4), a single-root and a conditional parent reference (4).
RV_ENV_HELD = RV_ENV_HELD_PLACEHOLDER
RV_ENV_SIGNED = RV_ENV_SIGNED_PLACEHOLDER
RV_ENV_F = RV_ENV_F_PLACEHOLDER
RV_ENV_P = RV_ENV_P_PLACEHOLDER
RV_ENV_SINGLE = RV_ENV_SINGLE_PLACEHOLDER
RV_ENV_COND = RV_ENV_COND_PLACEHOLDER

# ---- body ----


def rv_start(t: Const):
    # Stream t's start (RV_ENT0, RV_ENV0, RV_PID0).
    k = HeapBuf(SS_SW)
    for i in unroll(0, SS_SW):
        if const(t == 0):
            k[GEN ** i] = RV_ENT0[i]
        if const(t == 1):
            k[GEN ** i] = RV_ENV0[i]
        if const(t == 2):
            k[GEN ** i] = RV_PID0[i]
    return k


def rv_hash(t: Const, src, x, ln):
    # H(tag t ‖ 0 ‖ the bytes [x, x + L) of the cells src), ln = g^L: two cells.
    st = ss_run(rv_start(t), src, x, ln)
    d = ss_final(st)
    return d


def rv_head(src, x, n: Const):
    # The cell holding the n bytes at x (n <= 16) and zero bytes after them.
    o, jn, em = ss_take(src, x, GEN ** n, 1)
    return ss_head_of(o[1], n)


def rv_d32(src, x):
    # The 32 bytes at x as their two cells.
    o, jn, em = ss_take(src, x, GEN ** 32, 1)
    return o[1], o[GEN]


def rv_u32(src, x):
    # g^v for the big-endian u32 v at x, v under 2^21.
    o, jn, em = ss_take(src, x, GEN ** 4, 1)
    w = ss_bytes(o[1])
    assert w[0] == 1
    assert log(w[1]) < 32
    return w[3] * ss_p256(w[2]) * ss_p256(ss_p256(w[1]))


def rv_u64(src, x, d, nib):
    # The 8 bytes at x are the 16-digit integer d, big-endian.
    m = HeapBuf(16)
    put_u64_be(m, 0, d, nib)
    cr_cmp(src, x, m, 8)
    return


def rv_p32(y):
    # y^32.
    z = y * y
    z = z * z
    z = z * z
    z = z * z
    return z * z


def rv_resolved(pv, pd0, pd1, own, vx, real, two, org):
    # The carry at q from the parent carry pv (its statement digest pd0, pd1), in own's 38 cells. The parent is a
    # carry owing nothing. The node's vault steps are at vx: one when real is 1, a second when two is 1; their vaults'
    # creations at org, two cells each (guests/econ_origin.py), the second's zeros without a second step.
    assert pv[1] == 3
    assert pv[GEN ** 32] == 0
    assert pv[GEN ** 33] == 0
    nib = nib_table()
    cond = hint_witness("rv_cond")
    assert cond * cond == cond
    # p, the parent's position, and q = p + 1.
    pd = es_digits(16)
    assert int_limb(pd, nib, 16) == pv[GEN ** 1]
    one = HeapBuf(1)
    one[1] = GEN
    qd = HeapBuf(16)
    add_digits(pd, 16, one, 1, qd, 16, 1)

    # ---- C_q = env ‖ u32 |F| ‖ F ‖ u32 |P| ‖ P, its entry digest the claim ----
    ha = HeapBuf(RV_HCELLS)
    hint_witness(ha[0:RV_HCELLS], "rv_held")
    assert ha[1] == 0
    x0 = GEN ** 16
    assert rv_head(ha, x0, 4) == RV_ENV_HELD
    gf = rv_u32(ha, x0 * GEN ** 4)
    xf = x0 * GEN ** 8
    xp4 = xf * gf
    gpl = rv_u32(ha, xp4)
    xp = xp4 * GEN ** 4
    gla = GEN ** 12 * gf * gpl
    ss_le(x0 * gla, GEN ** (16 * RV_HCELLS - 16))
    ce = rv_hash(0, ha, x0, gla)

    # ---- F: its signed envelope's head, its body naming P's id, at q ----
    assert rv_head(ha, xf, 6) == RV_ENV_SIGNED
    xb = xf * GEN ** 10
    assert rv_head(ha, xb, 4) == RV_ENV_F
    fp0, fp1 = rv_d32(ha, xb * GEN ** 4)
    gn = rv_u32(ha, xb * GEN ** 36)
    xm = xb * GEN ** 40 * rv_p32(gn)
    gm = rv_u32(ha, xm)
    g8 = gm * gm
    g8 = g8 * g8
    g8 = g8 * g8
    xq = xm * GEN ** 4 * rv_p32(gm) * g8
    rv_u64(ha, xq, qd, nib)

    # ---- P: the parent's genesis, device and position; its parent reference the parent's claim ----
    assert rv_head(ha, xp, 4) == RV_ENV_P
    ss_d32(ha, xp * GEN ** 4, pv[GEN ** 4], pv[GEN ** 5])
    ss_d32(ha, xp * GEN ** 36, pv[GEN ** 6], pv[GEN ** 7])
    rv_u64(ha, xp * GEN ** 68, pd, nib)
    xr = xp * GEN ** 76
    pe = HeapBuf(RV_PCELLS)
    if cond == 1:
        # A conditional parent: the claim entry the parent carry states.
        assert rv_head(ha, xr, 4) == RV_ENV_COND
        ss_d32(ha, xr * GEN ** 36, pv[GEN ** 30], pv[GEN ** 31])
    else:
        # A single-root parent, named by its claim's envelope digest: the claim's bytes, whose entry digest is the
        # parent carry's claim.
        assert rv_head(ha, xr, 4) == RV_ENV_SINGLE
        hint_witness(pe[0:RV_PCELLS], "rv_penv")
        assert pe[1] == 0
        en = rv_hash(0, pe, GEN ** 16, GEN ** RV_PLEN)
        assert en[0] == pv[GEN ** 30]
        assert en[1] == pv[GEN ** 31]
        cr = rv_hash(1, pe, GEN ** 16, GEN ** RV_PLEN)
        ss_d32(ha, xr * GEN ** 4, cr[0], cr[1])
    xe = xr * GEN ** 36 * (cond * (GEN ** 32 + 1) + 1)
    e0, e1 = rv_d32(ha, xe)
    gl = rv_u32(ha, xe * GEN ** 32)
    xl = xe * GEN ** 36
    xz = xl * bs_p64(gl) * rv_p32(gl)
    rz0, rz1 = rv_d32(ha, xz)
    # P's void root is the parent's root.
    ss_d32(ha, xz * GEN ** 32, pv[GEN ** 10], pv[GEN ** 11])
    # F names this P.
    pi = rv_hash(2, ha, xp, gpl)
    assert pi[0] == fp0
    assert pi[1] == fp1

    # ---- the root installed: Void the parent's, Realized P's realize root, the one its trade gives ----
    rt = StackBuf(2)
    og = StackBuf(2)
    if real == 1:
        tr_trade(pv, vx, two, e0, e1, rz0, rz1, qd, nib)
        rt[0] = rz0
        rt[1] = rz1
        t0, t1 = or_trade(org)
        og[0] = t0
        og[1] = t1
    else:
        rt[0] = pv[GEN ** 10]
        rt[1] = pv[GEN ** 11]
        og[0] = 0
        og[1] = 0

    # ---- the step at q, as the transition's (its statement digest the carry's proof), and the carry ----
    ps = HeapBuf(40)
    ps[1] = 2
    ps[GEN] = int_limb(qd, nib, 16)
    for i in unroll(2, 8):
        ps[GEN ** i] = pv[GEN ** i]
    ps[GEN ** 8] = pv[GEN ** 10]
    ps[GEN ** 9] = pv[GEN ** 11]
    ps[GEN ** 10] = rt[0]
    ps[GEN ** 11] = rt[1]
    ps[GEN ** 12] = pv[GEN ** 30]
    ps[GEN ** 13] = pv[GEN ** 31]
    ps[GEN ** 14] = pv[GEN ** 28]
    ps[GEN ** 15] = pv[GEN ** 29]
    ps[GEN ** 16] = e0
    ps[GEN ** 17] = e1
    ps[GEN ** 18] = 0
    ps[GEN ** 19] = 0
    ps[GEN ** 20] = pv[GEN ** 24]
    ps[GEN ** 21] = pv[GEN ** 25]
    for i in unroll(22, 26):
        ps[GEN ** i] = 0
    ps[GEN ** 26] = pd0
    ps[GEN ** 27] = pd1
    for i in unroll(28, 34):
        ps[GEN ** i] = 0
    # The history before is the parent's own, which cells 26-27 name: the step's statement is its carry's alone
    # (econ_resolved_program::step_of), so the payer states it from the carry.
    ps[GEN ** 34] = 0
    ps[GEN ** 35] = 0
    ps[GEN ** 36] = og[0]
    ps[GEN ** 37] = og[1]
    ps[GEN ** 38] = 0
    ps[GEN ** 39] = 0
    sd = ef_chunk(ps, 0, GEN ** 10, 32, 10)
    own[1] = 3
    for i in unroll(1, 20):
        own[GEN ** i] = ps[GEN ** i]
    own[GEN ** 20] = 0
    own[GEN ** 21] = 0
    own[GEN ** 22] = 0
    own[GEN ** 23] = 0
    own[GEN ** 24] = pv[GEN ** 24]
    own[GEN ** 25] = pv[GEN ** 25]
    own[GEN ** 26] = pd0
    own[GEN ** 27] = pd1
    own[GEN ** 28] = sd[0]
    own[GEN ** 29] = sd[1]
    own[GEN ** 30] = ce[0]
    own[GEN ** 31] = ce[1]
    own[GEN ** 32] = 0
    own[GEN ** 33] = 0
    # q's leaf (the register, q, C_q's entry, the root installed) written into the parent's history.
    he = HeapBuf(11)
    for i in unroll(0, 6):
        he[GEN ** i] = pv[GEN ** (2 + i)]
    he[GEN ** 6] = ps[GEN]
    he[GEN ** 7] = ce[0]
    he[GEN ** 8] = ce[1]
    he[GEN ** 9] = rt[0]
    he[GEN ** 10] = rt[1]
    h0, h1 = hx_fixed(he, pv[GEN ** 34], pv[GEN ** 35])
    own[GEN ** 34] = h0
    own[GEN ** 35] = h1
    own[GEN ** 36] = og[0]
    own[GEN ** 37] = og[1]
    return
