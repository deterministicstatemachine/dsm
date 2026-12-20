# Research build: the setups a SoFi conditional position's validation fetches, one leg a segment (the validation
# fetch's first piece). Core reads each leg's setup with sofi::publication::recognize_setup under the leg's setup
# reference, conformance item 7 compares it with P (conformance.rs), and validation's setup_signed and setup_valid
# (validation.rs) compare it with P's trader and key and require the claim the trader's lineage accepted at the
# setup's position to be the one the setup names. This file is the program; it is built from the exercise reader's
# source (the claim program's streams and checks, SPX256f's check, as_take, as_at, ss_hash) and the history
# accumulator's functions (hx_leaf, hx_node, hx_bits), with this file's constants and functions after them.
#
# A segment reads one leg, P's legs in P's order. Its bytes, hinted into one copy of cells (src, byte 0 at cell 0's
# first byte, cell 0 zero):
#   bytes 16 .. 274:     the setup envelope's head, body and tail: 00 5c 00 01, 00 36 (the body's class), 242 (the
#                        body's length), the body: 00 36 00 01, G, DevID, position u64, vault id, claim ref, setup root,
#                        00 02 (SPX256f, the one algorithm Core's sigalg::public_key_len knows), 00 00 00 40 (its key's
#                        length), the key; then 00 02 and 49,856, the signature's algorithm and length
#   bytes 288 .. 50,425: the single-root claim the trader's lineage accepted at the setup's position (50,137 bytes,
#                        a SPX256f claim's length), read when the checks before it pass and the setup is before P
# Every rule recognize_setup and SofiSetupBody::decode apply is checked here: the signed object's class and schema,
# its body class, the body's length (the body's fields are fixed, so 242 is the only length that decodes without
# trailing bytes), the body's class and schema, the key's algorithm (known) and length (that algorithm's), the
# envelope's algorithm (the body's), the signature's length and the signature, verified in the segment under the
# body's own key over m_setup. The signature's bytes are the ones the check writes; the setup's cell-entry id takes
# the envelope's bytes before them from src and theirs from those cells, so the envelope is hashed once, whole: the
# setups' entry ids go into a plain BLAKE3 the fact states, for acceptance to compare with the bytes the storage
# nodes hold under each setup reference. The setup reference rho is the body's; the leg's (vault id, parent root,
# rho) item, the vault id and parent root hinted, goes into the legs' plain BLAKE3, which the fact states for the
# carry to compare with P's (F_claim's legs digest): so the setup read for leg j is the one P's leg j names.
#
# What each leg sets, as Core decides it:
#   conformance (item 7): the setup names another genesis or device than P's, another vault than the leg's, or a
#     position not before P's;
#   validation (SetupNotThisTrader, SetupNotThisVault, SetupSignature, SetupClaimRefIsNotTheAcceptedClaim): another
#     genesis or device, another vault, another key than P's; else, with the setup before P, the claim at the
#     setup's position (its history leaf (network, G, DevID, position, its cell-entry id, its root) under the history
#     root P's trader's carry states, an ancestry witness of 32 levels) has another reference than the setup names.
# The validation bit means something only when the conformance bit is clear (Core's ladder takes conformance first).
# The claim's two digests are two names Core defines over the same bytes, neither derived from the other: its
# cell-entry id (what the history leaf holds) and its envelope digest (the reference the setup names). As rho and
# m_setup over a setup body, each is taken once.
# The history is the fixed tree of 32 levels while its positions are below 2^32, of 64 from 2^32 on: the prover says
# which, and the witness of one height folds to no root of the other.
#
# A setup at a resolved conditional SoFi position (SoFi Amendment S40): the lineage accepted there C_q =
# derive::resolution_claim(P', F'), which Core derives from the 0x007A claim K_root(q) holds and never reads out of a
# register (sofi::lineage::derive_resolved); the setup's claim reference is compared with claim_ref(C_q). The leg's
# segment leaves the read pending, and the segments after it (su_cseg) read the 0x007A claim as the claim program
# reads it (its steps, its five lazy streams, a variable source buffer of hinted chunks, the claim's length the bytes'
# own), its state's digest carried in this state between them. F''s signature is not verified again: the claim is the
# one the history holds at q (its cell-entry id in the history leaf, checked at the read's end), which Core accepted
# with it verified; its bytes go into the claim's cell-entry id from the claim's cells. At the read's end C_q's 172
# bytes (hinted) are checked field by field against the read (G, DevID, F''s position, F''s identity, the realize and
# void roots, after the class 0x003A and schema 1) and their envelope digest compared with the setup's reference.
# That q is resolved (not UnresolvedSofi, which Core reports as PredecessorHasNotSelected) and the root its leaf holds
# the one it selected are S1's: the carry that admitted q.
# ======================================================================== sofi setups: constants
# The state between two segments, SU_STW cells: the legs read (g^j), G, DevID, P's position (its cell), P's key, the
# network, the history root, the conformance bit, the validation bit, the legs' stream, the setups' entry ids'
# stream; F's identity's two cells (the challenge and weight of the closure setups' fingerprint) and that fingerprint;
# while a claim at a resolved SoFi position is read (in the segments after its leg's): the pending bit, the claim
# reference the setup names, the setup's position (its cell) and the claim read's state digest (the claim program's).
SU_J = 0
SU_G = 1
SU_D = 3
SU_PPOS = 5
SU_KEY = 6
SU_N = 10
SU_H = 12
SU_CF = 14
SU_VB = 15
SU_LS = 16
SU_SE = 17
SU_Z = 18
SU_AL = 19
SU_FPS = 20
SU_PQ = 21
SU_CR = 22
SU_QP = 24
SU_SCD = 25
SU_STW = 27
# The state's fields the first segment takes from the prover (G .. the history root).
SU_PF = 15
# The cells of a segment's bytes; the claim's first byte and its length; C_q's buffer's cells (its 172 bytes from byte
# 16, cell 0 zero, room for the realignment's reads past it).
SU_CQC = 14
SU_NB = 3154
SU_CLAIM_AT = 288
SU_CLAIM = 50137
# The constants block: a plain BLAKE3's stream, the cell-entry id's, a single-root claim's envelope digest's, rho's,
# m_setup's.
XU_E0 = 0
XU_ID0 = 48
XU_CL0 = 96
XU_SR0 = 144
XU_SS0 = 192
SU_KB = 240
SU_DW = 2 + SU_STW + 2 * SS_SW
SU_STATE0 = SU_STATE0_PLACEHOLDER
SU_STATE1 = SU_STATE1_PLACEHOLDER
SU_START0 = SU_START0_PLACEHOLDER
SU_START1 = SU_START1_PLACEHOLDER
# The fact's key: H(DSM/economic-proof/sofi-setups/v1 || 0).
SU_KFACT0 = SU_KFACT0_PLACEHOLDER
SU_KFACT1 = SU_KFACT1_PLACEHOLDER
# ======================================================================== sofi setups: functions


def su_consts():
    kb = HeapBuf(SU_KB)
    for i in unroll(0, SS_SW):
        kb[GEN ** (XU_E0 + i)] = SS_E0[i]
        kb[GEN ** (XU_ID0 + i)] = SC_ID0[i]
        kb[GEN ** (XU_CL0 + i)] = EX_CL0[i]
        kb[GEN ** (XU_SR0 + i)] = EX_SR0[i]
        kb[GEN ** (XU_SS0 + i)] = EX_SS0[i]
    return kb


def su_ne2(a0, a1, b0, b1):
    # 1 when the digests (a0, a1) and (b0, b1) differ, 0 when they are equal: the prover says which, and for a
    # difference names the cell (k) and the inverse of the difference there.
    ne = hint_witness("su_ne")
    assert ne * ne == ne
    if ne == 0:
        assert a0 == b0
        assert a1 == b1
    else:
        k = hint_witness("su_nk")
        assert k * k == k
        x = hint_witness("su_ni")
        assert (a0 + b0 + k * (a0 + b0 + a1 + b1)) * x == 1
    return ne


@inline
def su_or(a, b):
    # a or b, each 0 or 1.
    return a + b + a * b


def su_lt8(a, b, eq_ok):
    # a < b as eight big-endian bytes (a[g^i] = g^(byte i)), or a == b when eq_ok is 1: the prover names the first
    # byte they differ at (8 when none does).
    jg = hint_witness("su_j")
    assert log(jg) < 9
    if jg != 1:
        for ig in mul_range(1, jg):
            assert a[ig] == b[ig]
    if jg == GEN ** 8:
        assert eq_ok == 1
    else:
        ss_le(a[jg] * GEN, b[jg])
    return 1


def su_items(st, a0, a1, b0, b1, c0, c1):
    # The stream st after the 96 bytes of the three digests (a0, a1), (b0, b1), (c0, c1).
    lb = HeapBuf(8)
    lb[1] = 0
    lb[GEN] = a0
    lb[GEN ** 2] = a1
    lb[GEN ** 3] = b0
    lb[GEN ** 4] = b1
    lb[GEN ** 5] = c0
    lb[GEN ** 6] = c1
    lb[GEN ** 7] = 0
    o = ss_run(st, lb, GEN ** 16, GEN ** 96)
    return o


def su_bits64(q):
    # q's 64 binary digits, low first, each pinned Boolean; they rebuild q's position cell.
    b = HeapBuf(64)
    hint_witness(b[0:64], "hx_bits64")
    for l in unroll(0, 64):
        b[GEN ** l] = b[GEN ** l] * b[GEN ** l]
    p = 0
    for k in unroll(0, 16):
        p = p + (b[GEN ** (4 * k)] + b[GEN ** (4 * k + 1)] * 2 + b[GEN ** (4 * k + 2)] * 4 + b[GEN ** (4 * k + 3)] * 8) * GEN ** (4 * k)
    assert p == q
    return b


def su_item1(st, a0, a1):
    # The stream st after the 32 bytes of the digest (a0, a1).
    lb = HeapBuf(4)
    lb[1] = 0
    lb[GEN] = a0
    lb[GEN ** 2] = a1
    lb[GEN ** 3] = 0
    o = ss_run(st, lb, GEN ** 16, GEN ** 32)
    return o


def su_member(e, h0, h1):
    # The history leaf of the entry e (eleven cells) at its position q is under the root (h0, h1): the tree of 32
    # levels (q < 2^32) or of 64, as the prover says, the siblings from the leaf up hinted.
    s = HeapBuf(2 * HX_TOP)
    n = StackBuf(2 * HX_TOP + 2)
    hi = hint_witness("su_hi")
    assert hi * hi == hi
    t0, t1 = hx_leaf(e)
    n[0] = t0
    n[1] = t1
    if hi == 0:
        b = hx_bits(e[GEN ** 6])
        hint_witness(s[0:64], "su_sib")
        for l in unroll(0, HX_DEPTH):
            bl = b[GEN ** l]
            s0 = s[GEN ** (2 * l)]
            s1 = s[GEN ** (2 * l + 1)]
            y0 = n[2 * l] + s0
            y1 = n[2 * l + 1] + s1
            t0, t1 = hx_node(n[2 * l] + bl * y0, n[2 * l + 1] + bl * y1, s0 + bl * y0, s1 + bl * y1)
            n[2 * l + 2] = t0
            n[2 * l + 3] = t1
        assert n[2 * HX_DEPTH] == h0
        assert n[2 * HX_DEPTH + 1] == h1
    else:
        b = su_bits64(e[GEN ** 6])
        hint_witness(s[0 : 2 * HX_TOP], "su_sib")
        for l in unroll(0, HX_TOP):
            bl = b[GEN ** l]
            s0 = s[GEN ** (2 * l)]
            s1 = s[GEN ** (2 * l + 1)]
            y0 = n[2 * l] + s0
            y1 = n[2 * l + 1] + s1
            t0, t1 = hx_node(n[2 * l] + bl * y0, n[2 * l + 1] + bl * y1, s0 + bl * y0, s1 + bl * y1)
            n[2 * l + 2] = t0
            n[2 * l + 3] = t1
        assert n[2 * HX_TOP] == h0
        assert n[2 * HX_TOP + 1] == h1
    return 1


def su_digest(kb, s):
    # The digest of the state s: its cells (the legs' stream pointer as zero) and the legs' stream's cells.
    b = HeapBuf(SU_DW + 2)
    b[1] = 0
    b[GEN] = SU_STATE0
    b[GEN ** 2] = SU_STATE1
    for i in unroll(0, SU_STW):
        if const(((i + 256 - SU_LS) // 256) * (1 - (i + 256 - SU_SE - 1) // 256) == 1):
            b[GEN ** (3 + i)] = 0
        else:
            b[GEN ** (3 + i)] = s[GEN ** i]
    for k in unroll(0, 2):
        sk = s[GEN ** (SU_LS + k)]
        bk = b * GEN ** (3 + SU_STW + k * SS_SW)
        for xi in mul_range(1, GEN ** SS_SW):
            bk[xi] = sk[xi]
    b[GEN ** (SU_DW + 1)] = 0
    d0, d1 = ss_hash(kb, b, GEN ** (16 * SU_DW))
    return d0, d1


def su_lseg():
    # One segment proof's work: leg j's setup and, when its checks before it pass, the claim at its position, from
    # the state the previous segment's digest names (or the start, P's fields the prover's), to the digest of the
    # state after it or, the last, the fact.
    fi = hint_witness("su_first")
    la = hint_witness("su_last")
    assert fi * fi == fi
    assert la * la == la
    s = HeapBuf(SU_STW)
    t = HeapBuf(SU_STW)
    pf = HeapBuf(SU_PF)
    raw = HeapBuf(SU_STW)
    sw = HeapBuf(2 * SS_SW)
    src = HeapBuf(SU_NB)
    lg = HeapBuf(4)
    sa = HeapBuf(8)
    sb = HeapBuf(8)
    e = HeapBuf(11)
    io = StackBuf(2)
    kb = su_consts()
    if fi == 1:
        hint_witness(pf[0:SU_PF], "su_p")
        for i in unroll(0, SU_STW):
            if const(i == SU_J):
                s[GEN ** i] = 1
            elif const(((i + 256 - SU_LS) // 256) * (1 - (i + 256 - SU_SE - 1) // 256) == 1):
                s[GEN ** i] = kb * GEN ** XU_E0
            elif const(((i + 256 - SU_CF) // 256) * (1 - (i + 256 - SU_VB - 1) // 256) == 1):
                s[GEN ** i] = 0
            elif const(i == SU_FPS):
                s[GEN ** i] = 1
            elif const(((i + 256 - SU_Z) // 256) * (1 - (i + 256 - SU_AL - 1) // 256) == 1):
                s[GEN ** i] = pf[GEN ** (i - 5)]
            elif const(((i + 256 - SU_PQ) // 256) * (1 - (i + 256 - SU_SCD - 2) // 256) == 1):
                s[GEN ** i] = 0
            else:
                s[GEN ** i] = pf[GEN ** (i - 1)]
        io[0] = SU_START0
        io[1] = SU_START1
    else:
        hint_witness(raw[0:SU_STW], "su_s0")
        hint_witness(sw[0 : 2 * SS_SW], "su_sw")
        for i in unroll(0, SU_STW):
            if const(i == SU_LS):
                s[GEN ** i] = sw
            elif const(i == SU_SE):
                s[GEN ** i] = sw * GEN ** SS_SW
            else:
                s[GEN ** i] = raw[GEN ** i]
        d0, d1 = su_digest(kb, s)
        io[0] = d0
        io[1] = d1
    hint_witness(src[0:SU_NB], "su_src")
    assert src[1] == 0
    # No claim read pending from the leg before.
    assert s[GEN ** SU_PQ] == 0
    # The signed object's head (0x005c, schema 1, a setup body of 242 bytes), the body's class and schema, G, DevID,
    # its position, its vault, the claim it names, SPX256f's algorithm and a key of 64 bytes, the object's tail (the
    # body's algorithm, SPX256f's signature length); rho and m_setup over the body; the signature under the body's own
    # key, written to the cells the setup's entry id reads.
    w0 = as_at(src, GEN ** 16)
    assert w0[0] == 1
    assert w0[1] == GEN ** 92
    assert w0[2] == 1
    assert w0[3] == GEN
    assert w0[4] == 1
    assert w0[5] == GEN ** 54
    bl = sc_u32(w0, 6)
    assert bl == GEN ** 242
    assert w0[10] == 1
    assert w0[11] == GEN ** 54
    assert w0[12] == 1
    assert w0[13] == GEN
    g = as_take(src, GEN ** 30, GEN ** 2)
    d = as_take(src, GEN ** 62, GEN ** 2)
    wp = as_at(src, GEN ** 94)
    vt = as_take(src, GEN ** 102, GEN ** 2)
    cr = as_take(src, GEN ** 134, GEN ** 2)
    wa = as_at(src, GEN ** 198)
    assert wa[0] == 1
    assert wa[1] == GEN ** 2
    assert wa[2] == 1
    assert wa[3] == 1
    assert wa[4] == 1
    assert wa[5] == GEN ** 64
    ky = as_take(src, GEN ** 204, GEN ** 4)
    wt = as_at(src, GEN ** 268)
    assert wt[0] == 1
    assert wt[1] == GEN ** 2
    assert wt[2] == 1
    assert wt[3] == 1
    assert wt[4] == GEN ** 194
    assert wt[5] == GEN ** 192
    # A setup the closure carries (su_cl) the exercise reader verified and hashed: its rho is the prover's here, and
    # its element goes into the closure setups' fingerprint, which the carry compares with the exercise's. Any other
    # is verified and hashed here.
    cl = hint_witness("su_cl")
    assert cl * cl == cl
    rho = StackBuf(2)
    eid = StackBuf(2)
    if cl == 0:
        rh = as_d(kb, XU_SR0, src, GEN ** 26, 242)
        ms = as_d(kb, XU_SS0, src, GEN ** 26, 242)
        so = bs_sigbuf()
        sx_verify(ky[1], ky[GEN], ky[GEN ** 2], ky[GEN ** 3], ms[0], ms[1], so / GEN)
        es = ss_run(kb * GEN ** XU_ID0, src, GEN ** 16, GEN ** 258)
        es2 = ss_run(es, so / GEN ** 4, GEN ** 64, GEN ** SC_SIG)
        ed = ss_final(es2)
        rho[0] = rh[0]
        rho[1] = rh[1]
        eid[0] = ed[0]
        eid[1] = ed[1]
    else:
        hint_witness(rho, "su_rho")
        eid[0] = 0
        eid[1] = 0
    # The leg: its vault id and parent root (the prover's; the legs' digest the carry compares with P's binds them).
    hint_witness(lg[0:4], "su_leg")
    # The checks against P and the leg.
    tb = su_or(su_ne2(g[1], g[GEN], s[GEN ** SU_G], s[GEN ** (SU_G + 1)]), su_ne2(d[1], d[GEN], s[GEN ** SU_D], s[GEN ** (SU_D + 1)]))
    vb = su_ne2(vt[1], vt[GEN], lg[1], lg[GEN])
    kx = su_or(su_ne2(ky[1], ky[GEN], s[GEN ** SU_KEY], s[GEN ** (SU_KEY + 1)]), su_ne2(ky[GEN ** 2], ky[GEN ** 3], s[GEN ** (SU_KEY + 2)], s[GEN ** (SU_KEY + 3)]))
    # The setup's position against P's: the prover says whether it is before P, and the bytes show it.
    pw = ss_bytes(s[GEN ** SU_PPOS])
    for i in unroll(0, 8):
        sa[GEN ** i] = wp[i]
        sb[GEN ** i] = pw[7 - i]
    for i in unroll(8, 16):
        assert pw[i] == 1
    late = hint_witness("su_late")
    assert late * late == late
    if late == 0:
        lt0 = su_lt8(sa, sb, 0)
    else:
        lt1 = su_lt8(sb, sa, 1)
    pc = 0
    for i in unroll(0, 8):
        pc = pc + wp[16 + i] * GEN ** (8 * (7 - i))
    al = s[GEN ** SU_AL]
    a2 = al * al
    el = ex_phi6(al, rho[0], rho[1], ky[1], ky[GEN], ky[GEN ** 2], ky[GEN ** 3]) + a2 * a2 * a2 * ex_phi9(al, g[1], g[GEN], d[1], d[GEN], pc, vt[1], vt[GEN], cr[1], cr[GEN])
    fq = 1 + cl * (s[GEN ** SU_Z] + el + 1)
    need = (1 + tb) * (1 + vb) * (1 + kx) * (1 + late)
    cm = StackBuf(1)
    pq = StackBuf(1)
    if need == 1:
        cq = hint_witness("su_cq")
        assert cq * cq == cq
        pq[0] = cq
    else:
        pq[0] = 0
    if need * (1 + pq[0]) == 1:
        # The claim the lineage accepted at the setup's position: its history leaf under the carry's history root,
        # and its reference against the one the setup names.
        cid = as_d(kb, XU_ID0, src, GEN ** SU_CLAIM_AT, SU_CLAIM)
        crf = as_d(kb, XU_CL0, src, GEN ** SU_CLAIM_AT, SU_CLAIM)
        rt = StackBuf(2)
        hint_witness(rt, "su_root")
        e[1] = s[GEN ** SU_N]
        e[GEN] = s[GEN ** (SU_N + 1)]
        e[GEN ** 2] = s[GEN ** SU_G]
        e[GEN ** 3] = s[GEN ** (SU_G + 1)]
        e[GEN ** 4] = s[GEN ** SU_D]
        e[GEN ** 5] = s[GEN ** (SU_D + 1)]
        e[GEN ** 6] = pc
        e[GEN ** 7] = cid[0]
        e[GEN ** 8] = cid[1]
        e[GEN ** 9] = rt[0]
        e[GEN ** 10] = rt[1]
        mb = su_member(e, s[GEN ** SU_H], s[GEN ** (SU_H + 1)])
        cm[0] = su_ne2(crf[0], crf[1], cr[1], cr[GEN])
    else:
        cm[0] = 0
    ls = su_items(s[GEN ** SU_LS], lg[1], lg[GEN], lg[GEN ** 2], lg[GEN ** 3], rho[0], rho[1])
    se = su_item1(s[GEN ** SU_SE], eid[0], eid[1])
    for i in unroll(0, SU_STW):
        if const(i == SU_J):
            t[GEN ** i] = s[GEN ** i] * GEN
        elif const(i == SU_CF):
            t[GEN ** i] = su_or(s[GEN ** i], su_or(tb, su_or(vb, late)))
        elif const(i == SU_VB):
            t[GEN ** i] = su_or(s[GEN ** i], su_or(su_or(tb, vb), su_or(kx, cm[0])))
        elif const(i == SU_LS):
            t[GEN ** i] = ls
        elif const(i == SU_SE):
            t[GEN ** i] = se
        elif const(i == SU_FPS):
            t[GEN ** i] = s[GEN ** i] * fq
        elif const(i == SU_PQ):
            t[GEN ** i] = pq[0]
        elif const(i == SU_CR):
            t[GEN ** i] = pq[0] * cr[1]
        elif const(i == SU_CR + 1):
            t[GEN ** i] = pq[0] * cr[GEN]
        elif const(i == SU_QP):
            t[GEN ** i] = pq[0] * pc
        elif const(i == SU_SCD):
            t[GEN ** i] = pq[0] * SC_START0
        elif const(i == SU_SCD + 1):
            t[GEN ** i] = pq[0] * SC_START1
        else:
            t[GEN ** i] = s[GEN ** i]
    oa, ob = su_out(kb, t, la)
    return fi, la, io[0], io[1], oa, ob


def su_out(kb, t, la):
    # The digest of the state t or, the last segment, the fact (no claim read pending).
    fb = HeapBuf(27)
    oo = StackBuf(2)
    if la == 1:
        assert t[GEN ** SU_PQ] == 0
        ld = ss_final(t[GEN ** SU_LS])
        sd = ss_final(t[GEN ** SU_SE])
        fb[1] = 0
        fb[GEN] = SU_KFACT0
        fb[GEN ** 2] = SU_KFACT1
        for i in unroll(0, 2):
            fb[GEN ** (3 + i)] = t[GEN ** (SU_N + i)]
            fb[GEN ** (5 + i)] = t[GEN ** (SU_G + i)]
            fb[GEN ** (7 + i)] = t[GEN ** (SU_D + i)]
            fb[GEN ** (14 + i)] = t[GEN ** (SU_H + i)]
            fb[GEN ** (16 + i)] = ld[i]
        fb[GEN ** 9] = t[GEN ** SU_PPOS]
        for i in unroll(0, 4):
            fb[GEN ** (10 + i)] = t[GEN ** (SU_KEY + i)]
        fb[GEN ** 18] = t[GEN ** SU_J]
        fb[GEN ** 19] = t[GEN ** SU_CF]
        fb[GEN ** 20] = t[GEN ** SU_VB]
        fb[GEN ** 21] = sd[0]
        fb[GEN ** 22] = sd[1]
        fb[GEN ** 23] = t[GEN ** SU_Z]
        fb[GEN ** 24] = t[GEN ** SU_AL]
        fb[GEN ** 25] = t[GEN ** SU_FPS]
        fb[GEN ** 26] = 0
        e0, e1 = ss_hash(kb, fb, GEN ** (16 * 25))
        oo[0] = e0
        oo[1] = e1
    else:
        o0, o1 = su_digest(kb, t)
        oo[0] = o0
        oo[1] = o1
    return oo[0], oo[1]


def su_fsig(src, kb, s, t):
    # The claim at a setup's SoFi position: F''s signature, its bytes left to the claim's cell-entry id's lazy stream
    # (from the claim's cells) and not verified again (the history holds the claim Core accepted with it verified).
    # F''s envelope ends with it, where its length said.
    p = s[1]
    assert s[GEN ** SC_AT] == GEN ** ST_FSIG
    p2 = p * GEN ** SC_SIG
    assert p2 == s[GEN ** SC_FE]
    sc_ctl(t, p2, GEN ** ST_PHEAD, 1)
    sc_keep(s, t, 0, 0, 0, 0, 0, 0)
    return 1


def su_csteps(src, kb, sts, n):
    # The claim program's steps (sc_steps), F''s signature's arm su_fsig's.
    for ig in mul_range(1, n):
        i2 = ig * ig
        i4 = i2 * i2
        i8 = i4 * i4
        i16 = i8 * i8
        i32 = i16 * i16
        i64 = i32 * i32
        s = sts * i64 * i64
        t = s * GEN ** 128
        op = hint_witness("sc_op")
        assert log(op) < SC_NARMS
        done = match(log(op), range(0, 1), lambda k: sc_head(src, kb, s, t), range(1, 2), lambda k: sc_list(src, s, t, 32, ST_SET, ST_ATTH), range(2, 3), lambda k: sc_atth(src, kb, s, t), range(3, 4), lambda k: sc_list(src, s, t, 40, ST_ATT, ST_FTAIL), range(4, 5), lambda k: sc_ftail(src, kb, s, t), range(5, 6), lambda k: su_fsig(src, kb, s, t), range(6, 7), lambda k: sc_phead(src, kb, s, t), range(7, 8), lambda k: sc_list(src, s, t, 96, ST_LEGS, ST_PTAIL), range(8, 9), lambda k: sc_ptail(src, kb, s, t))
    return 1


def su_cseg():
    # One segment proof's work reading the claim at a SoFi setup position (the read su_lseg left pending): the claim
    # program's steps from the read's state this state names (or the claim's start), over the claim's bytes from
    # there, to the read's next state or, at the claim's end, its membership in the history and C_q's reference
    # against the setup's.
    la = hint_witness("su_last")
    c0 = hint_witness("sc_c0")
    nch = hint_witness("sc_nch")
    n = hint_witness("sc_steps")
    cf = hint_witness("su_cfirst")
    dn = hint_witness("su_cdone")
    assert la * la == la
    assert cf * cf == cf
    assert dn * dn == dn
    assert log(nch) < 65536
    assert log(n) < 8192
    q2 = nch * nch
    q4 = q2 * q2
    q8 = q4 * q4
    buf = HeapBuf(q8 * q8)
    n2 = n * n
    n4 = n2 * n2
    n8 = n4 * n4
    n16 = n8 * n8
    n32 = n16 * n16
    n64 = n32 * n32
    n128 = n64 * n64
    sts = HeapBuf(n128 * GEN ** 128)
    s = HeapBuf(SU_STW)
    t = HeapBuf(SU_STW)
    raw = HeapBuf(SU_STW)
    sw = HeapBuf(2 * SS_SW)
    craw = HeapBuf(SC_STW)
    csw = HeapBuf(5 * SS_SW)
    fs = HeapBuf(SC_STW)
    e = HeapBuf(11)
    cqb = HeapBuf(SU_CQC)
    nx = StackBuf(7)
    kb = su_consts()
    kc = sc_consts()
    for cg in mul_range(1, nch):
        g2 = cg * cg
        g4 = g2 * g2
        g8 = g4 * g4
        g16 = g8 * g8
        hint_witness(buf[g16 : g16 + 16], "sc_src")
    src = buf / c0
    hint_witness(raw[0:SU_STW], "su_s0")
    hint_witness(sw[0 : 2 * SS_SW], "su_sw")
    for i in unroll(0, SU_STW):
        if const(i == SU_LS):
            s[GEN ** i] = sw
        elif const(i == SU_SE):
            s[GEN ** i] = sw * GEN ** SS_SW
        else:
            s[GEN ** i] = raw[GEN ** i]
    i0, i1 = su_digest(kb, s)
    assert s[GEN ** SU_PQ] == 1
    if cf == 1:
        assert s[GEN ** SU_SCD] == SC_START0
        assert s[GEN ** (SU_SCD + 1)] == SC_START1
        for i in unroll(0, SC_STW):
            if const(i == SC_P):
                sts[GEN ** i] = GEN ** SC_M_OFF
            elif const(i == SC_AT):
                sts[GEN ** i] = GEN ** ST_HEAD
            elif const(i == SC_RUN):
                sts[GEN ** i] = 1
            elif const(i == SC_IF):
                sts[GEN ** i] = GEN ** SC_M_OFF
            elif const(i == SC_ID):
                sts[GEN ** i] = kc * GEN ** CK_ID0
            elif const(i == SC_FF):
                sts[GEN ** i] = 1
            elif const(i == SC_FD):
                sts[GEN ** i] = kc * GEN ** CK_FID0
            elif const(i == SC_MF):
                sts[GEN ** i] = 1
            elif const(i == SC_MD):
                sts[GEN ** i] = kc * GEN ** CK_MF0
            elif const(i == SC_PF):
                sts[GEN ** i] = 1
            elif const(i == SC_PD):
                sts[GEN ** i] = kc * GEN ** CK_PID0
            elif const(i == SC_LF):
                sts[GEN ** i] = 1
            elif const(i == SC_LD):
                sts[GEN ** i] = kc * GEN ** CK_E0
            else:
                sts[GEN ** i] = 0
    else:
        hint_witness(craw[0:SC_STW], "sc_s0")
        hint_witness(csw[0 : 5 * SS_SW], "sc_sw")
        for i in unroll(0, SC_STW):
            if const(i == SC_ID):
                sts[GEN ** i] = csw
            elif const(i == SC_FD):
                sts[GEN ** i] = csw * GEN ** SS_SW
            elif const(i == SC_MD):
                sts[GEN ** i] = csw * GEN ** (2 * SS_SW)
            elif const(i == SC_PD):
                sts[GEN ** i] = csw * GEN ** (3 * SS_SW)
            elif const(i == SC_LD):
                sts[GEN ** i] = csw * GEN ** (4 * SS_SW)
            else:
                sts[GEN ** i] = craw[GEN ** i]
        cd0, cd1 = sc_digest(kc, sts)
        assert cd0 == s[GEN ** SU_SCD]
        assert cd1 == s[GEN ** (SU_SCD + 1)]
    p0 = sts[1]
    done = su_csteps(src, kc, sts, n)
    f = sts * n128
    x1 = f[1]
    assert x1 != p0
    if dn == 1:
        # The claim's end: its cell-entry id; its leaf under the history root; C_q's bytes against the read and their
        # envelope digest against the setup's reference.
        assert f[GEN ** SC_AT] == GEN ** ST_DONE
        idd = ss_flush(f[GEN ** SC_ID], src, f[GEN ** SC_IF], x1)
        cid = ss_final(idd)
        fpos = 0
        for i in unroll(0, 8):
            fpos = fpos + TAB[f[GEN ** (SC_FPB + i)]] * GEN ** (8 * (7 - i))
        rt = StackBuf(2)
        hint_witness(rt, "su_root")
        e[1] = s[GEN ** SU_N]
        e[GEN] = s[GEN ** (SU_N + 1)]
        e[GEN ** 2] = s[GEN ** SU_G]
        e[GEN ** 3] = s[GEN ** (SU_G + 1)]
        e[GEN ** 4] = s[GEN ** SU_D]
        e[GEN ** 5] = s[GEN ** (SU_D + 1)]
        e[GEN ** 6] = s[GEN ** SU_QP]
        e[GEN ** 7] = cid[0]
        e[GEN ** 8] = cid[1]
        e[GEN ** 9] = rt[0]
        e[GEN ** 10] = rt[1]
        mb = su_member(e, s[GEN ** SU_H], s[GEN ** (SU_H + 1)])
        hint_witness(cqb[0:SU_CQC], "su_cqb")
        assert cqb[1] == 0
        wh = as_at(cqb, GEN ** 16)
        assert wh[0] == 1
        assert wh[1] == GEN ** 58
        assert wh[2] == 1
        assert wh[3] == GEN
        cgq = as_take(cqb, GEN ** 20, GEN ** 2)
        assert cgq[1] == f[GEN ** SC_G]
        assert cgq[GEN] == f[GEN ** (SC_G + 1)]
        cd = as_take(cqb, GEN ** 52, GEN ** 2)
        assert cd[1] == f[GEN ** SC_DEV]
        assert cd[GEN] == f[GEN ** (SC_DEV + 1)]
        wq = as_at(cqb, GEN ** 84)
        qc = 0
        for i in unroll(0, 8):
            qc = qc + wq[16 + i] * GEN ** (8 * (7 - i))
        assert qc == fpos
        cfd = as_take(cqb, GEN ** 92, GEN ** 2)
        assert cfd[1] == f[GEN ** SC_FID]
        assert cfd[GEN] == f[GEN ** (SC_FID + 1)]
        crr = as_take(cqb, GEN ** 124, GEN ** 4)
        for i in unroll(0, 4):
            assert crr[GEN ** i] == f[GEN ** (SC_REAL + i)]
        crf = as_d(kb, XU_CL0, cqb, GEN ** 16, 172)
        nx[0] = su_or(s[GEN ** SU_VB], su_ne2(crf[0], crf[1], s[GEN ** SU_CR], s[GEN ** (SU_CR + 1)]))
        nx[1] = 0
        nx[2] = 0
        nx[3] = 0
        nx[4] = 0
        nx[5] = 0
        nx[6] = 0
    else:
        # Every stream taking bytes takes them to the segment's end, and from there in the next.
        for k in unroll(0, 5):
            fr = f[GEN ** (SC_IF + 2 * k)]
            st = f[GEN ** (SC_ID + 2 * k)]
            if fr == 1:
                fs[GEN ** (SC_IF + 2 * k)] = 1
                fs[GEN ** (SC_ID + 2 * k)] = st
            else:
                nf = ss_flush(st, src, fr, x1)
                fs[GEN ** (SC_IF + 2 * k)] = x1
                fs[GEN ** (SC_ID + 2 * k)] = nf
        for i in unroll(0, SC_STW):
            if const(((i + 256 - SC_IF) // 256) * (1 - (i + 256 - SC_PV) // 256) == 0):
                fs[GEN ** i] = f[GEN ** i]
        nd0, nd1 = sc_digest(kc, fs)
        nx[0] = s[GEN ** SU_VB]
        nx[1] = 1
        nx[2] = s[GEN ** SU_CR]
        nx[3] = s[GEN ** (SU_CR + 1)]
        nx[4] = s[GEN ** SU_QP]
        nx[5] = nd0
        nx[6] = nd1
    for i in unroll(0, SU_STW):
        if const(i == SU_VB):
            t[GEN ** i] = nx[0]
        elif const(i == SU_PQ):
            t[GEN ** i] = nx[1]
        elif const(i == SU_CR):
            t[GEN ** i] = nx[2]
        elif const(i == SU_CR + 1):
            t[GEN ** i] = nx[3]
        elif const(i == SU_QP):
            t[GEN ** i] = nx[4]
        elif const(i == SU_SCD):
            t[GEN ** i] = nx[5]
        elif const(i == SU_SCD + 1):
            t[GEN ** i] = nx[6]
        else:
            t[GEN ** i] = s[GEN ** i]
    oa, ob = su_out(kb, t, la)
    return 0, la, i0, i1, oa, ob


def su_segment():
    # A leg's segment (su_lseg) or one reading the claim at a SoFi setup position (su_cseg): the prover says which.
    k = hint_witness("su_k")
    assert k * k == k
    r = StackBuf(6)
    if k == 0:
        a0, a1, a2, a3, a4, a5 = su_lseg()
        r[0] = a0
        r[1] = a1
        r[2] = a2
        r[3] = a3
        r[4] = a4
        r[5] = a5
    else:
        b0, b1, b2, b3, b4, b5 = su_cseg()
        r[0] = b0
        r[1] = b1
        r[2] = b2
        r[3] = b3
        r[4] = b4
        r[5] = b5
    return r[0], r[1], r[2], r[3], r[4], r[5]


def su_statement(o):
    # A segment's statement cells at o (eight): 21, the mark of a SoFi setups segment; 0; the digest it starts from;
    # the digest it ends at or, the last, the fact; first; last.
    fi, la, i0, i1, o0, o1 = su_segment()
    o[1] = 21
    o[GEN] = 0
    o[GEN ** 2] = i0
    o[GEN ** 3] = i1
    o[GEN ** 4] = o0
    o[GEN ** 5] = o1
    o[GEN ** 6] = fi
    o[GEN ** 7] = la
    return
