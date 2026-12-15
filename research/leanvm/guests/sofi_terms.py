# Research build: an escrow vault's terms by their content address, as SoFi validation reads them
# (validation.rs VaultTerms::resolve, Evidence::terms_bytes, EscrowKind::decode, EscrowTerms::decode): the bytes the
# store holds under the address all three of the vault state's slots name, authenticated against it under the terms'
# namespace (escrow::terms_address_of: immutable_addr(DSM/escrow/terms-object/v1, bytes)), then decoded strictly. The
# reference is crates/vault_step/src/sofi_terms_program.rs (resolve, checked against Core's decoder, terms_address_of,
# verdict_cell_of and EscrowKind::recipient on every row of research/reserve_vectors/vectors/sofi_terms.bin); this
# file is its program, built from the policy-object program's source (so_u32, the exercise reader's as_take, as_at,
# ss_hash) with this file's constants and functions after it.
#
# The read's bytes M, one hinted copy of cells (src, byte 0 at cell 0's first byte, cell 0 zero):
#   bytes 16, 17   00 63: the terms' namespace (either kind of terms is addressed under it)
#   bytes 18 .. 22 L, the object's length (u32 big-endian), at most 2^20 (1 MiB, the store's cap: Core never holds a
#                  longer object)
#   bytes 22 ..    the object's L bytes
# The object is hashed once for its address, in one lazy stream across as many segments as its length needs. Signed
# terms (0x0063, schema 1) are read field by field: the head (token, Y, the branch count n, 1 to 16) in the head step,
# then one step a branch: its label (u32 length, 1 to 64, then its bytes, strictly above the last branch's label in
# byte order, a prefix first), its signers (u32 count, 1 to 4, then each 00 02 00 00 00 40 and a 64-byte key, strictly
# ascending), its recipient (genesis, device). After the last branch the terms end. tau, Core's digest of the outcome
# table (u8(n), then per branch u32be(|o|) || o || u8(|signers|) || the signers), runs as the branches are read, from
# the bytes those steps take (the label's length field and bytes, the signers' 70 bytes each, and the two count bytes
# Core's table writes as one byte each); K_verdict = H(DSM/escrow/verdict-cell/v1 || Y || tau) at the end.
#
# Whether the bytes decode is the prover's to say: when they do, every rule above is checked; when they do not, the
# prover names the first step whose rules do not all hold and a rule of it that does not (a field past the object's
# end, a count out of range, a signer's head not SPX256f's, two signers or two labels out of order, bytes after the
# last branch, a class or schema that is not signed terms'), every rule before it in that step holding.
#
# Computed terms (0x0067, schema 2; ComputedEscrowTerms::decode) are read in the head step, as a second kind. Their
# layout is fixed but for the bytes it carries: the envelope 00 67 00 02, the token, Y, the 268-byte table (the
# program, the setup digest, two signers each 00 02 00 00 00 40 and a 64-byte key, two start commitments), the count
# 00 00 00 03, then exactly the branches a-wins, b-wins and void (each its u32 length, its label and a recipient), and
# nothing after: 560 bytes. So they decode exactly when the object is 560 bytes, its 48 fixed bytes are those, and the
# two session keys differ (ComputedTable::new). When they decode, tau_c = H(DSM/escrow/computed-table/v1 || the 268
# table bytes) and K_match = H(DSM/escrow/computed-match/v1 || Y || tau_c) take K_verdict's cells (the kind tells them
# apart), and the query is one of the three labels or none. When they do not, the prover names one rule that fails
# (the length is not 560; one fixed byte after the class is not its own; the keys are equal); for a boolean fact any
# failing rule refuses the decode.
#
# The query: the prover names an outcome label (up to 64 bytes, its cells and length), and the fact says whether a
# branch has that label and, when one does, its recipient (Core's EscrowKind::recipient). The label is the fact's
# reader's to compare with the release's outcome.
#
# The fact (F_terms): the address, whether the bytes decode, the kind (g^1 signed, g^2 computed; 1 when they do not
# decode), the token, K_verdict (K_match for computed terms), the query (four cells and g^length), whether a branch has it, its recipient (genesis, device).
# When the bytes do not decode the token, K_verdict, the found bit and the recipient are zero. It names the address and
# never the slots: that the address is the one all three slots name, and Core's order (slots equal -> terms, never a
# market read; a Close or a Swap against terms TermsAreNotAMarket; a Release against a market TermsAreNotEscrow), are
# the fact's reader's.
# ======================================================================== sofi terms: constants
# The state between two steps, TE_STW cells (a stride of 32).
TE_P = 0
TE_AT = 1
TE_END = 2
TE_IF = 3
TE_ID = 4
TE_OK = 5
TE_A = 6
TE_LEFT = 8
TE_TAU = 9
TE_YK = 10
TE_TOK = 12
TE_PREV = 14
TE_PLEN = 18
TE_Q = 19
TE_QLEN = 23
TE_FOUND = 24
TE_G = 25
TE_D = 27
TE_KIND = 29
TE_STW = 30
# What the next step reads (g^code).
TT_HEAD = 0
TT_BR = 1
TT_BODY = 2
TT_DONE = 3
TE_M_OFF = 16
TE_MAXL = 1048576
# The constants block: a plain BLAKE3's stream, the terms' inner stream, their address stream (after the
# storage-object tag and the namespace), tau's start, K_verdict's start, zero cells.
XT_E0 = 0
XT_I0 = 48
XT_A0 = 96
XT_T0 = 144
XT_K0 = 192
XT_Z = 240
XT_C0 = 248
XT_M0 = 296
TE_KB = 344
# Computed terms: their length; the 48 fixed bytes (the envelope, the two signers' heads, the count and the three
# branches' lengths and labels), at TE_CF_AT[r] + j for the read r's TE_CF_N[r] bytes, in that order; the labels'
# lengths and cells; where each branch's recipient starts.
TE_CLEN = 560
TE_CF_AT = [0, 132, 202, 336, 414, 488]
TE_CF_N = [4, 6, 6, 14, 10, 8]
TE_CF_BASE = [0, 4, 10, 16, 30, 40]
TE_CFB = [0, 103, 0, 2, 0, 2, 0, 0, 0, 64, 0, 2, 0, 0, 0, 64, 0, 0, 0, 3, 0, 0, 0, 6, 97, 45, 119, 105, 110, 115, 0, 0, 0, 6, 98, 45, 119, 105, 110, 115, 0, 0, 0, 4, 118, 111, 105, 100]
TE_CLL = [6, 6, 4]
TE_CRO = [350, 424, 496]
TE_LW = TE_LW_PLACEHOLDER
TE_DW = 2 + TE_STW + 2 * SS_SW
TE_I0 = TE_I0_PLACEHOLDER
TE_AD0 = TE_AD0_PLACEHOLDER
TE_T0 = TE_T0_PLACEHOLDER
TE_K0 = TE_K0_PLACEHOLDER
TE_C0 = TE_C0_PLACEHOLDER
TE_M0 = TE_M0_PLACEHOLDER
TE_STATE0 = TE_STATE0_PLACEHOLDER
TE_STATE1 = TE_STATE1_PLACEHOLDER
TE_START0 = TE_START0_PLACEHOLDER
TE_START1 = TE_START1_PLACEHOLDER
# The fact's key: H(DSM/economic-proof/sofi-terms/v1 || 0).
TE_KFACT0 = TE_KFACT0_PLACEHOLDER
TE_KFACT1 = TE_KFACT1_PLACEHOLDER
# ======================================================================== sofi terms: functions


def te_consts():
    kb = HeapBuf(TE_KB)
    for i in unroll(0, SS_SW):
        kb[GEN ** (XT_E0 + i)] = SS_E0[i]
        kb[GEN ** (XT_I0 + i)] = TE_I0[i]
        kb[GEN ** (XT_A0 + i)] = TE_AD0[i]
        kb[GEN ** (XT_T0 + i)] = TE_T0[i]
        kb[GEN ** (XT_K0 + i)] = TE_K0[i]
        kb[GEN ** (XT_C0 + i)] = TE_C0[i]
        kb[GEN ** (XT_M0 + i)] = TE_M0[i]
    for i in unroll(0, 8):
        kb[GEN ** (XT_Z + i)] = 0
    return kb


def te_ne(a, b):
    # a != b: the prover gives the inverse of their difference.
    x = hint_witness("te_inv")
    assert (a + b) * x == 1
    return 1


@inline
def te_one(w):
    # The bytes 0, 1, 2 of w (as_at) are zero.
    assert w[0] == 1
    assert w[1] == 1
    assert w[2] == 1
    return


@inline
def te_cnt(w, hi: Const):
    # The big-endian u32 at w[0 .. 4] is not in 1 ..= hi: a byte of its first three is not zero (the prover names
    # it), or they are and the last is zero or above hi.
    sel = StackBuf(3)
    hint_witness(sel, "te_cs")
    s = 0
    d = 0
    for i in unroll(0, 3):
        assert sel[i] * sel[i] == sel[i]
        s = s + sel[i]
        d = d + sel[i] * (w[i] + 1)
    if s == 1:
        te_ne(d, 0)
    else:
        assert s == 0
        te_one(w)
        z = hint_witness("te_cz")
        assert z * z == z
        if z == 1:
            assert w[3] == 1
        else:
            ss_le(GEN ** (hi + 1), w[3])
    return 1


def te_unpack(c, gs, ps, at: Const):
    # The 16 bytes of the cell c into gs, ps (g^byte, pattern) from place at.
    w = ss_bytes(c)
    for j in unroll(0, 16):
        gs[GEN ** (at + j)] = w[j]
        ps[GEN ** (at + j)] = w[16 + j]
    return


def te_lt(ga, pa, gb, pb, la, lb):
    # Byte strings A < B in byte order, a prefix first: the 64 bytes of each as g^byte (ga, gb) and as patterns (pa,
    # pb), each zero past its length; la = g^|A|, lb = g^|B|. The hint q[k] is 1 exactly before the first place they
    # differ (all 64 when they agree there): the bytes before it agree; at it A's byte is below B's; with no such
    # place, A is the shorter.
    q = HeapBuf(64)
    hint_witness(q[0:64], "te_lt")
    for k in unroll(0, 64):
        assert q[GEN ** k] * q[GEN ** k] == q[GEN ** k]
        assert q[GEN ** k] * (pa[GEN ** k] + pb[GEN ** k]) == 0
    for k in unroll(1, 64):
        assert q[GEN ** k] * (q[GEN ** (k - 1)] + 1) == 0
    sa = (q[1] + 1) * ga[1]
    sb = (q[1] + 1) * gb[1]
    for k in unroll(1, 64):
        sa = sa + q[GEN ** (k - 1)] * (q[GEN ** k] + 1) * ga[GEN ** k]
        sb = sb + q[GEN ** (k - 1)] * (q[GEN ** k] + 1) * gb[GEN ** k]
    z = q[GEN ** 63]
    sa = sa + z
    sb = sb + z * GEN
    ss_le(sa * GEN, sb)
    if z == 1:
        ss_le(la * GEN, lb)
    return 1


def te_key(src, x, gk, pk):
    # The 64 bytes from x into gk, pk; their four cells.
    o = as_take(src, x, GEN ** 4)
    for c in unroll(0, 4):
        te_unpack(o[GEN ** c], gk, pk, 16 * c)
    return o


@inline
def te_hdr(w):
    # A signer's head (read_key, SPHINCS+-SPX256f, its 64-byte key): 00 02 00 00 00 40.
    assert w[0] == 1
    assert w[1] == GEN ** 2
    assert w[2] == 1
    assert w[3] == 1
    assert w[4] == 1
    assert w[5] == GEN ** 64
    return


def te_signers(src, x, n: Const):
    # n signers from x, each SPX256f's head and key, strictly ascending; answers where they end.
    gk = HeapBuf(256)
    pk = HeapBuf(256)
    for j in unroll(0, n):
        w = as_at(src, x * GEN ** (70 * j))
        te_hdr(w)
        te_key(src, x * GEN ** (70 * j + 6), gk * GEN ** (64 * j), pk * GEN ** (64 * j))
    for j in unroll(1, n):
        te_lt(gk * GEN ** (64 * (j - 1)), pk * GEN ** (64 * (j - 1)), gk * GEN ** (64 * j), pk * GEN ** (64 * j), GEN ** 64, GEN ** 64)
    return x * GEN ** (70 * n)


def te_sigfail(src, x1, gs, end):
    # A branch's signers (gs = g^count) from x1 with one that does not hold: the first j (the prover's) are SPX256f's
    # and ascending; signer j runs past the end, or its head is not SPX256f's, or its key is not above signer j - 1's.
    ga = HeapBuf(64)
    pa = HeapBuf(64)
    gb = HeapBuf(64)
    pb = HeapBuf(64)
    nv = hint_witness("te_nv")
    assert log(nv) < 4
    ss_le(nv * GEN, gs)
    xb = StackBuf(1)
    if nv == 1:
        xb[0] = x1
    else:
        xb[0] = match(log(nv / GEN), range(0, 3), lambda n: te_signers(src, x1, n + 1))
    xj = xb[0]
    sk = hint_witness("te_sk")
    assert log(sk) < 3
    if sk == 1:
        ss_le(end * GEN, xj * GEN ** 70)
    else:
        ss_le(xj * GEN ** 70, end)
        w = as_at(src, xj)
        if sk == GEN:
            sel = StackBuf(6)
            hint_witness(sel, "te_hs")
            ex = StackBuf(6)
            ex[0] = 1
            ex[1] = GEN ** 2
            ex[2] = 1
            ex[3] = 1
            ex[4] = 1
            ex[5] = GEN ** 64
            s = 0
            d = 0
            for i in unroll(0, 6):
                assert sel[i] * sel[i] == sel[i]
                s = s + sel[i]
                d = d + sel[i] * (w[i] + ex[i])
            assert s == 1
            te_ne(d, 0)
        else:
            assert nv != 1
            te_hdr(w)
            oa = te_key(src, xj / GEN ** 64, ga, pa)
            ob = te_key(src, xj * GEN ** 6, gb, pb)
            eq = hint_witness("te_le")
            assert eq * eq == eq
            if eq == 1:
                for c in unroll(0, 4):
                    assert oa[GEN ** c] == ob[GEN ** c]
            else:
                te_lt(gb, pb, ga, pa, GEN ** 64, GEN ** 64)
    return 1


def te_label(src, xl, gl, lab, gn, pn):
    # The label at xl of length L (gl = g^L, 1 <= L <= 64): its 64 bytes zero past L as g^byte (gn) and patterns
    # (pn), and as four cells (lab). m[k] is 1 exactly for k < L.
    gc = HeapBuf(64)
    pc = HeapBuf(64)
    m = HeapBuf(64)
    lb = as_take(src, xl, GEN ** 4)
    for c in unroll(0, 4):
        te_unpack(lb[GEN ** c], gc, pc, 16 * c)
    hint_witness(m[0:64], "te_mask")
    pw = 1
    for k in unroll(0, 64):
        assert m[GEN ** k] * m[GEN ** k] == m[GEN ** k]
        pw = pw * (1 + m[GEN ** k] * (GEN + 1))
    for k in unroll(1, 64):
        assert m[GEN ** k] * (m[GEN ** (k - 1)] + 1) == 0
    assert pw == gl
    for k in unroll(0, 64):
        gn[GEN ** k] = 1 + m[GEN ** k] * (gc[GEN ** k] + 1)
        pn[GEN ** k] = m[GEN ** k] * pc[GEN ** k]
    for c in unroll(0, 4):
        lo = 0
        hi = 0
        for j in unroll(0, 8):
            lo = lo + pn[GEN ** (16 * c + j)] * GEN ** (8 * j)
            hi = hi + pn[GEN ** (16 * c + 8 + j)] * GEN ** (8 * j)
        lab[GEN ** c] = lo + Y_TOWER * hi
    return 1


@inline
def te_copy(s, t, a: Const, b: Const):
    for i in unroll(a, b):
        t[GEN ** i] = s[GEN ** i]
    return


@inline
def te_zero(t, a: Const, b: Const):
    for i in unroll(a, b):
        t[GEN ** i] = 0
    return


def te_fail(kb, s, t, p):
    # The bytes do not decode: the rest of the object is read for its address only, every value zero.
    t[1] = p
    t[GEN ** TE_AT] = GEN ** TT_BODY
    te_copy(s, t, TE_END, TE_OK)
    t[GEN ** TE_OK] = 0
    te_zero(t, TE_A, TE_LEFT)
    t[GEN ** TE_LEFT] = 1
    t[GEN ** TE_TAU] = kb * GEN ** XT_T0
    te_zero(t, TE_YK, TE_PLEN)
    t[GEN ** TE_PLEN] = 1
    te_copy(s, t, TE_Q, TE_FOUND)
    te_zero(t, TE_FOUND, TE_KIND)
    t[GEN ** TE_KIND] = 1
    return 1


def te_cfb(src, obj, fb):
    # Computed terms' 48 fixed-place bytes (g^byte) into fb, in TE_CFB's order: six reads.
    for r in unroll(0, 6):
        w = as_at(src, obj * GEN ** TE_CF_AT[r])
        for j in unroll(0, TE_CF_N[r]):
            fb[GEN ** (TE_CF_BASE[r] + j)] = w[j]
    return 1


def te_qne(qb, ql, lc, gl):
    # The query (cells qb, ql = g^length) is not the label whose first cell is lc (its other cells zero), gl =
    # g^length: the prover names the length or a cell that differs.
    sel = StackBuf(5)
    hint_witness(sel, "te_qs")
    sm = 0
    for i in unroll(0, 5):
        assert sel[i] * sel[i] == sel[i]
        sm = sm + sel[i]
    assert sm == 1
    d = sel[0] * (gl + ql) + sel[1] * (lc + qb[1])
    for c in unroll(1, 4):
        d = d + sel[c + 1] * qb[GEN ** c]
    te_ne(d, 0)
    return 1


def te_cpick(src, t, obj, qb, ql, i: Const):
    # The query is computed terms' label i: its length and cells; the branch's recipient.
    assert ql == GEN ** TE_CLL[i]
    assert qb[1] == TE_LW[i]
    for c in unroll(1, 4):
        assert qb[GEN ** c] == 0
    gd = as_take(src, obj * GEN ** TE_CRO[i], GEN ** 4)
    t[GEN ** TE_FOUND] = 1
    t[GEN ** TE_G] = gd[1]
    t[GEN ** (TE_G + 1)] = gd[GEN]
    t[GEN ** TE_D] = gd[GEN ** 2]
    t[GEN ** (TE_D + 1)] = gd[GEN ** 3]
    return 1


def te_chead(src, kb, t, obj, end, qb, ql):
    # Computed terms that decode: 560 bytes, every fixed byte its own, the two session keys distinct; the token, tau_c
    # over the table, K_match; the query's branch, or none of the three. The whole object is read here: the next step
    # is the address's, at the end.
    fb = HeapBuf(48)
    kbuf = HeapBuf(6)
    assert end == obj * GEN ** TE_CLEN
    te_cfb(src, obj, fb)
    for k in unroll(0, 48):
        assert fb[GEN ** k] == GEN ** TE_CFB[k]
    ka = as_take(src, obj * GEN ** 138, GEN ** 4)
    kk = as_take(src, obj * GEN ** 208, GEN ** 4)
    sel = StackBuf(4)
    hint_witness(sel, "te_ks")
    sm = 0
    d = 0
    for c in unroll(0, 4):
        assert sel[c] * sel[c] == sel[c]
        sm = sm + sel[c]
        d = d + sel[c] * (ka[GEN ** c] + kk[GEN ** c])
    assert sm == 1
    te_ne(d, 0)
    tk = as_take(src, obj * GEN ** 4, GEN ** 4)
    tc = ss_final(ss_run(kb * GEN ** XT_C0, src, obj * GEN ** 68, GEN ** 268))
    kbuf[1] = 0
    kbuf[GEN] = tk[GEN ** 2]
    kbuf[GEN ** 2] = tk[GEN ** 3]
    kbuf[GEN ** 3] = tc[0]
    kbuf[GEN ** 4] = tc[1]
    kbuf[GEN ** 5] = 0
    km = ss_final(ss_run(kb * GEN ** XT_M0, kbuf, GEN ** 16, GEN ** 64))
    cq = hint_witness("te_cq")
    assert log(cq) < 4
    if cq == GEN ** 3:
        for i in unroll(0, 3):
            te_qne(qb, ql, TE_LW[i], GEN ** TE_CLL[i])
        t[GEN ** TE_FOUND] = 0
        te_zero(t, TE_G, TE_KIND)
    else:
        done = match(log(cq), range(0, 3), lambda i: te_cpick(src, t, obj, qb, ql, i))
    t[1] = end
    t[GEN ** TE_AT] = GEN ** TT_BODY
    t[GEN ** TE_OK] = 1
    t[GEN ** TE_LEFT] = 1
    t[GEN ** TE_TAU] = kb * GEN ** XT_T0
    t[GEN ** TE_YK] = km[0]
    t[GEN ** (TE_YK + 1)] = km[1]
    t[GEN ** TE_TOK] = tk[1]
    t[GEN ** (TE_TOK + 1)] = tk[GEN]
    t[GEN ** TE_KIND] = GEN ** 2
    return 1


def te_cfail(src, obj, end, gl):
    # Computed terms (the class 00 67) that do not decode: the prover names a rule that fails: the object is not 560
    # bytes (0), or it is and a fixed byte after the class is not its own (1) or the two session keys are equal (2).
    fb = HeapBuf(48)
    sel = HeapBuf(48)
    cw = hint_witness("te_cw")
    assert log(cw) < 3
    if cw == 1:
        te_ne(gl, GEN ** TE_CLEN)
    else:
        assert end == obj * GEN ** TE_CLEN
        if cw == GEN:
            te_cfb(src, obj, fb)
            hint_witness(sel[0:48], "te_cb")
            sm = 0
            d = 0
            for k in unroll(2, 48):
                assert sel[GEN ** k] * sel[GEN ** k] == sel[GEN ** k]
                sm = sm + sel[GEN ** k]
                d = d + sel[GEN ** k] * (fb[GEN ** k] + GEN ** TE_CFB[k])
            assert sm == 1
            te_ne(d, 0)
        else:
            assert cw == GEN ** 2
            ka = as_take(src, obj * GEN ** 138, GEN ** 4)
            kk = as_take(src, obj * GEN ** 208, GEN ** 4)
            for c in unroll(0, 4):
                assert ka[GEN ** c] == kk[GEN ** c]
    return 1


def te_head(src, kb, s, t):
    # M's namespace (00 63) and the object's length; the query; signed terms' head (envelope 00 63 00 01, the token,
    # Y, the branch count n, 1 to 16; tau begins with u8(n)), or the reason the bytes do not decode.
    qb = HeapBuf(4)
    nb = HeapBuf(3)
    p = s[1]
    assert s[GEN ** TE_AT] == GEN ** TT_HEAD
    w = as_at(src, p)
    assert w[0] == 1
    assert w[1] == GEN ** 99
    gl = so_u32(w, 2)
    ss_le(gl, GEN ** TE_MAXL)
    obj = p * GEN ** 6
    end = obj * gl
    hint_witness(qb[0:4], "te_q")
    ql = hint_witness("te_ql")
    assert log(ql) < 65
    ok = hint_witness("te_ok")
    assert ok * ok == ok
    wo = as_at(src, obj)
    wn = as_at(src, obj * GEN ** 68)
    t[GEN ** TE_END] = end
    t[GEN ** TE_IF] = obj
    t[GEN ** TE_ID] = kb * GEN ** XT_I0
    for c in unroll(0, 4):
        t[GEN ** (TE_Q + c)] = qb[GEN ** c]
    t[GEN ** TE_QLEN] = ql
    te_zero(t, TE_A, TE_LEFT)
    te_zero(t, TE_PREV, TE_PLEN)
    t[GEN ** TE_PLEN] = 1
    ck = StackBuf(1)
    if ok == 1:
        c1 = hint_witness("te_ck")
        assert c1 * c1 == c1
        ck[0] = c1
    else:
        ck[0] = 0
    if ck[0] == 1:
        te_chead(src, kb, t, obj, end, qb, ql)
    elif ok == 1:
        t[GEN ** TE_FOUND] = 0
        te_zero(t, TE_G, TE_KIND)
        ss_le(obj * GEN ** 72, end)
        assert wo[0] == 1
        assert wo[1] == GEN ** 99
        assert wo[2] == 1
        assert wo[3] == GEN
        te_one(wn)
        gn = wn[3]
        assert gn != 1
        assert log(gn) < 17
        tk = as_take(src, obj * GEN ** 4, GEN ** 4)
        nb[1] = 0
        nb[GEN] = wn[19]
        nb[GEN ** 2] = 0
        tau = ss_run(kb * GEN ** XT_T0, nb, GEN ** 16, GEN)
        t[1] = obj * GEN ** 72
        t[GEN ** TE_AT] = GEN ** TT_BR
        t[GEN ** TE_OK] = 1
        t[GEN ** TE_LEFT] = gn
        t[GEN ** TE_TAU] = tau
        t[GEN ** TE_YK] = tk[GEN ** 2]
        t[GEN ** (TE_YK + 1)] = tk[GEN ** 3]
        t[GEN ** TE_TOK] = tk[1]
        t[GEN ** (TE_TOK + 1)] = tk[GEN]
        t[GEN ** TE_KIND] = GEN
    else:
        t[GEN ** TE_FOUND] = 0
        te_zero(t, TE_G, TE_KIND)
        r = hint_witness("te_why")
        assert log(r) < 7
        if r == 1:
            ss_le(end * GEN, obj * GEN ** 2)
        else:
            ss_le(obj * GEN ** 2, end)
            if r == GEN ** 6:
                assert wo[0] == 1
                assert wo[1] == GEN ** 103
                te_cfail(src, obj, end, gl)
            elif r == GEN:
                h = StackBuf(4)
                hint_witness(h, "te_cls")
                assert (wo[0] + 1) * h[0] + (wo[1] + GEN ** 99) * h[1] == 1
                assert (wo[0] + 1) * h[2] + (wo[1] + GEN ** 103) * h[3] == 1
            else:
                assert wo[0] == 1
                assert wo[1] == GEN ** 99
                if r == GEN ** 2:
                    ss_le(end * GEN, obj * GEN ** 4)
                else:
                    ss_le(obj * GEN ** 4, end)
                    if r == GEN ** 3:
                        h = StackBuf(2)
                        hint_witness(h, "te_sch")
                        assert (wo[2] + 1) * h[0] + (wo[3] + GEN) * h[1] == 1
                    else:
                        assert wo[2] == 1
                        assert wo[3] == GEN
                        if r == GEN ** 4:
                            ss_le(end * GEN, obj * GEN ** 72)
                        else:
                            assert r == GEN ** 5
                            ss_le(obj * GEN ** 72, end)
                            te_cnt(wn, 16)
        t[1] = obj
        t[GEN ** TE_AT] = GEN ** TT_BODY
        t[GEN ** TE_OK] = 0
        t[GEN ** TE_LEFT] = 1
        t[GEN ** TE_TAU] = kb * GEN ** XT_T0
        te_zero(t, TE_YK, TE_PREV)
        t[GEN ** TE_KIND] = 1
    return 1


def te_good(src, kb, s, t, p, gl, lab, nsp, x1, xe):
    # A branch every rule of which holds: the label kept; the query against it; tau after the branch's table entry;
    # after the last branch, K_verdict.
    nb = HeapBuf(3)
    kbuf = HeapBuf(6)
    p2 = xe * GEN ** 64
    left = s[GEN ** TE_LEFT] / GEN
    assert s[GEN ** TE_OK] == 1
    for c in unroll(0, 4):
        t[GEN ** (TE_PREV + c)] = lab[GEN ** c]
    t[GEN ** TE_PLEN] = gl
    e = hint_witness("te_eq")
    assert e * e == e
    if e == 1:
        assert s[GEN ** TE_FOUND] == 0
        assert gl == s[GEN ** TE_QLEN]
        for c in unroll(0, 4):
            assert lab[GEN ** c] == s[GEN ** (TE_Q + c)]
        gd = as_take(src, xe, GEN ** 4)
        t[GEN ** TE_FOUND] = 1
        t[GEN ** TE_G] = gd[1]
        t[GEN ** (TE_G + 1)] = gd[GEN]
        t[GEN ** TE_D] = gd[GEN ** 2]
        t[GEN ** (TE_D + 1)] = gd[GEN ** 3]
    else:
        sel = StackBuf(5)
        hint_witness(sel, "te_qs")
        sm = 0
        for i in unroll(0, 5):
            assert sel[i] * sel[i] == sel[i]
            sm = sm + sel[i]
        assert sm == 1
        d = sel[0] * (gl + s[GEN ** TE_QLEN])
        for c in unroll(0, 4):
            d = d + sel[c + 1] * (lab[GEN ** c] + s[GEN ** (TE_Q + c)])
        te_ne(d, 0)
        te_copy(s, t, TE_FOUND, TE_KIND)
    nb[1] = 0
    nb[GEN] = nsp
    nb[GEN ** 2] = 0
    t1 = ss_run(s[GEN ** TE_TAU], src, p, GEN ** 4 * gl)
    t2 = ss_run(t1, nb, GEN ** 16, GEN)
    t3 = ss_run(t2, src, x1, xe / x1)
    t[1] = p2
    te_copy(s, t, TE_END, TE_A + 2)
    te_copy(s, t, TE_TOK, TE_PREV)
    te_copy(s, t, TE_Q, TE_FOUND)
    t[GEN ** TE_KIND] = s[GEN ** TE_KIND]
    if left == 1:
        assert p2 == s[GEN ** TE_END]
        td = ss_final(t3)
        kbuf[1] = 0
        kbuf[GEN] = s[GEN ** TE_YK]
        kbuf[GEN ** 2] = s[GEN ** (TE_YK + 1)]
        kbuf[GEN ** 3] = td[0]
        kbuf[GEN ** 4] = td[1]
        kbuf[GEN ** 5] = 0
        kv = ss_final(ss_run(kb * GEN ** XT_K0, kbuf, GEN ** 16, GEN ** 64))
        t[GEN ** TE_AT] = GEN ** TT_BODY
        t[GEN ** TE_LEFT] = 1
        t[GEN ** TE_TAU] = kb * GEN ** XT_T0
        t[GEN ** TE_YK] = kv[0]
        t[GEN ** (TE_YK + 1)] = kv[1]
    else:
        t[GEN ** TE_AT] = GEN ** TT_BR
        t[GEN ** TE_LEFT] = left
        t[GEN ** TE_TAU] = t3
        t[GEN ** TE_YK] = s[GEN ** TE_YK]
        t[GEN ** (TE_YK + 1)] = s[GEN ** (TE_YK + 1)]
    return 1


def te_branch(src, kb, s, t):
    # One branch of signed terms. The prover's stage fs: 9 when every rule of the branch holds, else the first rule
    # that does not (0 its label's length field past the end, 1 that length out of 1 ..= 64, 2 the label past the end,
    # 3 the label not above the last, 4 the signer count past the end, 5 the count out of 1 ..= 4, 6 a signer, 7 the
    # recipient past the end, 8 bytes after the last branch), each rule before it holding.
    lab = HeapBuf(4)
    gn = HeapBuf(64)
    pn = HeapBuf(64)
    gq = HeapBuf(64)
    pq = HeapBuf(64)
    p = s[1]
    end = s[GEN ** TE_END]
    assert s[GEN ** TE_AT] == GEN ** TT_BR
    fs = hint_witness("te_fs")
    assert log(fs) < 10
    wl = as_at(src, p)
    if fs == 1:
        ss_le(end * GEN, p * GEN ** 4)
        te_fail(kb, s, t, p)
    else:
        ss_le(p * GEN ** 4, end)
        if fs == GEN:
            te_cnt(wl, 64)
            te_fail(kb, s, t, p)
        else:
            te_one(wl)
            gl = wl[3]
            assert gl != 1
            assert log(gl) < 65
            xl = p * GEN ** 4
            if fs == GEN ** 2:
                ss_le(end * GEN, xl * gl)
                te_fail(kb, s, t, p)
            else:
                ss_le(xl * gl, end)
                te_label(src, xl, gl, lab, gn, pn)
                for c in unroll(0, 4):
                    te_unpack(s[GEN ** (TE_PREV + c)], gq, pq, 16 * c)
                if fs == GEN ** 3:
                    eq = hint_witness("te_le")
                    assert eq * eq == eq
                    if eq == 1:
                        assert gl == s[GEN ** TE_PLEN]
                        for c in unroll(0, 4):
                            assert lab[GEN ** c] == s[GEN ** (TE_PREV + c)]
                    else:
                        te_lt(gn, pn, gq, pq, gl, s[GEN ** TE_PLEN])
                    te_fail(kb, s, t, p)
                else:
                    te_lt(gq, pq, gn, pn, s[GEN ** TE_PLEN], gl)
                    xs = xl * gl
                    if fs == GEN ** 4:
                        ss_le(end * GEN, xs * GEN ** 4)
                        te_fail(kb, s, t, p)
                    else:
                        ss_le(xs * GEN ** 4, end)
                        ws = as_at(src, xs)
                        if fs == GEN ** 5:
                            te_cnt(ws, 4)
                            te_fail(kb, s, t, p)
                        else:
                            te_one(ws)
                            gs = ws[3]
                            assert gs != 1
                            assert log(gs) < 5
                            x1 = xs * GEN ** 4
                            if fs == GEN ** 6:
                                te_sigfail(src, x1, gs, end)
                                te_fail(kb, s, t, p)
                            else:
                                xe = match(log(gs / GEN), range(0, 4), lambda n: te_signers(src, x1, n + 1))
                                if fs == GEN ** 7:
                                    ss_le(end * GEN, xe * GEN ** 64)
                                    te_fail(kb, s, t, p)
                                else:
                                    ss_le(xe * GEN ** 64, end)
                                    if fs == GEN ** 8:
                                        assert s[GEN ** TE_LEFT] == GEN
                                        ss_le(xe * GEN ** 65, end)
                                        te_fail(kb, s, t, p)
                                    else:
                                        assert fs == GEN ** 9
                                        te_good(src, kb, s, t, p, gl, lab, ws[19], x1, xe)
    return 1


def te_body(src, kb, s, t):
    # The object's bytes up to the prover's q (the stream takes them lazily); at the object's end, its inner digest
    # and its address under the terms' namespace.
    ib = HeapBuf(4)
    p = s[1]
    assert s[GEN ** TE_AT] == GEN ** TT_BODY
    end = s[GEN ** TE_END]
    q = hint_witness("te_q2")
    ss_le(q, end)
    t[1] = q
    te_copy(s, t, TE_END, TE_END + 1)
    te_copy(s, t, TE_OK, TE_OK + 1)
    te_copy(s, t, TE_LEFT, TE_STW)
    if q == end:
        st = ss_flush(s[GEN ** TE_ID], src, s[GEN ** TE_IF], end)
        inner = ss_final(st)
        ib[1] = 0
        ib[GEN] = inner[0]
        ib[GEN ** 2] = inner[1]
        ib[GEN ** 3] = 0
        a = ss_final(ss_run(kb * GEN ** XT_A0, ib, GEN ** 16, GEN ** 32))
        t[GEN ** TE_AT] = GEN ** TT_DONE
        t[GEN ** TE_IF] = 1
        t[GEN ** TE_ID] = kb * GEN ** XT_E0
        t[GEN ** TE_A] = a[0]
        t[GEN ** (TE_A + 1)] = a[1]
    else:
        ss_le(p * GEN, q)
        t[GEN ** TE_AT] = GEN ** TT_BODY
        t[GEN ** TE_IF] = s[GEN ** TE_IF]
        t[GEN ** TE_ID] = s[GEN ** TE_ID]
        t[GEN ** TE_A] = 0
        t[GEN ** (TE_A + 1)] = 0
    return 1


def te_steps(src, kb, sts, n):
    # n steps from the state at sts, each writing the next TE_STW cells on (a stride of 32).
    for ig in mul_range(1, n):
        i2 = ig * ig
        i4 = i2 * i2
        i8 = i4 * i4
        i16 = i8 * i8
        s = sts * i16 * i16
        t = s * GEN ** 32
        op = hint_witness("te_op")
        assert log(op) < 3
        done = match(log(op), range(0, 1), lambda k: te_head(src, kb, s, t), range(1, 2), lambda k: te_branch(src, kb, s, t), range(2, 3), lambda k: te_body(src, kb, s, t))
    return 1


def te_digest(kb, s):
    # The digest of the state s: its cells (the two stream pointers as zero) and the two streams' cells.
    b = HeapBuf(TE_DW + 2)
    b[1] = 0
    b[GEN] = TE_STATE0
    b[GEN ** 2] = TE_STATE1
    for i in unroll(0, TE_STW):
        if const(i == TE_ID):
            b[GEN ** (3 + i)] = 0
        elif const(i == TE_TAU):
            b[GEN ** (3 + i)] = 0
        else:
            b[GEN ** (3 + i)] = s[GEN ** i]
    sk = s[GEN ** TE_ID]
    bk = b * GEN ** (3 + TE_STW)
    for xi in mul_range(1, GEN ** SS_SW):
        bk[xi] = sk[xi]
    sa = s[GEN ** TE_TAU]
    ba = b * GEN ** (3 + TE_STW + SS_SW)
    for xi in mul_range(1, GEN ** SS_SW):
        ba[xi] = sa[xi]
    b[GEN ** (TE_DW + 1)] = 0
    d0, d1 = ss_hash(kb, b, GEN ** (16 * TE_DW))
    return d0, d1


def te_segment():
    # One segment proof's work: the read from the state the previous segment's digest names (or the read's start)
    # over M's bytes from that state's position, and the digest of the state it ends at or, the last, F_terms.
    fi = hint_witness("te_first")
    la = hint_witness("te_last")
    c0 = hint_witness("te_c0")
    nch = hint_witness("te_nch")
    n = hint_witness("te_steps")
    assert fi * fi == fi
    assert la * la == la
    assert log(nch) < 65536
    assert log(n) < 4096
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
    raw = HeapBuf(TE_STW)
    sw = HeapBuf(SS_SW)
    tw = HeapBuf(SS_SW)
    fs = HeapBuf(TE_STW)
    fb = HeapBuf(22)
    io = StackBuf(2)
    oo = StackBuf(2)
    kb = te_consts()
    for cg in mul_range(1, nch):
        g2 = cg * cg
        g4 = g2 * g2
        g8 = g4 * g4
        g16 = g8 * g8
        hint_witness(buf[g16 : g16 + 16], "te_src")
    src = buf / c0
    if fi == 1:
        for i in unroll(0, TE_STW):
            if const(i == TE_P):
                sts[GEN ** i] = GEN ** TE_M_OFF
            elif const(i == TE_AT):
                sts[GEN ** i] = GEN ** TT_HEAD
            elif const(i == TE_ID):
                sts[GEN ** i] = kb * GEN ** XT_I0
            elif const(i == TE_TAU):
                sts[GEN ** i] = kb * GEN ** XT_T0
            elif const(i == TE_END):
                sts[GEN ** i] = 1
            elif const(i == TE_IF):
                sts[GEN ** i] = 1
            elif const(i == TE_LEFT):
                sts[GEN ** i] = 1
            elif const(i == TE_PLEN):
                sts[GEN ** i] = 1
            elif const(i == TE_KIND):
                sts[GEN ** i] = 1
            else:
                sts[GEN ** i] = 0
        io[0] = TE_START0
        io[1] = TE_START1
    else:
        hint_witness(raw[0:TE_STW], "te_s0")
        hint_witness(sw[0:SS_SW], "te_sw")
        hint_witness(tw[0:SS_SW], "te_tw")
        for i in unroll(0, TE_STW):
            if const(i == TE_ID):
                sts[GEN ** i] = sw
            elif const(i == TE_TAU):
                sts[GEN ** i] = tw
            else:
                sts[GEN ** i] = raw[GEN ** i]
        d0, d1 = te_digest(kb, sts)
        io[0] = d0
        io[1] = d1
    p0 = sts[1]
    done = te_steps(src, kb, sts, n)
    f = sts * n32
    x1 = f[1]
    assert x1 != p0
    if la == 1:
        # The object's end: F_terms.
        assert f[GEN ** TE_AT] == GEN ** TT_DONE
        fb[1] = 0
        fb[GEN] = TE_KFACT0
        fb[GEN ** 2] = TE_KFACT1
        fb[GEN ** 3] = f[GEN ** TE_A]
        fb[GEN ** 4] = f[GEN ** (TE_A + 1)]
        fb[GEN ** 5] = f[GEN ** TE_OK]
        fb[GEN ** 6] = f[GEN ** TE_KIND]
        fb[GEN ** 7] = f[GEN ** TE_TOK]
        fb[GEN ** 8] = f[GEN ** (TE_TOK + 1)]
        fb[GEN ** 9] = f[GEN ** TE_YK]
        fb[GEN ** 10] = f[GEN ** (TE_YK + 1)]
        for c in unroll(0, 4):
            fb[GEN ** (11 + c)] = f[GEN ** (TE_Q + c)]
        fb[GEN ** 15] = f[GEN ** TE_QLEN]
        fb[GEN ** 16] = f[GEN ** TE_FOUND]
        fb[GEN ** 17] = f[GEN ** TE_G]
        fb[GEN ** 18] = f[GEN ** (TE_G + 1)]
        fb[GEN ** 19] = f[GEN ** TE_D]
        fb[GEN ** 20] = f[GEN ** (TE_D + 1)]
        fb[GEN ** 21] = 0
        e0, e1 = ss_hash(kb, fb, GEN ** (16 * 20))
        oo[0] = e0
        oo[1] = e1
    else:
        # The address stream, while it takes bytes, takes them to the segment's end, and from there in the next.
        fr = f[GEN ** TE_IF]
        st = f[GEN ** TE_ID]
        if fr == 1:
            fs[GEN ** TE_IF] = 1
            fs[GEN ** TE_ID] = st
        else:
            nf = ss_flush(st, src, fr, x1)
            fs[GEN ** TE_IF] = x1
            fs[GEN ** TE_ID] = nf
        for i in unroll(0, TE_STW):
            if const(((i + 256 - TE_IF) // 256) * (1 - (i + 256 - TE_ID - 1) // 256) == 0):
                fs[GEN ** i] = f[GEN ** i]
        o0, o1 = te_digest(kb, fs)
        oo[0] = o0
        oo[1] = o1
    return fi, la, io[0], io[1], oo[0], oo[1]
