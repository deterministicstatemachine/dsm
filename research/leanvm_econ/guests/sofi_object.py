# Research build: a policy object by its content address, as SoFi validation reads it (validation.rs
# Evidence::policy_bytes and Policies::resolve): the bytes the store holds under the address a vault state's slot
# names, authenticated against it under the class's own namespace (ccb::decode::policy_object_address:
# immutable_addr(namespace, bytes) = H(DSM/storage-object || namespace || H(namespace || bytes))), then decoded under
# the beta profile, strictly (decode_market_policy, decode_fee_policy, decode_release_policy). The reference is
# crates/vault_step/src/sofi_object_program.rs (resolve, checked against Core's decoders and VaultTerms::resolve on
# every row of research/reserve_vectors/vectors/sofi_object.bin); this file is its program, built from the exercise
# reader's source (its constants block's namespace streams, as_take, as_at, ss_hash) with this file's constants and
# functions after it.
#
# The read's bytes M, one hinted copy of cells (src, byte 0 at cell 0's first byte, cell 0 zero):
#   bytes 16, 17   the class whose namespace addresses the object: 00 07 (market), 00 09 (release), 00 0a (fee),
#                  00 61 (a trader pre-balance, validation.rs Evidence::pre_balance)
#   bytes 18 .. 22 L, the object's length (u32 big-endian), at most 2^20 (1 MiB)
#   bytes 22 ..    the object's L bytes
# The object is hashed once, in one stream (its inner digest under the namespace), across as many segments as its
# length needs; its decoding is decided from the bytes that stream takes. Core's decode is strict: a market policy is
# exactly 72 bytes (00 07 00 01, the constant-product family, the beta version, token a < token b, 32 bytes each), a
# fee policy exactly 8 (00 0a 00 01, a u32 below 10,000), a release policy exactly 8 (00 09 00 01, the owner-local
# full-close family 0x0001, the beta version). The prover says whether the bytes decode; when it says they do not, it names
# a reason that is true of them: the length is not the class's, a byte of the head differs from the class's (the byte
# inside the object), or (with the class's length) the tokens are not strictly ordered or the fee is not below the
# denominator. A trader pre-balance is exactly 108 bytes (00 61 00 01, genesis, device, policy commit, a u64 amount,
# big-endian, not zero: TraderPreBalance::decode); its reasons are the length, a byte of the head, the amount zero.
#
# The fact (F_obj): the class, the address the bytes take, whether they decode, and what they decode to (a market's
# token a and token b, a fee's g^bps, a pre-balance's genesis, device, commit and amount, the amount's 8 bytes the
# low lane of one cell). It names the address and never the slot: that the address is the one a vault's
# slot names, and Core's order over a vault's three slots (market, fee, release: the first that does not decode is the
# vault's Invalid; slots that do not name three objects of these classes are escrow terms), are the fact's reader's.
# Bytes that do not take the slot's address are Core's NonVerifyingObject (Incomplete, never Invalid): they prove to a
# fact naming another address, which the reader refuses.
# ======================================================================== sofi object: constants
# The state between two steps, SO_STW cells: the position (g^p), what the next step reads (g^at), the object's end
# (g^end), the inner stream (where it takes bytes from, g^x or 1, and its state), the class (g^k: 0 market, 1 release,
# 2 fee, 3 trader pre-balance, the namespace streams' order in the exercise's constants block), whether the object decodes, its address
# (two cells, at its end), what it decodes to (eight cells).
SO_P = 0
SO_AT = 1
SO_END = 2
SO_IF = 3
SO_ID = 4
SO_CL = 5
SO_OK = 6
SO_A = 7
SO_C = 9
SO_STW = 17
# What the next step reads (g^code).
OT_HEAD = 0
OT_BODY = 1
OT_DONE = 2
SO_NARMS = 3
SO_M_OFF = 16
SO_MAXL = 1048576
# The constants block: a plain BLAKE3's stream, each namespace's inner stream, each namespace's address stream after
# the storage-object tag and the namespace's bytes (the exercise's, 0x0007, 0x0009, 0x000a, 0x0061 in that order),
# zero cells.
XO_E0 = 0
XO_CI0 = 48
XO_CA0 = 240
XO_Z = 432
SO_KB = 440
SO_DW = 2 + SO_STW + SS_SW
SO_STATE0 = SO_STATE0_PLACEHOLDER
SO_STATE1 = SO_STATE1_PLACEHOLDER
SO_START0 = SO_START0_PLACEHOLDER
SO_START1 = SO_START1_PLACEHOLDER
# The fact's key: H(DSM/economic-proof/sofi-object/v1 || 0).
SO_KFACT0 = SO_KFACT0_PLACEHOLDER
SO_KFACT1 = SO_KFACT1_PLACEHOLDER
# ======================================================================== sofi object: functions


def so_consts():
    kb = HeapBuf(SO_KB)
    for i in unroll(0, SS_SW):
        kb[GEN ** (XO_E0 + i)] = SS_E0[i]
        kb[GEN ** (XO_CI0 + i)] = EX_CI0[i]
        kb[GEN ** (XO_CI0 + 48 + i)] = EX_CI1[i]
        kb[GEN ** (XO_CI0 + 96 + i)] = EX_CI2[i]
        kb[GEN ** (XO_CI0 + 144 + i)] = EX_CI3[i]
        kb[GEN ** (XO_CA0 + i)] = EX_CA0[i]
        kb[GEN ** (XO_CA0 + 48 + i)] = EX_CA1[i]
        kb[GEN ** (XO_CA0 + 96 + i)] = EX_CA2[i]
        kb[GEN ** (XO_CA0 + 144 + i)] = EX_CA3[i]
    for i in unroll(0, 8):
        kb[GEN ** (XO_Z + i)] = 0
    return kb


@inline
def so_u32(w, k: Const):
    # The big-endian u32 at w[k .. k + 4] as g^value.
    a = ss_p256(w[k])
    b = ss_p256(w[k + 1] * a)
    c = ss_p256(w[k + 2] * b)
    return w[k + 3] * c


@inline
def so_ctl(t, p, at, end):
    t[1] = p
    t[GEN ** SO_AT] = at
    t[GEN ** SO_END] = end
    return


def so_ne(a, b):
    # a != b: the prover gives the inverse of their difference.
    x = hint_witness("so_inv")
    assert (a + b) * x == 1
    return 1


def so_lt32(src, xa, xb, want):
    # The 32 bytes from xa below the 32 bytes from xb in byte order (want 1), or not below them (want 0): the prover
    # names the first byte they differ at (32 when none does), the bytes before it equal.
    ga = HeapBuf(33)
    gb = HeapBuf(33)
    for h in unroll(0, 2):
        wa = as_at(src, xa * GEN ** (16 * h))
        wb = as_at(src, xb * GEN ** (16 * h))
        for k in unroll(0, 16):
            ga[GEN ** (16 * h + k)] = wa[k]
            gb[GEN ** (16 * h + k)] = wb[k]
    jg = hint_witness("so_j")
    assert log(jg) < 33
    if jg != 1:
        for ig in mul_range(1, jg):
            assert ga[ig] == gb[ig]
    if jg == GEN ** 32:
        assert want == 0
    else:
        if want == 1:
            ss_le(ga[jg] * GEN, gb[jg])
        else:
            ss_le(gb[jg] * GEN, ga[jg])
    return 1


@inline
def so_head(w, e0: Const, e1: Const, e2: Const, e3: Const, e4: Const, e5: Const, e6: Const, e7: Const, n: Const, ok):
    # The first n (4 or 8) bytes of the object at w against the class's head e0 .. e7: each equal when it decodes;
    # when it does not and the prover names the head, one of them (the prover's, one-hot) differs.
    sel = StackBuf(8)
    hint_witness(sel, "so_sel")
    d = 0
    s = 0
    ex = StackBuf(8)
    ex[0] = GEN ** e0
    ex[1] = GEN ** e1
    ex[2] = GEN ** e2
    ex[3] = GEN ** e3
    ex[4] = GEN ** e4
    ex[5] = GEN ** e5
    ex[6] = GEN ** e6
    ex[7] = GEN ** e7
    for i in unroll(0, n):
        assert sel[i] * sel[i] == sel[i]
        s = s + sel[i]
        d = d + sel[i] * (w[i] + ex[i])
        if ok == 1:
            assert w[i] == ex[i]
    return s, d


def so_zero(t, k: Const):
    # The content cells from SO_C + k on are zero.
    for i in unroll(k, 8):
        t[GEN ** (SO_C + i)] = 0
    return


def so_decode(src, t, cl, ok, gl, obj):
    # Whether the object at obj (gl = g^L) decodes under the class cl (g^k), as Core's strict decoders say. When the
    # prover says it does not: its reason (g^r, 1 when it decodes), true of the bytes. The decoded fields go into the
    # content cells, each written once.
    w = as_at(src, obj)
    r = hint_witness("so_why")
    assert log(r) < 3
    if ok == 1:
        assert r == 1
    if cl == 1:
        # Market: 00 07 00 01, family 0x0001, the beta version 0x0001; token a < token b.
        s, d = so_head(w, 0, 7, 0, 1, 0, 1, 0, 1, 8, ok)
        if ok == 1:
            assert gl == GEN ** 72
            assert s == 0
            so_lt32(src, obj * GEN ** 8, obj * GEN ** 40, 1)
            ta = as_take(src, obj * GEN ** 8, GEN ** 2)
            tb = as_take(src, obj * GEN ** 40, GEN ** 2)
            t[GEN ** SO_C] = ta[1]
            t[GEN ** (SO_C + 1)] = ta[GEN]
            t[GEN ** (SO_C + 2)] = tb[1]
            t[GEN ** (SO_C + 3)] = tb[GEN]
            so_zero(t, 4)
        else:
            so_zero(t, 0)
            if r == 1:
                assert s == 0
                so_ne(gl, GEN ** 72)
            elif r == GEN:
                assert s == 1
                ss_le(GEN ** 8, gl)
                so_ne(d, 0)
            else:
                assert s == 0
                assert gl == GEN ** 72
                so_lt32(src, obj * GEN ** 8, obj * GEN ** 40, 0)
    elif cl == GEN:
        # Release: 00 09 00 01, family 0x0001 (owner-local full close), the beta version 0x0001.
        so_zero(t, 0)
        s, d = so_head(w, 0, 9, 0, 1, 0, 1, 0, 1, 8, ok)
        if ok == 1:
            assert gl == GEN ** 8
            assert s == 0
        else:
            if r == 1:
                assert s == 0
                so_ne(gl, GEN ** 8)
            else:
                assert r == GEN
                assert s == 1
                ss_le(GEN ** 8, gl)
                so_ne(d, 0)
    elif cl == GEN ** 2:
        # Fee: 00 0a 00 01, a u32 below FEE_DENOMINATOR (10,000).
        so_zero(t, 1)
        s, d = so_head(w, 0, 10, 0, 1, 0, 0, 0, 0, 4, ok)
        fe = so_u32(w, 4)
        if ok == 1:
            assert gl == GEN ** 8
            assert s == 0
            ss_le(fe * GEN, GEN ** 10000)
            t[GEN ** SO_C] = fe
        else:
            t[GEN ** SO_C] = 0
            if r == 1:
                assert s == 0
                so_ne(gl, GEN ** 8)
            elif r == GEN:
                assert s == 1
                ss_le(GEN ** 4, gl)
                so_ne(d, 0)
            else:
                assert s == 0
                assert gl == GEN ** 8
                ss_le(GEN ** 10000, fe)
    else:
        # Trader pre-balance: 00 61 00 01, genesis, device, policy commit (32 bytes each), a u64 amount (big-endian)
        # not zero, nothing after it.
        assert cl == GEN ** 3
        s, d = so_head(w, 0, 97, 0, 1, 0, 0, 0, 0, 4, ok)
        if ok == 1:
            assert gl == GEN ** 108
            assert s == 0
            gd = as_take(src, obj * GEN ** 4, GEN ** 6)
            am = as_take(src, obj * GEN ** 100, GEN)
            amc = ss_head_of(am[1], 8)
            assert amc != 0
            for i in unroll(0, 6):
                t[GEN ** (SO_C + i)] = gd[GEN ** i]
            t[GEN ** (SO_C + 6)] = amc
            so_zero(t, 7)
        else:
            so_zero(t, 0)
            if r == 1:
                assert s == 0
                so_ne(gl, GEN ** 108)
            elif r == GEN:
                assert s == 1
                ss_le(GEN ** 4, gl)
                so_ne(d, 0)
            else:
                assert s == 0
                assert gl == GEN ** 108
                az = as_take(src, obj * GEN ** 100, GEN)
                azc = ss_head_of(az[1], 8)
                assert azc == 0
    return 1


def so_head_arm(src, kb, s, t):
    # The class (its two bytes) and the object's length; whether the object decodes. The inner stream begins at the
    # object's first byte under the class's namespace.
    p = s[1]
    assert s[GEN ** SO_AT] == GEN ** OT_HEAD
    w = as_at(src, p)
    cl = hint_witness("so_cl")
    assert log(cl) < 4
    assert w[0] == 1
    if cl == 1:
        assert w[1] == GEN ** 7
    elif cl == GEN:
        assert w[1] == GEN ** 9
    elif cl == GEN ** 2:
        assert w[1] == GEN ** 10
    else:
        assert w[1] == GEN ** 97
    gl = so_u32(w, 2)
    ss_le(gl, GEN ** SO_MAXL)
    obj = p * GEN ** 6
    ok = hint_witness("so_ok")
    assert ok * ok == ok
    so_decode(src, t, cl, ok, gl, obj)
    so_ctl(t, obj, GEN ** OT_BODY, obj * gl)
    t[GEN ** SO_IF] = obj
    t[GEN ** SO_ID] = kb * GEN ** XO_CI0 * cl ** 48
    t[GEN ** SO_CL] = cl
    t[GEN ** SO_OK] = ok
    t[GEN ** SO_A] = 0
    t[GEN ** (SO_A + 1)] = 0
    return 1


def so_body(src, kb, s, t):
    # The object's bytes up to the prover's q (the stream takes them lazily, at the segment's end or the object's); at
    # the object's end, its inner digest and its address under the class's namespace.
    p = s[1]
    assert s[GEN ** SO_AT] == GEN ** OT_BODY
    end = s[GEN ** SO_END]
    cl = s[GEN ** SO_CL]
    q = hint_witness("so_q")
    ss_le(q, end)
    for i in unroll(0, SO_STW):
        if const(i == SO_P):
            t[1] = q
        elif const(((i + 256 - SO_IF) // 256) * (1 - (i + 256 - SO_ID - 1) // 256) + ((i + 256 - SO_A) // 256) * (1 - (i + 256 - SO_A - 2) // 256) + (1 - (i + 256 - SO_AT - 1) // 256) * ((i + 256 - SO_AT) // 256) == 0):
            t[GEN ** i] = s[GEN ** i]
    if q == end:
        ib = HeapBuf(4)
        st = ss_flush(s[GEN ** SO_ID], src, s[GEN ** SO_IF], end)
        inner = ss_final(st)
        ib[1] = 0
        ib[GEN] = inner[0]
        ib[GEN ** 2] = inner[1]
        ib[GEN ** 3] = 0
        a = ss_final(ss_run(kb * GEN ** XO_CA0 * cl ** 48, ib, GEN ** 16, GEN ** 32))
        t[GEN ** SO_AT] = GEN ** OT_DONE
        t[GEN ** SO_IF] = 1
        t[GEN ** SO_ID] = kb * GEN ** XO_E0
        t[GEN ** SO_A] = a[0]
        t[GEN ** (SO_A + 1)] = a[1]
    else:
        ss_le(p * GEN, q)
        t[GEN ** SO_AT] = GEN ** OT_BODY
        t[GEN ** SO_IF] = s[GEN ** SO_IF]
        t[GEN ** SO_ID] = s[GEN ** SO_ID]
        t[GEN ** SO_A] = 0
        t[GEN ** (SO_A + 1)] = 0
    return 1


def so_steps(src, kb, sts, n):
    # n steps from the state at sts, each writing the next SO_STW cells on (a stride of 32).
    for ig in mul_range(1, n):
        i2 = ig * ig
        i4 = i2 * i2
        i8 = i4 * i4
        i16 = i8 * i8
        s = sts * i16 * i16
        t = s * GEN ** 32
        op = hint_witness("so_op")
        assert log(op) < 2
        done = match(log(op), range(0, 1), lambda k: so_head_arm(src, kb, s, t), range(1, 2), lambda k: so_body(src, kb, s, t))
    return 1


def so_digest(kb, s):
    # The digest of the state s: its cells (the stream pointer as zero) and the stream's cells.
    b = HeapBuf(SO_DW + 2)
    b[1] = 0
    b[GEN] = SO_STATE0
    b[GEN ** 2] = SO_STATE1
    for i in unroll(0, SO_STW):
        if const(i == SO_ID):
            b[GEN ** (3 + i)] = 0
        else:
            b[GEN ** (3 + i)] = s[GEN ** i]
    sk = s[GEN ** SO_ID]
    bk = b * GEN ** (3 + SO_STW)
    for xi in mul_range(1, GEN ** SS_SW):
        bk[xi] = sk[xi]
    b[GEN ** (SO_DW + 1)] = 0
    d0, d1 = ss_hash(kb, b, GEN ** (16 * SO_DW))
    return d0, d1


def so_segment():
    # One segment proof's work: the read from the state the previous segment's digest names (or the read's start)
    # over M's bytes from that state's position, and the digest of the state it ends at or, the last, F_obj.
    fi = hint_witness("so_first")
    la = hint_witness("so_last")
    c0 = hint_witness("so_c0")
    nch = hint_witness("so_nch")
    n = hint_witness("so_steps")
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
    raw = HeapBuf(SO_STW)
    sw = HeapBuf(SS_SW)
    fs = HeapBuf(SO_STW)
    fb = HeapBuf(18)
    io = StackBuf(2)
    oo = StackBuf(2)
    kb = so_consts()
    for cg in mul_range(1, nch):
        g2 = cg * cg
        g4 = g2 * g2
        g8 = g4 * g4
        g16 = g8 * g8
        hint_witness(buf[g16 : g16 + 16], "so_src")
    src = buf / c0
    if fi == 1:
        for i in unroll(0, SO_STW):
            if const(i == SO_P):
                sts[GEN ** i] = GEN ** SO_M_OFF
            elif const(i == SO_AT):
                sts[GEN ** i] = GEN ** OT_HEAD
            elif const(i == SO_END):
                sts[GEN ** i] = 1
            elif const(i == SO_IF):
                sts[GEN ** i] = 1
            elif const(i == SO_ID):
                sts[GEN ** i] = kb * GEN ** XO_E0
            elif const(i == SO_CL):
                sts[GEN ** i] = 1
            else:
                sts[GEN ** i] = 0
        io[0] = SO_START0
        io[1] = SO_START1
    else:
        hint_witness(raw[0:SO_STW], "so_s0")
        hint_witness(sw[0:SS_SW], "so_sw")
        for i in unroll(0, SO_STW):
            if const(i == SO_ID):
                sts[GEN ** i] = sw
            else:
                sts[GEN ** i] = raw[GEN ** i]
        d0, d1 = so_digest(kb, sts)
        io[0] = d0
        io[1] = d1
    p0 = sts[1]
    done = so_steps(src, kb, sts, n)
    f = sts * n32
    x1 = f[1]
    assert x1 != p0
    if la == 1:
        # The object's end: F_obj.
        assert f[GEN ** SO_AT] == GEN ** OT_DONE
        fb[1] = 0
        fb[GEN] = SO_KFACT0
        fb[GEN ** 2] = SO_KFACT1
        fb[GEN ** 3] = f[GEN ** SO_CL]
        fb[GEN ** 4] = f[GEN ** SO_A]
        fb[GEN ** 5] = f[GEN ** (SO_A + 1)]
        fb[GEN ** 6] = f[GEN ** SO_OK]
        for i in unroll(0, 8):
            fb[GEN ** (7 + i)] = f[GEN ** (SO_C + i)]
        fb[GEN ** 15] = 0
        e0, e1 = ss_hash(kb, fb, GEN ** (16 * 14))
        oo[0] = e0
        oo[1] = e1
    else:
        # The stream, while it takes bytes, takes them to the segment's end, and from there in the next.
        fr = f[GEN ** SO_IF]
        st = f[GEN ** SO_ID]
        if fr == 1:
            fs[GEN ** SO_IF] = 1
            fs[GEN ** SO_ID] = st
        else:
            nf = ss_flush(st, src, fr, x1)
            fs[GEN ** SO_IF] = x1
            fs[GEN ** SO_ID] = nf
        for i in unroll(0, SO_STW):
            if const(((i + 256 - SO_IF) // 256) * (1 - (i + 256 - SO_ID - 1) // 256) == 0):
                fs[GEN ** i] = f[GEN ** i]
        o0, o1 = so_digest(kb, fs)
        oo[0] = o0
        oo[1] = o1
    return fi, la, io[0], io[1], oo[0], oo[1]
