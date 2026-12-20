# Research build: F_claim, the 0x007A claim at a SoFi conditional position's root cell (SoFi Amendment S40), read as
# a stream in segments. Core reads it with AuthorizedSofiResolutionClaim::decode and sofi::signature::authorize
# (recognize_precommit, fulfillment_naming, verify_fulfillment), and derives C_q = derive::resolution_claim(P, F);
# sofi::lineage::derive_resolved then requires F.position = P.position + 1. This file is the program; it is built from
# the release segment program's source (the successor program's streams, the SPX256f check, as_take and as_at) with
# this file's constants and functions after it.
#
# The bytes, every integer big-endian, every count a u32, every length a u32 (Core's Cursor):
#   claim:   00 7a 00 01, lenF (1..327,680), F's signed envelope, lenP (1..327,680), P's body
#   F env:   00 5c 00 01, 00 39 (the body's class), lenB (1..262,144), F's body, 00 02 (the body's algorithm),
#            49,856 (the only signature length SPX256f verifies), the signature
#   F body:  00 39 00 01, precommit id, n (1..2,730), n digests strictly ascending, m (1..2,730), m attempts (vault id
#            strictly ascending, attempt u64), position u64, 00 02, 64, the key (64 bytes), AttA
#   P body:  00 37 00 01, G, DevID, position u64 (not 2^64 - 1: Core's next_position), the parent (00 3b or 00 3c,
#            00 01, a digest), E, n (1..2,730), n legs (vault id strictly ascending, parent root, setup ref), the
#            realize root, the void root, the set id, 00 02, 64, the key
# The algorithm is SPX256f's (0x0002, Core's sigalg::public_key_len knows no other), so both keys are 64 bytes.
#
# Six lazy streams run over the bytes (each a pointer to where its bytes not yet taken begin, 1 when it takes none,
# and its state): the claim's cell-entry id H(DSM/storage/cell-entry/v1 || 0 || claim) over the whole claim, F's
# identity H(fulfillment-id/v1 || 0 || F) and F's signing digest m_F = H(fulfillment-sign/v1 || 0 || F) over F's
# body, P's identity H(trader-precommit-id/v1 || 0 || P) over P's body, a plain BLAKE3 over the current list (F's
# policy fulfillment set, F's attempts, P's legs), whose digest is stated for the pieces that read the lists, and F's
# envelope's cell-entry id H(DSM/storage/cell-entry/v1 || 0 || F's signed envelope) over the claim's bytes 8 .. 8 + lenF
# (what the fulfillment cell K_ful(q) holds; the ladder ties it to that cell's value id). F's signature is verified in
# the step that holds its bytes, and the claim's id and the envelope's take those bytes from the cells the check
# wrote. What authorize checks: P names no other precommit id than F's; the two keys equal (and the algorithms, both
# SPX256f); H(DSM/devid || F.key || F.AttA) is P's DevID; F's signature under its key over m_F.

# ======================================================================== sofi claim: constants
# The state between two steps, SC_STW cells: the position, what the next step reads, the list's items left, the first
# five streams (each where its bytes not yet taken begin, and its state), the list's previous key, the three ends (F's
# envelope, F's body, P's body), then what the arms write, then F's envelope's stream and its id.
SC_P = 0
SC_AT = 1
SC_RUN = 2
SC_IF = 3
SC_ID = 4
SC_FF = 5
SC_FD = 6
SC_MF = 7
SC_MD = 8
SC_PF = 9
SC_PD = 10
SC_LF = 11
SC_LD = 12
SC_PV = 13
SC_FE = 15
SC_BE = 16
SC_PE = 17
SC_PID = 18
SC_SETD = 20
SC_ATTD = 22
SC_FPB = 24
SC_KEY = 32
SC_ATT = 36
SC_DEVF = 38
SC_FID = 40
SC_MFD = 42
SC_G = 44
SC_DEV = 46
SC_PPOS = 48
SC_PK = 49
SC_PREF = 50
SC_E = 52
SC_LEGD = 54
SC_V0 = 56
SC_R0 = 58
SC_REAL = 60
SC_VOID = 62
SC_SET = 64
SC_EF = 66
SC_ED = 67
SC_ENV = 68
SC_STW = 70
# What the next step reads (g^code).
ST_HEAD = 0
ST_SET = 1
ST_ATTH = 2
ST_ATT = 3
ST_FTAIL = 4
ST_FSIG = 5
ST_PHEAD = 6
ST_LEGS = 7
ST_PTAIL = 8
ST_DONE = 9
SC_NARMS = 9
# The claim's first byte in M (the cell-entry tag and its zero byte first); SPX256f's signature length; Core's bounds:
# MAX_EXERCISE_PART_BYTES, MAX_SETTLEMENT_PREIMAGE_BYTES, CANONICAL_MAX_LEGS.
SC_M_OFF = 26
SC_SIG = 49856
SC_PART = 327680
SC_BODY = 262144
SC_MAXN = 2730
# The constants block: a plain BLAKE3's stream, the claim id's, F's identity's, m_F's, P's identity's, the device id's;
# eight zero cells.
CK_E0 = 0
CK_ID0 = 48
CK_FID0 = 96
CK_MF0 = 144
CK_PID0 = 192
CK_DEV0 = 240
CK_Z = 288
SC_KB = 296
SC_ID0 = SC_ID0_PLACEHOLDER
SC_FID0 = SC_FID0_PLACEHOLDER
SC_MF0 = SC_MF0_PLACEHOLDER
SC_PID0 = SC_PID0_PLACEHOLDER
SC_DEV0 = SC_DEV0_PLACEHOLDER
SC_DW = 2 + SC_STW + 6 * SS_SW
SC_STATE0 = SC_STATE0_PLACEHOLDER
SC_STATE1 = SC_STATE1_PLACEHOLDER
SC_START0 = SC_START0_PLACEHOLDER
SC_START1 = SC_START1_PLACEHOLDER
# The fact's key: H(DSM/economic-proof/sofi-claim/v1 || 0).
SC_KFACT0 = SC_KFACT0_PLACEHOLDER
SC_KFACT1 = SC_KFACT1_PLACEHOLDER

# ======================================================================== sofi claim: functions


def sc_at(src, x):
    # as_at, called rather than inlined: one copy of its byte split for every arm.
    w = as_at(src, x)
    return w


@inline
def sc_ctl(t, p, at, run):
    t[1] = p
    t[GEN ** SC_AT] = at
    t[GEN ** SC_RUN] = run
    return


@inline
def sc_keep(s, t, a1: Const, b1: Const, a2: Const, b2: Const, a3: Const, b3: Const):
    # The cells from SC_IF on, outside [a1, b1), [a2, b2) and [a3, b3), as they were.
    for i in unroll(SC_IF, SC_STW):
        if const(((i + 256 - a1) // 256) * (1 - (i + 256 - b1) // 256) + ((i + 256 - a2) // 256) * (1 - (i + 256 - b2) // 256) + ((i + 256 - a3) // 256) * (1 - (i + 256 - b3) // 256) == 0):
            t[GEN ** i] = s[GEN ** i]
    return


@inline
def sc_cls(w, k: Const, hi: Const, lo: Const):
    # A CCB envelope at bytes k of w (ss_bytes): the class hi lo, schema 1.
    assert w[k] == GEN ** hi
    assert w[k + 1] == GEN ** lo
    assert w[k + 2] == 1
    assert w[k + 3] == GEN
    return


@inline
def sc_u32(w, k: Const):
    # g^n for the big-endian u32 at bytes k..k + 3 of w (ss_bytes).
    a = ss_p256(w[k])
    b = ss_p256(w[k + 1] * a)
    c = ss_p256(w[k + 2] * b)
    return w[k + 3] * c


@inline
def sc_count(w, k: Const, cap: Const):
    # A count or a length at bytes k of w, one at least and at most cap.
    n = sc_u32(w, k)
    ss_le(GEN, n)
    ss_le(n, GEN ** cap)
    return n


@inline
def sc_key_head(w, k: Const):
    # SPX256f's algorithm, then the key's length 64: 00 02 00 00 00 40.
    assert w[k] == 1
    assert w[k + 1] == GEN ** 2
    assert w[k + 2] == 1
    assert w[k + 3] == 1
    assert w[k + 4] == 1
    assert w[k + 5] == GEN ** 64
    return


def sc_lt(a0, a1, b0, b1):
    # The digest of cells (a0, a1) is below (b0, b1) as 32 big-endian bytes (Core's Ord on [u8; 32]): the prover
    # names the first byte they differ at.
    wa = ss_bytes(a0)
    wb = ss_bytes(a1)
    wc = ss_bytes(b0)
    wd = ss_bytes(b1)
    a = HeapBuf(32)
    b = HeapBuf(32)
    for i in unroll(0, 16):
        a[GEN ** i] = wa[i]
        a[GEN ** (16 + i)] = wb[i]
        b[GEN ** i] = wc[i]
        b[GEN ** (16 + i)] = wd[i]
    jg = hint_witness("sc_j")
    assert log(jg) < 32
    # The bytes before it equal (a loop, not one copy of the check for each byte it may be), a's the smaller there.
    if jg != 1:
        for ig in mul_range(1, jg):
            assert a[ig] == b[ig]
    ss_le(a[jg] * GEN, b[jg])
    return 1


def sc_list(src, s, t, sz: Const, code: Const, next: Const):
    # A piece of a list of sz-byte items, each led by its key: the prover's count of its items, one at least and no
    # more than are left; each item's key above the one before it (the list's previous key the state's). The list's
    # stream takes the bytes when the list ends.
    p = s[1]
    run = s[GEN ** SC_RUN]
    assert s[GEN ** SC_AT] == GEN ** code
    tk = hint_witness("sc_take")
    ss_le(GEN, tk)
    ss_le(tk, run)
    ks = HeapBuf(tk * tk * GEN ** 2)
    ks[1] = s[GEN ** SC_PV]
    ks[GEN] = s[GEN ** (SC_PV + 1)]
    for ig in mul_range(1, tk):
        x = p * ig ** sz
        k = as_take(src, x, GEN ** 2)
        kp = ks * ig * ig
        kp[GEN ** 2] = k[1]
        kp[GEN ** 3] = k[GEN]
        lt = sc_lt(kp[1], kp[GEN], kp[GEN ** 2], kp[GEN ** 3])
    last = ks * tk * tk
    r2 = run / tk
    if r2 == 1:
        sc_ctl(t, p * tk ** sz, GEN ** next, 1)
    else:
        sc_ctl(t, p * tk ** sz, GEN ** code, r2)
    t[GEN ** SC_PV] = last[1]
    t[GEN ** (SC_PV + 1)] = last[GEN]
    sc_keep(s, t, SC_PV, SC_PV + 2, 0, 0, 0, 0)
    return 1


def sc_head(src, kb, s, t):
    # The claim's envelope and F's length, F's envelope head, its body's class and length, the body's head, F's
    # precommit id, the set's count and its first digest. F's identity, m_F and the set's stream begin.
    p = s[1]
    assert s[GEN ** SC_AT] == GEN ** ST_HEAD
    w = sc_at(src, p)
    sc_cls(w, 0, 0, 122)
    lf = sc_count(w, 4, SC_PART)
    sc_cls(w, 8, 0, 92)
    assert w[12] == 1
    assert w[13] == GEN ** 57
    w2 = sc_at(src, p * GEN ** 14)
    lb = sc_count(w2, 0, SC_BODY)
    b = p * GEN ** 18
    sc_cls(w2, 4, 0, 57)
    pid = as_take(src, b * GEN ** 4, GEN ** 2)
    w3 = sc_at(src, b * GEN ** 36)
    n = sc_count(w3, 0, SC_MAXN)
    f1 = as_take(src, b * GEN ** 40, GEN ** 2)
    r = n / GEN
    if r == 1:
        sc_ctl(t, b * GEN ** 72, GEN ** ST_ATTH, 1)
    else:
        sc_ctl(t, b * GEN ** 72, GEN ** ST_SET, r)
    t[GEN ** SC_FF] = b
    t[GEN ** SC_FD] = kb * GEN ** CK_FID0
    t[GEN ** SC_MF] = b
    t[GEN ** SC_MD] = kb * GEN ** CK_MF0
    t[GEN ** SC_LF] = b * GEN ** 40
    t[GEN ** SC_LD] = kb * GEN ** CK_E0
    t[GEN ** SC_PV] = f1[1]
    t[GEN ** (SC_PV + 1)] = f1[GEN]
    t[GEN ** SC_FE] = p * GEN ** 8 * lf
    t[GEN ** SC_BE] = b * lb
    t[GEN ** SC_PID] = pid[1]
    t[GEN ** (SC_PID + 1)] = pid[GEN]
    sc_keep(s, t, SC_FF, SC_MD + 1, SC_LF, SC_BE + 1, SC_PID, SC_PID + 2)
    return 1


def sc_lhead(src, kb, s, t, sz: Const, d: Const, code: Const, next: Const):
    # A list ends where the next count is: its stream takes its last bytes and ends (its digest at d). The next
    # list's count (one at least, at most Core's), its first item's key; its stream begins.
    p = s[1]
    ld = ss_flush(s[GEN ** SC_LD], src, s[GEN ** SC_LF], p)
    dg = ss_final(ld)
    w = sc_at(src, p)
    n = sc_count(w, 0, SC_MAXN)
    f1 = as_take(src, p * GEN ** 4, GEN ** 2)
    r = n / GEN
    if r == 1:
        sc_ctl(t, p * GEN ** (4 + sz), GEN ** next, 1)
    else:
        sc_ctl(t, p * GEN ** (4 + sz), GEN ** code, r)
    t[GEN ** SC_LF] = p * GEN ** 4
    t[GEN ** SC_LD] = kb * GEN ** CK_E0
    t[GEN ** SC_PV] = f1[1]
    t[GEN ** (SC_PV + 1)] = f1[GEN]
    t[GEN ** d] = dg[0]
    t[GEN ** (d + 1)] = dg[1]
    sc_keep(s, t, SC_LF, SC_LD + 1, SC_PV, SC_PV + 2, d, d + 2)
    return 1


def sc_atth(src, kb, s, t):
    # F's attempts: the set ends, the attempts' count and first vault id.
    assert s[GEN ** SC_AT] == GEN ** ST_ATTH
    r = sc_lhead(src, kb, s, t, 40, SC_SETD, ST_ATT, ST_FTAIL)
    return r


def sc_ftail(src, kb, s, t):
    # F's body's tail: the attempts end; the position, SPX256f's algorithm and key length, the key, the AttA; the body
    # ends where its length said, and so do F's identity and m_F; the device id H(DSM/devid || key || AttA). Then the
    # envelope's algorithm (the body's) and its signature's length, SPX256f's.
    p = s[1]
    assert s[GEN ** SC_AT] == GEN ** ST_FTAIL
    ld = ss_flush(s[GEN ** SC_LD], src, s[GEN ** SC_LF], p)
    ad = ss_final(ld)
    w = sc_at(src, p)
    sc_key_head(w, 8)
    key = as_take(src, p * GEN ** 14, GEN ** 4)
    att = as_take(src, p * GEN ** 78, GEN ** 2)
    x = p * GEN ** 110
    assert x == s[GEN ** SC_BE]
    fd = ss_flush(s[GEN ** SC_FD], src, s[GEN ** SC_FF], x)
    fid = ss_final(fd)
    md = ss_flush(s[GEN ** SC_MD], src, s[GEN ** SC_MF], x)
    mf = ss_final(md)
    dv0 = ss_run(kb * GEN ** CK_DEV0, src, p * GEN ** 14, GEN ** 64)
    dv1 = ss_run(dv0, src, p * GEN ** 78, GEN ** 32)
    dv = ss_final(dv1)
    w2 = sc_at(src, x)
    assert w2[0] == 1
    assert w2[1] == GEN ** 2
    assert w2[2] == 1
    assert w2[3] == 1
    assert w2[4] == GEN ** 194
    assert w2[5] == GEN ** 192
    sc_ctl(t, x * GEN ** 6, GEN ** ST_FSIG, 1)
    t[GEN ** SC_FF] = 1
    t[GEN ** SC_FD] = fd
    t[GEN ** SC_MF] = 1
    t[GEN ** SC_MD] = md
    t[GEN ** SC_LF] = 1
    t[GEN ** SC_LD] = ld
    t[GEN ** SC_ATTD] = ad[0]
    t[GEN ** (SC_ATTD + 1)] = ad[1]
    for i in unroll(0, 8):
        t[GEN ** (SC_FPB + i)] = w[i]
    for i in unroll(0, 4):
        t[GEN ** (SC_KEY + i)] = key[GEN ** i]
    t[GEN ** SC_ATT] = att[1]
    t[GEN ** (SC_ATT + 1)] = att[GEN]
    t[GEN ** SC_DEVF] = dv[0]
    t[GEN ** (SC_DEVF + 1)] = dv[1]
    t[GEN ** SC_FID] = fid[0]
    t[GEN ** (SC_FID + 1)] = fid[1]
    t[GEN ** SC_MFD] = mf[0]
    t[GEN ** (SC_MFD + 1)] = mf[1]
    sc_keep(s, t, SC_FF, SC_MD + 1, SC_LF, SC_LD + 1, SC_ATTD, SC_MFD + 2)
    return 1


def sc_fsig(src, kb, s, t):
    # F's signature, by F's key over m_F, verified where its bytes are: the claim's id and F's envelope's take the
    # bytes before it from the claim's cells and its bytes from the cells the check wrote. F's envelope ends with it,
    # where its length said: its id ends.
    p = s[1]
    assert s[GEN ** SC_AT] == GEN ** ST_FSIG
    i1 = ss_flush(s[GEN ** SC_ID], src, s[GEN ** SC_IF], p)
    e1 = ss_flush(s[GEN ** SC_ED], src, s[GEN ** SC_EF], p)
    so = bs_sigbuf()
    sx_verify(s[GEN ** SC_KEY], s[GEN ** (SC_KEY + 1)], s[GEN ** (SC_KEY + 2)], s[GEN ** (SC_KEY + 3)], s[GEN ** SC_MFD], s[GEN ** (SC_MFD + 1)], so / GEN)
    i2 = ss_run(i1, so / GEN ** 4, GEN ** 64, GEN ** SC_SIG)
    e2 = ss_run(e1, so / GEN ** 4, GEN ** 64, GEN ** SC_SIG)
    ev = ss_final(e2)
    p2 = p * GEN ** SC_SIG
    assert p2 == s[GEN ** SC_FE]
    sc_ctl(t, p2, GEN ** ST_PHEAD, 1)
    t[GEN ** SC_IF] = p2
    t[GEN ** SC_ID] = i2
    t[GEN ** SC_EF] = 1
    t[GEN ** SC_ED] = e2
    t[GEN ** SC_ENV] = ev[0]
    t[GEN ** (SC_ENV + 1)] = ev[1]
    sc_keep(s, t, SC_IF, SC_ID + 1, SC_EF, SC_ENV + 2, 0, 0)
    return 1


def sc_succ_at(pb, fb, k: Const):
    # F's position is P's plus one, k the count of P's low bytes that are ff (ss_bytes order: byte 0 the most
    # significant): those bytes are 00 in F's, the next is one more in F's (so not ff in P's), and the rest equal.
    for i in unroll(0, k):
        assert pb[GEN ** (7 - i)] == GEN ** 255
        assert fb[GEN ** (7 - i)] == 1
    assert fb[GEN ** (7 - k)] == pb[GEN ** (7 - k)] * GEN
    for i in unroll(k + 1, 8):
        assert fb[GEN ** (7 - i)] == pb[GEN ** (7 - i)]
    return 1


def sc_succ(pb, fb):
    # P's position below 2^64 - 1 and F's the next (Core's next_position, derive_resolved): the prover names how many
    # low bytes carry; eight would be P at 2^64 - 1, which has no successor.
    kg = hint_witness("sc_carry")
    assert log(kg) < 8
    r = match(log(kg), range(0, 8), lambda k: sc_succ_at(pb, fb, k))
    return r


def sc_phead(src, kb, s, t):
    # P's length, P's head: G, DevID, its position (F's is the next), the parent (either kind), E, the legs' count and
    # the first leg's vault id and parent root. P's identity and the legs' stream begin.
    p = s[1]
    assert s[GEN ** SC_AT] == GEN ** ST_PHEAD
    w = sc_at(src, p)
    lp = sc_count(w, 0, SC_PART)
    q = p * GEN ** 4
    sc_cls(w, 4, 0, 55)
    g = as_take(src, q * GEN ** 4, GEN ** 2)
    dv = as_take(src, q * GEN ** 36, GEN ** 2)
    w2 = sc_at(src, q * GEN ** 68)
    pb = HeapBuf(8)
    fb = HeapBuf(8)
    for i in unroll(0, 8):
        pb[GEN ** i] = w2[i]
        fb[GEN ** i] = s[GEN ** (SC_FPB + i)]
    sc_succ(pb, fb)
    pk = hint_witness("sc_pk")
    assert log(pk) < 2
    assert w2[8] == 1
    assert w2[9] == GEN ** 59 * pk
    assert w2[10] == 1
    assert w2[11] == GEN
    pos = 0
    for i in unroll(0, 8):
        pos = pos + w2[16 + i] * GEN ** (8 * (7 - i))
    pr = as_take(src, q * GEN ** 80, GEN ** 2)
    e = as_take(src, q * GEN ** 112, GEN ** 2)
    w3 = sc_at(src, q * GEN ** 144)
    n = sc_count(w3, 0, SC_MAXN)
    v0 = as_take(src, q * GEN ** 148, GEN ** 2)
    r0 = as_take(src, q * GEN ** 180, GEN ** 2)
    r = n / GEN
    if r == 1:
        sc_ctl(t, q * GEN ** 244, GEN ** ST_PTAIL, 1)
    else:
        sc_ctl(t, q * GEN ** 244, GEN ** ST_LEGS, r)
    t[GEN ** SC_PF] = q
    t[GEN ** SC_PD] = kb * GEN ** CK_PID0
    t[GEN ** SC_LF] = q * GEN ** 148
    t[GEN ** SC_LD] = kb * GEN ** CK_E0
    t[GEN ** SC_PV] = v0[1]
    t[GEN ** (SC_PV + 1)] = v0[GEN]
    t[GEN ** SC_PE] = q * lp
    t[GEN ** SC_G] = g[1]
    t[GEN ** (SC_G + 1)] = g[GEN]
    t[GEN ** SC_DEV] = dv[1]
    t[GEN ** (SC_DEV + 1)] = dv[GEN]
    t[GEN ** SC_PPOS] = pos
    t[GEN ** SC_PK] = pk
    t[GEN ** SC_PREF] = pr[1]
    t[GEN ** (SC_PREF + 1)] = pr[GEN]
    t[GEN ** SC_E] = e[1]
    t[GEN ** (SC_E + 1)] = e[GEN]
    t[GEN ** SC_V0] = v0[1]
    t[GEN ** (SC_V0 + 1)] = v0[GEN]
    t[GEN ** SC_R0] = r0[1]
    t[GEN ** (SC_R0 + 1)] = r0[GEN]
    # The legs' digest is written when the legs end (sc_ptail); until then it is as it was.
    t[GEN ** SC_LEGD] = s[GEN ** SC_LEGD]
    t[GEN ** (SC_LEGD + 1)] = s[GEN ** (SC_LEGD + 1)]
    sc_keep(s, t, SC_PF, SC_PV + 2, SC_PE, SC_PE + 1, SC_G, SC_R0 + 2)
    return 1


def sc_ptail(src, kb, s, t):
    # P's tail: the legs end; the realize root, the void root, the set id, SPX256f's algorithm and key length, the key
    # (F's); P ends where its length said, and P's identity with it (F's precommit id); F's key and AttA derive P's
    # DevID.
    p = s[1]
    assert s[GEN ** SC_AT] == GEN ** ST_PTAIL
    ld = ss_flush(s[GEN ** SC_LD], src, s[GEN ** SC_LF], p)
    lg = ss_final(ld)
    re = as_take(src, p, GEN ** 2)
    vo = as_take(src, p * GEN ** 32, GEN ** 2)
    st = as_take(src, p * GEN ** 64, GEN ** 2)
    w = sc_at(src, p * GEN ** 96)
    sc_key_head(w, 0)
    ky = as_take(src, p * GEN ** 102, GEN ** 4)
    for i in unroll(0, 4):
        assert ky[GEN ** i] == s[GEN ** (SC_KEY + i)]
    x = p * GEN ** 166
    assert x == s[GEN ** SC_PE]
    pd = ss_flush(s[GEN ** SC_PD], src, s[GEN ** SC_PF], x)
    pi = ss_final(pd)
    assert pi[0] == s[GEN ** SC_PID]
    assert pi[1] == s[GEN ** (SC_PID + 1)]
    assert s[GEN ** SC_DEVF] == s[GEN ** SC_DEV]
    assert s[GEN ** (SC_DEVF + 1)] == s[GEN ** (SC_DEV + 1)]
    sc_ctl(t, x, GEN ** ST_DONE, 1)
    t[GEN ** SC_PF] = 1
    t[GEN ** SC_PD] = pd
    t[GEN ** SC_LF] = 1
    t[GEN ** SC_LD] = ld
    t[GEN ** SC_LEGD] = lg[0]
    t[GEN ** (SC_LEGD + 1)] = lg[1]
    t[GEN ** SC_REAL] = re[1]
    t[GEN ** (SC_REAL + 1)] = re[GEN]
    t[GEN ** SC_VOID] = vo[1]
    t[GEN ** (SC_VOID + 1)] = vo[GEN]
    t[GEN ** SC_SET] = st[1]
    t[GEN ** (SC_SET + 1)] = st[GEN]
    sc_keep(s, t, SC_PF, SC_LD + 1, SC_LEGD, SC_LEGD + 2, SC_REAL, SC_SET + 2)
    return 1


def sc_steps(src, kb, sts, n):
    # n steps from the state at sts, each writing the next SC_STW cells on (a stride of 128).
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
        done = match(log(op), range(0, 1), lambda k: sc_head(src, kb, s, t), range(1, 2), lambda k: sc_list(src, s, t, 32, ST_SET, ST_ATTH), range(2, 3), lambda k: sc_atth(src, kb, s, t), range(3, 4), lambda k: sc_list(src, s, t, 40, ST_ATT, ST_FTAIL), range(4, 5), lambda k: sc_ftail(src, kb, s, t), range(5, 6), lambda k: sc_fsig(src, kb, s, t), range(6, 7), lambda k: sc_phead(src, kb, s, t), range(7, 8), lambda k: sc_list(src, s, t, 96, ST_LEGS, ST_PTAIL), range(8, 9), lambda k: sc_ptail(src, kb, s, t))
    return 1


def sc_consts():
    kb = HeapBuf(SC_KB)
    for i in unroll(0, SS_SW):
        kb[GEN ** (CK_E0 + i)] = SS_E0[i]
        kb[GEN ** (CK_ID0 + i)] = SC_ID0[i]
        kb[GEN ** (CK_FID0 + i)] = SC_FID0[i]
        kb[GEN ** (CK_MF0 + i)] = SC_MF0[i]
        kb[GEN ** (CK_PID0 + i)] = SC_PID0[i]
        kb[GEN ** (CK_DEV0 + i)] = SC_DEV0[i]
    for i in unroll(0, 8):
        kb[GEN ** (CK_Z + i)] = 0
    return kb


def sc_digest(kb, s):
    # The digest of the state s: its cells (the six stream pointers as zero) and the six streams' cells.
    b = HeapBuf(SC_DW + 2)
    b[1] = 0
    b[GEN] = SC_STATE0
    b[GEN ** 2] = SC_STATE1
    for i in unroll(0, SC_STW):
        if const(i == SC_ID):
            b[GEN ** (3 + i)] = 0
        elif const(i == SC_FD):
            b[GEN ** (3 + i)] = 0
        elif const(i == SC_MD):
            b[GEN ** (3 + i)] = 0
        elif const(i == SC_PD):
            b[GEN ** (3 + i)] = 0
        elif const(i == SC_LD):
            b[GEN ** (3 + i)] = 0
        elif const(i == SC_ED):
            b[GEN ** (3 + i)] = 0
        else:
            b[GEN ** (3 + i)] = s[GEN ** i]
    for k in unroll(0, 5):
        sk = s[GEN ** (SC_ID + 2 * k)]
        bk = b * GEN ** (3 + SC_STW + k * SS_SW)
        for xi in mul_range(1, GEN ** SS_SW):
            bk[xi] = sk[xi]
    se = s[GEN ** SC_ED]
    be = b * GEN ** (3 + SC_STW + 5 * SS_SW)
    for xi in mul_range(1, GEN ** SS_SW):
        be[xi] = se[xi]
    b[GEN ** (SC_DW + 1)] = 0
    d0, d1 = ss_hash(kb, b, GEN ** (16 * SC_DW))
    return d0, d1


def sc_segment():
    # One segment proof's work: the read from the state the previous segment's digest names (or the claim's start)
    # over M's bytes from that state's position, and the digest of the state it ends at or, the last, the claim's
    # fact. The claim's bytes are one hinted copy of M's cells (src): every check and every stream reads those cells.
    fi = hint_witness("sc_first")
    la = hint_witness("sc_last")
    c0 = hint_witness("sc_c0")
    nch = hint_witness("sc_nch")
    n = hint_witness("sc_steps")
    assert fi * fi == fi
    assert la * la == la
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
    raw = HeapBuf(SC_STW)
    sw = HeapBuf(6 * SS_SW)
    fs = HeapBuf(SC_STW)
    om = HeapBuf(7)
    fb = HeapBuf(64)
    io = StackBuf(2)
    oo = StackBuf(2)
    kb = sc_consts()
    for cg in mul_range(1, nch):
        g2 = cg * cg
        g4 = g2 * g2
        g8 = g4 * g4
        g16 = g8 * g8
        hint_witness(buf[g16 : g16 + 16], "sc_src")
    src = buf / c0
    if fi == 1:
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
                sts[GEN ** i] = kb * GEN ** CK_ID0
            elif const(i == SC_FF):
                sts[GEN ** i] = 1
            elif const(i == SC_FD):
                sts[GEN ** i] = kb * GEN ** CK_FID0
            elif const(i == SC_MF):
                sts[GEN ** i] = 1
            elif const(i == SC_MD):
                sts[GEN ** i] = kb * GEN ** CK_MF0
            elif const(i == SC_PF):
                sts[GEN ** i] = 1
            elif const(i == SC_PD):
                sts[GEN ** i] = kb * GEN ** CK_PID0
            elif const(i == SC_LF):
                sts[GEN ** i] = 1
            elif const(i == SC_LD):
                sts[GEN ** i] = kb * GEN ** CK_E0
            elif const(i == SC_EF):
                sts[GEN ** i] = GEN ** (SC_M_OFF + 8)
            elif const(i == SC_ED):
                sts[GEN ** i] = kb * GEN ** CK_ID0
            else:
                sts[GEN ** i] = 0
        io[0] = SC_START0
        io[1] = SC_START1
    else:
        hint_witness(raw[0:SC_STW], "sc_s0")
        hint_witness(sw[0 : 6 * SS_SW], "sc_sw")
        for i in unroll(0, SC_STW):
            if const(i == SC_ID):
                sts[GEN ** i] = sw
            elif const(i == SC_FD):
                sts[GEN ** i] = sw * GEN ** SS_SW
            elif const(i == SC_MD):
                sts[GEN ** i] = sw * GEN ** (2 * SS_SW)
            elif const(i == SC_PD):
                sts[GEN ** i] = sw * GEN ** (3 * SS_SW)
            elif const(i == SC_LD):
                sts[GEN ** i] = sw * GEN ** (4 * SS_SW)
            elif const(i == SC_ED):
                sts[GEN ** i] = sw * GEN ** (5 * SS_SW)
            else:
                sts[GEN ** i] = raw[GEN ** i]
        d0, d1 = sc_digest(kb, sts)
        io[0] = d0
        io[1] = d1
    p0 = sts[1]
    done = sc_steps(src, kb, sts, n)
    f = sts * n128
    x1 = f[1]
    assert x1 != p0
    if la == 1:
        # The claim's end: its id ends with P, and the fact.
        assert f[GEN ** SC_AT] == GEN ** ST_DONE
        idd = ss_flush(f[GEN ** SC_ID], src, f[GEN ** SC_IF], x1)
        cid = ss_final(idd)
        fpos = 0
        for i in unroll(0, 8):
            fpos = fpos + TAB[f[GEN ** (SC_FPB + i)]] * GEN ** (8 * (7 - i))
        fb[1] = 0
        fb[GEN] = SC_KFACT0
        fb[GEN ** 2] = SC_KFACT1
        fb[GEN ** 3] = cid[0]
        fb[GEN ** 4] = cid[1]
        fb[GEN ** 5] = fpos
        # F_claim's cells after the claim's id and q (C_q's fields, then what the other pieces read): G, DevID,
        # F's identity, the realize and void roots, P's position, the parent's kind and digest, E, the legs' digest,
        # F's set's and attempts' digests, the set id, the first leg's vault id and parent root, P's identity, the
        # key, F's AttA, F's envelope's cell-entry id: 43 cells after the zero cell
        # (sofi_claim_program::Resolved::fact_cells).
        for i in unroll(0, 4):
            fb[GEN ** (6 + i)] = f[GEN ** (SC_G + i)]
        fb[GEN ** 10] = f[GEN ** SC_FID]
        fb[GEN ** 11] = f[GEN ** (SC_FID + 1)]
        for i in unroll(0, 4):
            fb[GEN ** (12 + i)] = f[GEN ** (SC_REAL + i)]
        for i in unroll(0, 8):
            fb[GEN ** (16 + i)] = f[GEN ** (SC_PPOS + i)]
        for i in unroll(0, 4):
            fb[GEN ** (24 + i)] = f[GEN ** (SC_SETD + i)]
        fb[GEN ** 28] = f[GEN ** SC_SET]
        fb[GEN ** 29] = f[GEN ** (SC_SET + 1)]
        for i in unroll(0, 4):
            fb[GEN ** (30 + i)] = f[GEN ** (SC_V0 + i)]
        fb[GEN ** 34] = f[GEN ** SC_PID]
        fb[GEN ** 35] = f[GEN ** (SC_PID + 1)]
        for i in unroll(0, 4):
            fb[GEN ** (36 + i)] = f[GEN ** (SC_KEY + i)]
        fb[GEN ** 40] = f[GEN ** SC_ATT]
        fb[GEN ** 41] = f[GEN ** (SC_ATT + 1)]
        fb[GEN ** 42] = f[GEN ** SC_ENV]
        fb[GEN ** 43] = f[GEN ** (SC_ENV + 1)]
        fb[GEN ** 44] = 0
        e0, e1 = ss_hash(kb, fb, GEN ** (16 * 43))
        oo[0] = e0
        oo[1] = e1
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
        fre = f[GEN ** SC_EF]
        ste = f[GEN ** SC_ED]
        if fre == 1:
            fs[GEN ** SC_EF] = 1
            fs[GEN ** SC_ED] = ste
        else:
            nfe = ss_flush(ste, src, fre, x1)
            fs[GEN ** SC_EF] = x1
            fs[GEN ** SC_ED] = nfe
        for i in unroll(0, SC_STW):
            if const(((i + 256 - SC_IF) // 256) * (1 - (i + 256 - SC_PV) // 256) + ((i + 256 - SC_EF) // 256) * (1 - (i + 256 - SC_ENV) // 256) == 0):
                fs[GEN ** i] = f[GEN ** i]
        o0, o1 = sc_digest(kb, fs)
        oo[0] = o0
        oo[1] = o1
    return fi, la, io[0], io[1], oo[0], oo[1]


def sc_statement(o):
    # A segment's statement cells at o (eight): 16, the mark of a SoFi claim segment; 0; the digest it starts from;
    # the digest it ends at or, the last, the fact; first; last.
    fi, la, i0, i1, o0, o1 = sc_segment()
    o[1] = 16
    o[GEN] = 0
    o[GEN ** 2] = i0
    o[GEN ** 3] = i1
    o[GEN ** 4] = o0
    o[GEN ** 5] = o1
    o[GEN ** 6] = fi
    o[GEN ** 7] = la
    return
