# Research build: a faucet claimant's reserve release read as a stream, in segments (DSM no-walk acceptance). The
# reference is crates/vault_step/src/release_seg_program.rs (its reader is Core's decode_and_verify_release and the
# entry checks of release_constructible but the parent's and the entry's authority evidence's, its image the state
# this program holds); this file is its program, built from this file's constants and functions, the SPX256f
# program's, the stream functions of guests/bundle_seg.py, the successor segment program's (guests/succ_seg.py:
# ss_run, ss_final, ss_head, ss_bytes, ss_le, ss_flush, ss_hash, ss_cell) and its own as_take and as_at (realigned
# reads of the release's bytes).
#
# Core decodes the release strictly (prost, then re-encode equality) and the claimant's directory entry the same way,
# so the bytes are one canonical layout, every field in order and each required field present:
#   envelope:  0a len body, 12 c0 85 03 signature (SPX256f's 49,856 bytes: a signature of another length does not
#              verify)
#   body:      0a 20 reserve, 12 20 parent root, 18 generation (a varint, not zero), 20 90 4e (the payout, 10,000),
#              2a 20 genesis, 32 20 device, [38 position (a varint, left out at 0)], 42 20 operation digest,
#              4a 20 set, 52 len claimant
#   claimant:  0a 40 key, 12 20 AttA, 1a len entry (at most 262,144 bytes)
#   entry:     0a len entry body, 12 c0 85 03 the entry's signature
#   entry body: 0a 20 genesis, 12 20 device, 1a 40 AK, 22 20 AttA, 2a a0 09 Kyber key (1,184 bytes),
#              [30 counter (a varint, left out at 0)], 3a 20 authority position, 42 len authority evidence,
#              4a 40 first-inbox lock, 52 40 cell lock
# A key or a lock of another length, or a Kyber key of another, Core refuses (the entry's verify, or a signature that
# does not verify); every length a field's varint holds is under 2^21 (ss_head, three bytes at most), every value a
# u64 varint of one to ten bytes, minimal, the tenth byte 1 (prost refuses any other), not zero (proto3 leaves a zero
# out, and Core re-encodes).
#
# Four hashes run over the same bytes at four alignments: the release's address (BLAKE3 of M = tag || 0 ||
# envelope, from M's byte 30), the body's signing digest (the body's bytes, after its tag), the entry's (the entry
# body's) and the entry's authority evidence's address (the evidence's). Each is a lazy stream: a pointer to where
# its bytes not yet taken begin (1 when it is not taking bytes), the bytes taken when a step needs the stream or the
# segment ends. The two signatures, the entry's (its AK over the entry's digest) and the release's (the claimant's
# key over the body's), are each verified in the step that holds their bytes: the check writes the signature's cells,
# and every stream that holds those bytes takes them from those cells in place (the address and the body's digest
# the entry's, the address the release's), so the bytes verified are the bytes hashed.
#
# What is checked of what is not about the parent: the reserve the network's; the payout; the claimant's device id
# H(DSM/devid || key || AttA) the recipient's; the entry naming the recipient's genesis and device, the claimant's
# key and AttA; the entry's three keys distinct; both signatures. The parent root, the generation, the set, the
# recipient, its position and operation digest, the key, the entry's evidence's address and authority position and
# both signing digests are stated in the fact (facts::release) for the reserve step and the discharge.

# ======================================================================== release segments: constants
# The state between two steps, RS_STW cells (release_seg_program.rs, Image::cells): the position, what the next step
# reads, the run's bytes left, the four streams (each where its bytes not yet taken begin, and its state), then what
# each arm writes, in the order the arms write it: the head's fields and where the body ends; the claim's fields and
# where the claimant, the entry and the entry's body end; the tail's two digests; the body's digest.
RQ_P = 0
RQ_AT = 1
RQ_RUN = 2
RQ_AF = 3
RQ_AD = 4
RQ_BF = 5
RQ_BD = 6
RQ_CF = 7
RQ_CD = 8
RQ_DF = 9
RQ_DD = 10
RQ_PAR = 11
RQ_GEN = 13
RQ_POS = 14
RQ_GNS = 15
RQ_DEV = 17
RQ_BE = 19
RQ_OPD = 20
RQ_SET = 22
RQ_KEY = 24
RQ_APOS = 28
RQ_CE = 30
RQ_EE = 31
RQ_EBE = 32
RQ_EADDR = 33
RQ_ESD = 35
RQ_RSD = 37
RS_STW = 39
# What the next step reads (g^code): the envelope's head to the position; the operation digest to the evidence; a
# run of the evidence; the entry's tail; the entry's signature; the release's signature; nothing (the end).
RT_HEAD = 0
RT_CLAIM = 1
RT_RUN = 2
RT_TAIL = 3
RT_ESIG = 4
RT_RSIG = 5
RT_DONE = 6
RS_NARMS = 6
# The envelope's first byte in M, and SPX256f's signature length; the longest entry Core takes
# (native_reserve::MAX_DIRECTORY_ENTRY_BYTES).
RS_M_OFF = 30
RS_SIG = 49856
RS_ECAP = 262144
# The constants block: a plain BLAKE3's stream, and the streams the address, the body's digest, the entry's digest,
# the evidence's address and the device id begin from; eight zero cells.
RK_E0 = 0
RK_ADDR0 = 48
RK_BODY0 = 96
RK_ENT0 = 144
RK_EVD0 = 192
RK_DEV0 = 240
RK_Z = 288
RS_KB = 296
RS_ADDR0 = RS_ADDR0_PLACEHOLDER
RS_BODY0 = RS_BODY0_PLACEHOLDER
RS_ENT0 = RS_ENT0_PLACEHOLDER
RS_EVD0 = RS_EVD0_PLACEHOLDER
RS_DEV0 = RS_DEV0_PLACEHOLDER
# A state's digest: BLAKE3 of the tag's two cells, the state's cells (its four stream pointers as zero) and the four
# streams' cells.
RS_DW = 2 + RS_STW + 4 * SS_SW
RS_STATE0 = RS_STATE0_PLACEHOLDER
RS_STATE1 = RS_STATE1_PLACEHOLDER
RS_START0 = RS_START0_PLACEHOLDER
RS_START1 = RS_START1_PLACEHOLDER
# The network's reserve id (era_reserve_id), the fact's key (facts.rs, release: H(tag || 0)), and the address's
# outer message before the payload's digest (TAG_STORAGE_OBJECT || 0 || TAG_RELEASE: 48 bytes, three cells).
RS_RES0 = RS_RES0_PLACEHOLDER
RS_RES1 = RS_RES1_PLACEHOLDER
RS_KREL0 = RS_KREL0_PLACEHOLDER
RS_KREL1 = RS_KREL1_PLACEHOLDER
RS_OUT = RS_OUT_PLACEHOLDER

# ======================================================================== release segments: functions


def as_take(src, x, jn):
    # J realigned cells (jn = g^J) of the bytes from byte x of src: cell j holds bytes x + 16 j .. x + 16 j + 16.
    sg, cg = ss_cell(x)
    o = HeapBuf(jn)
    oc = match(log(sg), range(0, 16), lambda s: bs_realign_ro(src * cg, o, jn, s))
    return oc


@inline
def as_at(src, x):
    # The 16 bytes from byte x of src: g^(byte k) at w[k], its pattern at w[16 + k] (ss_bytes).
    o = as_take(src, x, GEN)
    w = ss_bytes(o[1])
    return w


def rr_vk(c, w: Const):
    # The varint of w bytes after the key in c (g^(byte k) at c[g^k], its pattern at c[g^(16 + k)]) as Core's
    # encoding writes a uint64: its first w - 1 bytes carry the continuation bit, its last does not and is not zero
    # (a zero written out is not canonical, and a longer varint ending in zero is not minimal); of ten bytes, the last
    # is 1 (prost refuses any other). Returned: its value, a cell of its integer bits.
    v = 0
    for i in unroll(0, w - 1):
        q = c[GEN ** (1 + i)] / GEN ** 128
        assert log(q) < 128
        v = v + (c[GEN ** (17 + i)] + 128) * GEN ** (7 * i)
    assert log(c[GEN ** w]) < 128
    assert c[GEN ** w] != 1
    if const(w == 10):
        assert c[GEN ** w] == GEN
    v = v + c[GEN ** (16 + w)] * GEN ** (7 * (w - 1))
    return v


def rr_vint(src, x, key: Const):
    # A varint field at byte x: its key, then a varint of the width the prover names (rr_vw, one to ten bytes).
    # Returned: its value and g to the field's bytes.
    c = as_at(src, x)
    assert c[0] == GEN ** key
    cb = HeapBuf(32)
    for k in unroll(0, 32):
        cb[GEN ** k] = c[k]
    wg = hint_witness("rr_vw")
    wm = wg / GEN
    assert log(wm) < 10
    v = match(log(wm), range(0, 10), lambda k: rr_vk(cb, k + 1))
    return v, wg * GEN


def rr_differ(a, b):
    # The 64-byte values at a and b (four cells each) differ: in the cell the hinted bits name, its difference
    # inverted.
    s = StackBuf(4)
    hint_witness(s[0:4], "rr_sel")
    for k in unroll(0, 4):
        assert s[k] * s[k] == s[k]
    assert s[0] + s[1] + s[2] + s[3] == 1
    d = s[0] * (a[1] + b[1]) + s[1] * (a[GEN] + b[GEN]) + s[2] * (a[GEN ** 2] + b[GEN ** 2]) + s[3] * (a[GEN ** 3] + b[GEN ** 3])
    iv = hint_witness("rr_inv")
    assert d * iv == 1
    return


@inline
def rr_ctl(t, p, at, run):
    t[1] = p
    t[GEN ** RQ_AT] = at
    t[GEN ** RQ_RUN] = run
    return


@inline
def rr_keep(s, t, a1: Const, b1: Const, a2: Const, b2: Const, a3: Const, b3: Const):
    # The cells from RQ_AF on, outside [a1, b1), [a2, b2) and [a3, b3), as they were.
    for i in unroll(RQ_AF, RS_STW):
        if const(((i + 256 - a1) // 256) * (1 - (i + 256 - b1) // 256) + ((i + 256 - a2) // 256) * (1 - (i + 256 - b2) // 256) + ((i + 256 - a3) // 256) * (1 - (i + 256 - b3) // 256) == 0):
            t[GEN ** i] = s[GEN ** i]
    return


def rr_head(src, kb, s, t):
    # The envelope's head to the recipient's position: the body's field key and length (the body's digest starts at
    # its first byte), the network's reserve, the parent root, the generation (not zero), the payout, the recipient's
    # genesis and device, and the position when it is written (the prover says whether: a field that is there and
    # said not to be, or not there and said to be, is the next key's mismatch).
    p = s[1]
    assert s[GEN ** RQ_AT] == GEN ** RT_HEAD
    o = as_take(src, p, GEN)
    key, ln, hb, pat = ss_head(o[1])
    assert key == 10
    q = p * hb
    a = as_at(src, q)
    assert a[0] == GEN ** 10
    assert a[1] == GEN ** 32
    rs = as_take(src, q * GEN ** 2, GEN ** 2)
    assert rs[1] == RS_RES0
    assert rs[GEN] == RS_RES1
    b = as_at(src, q * GEN ** 34)
    assert b[0] == GEN ** 18
    assert b[1] == GEN ** 32
    par = as_take(src, q * GEN ** 36, GEN ** 2)
    gv, gw = rr_vint(src, q * GEN ** 68, 24)
    x = q * GEN ** 68 * gw
    c = as_at(src, x)
    assert c[0] == GEN ** 32
    assert c[1] == GEN ** 144
    assert c[2] == GEN ** 78
    assert c[3] == GEN ** 42
    assert c[4] == GEN ** 32
    gns = as_take(src, x * GEN ** 5, GEN ** 2)
    d = as_at(src, x * GEN ** 37)
    assert d[0] == GEN ** 50
    assert d[1] == GEN ** 32
    dev = as_take(src, x * GEN ** 39, GEN ** 2)
    y = x * GEN ** 71
    hp = hint_witness("rr_hp")
    assert hp * hp == hp
    pq = StackBuf(2)
    if hp == 1:
        pv, pw = rr_vint(src, y, 56)
        pq[0] = pv
        pq[1] = pw
    else:
        pq[0] = 0
        pq[1] = 1
    rr_ctl(t, y * pq[1], GEN ** RT_CLAIM, 1)
    t[GEN ** RQ_BF] = q
    t[GEN ** RQ_BD] = kb * GEN ** RK_BODY0
    t[GEN ** RQ_PAR] = par[1]
    t[GEN ** (RQ_PAR + 1)] = par[GEN]
    t[GEN ** RQ_GEN] = gv
    t[GEN ** RQ_POS] = pq[0]
    t[GEN ** RQ_GNS] = gns[1]
    t[GEN ** (RQ_GNS + 1)] = gns[GEN]
    t[GEN ** RQ_DEV] = dev[1]
    t[GEN ** (RQ_DEV + 1)] = dev[GEN]
    t[GEN ** RQ_BE] = q * ln
    rr_keep(s, t, RQ_BF, RQ_BD + 1, RQ_PAR, RQ_BE + 1, 0, 0)
    return 1


def rr_claim(src, kb, s, t):
    # The operation digest to the entry's authority evidence: the operation digest, the set, the claimant (its key,
    # its AttA, its directory entry's length, at most Core's cap), the entry's body (the entry's digest starts at its
    # first byte): its genesis and device the recipient's, its AK the claimant's key, its AttA the claimant's, the
    # claimant's device id H(DSM/devid || key || AttA) the recipient's, the Kyber key's header (its 1,184 bytes only
    # hashed), the counter when it is written, the authority position, and the evidence's field key and length (the
    # evidence's address starts at its first byte). A run of the evidence's bytes is next.
    p = s[1]
    assert s[GEN ** RQ_AT] == GEN ** RT_CLAIM
    a = as_at(src, p)
    assert a[0] == GEN ** 66
    assert a[1] == GEN ** 32
    opd = as_take(src, p * GEN ** 2, GEN ** 2)
    b = as_at(src, p * GEN ** 34)
    assert b[0] == GEN ** 74
    assert b[1] == GEN ** 32
    st = as_take(src, p * GEN ** 36, GEN ** 2)
    oc = as_take(src, p * GEN ** 68, GEN)
    kc, cl, chb, cpat = ss_head(oc[1])
    assert kc == 82
    c = p * GEN ** 68 * chb
    d = as_at(src, c)
    assert d[0] == GEN ** 10
    assert d[1] == GEN ** 64
    ky = as_take(src, c * GEN ** 2, GEN ** 4)
    e = as_at(src, c * GEN ** 66)
    assert e[0] == GEN ** 18
    assert e[1] == GEN ** 32
    att = as_take(src, c * GEN ** 68, GEN ** 2)
    oe = as_take(src, c * GEN ** 100, GEN)
    ke, el, ehb, epat = ss_head(oe[1])
    assert ke == 26
    ss_le(el, GEN ** RS_ECAP)
    en = c * GEN ** 100 * ehb
    ob = as_take(src, en, GEN)
    kb2, bl, bhb, bpat = ss_head(ob[1])
    assert kb2 == 10
    eb = en * bhb
    f = as_at(src, eb)
    assert f[0] == GEN ** 10
    assert f[1] == GEN ** 32
    eg = as_take(src, eb * GEN ** 2, GEN ** 2)
    assert eg[1] == s[GEN ** RQ_GNS]
    assert eg[GEN] == s[GEN ** (RQ_GNS + 1)]
    g = as_at(src, eb * GEN ** 34)
    assert g[0] == GEN ** 18
    assert g[1] == GEN ** 32
    ed = as_take(src, eb * GEN ** 36, GEN ** 2)
    assert ed[1] == s[GEN ** RQ_DEV]
    assert ed[GEN] == s[GEN ** (RQ_DEV + 1)]
    h = as_at(src, eb * GEN ** 68)
    assert h[0] == GEN ** 26
    assert h[1] == GEN ** 64
    ak = as_take(src, eb * GEN ** 70, GEN ** 4)
    for i in unroll(0, 4):
        assert ak[GEN ** i] == ky[GEN ** i]
    j = as_at(src, eb * GEN ** 134)
    assert j[0] == GEN ** 34
    assert j[1] == GEN ** 32
    ea = as_take(src, eb * GEN ** 136, GEN ** 2)
    assert ea[1] == att[1]
    assert ea[GEN] == att[GEN]
    k = as_at(src, eb * GEN ** 168)
    assert k[0] == GEN ** 42
    assert k[1] == GEN ** 160
    assert k[2] == GEN ** 9
    dv0 = ss_run(kb * GEN ** RK_DEV0, src, c * GEN ** 2, GEN ** 64)
    dv1 = ss_run(dv0, src, c * GEN ** 68, GEN ** 32)
    dv = ss_final(dv1)
    assert dv[0] == s[GEN ** RQ_DEV]
    assert dv[1] == s[GEN ** (RQ_DEV + 1)]
    y = eb * GEN ** 1355
    hc = hint_witness("rr_hc")
    assert hc * hc == hc
    cq = StackBuf(1)
    if hc == 1:
        cv, cw = rr_vint(src, y, 48)
        cq[0] = cw
    else:
        cq[0] = 1
    u = y * cq[0]
    m = as_at(src, u)
    assert m[0] == GEN ** 58
    assert m[1] == GEN ** 32
    ap = as_take(src, u * GEN ** 2, GEN ** 2)
    ov = as_take(src, u * GEN ** 34, GEN)
    kv, vl, vhb, vpat = ss_head(ov[1])
    assert kv == 66
    assert vl != 1
    ev = u * GEN ** 34 * vhb
    rr_ctl(t, ev, GEN ** RT_RUN, vl)
    t[GEN ** RQ_CF] = eb
    t[GEN ** RQ_CD] = kb * GEN ** RK_ENT0
    t[GEN ** RQ_DF] = ev
    t[GEN ** RQ_DD] = kb * GEN ** RK_EVD0
    t[GEN ** RQ_OPD] = opd[1]
    t[GEN ** (RQ_OPD + 1)] = opd[GEN]
    t[GEN ** RQ_SET] = st[1]
    t[GEN ** (RQ_SET + 1)] = st[GEN]
    for i in unroll(0, 4):
        t[GEN ** (RQ_KEY + i)] = ky[GEN ** i]
    t[GEN ** RQ_APOS] = ap[1]
    t[GEN ** (RQ_APOS + 1)] = ap[GEN]
    t[GEN ** RQ_CE] = c * cl
    t[GEN ** RQ_EE] = en * el
    t[GEN ** RQ_EBE] = eb * bl
    rr_keep(s, t, RQ_CF, RQ_DD + 1, RQ_OPD, RQ_EBE + 1, 0, 0)
    return 1


def rr_run(src, kb, s, t):
    # A piece of the evidence's run: the prover's count of its bytes, one at least and no more than are left.
    p = s[1]
    run = s[GEN ** RQ_RUN]
    assert s[GEN ** RQ_AT] == GEN ** RT_RUN
    tk = hint_witness("rr_take")
    ss_le(GEN, tk)
    ss_le(tk, run)
    r2 = run / tk
    if r2 == 1:
        rr_ctl(t, p * tk, GEN ** RT_TAIL, 1)
    else:
        rr_ctl(t, p * tk, GEN ** RT_RUN, r2)
    rr_keep(s, t, 0, 0, 0, 0, 0, 0)
    return 1


def rr_tail(src, kb, s, t):
    # The entry's tail, at the evidence's end: the evidence's address (its stream takes its last bytes and ends),
    # the two locks, the entry's body ending after them (where its length said), the entry's digest (its stream ends
    # there), the three keys distinct (the first-inbox lock and the cell lock from the AK, and from each other), and
    # the entry's signature's field key and length.
    p = s[1]
    assert s[GEN ** RQ_AT] == GEN ** RT_TAIL
    dd = ss_flush(s[GEN ** RQ_DD], src, s[GEN ** RQ_DF], p)
    ea = ss_final(dd)
    a = as_at(src, p)
    assert a[0] == GEN ** 74
    assert a[1] == GEN ** 64
    l1 = as_take(src, p * GEN ** 2, GEN ** 4)
    b = as_at(src, p * GEN ** 66)
    assert b[0] == GEN ** 82
    assert b[1] == GEN ** 64
    l2 = as_take(src, p * GEN ** 68, GEN ** 4)
    x = p * GEN ** 132
    assert x == s[GEN ** RQ_EBE]
    cd = ss_flush(s[GEN ** RQ_CD], src, s[GEN ** RQ_CF], x)
    ed = ss_final(cd)
    ky = s * GEN ** RQ_KEY
    rr_differ(l1, ky)
    rr_differ(l2, ky)
    rr_differ(l2, l1)
    c = as_at(src, x)
    assert c[0] == GEN ** 18
    assert c[1] == GEN ** 192
    assert c[2] == GEN ** 133
    assert c[3] == GEN ** 3
    rr_ctl(t, x * GEN ** 4, GEN ** RT_ESIG, 1)
    t[GEN ** RQ_CF] = 1
    t[GEN ** RQ_CD] = cd
    t[GEN ** RQ_DF] = 1
    t[GEN ** RQ_DD] = dd
    t[GEN ** RQ_EADDR] = ea[0]
    t[GEN ** (RQ_EADDR + 1)] = ea[1]
    t[GEN ** RQ_ESD] = ed[0]
    t[GEN ** (RQ_ESD + 1)] = ed[1]
    rr_keep(s, t, RQ_CF, RQ_DD + 1, RQ_EADDR, RQ_ESD + 2, 0, 0)
    return 1


def rr_esig(src, kb, s, t):
    # The entry's signature, by its AK (the claimant's key) over the entry's digest, verified where its bytes are:
    # the address and the body's digest take the bytes before it from the release's cells and its bytes from the
    # cells the check wrote. The entry, the claimant and the body all end with it (each where its length said); the
    # body's digest ends; then the release's signature's field key and length.
    p = s[1]
    assert s[GEN ** RQ_AT] == GEN ** RT_ESIG
    ad1 = ss_flush(s[GEN ** RQ_AD], src, s[GEN ** RQ_AF], p)
    bd1 = ss_flush(s[GEN ** RQ_BD], src, s[GEN ** RQ_BF], p)
    so = bs_sigbuf()
    sx_verify(s[GEN ** RQ_KEY], s[GEN ** (RQ_KEY + 1)], s[GEN ** (RQ_KEY + 2)], s[GEN ** (RQ_KEY + 3)], s[GEN ** RQ_ESD], s[GEN ** (RQ_ESD + 1)], so / GEN)
    ad2 = ss_run(ad1, so / GEN ** 4, GEN ** 64, GEN ** RS_SIG)
    bd2 = ss_run(bd1, so / GEN ** 4, GEN ** 64, GEN ** RS_SIG)
    p2 = p * GEN ** RS_SIG
    assert p2 == s[GEN ** RQ_EE]
    assert p2 == s[GEN ** RQ_CE]
    assert p2 == s[GEN ** RQ_BE]
    rd = ss_final(bd2)
    c = as_at(src, p2)
    assert c[0] == GEN ** 18
    assert c[1] == GEN ** 192
    assert c[2] == GEN ** 133
    assert c[3] == GEN ** 3
    rr_ctl(t, p2 * GEN ** 4, GEN ** RT_RSIG, 1)
    t[GEN ** RQ_AF] = p2
    t[GEN ** RQ_AD] = ad2
    t[GEN ** RQ_BF] = 1
    t[GEN ** RQ_BD] = bd2
    t[GEN ** RQ_RSD] = rd[0]
    t[GEN ** (RQ_RSD + 1)] = rd[1]
    rr_keep(s, t, RQ_AF, RQ_BD + 1, RQ_RSD, RQ_RSD + 2, 0, 0)
    return 1


def rr_rsig(src, kb, s, t):
    # The release's signature, by the claimant's key over the body's digest, verified where its bytes are: the
    # address takes the bytes before it from the release's cells and its bytes from the cells the check wrote. The
    # release ends with it.
    p = s[1]
    assert s[GEN ** RQ_AT] == GEN ** RT_RSIG
    ad1 = ss_flush(s[GEN ** RQ_AD], src, s[GEN ** RQ_AF], p)
    so = bs_sigbuf()
    sx_verify(s[GEN ** RQ_KEY], s[GEN ** (RQ_KEY + 1)], s[GEN ** (RQ_KEY + 2)], s[GEN ** (RQ_KEY + 3)], s[GEN ** RQ_RSD], s[GEN ** (RQ_RSD + 1)], so / GEN)
    ad2 = ss_run(ad1, so / GEN ** 4, GEN ** 64, GEN ** RS_SIG)
    p2 = p * GEN ** RS_SIG
    rr_ctl(t, p2, GEN ** RT_DONE, 1)
    t[GEN ** RQ_AF] = p2
    t[GEN ** RQ_AD] = ad2
    rr_keep(s, t, RQ_AF, RQ_AD + 1, 0, 0, 0, 0)
    return 1


def rr_steps(src, kb, sts, n):
    # n steps from the state at sts, each writing the next RS_STW cells on (a stride of 64).
    for ig in mul_range(1, n):
        i2 = ig * ig
        i4 = i2 * i2
        i8 = i4 * i4
        i16 = i8 * i8
        i32 = i16 * i16
        s = sts * i32 * i32
        t = s * GEN ** 64
        op = hint_witness("rr_op")
        assert log(op) < RS_NARMS
        done = match(log(op), range(0, 1), lambda k: rr_head(src, kb, s, t), range(1, 2), lambda k: rr_claim(src, kb, s, t), range(2, 3), lambda k: rr_run(src, kb, s, t), range(3, 4), lambda k: rr_tail(src, kb, s, t), range(4, 5), lambda k: rr_esig(src, kb, s, t), range(5, 6), lambda k: rr_rsig(src, kb, s, t))
    return 1


def rr_consts():
    kb = HeapBuf(RS_KB)
    for i in unroll(0, SS_SW):
        kb[GEN ** (RK_E0 + i)] = SS_E0[i]
        kb[GEN ** (RK_ADDR0 + i)] = RS_ADDR0[i]
        kb[GEN ** (RK_BODY0 + i)] = RS_BODY0[i]
        kb[GEN ** (RK_ENT0 + i)] = RS_ENT0[i]
        kb[GEN ** (RK_EVD0 + i)] = RS_EVD0[i]
        kb[GEN ** (RK_DEV0 + i)] = RS_DEV0[i]
    for i in unroll(0, 8):
        kb[GEN ** (RK_Z + i)] = 0
    return kb


def rr_digest(kb, s):
    # The digest of the state s: its cells (the four stream pointers as zero) and the four streams' cells.
    b = HeapBuf(RS_DW + 2)
    b[1] = 0
    b[GEN] = RS_STATE0
    b[GEN ** 2] = RS_STATE1
    for i in unroll(0, RS_STW):
        if const(i == RQ_AD):
            b[GEN ** (3 + i)] = 0
        elif const(i == RQ_BD):
            b[GEN ** (3 + i)] = 0
        elif const(i == RQ_CD):
            b[GEN ** (3 + i)] = 0
        elif const(i == RQ_DD):
            b[GEN ** (3 + i)] = 0
        else:
            b[GEN ** (3 + i)] = s[GEN ** i]
    sa = s[GEN ** RQ_AD]
    sb = s[GEN ** RQ_BD]
    sc = s[GEN ** RQ_CD]
    sd = s[GEN ** RQ_DD]
    for i in unroll(0, SS_SW):
        b[GEN ** (3 + RS_STW + i)] = sa[GEN ** i]
        b[GEN ** (3 + RS_STW + SS_SW + i)] = sb[GEN ** i]
        b[GEN ** (3 + RS_STW + 2 * SS_SW + i)] = sc[GEN ** i]
        b[GEN ** (3 + RS_STW + 3 * SS_SW + i)] = sd[GEN ** i]
    b[GEN ** (RS_DW + 1)] = 0
    d0, d1 = ss_hash(kb, b, GEN ** (16 * RS_DW))
    return d0, d1


def rr_segment():
    # One segment proof's work: the read from the state the previous segment's digest names (or the envelope's
    # start) over M's bytes from that state's position, and the digest of the state it ends at or, the last, the
    # release's fact (facts::release). The envelope's bytes are one hinted copy of M's cells (src): every check and
    # every stream reads those cells and no other copy. The cells' place in the buffer (c0) and their count are the
    # prover's: they give no byte a second value.
    fi = hint_witness("rr_first")
    la = hint_witness("rr_last")
    c0 = hint_witness("rr_c0")
    nch = hint_witness("rr_nch")
    n = hint_witness("rr_steps")
    assert fi * fi == fi
    assert la * la == la
    assert log(nch) < 8192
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
    sts = HeapBuf(n64 * GEN ** 64)
    raw = HeapBuf(RS_STW)
    sa = HeapBuf(SS_SW)
    sb = HeapBuf(SS_SW)
    sc = HeapBuf(SS_SW)
    sd = HeapBuf(SS_SW)
    fs = HeapBuf(RS_STW)
    om = HeapBuf(7)
    fb = HeapBuf(30)
    io = StackBuf(2)
    oo = StackBuf(2)
    kb = rr_consts()
    for cg in mul_range(1, nch):
        g2 = cg * cg
        g4 = g2 * g2
        g8 = g4 * g4
        g16 = g8 * g8
        hint_witness(buf[g16 : g16 + 16], "rr_src")
    src = buf / c0
    if fi == 1:
        for i in unroll(0, RS_STW):
            if const(i == RQ_P):
                sts[GEN ** i] = GEN ** RS_M_OFF
            elif const(i == RQ_AT):
                sts[GEN ** i] = GEN ** RT_HEAD
            elif const(i == RQ_RUN):
                sts[GEN ** i] = 1
            elif const(i == RQ_AF):
                sts[GEN ** i] = GEN ** RS_M_OFF
            elif const(i == RQ_AD):
                sts[GEN ** i] = kb * GEN ** RK_ADDR0
            elif const(i == RQ_BF):
                sts[GEN ** i] = 1
            elif const(i == RQ_BD):
                sts[GEN ** i] = kb * GEN ** RK_BODY0
            elif const(i == RQ_CF):
                sts[GEN ** i] = 1
            elif const(i == RQ_CD):
                sts[GEN ** i] = kb * GEN ** RK_ENT0
            elif const(i == RQ_DF):
                sts[GEN ** i] = 1
            elif const(i == RQ_DD):
                sts[GEN ** i] = kb * GEN ** RK_EVD0
            else:
                sts[GEN ** i] = 0
        io[0] = RS_START0
        io[1] = RS_START1
    else:
        hint_witness(raw[0:RS_STW], "rr_s0")
        hint_witness(sa[0:SS_SW], "rr_sa")
        hint_witness(sb[0:SS_SW], "rr_sb")
        hint_witness(sc[0:SS_SW], "rr_sc")
        hint_witness(sd[0:SS_SW], "rr_sd")
        for i in unroll(0, RS_STW):
            if const(i == RQ_AD):
                sts[GEN ** i] = sa
            elif const(i == RQ_BD):
                sts[GEN ** i] = sb
            elif const(i == RQ_CD):
                sts[GEN ** i] = sc
            elif const(i == RQ_DD):
                sts[GEN ** i] = sd
            else:
                sts[GEN ** i] = raw[GEN ** i]
        d0, d1 = rr_digest(kb, sts)
        io[0] = d0
        io[1] = d1
    p0 = sts[1]
    done = rr_steps(src, kb, sts, n)
    f = sts * n64
    x1 = f[1]
    assert x1 != p0
    if la == 1:
        # The release's end: its address, immutable_addr over the namespace and the envelope's digest, and the fact.
        assert f[GEN ** RQ_AT] == GEN ** RT_DONE
        a = ss_final(f[GEN ** RQ_AD])
        om[1] = 0
        om[GEN] = RS_OUT[0]
        om[GEN ** 2] = RS_OUT[1]
        om[GEN ** 3] = RS_OUT[2]
        om[GEN ** 4] = a[0]
        om[GEN ** 5] = a[1]
        om[GEN ** 6] = 0
        r0, r1 = ss_hash(kb, om, GEN ** 80)
        fb[1] = 0
        fb[GEN] = RS_KREL0
        fb[GEN ** 2] = RS_KREL1
        fb[GEN ** 3] = r0
        fb[GEN ** 4] = r1
        # F_rel's cells after its address (facts.rs, release): the parent root, the generation and the position, the
        # recipient, its operation digest, the set, the key, the entry's evidence's address and authority position,
        # the body's and the entry's signing digests.
        for i in unroll(0, 8):
            fb[GEN ** (5 + i)] = f[GEN ** (RQ_PAR + i)]
        for i in unroll(0, 8):
            fb[GEN ** (13 + i)] = f[GEN ** (RQ_OPD + i)]
        fb[GEN ** 21] = f[GEN ** RQ_EADDR]
        fb[GEN ** 22] = f[GEN ** (RQ_EADDR + 1)]
        fb[GEN ** 23] = f[GEN ** RQ_APOS]
        fb[GEN ** 24] = f[GEN ** (RQ_APOS + 1)]
        fb[GEN ** 25] = f[GEN ** RQ_RSD]
        fb[GEN ** 26] = f[GEN ** (RQ_RSD + 1)]
        fb[GEN ** 27] = f[GEN ** RQ_ESD]
        fb[GEN ** 28] = f[GEN ** (RQ_ESD + 1)]
        fb[GEN ** 29] = 0
        e0, e1 = ss_hash(kb, fb, GEN ** (16 * 28))
        oo[0] = e0
        oo[1] = e1
    else:
        # Every stream taking bytes takes them to the segment's end, and from there in the next.
        for k in unroll(0, 4):
            fr = f[GEN ** (RQ_AF + 2 * k)]
            st = f[GEN ** (RQ_AD + 2 * k)]
            if fr == 1:
                fs[GEN ** (RQ_AF + 2 * k)] = 1
                fs[GEN ** (RQ_AD + 2 * k)] = st
            else:
                nf = ss_flush(st, src, fr, x1)
                fs[GEN ** (RQ_AF + 2 * k)] = x1
                fs[GEN ** (RQ_AD + 2 * k)] = nf
        for i in unroll(0, RS_STW):
            if const(((i + 256 - RQ_AF) // 256) * (1 - (i + 256 - RQ_PAR) // 256) == 0):
                fs[GEN ** i] = f[GEN ** i]
        o0, o1 = rr_digest(kb, fs)
        oo[0] = o0
        oo[1] = o1
    return fi, la, io[0], io[1], oo[0], oo[1]


def rr_statement(o):
    # A segment's statement cells at o (eight): 11, the mark of a release segment; 0; the digest it starts from; the
    # digest it ends at or, the last, the fact; first; last.
    fi, la, i0, i1, o0, o1 = rr_segment()
    o[1] = 11
    o[GEN] = 0
    o[GEN ** 2] = i0
    o[GEN ** 3] = i1
    o[GEN ** 4] = o0
    o[GEN ** 5] = o1
    o[GEN ** 6] = fi
    o[GEN ** 7] = la
    return
