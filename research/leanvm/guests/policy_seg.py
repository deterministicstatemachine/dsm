# Research build: a token policy read as a stream (DSM no-walk acceptance). The reference is
# crates/vault_step/src/policy_stream.rs; this file is its program, built by
# crates/vault_step/src/policy_seg_program.rs from this file's constants and functions, the SPX256f program's (the
# window tables every byte range check reads), the stream functions of guests/bundle_seg.py and the run feed and the
# helpers of guests/succ_seg.py (ss_run, ss_final, ss_take, ss_bytes, ss_head, ss_cell, ss_le, ss_flush, ss_hash,
# ss_consts). Those files are read, not changed, and their programs are built without this one.
#
# What a policy leaf proves. Core's moved_token_policy (economic/write_set.rs) asks of the policy an operation
# carries that its bytes hash under DSM/policy to the operation's policy_commit and that parse_token_policy
# (economic/token_policy.rs) accepts them; a transfer then reads transferable of the parsed policy and a burn
# burn_enabled. A run of this leaf's segments reads one copy of the policy's bytes, hashes those bytes in place
# under DSM/policy, runs Core's parse on the same cells, and in its last segment states the fact
# policy(commit, transferable, burn_enabled) (facts.rs) for the commit it computed. A run reads from the wrapper's
# key to the blob's end as the wrapper gives it, and the commit is of exactly those bytes: bytes Core's parse
# refuses have no run that ends in a fact of their commit.
#
# Coordinates (under 2^21). The commit hashes M = "DSM/policy" || 0 || policy, an 11-byte prefix and at most
# 1,048,576 bytes of policy (a storage object's length: the one bound here that is not the parse's), so a position
# is a byte of M, carried as g^x, and the cells a segment reads are the cells of one hinted array; byte y of M is
# byte y mod 16 of its cell y div 16. The decode, the commit's stream and a signer key's stream read those cells and
# no other copy.
#
# Every length, count and position is decoded from the policy's own bytes (each range-checked where it is split) or
# is the state's; the one value a prover chooses is how many of a run's bytes a step takes (1 <= take <= the run's
# bytes left), which is where a segment may end inside a run.
#
# Text (the ticker, the alias, the description, the icon) is read a byte at a time by the automaton of
# policy_stream.rs (utf8): String::from_utf8's rule, where each character ends, and whether the character ended is
# one char::is_whitespace holds. Its tables are this program's constants (policy_seg_program.rs, tables): a byte's
# class (PS_CLS), then by row and class the next row (PS_TR), and by state and class whether the byte ends a
# character (PS_TE). A row is a state of the automaton with one bit more, whether a character that is not white
# space has been read: row s before any has, row 17 + s after. The alias's text begins in row 0, every other text in
# row 17, and text that ends well ends in row 17: between two characters and, of the alias, not blank (str::trim
# leaves something). A byte no state admits leads to a row (16 or 33) which no byte leaves and which every piece of
# text refuses.
#
# A signer's key is compared with the keys before it by its BLAKE3 digest (a state that keeps no key has no other
# way): equal keys have equal digests, and two keys that differ have equal digests only by a BLAKE3 collision.

# ======================================================================== policy segments: constants
# The statement's mark of a run of policy segments (proposed: 1 to 7 are taken, crates/claims).
PS_MARK = 8
# The state between two steps, PS_STW cells (policy_seg_program.rs, Image::cells):
#   0  g^p, the position (a byte of M)             6   g^(signer keys still to read)
#   1  g^at, what the next step reads (PA_*)        7   g^(signer keys read)
#   2  g^end, where the blob ends (a byte of M;     8   g^(PS_NC * the automaton's row) inside text, else 1
#      M's first policy byte before it is read)     9   g^(the ticker's characters so far) inside the ticker, else 1
#   3  g^run, a run's bytes left                    10  where the signer key's stream takes its bytes from (g^x; 1
#   4  g^k, the run's kind (0 none, 1 a signer's        when it is taking none)
#      key, 2 the ticker, 3 the alias, 4 the        11  the signer key's stream (a pointer; hashed as its cells)
#      description, 5 the icon, 6 the allowlist)    12..16  zero
#   5  g^flags
#   16..48  the digests of the signer keys read, two cells each, zero past them
PS_STW = 48
PQ_AT = 1
PQ_END = 2
PQ_RUN = 3
PQ_RK = 4
PQ_FL = 5
PQ_LEFT = 6
PQ_IDX = 7
PQ_DFA = 8
PQ_ACC = 9
PQ_SGF = 10
PQ_SG = 11
PQ_SIG = 16
# What the next step reads (policy_stream.rs, At, in its order).
PA_HEAD = 1
PA_CREATOR = 2
PA_SIGLEN = 3
PA_NUM = 6
PA_ALLOW = 9
PA_RUN = 10
PA_END = 11
# A text field k (0 the ticker, 1 the alias, 2 the description, 3 the icon): the state its length is read in and
# the state after its last byte.
PT_AT = [4, 5, 7, 8]
PT_TO = [5, 6, 8, 9]
# The arms of a step (policy_seg_program.rs, arm): 0 the wrapper, 1 the header, 2 the creator and the signer set's
# two counts, 3 a signer key's length, 4..8 a text field's length, 8 the decimals and the supply, 9 the allowlist's
# kind and count, 10 a piece of a signer's key, 11..15 a piece of a text field, 15 a piece of the allowlist.
PS_NARMS = 16
# The policy's first byte in M, and the end in M of the longest policy (policy_stream.rs, MAX_POLICY_BYTES).
PS_M_OFF = 11
PS_M_END = 1048587
# The automaton's tables (policy_seg_program.rs, tables): PS_NC classes of bytes; PS_TN = 17 PS_NC cells for the
# seventeen states, so the next rows are 2 PS_TN cells and the character ends PS_TN.
PS_NC = PS_NC_PLACEHOLDER
PS_TN = 17 * PS_NC
PS_TB = 256 + 3 * PS_TN
PS_CLS = PS_CLS_PLACEHOLDER
PS_TR = PS_TR_PLACEHOLDER
PS_TE = PS_TE_PLACEHOLDER
# A state's digest: BLAKE3 of the tag's two cells (H(DSM/economic-proof/policy-stream/state/v1 || 0)), the state's
# cells (the stream's pointer as zero) and the two streams' cells, the commit's first.
PS_DW = 2 + PS_STW + 2 * SS_SW
PS_STATE0 = PS_STATE0_PLACEHOLDER
PS_STATE1 = PS_STATE1_PLACEHOLDER
# The digest of the state before the policy's first byte.
PS_START0 = PS_START0_PLACEHOLDER
PS_START1 = PS_START1_PLACEHOLDER
# The policy fact's tag (facts.rs, policy), H(tag || 0).
PS_KPOL0 = PS_KPOL0_PLACEHOLDER
PS_KPOL1 = PS_KPOL1_PLACEHOLDER

# ======================================================================== policy segments: functions


def ps_tabs():
    # The automaton's tables: a byte's class at its own cell; then the next row at 256 + PS_NC * row + class, 34
    # rows; then whether the byte ends a character, for the rows 17 to 33 (the rows of text whose characters are
    # counted), at 256 + PS_TN + PS_NC * row + class.
    tb = HeapBuf(PS_TB)
    for i in unroll(0, 256):
        tb[GEN ** i] = PS_CLS[i]
    for i in unroll(0, 2 * PS_TN):
        tb[GEN ** (256 + i)] = PS_TR[i]
    for i in unroll(0, PS_TN):
        tb[GEN ** (256 + 2 * PS_TN + i)] = PS_TE[i]
    return tb


@inline
def ps_at(tb, st, bg):
    # Where the tables hold what the byte bg (g^byte, range-checked by its reader) does in the row st: the next row
    # 256 cells on and, of a row from 17 on, whether the byte ends a character PS_TN cells after that.
    return tb * st * tb[bg]


def ps_cells(tb, cp, n, st0, acc0, k: Const):
    # The automaton over the n whole cells at cp (n = g^(their count); none when it is 1), read where they lie: the
    # row after them and, of the ticker (k 0), the count of its characters ended. Each cell's sixteen bytes are
    # range-checked once and rebuild it.
    ch = HeapBuf(n * n * GEN ** 2)
    ch[1] = st0
    ch[GEN] = acc0
    for ig in mul_range(1, n):
        i2 = ig * ig
        st = ch[i2]
        acc = ch[i2 * GEN]
        w = ss_bytes(cp[ig])
        for j in unroll(0, 16):
            pt = ps_at(tb, st, w[j])
            st = pt[GEN ** 256]
            if const(k == 0):
                acc = acc * pt[GEN ** (256 + PS_TN)]
        ch[i2 * GEN ** 2] = st
        ch[i2 * GEN ** 3] = acc
    f = ch * n * n
    return f[1], f[GEN]


def ps_part(tb, u, ag, cn, st0, acc0, k: Const):
    # The automaton over the bytes [a, a + c) of the cell u (ag = g^a, cn = g^c, c >= 1, a + c <= 16): the row and
    # the count after them.
    hb = HeapBuf(16)
    ch = HeapBuf(cn * cn * GEN ** 2)
    w = ss_bytes(u)
    for j in unroll(0, 16):
        hb[GEN ** j] = w[j]
    ch[1] = st0
    ch[GEN] = acc0
    hp = hb * ag
    for ig in mul_range(1, cn):
        i2 = ig * ig
        pt = ps_at(tb, ch[i2], hp[ig])
        ch[i2 * GEN ** 2] = pt[GEN ** 256]
        if const(k == 0):
            ch[i2 * GEN ** 3] = ch[i2 * GEN] * pt[GEN ** (256 + PS_TN)]
        if const(k != 0):
            ch[i2 * GEN ** 3] = ch[i2 * GEN]
    f = ch * cn * cn
    return f[1], f[GEN]


def ps_text(tb, src, x, ln, st0, acc0, k: Const):
    # The automaton over the bytes [x, x + L) of the cells src (ln = g^L, L >= 1, x + L under 2^21) of text field
    # k: the row and the count after them. x = 16 c + s and x + L = 16 c' + s': the bytes of one cell when
    # c' = c; otherwise the first cell's bytes from s (a whole cell when s = 0), the whole cells after it, and the
    # last cell's first s' bytes.
    r = StackBuf(6)
    sg, cg = ss_cell(x)
    eg, ecg = ss_cell(x * ln)
    dc = ecg / cg
    cp = src * cg
    if dc == 1:
        a0, a1 = ps_part(tb, cp[1], sg, eg / sg, st0, acc0, k)
        r[4] = a0
        r[5] = a1
    else:
        if sg == 1:
            r[0] = st0
            r[1] = acc0
            r[2] = cp
            r[3] = dc
        else:
            h0, h1 = ps_part(tb, cp[1], sg, GEN ** 16 / sg, st0, acc0, k)
            r[0] = h0
            r[1] = h1
            r[2] = cp * GEN
            r[3] = dc / GEN
        m0, m1 = ps_cells(tb, r[2], r[3], r[0], r[1], k)
        if eg == 1:
            r[4] = m0
            r[5] = m1
        else:
            ep = src * ecg
            t0, t1 = ps_part(tb, ep[1], 1, eg, m0, m1, k)
            r[4] = t0
            r[5] = t1
    return r[4], r[5]


@inline
def ps_ctl(t, p, at, end, run, rk):
    t[1] = p
    t[GEN ** PQ_AT] = at
    t[GEN ** PQ_END] = end
    t[GEN ** PQ_RUN] = run
    t[GEN ** PQ_RK] = rk
    return


@inline
def ps_keep(s, t, a1: Const, b1: Const, a2: Const, b2: Const):
    # The state's cells from PQ_FL on, outside [a1, b1) and [a2, b2), as they were.
    for i in unroll(PQ_FL, PS_STW):
        if const(((i + 256 - a1) // 256) * (1 - (i + 256 - b1) // 256) + ((i + 256 - a2) // 256) * (1 - (i + 256 - b2) // 256) == 0):
            t[GEN ** i] = s[GEN ** i]
    return


def ps_wrap(src, kb, tb, s, t):
    # The wrapper: TokenPolicyV3's one field, bytes policy_bytes = 1, as prost writes it. Its key (0a), the blob's
    # length (minimal; a blob that is empty is not written, and does not parse), and the blob to the policy's end:
    # the commit's digest is taken where the blob ends, so nothing after it is the policy's. The policy is no longer
    # than a storage object.
    p = s[1]
    assert s[GEN ** PQ_AT] == 1
    o, jn, em = ss_take(src, p, GEN ** 16, 1)
    key, ln, hb, pat = ss_head(o[1])
    assert key == 10
    assert ln != 1
    body = p * hb
    end = body * ln
    ss_le(end, GEN ** PS_M_END)
    ps_ctl(t, body, GEN ** PA_HEAD, end, 1, 1)
    ps_keep(s, t, 0, 0, 0, 0)
    return 1


def ps_head(src, kb, tb, s, t):
    # The blob's first five bytes: the version (3), the kind (0, fungible), the supply class (0, native), the flags
    # (no bit but 1, 2 and 4) and the release rule: 0, and the creator follows, or 1, and the ticker does.
    p = s[1]
    end = s[GEN ** PQ_END]
    assert s[GEN ** PQ_AT] == GEN ** PA_HEAD
    p2 = p * GEN ** 5
    ss_le(p2, end)
    o, jn, em = ss_take(src, p, GEN ** 16, 1)
    w = ss_bytes(o[1])
    assert w[16] == 3
    assert w[17] == 0
    assert w[18] == 0
    fl = w[3]
    assert log(fl) < 8
    rule = w[4]
    assert log(rule) < 2
    ps_ctl(t, p2, GEN ** PA_CREATOR * rule * rule, end, 1, 1)
    t[GEN ** PQ_FL] = fl
    ps_keep(s, t, PQ_FL, PQ_FL + 1, 0, 0)
    return 1


def ps_creator(src, kb, tb, s, t):
    # creator_and_signers' fixed part: the creator's genesis and device (64 bytes nothing reads but the commit), the
    # threshold and the signer count: 1 <= count <= 16 and 1 <= threshold <= count.
    p = s[1]
    end = s[GEN ** PQ_END]
    assert s[GEN ** PQ_AT] == GEN ** PA_CREATOR
    p2 = p * GEN ** 66
    ss_le(p2, end)
    o, jn, em = ss_take(src, p * GEN ** 64, GEN ** 16, 1)
    w = ss_bytes(o[1])
    thr = w[0]
    cnt = w[1]
    assert log(cnt / GEN) < 16
    ss_le(GEN, thr)
    ss_le(thr, cnt)
    ps_ctl(t, p2, GEN ** PA_SIGLEN, end, 1, 1)
    t[GEN ** PQ_LEFT] = cnt
    ps_keep(s, t, PQ_LEFT, PQ_LEFT + 1, 0, 0)
    return 1


def ps_siglen(src, kb, tb, s, t):
    # A signer key's two length bytes (big-endian): not zero, and the key within the blob. Its stream begins.
    p = s[1]
    end = s[GEN ** PQ_END]
    assert s[GEN ** PQ_AT] == GEN ** PA_SIGLEN
    p2 = p * GEN ** 2
    ss_le(p2, end)
    o, jn, em = ss_take(src, p, GEN ** 16, 1)
    w = ss_bytes(o[1])
    n = ss_p256(w[0]) * w[1]
    assert n != 1
    ss_le(p2 * n, end)
    ps_ctl(t, p2, GEN ** PA_RUN, end, n, GEN)
    t[GEN ** PQ_SGF] = p2
    t[GEN ** PQ_SG] = kb * GEN ** SK_E0
    ps_keep(s, t, PQ_SGF, PQ_SG + 1, 0, 0)
    return 1


def ps_tlen(src, kb, tb, s, t, k: Const):
    # The length of text field k: one byte for the ticker, two (big-endian) for the others, and the text within the
    # blob. A ticker of no bytes has no character and an alias of none is blank: neither parses. A description or
    # an icon of none is none, and the next field follows.
    p = s[1]
    end = s[GEN ** PQ_END]
    assert s[GEN ** PQ_AT] == GEN ** PT_AT[k]
    o, jn, em = ss_take(src, p, GEN ** 16, 1)
    w = ss_bytes(o[1])
    q = StackBuf(2)
    if const(k == 0):
        q[0] = w[0]
        q[1] = p * GEN
    if const(k != 0):
        q[0] = ss_p256(w[0]) * w[1]
        q[1] = p * GEN ** 2
    n = q[0]
    p2 = q[1]
    ss_le(p2, end)
    ss_le(p2 * n, end)
    # The automaton's row where the text begins: 0 of the alias (no character read that is not white space), 17 of
    # any other text.
    if const(k == 0):
        assert n != 1
        ps_ctl(t, p2, GEN ** PA_RUN, end, n, GEN ** 2)
        t[GEN ** PQ_DFA] = GEN ** PS_TN
    if const(k == 1):
        assert n != 1
        ps_ctl(t, p2, GEN ** PA_RUN, end, n, GEN ** 3)
        t[GEN ** PQ_DFA] = 1
    if const(k // 2 != 0):
        if n == 1:
            ps_ctl(t, p2, GEN ** PT_TO[k], end, 1, 1)
            t[GEN ** PQ_DFA] = 1
        else:
            ps_ctl(t, p2, GEN ** PA_RUN, end, n, GEN ** (2 + k))
            t[GEN ** PQ_DFA] = GEN ** PS_TN
    ps_keep(s, t, PQ_DFA, PQ_DFA + 1, 0, 0)
    return 1


def ps_num(src, kb, tb, s, t):
    # The decimals, at most 18, and the genesis supply, sixteen bytes that are not all zero.
    p = s[1]
    end = s[GEN ** PQ_END]
    assert s[GEN ** PQ_AT] == GEN ** PA_NUM
    p2 = p * GEN ** 17
    ss_le(p2, end)
    o, jn, em = ss_take(src, p, GEN ** 16, 1)
    w = ss_bytes(o[1])
    assert log(w[0]) < 19
    v, vn, ve = ss_take(src, p * GEN, GEN ** 16, 1)
    assert v[1] != 0
    ps_ctl(t, p2, GEN ** PT_AT[2], end, 1, 1)
    ps_keep(s, t, 0, 0, 0, 0)
    return 1


def ps_allow(src, kb, tb, s, t):
    # The allowlist's kind and its count (two bytes, big-endian). No ids: the kind is 0, the flag 4 is clear and the
    # blob ends here. Ids: the kind is 1, the flag 4 is set, and count ids of 32 bytes end the blob (fewer bytes
    # are a truncated blob, more are trailing bytes).
    p = s[1]
    end = s[GEN ** PQ_END]
    fl = s[GEN ** PQ_FL]
    assert s[GEN ** PQ_AT] == GEN ** PA_ALLOW
    p2 = p * GEN ** 3
    ss_le(p2, end)
    o, jn, em = ss_take(src, p, GEN ** 16, 1)
    w = ss_bytes(o[1])
    kind = w[0]
    cnt = ss_p256(w[1]) * w[2]
    if cnt == 1:
        assert kind == 1
        assert log(fl) < 4
        assert p2 == end
        ps_ctl(t, p2, GEN ** PA_END, end, 1, 1)
    else:
        assert kind == GEN
        assert log(fl / GEN ** 4) < 4
        y = bs_p16(cnt)
        run = y * y
        assert end == p2 * run
        ps_ctl(t, p2, GEN ** PA_RUN, end, run, GEN ** 6)
    ps_keep(s, t, 0, 0, 0, 0)
    return 1


def ps_sigput(s, t, d0, d1, j: Const):
    # Signer key j's digest (d0, d1): it is the digest of no key before it (creator_and_signers: no key twice), and
    # it is kept. Two digests differ when the half the prover names differs.
    for i in unroll(0, 16):
        if const(i == j):
            t[GEN ** (PQ_SIG + 2 * i)] = d0
            t[GEN ** (PQ_SIG + 2 * i + 1)] = d1
        else:
            e0 = s[GEN ** (PQ_SIG + 2 * i)]
            e1 = s[GEN ** (PQ_SIG + 2 * i + 1)]
            t[GEN ** (PQ_SIG + 2 * i)] = e0
            t[GEN ** (PQ_SIG + 2 * i + 1)] = e1
            if const((i + 16 - j) // 16 == 0):
                b = hint_witness("ps_ne")
                assert b * b == b
                x0 = d0 + e0
                assert x0 + b * (x0 + d1 + e1) != 0
    return 1


def ps_spiece(src, kb, tb, s, t):
    # A piece of a signer's key: the prover's count of its bytes, one at least and no more than are left. No byte
    # is read here: the key's stream takes its bytes where they lie. When the piece ends the key, its digest is
    # compared and kept (ps_sigput), and the next key's length follows or, after the last, the ticker's.
    p = s[1]
    end = s[GEN ** PQ_END]
    run = s[GEN ** PQ_RUN]
    left = s[GEN ** PQ_LEFT]
    idx = s[GEN ** PQ_IDX]
    assert s[GEN ** PQ_AT] == GEN ** PA_RUN
    assert s[GEN ** PQ_RK] == GEN
    tk = hint_witness("ps_take")
    ss_le(GEN, tk)
    ss_le(tk, run)
    r2 = run / tk
    p2 = p * tk
    if r2 == 1:
        sg = ss_run(s[GEN ** PQ_SG], src, s[GEN ** PQ_SGF], p2 / s[GEN ** PQ_SGF])
        d = ss_final(sg)
        l2 = left / GEN
        c = StackBuf(1)
        if l2 == 1:
            c[0] = GEN ** PT_AT[0]
        else:
            c[0] = GEN ** PA_SIGLEN
        ps_ctl(t, p2, c[0], end, 1, 1)
        t[GEN ** PQ_LEFT] = l2
        t[GEN ** PQ_IDX] = idx * GEN
        t[GEN ** PQ_SGF] = 1
        t[GEN ** PQ_SG] = kb * GEN ** SK_E0
        assert log(idx) < 16
        d0 = d[0]
        d1 = d[1]
        done = match(log(idx), range(0, 16), lambda j: ps_sigput(s, t, d0, d1, j))
        ps_keep(s, t, PQ_LEFT, PQ_IDX + 1, PQ_SGF, PS_STW)
        for i in unroll(PQ_SG + 1, PQ_SIG):
            t[GEN ** i] = s[GEN ** i]
    else:
        ps_ctl(t, p2, GEN ** PA_RUN, end, r2, GEN)
        ps_keep(s, t, 0, 0, 0, 0)
    return 1


def ps_tpiece(src, kb, tb, s, t, k: Const):
    # A piece of text field k: the prover's count of its bytes, one at least and no more than are left, read by the
    # automaton from the row the field's bytes before them left. No byte of text that is not UTF-8 is passed.
    # When the piece ends the field, the row is 17: the text ends between two characters (String::from_utf8) and,
    # of the alias, a character that is not white space has been read (it is not blank under str::trim). The ticker
    # has 2 to 8 characters.
    p = s[1]
    end = s[GEN ** PQ_END]
    run = s[GEN ** PQ_RUN]
    assert s[GEN ** PQ_AT] == GEN ** PA_RUN
    assert s[GEN ** PQ_RK] == GEN ** (2 + k)
    tk = hint_witness("ps_take")
    ss_le(GEN, tk)
    ss_le(tk, run)
    r2 = run / tk
    p2 = p * tk
    st, acc = ps_text(tb, src, p, tk, s[GEN ** PQ_DFA], s[GEN ** PQ_ACC], k)
    assert st != GEN ** (33 * PS_NC)
    if const(k == 1):
        assert st != GEN ** (16 * PS_NC)
    if r2 == 1:
        assert st == GEN ** PS_TN
        if const(k == 0):
            assert log(acc / GEN ** 2) < 7
        ps_ctl(t, p2, GEN ** PT_TO[k], end, 1, 1)
        t[GEN ** PQ_DFA] = 1
        t[GEN ** PQ_ACC] = 1
    else:
        ps_ctl(t, p2, GEN ** PA_RUN, end, r2, GEN ** (2 + k))
        t[GEN ** PQ_DFA] = st
        t[GEN ** PQ_ACC] = acc
    ps_keep(s, t, PQ_DFA, PQ_ACC + 1, 0, 0)
    return 1


def ps_apiece(src, kb, tb, s, t):
    # A piece of the allowlist's ids: the prover's count of its bytes, one at least and no more than are left.
    # Nothing reads them but the commit. They end the blob (ps_allow).
    p = s[1]
    end = s[GEN ** PQ_END]
    run = s[GEN ** PQ_RUN]
    assert s[GEN ** PQ_AT] == GEN ** PA_RUN
    assert s[GEN ** PQ_RK] == GEN ** 6
    tk = hint_witness("ps_take")
    ss_le(GEN, tk)
    ss_le(tk, run)
    r2 = run / tk
    p2 = p * tk
    if r2 == 1:
        ps_ctl(t, p2, GEN ** PA_END, end, 1, 1)
    else:
        ps_ctl(t, p2, GEN ** PA_RUN, end, r2, GEN ** 6)
    ps_keep(s, t, 0, 0, 0, 0)
    return 1


def ps_steps(src, kb, tb, sts, n):
    # n steps from the state at sts, each writing the next PS_STW cells on. An arm requires the state it is the
    # step of (PQ_AT, and of a piece the run's kind) and reads the policy's own cells at the position: the arm's
    # number decides nothing the bytes and the state do not.
    for ig in mul_range(1, n):
        i2 = ig * ig
        i4 = i2 * i2
        i8 = i4 * i4
        i16 = i8 * i8
        s = sts * i16 * i16 * i16
        t = s * GEN ** PS_STW
        op = hint_witness("ps_op")
        assert log(op) < PS_NARMS
        done = match(log(op), range(0, 1), lambda k: ps_wrap(src, kb, tb, s, t), range(1, 2), lambda k: ps_head(src, kb, tb, s, t), range(2, 3), lambda k: ps_creator(src, kb, tb, s, t), range(3, 4), lambda k: ps_siglen(src, kb, tb, s, t), range(4, 8), lambda k: ps_tlen(src, kb, tb, s, t, k - 4), range(8, 9), lambda k: ps_num(src, kb, tb, s, t), range(9, 10), lambda k: ps_allow(src, kb, tb, s, t), range(10, 11), lambda k: ps_spiece(src, kb, tb, s, t), range(11, 15), lambda k: ps_tpiece(src, kb, tb, s, t, k - 11), range(15, 16), lambda k: ps_apiece(src, kb, tb, s, t))
    return 1


def ps_digest(kb, s, ad):
    # The digest of the state s with the commit's stream ad (PS_DW cells): what binds the state a segment ends in
    # to the state the next begins from. Every cell of the state and of its two streams is hashed.
    b = HeapBuf(PS_DW + 2)
    b[1] = 0
    b[GEN] = PS_STATE0
    b[GEN ** 2] = PS_STATE1
    for i in unroll(0, PS_STW):
        if const(i == PQ_SG):
            b[GEN ** (3 + i)] = 0
        else:
            b[GEN ** (3 + i)] = s[GEN ** i]
    sg = s[GEN ** PQ_SG]
    for i in unroll(0, SS_SW):
        b[GEN ** (3 + PS_STW + i)] = ad[GEN ** i]
        b[GEN ** (3 + PS_STW + SS_SW + i)] = sg[GEN ** i]
    b[GEN ** (PS_DW + 1)] = 0
    d0, d1 = ss_hash(kb, b, GEN ** (16 * PS_DW))
    return d0, d1


def ps_start(kb, s):
    # The state before the policy's first byte (policy_stream.rs, State::start): nothing read, no run, no signer
    # key's stream taking bytes.
    for i in unroll(0, PS_STW):
        if const(i == 0):
            s[GEN ** i] = GEN ** PS_M_OFF
        elif const(i == PQ_END):
            s[GEN ** i] = GEN ** PS_M_OFF
        elif const(i == PQ_SG):
            s[GEN ** i] = kb * GEN ** SK_E0
        elif const(i // PQ_SG == 0):
            s[GEN ** i] = 1
        else:
            s[GEN ** i] = 0
    return


def ps_close(src, f, fs, x1):
    # The state a segment ends in, at fs: the state f after its last step, a signer key's stream that is taking
    # bytes having taken them up to the segment's end x1, and taking them from there.
    fr = f[GEN ** PQ_SGF]
    st = f[GEN ** PQ_SG]
    if fr == 1:
        fs[GEN ** PQ_SGF] = 1
        fs[GEN ** PQ_SG] = st
    else:
        nf = ss_flush(st, src, fr, x1)
        fs[GEN ** PQ_SGF] = x1
        fs[GEN ** PQ_SG] = nf
    for i in unroll(0, PS_STW):
        if const(((i + 256 - PQ_SGF) // 256) * (1 - (i + 256 - PQ_SG - 1) // 256) == 0):
            fs[GEN ** i] = f[GEN ** i]
    return


def ps_read(v: Const):
    # What the fact states of a policy whose flags are v: transferable (the flag 2) in its first byte, burn_enabled
    # (the flag 1) in its second.
    return const((v // 2) % 2 + 256 * (v % 2))


def ps_end(src, kb, f, ad0, p0):
    # A last segment's end: the blob is read to its end, the commit is the stream's digest there, and the fact.
    fb = HeapBuf(8)
    assert f[GEN ** PQ_AT] == GEN ** PA_END
    p = f[1]
    assert p == f[GEN ** PQ_END]
    ad1 = ss_flush(ad0, src, p0, p)
    a = ss_final(ad1)
    fl = f[GEN ** PQ_FL]
    assert log(fl) < 8
    rd = match(log(fl), range(0, 8), lambda v: ps_read(v))
    fb[1] = 0
    fb[GEN] = PS_KPOL0
    fb[GEN ** 2] = PS_KPOL1
    fb[GEN ** 3] = a[0]
    fb[GEN ** 4] = a[1]
    fb[GEN ** 5] = rd
    fb[GEN ** 6] = 0
    fb[GEN ** 7] = 0
    d0, d1 = ss_hash(kb, fb, GEN ** 96)
    return d0, d1


def ps_segment():
    # One segment proof's work: the read from the state the previous segment's digest names (or the policy's start)
    # over M's bytes from that state's position to the segment's end, the commit's stream taking them. Answers
    # whether it is the first, whether the last, the digest it starts from, and the digest it ends at or, the last,
    # the fact.
    #
    # The first segment starts from the start state, written here, whose digest is the program's constant; a last
    # segment ends in the fact. So a segment that is both hashes no state, and a state's digest is hashed only where
    # a proof hands the state to another.
    #
    # The policy's bytes are one hinted copy of M's cells (src): the decode, the commit's stream and a signer key's
    # stream read those cells and no other copy, so what is parsed is what the commit names. The cells' place in the
    # buffer (c0) and their count are the prover's: they give no byte a second value.
    fi = hint_witness("ps_first")
    la = hint_witness("ps_last")
    c0 = hint_witness("ps_c0")
    nch = hint_witness("ps_nch")
    n = hint_witness("ps_steps")
    assert fi * fi == fi
    assert la * la == la
    assert log(nch) < 8192
    assert log(n) < 64
    q2 = nch * nch
    q4 = q2 * q2
    q8 = q4 * q4
    buf = HeapBuf(q8 * q8)
    n2 = n * n
    n4 = n2 * n2
    n8 = n4 * n4
    n16 = n8 * n8
    n48 = n16 * n16 * n16
    sts = HeapBuf(n48 * GEN ** PS_STW)
    raw = HeapBuf(PS_STW)
    sa = HeapBuf(SS_SW)
    s1 = HeapBuf(SS_SW)
    fs = HeapBuf(PS_STW)
    io = StackBuf(3)
    oo = StackBuf(2)
    kb = ss_consts()
    tb = ps_tabs()
    for cg in mul_range(1, nch):
        g2 = cg * cg
        g4 = g2 * g2
        g8 = g4 * g4
        g16 = g8 * g8
        hint_witness(buf[g16 : g16 + 16], "ps_src")
    src = buf / c0
    if fi == 1:
        ps_start(kb, sts)
        io[0] = PS_START0
        io[1] = PS_START1
        io[2] = kb * GEN ** SK_POL0
    else:
        hint_witness(raw[0:PS_STW], "ps_s0")
        hint_witness(sa[0:SS_SW], "ps_sa")
        hint_witness(s1[0:SS_SW], "ps_s1")
        for i in unroll(0, PS_STW):
            if const(i == PQ_SG):
                sts[GEN ** i] = s1
            else:
                sts[GEN ** i] = raw[GEN ** i]
        d0, d1 = ps_digest(kb, sts, sa)
        io[0] = d0
        io[1] = d1
        io[2] = sa
    ad0 = io[2]
    p0 = sts[1]
    done = ps_steps(src, kb, tb, sts, n)
    f = sts * n48
    if la == 1:
        a0, a1 = ps_end(src, kb, f, ad0, p0)
        oo[0] = a0
        oo[1] = a1
    else:
        # A segment that is not the last takes a byte at least, ends where its last step did, and does not end the
        # policy: the policy's end is a last segment's, with the fact.
        assert f[GEN ** PQ_AT] != GEN ** PA_END
        x1 = f[1]
        assert x1 != p0
        ad1 = ss_run(ad0, src, p0, x1 / p0)
        ps_close(src, f, fs, x1)
        o0, o1 = ps_digest(kb, fs, ad1)
        oo[0] = o0
        oo[1] = o1
    return fi, la, io[0], io[1], oo[0], oo[1]


def ps_statement(o):
    # A segment's statement cells at o (eight, laid out as a successor segment's): the mark of a policy segment; 0;
    # the digest it starts from; the digest it ends at or, the last, the fact; first; last.
    fi, la, i0, i1, o0, o1 = ps_segment()
    o[1] = PS_MARK
    o[GEN] = 0
    o[GEN ** 2] = i0
    o[GEN ** 3] = i1
    o[GEN ** 4] = o0
    o[GEN ** 5] = o1
    o[GEN ** 6] = fi
    o[GEN ** 7] = la
    return
