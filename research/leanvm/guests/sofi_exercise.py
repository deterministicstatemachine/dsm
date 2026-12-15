# Research build: the exercise reader at a SoFi conditional position (SoFi Amendments S40, S45), the exercise Core reads
# at the first leg's attempt cell (sofi::exercise::recognize_exercise), read as a stream in segments. This file is the
# program; it is built from the SoFi claim program's source (its constants SC_*, sc_cls, sc_u32, sc_count, the streams'
# start constants, and through it the release segment program's streams, the SPX256f check, as_take and as_at) with
# this file's constants and functions after it.
#
# The bytes, every integer big-endian, every count and length a u32 (Core's Cursor; SofiExercise::decode):
#   exercise: 00 5e 00 04, lenF (1..327,680), F's signed envelope, lenP (1..327,680), P's body, lenX (1..327,680),
#             P(E), n (1..2,730) witnesses each lenW and its bytes, m (0..64) closure objects each lenC (1..327,680)
#             and its bytes, k (0..2,730) records each lenR (1..131,072) and its bytes, lenQ (0..524,288), the proof
#   F env:    00 5c 00 01, 00 39, lenB (1..262,144), F's body, 00 02, 49,856, the signature
#   witness:  164 bytes: 00 38 00 01, precommit id, E, vault id, parent root, shadow core (DlvPolicyFulfillmentBody)
#   record:   version (2), vault id, generation u64, r_prev, attempt u64, root, then the leaves and the rest
#             (vault_proof::ProofRecord; only its first 114 bytes are read here, the rest is b3's)
#   proof:    version (2), lenK (u32), the claims, lenI (u32), the inner proof (vault_proof::ExerciseProof); the claims
#             of vault chains alone: two u64 counts of zero (no leanXMSS, no leanSPHINCS), 00 (no DA commitment), the
#             count of chains, then each chain's 232 bytes (claims::VaultChain::to_bytes)
#
# What this program reads, and what it leaves to others (design (b)):
# - F and P are what K_root(q) holds: the exercise's F body and P are bound to the claim's by F's identity and P's
#   identity, which this program streams over its own copy and states (the conditional carry compares them with
#   F_claim's). F_claim read every field of them. F's signature in the exercise's envelope is its own bytes: it is
#   verified here, in the segment that holds them, by F's key (read from the body's tail) over m_F streamed here.
# - Each witness: its length 164, its class, P's id, P's E, and its vault id, parent root and shadow core. The legs'
#   (vault id, parent root, setup ref) items, the setup refs hinted, are streamed into a plain BLAKE3 the carry
#   compares with P's legs' digest (F_claim's), so witness j is leg j's. The shadows in leg order are streamed too:
#   the piece that reads P(E) compares them with the shadows E commits (canonical_legs). Under conformance item 3
#   (the set canonical over those shadows), which every carry requires, that comparison is recognize's "the witnesses'
#   ids, sorted, are F's set": the ids of witnesses with P's id, E, the legs' vault ids and parent roots are the
#   canonical ids exactly when every shadow is the canonical one.
# - P(E) and the closure objects: their byte ranges, read by the pieces that read them (the preimage's recompute_E and
#   the closure objects' rules, conformance item 8, in this stream's later arms). Here they are only counted and taken
#   by the exercise's address stream.
# - Each record: its vault id, r_prev and attempt, streamed as legs' items (setup refs hinted) and as attempts' items
#   (vault id, attempt), which the carry compares with P's legs' digest and F's attempts' digest; and the plain BLAKE3
#   of its bytes, streamed into the records' list. The proof's claims: no signature claim and no DA commitment, as many
#   chains as records, each chain's E P's, every chain's op digest the first's; the chains' bytes are streamed into a
#   plain BLAKE3. Acceptance runs b3's check_records on the exercise this program names by its address and compares
#   the records' and chains' digests (design (b)); the op digest is compared with the settlement's by the preimage's
#   piece.
#
# Five lazy streams over the bytes (each where its bytes not yet taken begin, 1 when it takes none, and its state):
# the exercise's cell-entry id H(DSM/storage/cell-entry/v1 || 0 || exercise), F's identity and m_F over F's body, P's
# identity over P's body, and a plain BLAKE3 over the current record. Six streams of values, each a plain BLAKE3: the
# witnesses' legs, the witnesses' shadows, the records' legs, the records' attempts, the records' digests, the chains.

# ======================================================================== sofi exercise: constants
EX_P = 0
EX_AT = 1
EX_RUN = 2
EX_END = 3
EX_THEN = 4
EX_IF = 5
EX_ID = 6
EX_FF = 7
EX_FD = 8
EX_MF = 9
EX_MD = 10
EX_PF = 11
EX_PD = 12
EX_RF = 13
EX_RD = 14
EX_LW = 15
EX_SH = 16
EX_LR = 17
EX_AR = 18
EX_RL = 19
EX_CH = 20
EX_FE = 21
EX_BE = 22
EX_PE = 23
EX_KEY = 24
EX_MFD = 28
EX_FID = 30
EX_PID = 32
EX_E = 34
EX_NW = 36
EX_K = 37
EX_OP = 38
EX_A0 = 40
EX_PRE0 = 41
EX_PRE1 = 42
EX_NCL = 43
EX_XE = 44
EX_CLE = 45
EX_STW = 46
# What the next step reads (g^code).
XT_HEAD = 0
XT_SKIP = 1
XT_FTAIL = 2
XT_FSIG = 3
XT_PHEAD = 4
XT_PEND = 5
XT_WHEAD = 6
XT_WIT = 7
XT_CHEAD = 8
XT_CLO = 9
XT_RHEAD = 10
XT_REC = 11
XT_RECE = 12
XT_PROOFH = 13
XT_CHAIN = 14
XT_PTAIL = 15
XT_DONE = 16
EX_NARMS = 16
# Core's bounds: MAX_EXERCISE_RECORD_BYTES, MAX_EXERCISE_PROOF_BYTES, MAX_CLOSURE_REFS; claims::VAULT_SLOTS.
EX_RECMAX = 131072
EX_PROOFMAX = 524288
EX_CLOMAX = 64
EX_SLOTS = 2
# Core's MAX_EXERCISE_BYTES.
EX_MAXB = 1114112
# The constants block: a plain BLAKE3's stream, the exercise id's, F's identity's, m_F's, P's identity's; eight zero
# cells. The streams' start constants are the claim program's (the same tags).
XK_E0 = 0
XK_ID0 = 48
XK_FID0 = 96
XK_MF0 = 144
XK_PID0 = 192
XK_Z = 240
EX_KB = 248
EX_NSTR = 11
EX_DW = 2 + EX_STW + EX_NSTR * SS_SW
EX_STATE0 = EX_STATE0_PLACEHOLDER
EX_STATE1 = EX_STATE1_PLACEHOLDER
EX_START0 = EX_START0_PLACEHOLDER
EX_START1 = EX_START1_PLACEHOLDER
# The fact's key: H(DSM/economic-proof/sofi-exercise/v1 || 0).
EX_KFACT0 = EX_KFACT0_PLACEHOLDER
EX_KFACT1 = EX_KFACT1_PLACEHOLDER

# ======================================================================== sofi exercise: functions


@inline
def ex_keep(s, t, a1: Const, b1: Const, a2: Const, b2: Const, a3: Const, b3: Const, a4: Const, b4: Const):
    # The cells from EX_END on, outside [a1, b1), [a2, b2), [a3, b3) and [a4, b4), as they were.
    for i in unroll(EX_END, EX_STW):
        if const(((i + 256 - a1) // 256) * (1 - (i + 256 - b1) // 256) + ((i + 256 - a2) // 256) * (1 - (i + 256 - b2) // 256) + ((i + 256 - a3) // 256) * (1 - (i + 256 - b3) // 256) + ((i + 256 - a4) // 256) * (1 - (i + 256 - b4) // 256) == 0):
            t[GEN ** i] = s[GEN ** i]
    return


@inline
def ex_ctl(t, p, at, run):
    t[1] = p
    t[GEN ** EX_AT] = at
    t[GEN ** EX_RUN] = run
    return


@inline
def ex_skip_to(t, p, end, then):
    # From p, the bytes to end are skipped (the address stream and whatever stream takes them takes them), then the
    # arm then. end is after p.
    t[1] = p
    t[GEN ** EX_AT] = GEN ** XT_SKIP
    t[GEN ** EX_END] = end
    t[GEN ** EX_THEN] = then
    return


def ex_at(src, x):
    # as_at, called rather than inlined: one copy of its byte split for every arm.
    w = as_at(src, x)
    return w


def ex_items(st, a, b, c):
    # The stream st after the 96 bytes of the three digests a, b, c (each two cells).
    lb = HeapBuf(8)
    lb[1] = 0
    lb[GEN] = a[1]
    lb[GEN ** 2] = a[GEN]
    lb[GEN ** 3] = b[1]
    lb[GEN ** 4] = b[GEN]
    lb[GEN ** 5] = c[1]
    lb[GEN ** 6] = c[GEN]
    lb[GEN ** 7] = 0
    o = ss_run(st, lb, GEN ** 16, GEN ** 96)
    return o


def ex_head(src, kb, s, t):
    # The exercise's envelope (schema 4) and F's length, F's envelope head, its body's class and length; F's identity
    # and m_F begin at the body; the body is skipped to its 110-byte tail.
    p = s[1]
    assert s[GEN ** EX_AT] == GEN ** XT_HEAD
    w = ex_at(src, p)
    assert w[0] == 1
    assert w[1] == GEN ** 94
    assert w[2] == 1
    assert w[3] == GEN ** 4
    lf = sc_count(w, 4, SC_PART)
    sc_cls(w, 8, 0, 92)
    assert w[12] == 1
    assert w[13] == GEN ** 57
    w2 = ex_at(src, p * GEN ** 14)
    lb = sc_count(w2, 0, SC_BODY)
    sc_cls(w2, 4, 0, 57)
    b = p * GEN ** 18
    be = b * lb
    tail = be / GEN ** 110
    ss_le(b * GEN, tail)
    ex_skip_to(t, b, tail, GEN ** XT_FTAIL)
    t[GEN ** EX_RUN] = 1
    t[GEN ** EX_FF] = b
    t[GEN ** EX_FD] = kb * GEN ** XK_FID0
    t[GEN ** EX_MF] = b
    t[GEN ** EX_MD] = kb * GEN ** XK_MF0
    t[GEN ** EX_FE] = p * GEN ** 8 * lf
    t[GEN ** EX_BE] = be
    ex_keep(s, t, EX_END, EX_THEN + 1, EX_FF, EX_MD + 1, EX_FE, EX_BE + 1, 0, 0)
    return 1


def ex_skip(src, kb, s, t):
    # Bytes skipped: the prover's count, one at least, to the end at most; at the end, the arm the state names.
    p = s[1]
    assert s[GEN ** EX_AT] == GEN ** XT_SKIP
    end = s[GEN ** EX_END]
    tk = hint_witness("ex_take")
    ss_le(GEN, tk)
    np = p * tk
    ss_le(np, end)
    t[1] = np
    if np == end:
        t[GEN ** EX_AT] = s[GEN ** EX_THEN]
    else:
        t[GEN ** EX_AT] = GEN ** XT_SKIP
    t[GEN ** EX_RUN] = s[GEN ** EX_RUN]
    ex_keep(s, t, 0, 0, 0, 0, 0, 0, 0, 0)
    return 1


def ex_ftail(src, kb, s, t):
    # F's body's tail: the key (after the position, the algorithm and the key's length); the body ends where its length
    # said, and F's identity and m_F with it. Then the envelope's algorithm (SPX256f's) and its signature's length.
    p = s[1]
    assert s[GEN ** EX_AT] == GEN ** XT_FTAIL
    key = as_take(src, p * GEN ** 14, GEN ** 4)
    x = p * GEN ** 110
    assert x == s[GEN ** EX_BE]
    fd = ss_flush(s[GEN ** EX_FD], src, s[GEN ** EX_FF], x)
    fid = ss_final(fd)
    md = ss_flush(s[GEN ** EX_MD], src, s[GEN ** EX_MF], x)
    mf = ss_final(md)
    w2 = ex_at(src, x)
    assert w2[0] == 1
    assert w2[1] == GEN ** 2
    assert w2[2] == 1
    assert w2[3] == 1
    assert w2[4] == GEN ** 194
    assert w2[5] == GEN ** 192
    ex_ctl(t, x * GEN ** 6, GEN ** XT_FSIG, s[GEN ** EX_RUN])
    t[GEN ** EX_FF] = 1
    t[GEN ** EX_FD] = fd
    t[GEN ** EX_MF] = 1
    t[GEN ** EX_MD] = md
    for i in unroll(0, 4):
        t[GEN ** (EX_KEY + i)] = key[GEN ** i]
    t[GEN ** EX_MFD] = mf[0]
    t[GEN ** (EX_MFD + 1)] = mf[1]
    t[GEN ** EX_FID] = fid[0]
    t[GEN ** (EX_FID + 1)] = fid[1]
    ex_keep(s, t, EX_FF, EX_MD + 1, EX_KEY, EX_FID + 2, 0, 0, 0, 0)
    return 1


def ex_fsig(src, kb, s, t):
    # F's signature in the exercise's envelope, by F's key over m_F, verified where its bytes are: the exercise's id
    # takes the bytes before it from the exercise's cells and its bytes from the cells the check wrote. F's envelope
    # ends with it, where its length said.
    p = s[1]
    assert s[GEN ** EX_AT] == GEN ** XT_FSIG
    i1 = ss_flush(s[GEN ** EX_ID], src, s[GEN ** EX_IF], p)
    so = bs_sigbuf()
    sx_verify(s[GEN ** EX_KEY], s[GEN ** (EX_KEY + 1)], s[GEN ** (EX_KEY + 2)], s[GEN ** (EX_KEY + 3)], s[GEN ** EX_MFD], s[GEN ** (EX_MFD + 1)], so / GEN)
    i2 = ss_run(i1, so / GEN ** 4, GEN ** 64, GEN ** SC_SIG)
    p2 = p * GEN ** SC_SIG
    assert p2 == s[GEN ** EX_FE]
    ex_ctl(t, p2, GEN ** XT_PHEAD, s[GEN ** EX_RUN])
    t[GEN ** EX_IF] = p2
    t[GEN ** EX_ID] = i2
    ex_keep(s, t, EX_IF, EX_ID + 1, 0, 0, 0, 0, 0, 0)
    return 1


def ex_phead(src, kb, s, t):
    # P's length; P's E (at its fixed place, P being F_claim's by its identity); P's identity begins; P is skipped.
    p = s[1]
    assert s[GEN ** EX_AT] == GEN ** XT_PHEAD
    w = ex_at(src, p)
    lp = sc_count(w, 0, SC_PART)
    q = p * GEN ** 4
    e = as_take(src, q * GEN ** 112, GEN ** 2)
    pe = q * lp
    ss_le(q * GEN ** 144, pe)
    ex_skip_to(t, q, pe, GEN ** XT_PEND)
    t[GEN ** EX_RUN] = s[GEN ** EX_RUN]
    t[GEN ** EX_PF] = q
    t[GEN ** EX_PD] = kb * GEN ** XK_PID0
    t[GEN ** EX_PE] = pe
    t[GEN ** EX_E] = e[1]
    t[GEN ** (EX_E + 1)] = e[GEN]
    ex_keep(s, t, EX_END, EX_THEN + 1, EX_PF, EX_PD + 1, EX_PE, EX_PE + 1, EX_E, EX_E + 2)
    return 1


def ex_pend(src, kb, s, t):
    # P ends where its length said, and P's identity with it. P(E)'s length; P(E) is skipped.
    p = s[1]
    assert s[GEN ** EX_AT] == GEN ** XT_PEND
    assert p == s[GEN ** EX_PE]
    pd = ss_flush(s[GEN ** EX_PD], src, s[GEN ** EX_PF], p)
    pid = ss_final(pd)
    w = ex_at(src, p)
    lx = sc_count(w, 0, SC_PART)
    r0 = p * GEN ** 4
    r1 = r0 * lx
    ex_skip_to(t, r0, r1, GEN ** XT_WHEAD)
    t[GEN ** EX_RUN] = s[GEN ** EX_RUN]
    t[GEN ** EX_PF] = 1
    t[GEN ** EX_PD] = pd
    t[GEN ** EX_PID] = pid[0]
    t[GEN ** (EX_PID + 1)] = pid[1]
    t[GEN ** EX_PRE0] = r0
    t[GEN ** EX_PRE1] = r1
    ex_keep(s, t, EX_END, EX_THEN + 1, EX_PF, EX_PD + 1, EX_PID, EX_PID + 2, EX_PRE0, EX_PRE1 + 1)
    return 1


def ex_whead(src, kb, s, t):
    # The witnesses' count, one at least, at most Core's.
    p = s[1]
    assert s[GEN ** EX_AT] == GEN ** XT_WHEAD
    assert p == s[GEN ** EX_PRE1]
    w = ex_at(src, p)
    n = sc_count(w, 0, SC_MAXN)
    ex_ctl(t, p * GEN ** 4, GEN ** XT_WIT, n)
    t[GEN ** EX_NW] = n
    ex_keep(s, t, EX_NW, EX_NW + 1, 0, 0, 0, 0, 0, 0)
    return 1


def ex_wit(src, kb, s, t):
    # One witness: 164 bytes of class 0x0038, P's id, P's E; its vault id and parent root, with the leg's setup ref
    # (hinted), one item of the witnesses' legs; its shadow core, one item of the shadows.
    p = s[1]
    run = s[GEN ** EX_RUN]
    assert s[GEN ** EX_AT] == GEN ** XT_WIT
    w = ex_at(src, p)
    assert w[0] == 1
    assert w[1] == 1
    assert w[2] == 1
    assert w[3] == GEN ** 164
    sc_cls(w, 4, 0, 56)
    pid = as_take(src, p * GEN ** 8, GEN ** 2)
    assert pid[1] == s[GEN ** EX_PID]
    assert pid[GEN] == s[GEN ** (EX_PID + 1)]
    e = as_take(src, p * GEN ** 40, GEN ** 2)
    assert e[1] == s[GEN ** EX_E]
    assert e[GEN] == s[GEN ** (EX_E + 1)]
    vp = as_take(src, p * GEN ** 72, GEN ** 4)
    sb = HeapBuf(2)
    hint_witness(sb[0:2], "ex_setup")
    pr = vp * GEN ** 2
    lw = ex_items(s[GEN ** EX_LW], vp, pr, sb)
    sh = ss_run(s[GEN ** EX_SH], src, p * GEN ** 136, GEN ** 32)
    np = p * GEN ** 168
    r2 = run / GEN
    if r2 == 1:
        ex_ctl(t, np, GEN ** XT_CHEAD, 1)
    else:
        ex_ctl(t, np, GEN ** XT_WIT, r2)
    t[GEN ** EX_LW] = lw
    t[GEN ** EX_SH] = sh
    ex_keep(s, t, EX_LW, EX_SH + 1, 0, 0, 0, 0, 0, 0)
    return 1


def ex_chead(src, kb, s, t):
    # The closure objects' count, at most MAX_CLOSURE_REFS.
    p = s[1]
    assert s[GEN ** EX_AT] == GEN ** XT_CHEAD
    w = ex_at(src, p)
    m = sc_u32(w, 0)
    ss_le(m, GEN ** EX_CLOMAX)
    np = p * GEN ** 4
    if m == 1:
        ex_ctl(t, np, GEN ** XT_RHEAD, 1)
    else:
        ex_ctl(t, np, GEN ** XT_CLO, m)
    t[GEN ** EX_NCL] = m
    ex_keep(s, t, EX_NCL, EX_NCL + 1, 0, 0, 0, 0, 0, 0)
    return 1


def ex_clo(src, kb, s, t):
    # One closure object's length; the object is skipped.
    p = s[1]
    run = s[GEN ** EX_RUN]
    assert s[GEN ** EX_AT] == GEN ** XT_CLO
    w = ex_at(src, p)
    ln = sc_count(w, 0, SC_PART)
    np = p * GEN ** 4
    r2 = run / GEN
    if r2 == 1:
        ex_skip_to(t, np, np * ln, GEN ** XT_RHEAD)
        t[GEN ** EX_RUN] = 1
    else:
        ex_skip_to(t, np, np * ln, GEN ** XT_CLO)
        t[GEN ** EX_RUN] = r2
    ex_keep(s, t, EX_END, EX_THEN + 1, 0, 0, 0, 0, 0, 0)
    return 1


def ex_rhead(src, kb, s, t):
    # The records' count: none (an exercise rebuilt from published objects) or one a leg.
    p = s[1]
    assert s[GEN ** EX_AT] == GEN ** XT_RHEAD
    w = ex_at(src, p)
    k = sc_u32(w, 0)
    ss_le(k, GEN ** SC_MAXN)
    np = p * GEN ** 4
    if k == 1:
        ex_ctl(t, np, GEN ** XT_PROOFH, 1)
    else:
        ex_ctl(t, np, GEN ** XT_REC, k)
    t[GEN ** EX_K] = k
    ex_keep(s, t, EX_K, EX_K + 1, 0, 0, 0, 0, 0, 0)
    return 1


def ex_rec(src, kb, s, t):
    # One record's length and head: its vault id, r_prev and attempt; (vault id, r_prev, the leg's setup ref hinted)
    # one item of the records' legs, (vault id, attempt) one of the records' attempts; the first record's attempt kept.
    # The record's own stream begins; the record is skipped to its end.
    p = s[1]
    run = s[GEN ** EX_RUN]
    assert s[GEN ** EX_AT] == GEN ** XT_REC
    w = ex_at(src, p)
    ln = sc_count(w, 0, EX_RECMAX)
    r = p * GEN ** 4
    re = r * ln
    ss_le(r * GEN ** 114, re)
    v = as_take(src, r * GEN ** 2, GEN ** 2)
    pr = as_take(src, r * GEN ** 42, GEN ** 2)
    ac = as_take(src, r * GEN ** 74, GEN)
    sb = HeapBuf(2)
    hint_witness(sb[0:2], "ex_setup")
    lr = ex_items(s[GEN ** EX_LR], v, pr, sb)
    ab = HeapBuf(5)
    ab[1] = 0
    ab[GEN] = v[1]
    ab[GEN ** 2] = v[GEN]
    ab[GEN ** 3] = ac[1]
    ab[GEN ** 4] = 0
    ar = ss_run(s[GEN ** EX_AR], ab, GEN ** 16, GEN ** 40)
    if run == s[GEN ** EX_K]:
        wa = ss_bytes(ac[1])
        a0 = 0
        for i in unroll(0, 8):
            a0 = a0 + wa[16 + i] * GEN ** (8 * (7 - i))
        t[GEN ** EX_A0] = a0
    else:
        t[GEN ** EX_A0] = s[GEN ** EX_A0]
    ex_skip_to(t, r, re, GEN ** XT_RECE)
    t[GEN ** EX_RUN] = run
    t[GEN ** EX_RF] = r
    t[GEN ** EX_RD] = kb * GEN ** XK_E0
    t[GEN ** EX_LR] = lr
    t[GEN ** EX_AR] = ar
    ex_keep(s, t, EX_END, EX_THEN + 1, EX_RF, EX_RD + 1, EX_LR, EX_AR + 1, EX_A0, EX_A0 + 1)
    return 1


def ex_rece(src, kb, s, t):
    # A record ends where its length said: its digest, one item of the records' digests.
    p = s[1]
    run = s[GEN ** EX_RUN]
    assert s[GEN ** EX_AT] == GEN ** XT_RECE
    rd = ss_flush(s[GEN ** EX_RD], src, s[GEN ** EX_RF], p)
    dg = ss_final(rd)
    rb = HeapBuf(4)
    rb[1] = 0
    rb[GEN] = dg[0]
    rb[GEN ** 2] = dg[1]
    rb[GEN ** 3] = 0
    rl = ss_run(s[GEN ** EX_RL], rb, GEN ** 16, GEN ** 32)
    r2 = run / GEN
    if r2 == 1:
        ex_ctl(t, p, GEN ** XT_PROOFH, 1)
    else:
        ex_ctl(t, p, GEN ** XT_REC, r2)
    t[GEN ** EX_RF] = 1
    t[GEN ** EX_RD] = rd
    t[GEN ** EX_RL] = rl
    ex_keep(s, t, EX_RF, EX_RD + 1, EX_RL, EX_RL + 1, 0, 0, 0, 0)
    return 1


def ex_proofh(src, kb, s, t):
    # The proof's length: none without records, at least a byte with them. With them: the proof's claims' length and
    # head, vault chains alone (no leanXMSS or leanSPHINCS claim, no DA commitment), as many as records, at most
    # VAULT_SLOTS; the claims are exactly the chains.
    p = s[1]
    assert s[GEN ** EX_AT] == GEN ** XT_PROOFH
    k = s[GEN ** EX_K]
    w = ex_at(src, p)
    ql = sc_u32(w, 0)
    ss_le(ql, GEN ** EX_PROOFMAX)
    x = p * GEN ** 4
    t[GEN ** EX_XE] = x * ql
    if k == 1:
        assert ql == 1
        ex_ctl(t, x, GEN ** XT_DONE, 1)
        t[GEN ** EX_CLE] = 0
    else:
        assert ql != 1
        ss_le(k, GEN ** EX_SLOTS)
        w2 = ex_at(src, x * GEN ** 2)
        cl = sc_u32(w2, 0)
        c = x * GEN ** 6
        w3 = ex_at(src, c)
        for i in unroll(0, 16):
            assert w3[i] == 1
        w4 = ex_at(src, c * GEN ** 16)
        assert w4[0] == 1
        assert w4[1] == k
        assert cl == GEN ** 18 * k ** 232
        ex_ctl(t, c * GEN ** 18, GEN ** XT_CHAIN, k)
        t[GEN ** EX_CLE] = c * cl
    ex_keep(s, t, EX_XE, EX_CLE + 1, 0, 0, 0, 0, 0, 0)
    return 1


def ex_chain(src, kb, s, t):
    # One vault chain: its E P's; its op digest the first chain's; its bytes, one item of the chains.
    p = s[1]
    run = s[GEN ** EX_RUN]
    assert s[GEN ** EX_AT] == GEN ** XT_CHAIN
    e = as_take(src, p * GEN ** 104, GEN ** 2)
    assert e[1] == s[GEN ** EX_E]
    assert e[GEN] == s[GEN ** (EX_E + 1)]
    op = as_take(src, p * GEN ** 168, GEN ** 2)
    if run == s[GEN ** EX_K]:
        t[GEN ** EX_OP] = op[1]
        t[GEN ** (EX_OP + 1)] = op[GEN]
    else:
        assert op[1] == s[GEN ** EX_OP]
        assert op[GEN] == s[GEN ** (EX_OP + 1)]
        t[GEN ** EX_OP] = op[1]
        t[GEN ** (EX_OP + 1)] = op[GEN]
    ch = ss_run(s[GEN ** EX_CH], src, p, GEN ** 232)
    np = p * GEN ** 232
    r2 = run / GEN
    if r2 == 1:
        ex_ctl(t, np, GEN ** XT_PTAIL, 1)
    else:
        ex_ctl(t, np, GEN ** XT_CHAIN, r2)
    t[GEN ** EX_CH] = ch
    ex_keep(s, t, EX_CH, EX_CH + 1, EX_OP, EX_OP + 2, 0, 0, 0, 0)
    return 1


def ex_ptail(src, kb, s, t):
    # The claims end with the last chain; the inner proof's length, its bytes to the exercise's end (skipped).
    p = s[1]
    assert s[GEN ** EX_AT] == GEN ** XT_PTAIL
    assert p == s[GEN ** EX_CLE]
    w = ex_at(src, p)
    il = sc_u32(w, 0)
    np = p * GEN ** 4
    xe = s[GEN ** EX_XE]
    assert np * il == xe
    if il == 1:
        ex_ctl(t, np, GEN ** XT_DONE, 1)
        t[GEN ** EX_END] = s[GEN ** EX_END]
        t[GEN ** EX_THEN] = s[GEN ** EX_THEN]
    else:
        ex_skip_to(t, np, xe, GEN ** XT_DONE)
        t[GEN ** EX_RUN] = 1
    ex_keep(s, t, EX_END, EX_THEN + 1, 0, 0, 0, 0, 0, 0)
    return 1


def ex_steps(src, kb, sts, n):
    # n steps from the state at sts, each writing the next EX_STW cells on (a stride of 64).
    for ig in mul_range(1, n):
        i2 = ig * ig
        i4 = i2 * i2
        i8 = i4 * i4
        i16 = i8 * i8
        i32 = i16 * i16
        s = sts * i32 * i32
        t = s * GEN ** 64
        op = hint_witness("ex_op")
        assert log(op) < EX_NARMS
        done = match(log(op), range(0, 1), lambda k: ex_head(src, kb, s, t), range(1, 2), lambda k: ex_skip(src, kb, s, t), range(2, 3), lambda k: ex_ftail(src, kb, s, t), range(3, 4), lambda k: ex_fsig(src, kb, s, t), range(4, 5), lambda k: ex_phead(src, kb, s, t), range(5, 6), lambda k: ex_pend(src, kb, s, t), range(6, 7), lambda k: ex_whead(src, kb, s, t), range(7, 8), lambda k: ex_wit(src, kb, s, t), range(8, 9), lambda k: ex_chead(src, kb, s, t), range(9, 10), lambda k: ex_clo(src, kb, s, t), range(10, 11), lambda k: ex_rhead(src, kb, s, t), range(11, 12), lambda k: ex_rec(src, kb, s, t), range(12, 13), lambda k: ex_rece(src, kb, s, t), range(13, 14), lambda k: ex_proofh(src, kb, s, t), range(14, 15), lambda k: ex_chain(src, kb, s, t), range(15, 16), lambda k: ex_ptail(src, kb, s, t))
    return 1


def ex_consts():
    kb = HeapBuf(EX_KB)
    for i in unroll(0, SS_SW):
        kb[GEN ** (XK_E0 + i)] = SS_E0[i]
        kb[GEN ** (XK_ID0 + i)] = SC_ID0[i]
        kb[GEN ** (XK_FID0 + i)] = SC_FID0[i]
        kb[GEN ** (XK_MF0 + i)] = SC_MF0[i]
        kb[GEN ** (XK_PID0 + i)] = SC_PID0[i]
    for i in unroll(0, 8):
        kb[GEN ** (XK_Z + i)] = 0
    return kb


def ex_digest(kb, s):
    # The digest of the state s: its cells (the eleven stream pointers as zero) and the eleven streams' cells (the five
    # lazy streams' in their order, then the six of values).
    b = HeapBuf(EX_DW + 2)
    b[1] = 0
    b[GEN] = EX_STATE0
    b[GEN ** 2] = EX_STATE1
    for i in unroll(0, EX_STW):
        if const(i == EX_ID):
            b[GEN ** (3 + i)] = 0
        elif const(i == EX_FD):
            b[GEN ** (3 + i)] = 0
        elif const(i == EX_MD):
            b[GEN ** (3 + i)] = 0
        elif const(i == EX_PD):
            b[GEN ** (3 + i)] = 0
        elif const(i == EX_RD):
            b[GEN ** (3 + i)] = 0
        elif const(((i + 256 - EX_LW) // 256) * (1 - (i + 256 - EX_CH - 1) // 256) == 1):
            b[GEN ** (3 + i)] = 0
        else:
            b[GEN ** (3 + i)] = s[GEN ** i]
    for k in unroll(0, 5):
        sk = s[GEN ** (EX_ID + 2 * k)]
        bk = b * GEN ** (3 + EX_STW + k * SS_SW)
        for xi in mul_range(1, GEN ** SS_SW):
            bk[xi] = sk[xi]
    for k in unroll(0, 6):
        sk = s[GEN ** (EX_LW + k)]
        bk = b * GEN ** (3 + EX_STW + (5 + k) * SS_SW)
        for xi in mul_range(1, GEN ** SS_SW):
            bk[xi] = sk[xi]
    b[GEN ** (EX_DW + 1)] = 0
    d0, d1 = ss_hash(kb, b, GEN ** (16 * EX_DW))
    return d0, d1


def ex_segment():
    # One segment proof's work: the read from the state the previous segment's digest names (or the exercise's start)
    # over M's bytes from that state's position, and the digest of the state it ends at or, the last, the exercise's
    # fact. The exercise's bytes are one hinted copy of M's cells (src): every check and every stream reads those cells.
    fi = hint_witness("ex_first")
    la = hint_witness("ex_last")
    c0 = hint_witness("ex_c0")
    nch = hint_witness("ex_nch")
    n = hint_witness("ex_steps")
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
    sts = HeapBuf(n64 * GEN ** 64)
    raw = HeapBuf(EX_STW)
    sw = HeapBuf(11 * SS_SW)
    fs = HeapBuf(EX_STW)
    fb = HeapBuf(32)
    io = StackBuf(2)
    oo = StackBuf(2)
    kb = ex_consts()
    for cg in mul_range(1, nch):
        g2 = cg * cg
        g4 = g2 * g2
        g8 = g4 * g4
        g16 = g8 * g8
        hint_witness(buf[g16 : g16 + 16], "ex_src")
    src = buf / c0
    if fi == 1:
        for i in unroll(0, EX_STW):
            if const(i == EX_P):
                sts[GEN ** i] = GEN ** SC_M_OFF
            elif const(i == EX_AT):
                sts[GEN ** i] = GEN ** XT_HEAD
            elif const(i == EX_RUN):
                sts[GEN ** i] = 1
            elif const(i == EX_IF):
                sts[GEN ** i] = GEN ** SC_M_OFF
            elif const(i == EX_ID):
                sts[GEN ** i] = kb * GEN ** XK_ID0
            elif const(i == EX_FF):
                sts[GEN ** i] = 1
            elif const(i == EX_FD):
                sts[GEN ** i] = kb * GEN ** XK_FID0
            elif const(i == EX_MF):
                sts[GEN ** i] = 1
            elif const(i == EX_MD):
                sts[GEN ** i] = kb * GEN ** XK_MF0
            elif const(i == EX_PF):
                sts[GEN ** i] = 1
            elif const(i == EX_PD):
                sts[GEN ** i] = kb * GEN ** XK_PID0
            elif const(i == EX_RF):
                sts[GEN ** i] = 1
            elif const(i == EX_RD):
                sts[GEN ** i] = kb * GEN ** XK_E0
            elif const(((i + 256 - EX_LW) // 256) * (1 - (i + 256 - EX_CH - 1) // 256) == 1):
                sts[GEN ** i] = kb * GEN ** XK_E0
            else:
                sts[GEN ** i] = 0
        io[0] = EX_START0
        io[1] = EX_START1
    else:
        hint_witness(raw[0:EX_STW], "ex_s0")
        hint_witness(sw[0 : 11 * SS_SW], "ex_sw")
        for i in unroll(0, EX_STW):
            if const(i == EX_ID):
                sts[GEN ** i] = sw
            elif const(i == EX_FD):
                sts[GEN ** i] = sw * GEN ** SS_SW
            elif const(i == EX_MD):
                sts[GEN ** i] = sw * GEN ** (2 * SS_SW)
            elif const(i == EX_PD):
                sts[GEN ** i] = sw * GEN ** (3 * SS_SW)
            elif const(i == EX_RD):
                sts[GEN ** i] = sw * GEN ** (4 * SS_SW)
            elif const(((i + 256 - EX_LW) // 256) * (1 - (i + 256 - EX_CH - 1) // 256) == 1):
                sts[GEN ** i] = sw * GEN ** ((5 + i - EX_LW) * SS_SW)
            else:
                sts[GEN ** i] = raw[GEN ** i]
        d0, d1 = ex_digest(kb, sts)
        io[0] = d0
        io[1] = d1
    p0 = sts[1]
    done = ex_steps(src, kb, sts, n)
    f = sts * n64
    x1 = f[1]
    assert x1 != p0
    if la == 1:
        # The exercise's end: its id ends with the proof, the value streams end, and the fact.
        assert f[GEN ** EX_AT] == GEN ** XT_DONE
        assert x1 == f[GEN ** EX_XE]
        ss_le(x1, GEN ** (SC_M_OFF + EX_MAXB))
        idd = ss_flush(f[GEN ** EX_ID], src, f[GEN ** EX_IF], x1)
        xid = ss_final(idd)
        fb[1] = 0
        fb[GEN] = EX_KFACT0
        fb[GEN ** 2] = EX_KFACT1
        fb[GEN ** 3] = xid[0]
        fb[GEN ** 4] = xid[1]
        for i in unroll(0, 2):
            fb[GEN ** (5 + i)] = f[GEN ** (EX_FID + i)]
            fb[GEN ** (7 + i)] = f[GEN ** (EX_PID + i)]
            fb[GEN ** (9 + i)] = f[GEN ** (EX_E + i)]
            fb[GEN ** (23 + i)] = f[GEN ** (EX_OP + i)]
        for k in unroll(0, 6):
            dk = ss_final(f[GEN ** (EX_LW + k)])
            fb[GEN ** (11 + 2 * k)] = dk[0]
            fb[GEN ** (12 + 2 * k)] = dk[1]
        fb[GEN ** 25] = f[GEN ** EX_A0]
        fb[GEN ** 26] = f[GEN ** EX_K]
        fb[GEN ** 27] = f[GEN ** EX_NW]
        fb[GEN ** 28] = f[GEN ** EX_NCL]
        fb[GEN ** 29] = f[GEN ** EX_PRE0]
        fb[GEN ** 30] = f[GEN ** EX_PRE1]
        fb[GEN ** 31] = 0
        e0, e1 = ss_hash(kb, fb, GEN ** (16 * 30))
        oo[0] = e0
        oo[1] = e1
    else:
        # Every lazy stream taking bytes takes them to the segment's end, and from there in the next.
        for k in unroll(0, 5):
            fr = f[GEN ** (EX_IF + 2 * k)]
            st = f[GEN ** (EX_ID + 2 * k)]
            if fr == 1:
                fs[GEN ** (EX_IF + 2 * k)] = 1
                fs[GEN ** (EX_ID + 2 * k)] = st
            else:
                nf = ss_flush(st, src, fr, x1)
                fs[GEN ** (EX_IF + 2 * k)] = x1
                fs[GEN ** (EX_ID + 2 * k)] = nf
        for i in unroll(0, EX_STW):
            if const(((i + 256 - EX_IF) // 256) * (1 - (i + 256 - EX_LW) // 256) == 0):
                fs[GEN ** i] = f[GEN ** i]
        o0, o1 = ex_digest(kb, fs)
        oo[0] = o0
        oo[1] = o1
    return fi, la, io[0], io[1], oo[0], oo[1]


def ex_statement(o):
    # A segment's statement cells at o (eight): 20, the mark of a SoFi exercise segment; 0; the digest it starts from;
    # the digest it ends at or, the last, the fact; first; last.
    fi, la, i0, i1, o0, o1 = ex_segment()
    o[1] = 20
    o[GEN] = 0
    o[GEN ** 2] = i0
    o[GEN ** 3] = i1
    o[GEN ** 4] = o0
    o[GEN ** 5] = o1
    o[GEN ** 6] = fi
    o[GEN ** 7] = la
    return
