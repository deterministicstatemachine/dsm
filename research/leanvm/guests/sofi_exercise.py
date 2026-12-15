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
# P(E)'s piece: four more lazy streams (b's over B, X_route's, the current DLV core's c_V, the current closure
# object's), three value streams (Gamma's, the canonical legs', the canonical shadows'), the leg count, the single leg
# or the current core's leg, the previous core's vault and the previous entry's key, the entries left, the last core's
# c_V, X_route, b, six fingerprints, the challenge and its weight, the closure's refs count, the parent reference's
# digest, the settlement's op digest, the current object's kind and class, c_T, then the trader fold's own cells.
EX_BF = 46
EX_BD = 47
EX_XF = 48
EX_XD = 49
EX_VF = 50
EX_VD = 51
EX_OF = 52
EX_OD = 53
EX_GM = 54
EX_LC = 55
EX_SC = 56
EX_NH = 57
EX_LEG = 58
EX_VPH = 64
EX_VPV = 65
EX_KP = 67
EX_KH = 69
EX_VRUN = 70
EX_CV = 71
EX_XR = 73
EX_BB = 75
EX_FPH = 77
EX_FPC = 78
EX_FPW = 79
EX_FPF = 80
EX_FPR = 81
EX_FPO = 82
EX_Z = 83
EX_AL = 84
EX_NR = 85
EX_PREF = 86
EX_OPS = 88
EX_OK = 90
EX_OCL = 91
EX_CT = 92
EX_SFB = 94
# A setup closure object's rho; the conditional claims' value stream (claim id, G, DevID, position, fulfillment id).
EX_RHO = 113
EX_CQ = 115
# The closure setups' fingerprint (Item 1: the exercise is the one reader of a setup the closure carries; the setups
# fetch puts a leg's hinted fields into the same product, the carry compares the two): a setup's partial element over
# its body's fields, and the product.
EX_SPH = 116
EX_FPS = 117
# Each DLV core's fold (Core's dlv_fold_entries and fold_core, checked per core in validation): the core's pre-root,
# its trader's (G, DevID) and its relationship base each as one element (c0 + al c1 + ..; compared with a relationship
# entry's own), the running root, the relationship checks' state (1 none yet; g a relationship entry passed them;
# g^2, g^3 the first failure its identity, its base, before any passed; g^4, g^5 the same after one passed), the fold's
# (1 every entry so far folds to the pre-root, g one does not), and the DLV folds' value stream.
EX_DP = 118
EX_DI = 120
EX_DB = 121
EX_DR = 122
EX_DV = 124
EX_DO = 125
EX_DS = 126
EX_STW = 127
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
XT_FSET = 16
XT_PE = 17
XT_HOP = 18
XT_SWT = 19
XT_CIDX = 20
XT_TC = 21
XT_VN = 22
XT_VC = 23
XT_VE = 24
XT_CLOE = 25
XT_STAIL = 26
XT_SEND = 27
XT_CREF = 28
XT_DONE = 29
EX_NARMS = 29
# Core's bounds: MAX_EXERCISE_RECORD_BYTES, MAX_EXERCISE_PROOF_BYTES, MAX_CLOSURE_REFS; claims::VAULT_SLOTS.
EX_RECMAX = 131072
EX_PROOFMAX = 524288
EX_CLOMAX = 64
EX_SLOTS = 2
# Core's MAX_EXERCISE_BYTES; MAX_SETTLEMENT_PREIMAGE_BYTES; ESCROW_MAX_OUTCOME_BYTES.
EX_MAXB = 1114112
EX_PREMAX = 262144
EX_OUTMAX = 64
# The constants block: a plain BLAKE3's stream, the exercise id's, F's identity's, m_F's, P's identity's; eight zero
# cells. The streams' start constants are the claim program's (the same tags).
XK_E0 = 0
XK_ID0 = 48
XK_FID0 = 96
XK_MF0 = 144
XK_PID0 = 192
XK_Z = 240
# P(E)'s streams after their tags and zero bytes: b's; X_route's after a swap's, a close's, a release's envelope; c_V's;
# Gamma's after its envelope; a witness's id; E's two forms; a release's op digest; a root claim's envelope digest;
# a content address's inner digest under each class's namespace, and its address after the namespace's bytes (the
# classes 0x0007, 0x0009, 0x000a, 0x0061); then the cell holding the trader fold's constants block.
XK_B0 = 248
XK_XS0 = 296
XK_XC0 = 344
XK_XR0 = 392
XK_V0 = 440
XK_G0 = 488
XK_W0 = 536
XK_E1 = 584
XK_E2 = 632
XK_OP0 = 680
XK_CL0 = 728
XK_CI0 = 776
XK_CA0 = 968
XK_FOLD = 1160
# A setup's rho and m_setup streams after their tags.
XK_SR0 = 1168
XK_SS0 = 1216
# A vault relationship leaf's value stream after its tag, its zero byte and the leaf's envelope 00 4c 00 01.
XK_VL0 = 1264
EX_KB = 1312
EX_NSTR = 21
EX_DW = 2 + EX_STW + EX_NSTR * SS_SW
EX_STATE0 = EX_STATE0_PLACEHOLDER
EX_STATE1 = EX_STATE1_PLACEHOLDER
EX_START0 = EX_START0_PLACEHOLDER
EX_START1 = EX_START1_PLACEHOLDER
EX_B0 = EX_B0_PLACEHOLDER
EX_XS0 = EX_XS0_PLACEHOLDER
EX_XC0 = EX_XC0_PLACEHOLDER
EX_XR0 = EX_XR0_PLACEHOLDER
EX_V0 = EX_V0_PLACEHOLDER
EX_G0 = EX_G0_PLACEHOLDER
EX_W0 = EX_W0_PLACEHOLDER
EX_E10 = EX_E10_PLACEHOLDER
EX_E20 = EX_E20_PLACEHOLDER
EX_OP0 = EX_OP0_PLACEHOLDER
EX_CL0 = EX_CL0_PLACEHOLDER
EX_CI0 = EX_CI0_PLACEHOLDER
EX_CI1 = EX_CI1_PLACEHOLDER
EX_CI2 = EX_CI2_PLACEHOLDER
EX_CI3 = EX_CI3_PLACEHOLDER
EX_CA0 = EX_CA0_PLACEHOLDER
EX_CA1 = EX_CA1_PLACEHOLDER
EX_CA2 = EX_CA2_PLACEHOLDER
EX_CA3 = EX_CA3_PLACEHOLDER
EX_SR0 = EX_SR0_PLACEHOLDER
EX_SS0 = EX_SS0_PLACEHOLDER
EX_VL0 = EX_VL0_PLACEHOLDER
# The fact's key: H(DSM/economic-proof/sofi-exercise/v1 || 0).
EX_KFACT0 = EX_KFACT0_PLACEHOLDER
EX_KFACT1 = EX_KFACT1_PLACEHOLDER

# ======================================================================== sofi exercise: functions


@inline
def ex_keep(s, t, a1: Const, b1: Const, a2: Const, b2: Const, a3: Const, b3: Const, a4: Const, b4: Const, a5: Const, b5: Const, a6: Const, b6: Const):
    # The cells from EX_END on, outside [a1, b1) .. [a6, b6), as they were.
    for i in unroll(EX_END, EX_STW):
        if const(((i + 256 - a1) // 256) * (1 - (i + 256 - b1) // 256) + ((i + 256 - a2) // 256) * (1 - (i + 256 - b2) // 256) + ((i + 256 - a3) // 256) * (1 - (i + 256 - b3) // 256) + ((i + 256 - a4) // 256) * (1 - (i + 256 - b4) // 256) + ((i + 256 - a5) // 256) * (1 - (i + 256 - b5) // 256) + ((i + 256 - a6) // 256) * (1 - (i + 256 - b6) // 256) == 0):
            t[GEN ** i] = s[GEN ** i]
    return


@inline
def ex_keep9(s, t, a1: Const, b1: Const, a2: Const, b2: Const, a3: Const, b3: Const, a4: Const, b4: Const, a5: Const, b5: Const, a6: Const, b6: Const, a7: Const, b7: Const, a8: Const, b8: Const, a9: Const, b9: Const):
    # ex_keep with nine ranges.
    for i in unroll(EX_END, EX_STW):
        if const(((i + 256 - a1) // 256) * (1 - (i + 256 - b1) // 256) + ((i + 256 - a2) // 256) * (1 - (i + 256 - b2) // 256) + ((i + 256 - a3) // 256) * (1 - (i + 256 - b3) // 256) + ((i + 256 - a4) // 256) * (1 - (i + 256 - b4) // 256) + ((i + 256 - a5) // 256) * (1 - (i + 256 - b5) // 256) + ((i + 256 - a6) // 256) * (1 - (i + 256 - b6) // 256) + ((i + 256 - a7) // 256) * (1 - (i + 256 - b7) // 256) + ((i + 256 - a8) // 256) * (1 - (i + 256 - b8) // 256) + ((i + 256 - a9) // 256) * (1 - (i + 256 - b9) // 256) == 0):
            t[GEN ** i] = s[GEN ** i]
    return


@inline
def ex_hz(al, c, n: Const):
    # The operation's element of the n cells at c: c0 + al c1 + .. + al^(n-1) c(n-1) (piece 4's Op::elements).
    x = 0
    for i in unroll(0, n):
        x = x * al + c[GEN ** (n - 1 - i)]
    return x


def ex_pad(oc, ol):
    # A release's outcome as piece 4 takes it: its first 64 bytes zero-padded, four cells, from the 64 bytes at oc (the
    # outcome's and what follows it). The prover's 64 bits, each one at most its predecessor, their count the outcome's
    # length (g^len), keep the outcome's bytes and zero the rest.
    mb = StackBuf(64)
    hint_witness(mb, "ex_ob")
    pr = 1
    for i in unroll(0, 64):
        assert mb[i] * mb[i] == mb[i]
        if const(i == 0):
            pr = pr * (1 + mb[i] * (GEN + 1))
        else:
            assert mb[i] * (mb[i - 1] + 1) == 0
            pr = pr * (1 + mb[i] * (GEN + 1))
    assert pr == ol
    o = StackBuf(4)
    for c in unroll(0, 4):
        w = ss_bytes(oc[GEN ** c])
        lo = 0
        hi = 0
        for k in unroll(0, 16):
            if const(k // 8 == 0):
                lo = lo + mb[16 * c + k] * w[16 + k] * GEN ** (8 * k)
            else:
                hi = hi + mb[16 * c + k] * w[16 + k] * GEN ** (8 * (k - 8))
        o[c] = lo + Y_TOWER * hi
    return o[0], o[1], o[2], o[3]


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
    # F's set: its count after the body's envelope and P's id, then its digests (each a factor of F's set's
    # fingerprint); the set ends before the tail.
    w3 = ex_at(src, b * GEN ** 36)
    ns = sc_count(w3, 0, SC_MAXN)
    q = b * GEN ** 40
    ss_le(q * ns ** 32 * GEN, tail)
    ex_ctl(t, q, GEN ** XT_FSET, ns)
    t[GEN ** EX_END] = s[GEN ** EX_END]
    t[GEN ** EX_THEN] = s[GEN ** EX_THEN]
    t[GEN ** EX_FF] = b
    t[GEN ** EX_FD] = kb * GEN ** XK_FID0
    t[GEN ** EX_MF] = b
    t[GEN ** EX_MD] = kb * GEN ** XK_MF0
    t[GEN ** EX_FE] = p * GEN ** 8 * lf
    t[GEN ** EX_BE] = be
    ex_keep(s, t, EX_END, EX_THEN + 1, EX_FF, EX_MD + 1, EX_FE, EX_BE + 1, 0, 0, 0, 0, 0, 0)
    return 1


def ex_fset(src, kb, s, t):
    # One digest of F's set: a factor (z + d0 + alpha d1) of F's set's fingerprint. After the last, F's body is skipped
    # to its tail.
    p = s[1]
    run = s[GEN ** EX_RUN]
    assert s[GEN ** EX_AT] == GEN ** XT_FSET
    f = as_take(src, p, GEN ** 2)
    np = p * GEN ** 32
    r2 = run / GEN
    if r2 == 1:
        ex_skip_to(t, np, s[GEN ** EX_BE] / GEN ** 110, GEN ** XT_FTAIL)
        t[GEN ** EX_RUN] = 1
    else:
        ex_ctl(t, np, GEN ** XT_FSET, r2)
        t[GEN ** EX_END] = s[GEN ** EX_END]
        t[GEN ** EX_THEN] = s[GEN ** EX_THEN]
    t[GEN ** EX_FPF] = s[GEN ** EX_FPF] * (s[GEN ** EX_Z] + f[1] + s[GEN ** EX_AL] * f[GEN])
    ex_keep(s, t, EX_END, EX_THEN + 1, EX_FPF, EX_FPF + 1, 0, 0, 0, 0, 0, 0, 0, 0)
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
    ex_keep(s, t, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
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
    # The fingerprints' challenge and weight, hinted at the start, are F's identity's cells: fixed by F's bytes, F's
    # set among them, and by P's (F names P's id, and P names E, which fixes P(E)).
    assert s[GEN ** EX_Z] == fid[0]
    assert s[GEN ** EX_AL] == fid[1]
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
    t[GEN ** EX_THEN] = GEN ** XT_PHEAD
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
    ex_keep(s, t, EX_FF, EX_MD + 1, EX_KEY, EX_FID + 2, EX_THEN, EX_THEN + 1, 0, 0, 0, 0, 0, 0)
    return 1


def ex_fsig(src, kb, s, t):
    # A signature by the key in the state over the digest in the state, verified where its bytes are: F's in the
    # exercise's envelope (over m_F), or a setup's in the closure (over m_setup). The exercise's id takes the bytes
    # before it from the exercise's cells and its bytes from the cells the check wrote. The envelope ends with it,
    # where its length said; then the arm the state names (P's head after F's, the setup's end after a setup's).
    p = s[1]
    assert s[GEN ** EX_AT] == GEN ** XT_FSIG
    i1 = ss_flush(s[GEN ** EX_ID], src, s[GEN ** EX_IF], p)
    so = bs_sigbuf()
    sx_verify(s[GEN ** EX_KEY], s[GEN ** (EX_KEY + 1)], s[GEN ** (EX_KEY + 2)], s[GEN ** (EX_KEY + 3)], s[GEN ** EX_MFD], s[GEN ** (EX_MFD + 1)], so / GEN)
    i2 = ss_run(i1, so / GEN ** 4, GEN ** 64, GEN ** SC_SIG)
    p2 = p * GEN ** SC_SIG
    assert p2 == s[GEN ** EX_FE]
    ex_ctl(t, p2, s[GEN ** EX_THEN], s[GEN ** EX_RUN])
    t[GEN ** EX_IF] = p2
    t[GEN ** EX_ID] = i2
    ex_keep(s, t, EX_IF, EX_ID + 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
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
    ex_keep(s, t, EX_END, EX_THEN + 1, EX_PF, EX_PD + 1, EX_PE, EX_PE + 1, EX_E, EX_E + 2, 0, 0, 0, 0)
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
    ss_le(lx, GEN ** EX_PREMAX)
    r0 = p * GEN ** 4
    r1 = r0 * lx
    ex_ctl(t, r0, GEN ** XT_PE, 1)
    t[GEN ** EX_END] = s[GEN ** EX_END]
    t[GEN ** EX_THEN] = s[GEN ** EX_THEN]
    t[GEN ** EX_PF] = 1
    t[GEN ** EX_PD] = pd
    t[GEN ** EX_PID] = pid[0]
    t[GEN ** (EX_PID + 1)] = pid[1]
    t[GEN ** EX_PRE0] = r0
    t[GEN ** EX_PRE1] = r1
    ex_keep(s, t, EX_END, EX_THEN + 1, EX_PF, EX_PD + 1, EX_PID, EX_PID + 2, EX_PRE0, EX_PRE1 + 1, 0, 0, 0, 0)
    return 1


@inline
def ex_phi6(al, c0, c1, c2, c3, c4, c5):
    # A leg's (vault id, parent root, setup ref) cells as one element: c0 + al c1 + .. + al^5 c5.
    x = ((((c5 * al + c4) * al + c3) * al + c2) * al + c1) * al + c0
    return x


@inline
def ex_phi9(al, c0, c1, c2, c3, c4, c5, c6, c7, c8):
    # A closure reference (its position tag, its kind, its content's cells) as one element.
    x = (((((((c8 * al + c7) * al + c6) * al + c5) * al + c4) * al + c3) * al + c2) * al + c1) * al + c0
    return x


@inline
def ex_u64(w, k: Const):
    # The u64 of the 8 bytes from byte k of the window w (big-endian), as its bit pattern.
    x = 0
    for i in unroll(0, 8):
        x = x + w[16 + k + i] * GEN ** (8 * (7 - i))
    return x


def ex_pek(src, kb, s, t, b0, k: Const):
    # B's head, of branch k (0 a swap, 1 a close, 2 a release; class 0x0053, 0x0054, 0x0065): b's stream begins at B.
    # A swap's hops follow (X_route's stream takes their count and bytes); a close's and a release's one leg is their
    # (vault id, parent root, setup ref), X_route taken over their route fields (a close's owner authority, origin or a
    # DSM successor, not among them), and a release's op digest over its verdict cell and outcome.
    w = ex_at(src, b0)
    assert w[0] == 1
    assert w[2] == 1
    assert w[3] == GEN
    if const(k == 0):
        assert w[1] == GEN ** 83
        w2 = ex_at(src, b0 * GEN ** 84)
        nh = sc_count(w2, 0, SC_MAXN)
        ex_ctl(t, b0 * GEN ** 88, GEN ** XT_HOP, nh)
        t[GEN ** EX_XF] = b0 * GEN ** 84
        t[GEN ** EX_XD] = kb * GEN ** XK_XS0
        t[GEN ** EX_NH] = nh
        for i in unroll(0, 6):
            t[GEN ** (EX_LEG + i)] = 0
        t[GEN ** EX_XR] = 0
        t[GEN ** (EX_XR + 1)] = 0
        t[GEN ** EX_OPS] = 0
        t[GEN ** (EX_OPS + 1)] = 0
        # The trader balances' head (piece 7): branch 0, the intent's token in, amount in, token out, exact out.
        ti = as_take(src, b0 * GEN ** 4, GEN ** 2)
        to = as_take(src, b0 * GEN ** 44, GEN ** 2)
        wi = ex_at(src, b0 * GEN ** 36)
        wo = ex_at(src, b0 * GEN ** 76)
        hb = HeapBuf(9)
        hb[1] = 0
        hb[GEN] = 0
        hb[GEN ** 2] = ti[1]
        hb[GEN ** 3] = ti[GEN]
        hb[GEN ** 4] = ex_u64(wi, 0)
        hb[GEN ** 5] = to[1]
        hb[GEN ** 6] = to[GEN]
        hb[GEN ** 7] = ex_u64(wo, 0)
        hb[GEN ** 8] = 0
        t[GEN ** EX_RL] = ss_run(s[GEN ** EX_RL], hb, GEN ** 16, GEN ** 112)
        # The operation's fingerprint (FP_op, tags 3 to 9 of piece 4's Op::elements) begins: B's head (tag 3), its
        # first nine cells here (3, g^0, the intent, g^|hops|), the rest at the swap's tail (ex_swt).
        c3 = HeapBuf(9)
        c3[1] = 3
        c3[GEN] = 1
        c3[GEN ** 2] = ti[1]
        c3[GEN ** 3] = ti[GEN]
        c3[GEN ** 4] = hb[GEN ** 4]
        c3[GEN ** 5] = to[1]
        c3[GEN ** 6] = to[GEN]
        c3[GEN ** 7] = hb[GEN ** 7]
        c3[GEN ** 8] = nh
        t[GEN ** EX_KEY] = 1
        t[GEN ** (EX_KEY + 1)] = ex_hz(s[GEN ** EX_AL], c3, 9)
    if const(k == 1):
        assert w[1] == GEN ** 84
        lg = as_take(src, b0 * GEN ** 4, GEN ** 6)
        x0 = ss_run(kb * GEN ** XK_XC0, src, b0 * GEN ** 4, GEN ** 96)
        wa = ex_at(src, b0 * GEN ** 100)
        oa = hint_witness("ex_oa")
        assert oa * oa == oa
        assert wa[0] == 1
        assert wa[2] == 1
        assert wa[3] == GEN
        q = StackBuf(1)
        if oa == 1:
            assert wa[1] == GEN ** 86
            q[0] = b0 * GEN ** 138
        else:
            assert wa[1] == GEN ** 85
            q[0] = b0 * GEN ** 104
        rq = q[0]
        x1 = ss_run(x0, src, rq, GEN ** 16)
        xr = ss_final(x1)
        ex_ctl(t, rq * GEN ** 80, GEN ** XT_CIDX, 1)
        t[GEN ** EX_XF] = 1
        t[GEN ** EX_XD] = x1
        t[GEN ** EX_NH] = GEN
        for i in unroll(0, 6):
            t[GEN ** (EX_LEG + i)] = lg[GEN ** i]
        t[GEN ** EX_XR] = xr[0]
        t[GEN ** (EX_XR + 1)] = xr[1]
        t[GEN ** EX_OPS] = 0
        t[GEN ** (EX_OPS + 1)] = 0
        # The trader balances' head: branch 1, the vault, reserve a, reserve b.
        wr = ex_at(src, rq)
        hb = HeapBuf(7)
        hb[1] = 0
        hb[GEN] = 1
        hb[GEN ** 2] = lg[1]
        hb[GEN ** 3] = lg[GEN]
        hb[GEN ** 4] = ex_u64(wr, 0)
        hb[GEN ** 5] = ex_u64(wr, 8)
        hb[GEN ** 6] = 0
        t[GEN ** EX_RL] = ss_run(s[GEN ** EX_RL], hb, GEN ** 16, GEN ** 80)
        # B's head (tag 3): 3, g^1, the leg, whether the owner authority is the activated one (Origin, oa 0), the
        # reserves, B's T° and V° references.
        rf = as_take(src, rq * GEN ** 16, GEN ** 4)
        c3 = HeapBuf(15)
        c3[1] = 3
        c3[GEN] = GEN
        for i in unroll(0, 6):
            c3[GEN ** (2 + i)] = lg[GEN ** i]
        c3[GEN ** 8] = oa + 1
        c3[GEN ** 9] = hb[GEN ** 4]
        c3[GEN ** 10] = hb[GEN ** 5]
        for i in unroll(0, 4):
            c3[GEN ** (11 + i)] = rf[GEN ** i]
        t[GEN ** EX_KEY] = s[GEN ** EX_Z] + ex_hz(s[GEN ** EX_AL], c3, 15)
        t[GEN ** (EX_KEY + 1)] = 0
    if const(k == 2):
        assert w[1] == GEN ** 101
        lg = as_take(src, b0 * GEN ** 4, GEN ** 6)
        w2 = ex_at(src, b0 * GEN ** 132)
        ol = sc_count(w2, 0, EX_OUTMAX)
        x1 = ss_run(kb * GEN ** XK_XR0, src, b0 * GEN ** 4, GEN ** 140 * ol)
        xr = ss_final(x1)
        o1 = ss_run(kb * GEN ** XK_OP0, src, b0 * GEN ** 100, GEN ** 36 * ol)
        od = ss_final(o1)
        ex_ctl(t, b0 * GEN ** 208 * ol, GEN ** XT_CIDX, 1)
        t[GEN ** EX_XF] = 1
        t[GEN ** EX_XD] = x1
        t[GEN ** EX_NH] = GEN
        for i in unroll(0, 6):
            t[GEN ** (EX_LEG + i)] = lg[GEN ** i]
        t[GEN ** EX_XR] = xr[0]
        t[GEN ** (EX_XR + 1)] = xr[1]
        t[GEN ** EX_OPS] = od[0]
        t[GEN ** (EX_OPS + 1)] = od[1]
        # The trader balances' head: branch 2, the vault, the amount.
        wm = ex_at(src, b0 * GEN ** 136 * ol)
        hb = HeapBuf(6)
        hb[1] = 0
        hb[GEN] = 2
        hb[GEN ** 2] = lg[1]
        hb[GEN ** 3] = lg[GEN]
        hb[GEN ** 4] = ex_u64(wm, 0)
        hb[GEN ** 5] = 0
        t[GEN ** EX_RL] = ss_run(s[GEN ** EX_RL], hb, GEN ** 16, GEN ** 64)
        # B's head (tag 3): 3, g^2, the leg, the verdict cell, the outcome's first 64 bytes zero-padded and g^len, the
        # amount, B's T° and V° references.
        vc = as_take(src, b0 * GEN ** 100, GEN ** 2)
        oc = as_take(src, b0 * GEN ** 136, GEN ** 4)
        m0, m1, m2, m3 = ex_pad(oc, ol)
        rf = as_take(src, b0 * GEN ** 144 * ol, GEN ** 4)
        c3 = HeapBuf(20)
        c3[1] = 3
        c3[GEN] = GEN ** 2
        for i in unroll(0, 6):
            c3[GEN ** (2 + i)] = lg[GEN ** i]
        c3[GEN ** 8] = vc[1]
        c3[GEN ** 9] = vc[GEN]
        c3[GEN ** 10] = m0
        c3[GEN ** 11] = m1
        c3[GEN ** 12] = m2
        c3[GEN ** 13] = m3
        c3[GEN ** 14] = ol
        c3[GEN ** 15] = hb[GEN ** 4]
        for i in unroll(0, 4):
            c3[GEN ** (16 + i)] = rf[GEN ** i]
        t[GEN ** EX_KEY] = s[GEN ** EX_Z] + ex_hz(s[GEN ** EX_AL], c3, 20)
        t[GEN ** (EX_KEY + 1)] = 0
    t[GEN ** EX_BF] = b0
    t[GEN ** EX_BD] = kb * GEN ** XK_B0
    # The other cells FP_op's work takes (the F key's, dead from F's signature to a closure setup's tail): the named
    # pre-balances' count and the membership bit, set at the closure index.
    t[GEN ** (EX_KEY + 2)] = 0
    t[GEN ** (EX_KEY + 3)] = 0
    ex_keep9(s, t, EX_BF, EX_XD + 1, EX_NH, EX_LEG + 6, EX_XR, EX_XR + 2, EX_OPS, EX_OPS + 2, EX_RL, EX_RL + 1, EX_KEY, EX_KEY + 4, 0, 0, 0, 0, 0, 0)
    return 1


def ex_pe(src, kb, s, t):
    # P(E)'s envelope (0x0059, schema 1) where its length said it begins; B's branch, the prover's.
    p = s[1]
    assert s[GEN ** EX_AT] == GEN ** XT_PE
    assert p == s[GEN ** EX_PRE0]
    w = ex_at(src, p)
    sc_cls(w, 0, 0, 89)
    bk = hint_witness("ex_bk")
    assert log(bk) < 3
    done = match(log(bk), range(0, 3), lambda k: ex_pek(src, kb, s, t, p * GEN ** 4, k))
    return 1


def ex_hop(src, kb, s, t):
    # One hop (176 bytes): its element (tag 4 of piece 4's Op::elements: 4, g^i, vault id, parent root, setup ref, token
    # in, amount in, token out, amount out), a factor of the hops' fingerprint (FP_op's tag-4 factors, and what the
    # cores' hops must equal); the first hop's leg kept.
    p = s[1]
    run = s[GEN ** EX_RUN]
    assert s[GEN ** EX_AT] == GEN ** XT_HOP
    lg = as_take(src, p, GEN ** 6)
    ti = as_take(src, p * GEN ** 96, GEN ** 2)
    to = as_take(src, p * GEN ** 136, GEN ** 2)
    wa = ex_at(src, p * GEN ** 128)
    wo = ex_at(src, p * GEN ** 168)
    c4 = HeapBuf(14)
    c4[1] = 4
    c4[GEN] = s[GEN ** EX_NH] / run
    for i in unroll(0, 6):
        c4[GEN ** (2 + i)] = lg[GEN ** i]
    c4[GEN ** 8] = ti[1]
    c4[GEN ** 9] = ti[GEN]
    c4[GEN ** 10] = ex_u64(wa, 0)
    c4[GEN ** 11] = to[1]
    c4[GEN ** 12] = to[GEN]
    c4[GEN ** 13] = ex_u64(wo, 0)
    t[GEN ** EX_FPH] = s[GEN ** EX_FPH] * (s[GEN ** EX_Z] + ex_hz(s[GEN ** EX_AL], c4, 14))
    if run == s[GEN ** EX_NH]:
        for i in unroll(0, 6):
            t[GEN ** (EX_LEG + i)] = lg[GEN ** i]
    else:
        for i in unroll(0, 6):
            t[GEN ** (EX_LEG + i)] = s[GEN ** (EX_LEG + i)]
    np = p * GEN ** 176
    r2 = run / GEN
    if r2 == 1:
        ex_ctl(t, np, GEN ** XT_SWT, 1)
    else:
        ex_ctl(t, np, GEN ** XT_HOP, r2)
    ex_keep(s, t, EX_LEG, EX_LEG + 6, EX_FPH, EX_FPH + 1, 0, 0, 0, 0, 0, 0, 0, 0)
    return 1


def ex_swt(src, kb, s, t):
    # A swap's tail: X_route ends with the hops; the trader core's reference, the DLV cores' count (one at least, at
    # most CANONICAL_MAX_LEGS); B's head element completed (its T° reference, g^|core references|) and FP_op takes it
    # and the hops' elements; the core references follow (ex_cref).
    p = s[1]
    assert s[GEN ** EX_AT] == GEN ** XT_SWT
    xd = ss_flush(s[GEN ** EX_XD], src, s[GEN ** EX_XF], p)
    xr = ss_final(xd)
    tr = as_take(src, p, GEN ** 2)
    w = ex_at(src, p * GEN ** 32)
    nd = sc_count(w, 0, SC_MAXN)
    q = p * GEN ** 36
    al = s[GEN ** EX_AL]
    a2 = al * al
    a4 = a2 * a2
    a9 = a4 * a4 * al
    e3 = s[GEN ** (EX_KEY + 1)] + a9 * (tr[1] + al * (tr[GEN] + al * nd))
    ex_ctl(t, q, GEN ** XT_CREF, nd)
    t[GEN ** EX_XF] = 1
    t[GEN ** EX_XD] = xd
    t[GEN ** EX_XR] = xr[0]
    t[GEN ** (EX_XR + 1)] = xr[1]
    t[GEN ** EX_KEY] = s[GEN ** EX_KEY] * (s[GEN ** EX_Z] + e3) * s[GEN ** EX_FPH]
    t[GEN ** (EX_KEY + 1)] = nd
    ex_keep(s, t, EX_XF, EX_XD + 1, EX_XR, EX_XR + 2, EX_KEY, EX_KEY + 2, 0, 0, 0, 0, 0, 0)
    return 1


def ex_cref(src, kb, s, t):
    # The prover's count of a swap's core references (one at least, at most 64 and those left), each a factor of
    # FP_op: tag 5 of piece 4's Op::elements, (5, g^i, the reference), i its index (g^|refs| / those left, then up).
    p = s[1]
    run = s[GEN ** EX_RUN]
    assert s[GEN ** EX_AT] == GEN ** XT_CREF
    nb = hint_witness("ex_nb")
    assert log(nb) < 65
    ss_le(GEN, nb)
    ss_le(nb, run)
    al = s[GEN ** EX_AL]
    z = s[GEN ** EX_Z]
    i0 = s[GEN ** (EX_KEY + 1)] / run
    fp = HeapBuf(66)
    fp[1] = s[GEN ** EX_KEY]
    for ig in mul_range(1, nb):
        d = as_take(src, p * ig ** 32, GEN ** 2)
        e5 = ((d[GEN] * al + d[1]) * al + i0 * ig) * al + 5
        fp[ig * GEN] = fp[ig] * (z + e5)
    np = p * nb ** 32
    r2 = run / nb
    if r2 == 1:
        ex_ctl(t, np, GEN ** XT_CIDX, 1)
    else:
        ex_ctl(t, np, GEN ** XT_CREF, r2)
    t[GEN ** EX_KEY] = fp[nb]
    ex_keep(s, t, EX_KEY, EX_KEY + 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
    return 1


def ex_lo(c: Const):
    # The low byte of the class a content address's class index names (0x0007, 0x0009, 0x000a, 0x0061), as g^byte.
    o = StackBuf(1)
    if const(c == 0):
        o[0] = GEN ** 7
    if const(c == 1):
        o[0] = GEN ** 9
    if const(c == 2):
        o[0] = GEN ** 10
    if const(c == 3):
        o[0] = GEN ** 97
    return o[0]


def ex_refk(src, q, tag, kg, al, k: Const):
    # The reference at q of kind k: its content's length, its element (position tag, kind, content), where the next
    # begins; whether it names a trader pre-balance (a content address of class 0x0061), and its address. A content
    # address names a class with an addressing rule (none of them forbidden in the closure).
    o = StackBuf(6)
    if const(k == 0):
        w = ex_at(src, q)
        assert w[4] == 1
        ci = hint_witness("ex_ci")
        assert log(ci) < 4
        lo = match(log(ci), range(0, 4), lambda c: ex_lo(c))
        assert w[5] == lo
        a = as_take(src, q * GEN ** 6, GEN ** 2)
        o[0] = GEN ** 34
        o[1] = ex_phi9(al, tag, kg, ci, a[1], a[GEN], 0, 0, 0, 0)
        o[2] = q * GEN ** 38
        if ci == GEN ** 3:
            o[3] = 1
            o[4] = a[1]
            o[5] = a[GEN]
        else:
            o[3] = 0
            o[4] = 0
            o[5] = 0
    if const(k == 1):
        d = as_take(src, q * GEN ** 4, GEN ** 2)
        o[0] = GEN ** 32
        o[1] = ex_phi9(al, tag, kg, d[1], d[GEN], 0, 0, 0, 0, 0)
        o[2] = q * GEN ** 36
        o[3] = 0
        o[4] = 0
        o[5] = 0
    if const(k == 2):
        g = as_take(src, q * GEN ** 4, GEN ** 2)
        dv = as_take(src, q * GEN ** 36, GEN ** 2)
        wp = ex_at(src, q * GEN ** 68)
        pos = 0
        for i in unroll(0, 8):
            pos = pos + wp[16 + i] * GEN ** (8 * (7 - i))
        fd = as_take(src, q * GEN ** 76, GEN ** 2)
        o[0] = GEN ** 104
        o[1] = ex_phi9(al, tag, kg, g[1], g[GEN], dv[1], dv[GEN], pos, fd[1], fd[GEN])
        o[2] = q * GEN ** 108
        o[3] = 0
        o[4] = 0
        o[5] = 0
    if const(k == 3):
        d = as_take(src, q * GEN ** 4, GEN ** 2)
        o[0] = GEN ** 32
        o[1] = ex_phi9(al, tag, kg, d[1], d[GEN], 0, 0, 0, 0, 0)
        o[2] = q * GEN ** 36
        o[3] = 0
        o[4] = 0
        o[5] = 0
    return o[0], o[1], o[2], o[3], o[4], o[5]


def ex_ref(src, q, tag, al):
    # One reference of the closure index: its envelope (0x003d + its kind, schema 1), its content.
    w = ex_at(src, q)
    kg = hint_witness("ex_rk")
    assert log(kg) < 4
    assert w[0] == 1
    assert w[1] == GEN ** 61 * kg
    assert w[2] == 1
    assert w[3] == GEN
    ln, f, nq, nm, n0, n1 = match(log(kg), range(0, 4), lambda k: ex_refk(src, q, tag, kg, al, k))
    return kg, ln, f, nq, nm, n0, n1


def ex_order(sa, qa, ka, sb, qb, kg, ln):
    # The reference at qa of sa is below the one at qb of sb as encoded bytes (PreEClosureIndex's strict order): a
    # smaller kind, or the same kind and its content smaller at the first byte they differ (the prover's cell and
    # byte), within it.
    ha = HeapBuf(16)
    hb = HeapBuf(16)
    if ka == kg:
        a = as_take(sa, qa * GEN ** 4, GEN ** 7)
        b = as_take(sb, qb * GEN ** 4, GEN ** 7)
        jc = hint_witness("ex_jc")
        assert log(jc) < 7
        if jc != 1:
            for ig in mul_range(1, jc):
                assert a[ig] == b[ig]
        wa = ss_bytes(a[jc])
        wb = ss_bytes(b[jc])
        for i in unroll(0, 16):
            ha[GEN ** i] = wa[i]
            hb[GEN ** i] = wb[i]
        jb = hint_witness("ex_jb")
        assert log(jb) < 16
        if jb != 1:
            for ig in mul_range(1, jb):
                assert ha[ig] == hb[ig]
        ss_le(ha[jb] * GEN, hb[jb])
        ss_le(jc ** 16 * jb * GEN, ln)
    else:
        ss_le(ka * GEN, kg)
    return 1


def ex_pnot(src, kb, rp, rk, rl, nr):
    # P's parent reference is not in the closure (Core's ParentReferenceNotInClosure): its encoding (a single-root
    # claim's 00 3e 00 01 claim_ref, or a conditional claim's 00 3f 00 01 G DevID position fulfillment_id) the prover's,
    # at byte 16 of a buffer of its own, its envelope checked and its plain BLAKE3 stated (the carry compares it with
    # F_claim's); the prover's insertion index ix in 0..nr, the reference before it below it and the one at it above
    # it in the closure's strict order: with the references strictly ascending, none is it.
    pb = HeapBuf(10)
    hint_witness(pb[0:10], "ex_pb")
    assert pb[1] == 0
    kp = hint_witness("ex_pk")
    assert (kp + GEN) * (kp + GEN ** 2) == 0
    w = ex_at(pb, GEN ** 16)
    assert w[0] == 1
    assert w[1] == GEN ** 61 * kp
    assert w[2] == 1
    assert w[3] == GEN
    lb = StackBuf(2)
    if kp == GEN:
        lb[0] = GEN ** 36
        lb[1] = GEN ** 32
    else:
        lb[0] = GEN ** 108
        lb[1] = GEN ** 104
    pr0 = ss_run(kb * GEN ** XK_E0, pb, GEN ** 16, lb[0])
    pr = ss_final(pr0)
    ix = hint_witness("ex_ix")
    assert log(ix) < 65
    ss_le(ix, nr)
    if ix != 1:
        done = ex_order(src, rp[ix / GEN], rk[ix / GEN], pb, GEN ** 16, kp, lb[1])
    if ix != nr:
        done2 = ex_order(pb, GEN ** 16, kp, src, rp[ix], rk[ix], rl[ix])
    return pr[0], pr[1]


def ex_pin(src, kb, rp, rk, nr):
    # P's parent reference is in the closure: the reference at the prover's index jp, a single-root or a conditional
    # claim's, its encoding's plain BLAKE3 stated (the carry compares it with F_claim's).
    jp = hint_witness("ex_jp")
    assert log(jp) < 64
    ss_le(jp * GEN, nr)
    kp = rk[jp]
    assert (kp + GEN) * (kp + GEN ** 2) == 0
    lb = StackBuf(1)
    if kp == GEN:
        lb[0] = GEN ** 36
    else:
        lb[0] = GEN ** 108
    pr0 = ss_run(kb * GEN ** XK_E0, src, rp[jp], lb[0])
    pr = ss_final(pr0)
    return pr[0], pr[1]


def ex_cidx(src, kb, s, t):
    # The closure index (0x0041): at most MAX_CLOSURE_REFS references, strictly ascending, each a factor of the
    # references' fingerprint; B ends with it, and b with it. Each content address of class 0x0061 (a trader
    # pre-balance) a factor of FP_op: tag 9 of piece 4's Op::elements, (9, g^j, its address), j its index among them.
    # Whether P's parent reference is among the references (the prover's bit, ex_pin or ex_pnot), its encoding's plain
    # BLAKE3 stated. T° begins: the trader fold's cells.
    p = s[1]
    assert s[GEN ** EX_AT] == GEN ** XT_CIDX
    w = ex_at(src, p)
    sc_cls(w, 0, 0, 65)
    nr = sc_u32(w, 4)
    ss_le(nr, GEN ** EX_CLOMAX)
    al = s[GEN ** EX_AL]
    z = s[GEN ** EX_Z]
    rp = HeapBuf(66)
    rk = HeapBuf(66)
    rl = HeapBuf(66)
    fr = HeapBuf(66)
    fn = HeapBuf(66)
    nn = HeapBuf(66)
    rp[1] = p * GEN ** 8
    fr[1] = s[GEN ** EX_FPR]
    fn[1] = s[GEN ** EX_KEY]
    nn[1] = 1
    if nr != 1:
        for ig in mul_range(1, nr):
            q = rp[ig]
            kg, ln, f, nq, nm, n0, n1 = ex_ref(src, q, nr / ig, al)
            rk[ig] = kg
            rl[ig] = ln
            fr[ig * GEN] = fr[ig] * (z + f)
            rp[ig * GEN] = nq
            if nm == 1:
                fn[ig * GEN] = fn[ig] * (z + ((n1 * al + n0) * al + nn[ig]) * al + 9)
                nn[ig * GEN] = nn[ig] * GEN
            else:
                fn[ig * GEN] = fn[ig]
                nn[ig * GEN] = nn[ig]
            if ig != 1:
                done = ex_order(src, rp[ig / GEN], rk[ig / GEN], src, q, kg, ln)
    qe = rp[nr]
    bd = ss_flush(s[GEN ** EX_BD], src, s[GEN ** EX_BF], qe)
    bb = ss_final(bd)
    mb = hint_witness("ex_mb")
    assert mb * mb == mb
    pr = StackBuf(2)
    if mb == 1:
        a0, a1 = ex_pin(src, kb, rp, rk, nr)
        pr[0] = a0
        pr[1] = a1
    else:
        b0, b1 = ex_pnot(src, kb, rp, rk, rl, nr)
        pr[0] = b0
        pr[1] = b1
    t[GEN ** EX_KEY] = fn[nr]
    t[GEN ** (EX_KEY + 1)] = s[GEN ** (EX_KEY + 1)]
    t[GEN ** (EX_KEY + 2)] = nn[nr]
    t[GEN ** (EX_KEY + 3)] = mb
    ex_ctl(t, qe, GEN ** XT_TC, 1)
    t[GEN ** EX_BF] = 1
    t[GEN ** EX_BD] = bd
    t[GEN ** EX_BB] = bb[0]
    t[GEN ** (EX_BB + 1)] = bb[1]
    t[GEN ** EX_FPR] = fr[nr]
    t[GEN ** EX_NR] = nr
    t[GEN ** EX_PREF] = pr[0]
    t[GEN ** (EX_PREF + 1)] = pr[1]
    kf = kb[GEN ** XK_FOLD]
    sb = t * GEN ** EX_SFB
    for i in unroll(0, SF_STW):
        if const(i == SF_P):
            sb[GEN ** i] = qe
        elif const(i == SF_AT):
            sb[GEN ** i] = GEN ** FT_HEAD
        elif const(i == SF_RUN):
            sb[GEN ** i] = 1
        elif const(i == SF_CF):
            sb[GEN ** i] = qe
        elif const(i == SF_CD):
            sb[GEN ** i] = kf * GEN ** FK_CORE0
        elif const(i == SF_E):
            sb[GEN ** i] = s[GEN ** EX_E]
        elif const(i == SF_E + 1):
            sb[GEN ** i] = s[GEN ** (EX_E + 1)]
        else:
            sb[GEN ** i] = 0
    ex_keep(s, t, EX_BF, EX_BD + 1, EX_BB, EX_BB + 2, EX_FPR, EX_FPR + 1, EX_NR, EX_PREF + 2, EX_SFB, EX_SFB + SF_STW, EX_KEY, EX_KEY + 4)
    return 1


def ex_sfe(src, kb, s, t, xs, xt):
    # One entry of T° (sofi_fold.py's sf_entry on the fold's cells s, t), its fold stated in EX_DO (xs, xt: the
    # exercise's cells) instead of asserted, as a DLV core's is (ex_dfold): while every entry before it folds, its own
    # path folds its pre leaf to the pre-root and by its path in the tree after the entries before it (hinted) its pre
    # leaf folds to the running root and its post leaf to the next; or its own path folds its pre leaf to another root
    # (Core's batch fold refuses the entries: CoreDoesNotFold) and nothing more is folded.
    p = s[1]
    assert s[GEN ** SF_AT] == GEN ** FT_ENTRY
    up = HeapBuf(512)
    nib = nib_table()
    bt = bit_table()
    node_m = HeapBuf(4)
    leaf_m = HeapBuf(4)
    for c in unroll(0, 4):
        node_m[GEN ** c] = NODE_M[c]
        leaf_m[GEN ** c] = LEAF_M[c]
    w = sf_at(src, p)
    cg = hint_witness("sf_class")
    assert log(cg) < 3
    assert w[0] == 1
    assert w[1] == GEN ** 78 * cg
    assert w[2] == 1
    assert w[3] == GEN
    e = HeapBuf(2)
    e[1] = s[GEN ** SF_E]
    e[GEN] = s[GEN ** (SF_E + 1)]
    k0, k1, a0, a1, b0, b1, pc = match(log(cg), range(0, 3), lambda c: sf_entry_at(src, kb, p, e, leaf_m, c))
    wc = sf_at(src, pc)
    assert wc[0] == 1
    assert wc[1] == 1
    assert wc[2] == GEN
    assert wc[3] == 1
    kp, kd = value_nibbles(k0, k1, nib)
    rb = es_key_bits(kd, bt)
    if s[GEN ** SF_HAS] == GEN:
        qp, qd = value_nibbles(s[GEN ** SF_PV], s[GEN ** (SF_PV + 1)], nib)
        rq = es_key_bits(qd, bt)
        es_order(rq, rb)
    if xs[GEN ** EX_DO] == 1:
        path = as_take(src, pc * GEN ** 4, GEN ** 512)
        r0, r1, x0, x1 = es_fold(rb, path, a0, a1, b0, b1, node_m)
        ok = hint_witness("ex_dok")
        assert ok * ok == ok
        if ok == 1:
            assert r0 == s[GEN ** SF_PRE]
            assert r1 == s[GEN ** (SF_PRE + 1)]
            hint_witness(up[0:512], "sf_upd")
            u0, u1, n0, n1 = es_fold(rb, up, a0, a1, b0, b1, node_m)
            assert u0 == s[GEN ** SF_RR]
            assert u1 == s[GEN ** (SF_RR + 1)]
            t[GEN ** SF_RR] = n0
            t[GEN ** (SF_RR + 1)] = n1
            xt[GEN ** EX_DO] = 1
        else:
            done = ex_dne(r0, r1, s[GEN ** SF_PRE], s[GEN ** (SF_PRE + 1)])
            t[GEN ** SF_RR] = s[GEN ** SF_RR]
            t[GEN ** (SF_RR + 1)] = s[GEN ** (SF_RR + 1)]
            xt[GEN ** EX_DO] = GEN
    else:
        t[GEN ** SF_RR] = s[GEN ** SF_RR]
        t[GEN ** (SF_RR + 1)] = s[GEN ** (SF_RR + 1)]
        xt[GEN ** EX_DO] = GEN
    run = s[GEN ** SF_RUN] / GEN
    if run == 1:
        t[GEN ** SF_AT] = GEN ** FT_DONE
    else:
        t[GEN ** SF_AT] = GEN ** FT_ENTRY
    t[1] = pc * GEN ** 8196
    t[GEN ** SF_RUN] = run
    t[GEN ** SF_PV] = k0
    t[GEN ** (SF_PV + 1)] = k1
    t[GEN ** SF_HAS] = GEN
    sf_keep(s, t, SF_PV, SF_RR + 2, 0, 0)
    return 1


def ex_sfh(src, kb, s, t, xt):
    # T°'s head (sf_head); every entry folds so far.
    done = sf_head(src, kb, s, t)
    xt[GEN ** EX_DO] = 1
    return 1


def ex_tc(src, kb, s, t):
    # One step of the trader fold over T° (sofi_fold.py's head, or ex_sfe, on the fold's own cells): c_T°'s stream, the
    # entries' order, each path at the pre-root or the first that is not (EX_DO), the running root. The exercise's
    # position follows the fold's.
    p = s[1]
    assert s[GEN ** EX_AT] == GEN ** XT_TC
    sb = s * GEN ** EX_SFB
    tb = t * GEN ** EX_SFB
    assert sb[1] == p
    kf = kb[GEN ** XK_FOLD]
    sa = sb[GEN ** SF_AT]
    assert log(sa) < 2
    done = match(log(sa), range(0, 1), lambda k: ex_sfh(src, kf, sb, tb, t), range(1, 2), lambda k: ex_sfe(src, kf, sb, tb, s, t))
    # A mutation's or a read's (kind, key, pre, post), a read's value both, an item of the trader balances (piece 7);
    # its class is the one the fold's entry checked. Each entry's element a factor of FP_op: tag 7 of piece 4's
    # Op::elements, (7, g^k, g^kind, four values: a mutation's key, pre, post, zero; a read's key, value, zero, zero; a
    # relationship's G, DevID, vault, base), k its index (g^|entries| / those left). T°'s head gives g^|entries|.
    hb = HeapBuf(9)
    c7 = HeapBuf(11)
    rl = StackBuf(1)
    if sa == GEN ** FT_ENTRY:
        w = ex_at(src, p)
        cg = w[1] / GEN ** 78
        v = as_take(src, p * GEN ** 4, GEN ** 8)
        c7[1] = 7
        c7[GEN] = s[GEN ** (EX_KEY + 1)] / sb[GEN ** SF_RUN]
        c7[GEN ** 2] = cg
        hb[1] = 0
        hb[GEN ** 8] = 0
        if cg == 1:
            hb[GEN] = 0
            for i in unroll(0, 6):
                hb[GEN ** (2 + i)] = v[GEN ** i]
                c7[GEN ** (3 + i)] = v[GEN ** i]
            c7[GEN ** 9] = 0
            c7[GEN ** 10] = 0
            rl[0] = ss_run(s[GEN ** EX_RL], hb, GEN ** 16, GEN ** 112)
        elif cg == GEN:
            hb[GEN] = 1
            for i in unroll(0, 4):
                hb[GEN ** (2 + i)] = v[GEN ** i]
                c7[GEN ** (3 + i)] = v[GEN ** i]
            hb[GEN ** 6] = v[GEN ** 2]
            hb[GEN ** 7] = v[GEN ** 3]
            for i in unroll(0, 4):
                c7[GEN ** (7 + i)] = 0
            rl[0] = ss_run(s[GEN ** EX_RL], hb, GEN ** 16, GEN ** 112)
        else:
            for i in unroll(0, 8):
                c7[GEN ** (3 + i)] = v[GEN ** i]
            rl[0] = s[GEN ** EX_RL]
        t[GEN ** EX_KEY] = s[GEN ** EX_KEY] * (s[GEN ** EX_Z] + ex_hz(s[GEN ** EX_AL], c7, 11))
        t[GEN ** (EX_KEY + 1)] = s[GEN ** (EX_KEY + 1)]
    else:
        rl[0] = s[GEN ** EX_RL]
        t[GEN ** EX_KEY] = s[GEN ** EX_KEY]
        t[GEN ** (EX_KEY + 1)] = tb[GEN ** SF_RUN]
    t[GEN ** EX_RL] = rl[0]
    np = tb[1]
    if tb[GEN ** SF_AT] == GEN ** FT_DONE:
        ex_ctl(t, np, GEN ** XT_VN, s[GEN ** EX_RUN])
    else:
        ex_ctl(t, np, GEN ** XT_TC, s[GEN ** EX_RUN])
    ex_keep(s, t, EX_SFB, EX_SFB + SF_STW, EX_RL, EX_RL + 1, EX_KEY, EX_KEY + 2, EX_DO, EX_DO + 1, 0, 0, 0, 0)
    return 1


def ex_vn(src, kb, s, t):
    # T° ends where its fold did: c_T°. The DLV cores' count, one a leg (Core's leg_count); Gamma takes it.
    p = s[1]
    assert s[GEN ** EX_AT] == GEN ** XT_VN
    sb = s * GEN ** EX_SFB
    tb = t * GEN ** EX_SFB
    assert sb[1] == p
    assert sb[GEN ** SF_AT] == GEN ** FT_DONE
    cd = ss_flush(sb[GEN ** SF_CD], src, sb[GEN ** SF_CF], p)
    ct = ss_final(cd)
    w = ex_at(src, p)
    n = sc_count(w, 0, SC_MAXN)
    assert n == s[GEN ** EX_NH]
    gm = ss_run(s[GEN ** EX_GM], src, p, GEN ** 4)
    # The trader balances end with T°: their digest in the fold's position and arm cells, dead from here on (the fold
    # is done); the records' digests' stream, which carried them, empty again (no record is read before this).
    bd = ss_final(s[GEN ** EX_RL])
    t[GEN ** EX_RL] = kb * GEN ** XK_E0
    # T°'s head element, a factor of FP_op: tag 6 of piece 4's Op::elements, (6, G, DevID, position, pre-root, c_T°,
    # folds (EX_DO: 1 when every entry folds, then the fold; else 0 and zero, the realize root stated zero too),
    # g^|entries|, g^|cores|, g^|named pre-balances|). FP_op and the
    # membership bit move to the fold's entries-left and has-previous cells (dead from here on): the F key's cells
    # carry each DLV core's work.
    c6 = HeapBuf(16)
    c6[1] = 6
    for i in unroll(0, 7):
        c6[GEN ** (1 + i)] = sb[GEN ** (SF_G + i)]
    c6[GEN ** 8] = ct[0]
    c6[GEN ** 9] = ct[1]
    rr = StackBuf(2)
    if s[GEN ** EX_DO] == 1:
        c6[GEN ** 10] = 1
        rr[0] = sb[GEN ** SF_RR]
        rr[1] = sb[GEN ** (SF_RR + 1)]
    else:
        assert s[GEN ** EX_DO] == GEN
        c6[GEN ** 10] = 0
        rr[0] = 0
        rr[1] = 0
    c6[GEN ** 11] = rr[0]
    c6[GEN ** 12] = rr[1]
    c6[GEN ** 13] = s[GEN ** (EX_KEY + 1)]
    c6[GEN ** 14] = n
    c6[GEN ** 15] = s[GEN ** (EX_KEY + 2)]
    fo = s[GEN ** EX_KEY] * (s[GEN ** EX_Z] + ex_hz(s[GEN ** EX_AL], c6, 16))
    ex_ctl(t, p * GEN ** 4, GEN ** XT_VC, n)
    t[GEN ** EX_GM] = gm
    t[GEN ** EX_CT] = ct[0]
    t[GEN ** (EX_CT + 1)] = ct[1]
    t[GEN ** EX_VPH] = 1
    t[GEN ** EX_VPV] = 0
    t[GEN ** (EX_VPV + 1)] = 0
    for i in unroll(0, SF_STW):
        if const(i == SF_CF):
            tb[GEN ** i] = 1
        elif const(i == SF_CD):
            tb[GEN ** i] = cd
        elif const(i == SF_P):
            tb[GEN ** i] = bd[0]
        elif const(i == SF_AT):
            tb[GEN ** i] = bd[1]
        elif const(i == SF_RUN):
            tb[GEN ** i] = fo
        elif const(i == SF_HAS):
            tb[GEN ** i] = s[GEN ** (EX_KEY + 3)]
        elif const(i == SF_RR):
            tb[GEN ** i] = rr[0]
        elif const(i == SF_RR + 1):
            tb[GEN ** i] = rr[1]
        else:
            tb[GEN ** i] = sb[GEN ** i]
    ex_keep(s, t, EX_GM, EX_GM + 1, EX_CT, EX_CT + 2, EX_VPH, EX_VPV + 2, EX_SFB, EX_SFB + SF_STW, EX_RL, EX_RL + 1, 0, 0)
    return 1


def ex_vc(src, kb, s, t):
    # A DLV core's head (0x0052): its vault id above the previous core's; its entries' count (one at least, at most
    # MAX_CORE_ENTRIES); c_V's stream begins. Its leg: a one-leg operation's (the settlement's own), or, on a route,
    # this vault's hop (its index and fields the prover's), its element a factor of the cores' hop fingerprint, which
    # the hops' must equal (ex_pee). The core's product (piece 5's FP_op of its vault side) begins with its hop's
    # element (a one-hop swap's the hops' fingerprint, its one factor; a close's or a release's none: one); its
    # element (tag 8 of piece 4's Op::elements) without c_V; g^|entries|.
    rr = HeapBuf(11)
    c4 = HeapBuf(14)
    p = s[1]
    assert s[GEN ** EX_AT] == GEN ** XT_VC
    w = ex_at(src, p)
    sc_cls(w, 0, 0, 82)
    v = as_take(src, p * GEN ** 4, GEN ** 2)
    if s[GEN ** EX_VPH] == GEN:
        done = sc_lt(s[GEN ** EX_VPV], s[GEN ** (EX_VPV + 1)], v[1], v[GEN])
    w2 = ex_at(src, p * GEN ** 164)
    ne = sc_count(w2, 0, SF_MAXN)
    lg = HeapBuf(6)
    pj = StackBuf(1)
    al = s[GEN ** EX_AL]
    if s[GEN ** EX_NH] == GEN:
        for i in unroll(0, 6):
            lg[GEN ** i] = s[GEN ** (EX_LEG + i)]
        t[GEN ** EX_FPC] = s[GEN ** EX_FPC]
        pj[0] = s[GEN ** EX_FPH]
    else:
        hint_witness(rr[0:11], "ex_rr")
        lg[1] = v[1]
        lg[GEN] = v[GEN]
        for i in unroll(0, 4):
            lg[GEN ** (2 + i)] = rr[GEN ** (1 + i)]
        c4[1] = 4
        c4[GEN] = rr[1]
        c4[GEN ** 2] = v[1]
        c4[GEN ** 3] = v[GEN]
        for i in unroll(0, 10):
            c4[GEN ** (4 + i)] = rr[GEN ** (1 + i)]
        f = s[GEN ** EX_Z] + ex_hz(al, c4, 14)
        t[GEN ** EX_FPC] = s[GEN ** EX_FPC] * f
        pj[0] = f
    for i in unroll(0, 6):
        t[GEN ** (EX_LEG + i)] = lg[GEN ** i]
    # The fold's start: the pre-root, the trader and the base as elements, nothing failed yet.
    pr = as_take(src, p * GEN ** 36, GEN ** 2)
    gd = as_take(src, p * GEN ** 68, GEN ** 4)
    bs = as_take(src, p * GEN ** 132, GEN ** 2)
    c8 = HeapBuf(12)
    c8[1] = 8
    c8[GEN] = s[GEN ** EX_NH] / s[GEN ** EX_RUN]
    c8[GEN ** 2] = v[1]
    c8[GEN ** 3] = v[GEN]
    c8[GEN ** 4] = pr[1]
    c8[GEN ** 5] = pr[GEN]
    for i in unroll(0, 4):
        c8[GEN ** (6 + i)] = gd[GEN ** i]
    c8[GEN ** 10] = bs[1]
    c8[GEN ** 11] = bs[GEN]
    t[GEN ** EX_KEY] = ne
    t[GEN ** (EX_KEY + 1)] = ex_hz(al, c8, 12)
    t[GEN ** (EX_KEY + 2)] = pj[0]
    t[GEN ** EX_DP] = pr[1]
    t[GEN ** (EX_DP + 1)] = pr[GEN]
    t[GEN ** EX_DI] = ((gd[GEN ** 3] * al + gd[GEN ** 2]) * al + gd[GEN]) * al + gd[1]
    t[GEN ** EX_DB] = bs[GEN] * al + bs[1]
    t[GEN ** EX_DR] = pr[1]
    t[GEN ** (EX_DR + 1)] = pr[GEN]
    t[GEN ** EX_DV] = 1
    t[GEN ** EX_DO] = 1
    ex_ctl(t, p * GEN ** 168, GEN ** XT_VE, s[GEN ** EX_RUN])
    t[GEN ** EX_VF] = p
    t[GEN ** EX_VD] = kb * GEN ** XK_V0
    t[GEN ** EX_VPH] = GEN
    t[GEN ** EX_VPV] = v[1]
    t[GEN ** (EX_VPV + 1)] = v[GEN]
    t[GEN ** EX_KP] = 0
    t[GEN ** (EX_KP + 1)] = 0
    t[GEN ** EX_KH] = 1
    t[GEN ** EX_VRUN] = ne
    ex_keep(s, t, EX_VF, EX_VD + 1, EX_LEG, EX_LEG + 6, EX_VPH, EX_VRUN + 1, EX_FPC, EX_FPC + 1, EX_DP, EX_DO + 1, EX_KEY, EX_KEY + 3)
    return 1


def ex_vkey(src, kf, p, c: Const):
    # An entry of class 0x004e + c at p: its key (a relationship's H(rel-key/v1 || G' || DevID' || vault)), where its
    # path's count is.
    o = StackBuf(3)
    if const(c == 2):
        k0 = ss_run(kf * GEN ** FK_RKEY0, src, p * GEN ** 4, GEN ** 96)
        kk = ss_final(k0)
        o[0] = kk[0]
        o[1] = kk[1]
        o[2] = p * GEN ** 132
    else:
        key = as_take(src, p * GEN ** 4, GEN ** 2)
        o[0] = key[1]
        o[1] = key[GEN]
        if const(c == 0):
            o[2] = p * GEN ** 100
        else:
            o[2] = p * GEN ** 68
    return o[0], o[1], o[2]


def ex_dleaf(src, kb, s, p, k0, k1, leaf_m, c: Const):
    # A DLV core's entry of class 0x004e + c at p, keyed k (dlv_fold_entries): its pre leaf as Core folds it, its post
    # leaf, the pre leaf the other reading of a relationship's would give (the entry's own pre leaf otherwise), and the
    # relationship checks' state after it. A mutation's and a read's leaves are stated (sf_leaf). A relationship's: its
    # genesis and device the core's trader's (else RelationshipIdentityMismatch), its base the core's (else
    # RelationshipBaseMismatch), each compared as an element; its pre leaf the vault leaf the core's own path proves
    # (vault_leaves_from_core: absent when the absent leaf folds to the pre-root by the entry's path, else the leaf of
    # the core's trader at the base; the prover says which, the fold checks it), its post leaf the trader's leaf at
    # H(rel-leaf/v1 || base || E) (P's E), each value H(vault-leaf-state/v1 || 0 || 00 4c 00 01 || G || DevID || leaf).
    o = StackBuf(7)
    key = HeapBuf(2)
    key[1] = k0
    key[GEN] = k1
    if const(c == 0):
        pre = as_take(src, p * GEN ** 36, GEN ** 2)
        post = as_take(src, p * GEN ** 68, GEN ** 2)
        a0, a1 = sf_leaf(key, pre, leaf_m)
        b0, b1 = sf_leaf(key, post, leaf_m)
        o[0] = a0
        o[1] = a1
        o[2] = b0
        o[3] = b1
        o[4] = a0
        o[5] = a1
        o[6] = s[GEN ** EX_DV]
    if const(c == 1):
        val = as_take(src, p * GEN ** 36, GEN ** 2)
        a0, a1 = sf_leaf(key, val, leaf_m)
        o[0] = a0
        o[1] = a1
        o[2] = a0
        o[3] = a1
        o[4] = a0
        o[5] = a1
        o[6] = s[GEN ** EX_DV]
    if const(c == 2):
        al = s[GEN ** EX_AL]
        gd = as_take(src, p * GEN ** 4, GEN ** 4)
        bs = as_take(src, p * GEN ** 100, GEN ** 2)
        fi = ((gd[GEN ** 3] * al + gd[GEN ** 2]) * al + gd[GEN]) * al + gd[1]
        fb = bs[GEN] * al + bs[1]
        im = hint_witness("ex_dim")
        bm = hint_witness("ex_dbm")
        assert im * im == im
        assert bm * bm == bm
        if im == 1:
            assert fi + s[GEN ** EX_DI] != 0
        else:
            assert fi == s[GEN ** EX_DI]
        if bm == 1:
            assert fb + s[GEN ** EX_DB] != 0
        else:
            assert fb == s[GEN ** EX_DB]
        rv0 = s[GEN ** EX_DV]
        rv = StackBuf(1)
        if (rv0 + 1) * (rv0 + GEN) == 0:
            if im == 1:
                rv[0] = GEN ** 2 * rv0 * rv0
            elif bm == 1:
                rv[0] = GEN ** 3 * rv0 * rv0
            else:
                rv[0] = GEN
        else:
            rv[0] = rv0
        kf = kb[GEN ** XK_FOLD]
        v0 = ss_run(kb * GEN ** XK_VL0, src, p * GEN ** 4, GEN ** 64)
        v1 = ss_run(v0, src, p * GEN ** 100, GEN ** 32)
        vp = ss_final(v1)
        mb = HeapBuf(6)
        mb[1] = 0
        mb[GEN] = bs[1]
        mb[GEN ** 2] = bs[GEN]
        mb[GEN ** 3] = s[GEN ** EX_E]
        mb[GEN ** 4] = s[GEN ** (EX_E + 1)]
        mb[GEN ** 5] = 0
        n0 = ss_run(kf * GEN ** FK_RNX0, mb, GEN ** 16, GEN ** 64)
        nx = ss_final(n0)
        pb = HeapBuf(4)
        pb[1] = 0
        pb[GEN] = nx[0]
        pb[GEN ** 2] = nx[1]
        pb[GEN ** 3] = 0
        q1 = ss_run(v0, pb, GEN ** 16, GEN ** 32)
        vq = ss_final(q1)
        lp = tree_node(0, k0, k1, vp[0], vp[1], leaf_m)
        lq = tree_node(0, k0, k1, vq[0], vq[1], leaf_m)
        za = hint_witness("ex_dza")
        assert za * za == za
        if za == 1:
            o[0] = 0
            o[1] = 0
            o[4] = lp[0]
            o[5] = lp[1]
        else:
            o[0] = lp[0]
            o[1] = lp[1]
            o[4] = 0
            o[5] = 0
        o[2] = lq[0]
        o[3] = lq[1]
        o[6] = rv[0]
    return o[0], o[1], o[2], o[3], o[4], o[5], o[6]


def ex_dne(r0, r1, d0, d1):
    # (r0, r1) is not (d0, d1): the prover names the cell that differs.
    sel = hint_witness("ex_dsl")
    assert sel * sel == sel
    x = (r0 + d0) + sel * ((r0 + d0) + (r1 + d1))
    assert x != 0
    return 1


def ex_dfold(src, kb, s, t, k0, k1, pc, cg, a0, a1, b0, b1, o0, o1):
    # The entry's fold (fold_core, Core's batch fold against the core's pre-root): with every entry before it folding,
    # its own path folds its pre leaf to the pre-root, and by its path in the tree after the entries before it (hinted)
    # its pre leaf folds to the running root and its post leaf to the next (as the trader fold); or it does not fold,
    # its own path folding its pre leaf, and a relationship's other reading's, to another root, and the core does not
    # fold. After an entry that does not fold, nothing more is folded.
    node_m = HeapBuf(4)
    up = HeapBuf(512)
    for c in unroll(0, 4):
        node_m[GEN ** c] = NODE_M[c]
    if s[GEN ** EX_DO] == 1:
        nib = nib_table()
        bt = bit_table()
        path = as_take(src, pc * GEN ** 4, GEN ** 512)
        kp, kd = value_nibbles(k0, k1, nib)
        rb = es_key_bits(kd, bt)
        r0, r1, x0, x1 = es_fold(rb, path, a0, a1, b0, b1, node_m)
        ok = hint_witness("ex_dok")
        assert ok * ok == ok
        if ok == 1:
            assert r0 == s[GEN ** EX_DP]
            assert r1 == s[GEN ** (EX_DP + 1)]
            hint_witness(up[0:512], "ex_dup")
            u0, u1, n0, n1 = es_fold(rb, up, a0, a1, b0, b1, node_m)
            assert u0 == s[GEN ** EX_DR]
            assert u1 == s[GEN ** (EX_DR + 1)]
            t[GEN ** EX_DR] = n0
            t[GEN ** (EX_DR + 1)] = n1
            t[GEN ** EX_DO] = 1
        else:
            done = ex_dne(r0, r1, s[GEN ** EX_DP], s[GEN ** (EX_DP + 1)])
            if cg == GEN ** 2:
                q0, q1, y0, y1 = es_fold(rb, path, o0, o1, o0, o1, node_m)
                done2 = ex_dne(q0, q1, s[GEN ** EX_DP], s[GEN ** (EX_DP + 1)])
            t[GEN ** EX_DR] = s[GEN ** EX_DR]
            t[GEN ** (EX_DR + 1)] = s[GEN ** (EX_DR + 1)]
            t[GEN ** EX_DO] = GEN
    else:
        t[GEN ** EX_DR] = s[GEN ** EX_DR]
        t[GEN ** (EX_DR + 1)] = s[GEN ** (EX_DR + 1)]
        t[GEN ** EX_DO] = GEN
    return 1


def ex_pee(kb, s, x, cv0, cv1, gm):
    # P(E) ends where its length said; E recomputed (RecomputeE: the single-vault form for one leg, the route form
    # for two or more, over b, c_T°, X_route and the legs) is P's. On a route the cores' hops are the hops.
    assert x == s[GEN ** EX_PRE1]
    eb = HeapBuf(16)
    eb[1] = 0
    if s[GEN ** EX_NH] == GEN:
        for i in unroll(0, 6):
            eb[GEN ** (1 + i)] = s[GEN ** (EX_LEG + i)]
        eb[GEN ** 7] = s[GEN ** EX_CT]
        eb[GEN ** 8] = s[GEN ** (EX_CT + 1)]
        eb[GEN ** 9] = cv0
        eb[GEN ** 10] = cv1
        eb[GEN ** 11] = s[GEN ** EX_BB]
        eb[GEN ** 12] = s[GEN ** (EX_BB + 1)]
        eb[GEN ** 13] = s[GEN ** EX_XR]
        eb[GEN ** 14] = s[GEN ** (EX_XR + 1)]
        eb[GEN ** 15] = 0
        e1 = ss_run(kb * GEN ** XK_E1, eb, GEN ** 16, GEN ** 224)
        ea = ss_final(e1)
        assert ea[0] == s[GEN ** EX_E]
        assert ea[1] == s[GEN ** (EX_E + 1)]
    else:
        assert s[GEN ** EX_FPH] == s[GEN ** EX_FPC]
        hg = ss_final(gm)
        eb[GEN] = s[GEN ** EX_CT]
        eb[GEN ** 2] = s[GEN ** (EX_CT + 1)]
        eb[GEN ** 3] = s[GEN ** EX_BB]
        eb[GEN ** 4] = s[GEN ** (EX_BB + 1)]
        eb[GEN ** 5] = s[GEN ** EX_XR]
        eb[GEN ** 6] = s[GEN ** (EX_XR + 1)]
        eb[GEN ** 7] = hg[0]
        eb[GEN ** 8] = hg[1]
        eb[GEN ** 9] = 0
        e2 = ss_run(kb * GEN ** XK_E2, eb, GEN ** 16, GEN ** 128)
        eb2 = ss_final(e2)
        assert eb2[0] == s[GEN ** EX_E]
        assert eb2[1] == s[GEN ** (EX_E + 1)]
    return 1


def ex_ve(src, kb, s, t):
    # One entry of a DLV core: its class (0x004e, 0x004f, 0x0050), its key above the previous entry's, its leaves and
    # its path of 256 siblings folded (ex_dleaf, ex_dfold). After the core's last: its fold an item of the DLV folds: c_V; the leg (vault id, parent root, setup ref) an item of the
    # canonical legs, c_V one of the canonical shadows, the two one of Gamma's. After the last core, P(E)'s end.
    la = HeapBuf(2)
    lb = HeapBuf(2)
    lc = HeapBuf(2)
    cb = HeapBuf(4)
    db = HeapBuf(10)
    leaf_m = HeapBuf(4)
    c10 = HeapBuf(12)
    pb = HeapBuf(4)
    p = s[1]
    run = s[GEN ** EX_RUN]
    vr = s[GEN ** EX_VRUN]
    assert s[GEN ** EX_AT] == GEN ** XT_VE
    kf = kb[GEN ** XK_FOLD]
    w = ex_at(src, p)
    cg = hint_witness("ex_ec")
    assert log(cg) < 3
    assert w[0] == 1
    assert w[1] == GEN ** 78 * cg
    assert w[2] == 1
    assert w[3] == GEN
    k0, k1, pc = match(log(cg), range(0, 3), lambda c: ex_vkey(src, kf, p, c))
    if s[GEN ** EX_KH] == GEN:
        done = sc_lt(s[GEN ** EX_KP], s[GEN ** (EX_KP + 1)], k0, k1)
    wc = ex_at(src, pc)
    assert wc[0] == 1
    assert wc[1] == 1
    assert wc[2] == GEN
    assert wc[3] == 1
    for c in unroll(0, 4):
        leaf_m[GEN ** c] = LEAF_M[c]
    a0, a1, b0, b1, o0, o1, rv = match(log(cg), range(0, 3), lambda c: ex_dleaf(src, kb, s, p, k0, k1, leaf_m, c))
    done3 = ex_dfold(src, kb, s, t, k0, k1, pc, cg, a0, a1, b0, b1, o0, o1)
    t[GEN ** EX_DV] = rv
    np = pc * GEN ** 8196
    v2 = vr / GEN
    # The entry's element (piece 5's tag 10: 10, g^j, g^k, g^kind, four values as T°'s entries), a factor of the core's
    # product; j the core's index (g^|cores| / those left), k the entry's (g^|entries| / those left).
    al = s[GEN ** EX_AL]
    z = s[GEN ** EX_Z]
    gj = s[GEN ** EX_NH] / run
    ev = as_take(src, p * GEN ** 4, GEN ** 8)
    c10[1] = 10
    c10[GEN] = gj
    c10[GEN ** 2] = s[GEN ** EX_KEY] / vr
    c10[GEN ** 3] = cg
    if cg == 1:
        for i in unroll(0, 6):
            c10[GEN ** (4 + i)] = ev[GEN ** i]
        c10[GEN ** 10] = 0
        c10[GEN ** 11] = 0
    elif cg == GEN:
        for i in unroll(0, 4):
            c10[GEN ** (4 + i)] = ev[GEN ** i]
        for i in unroll(0, 4):
            c10[GEN ** (8 + i)] = 0
    else:
        for i in unroll(0, 8):
            c10[GEN ** (4 + i)] = ev[GEN ** i]
    pj = s[GEN ** (EX_KEY + 2)] * (z + ex_hz(al, c10, 12))
    sb = s * GEN ** EX_SFB
    tb = t * GEN ** EX_SFB
    t[GEN ** EX_KEY] = s[GEN ** EX_KEY]
    t[GEN ** (EX_KEY + 1)] = s[GEN ** (EX_KEY + 1)]
    tb[GEN ** SF_CF] = sb[GEN ** SF_CF]
    tb[GEN ** SF_CD] = sb[GEN ** SF_CD]
    t[GEN ** EX_KP] = k0
    t[GEN ** (EX_KP + 1)] = k1
    t[GEN ** EX_KH] = GEN
    t[GEN ** EX_VRUN] = v2
    if v2 == 1:
        vd = ss_flush(s[GEN ** EX_VD], src, s[GEN ** EX_VF], np)
        cv = ss_final(vd)
        la[1] = s[GEN ** EX_LEG]
        la[GEN] = s[GEN ** (EX_LEG + 1)]
        lb[1] = s[GEN ** (EX_LEG + 2)]
        lb[GEN] = s[GEN ** (EX_LEG + 3)]
        lc[1] = s[GEN ** (EX_LEG + 4)]
        lc[GEN] = s[GEN ** (EX_LEG + 5)]
        cb[1] = 0
        cb[GEN] = cv[0]
        cb[GEN ** 2] = cv[1]
        cb[GEN ** 3] = 0
        lcs = ex_items(s[GEN ** EX_LC], la, lb, lc)
        scs = ss_run(s[GEN ** EX_SC], cb, GEN ** 16, GEN ** 32)
        g1 = ex_items(s[GEN ** EX_GM], la, lb, lc)
        gm = ss_run(g1, cb, GEN ** 16, GEN ** 32)
        # The core's fold, an item of the DLV folds: its vault id, its pre-root, the root after its entries (zero when
        # they do not fold), the relationship checks' state, the fold's.
        db[1] = 0
        db[GEN] = s[GEN ** EX_VPV]
        db[GEN ** 2] = s[GEN ** (EX_VPV + 1)]
        db[GEN ** 3] = s[GEN ** EX_DP]
        db[GEN ** 4] = s[GEN ** (EX_DP + 1)]
        if t[GEN ** EX_DO] == 1:
            db[GEN ** 5] = t[GEN ** EX_DR]
            db[GEN ** 6] = t[GEN ** (EX_DR + 1)]
        else:
            db[GEN ** 5] = 0
            db[GEN ** 6] = 0
        db[GEN ** 7] = rv
        db[GEN ** 8] = t[GEN ** EX_DO]
        db[GEN ** 9] = 0
        t[GEN ** EX_DS] = ss_run(s[GEN ** EX_DS], db, GEN ** 16, GEN ** 128)
        # The core's element completed with c_V (tag 8: al^12 c_V's cells), a factor of FP_op and of the core's
        # product; [g^j, the product] an item of the cores' products, in the records' digests' stream (empty from T°'s
        # end to the first record). After the last core their digest moves to the fold's previous-key cells.
        a2 = al * al
        a4 = a2 * a2
        e8 = s[GEN ** (EX_KEY + 1)] + a4 * a4 * a4 * (cv[0] + al * cv[1])
        pf = pj * (z + e8)
        tb[GEN ** SF_RUN] = sb[GEN ** SF_RUN] * (z + e8)
        t[GEN ** (EX_KEY + 2)] = pf
        pb[1] = 0
        pb[GEN] = gj
        pb[GEN ** 2] = pf
        pb[GEN ** 3] = 0
        pl = ss_run(s[GEN ** EX_RL], pb, GEN ** 16, GEN ** 32)
        r2 = run / GEN
        if r2 == 1:
            done = ex_pee(kb, s, np, cv[0], cv[1], gm)
            ex_ctl(t, np, GEN ** XT_WHEAD, 1)
            pd = ss_final(pl)
            tb[GEN ** SF_PV] = pd[0]
            tb[GEN ** (SF_PV + 1)] = pd[1]
            t[GEN ** EX_RL] = kb * GEN ** XK_E0
        else:
            ex_ctl(t, np, GEN ** XT_VC, r2)
            tb[GEN ** SF_PV] = sb[GEN ** SF_PV]
            tb[GEN ** (SF_PV + 1)] = sb[GEN ** (SF_PV + 1)]
            t[GEN ** EX_RL] = pl
        t[GEN ** EX_VF] = 1
        t[GEN ** EX_VD] = vd
        t[GEN ** EX_CV] = cv[0]
        t[GEN ** (EX_CV + 1)] = cv[1]
        t[GEN ** EX_LC] = lcs
        t[GEN ** EX_SC] = scs
        t[GEN ** EX_GM] = gm
    else:
        ex_ctl(t, np, GEN ** XT_VE, run)
        t[GEN ** EX_VF] = s[GEN ** EX_VF]
        t[GEN ** EX_VD] = s[GEN ** EX_VD]
        t[GEN ** EX_CV] = s[GEN ** EX_CV]
        t[GEN ** (EX_CV + 1)] = s[GEN ** (EX_CV + 1)]
        t[GEN ** EX_LC] = s[GEN ** EX_LC]
        t[GEN ** EX_SC] = s[GEN ** EX_SC]
        t[GEN ** EX_GM] = s[GEN ** EX_GM]
        t[GEN ** EX_DS] = s[GEN ** EX_DS]
        t[GEN ** (EX_KEY + 2)] = pj
        tb[GEN ** SF_RUN] = sb[GEN ** SF_RUN]
        tb[GEN ** SF_PV] = sb[GEN ** SF_PV]
        tb[GEN ** (SF_PV + 1)] = sb[GEN ** (SF_PV + 1)]
        t[GEN ** EX_RL] = s[GEN ** EX_RL]
    ex_keep9(s, t, EX_VF, EX_VD + 1, EX_GM, EX_SC + 1, EX_KP, EX_VRUN + 1, EX_CV, EX_CV + 2, EX_DR, EX_DS + 1, EX_RL, EX_RL + 1, EX_KEY, EX_KEY + 3, EX_SFB + SF_RUN, EX_SFB + SF_PV + 2, 0, 0)
    return 1


def ex_cloe(src, kb, s, t):
    # A closure object ends where its length said: its stream's digest is a single-root claim's envelope digest
    # (its claim_ref), or a content address's inner digest, its address H(storage-object || namespace || inner).
    # Its element (its position tag, its kind, the address) is a factor of the objects' fingerprint, which the
    # references' must equal: object j is the object reference j names.
    ib = HeapBuf(4)
    qb = HeapBuf(7)
    cb = HeapBuf(11)
    p = s[1]
    run = s[GEN ** EX_RUN]
    assert s[GEN ** EX_AT] == GEN ** XT_CLOE
    od = ss_flush(s[GEN ** EX_OD], src, s[GEN ** EX_OF], p)
    d = ss_final(od)
    ok = s[GEN ** EX_OK]
    oc = s[GEN ** EX_OCL]
    al = s[GEN ** EX_AL]
    fo = StackBuf(1)
    cq = StackBuf(1)
    if ok == 1:
        ib[1] = 0
        ib[GEN] = d[0]
        ib[GEN ** 2] = d[1]
        ib[GEN ** 3] = 0
        a0 = ss_run(kb * GEN ** XK_CA0 * oc ** 48, ib, GEN ** 16, GEN ** 32)
        a = ss_final(a0)
        fo[0] = ex_phi9(al, run, ok, oc, a[0], a[1], 0, 0, 0, 0)
        cq[0] = s[GEN ** EX_CQ]
    elif ok == GEN:
        fo[0] = ex_phi9(al, run, ok, d[0], d[1], 0, 0, 0, 0, 0)
        cq[0] = s[GEN ** EX_CQ]
    else:
        # A conditional claim: its cell-entry id, and the fields its reference names (G, DevID, position, fulfillment
        # id, the prover's, the fingerprint checks them), an item of the conditional claims' stream. The claim's own
        # reading (F_claim, mark 16), which verifies its signature, states the same id and fields: the carry names it.
        hint_witness(qb[0:7], "ex_cq")
        fo[0] = ex_phi9(al, run, ok, qb[1], qb[GEN], qb[GEN ** 2], qb[GEN ** 3], qb[GEN ** 4], qb[GEN ** 5], qb[GEN ** 6])
        cb[1] = 0
        cb[GEN] = d[0]
        cb[GEN ** 2] = d[1]
        for i in unroll(0, 7):
            cb[GEN ** (3 + i)] = qb[GEN ** i]
        cb[GEN ** 10] = 0
        cq[0] = ss_run(s[GEN ** EX_CQ], cb, GEN ** 16, GEN ** 144)
    r2 = run / GEN
    if r2 == 1:
        ex_ctl(t, p, GEN ** XT_RHEAD, 1)
    else:
        ex_ctl(t, p, GEN ** XT_CLO, r2)
    t[GEN ** EX_OF] = 1
    t[GEN ** EX_OD] = od
    t[GEN ** EX_FPO] = s[GEN ** EX_FPO] * (s[GEN ** EX_Z] + fo[0])
    t[GEN ** EX_CQ] = cq[0]
    ex_keep(s, t, EX_OF, EX_OD + 1, EX_FPO, EX_FPO + 1, EX_CQ, EX_CQ + 1, 0, 0, 0, 0, 0, 0)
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
    ex_keep(s, t, EX_NW, EX_NW + 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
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
    wi = ss_run(kb * GEN ** XK_W0, src, p * GEN ** 4, GEN ** 164)
    wd = ss_final(wi)
    t[GEN ** EX_FPW] = s[GEN ** EX_FPW] * (s[GEN ** EX_Z] + wd[0] + s[GEN ** EX_AL] * wd[1])
    np = p * GEN ** 168
    r2 = run / GEN
    if r2 == 1:
        ex_ctl(t, np, GEN ** XT_CHEAD, 1)
    else:
        ex_ctl(t, np, GEN ** XT_WIT, r2)
    t[GEN ** EX_LW] = lw
    t[GEN ** EX_SH] = sh
    ex_keep(s, t, EX_LW, EX_SH + 1, EX_FPW, EX_FPW + 1, 0, 0, 0, 0, 0, 0, 0, 0)
    return 1


def ex_chead(src, kb, s, t):
    # The closure objects' count, at most MAX_CLOSURE_REFS.
    p = s[1]
    assert s[GEN ** EX_AT] == GEN ** XT_CHEAD
    w = ex_at(src, p)
    m = sc_u32(w, 0)
    assert m == s[GEN ** EX_NR]
    np = p * GEN ** 4
    if m == 1:
        ex_ctl(t, np, GEN ** XT_RHEAD, 1)
    else:
        ex_ctl(t, np, GEN ** XT_CLO, m)
    t[GEN ** EX_NCL] = m
    ex_keep(s, t, EX_NCL, EX_NCL + 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
    return 1


def ex_clo(src, kb, s, t):
    # One closure object's length and kind, its reference's (the prover's, the objects' fingerprint checks it): a
    # content address (0, with its class, one of the four with an addressing rule), a single-root claim (1), a
    # conditional claim (2: its cell-entry id, the id the claim's own reading states) or a setup (3: a signed SoFi
    # object of a setup body, its rho and m_setup taken over its body, its signature verified after it).
    p = s[1]
    run = s[GEN ** EX_RUN]
    assert s[GEN ** EX_AT] == GEN ** XT_CLO
    w = ex_at(src, p)
    ln = sc_count(w, 0, SC_PART)
    np = p * GEN ** 4
    ok = hint_witness("ex_ok")
    assert log(ok) < 4
    oc = hint_witness("ex_oc")
    assert log(oc) < 4
    if ok == GEN ** 3:
        # 0x005c, schema 1; a setup body (0x0036) of 242 bytes; the envelope ends with SPX256f's signature.
        wo = ex_at(src, np)
        assert wo[0] == 1
        assert wo[1] == GEN ** 92
        assert wo[2] == 1
        assert wo[3] == GEN
        assert wo[4] == 1
        assert wo[5] == GEN ** 54
        bl = sc_u32(wo, 6)
        assert bl == GEN ** 242
        assert ln == GEN ** (10 + 242 + 6 + SC_SIG)
        b0 = np * GEN ** 10
        ex_skip_to(t, b0, b0 * GEN ** 172, GEN ** XT_STAIL)
        t[GEN ** EX_OF] = b0
        t[GEN ** EX_OD] = kb * GEN ** XK_SR0
        t[GEN ** EX_MF] = b0
        t[GEN ** EX_MD] = kb * GEN ** XK_SS0
        t[GEN ** EX_FE] = np * ln
        # The setup's fields for its element (ex_send completes it with rho and the key): G, DevID, its position,
        # its vault, the claim it names.
        gq = as_take(src, np * GEN ** 14, GEN ** 2)
        dq = as_take(src, np * GEN ** 46, GEN ** 2)
        wq = ex_at(src, np * GEN ** 78)
        vq = as_take(src, np * GEN ** 86, GEN ** 2)
        cq = as_take(src, np * GEN ** 118, GEN ** 2)
        pq = 0
        for i in unroll(0, 8):
            pq = pq + wq[16 + i] * GEN ** (8 * (7 - i))
        t[GEN ** EX_SPH] = ex_phi9(s[GEN ** EX_AL], gq[1], gq[GEN], dq[1], dq[GEN], pq, vq[1], vq[GEN], cq[1], cq[GEN])
    else:
        t[GEN ** EX_SPH] = s[GEN ** EX_SPH]
        sd = StackBuf(1)
        if ok == 1:
            sd[0] = kb * GEN ** XK_CI0 * oc ** 48
        elif ok == GEN:
            sd[0] = kb * GEN ** XK_CL0
        else:
            sd[0] = kb * GEN ** XK_ID0
        ex_skip_to(t, np, np * ln, GEN ** XT_CLOE)
        t[GEN ** EX_OF] = np
        t[GEN ** EX_OD] = sd[0]
        t[GEN ** EX_MF] = s[GEN ** EX_MF]
        t[GEN ** EX_MD] = s[GEN ** EX_MD]
        t[GEN ** EX_FE] = s[GEN ** EX_FE]
    t[GEN ** EX_RUN] = run
    t[GEN ** EX_OK] = ok
    t[GEN ** EX_OCL] = oc
    ex_keep(s, t, EX_END, EX_THEN + 1, EX_OF, EX_OD + 1, EX_OK, EX_OCL + 1, EX_MF, EX_MD + 1, EX_FE, EX_FE + 1, EX_SPH, EX_SPH + 1)
    return 1


def ex_stail(src, kb, s, t):
    # A setup body's tail: SPX256f's algorithm, a key of 64 bytes; the body ends with it, and rho and m_setup with it.
    # Then the envelope's algorithm and its signature's length, and the signature (the signature arm, then the end).
    p = s[1]
    assert s[GEN ** EX_AT] == GEN ** XT_STAIL
    w = ex_at(src, p)
    assert w[0] == 1
    assert w[1] == GEN ** 2
    assert w[2] == 1
    assert w[3] == 1
    assert w[4] == 1
    assert w[5] == GEN ** 64
    key = as_take(src, p * GEN ** 6, GEN ** 4)
    x = p * GEN ** 70
    od = ss_flush(s[GEN ** EX_OD], src, s[GEN ** EX_OF], x)
    rho = ss_final(od)
    md = ss_flush(s[GEN ** EX_MD], src, s[GEN ** EX_MF], x)
    ms = ss_final(md)
    w2 = ex_at(src, x)
    assert w2[0] == 1
    assert w2[1] == GEN ** 2
    assert w2[2] == 1
    assert w2[3] == 1
    assert w2[4] == GEN ** 194
    assert w2[5] == GEN ** 192
    assert x * GEN ** (6 + SC_SIG) == s[GEN ** EX_FE]
    ex_ctl(t, x * GEN ** 6, GEN ** XT_FSIG, s[GEN ** EX_RUN])
    t[GEN ** EX_THEN] = GEN ** XT_SEND
    t[GEN ** EX_OF] = 1
    t[GEN ** EX_OD] = od
    t[GEN ** EX_MF] = 1
    t[GEN ** EX_MD] = md
    for i in unroll(0, 4):
        t[GEN ** (EX_KEY + i)] = key[GEN ** i]
    t[GEN ** EX_MFD] = ms[0]
    t[GEN ** (EX_MFD + 1)] = ms[1]
    t[GEN ** EX_RHO] = rho[0]
    t[GEN ** (EX_RHO + 1)] = rho[1]
    ex_keep(s, t, EX_THEN, EX_THEN + 1, EX_MF, EX_MD + 1, EX_OF, EX_OD + 1, EX_KEY, EX_MFD + 2, EX_RHO, EX_RHO + 2, 0, 0)
    return 1


def ex_send(src, kb, s, t):
    # A setup object ends with its signature: its element (its position tag, kind 3, rho) a factor of the objects'
    # fingerprint, which the references' must equal.
    p = s[1]
    run = s[GEN ** EX_RUN]
    assert s[GEN ** EX_AT] == GEN ** XT_SEND
    assert p == s[GEN ** EX_FE]
    fo = ex_phi9(s[GEN ** EX_AL], run, GEN ** 3, s[GEN ** EX_RHO], s[GEN ** (EX_RHO + 1)], 0, 0, 0, 0, 0)
    r2 = run / GEN
    if r2 == 1:
        ex_ctl(t, p, GEN ** XT_RHEAD, 1)
    else:
        ex_ctl(t, p, GEN ** XT_CLO, r2)
    t[GEN ** EX_FPO] = s[GEN ** EX_FPO] * (s[GEN ** EX_Z] + fo)
    # The setup's element: rho, the key, then its body's fields (ex_clo's partial element) weighted al^6.
    al = s[GEN ** EX_AL]
    a2 = al * al
    el = ex_phi6(al, s[GEN ** EX_RHO], s[GEN ** (EX_RHO + 1)], s[GEN ** EX_KEY], s[GEN ** (EX_KEY + 1)], s[GEN ** (EX_KEY + 2)], s[GEN ** (EX_KEY + 3)]) + a2 * a2 * a2 * s[GEN ** EX_SPH]
    # Its factor to the power m, the prover's twelve bits (below 4,096, past Core's 2,730 legs): Core lets a closure
    # carry a setup no leg names (m = 0) and two legs name one setup (m = 2); the fetch's product over the legs it
    # takes from the closure is equal only if each of them is one of these setups (unique factorization).
    mb = StackBuf(12)
    hint_witness(mb, "ex_sm")
    xp = StackBuf(13)
    ac = StackBuf(13)
    xp[0] = s[GEN ** EX_Z] + el
    ac[0] = 1
    for i in unroll(0, 12):
        assert mb[i] * mb[i] == mb[i]
        ac[i + 1] = ac[i] * (1 + mb[i] * (xp[i] + 1))
        xp[i + 1] = xp[i] * xp[i]
    t[GEN ** EX_FPS] = s[GEN ** EX_FPS] * ac[12]
    ex_keep(s, t, EX_FPO, EX_FPO + 1, EX_FPS, EX_FPS + 1, 0, 0, 0, 0, 0, 0, 0, 0)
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
    ex_keep(s, t, EX_K, EX_K + 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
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
    ex_keep(s, t, EX_END, EX_THEN + 1, EX_RF, EX_RD + 1, EX_LR, EX_AR + 1, EX_A0, EX_A0 + 1, 0, 0, 0, 0)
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
    ex_keep(s, t, EX_RF, EX_RD + 1, EX_RL, EX_RL + 1, 0, 0, 0, 0, 0, 0, 0, 0)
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
    ex_keep(s, t, EX_XE, EX_CLE + 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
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
    ex_keep(s, t, EX_CH, EX_CH + 1, EX_OP, EX_OP + 2, 0, 0, 0, 0, 0, 0, 0, 0)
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
    ex_keep(s, t, EX_END, EX_THEN + 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
    return 1


def ex_steps(src, kb, sts, n):
    # n steps from the state at sts, each writing the next EX_STW cells on (a stride of 128).
    for ig in mul_range(1, n):
        i2 = ig * ig
        i4 = i2 * i2
        i8 = i4 * i4
        i16 = i8 * i8
        i32 = i16 * i16
        i64 = i32 * i32
        s = sts * i64 * i64
        t = s * GEN ** 128
        op = hint_witness("ex_op")
        assert log(op) < EX_NARMS
        done = match(log(op), range(0, 1), lambda k: ex_head(src, kb, s, t), range(1, 2), lambda k: ex_skip(src, kb, s, t), range(2, 3), lambda k: ex_ftail(src, kb, s, t), range(3, 4), lambda k: ex_fsig(src, kb, s, t), range(4, 5), lambda k: ex_phead(src, kb, s, t), range(5, 6), lambda k: ex_pend(src, kb, s, t), range(6, 7), lambda k: ex_whead(src, kb, s, t), range(7, 8), lambda k: ex_wit(src, kb, s, t), range(8, 9), lambda k: ex_chead(src, kb, s, t), range(9, 10), lambda k: ex_clo(src, kb, s, t), range(10, 11), lambda k: ex_rhead(src, kb, s, t), range(11, 12), lambda k: ex_rec(src, kb, s, t), range(12, 13), lambda k: ex_rece(src, kb, s, t), range(13, 14), lambda k: ex_proofh(src, kb, s, t), range(14, 15), lambda k: ex_chain(src, kb, s, t), range(15, 16), lambda k: ex_ptail(src, kb, s, t), range(16, 17), lambda k: ex_fset(src, kb, s, t), range(17, 18), lambda k: ex_pe(src, kb, s, t), range(18, 19), lambda k: ex_hop(src, kb, s, t), range(19, 20), lambda k: ex_swt(src, kb, s, t), range(20, 21), lambda k: ex_cidx(src, kb, s, t), range(21, 22), lambda k: ex_tc(src, kb, s, t), range(22, 23), lambda k: ex_vn(src, kb, s, t), range(23, 24), lambda k: ex_vc(src, kb, s, t), range(24, 25), lambda k: ex_ve(src, kb, s, t), range(25, 26), lambda k: ex_cloe(src, kb, s, t), range(26, 27), lambda k: ex_stail(src, kb, s, t), range(27, 28), lambda k: ex_send(src, kb, s, t), range(28, 29), lambda k: ex_cref(src, kb, s, t))
    return 1


def ex_consts():
    kb = HeapBuf(EX_KB)
    for i in unroll(0, SS_SW):
        kb[GEN ** (XK_E0 + i)] = SS_E0[i]
        kb[GEN ** (XK_ID0 + i)] = SC_ID0[i]
        kb[GEN ** (XK_FID0 + i)] = SC_FID0[i]
        kb[GEN ** (XK_MF0 + i)] = SC_MF0[i]
        kb[GEN ** (XK_PID0 + i)] = SC_PID0[i]
        kb[GEN ** (XK_B0 + i)] = EX_B0[i]
        kb[GEN ** (XK_XS0 + i)] = EX_XS0[i]
        kb[GEN ** (XK_XC0 + i)] = EX_XC0[i]
        kb[GEN ** (XK_XR0 + i)] = EX_XR0[i]
        kb[GEN ** (XK_V0 + i)] = EX_V0[i]
        kb[GEN ** (XK_G0 + i)] = EX_G0[i]
        kb[GEN ** (XK_W0 + i)] = EX_W0[i]
        kb[GEN ** (XK_E1 + i)] = EX_E10[i]
        kb[GEN ** (XK_E2 + i)] = EX_E20[i]
        kb[GEN ** (XK_OP0 + i)] = EX_OP0[i]
        kb[GEN ** (XK_CL0 + i)] = EX_CL0[i]
        kb[GEN ** (XK_CI0 + i)] = EX_CI0[i]
        kb[GEN ** (XK_CI0 + 48 + i)] = EX_CI1[i]
        kb[GEN ** (XK_CI0 + 96 + i)] = EX_CI2[i]
        kb[GEN ** (XK_CI0 + 144 + i)] = EX_CI3[i]
        kb[GEN ** (XK_CA0 + i)] = EX_CA0[i]
        kb[GEN ** (XK_CA0 + 48 + i)] = EX_CA1[i]
        kb[GEN ** (XK_CA0 + 96 + i)] = EX_CA2[i]
        kb[GEN ** (XK_CA0 + 144 + i)] = EX_CA3[i]
        kb[GEN ** (XK_SR0 + i)] = EX_SR0[i]
        kb[GEN ** (XK_SS0 + i)] = EX_SS0[i]
        kb[GEN ** (XK_VL0 + i)] = EX_VL0[i]
    for i in unroll(0, 8):
        kb[GEN ** (XK_Z + i)] = 0
    kb[GEN ** XK_FOLD] = sf_consts()
    return kb


def ex_digest(kb, s):
    # The digest of the state s: its cells (the nineteen stream pointers as zero) and the nineteen streams' cells.
    b = HeapBuf(EX_DW + 2)
    b[1] = 0
    b[GEN] = EX_STATE0
    b[GEN ** 2] = EX_STATE1
    for i in unroll(0, EX_STW):
        if const(((i + 256 - 6) // 256) * (1 - (i + 255 - 6) // 256) + ((i + 256 - 8) // 256) * (1 - (i + 255 - 8) // 256) + ((i + 256 - 10) // 256) * (1 - (i + 255 - 10) // 256) + ((i + 256 - 12) // 256) * (1 - (i + 255 - 12) // 256) + ((i + 256 - 14) // 256) * (1 - (i + 255 - 14) // 256) + ((i + 256 - 15) // 256) * (1 - (i + 255 - 15) // 256) + ((i + 256 - 16) // 256) * (1 - (i + 255 - 16) // 256) + ((i + 256 - 17) // 256) * (1 - (i + 255 - 17) // 256) + ((i + 256 - 18) // 256) * (1 - (i + 255 - 18) // 256) + ((i + 256 - 19) // 256) * (1 - (i + 255 - 19) // 256) + ((i + 256 - 20) // 256) * (1 - (i + 255 - 20) // 256) + ((i + 256 - 47) // 256) * (1 - (i + 255 - 47) // 256) + ((i + 256 - 49) // 256) * (1 - (i + 255 - 49) // 256) + ((i + 256 - 51) // 256) * (1 - (i + 255 - 51) // 256) + ((i + 256 - 53) // 256) * (1 - (i + 255 - 53) // 256) + ((i + 256 - 54) // 256) * (1 - (i + 255 - 54) // 256) + ((i + 256 - 55) // 256) * (1 - (i + 255 - 55) // 256) + ((i + 256 - 56) // 256) * (1 - (i + 255 - 56) // 256) + ((i + 256 - 98) // 256) * (1 - (i + 255 - 98) // 256) + ((i + 256 - 115) // 256) * (1 - (i + 255 - 115) // 256) + ((i + 256 - EX_DS) // 256) * (1 - (i + 255 - EX_DS) // 256) == 1):
            b[GEN ** (3 + i)] = 0
        else:
            b[GEN ** (3 + i)] = s[GEN ** i]
    for k in unroll(0, EX_NSTR):
        if const(k // 5 == 0):
            sk = s[GEN ** (EX_ID + 2 * k)]
        elif const(k // 9 == 0):
            sk = s[GEN ** (EX_BD + 2 * (k - 5))]
        elif const(k == 9):
            sk = s[GEN ** (EX_SFB + SF_CD)]
        elif const(k // 16 == 0):
            sk = s[GEN ** (EX_LW + k - 10)]
        elif const(k // 19 == 0):
            sk = s[GEN ** (EX_GM + k - 16)]
        elif const(k == 19):
            sk = s[GEN ** EX_CQ]
        else:
            sk = s[GEN ** EX_DS]
        bk = b * GEN ** (3 + EX_STW + k * SS_SW)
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
    n128 = n64 * n64
    sts = HeapBuf(n128 * GEN ** 128)
    raw = HeapBuf(EX_STW)
    sw = HeapBuf(EX_NSTR * SS_SW)
    fs = HeapBuf(EX_STW)
    fb = HeapBuf(49)
    io = StackBuf(2)
    oo = StackBuf(2)
    kb = ex_consts()
    kf = kb[GEN ** XK_FOLD]
    for cg in mul_range(1, nch):
        g2 = cg * cg
        g4 = g2 * g2
        g8 = g4 * g4
        g16 = g8 * g8
        hint_witness(buf[g16 : g16 + 16], "ex_src")
    src = buf / c0
    if fi == 1:
        zb = StackBuf(2)
        hint_witness(zb, "ex_z")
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
            elif const(i == EX_FD):
                sts[GEN ** i] = kb * GEN ** XK_FID0
            elif const(i == EX_MD):
                sts[GEN ** i] = kb * GEN ** XK_MF0
            elif const(i == EX_PD):
                sts[GEN ** i] = kb * GEN ** XK_PID0
            elif const(i == EX_RD):
                sts[GEN ** i] = kb * GEN ** XK_E0
            elif const(i == EX_BD):
                sts[GEN ** i] = kb * GEN ** XK_B0
            elif const(i == EX_XD):
                sts[GEN ** i] = kb * GEN ** XK_XS0
            elif const(i == EX_VD):
                sts[GEN ** i] = kb * GEN ** XK_V0
            elif const(i == EX_OD):
                sts[GEN ** i] = kb * GEN ** XK_CL0
            elif const(i == EX_GM):
                sts[GEN ** i] = kb * GEN ** XK_G0
            elif const(i == EX_SFB + SF_CD):
                sts[GEN ** i] = kf * GEN ** FK_CORE0
            elif const(((i + 256 - EX_LW) // 256) * (1 - (i + 256 - EX_CH - 1) // 256) + ((i + 256 - EX_LC) // 256) * (1 - (i + 256 - EX_SC - 1) // 256) == 1):
                sts[GEN ** i] = kb * GEN ** XK_E0
            elif const(i == EX_CQ):
                sts[GEN ** i] = kb * GEN ** XK_E0
            elif const(i == EX_DS):
                sts[GEN ** i] = kb * GEN ** XK_E0
            elif const(i == EX_FPS):
                sts[GEN ** i] = 1
            elif const(((i + 256 - 5) // 256) * (1 - (i + 255 - 5) // 256) + ((i + 256 - 7) // 256) * (1 - (i + 255 - 7) // 256) + ((i + 256 - 9) // 256) * (1 - (i + 255 - 9) // 256) + ((i + 256 - 11) // 256) * (1 - (i + 255 - 11) // 256) + ((i + 256 - 13) // 256) * (1 - (i + 255 - 13) // 256) + ((i + 256 - 46) // 256) * (1 - (i + 255 - 46) // 256) + ((i + 256 - 48) // 256) * (1 - (i + 255 - 48) // 256) + ((i + 256 - 50) // 256) * (1 - (i + 255 - 50) // 256) + ((i + 256 - 52) // 256) * (1 - (i + 255 - 52) // 256) + ((i + 256 - 97) // 256) * (1 - (i + 255 - 97) // 256) == 1):
                sts[GEN ** i] = 1
            elif const(((i + 256 - EX_FPH) // 256) * (1 - (i + 256 - EX_FPO - 1) // 256) == 1):
                sts[GEN ** i] = 1
            elif const(i == EX_Z):
                sts[GEN ** i] = zb[0]
            elif const(i == EX_AL):
                sts[GEN ** i] = zb[1]
            else:
                sts[GEN ** i] = 0
        io[0] = EX_START0
        io[1] = EX_START1
    else:
        hint_witness(raw[0:EX_STW], "ex_s0")
        hint_witness(sw[0 : EX_NSTR * SS_SW], "ex_sw")
        for i in unroll(0, EX_STW):
            if const(((i + 256 - EX_ID) // 256) * (1 - (i + 256 - EX_RD - 1) // 256) * (1 - (i + 256 - EX_ID) % 2) == 1):
                sts[GEN ** i] = sw * GEN ** (((i - EX_ID) // 2) * SS_SW)
            elif const(((i + 256 - EX_BD) // 256) * (1 - (i + 256 - EX_OD - 1) // 256) * (1 - (i + 256 - EX_BD) % 2) == 1):
                sts[GEN ** i] = sw * GEN ** ((5 + (i - EX_BD) // 2) * SS_SW)
            elif const(i == EX_SFB + SF_CD):
                sts[GEN ** i] = sw * GEN ** (9 * SS_SW)
            elif const(((i + 256 - EX_LW) // 256) * (1 - (i + 256 - EX_CH - 1) // 256) == 1):
                sts[GEN ** i] = sw * GEN ** ((10 + i - EX_LW) * SS_SW)
            elif const(((i + 256 - EX_GM) // 256) * (1 - (i + 256 - EX_SC - 1) // 256) == 1):
                sts[GEN ** i] = sw * GEN ** ((16 + i - EX_GM) * SS_SW)
            elif const(i == EX_CQ):
                sts[GEN ** i] = sw * GEN ** (19 * SS_SW)
            elif const(i == EX_DS):
                sts[GEN ** i] = sw * GEN ** (20 * SS_SW)
            else:
                sts[GEN ** i] = raw[GEN ** i]
        d0, d1 = ex_digest(kb, sts)
        io[0] = d0
        io[1] = d1
    p0 = sts[1]
    done = ex_steps(src, kb, sts, n)
    f = sts * n128
    x1 = f[1]
    assert x1 != p0
    if la == 1:
        # The exercise's end: its id ends with the proof, the value streams end; the canonical legs are the witnesses'
        # (so P's, by the carry), the canonical shadows the witnesses'; the witnesses' ids are F's set, the objects
        # the references name; with records, the chains' op digest is the settlement's. Then the fact.
        assert f[GEN ** EX_AT] == GEN ** XT_DONE
        assert x1 == f[GEN ** EX_XE]
        ss_le(x1, GEN ** (SC_M_OFF + EX_MAXB))
        idd = ss_flush(f[GEN ** EX_ID], src, f[GEN ** EX_IF], x1)
        xid = ss_final(idd)
        lw = ss_final(f[GEN ** EX_LW])
        lc = ss_final(f[GEN ** EX_LC])
        assert lw[0] == lc[0]
        assert lw[1] == lc[1]
        sh = ss_final(f[GEN ** EX_SH])
        sc = ss_final(f[GEN ** EX_SC])
        assert sh[0] == sc[0]
        assert sh[1] == sc[1]
        assert f[GEN ** EX_FPW] == f[GEN ** EX_FPF]
        assert f[GEN ** EX_FPO] == f[GEN ** EX_FPR]
        if f[GEN ** EX_K] != 1:
            assert f[GEN ** EX_OP] == f[GEN ** EX_OPS]
            assert f[GEN ** (EX_OP + 1)] == f[GEN ** (EX_OPS + 1)]
        sb = f * GEN ** EX_SFB
        fb[1] = 0
        fb[GEN] = EX_KFACT0
        fb[GEN ** 2] = EX_KFACT1
        fb[GEN ** 3] = xid[0]
        fb[GEN ** 4] = xid[1]
        for i in unroll(0, 2):
            fb[GEN ** (5 + i)] = f[GEN ** (EX_FID + i)]
            fb[GEN ** (7 + i)] = f[GEN ** (EX_PID + i)]
            fb[GEN ** (9 + i)] = f[GEN ** (EX_E + i)]
            fb[GEN ** (11 + i)] = lw[i]
            fb[GEN ** (21 + i)] = f[GEN ** (EX_OP + i)]
            fb[GEN ** (35 + i)] = f[GEN ** (EX_PREF + i)]
        for k in unroll(0, 4):
            dk = ss_final(f[GEN ** (EX_LR + k)])
            fb[GEN ** (13 + 2 * k)] = dk[0]
            fb[GEN ** (14 + 2 * k)] = dk[1]
        fb[GEN ** 23] = f[GEN ** EX_A0]
        fb[GEN ** 24] = f[GEN ** EX_K]
        fb[GEN ** 25] = f[GEN ** EX_NW]
        for i in unroll(0, 7):
            fb[GEN ** (26 + i)] = sb[GEN ** (SF_G + i)]
        fb[GEN ** 33] = sb[GEN ** SF_RR]
        fb[GEN ** 34] = sb[GEN ** (SF_RR + 1)]
        cqd = ss_final(f[GEN ** EX_CQ])
        fb[GEN ** 37] = cqd[0]
        fb[GEN ** 38] = cqd[1]
        fb[GEN ** 39] = f[GEN ** EX_FPS]
        dsd = ss_final(f[GEN ** EX_DS])
        fb[GEN ** 40] = dsd[0]
        fb[GEN ** 41] = dsd[1]
        fb[GEN ** 42] = sb[GEN ** SF_P]
        fb[GEN ** 43] = sb[GEN ** SF_AT]
        # FP_op (tags 3 to 9), the cores' products' digest, whether P's parent reference is in the closure.
        fb[GEN ** 44] = sb[GEN ** SF_RUN]
        fb[GEN ** 45] = sb[GEN ** SF_PV]
        fb[GEN ** 46] = sb[GEN ** (SF_PV + 1)]
        fb[GEN ** 47] = sb[GEN ** SF_HAS]
        fb[GEN ** 48] = 0
        e0, e1 = ss_hash(kb, fb, GEN ** (16 * 47))
        oo[0] = e0
        oo[1] = e1
    else:
        # Every lazy stream taking bytes takes them to the segment's end, and from there in the next.
        for i in unroll(0, EX_STW):
            if const(((i + 256 - 5) // 256) * (1 - (i + 255 - 5) // 256) + ((i + 256 - 7) // 256) * (1 - (i + 255 - 7) // 256) + ((i + 256 - 9) // 256) * (1 - (i + 255 - 9) // 256) + ((i + 256 - 11) // 256) * (1 - (i + 255 - 11) // 256) + ((i + 256 - 13) // 256) * (1 - (i + 255 - 13) // 256) + ((i + 256 - 46) // 256) * (1 - (i + 255 - 46) // 256) + ((i + 256 - 48) // 256) * (1 - (i + 255 - 48) // 256) + ((i + 256 - 50) // 256) * (1 - (i + 255 - 50) // 256) + ((i + 256 - 52) // 256) * (1 - (i + 255 - 52) // 256) + ((i + 256 - 97) // 256) * (1 - (i + 255 - 97) // 256) == 1):
                fr = f[GEN ** i]
                st = f[GEN ** (i + 1)]
                if fr == 1:
                    fs[GEN ** i] = 1
                    fs[GEN ** (i + 1)] = st
                else:
                    nf = ss_flush(st, src, fr, x1)
                    fs[GEN ** i] = x1
                    fs[GEN ** (i + 1)] = nf
        for i in unroll(0, EX_STW):
            if const(((i + 256 - 5) // 256) * (1 - (i + 255 - 5) // 256) + ((i + 256 - 6) // 256) * (1 - (i + 255 - 6) // 256) + ((i + 256 - 7) // 256) * (1 - (i + 255 - 7) // 256) + ((i + 256 - 8) // 256) * (1 - (i + 255 - 8) // 256) + ((i + 256 - 9) // 256) * (1 - (i + 255 - 9) // 256) + ((i + 256 - 10) // 256) * (1 - (i + 255 - 10) // 256) + ((i + 256 - 11) // 256) * (1 - (i + 255 - 11) // 256) + ((i + 256 - 12) // 256) * (1 - (i + 255 - 12) // 256) + ((i + 256 - 13) // 256) * (1 - (i + 255 - 13) // 256) + ((i + 256 - 14) // 256) * (1 - (i + 255 - 14) // 256) + ((i + 256 - 46) // 256) * (1 - (i + 255 - 46) // 256) + ((i + 256 - 47) // 256) * (1 - (i + 255 - 47) // 256) + ((i + 256 - 48) // 256) * (1 - (i + 255 - 48) // 256) + ((i + 256 - 49) // 256) * (1 - (i + 255 - 49) // 256) + ((i + 256 - 50) // 256) * (1 - (i + 255 - 50) // 256) + ((i + 256 - 51) // 256) * (1 - (i + 255 - 51) // 256) + ((i + 256 - 52) // 256) * (1 - (i + 255 - 52) // 256) + ((i + 256 - 53) // 256) * (1 - (i + 255 - 53) // 256) + ((i + 256 - 97) // 256) * (1 - (i + 255 - 97) // 256) + ((i + 256 - 98) // 256) * (1 - (i + 255 - 98) // 256) == 0):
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
