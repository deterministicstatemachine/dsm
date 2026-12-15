# Research build: SoFi validation of a swap, a close and a release (piece 4 of V3's port of sofi::validation::validate,
# mark 30). The reference is crates/vault_step/src/sofi_val_program.rs: `rule` (Core's conjunction in Core's order,
# checked against Core's validate verdict on every row of research/reserve_vectors/vectors/sofi_val.bin) and `walk`
# (this program's hints, in the order it pops them). This file is its program, built from the exercise reader's
# source (ss_run, ss_final, ss_hash, TAB) with this file's constants and functions after it.
#
# Every input is hinted: the operation's values (P's head and legs from F_claim, P(E)'s from the exercise reader) and
# the evidence's facts (each vault's state, terms, token verdicts, own side and fold; each named TraderPreBalance).
# None is read from bytes here. The program states, in one proof, F_val = H(key || F's identity (z, al) || valid ||
# reason || FP_op || FP_ev): FP_op the product of (z + element) over the operation's elements, FP_ev over the
# evidence's (sofi_val_program::Op::elements, Ev::elements). The carry compares FP_op with the product the
# operation's sources state and FP_ev with the product of the facts their pieces state (inventory, piece 4); a fact
# absent from FP_ev is Core's missing object.
#
# The rule: Core's checks in Core's order, the first Invalid kept, an Invalid dominating a missing fact. A comparison
# is a bit the prover names (va_b) and the program holds to the values: equal, or (for two cells) the cell that
# differs is not equal. A lookup is an index the prover names (va_j): the element at it has the key, or (the count)
# every element differs from it. Balance keys, leaf values and vault ids are hashed here; amounts are added in
# digits. Core's decode invariants the program relies on (every input is Core-decoded through S1's comparisons): P's
# legs strictly ascending by vault, a core's entries strictly ascending by key, the DLV cores one a leg. An outcome
# with a missing fact and no Invalid (Core's Incomplete) has no proof.
# ======================================================================== sofi val: constants
# The constants block: a plain BLAKE3's stream, the balance key's (after its tag), the balance leaf value's (after
# its tag and the class 0x001F, version 1), the vault id's (after its tag), zero cells.
XV_E0 = 0
XV_BK = 48
XV_LV = 96
XV_VI = 144
XV_Z = 192
VA_KB = 200
VA_BK0 = VA_BK0_PLACEHOLDER
VA_LV0 = VA_LV0_PLACEHOLDER
VA_VI0 = VA_VI0_PLACEHOLDER
VA_START0 = VA_START0_PLACEHOLDER
VA_START1 = VA_START1_PLACEHOLDER
# The fact's key: H(DSM/economic-proof/sofi-val/v1 || 0).
VA_KFACT0 = VA_KFACT0_PLACEHOLDER
VA_KFACT1 = VA_KFACT1_PLACEHOLDER
# Core's Invalid discriminants (sofi/validation.rs, declaration order), as bit patterns.
VC_LEGS = 2
VC_CORE_ID = 3
VC_VOID = 4
VC_PARENT = 5
VC_REALIZE = 6
VC_NO_FOLD = 7
VC_WRITE_SET = 8
VC_LEAF_PRE = 9
VC_LEAF_POST = 10
VC_CHAIN = 12
VC_SPLIT = 13
VC_SCOPE = 15
VC_POLICY = 16
VC_CLOSE = 17
VC_OWNER = 18
VC_VAULT_ID = 19
VC_ACTIVE = 20
VC_AUTHORITY = 21
VC_TOO_MANY = 22
VC_CHECKED = 23
VC_REL_BASE = 24
VC_CLASS = 25
VC_CREF = 26
VC_PARSE = 33
VC_TRANSFER = 34
VC_PB_SET = 35
VC_PB_DECODE = 36
VC_PB_TRADER = 37
VC_NOT_MARKET = 38
VC_NOT_ESCROW = 39
VC_TERMS = 40
VC_CELL = 41
VC_NO_BRANCH = 42
VC_RECIPIENT = 43
VC_WHOLE = 44
# The bounds on the hinted counts: CANONICAL_MAX_LEGS (P's legs, B's hops and references, the cores),
# MAX_CORE_ENTRIES, MAX_CLOSURE_REFS (named pre-balances), the facts.
VA_MAX_LEGS = 2731
VA_MAX_ENTRIES = 32
VA_MAX_NAMED = 65
VA_MAX_FACTS = 4097
# ======================================================================== sofi val: functions


def va_consts():
    kb = HeapBuf(VA_KB)
    for i in unroll(0, SS_SW):
        kb[GEN ** (XV_E0 + i)] = SS_E0[i]
        kb[GEN ** (XV_BK + i)] = VA_BK0[i]
        kb[GEN ** (XV_LV + i)] = VA_LV0[i]
        kb[GEN ** (XV_VI + i)] = VA_VI0[i]
    for i in unroll(0, 8):
        kb[GEN ** (XV_Z + i)] = 0
    return kb


def va_bit(b):
    assert b * b == b
    return 1


def va_eq1(a, b):
    # [a == b] for one cell: the prover's bit, held to the values.
    e = hint_witness("va_b")
    assert e * e == e
    if e == 1:
        assert a == b
    else:
        assert a != b
    return e


def va_ne2(a0, a1, b0, b1):
    # (a0, a1) != (b0, b1): the prover names the cell that differs.
    k = hint_witness("va_b")
    assert k * k == k
    assert a0 + b0 + k * (a0 + b0 + a1 + b1) != 0
    return 1


def va_eq2(a0, a1, b0, b1):
    # [(a0, a1) == (b0, b1)].
    e = hint_witness("va_b")
    assert e * e == e
    if e == 1:
        assert a0 == b0
        assert a1 == b1
    else:
        va_ne2(a0, a1, b0, b1)
    return e


def va_note(s, a, ok, c):
    # Core's Verdict::note: the first Invalid is kept (s set, a its code).
    f = (1 + s) * (1 + ok)
    return s + f, a + f * c


def va_si(d, dc, dm, ok, c):
    # A `?` chain: an Invalid c unless ok, when nothing failed before.
    f = (1 + d) * (1 + ok)
    return d + f, dc + f * c, dm


def va_sm(d, dc, dm, miss):
    # A `?` chain: a missing fact, when nothing failed before.
    f = (1 + d) * miss
    return d + f, dc, dm + f


def va_res(s, a, m, d, dc, dm):
    # Verdict::note of a chain's result.
    s2, a2 = va_note(s, a, 1 + d * (1 + dm), dc)
    return s2, a2, m + (1 + m) * dm


def va_bits3(k):
    # k in {1, g, g^2}: its three indicator bits.
    b0 = (k + GEN) * (k + GEN ** 2) / ((1 + GEN) * (1 + GEN ** 2))
    b1 = (k + 1) * (k + GEN ** 2) / ((GEN + 1) * (GEN + GEN ** 2))
    b2 = (k + 1) * (k + GEN) / ((GEN ** 2 + 1) * (GEN ** 2 + GEN))
    return b0, b1, b2


def va_bits4(k):
    # k in {1, g, g^2, g^3}: its four indicator bits.
    b0 = (k + GEN) * (k + GEN ** 2) * (k + GEN ** 3) / ((1 + GEN) * (1 + GEN ** 2) * (1 + GEN ** 3))
    b1 = (k + 1) * (k + GEN ** 2) * (k + GEN ** 3) / ((GEN + 1) * (GEN + GEN ** 2) * (GEN + GEN ** 3))
    b2 = (k + 1) * (k + GEN) * (k + GEN ** 3) / ((GEN ** 2 + 1) * (GEN ** 2 + GEN) * (GEN ** 2 + GEN ** 3))
    b3 = (k + 1) * (k + GEN) * (k + GEN ** 2) / ((GEN ** 3 + 1) * (GEN ** 3 + GEN) * (GEN ** 3 + GEN ** 2))
    return b0, b1, b2, b3


def va_find(buf, S: Const, n, k0, k1):
    # The element (stride S) whose cells 0, 1 are (k0, k1): g^j and 1, or n and 0 when none is (each differs).
    j = hint_witness("va_j")
    assert log(j) < log(n * GEN)
    r = StackBuf(1)
    if j == n:
        for ig in mul_range(1, n):
            row = buf * ig ** S
            va_ne2(row[1], row[GEN], k0, k1)
        r[0] = 0
    else:
        row = buf * j ** S
        assert row[1] == k0
        assert row[GEN] == k1
        r[0] = 1
    return j, r[0]


def va_get(buf, S: Const, n, k0, k1):
    # The element (stride S) whose cells 0, 1 are (k0, k1), which is there.
    j = hint_witness("va_j")
    assert log(j) < log(n)
    row = buf * j ** S
    assert row[1] == k0
    assert row[GEN] == k1
    return j


def va_norel(en, ne, st, v0, v1):
    # No relationship entry from index st (g^st) on names the vault v.
    for mg in mul_range(1, ne / st):
        row = en * (st * mg) ** 16
        if row[1] == GEN ** 2:
            va_ne2(row[GEN ** 5], row[GEN ** 6], v0, v1)
    return 1


def va_lastrel(en, ne, v0, v1):
    # relationship_bases(..).get(v): the last relationship entry naming the vault v (g^j, 1), or (ne, 0).
    j = hint_witness("va_j")
    assert log(j) < log(ne * GEN)
    r = StackBuf(1)
    if j == ne:
        va_norel(en, ne, 1, v0, v1)
        r[0] = 0
    else:
        row = en * j ** 16
        assert row[1] == GEN ** 2
        assert row[GEN ** 5] == v0
        assert row[GEN ** 6] == v1
        va_norel(en, ne, j * GEN, v0, v1)
        r[0] = 1
    return j, r[0]


def va_ekey(en, ne, k0, k1):
    # The entry that is not a relationship whose key is (k0, k1): (g^j, 1), or (ne, 0) when none is.
    j = hint_witness("va_j")
    assert log(j) < log(ne * GEN)
    r = StackBuf(1)
    if j == ne:
        for mg in mul_range(1, ne):
            row = en * mg ** 16
            if row[1] != GEN ** 2:
                va_ne2(row[GEN], row[GEN ** 2], k0, k1)
        r[0] = 0
    else:
        row = en * j ** 16
        assert row[1] != GEN ** 2
        assert row[GEN] == k0
        assert row[GEN ** 2] == k1
        r[0] = 1
    return j, r[0]


def va_lastof(en, ne, kg, v0, v1):
    # Whether no relationship entry after index kg names the vault v (1), or one does (0).
    pr = HeapBuf(ne * GEN)
    pr[1] = 1
    st = kg * GEN
    for mg in mul_range(1, ne / st):
        row = en * (st * mg) ** 16
        e = StackBuf(1)
        if row[1] == GEN ** 2:
            e[0] = va_eq2(row[GEN ** 5], row[GEN ** 6], v0, v1)
        else:
            e[0] = 0
        pr[mg * GEN] = pr[mg] * (1 + e[0])
    return pr[ne / st]


def va_relcount(en, ne):
    # g^(the number of distinct vaults the relationship entries name): relationship_bases(..).len().
    pc = HeapBuf(ne * GEN)
    pc[1] = 1
    for kg in mul_range(1, ne):
        row = en * kg ** 16
        lt = StackBuf(1)
        if row[1] == GEN ** 2:
            lt[0] = va_lastof(en, ne, kg, row[GEN ** 5], row[GEN ** 6])
        else:
            lt[0] = 0
        pc[kg * GEN] = pc[kg] * (1 + lt[0] * (1 + GEN))
    return pc[ne]


# ------------------------------------------------------------------------ integers and hashes


def va_dig(c):
    # The 16 nibble digits (g^d, least significant first) of the u64 whose bit pattern is c, checked.
    d = HeapBuf(16)
    hint_windows_exponent(d, c, 0, 4, 16, 0)
    v = 0
    for k in unroll(0, 16):
        dk = d[GEN ** k]
        assert log(dk) < 16
        v = v + TAB[dk] * GEN ** (4 * k)
    assert v == c
    return d


def va_add(a, b, cin, o):
    # o = a + b + cin (cin g^0 or g^1), 16 digits: the carry out of the top digit (g^0 or g^1).
    carry = cin
    for k in unroll(0, 16):
        s = carry * a[GEN ** k] * b[GEN ** k]
        sp = StackBuf(2)
        hint_decompose_digits_exponent(sp, s, 5, 2, 4, 0)
        assert log(sp[0]) < 16
        assert log(sp[1]) < 2
        c2 = sp[1] * sp[1]
        c4 = c2 * c2
        c8 = c4 * c4
        assert s == sp[0] * c8 * c8
        o[GEN ** k] = sp[0]
        carry = sp[1]
    return carry


def va_not(b):
    # The digits of 2^64 - 1 - b.
    o = HeapBuf(16)
    for k in unroll(0, 16):
        o[GEN ** k] = GEN ** 15 / b[GEN ** k]
    return o


def va_pat(d):
    # The bit pattern of the digits' u64.
    v = 0
    for k in unroll(0, 16):
        v = v + TAB[d[GEN ** k]] * GEN ** (4 * k)
    return v


def va_be(d):
    # A cell whose first 8 bytes are the digits' u64, big-endian.
    v = 0
    for p in unroll(0, 8):
        v = v + (TAB[d[GEN ** (2 * (7 - p))]] + TAB[d[GEN ** (2 * (7 - p) + 1)]] * GEN ** 4) * GEN ** (8 * p)
    return v


def va_cbit(c):
    # A carry (g^0 or g^1) as a bit.
    return (c + 1) / (GEN + 1)


def va_bkey(kb, g0, g1, d0, d1, t0, t1):
    # balance_key(G, DevID, policy commit).
    b = HeapBuf(8)
    b[1] = 0
    b[GEN] = g0
    b[GEN ** 2] = g1
    b[GEN ** 3] = d0
    b[GEN ** 4] = d1
    b[GEN ** 5] = t0
    b[GEN ** 6] = t1
    b[GEN ** 7] = 0
    d = ss_final(ss_run(kb * GEN ** XV_BK, b, GEN ** 16, GEN ** 96))
    return d[0], d[1]


def va_bval(kb, t0, t1, be):
    # EconomicLeafState::Balance(token, amount).leaf_value(), the amount's big-endian cell given.
    b = HeapBuf(5)
    b[1] = 0
    b[GEN] = t0
    b[GEN ** 2] = t1
    b[GEN ** 3] = be
    b[GEN ** 4] = 0
    d = ss_final(ss_run(kb * GEN ** XV_LV, b, GEN ** 16, GEN ** 40))
    return d[0], d[1]


def va_vid(kb, g0, g1, d0, d1, be):
    # vault_id(G, DevID, create position), the position's big-endian cell given.
    b = HeapBuf(7)
    b[1] = 0
    b[GEN] = g0
    b[GEN ** 2] = g1
    b[GEN ** 3] = d0
    b[GEN ** 4] = d1
    b[GEN ** 5] = be
    b[GEN ** 6] = 0
    d = ss_final(ss_run(kb * GEN ** XV_VI, b, GEN ** 16, GEN ** 72))
    return d[0], d[1]


# ------------------------------------------------------------------------ fingerprints


def va_hr(al, row, m: Const):
    # horner(al, row[0 .. m]).
    h = row[GEN ** (m - 1)]
    for k in unroll(0, m - 1):
        h = h * al + row[GEN ** (m - 2 - k)]
    return h


def va_fp_list(z, al, buf, S: Const, n, tag, m: Const):
    # The product of (z + horner(al, [tag, g^j, row j's m cells])) over the n rows of stride S.
    pr = HeapBuf(n * GEN)
    pr[1] = 1
    al2 = al * al
    for ig in mul_range(1, n):
        row = buf * ig ** S
        pr[ig * GEN] = pr[ig] * (z + tag + al * ig + al2 * va_hr(al, row, m))
    return pr[n]


def va_fp_ev(z, al, vr, nv, pb, np):
    # The evidence's product: each vault record's facts, each pre-balance's.
    al2 = al * al
    al3 = al2 * al
    pr = HeapBuf(nv * GEN)
    pq = HeapBuf(np * GEN)
    pr[1] = 1
    for ig in mul_range(1, nv):
        r = vr * ig ** 64
        v0 = r[1]
        v1 = r[GEN]
        hv = v0 + al * v1
        f = StackBuf(6)
        # The state: (vault, 0, its fields) or (vault, 1).
        if r[GEN ** 20] == 1:
            if r[GEN ** 2] == 1:
                f[0] = z + 16 + al * hv + al3
            else:
                f[0] = z + 16 + al * va_hr(al, r, 20)
        else:
            f[0] = 1
        # The terms, then a token verdict for each of their tokens.
        if r[GEN ** 32] == 1:
            f[1] = z + 17 + al * hv + al3 * va_hr(al, r * GEN ** 21, 11)
        else:
            f[1] = 1
        if r[GEN ** 33] == 1:
            f[2] = z + 18 + al * hv + al3 * (r[GEN ** 22] + al * r[GEN ** 23] + al2 * r[GEN ** 34])
        else:
            f[2] = 1
        if r[GEN ** 35] == 1:
            f[3] = z + 18 + al * hv + al3 * (r[GEN ** 24] + al * r[GEN ** 25] + al2 * r[GEN ** 36])
        else:
            f[3] = 1
        # The vault's own side, its fold.
        if r[GEN ** 37] == 1:
            f[4] = z + 20 + al * hv + al3 * r[GEN ** 38]
        else:
            f[4] = 1
        if r[GEN ** 39] == 1:
            f[5] = z + 21 + al * hv + al3 * r[GEN ** 40]
        else:
            f[5] = 1
        pr[ig * GEN] = pr[ig] * f[0] * f[1] * f[2] * f[3] * f[4] * f[5]
    pq[1] = pr[nv]
    for ig in mul_range(1, np):
        r = pb * ig ** 16
        f = StackBuf(1)
        if r[GEN ** 2] == 1:
            f[0] = z + 19 + al * va_hr(al, r, 3)
        else:
            f[0] = z + 19 + al * va_hr(al, r, 10)
        pq[ig * GEN] = pq[ig] * f[0]
    return pq[np]


# ------------------------------------------------------------------------ the evidence's lookups


def va_rec(vr, nv, v0, v1):
    # The vault's record, or the zero record (every fact missing).
    j, f = va_find(vr, 64, nv, v0, v1)
    return vr * j ** 64


def va_side(r):
    # vault_side: the side's fact (missing, or 0, or its first Invalid's code). (bad, code, missing)
    w = r[GEN ** 37]
    c = r[GEN ** 38]
    ok = va_eq1(c, 1)
    return w * (1 + ok), TAB[c], 1 + w


def va_fold(r):
    # fold_of: missing (none, or a needed leaf missing), or 0, or the Invalid's code. (bad, code, missing)
    h = r[GEN ** 39]
    c = r[GEN ** 40]
    lm = va_eq1(c, GEN ** 255)
    ok = va_eq1(c, 1)
    miss = 1 + h * (1 + lm)
    return (1 + miss) * (1 + ok), TAB[c], miss


def va_market(r):
    # market_of(v) after the state: (bad, code, missing) for terms that are not a market.
    th = r[GEN ** 32]
    k0, k1, k2, k3 = va_bits4(r[GEN ** 21])
    c = k1 * VC_NOT_MARKET + k2 * VC_POLICY + k3 * VC_TERMS
    return th * (1 + k0), c, 1 + th


def va_tokens(d, dc, dm, r):
    # vault_tokens_permitted(core) over the core's vault's record, as a `?` chain.
    sh = r[GEN ** 20]
    so = r[GEN ** 2]
    d, dc, dm = va_sm(d, dc, dm, 1 + sh)
    d, dc, dm = va_si(d, dc, dm, 1 + so, VC_CLASS)
    th = r[GEN ** 32]
    d, dc, dm = va_sm(d, dc, dm, 1 + th)
    k0, k1, k2, k3 = va_bits4(r[GEN ** 21])
    d, dc, dm = va_si(d, dc, dm, 1 + k2, VC_POLICY)
    d, dc, dm = va_si(d, dc, dm, 1 + k3, VC_TERMS)
    me = k0 + k1
    h0 = r[GEN ** 33]
    a0, a1, a2 = va_bits3(r[GEN ** 34])
    d, dc, dm = va_sm(d, dc, dm, me * (1 + h0))
    d, dc, dm = va_si(d, dc, dm, 1 + me * h0 * a1, VC_PARSE)
    d, dc, dm = va_si(d, dc, dm, 1 + me * h0 * a2, VC_TRANSFER)
    h1 = r[GEN ** 35]
    b0, b1, b2 = va_bits3(r[GEN ** 36])
    d, dc, dm = va_sm(d, dc, dm, k0 * (1 + h1))
    d, dc, dm = va_si(d, dc, dm, 1 + k0 * h1 * b1, VC_PARSE)
    d, dc, dm = va_si(d, dc, dm, 1 + k0 * h1 * b2, VC_TRANSFER)
    return d, dc, dm


# ------------------------------------------------------------------------ the trader's balances


def va_named(kb, hd, nm, nn, pb, np, nk):
    # trader_pre_balances' loop over the named addresses: each pre-balance held, decoding and this trader's, keyed
    # (nk: key, token, amount, stride 8). (invalid, its code, missing): the first Invalid of the loop, or a missing one.
    ac = HeapBuf(nn ** 3 * GEN ** 3)
    ac[1] = 0
    ac[GEN] = 0
    ac[GEN ** 2] = 0
    for jg in mul_range(1, nn):
        a = nm * jg ** 2
        x = ac * jg ** 3
        y = x * GEN ** 3
        jp, fp = va_find(pb, 16, np, a[1], a[GEN])
        r = pb * jp ** 16
        k = nk * jg ** 8
        fd = StackBuf(3)
        fd[0] = fp
        fd[1] = fp * (1 + r[GEN ** 2])
        fd[2] = 1 + fp
        t = StackBuf(1)
        if fd[1] == 1:
            t[0] = va_eq2(r[GEN ** 3], r[GEN ** 4], hd[1], hd[GEN]) * va_eq2(r[GEN ** 5], r[GEN ** 6], hd[GEN ** 2], hd[GEN ** 3])
        else:
            t[0] = 0
        if t[0] == 1:
            b0, b1 = va_bkey(kb, hd[1], hd[GEN], hd[GEN ** 2], hd[GEN ** 3], r[GEN ** 7], r[GEN ** 8])
            k[1] = b0
            k[GEN] = b1
            k[GEN ** 2] = r[GEN ** 7]
            k[GEN ** 3] = r[GEN ** 8]
            k[GEN ** 4] = r[GEN ** 9]
        else:
            for i in unroll(0, 5):
                k[GEN ** i] = 0
        s1, c1 = va_note(x[1], x[GEN], 1 + fd[0] * (1 + fd[1]), VC_PB_DECODE)
        s2, c2 = va_note(s1, c1, 1 + fd[1] * (1 + t[0]), VC_PB_TRADER)
        y[1] = s2
        y[GEN] = c2
        y[GEN ** 2] = x[GEN ** 2] + (1 + x[GEN ** 2]) * fd[2]
    e = ac * nn ** 3
    return e[1], e[GEN], e[GEN ** 2]


def va_present(en, ne, pr):
    # Each entry's stated pre value present (a balance entry whose pre is not the absent leaf): pr[k], and g^count.
    pc = HeapBuf(ne * GEN)
    pc[1] = 1
    for kg in mul_range(1, ne):
        row = en * kg ** 16
        p = StackBuf(1)
        if row[1] == GEN ** 2:
            p[0] = 0
        else:
            p[0] = 1 + va_eq2(row[GEN ** 3], row[GEN ** 4], 0, 0)
        pr[kg] = p[0]
        pc[kg * GEN] = pc[kg] * (1 + p[0] * (1 + GEN))
    return pc[ne]


def va_held(en, ne, pr, nk, nn):
    # Each balance entry's key among the named keys exactly when its stated pre value is present: 1, or 0 (Core's
    # TraderPreBalanceSetNotExact) at the first that is not so, the rest unread.
    ok = HeapBuf(ne * GEN)
    ok[1] = 1
    for kg in mul_range(1, ne):
        row = en * kg ** 16
        o = StackBuf(1)
        if ok[kg] == 1:
            if row[1] != GEN ** 2:
                j, f = va_find(nk, 8, nn, row[GEN], row[GEN ** 2])
                o[0] = 1 + f + pr[kg]
            else:
                o[0] = 1
        else:
            o[0] = 0
        ok[kg * GEN] = o[0]
    return ok[ne]


def va_move(kb, hd, en, ne, pr, nk, nn, d, dc, dm, t0, t1, cred, deb):
    # One move of check_trader_balances (token t, credit, debit), as a `?` chain.
    s1 = HeapBuf(16)
    s2 = HeapBuf(16)
    o = StackBuf(3)
    if d == 0:
        k0, k1 = va_bkey(kb, hd[1], hd[GEN], hd[GEN ** 2], hd[GEN ** 3], t0, t1)
        je, fe = va_ekey(en, ne, k0, k1)
        x = StackBuf(3)
        if fe == 1:
            row = en * je ** 16
            p = pr[je]
            q = StackBuf(4)
            if p == 1:
                jn = va_get(nk, 8, nn, k0, k1)
                h = nk * jn ** 8
                q[0] = va_eq2(h[GEN ** 2], h[GEN ** 3], t0, t1)
                q[3] = h[GEN ** 4]
                v0, v1 = va_bval(kb, h[GEN ** 2], h[GEN ** 3], va_be(va_dig(h[GEN ** 4])))
                q[1] = v0
                q[2] = v1
            else:
                q[0] = 1
                q[1] = 0
                q[2] = 0
                q[3] = 0
            d2, dc2, dm2 = va_si(d, dc, dm, q[0], VC_LEAF_PRE)
            hd2 = va_dig(q[3])
            c1 = va_add(hd2, va_dig(cred), 1, s1)
            c2 = va_add(s1, va_not(va_dig(deb)), GEN, s2)
            bad = va_cbit(c1) + (1 + va_cbit(c1)) * (1 + va_cbit(c2))
            d3, dc3, dm3 = va_si(d2, dc2, dm2, 1 + bad, VC_CHECKED)
            lp = StackBuf(1)
            if d3 == 0:
                if p == 1:
                    lp[0] = va_eq2(row[GEN ** 3], row[GEN ** 4], q[1], q[2])
                else:
                    lp[0] = 1
            else:
                lp[0] = 1
            d4, dc4, dm4 = va_si(d3, dc3, dm3, lp[0], VC_LEAF_PRE)
            lq = StackBuf(1)
            if d4 == 0:
                im, ird, irl = va_bits3(row[1])
                g0 = row[GEN ** 5] + ird * (row[GEN ** 5] + row[GEN ** 3])
                g1 = row[GEN ** 6] + ird * (row[GEN ** 6] + row[GEN ** 4])
                az = va_eq1(va_pat(s2), 0)
                w = StackBuf(2)
                if az == 1:
                    w[0] = 0
                    w[1] = 0
                else:
                    w0, w1 = va_bval(kb, t0, t1, va_be(s2))
                    w[0] = w0
                    w[1] = w1
                lq[0] = va_eq2(g0, g1, w[0], w[1])
            else:
                lq[0] = 1
            d5, dc5, dm5 = va_si(d4, dc4, dm4, lq[0], VC_LEAF_POST)
            x[0] = d5
            x[1] = dc5
            x[2] = dm5
        else:
            d1, dc1, dm1 = va_si(d, dc, dm, 0, VC_WRITE_SET)
            x[0] = d1
            x[1] = dc1
            x[2] = dm1
        o[0] = x[0]
        o[1] = x[1]
        o[2] = x[2]
    else:
        o[0] = d
        o[1] = dc
        o[2] = dm
    return o[0], o[1], o[2]


def va_balances(kb, hd, en, ne, nm, nn, pb, np, mv, nmv, want):
    # trader_pre_balances(..).and_then(|pre| check_trader_balances(.., moves, rels)), as a `?` chain: mv holds the
    # moves (token, credit, debit; stride 4), nmv = g^(their count), want = g^(moves + relationships).
    pr = HeapBuf(ne)
    nk = HeapBuf(nn ** 8 * GEN ** 8)
    u = HeapBuf(nmv ** 3 * GEN ** 3)
    pc = va_present(en, ne, pr)
    d, dc, dm = va_si(0, 0, 0, va_eq1(pc, nn), VC_PB_SET)
    o = StackBuf(3)
    if d == 0:
        ni, nc, nmi = va_named(kb, hd, nm, nn, pb, np, nk)
        d1, dc1, dm1 = va_si(d, dc, dm, 1 + ni, nc)
        d2, dc2, dm2 = va_sm(d1, dc1, dm1, nmi)
        q = StackBuf(3)
        if d2 == 0:
            hk = va_held(en, ne, pr, nk, nn)
            d3, dc3, dm3 = va_si(d2, dc2, dm2, hk, VC_PB_SET)
            d4, dc4, dm4 = va_si(d3, dc3, dm3, va_eq1(ne, want), VC_WRITE_SET)
            u[1] = d4
            u[GEN] = dc4
            u[GEN ** 2] = dm4
            for ig in mul_range(1, nmv):
                x = u * ig ** 3
                y = x * GEN ** 3
                m = mv * ig ** 4
                e0, e1, e2 = va_move(kb, hd, en, ne, pr, nk, nn, x[1], x[GEN], x[GEN ** 2], m[1], m[GEN], m[GEN ** 2], m[GEN ** 3])
                y[1] = e0
                y[GEN] = e1
                y[GEN ** 2] = e2
            f = u * nmv ** 3
            q[0] = f[1]
            q[1] = f[GEN]
            q[2] = f[GEN ** 2]
        else:
            q[0] = d2
            q[1] = dc2
            q[2] = dm2
        o[0] = q[0]
        o[1] = q[1]
        o[2] = q[2]
    else:
        o[0] = d
        o[1] = dc
        o[2] = dm
    return o[0], o[1], o[2]


# ------------------------------------------------------------------------ the rule


def va_realize(s, a, hd, tt):
    fo = tt[GEN ** 9]
    e = StackBuf(1)
    if fo == 1:
        e[0] = va_eq2(tt[GEN ** 10], tt[GEN ** 11], hd[GEN ** 9], hd[GEN ** 10])
    else:
        e[0] = 0
    s, a = va_note(s, a, fo, VC_NO_FOLD)
    s, a = va_note(s, a, 1 + fo * (1 + e[0]), VC_REALIZE)
    return s, a


def va_coreref(bd, trp, cfp, tt, lg, nl, cr, co, nh, ncr, nc, isw):
    # check_settlement_core_references, as a `?` chain (trp, cfp: B's T° and V° references).
    d, dc, dm = va_si(0, 0, 0, va_eq2(trp[1], trp[GEN], tt[GEN ** 7], tt[GEN ** 8]), VC_CREF)
    o = StackBuf(3)
    if isw == 1:
        e = StackBuf(2)
        if d == 0:
            e[0] = va_eq1(ncr, nc) * va_eq1(ncr, nh)
        else:
            e[0] = 1
        d1, dc1, dm1 = va_si(d, dc, dm, e[0], VC_CREF)
        if d1 == 0:
            if nh != 1:
                e[1] = va_eq2(cr[1], cr[GEN], co[GEN ** 10], co[GEN ** 11])
            else:
                e[1] = 1
        else:
            e[1] = 1
        d2, dc2, dm2 = va_si(d1, dc1, dm1, e[1], VC_CREF)
        f = StackBuf(1)
        if d2 == 0:
            if nh == GEN ** 2:
                f[0] = va_eq2(cr[GEN ** 2], cr[GEN ** 3], co[GEN ** 26], co[GEN ** 27])
            else:
                f[0] = 1
        else:
            f[0] = 1
        d3, dc3, dm3 = va_si(d2, dc2, dm2, f[0], VC_CREF)
        o[0] = d3
        o[1] = dc3
        o[2] = dm3
    else:
        e = StackBuf(5)
        if d == 0:
            e[0] = va_eq1(nc, GEN) * va_eq2(cfp[1], cfp[GEN], co[GEN ** 10], co[GEN ** 11])
        else:
            e[0] = 1
        d1, dc1, dm1 = va_si(d, dc, dm, e[0], VC_CREF)
        if d1 == 0:
            e[1] = va_eq2(co[1], co[GEN], bd[GEN], bd[GEN ** 2])
        else:
            e[1] = 1
        d2, dc2, dm2 = va_si(d1, dc1, dm1, e[1], VC_CREF)
        jl = StackBuf(1)
        if d2 == 0:
            j, f = va_find(lg, 8, nl, bd[GEN], bd[GEN ** 2])
            jl[0] = j
            e[2] = f
        else:
            jl[0] = 1
            e[2] = 1
        d3, dc3, dm3 = va_si(d2, dc2, dm2, e[2], VC_LEGS)
        if d3 == 0:
            p = lg * jl[0] ** 8
            e[3] = va_eq2(bd[GEN ** 3], bd[GEN ** 4], p[GEN ** 2], p[GEN ** 3]) * va_eq2(bd[GEN ** 5], bd[GEN ** 6], p[GEN ** 4], p[GEN ** 5])
        else:
            e[3] = 1
        d4, dc4, dm4 = va_si(d3, dc3, dm3, e[3], VC_CREF)
        if d4 == 0:
            e[4] = va_eq2(co[GEN ** 2], co[GEN ** 3], bd[GEN ** 3], bd[GEN ** 4])
        else:
            e[4] = 1
        d5, dc5, dm5 = va_si(d4, dc4, dm4, e[4], VC_CREF)
        o[0] = d5
        o[1] = dc5
        o[2] = dm5
    return o[0], o[1], o[2]


def va_hop_legs(s, a, hd, lg, nl, h):
    # The hop's leg is P's: (s, a).
    j, f = va_find(lg, 8, nl, h[1], h[GEN])
    e = StackBuf(1)
    if f == 1:
        p = lg * j ** 8
        e[0] = va_eq2(p[GEN ** 2], p[GEN ** 3], h[GEN ** 2], h[GEN ** 3]) * va_eq2(p[GEN ** 4], p[GEN ** 5], h[GEN ** 4], h[GEN ** 5])
    else:
        e[0] = 0
    s, a = va_note(s, a, e[0], VC_LEGS)
    return s, a


def va_hop_core(s, a, m, hd, co, nc, vr, nv, h):
    # The hop's core, its vault's state, terms and side, the core's fold: (s, a, m).
    j, f = va_find(co, 16, nc, h[1], h[GEN])
    o = StackBuf(3)
    if f == 1:
        c = co * j ** 16
        x = va_eq2(c[GEN ** 4], c[GEN ** 5], hd[1], hd[GEN]) * va_eq2(c[GEN ** 6], c[GEN ** 7], hd[GEN ** 2], hd[GEN ** 3])
        s1, a1 = va_note(s, a, x, VC_CORE_ID)
        y = va_eq2(c[GEN ** 2], c[GEN ** 3], h[GEN ** 2], h[GEN ** 3])
        s2, a2 = va_note(s1, a1, y, VC_LEGS)
        r = va_rec(vr, nv, h[1], h[GEN])
        sh = r[GEN ** 20]
        so = r[GEN ** 2]
        st = sh * (1 + so)
        q = StackBuf(5)
        if st == 1:
            q[0] = va_eq1(r[GEN ** 19], 1)
            q[1] = va_eq2(r[GEN ** 14], r[GEN ** 15], hd[GEN ** 7], hd[GEN ** 8])
            mb, mc, mm = va_market(r)
            q[2] = mb
            q[3] = mc
            q[4] = mm
        else:
            q[0] = 1
            q[1] = 1
            q[2] = 0
            q[3] = 0
            q[4] = 0
        s3, a3 = va_note(s2, a2, 1 + sh * so, VC_CLASS)
        s4, a4 = va_note(s3, a3, q[0], VC_ACTIVE)
        s5, a5 = va_note(s4, a4, q[1], VC_SCOPE)
        mk = st * (1 + q[2]) * (1 + q[4])
        w = StackBuf(3)
        if mk == 1:
            wb, wc, wm = va_side(r)
            w[0] = wb
            w[1] = wc
            w[2] = wm
        else:
            w[0] = 0
            w[1] = 0
            w[2] = 0
        s6, a6 = va_note(s5, a5, 1 + q[2], q[3])
        s7, a7 = va_note(s6, a6, 1 + w[0], w[1])
        m1 = m + (1 + m) * (1 + sh + st * q[4] + mk * w[2])
        fb, fc, fm = va_fold(r)
        s8, a8 = va_note(s7, a7, 1 + fb, fc)
        o[0] = s8
        o[1] = a8
        o[2] = m1 + (1 + m1) * fm
    else:
        s1, a1 = va_note(s, a, 0, VC_LEGS)
        o[0] = s1
        o[1] = a1
        o[2] = m
    return o[0], o[1], o[2]


def va_hop_base(s, a, hd, en, ne, co, nc, h):
    # The hop's relationship base: (s, a).
    j, f = va_lastrel(en, ne, h[1], h[GEN])
    o = StackBuf(2)
    if f == 1:
        e = en * j ** 16
        x = va_eq2(e[GEN], e[GEN ** 2], hd[1], hd[GEN]) * va_eq2(e[GEN ** 3], e[GEN ** 4], hd[GEN ** 2], hd[GEN ** 3])
        s1, a1 = va_note(s, a, x, VC_CORE_ID)
        jc, fc = va_find(co, 16, nc, h[1], h[GEN])
        y = StackBuf(1)
        if fc == 1:
            c = co * jc ** 16
            y[0] = va_eq2(c[GEN ** 8], c[GEN ** 9], e[GEN ** 7], e[GEN ** 8])
        else:
            y[0] = 1
        s2, a2 = va_note(s1, a1, fc, VC_LEGS)
        s3, a3 = va_note(s2, a2, y[0], VC_REL_BASE)
        o[0] = s3
        o[1] = a3
    else:
        s1, a1 = va_note(s, a, 0, VC_WRITE_SET)
        o[0] = s1
        o[1] = a1
    return o[0], o[1]


def va_swap(kb, s, a, m, hd, bd, tt, lg, nl, hp, nh, en, ne, co, nc, nm, nn, vr, nv, pb, np):
    # validate_swap: (s, a, m).
    si = HeapBuf(16)
    so = HeapBuf(16)
    u = HeapBuf(nh ** 2 * GEN ** 2)
    v = HeapBuf(nh ** 3 * GEN ** 3)
    w = HeapBuf(nh ** 2 * GEN ** 2)
    mv = HeapBuf(8)
    s, a = va_note(s, a, 1 + va_eq2(bd[GEN], bd[GEN ** 2], bd[GEN ** 4], bd[GEN ** 5]), VC_CHAIN)
    h0 = hp
    h1 = hp * GEN ** 16
    hl = hp * (nh / GEN) ** 16
    sp = StackBuf(1)
    if nh == GEN ** 2:
        sp[0] = va_eq2(h0[GEN ** 6], h0[GEN ** 7], bd[GEN], bd[GEN ** 2]) * va_eq2(h0[GEN ** 9], h0[GEN ** 10], bd[GEN ** 4], bd[GEN ** 5]) * va_eq2(h1[GEN ** 6], h1[GEN ** 7], bd[GEN], bd[GEN ** 2]) * va_eq2(h1[GEN ** 9], h1[GEN ** 10], bd[GEN ** 4], bd[GEN ** 5])
    else:
        sp[0] = 0
    o = StackBuf(3)
    r = StackBuf(3)
    if sp[0] == 1:
        ci = va_add(va_dig(h0[GEN ** 8]), va_dig(h1[GEN ** 8]), 1, si)
        cu = va_add(va_dig(h0[GEN ** 11]), va_dig(h1[GEN ** 11]), 1, so)
        ov = va_cbit(ci) + va_cbit(cu) + va_cbit(ci) * va_cbit(cu)
        q = StackBuf(1)
        if ov == 0:
            q[0] = va_eq1(va_pat(si), bd[GEN ** 3]) * va_eq1(va_pat(so), bd[GEN ** 6])
        else:
            q[0] = 1
        s1, a1 = va_note(s, a, 1 + ov, VC_CHECKED)
        s2, a2 = va_note(s1, a1, q[0], VC_SPLIT)
        r[0] = s2
        r[1] = a2
        r[2] = 1
    else:
        if nh != 1:
            x = va_eq2(h0[GEN ** 6], h0[GEN ** 7], bd[GEN], bd[GEN ** 2]) * va_eq1(h0[GEN ** 8], bd[GEN ** 3])
            s1, a1 = va_note(s, a, x, VC_CHAIN)
            y = va_eq2(hl[GEN ** 9], hl[GEN ** 10], bd[GEN ** 4], bd[GEN ** 5]) * va_eq1(hl[GEN ** 11], bd[GEN ** 6])
            s2, a2 = va_note(s1, a1, y, VC_CHAIN)
            wn = StackBuf(1)
            if nh == GEN ** 2:
                wn[0] = va_eq2(h0[GEN ** 9], h0[GEN ** 10], h1[GEN ** 6], h1[GEN ** 7]) * va_eq1(h0[GEN ** 11], h1[GEN ** 8])
            else:
                wn[0] = 1
            s3, a3 = va_note(s2, a2, wn[0], VC_CHAIN)
            r[0] = s3
            r[1] = a3
            r[2] = 1
        else:
            s1, a1 = va_note(s, a, 0, VC_CHAIN)
            r[0] = s1
            r[1] = a1
            r[2] = 0
    if r[2] == 1:
        s, a = va_note(r[0], r[1], va_eq1(nl, nh), VC_LEGS)
        u[1] = s
        u[GEN] = a
        for ig in mul_range(1, nh):
            x = u * ig ** 2
            e0, e1 = va_hop_legs(x[1], x[GEN], hd, lg, nl, hp * ig ** 16)
            x[GEN ** 2] = e0
            x[GEN ** 3] = e1
        f = u * nh ** 2
        v[1] = f[1]
        v[GEN] = f[GEN]
        v[GEN ** 2] = m
        for ig in mul_range(1, nh):
            x = v * ig ** 3
            e0, e1, e2 = va_hop_core(x[1], x[GEN], x[GEN ** 2], hd, co, nc, vr, nv, hp * ig ** 16)
            x[GEN ** 3] = e0
            x[GEN ** 4] = e1
            x[GEN ** 5] = e2
        g = v * nh ** 3
        s, a = va_note(g[1], g[GEN], va_eq1(va_relcount(en, ne), nh), VC_WRITE_SET)
        w[1] = s
        w[GEN] = a
        for ig in mul_range(1, nh):
            x = w * ig ** 2
            e0, e1 = va_hop_base(x[1], x[GEN], hd, en, ne, co, nc, hp * ig ** 16)
            x[GEN ** 2] = e0
            x[GEN ** 3] = e1
        k = w * nh ** 2
        mv[1] = bd[GEN ** 4]
        mv[GEN] = bd[GEN ** 5]
        mv[GEN ** 2] = bd[GEN ** 6]
        mv[GEN ** 3] = 0
        mv[GEN ** 4] = bd[GEN]
        mv[GEN ** 5] = bd[GEN ** 2]
        mv[GEN ** 6] = 0
        mv[GEN ** 7] = bd[GEN ** 3]
        d, dc, dm = va_balances(kb, hd, en, ne, nm, nn, pb, np, mv, GEN ** 2, nh * GEN ** 2)
        s2, a2, m2 = va_res(k[1], k[GEN], g[GEN ** 2], d, dc, dm)
        s3, a3 = va_realize(s2, a2, hd, tt)
        o[0] = s3
        o[1] = a3
        o[2] = m2
    else:
        o[0] = r[0]
        o[1] = r[1]
        o[2] = m
    return o[0], o[1], o[2]


def va_relationship(s, a, hd, bd, en, ne, co):
    # The close's and the release's relationship with the vault: (s, a).
    j, f = va_lastrel(en, ne, bd[GEN], bd[GEN ** 2])
    o = StackBuf(2)
    if f == 1:
        e = en * j ** 16
        x = va_eq2(e[GEN], e[GEN ** 2], hd[1], hd[GEN]) * va_eq2(e[GEN ** 3], e[GEN ** 4], hd[GEN ** 2], hd[GEN ** 3])
        s1, a1 = va_note(s, a, x, VC_CORE_ID)
        y = va_eq2(co[GEN ** 4], co[GEN ** 5], hd[1], hd[GEN]) * va_eq2(co[GEN ** 6], co[GEN ** 7], hd[GEN ** 2], hd[GEN ** 3])
        s2, a2 = va_note(s1, a1, y, VC_CORE_ID)
        w = va_eq2(co[GEN ** 8], co[GEN ** 9], e[GEN ** 7], e[GEN ** 8])
        s3, a3 = va_note(s2, a2, w, VC_REL_BASE)
        o[0] = s3
        o[1] = a3
    else:
        s1, a1 = va_note(s, a, 0, VC_WRITE_SET)
        o[0] = s1
        o[1] = a1
    return o[0], o[1]


def va_terminal(kb, s, a, m, hd, bd, tt, lg, nl, en, ne, co, nm, nn, vr, nv, pb, np, rel):
    # validate_close (rel 0) and validate_release (rel 1), each in Core's order: (s, a, m).
    mr = HeapBuf(4)
    mc8 = HeapBuf(8)
    x = va_eq1(nl, GEN) * va_eq2(lg[1], lg[GEN], bd[GEN], bd[GEN ** 2])
    s, a = va_note(s, a, x, VC_LEGS)
    r = va_rec(vr, nv, bd[GEN], bd[GEN ** 2])
    sh = r[GEN ** 20]
    so = r[GEN ** 2]
    st = sh * (1 + so)
    m = m + (1 + m) * (1 + sh)
    s, a = va_note(s, a, 1 + sh * so, VC_CLASS)
    q = StackBuf(5)
    if st == 1:
        if rel == 0:
            q[0] = va_eq2(hd[1], hd[GEN], r[GEN ** 3], r[GEN ** 4]) * va_eq2(hd[GEN ** 2], hd[GEN ** 3], r[GEN ** 5], r[GEN ** 6])
        else:
            q[0] = 1
        i0, i1 = va_vid(kb, r[GEN ** 3], r[GEN ** 4], r[GEN ** 5], r[GEN ** 6], va_be(va_dig(r[GEN ** 7])))
        q[1] = va_eq2(i0, i1, bd[GEN], bd[GEN ** 2])
        q[2] = va_eq2(r[GEN ** 14], r[GEN ** 15], hd[GEN ** 7], hd[GEN ** 8])
        q[3] = va_eq1(r[GEN ** 19], 1)
        if rel == 0:
            q[4] = va_eq1(bd[GEN ** 8], r[GEN ** 17]) * va_eq1(bd[GEN ** 9], r[GEN ** 18])
        else:
            q[4] = (1 + va_eq1(bd[GEN ** 14], 0)) * va_eq1(r[GEN ** 17], bd[GEN ** 14]) * va_eq1(r[GEN ** 18], 0)
    else:
        for i in unroll(0, 5):
            q[i] = 1
    s, a = va_note(s, a, q[0], VC_OWNER)
    s, a = va_note(s, a, q[1], VC_VAULT_ID)
    s, a = va_note(s, a, q[2], VC_SCOPE)
    s, a = va_note(s, a, q[3], VC_ACTIVE)
    s, a = va_note(s, a, q[4], VC_CLOSE * (1 + rel) + VC_WHOLE * rel)
    # The release's terms and balances come before its core; the close's after.
    tr = StackBuf(3)
    if rel * st == 1:
        th = r[GEN ** 32]
        k0, k1, k2, k3 = va_bits4(r[GEN ** 21])
        mt = 1 + th
        bad = th * (1 + k1)
        code = k0 * VC_NOT_ESCROW + k2 * VC_POLICY + k3 * VC_TERMS
        s1, a1 = va_note(s, a, 1 + bad, code)
        e = StackBuf(4)
        if th * k1 == 1:
            e[0] = va_eq2(r[GEN ** 24], r[GEN ** 25], bd[GEN ** 7], bd[GEN ** 8])
            fd = r[GEN ** 27]
            if fd == 1:
                e[1] = va_eq2(r[GEN ** 28], r[GEN ** 29], hd[1], hd[GEN]) * va_eq2(r[GEN ** 30], r[GEN ** 31], hd[GEN ** 2], hd[GEN ** 3])
            else:
                e[1] = 1
            mr[1] = r[GEN ** 22]
            mr[GEN] = r[GEN ** 23]
            mr[GEN ** 2] = bd[GEN ** 14]
            mr[GEN ** 3] = 0
            d, dc, dm = va_balances(kb, hd, en, ne, nm, nn, pb, np, mr, GEN, GEN ** 2)
            s2, a2 = va_note(s1, a1, e[0], VC_CELL)
            s3, a3 = va_note(s2, a2, fd, VC_NO_BRANCH)
            s4, a4 = va_note(s3, a3, e[1], VC_RECIPIENT)
            s5, a5, m5 = va_res(s4, a4, m, d, dc, dm)
            tr[0] = s5
            tr[1] = a5
            tr[2] = m5
        else:
            tr[0] = s1
            tr[1] = a1
            tr[2] = m + (1 + m) * mt
    else:
        tr[0] = s
        tr[1] = a
        tr[2] = m
    s = tr[0]
    a = tr[1]
    m = tr[2]
    cs = StackBuf(3)
    if st == 1:
        y = va_eq2(co[1], co[GEN], bd[GEN], bd[GEN ** 2])
        s1, a1 = va_note(s, a, y, VC_LEGS)
        cr = va_rec(vr, nv, co[1], co[GEN])
        wb, wc, wm = va_side(cr)
        s2, a2 = va_note(s1, a1, 1 + wb, wc)
        cs[0] = s2
        cs[1] = a2
        cs[2] = m + (1 + m) * wm
    else:
        cs[0] = s
        cs[1] = a
        cs[2] = m
    s = cs[0]
    a = cs[1]
    m = cs[2]
    fr = va_rec(vr, nv, co[1], co[GEN])
    fb, fc, fm = va_fold(fr)
    s, a = va_note(s, a, 1 + fb, fc)
    m = m + (1 + m) * fm
    cl = StackBuf(3)
    if (1 + rel) * st == 1:
        mb, mc, mm = va_market(r)
        s1, a1 = va_note(s, a, 1 + mb, mc)
        e = StackBuf(3)
        if (1 + mb) * (1 + mm) == 1:
            mc8[1] = r[GEN ** 22]
            mc8[GEN] = r[GEN ** 23]
            mc8[GEN ** 2] = bd[GEN ** 8]
            mc8[GEN ** 3] = 0
            mc8[GEN ** 4] = r[GEN ** 24]
            mc8[GEN ** 5] = r[GEN ** 25]
            mc8[GEN ** 6] = bd[GEN ** 9]
            mc8[GEN ** 7] = 0
            d, dc, dm = va_balances(kb, hd, en, ne, nm, nn, pb, np, mc8, GEN ** 2, GEN ** 3)
            s2, a2, m2 = va_res(s1, a1, m, d, dc, dm)
            e[0] = s2
            e[1] = a2
            e[2] = m2
        else:
            e[0] = s1
            e[1] = a1
            e[2] = m + (1 + m) * mm
        cl[0] = e[0]
        cl[1] = e[1]
        cl[2] = e[2]
    else:
        cl[0] = s
        cl[1] = a
        cl[2] = m
    s, a = va_relationship(cl[0], cl[1], hd, bd, en, ne, co)
    s, a = va_realize(s, a, hd, tt)
    return s, a, cl[2]


def va_rule(kb, hd, bd, tt, lg, hp, cr, en, co, nm, vr, pb, ns, mb):
    # Core's conjunction, setups aside, in Core's order: (s, a, m), s whether an Invalid was found, a its code, m
    # whether a fact was missing.
    one = HeapBuf(16)
    ps = HeapBuf(16)
    nl = ns[1]
    nh = ns[GEN]
    ncr = ns[GEN ** 2]
    ne = ns[GEN ** 3]
    nc = ns[GEN ** 4]
    nn = ns[GEN ** 5]
    nv = ns[GEN ** 6]
    np = ns[GEN ** 7]
    isw, icl, irl = va_bits3(bd[1])
    # B's T° reference and V° reference: a swap's at 8, a close's at 10 and 12, a release's at 15 and 17.
    of = StackBuf(2)
    if isw == 1:
        of[0] = GEN ** 8
        of[1] = GEN ** 8
    elif icl == 1:
        of[0] = GEN ** 10
        of[1] = GEN ** 12
    else:
        of[0] = GEN ** 15
        of[1] = GEN ** 17
    trp = bd * of[0]
    cfp = bd * of[1]
    # Admissible: at most ROUTE_MAX_LEGS hops; a close's owner authority the activated one.
    tm = hint_witness("va_b")
    assert tm * tm == tm
    if tm == 1:
        assert isw == 1
        assert log(nh / GEN ** 3) < VA_MAX_LEGS
    else:
        assert log(nh) < 3
    o = StackBuf(3)
    if tm == 1:
        o[0] = 1
        o[1] = VC_TOO_MANY
        o[2] = 0
    else:
        s, a = va_note(0, 0, 1 + icl * (1 + bd[GEN ** 7]), VC_AUTHORITY)
        pd = va_dig(hd[GEN ** 4])
        for k in unroll(0, 16):
            one[GEN ** k] = 1
        pc = va_add(pd, one, GEN, ps)
        x = va_eq2(tt[1], tt[GEN], hd[1], hd[GEN]) * va_eq2(tt[GEN ** 2], tt[GEN ** 3], hd[GEN ** 2], hd[GEN ** 3])
        y = (1 + va_cbit(pc)) * va_eq1(va_pat(ps), tt[GEN ** 4])
        s, a = va_note(s, a, x * y, VC_CORE_ID)
        s, a = va_note(s, a, va_eq2(tt[GEN ** 5], tt[GEN ** 6], hd[GEN ** 5], hd[GEN ** 6]), VC_VOID)
        # Whether the closure carries P's parent reference: the exercise's parent bit, an operation element (tag 11).
        s, a = va_note(s, a, mb, VC_PARENT)
        d, dc, dm = va_coreref(bd, trp, cfp, tt, lg, nl, cr, co, nh, ncr, nc, isw)
        s, a, m = va_res(s, a, 0, d, dc, dm)
        # vault_tokens_permitted for every core (one a leg: at most two).
        d, dc, dm = va_tokens(0, 0, 0, va_rec(vr, nv, co[1], co[GEN]))
        s, a, m = va_res(s, a, m, d, dc, dm)
        t2 = StackBuf(3)
        if nc == GEN ** 2:
            c1 = co * GEN ** 16
            e0, e1, e2 = va_tokens(0, 0, 0, va_rec(vr, nv, c1[1], c1[GEN]))
            t2[0] = e0
            t2[1] = e1
            t2[2] = e2
        else:
            t2[0] = 0
            t2[1] = 0
            t2[2] = 0
        s, a, m = va_res(s, a, m, t2[0], t2[1], t2[2])
        b = StackBuf(3)
        if isw == 1:
            e0, e1, e2 = va_swap(kb, s, a, m, hd, bd, tt, lg, nl, hp, nh, en, ne, co, nc, nm, nn, vr, nv, pb, np)
            b[0] = e0
            b[1] = e1
            b[2] = e2
        else:
            e0, e1, e2 = va_terminal(kb, s, a, m, hd, bd, tt, lg, nl, en, ne, co, nm, nn, vr, nv, pb, np, irl)
            b[0] = e0
            b[1] = e1
            b[2] = e2
        o[0] = b[0]
        o[1] = b[1]
        o[2] = b[2]
    return o[0], o[1], o[2]


def va_segment():
    # One proof: the operation's and the evidence's values, Core's verdict over them, F_val.
    ns = HeapBuf(8)
    hint_witness(ns[0:8], "va_n")
    nl = ns[1]
    nh = ns[GEN]
    ncr = ns[GEN ** 2]
    ne = ns[GEN ** 3]
    nc = ns[GEN ** 4]
    nn = ns[GEN ** 5]
    nv = ns[GEN ** 6]
    np = ns[GEN ** 7]
    assert log(nl) < VA_MAX_LEGS
    assert log(nh) < VA_MAX_LEGS
    assert log(ncr) < VA_MAX_LEGS
    assert log(ne) < VA_MAX_ENTRIES
    assert log(nc) < VA_MAX_LEGS
    assert log(nn) < VA_MAX_NAMED
    assert log(nv) < VA_MAX_FACTS
    assert log(np) < VA_MAX_NAMED
    hd = HeapBuf(12)
    bd = HeapBuf(20)
    tt = HeapBuf(15)
    zz = HeapBuf(2)
    lg = HeapBuf(nl ** 8 * GEN ** 8)
    hp = HeapBuf(nh ** 16 * GEN ** 16)
    cr = HeapBuf(ncr ** 2 * GEN ** 2)
    en = HeapBuf(ne ** 16 * GEN ** 16)
    co = HeapBuf(nc ** 16 * GEN ** 16)
    nm = HeapBuf(nn ** 2 * GEN ** 2)
    vr = HeapBuf(nv ** 64 * GEN ** 64)
    pb = HeapBuf(np ** 16 * GEN ** 16)
    fb = HeapBuf(12)
    fp = HeapBuf(10)
    hint_witness(zz[0:2], "va_z")
    hint_witness(hd[0:12], "va_h")
    hint_witness(bd[0:20], "va_body")
    hint_witness(tt[0:15], "va_t")
    mb = hint_witness("va_m")
    assert mb * mb == mb
    z = zz[1]
    al = zz[GEN]
    for ig in mul_range(1, nl):
        e = ig ** 8
        hint_witness(lg[e : e + 6], "va_leg")
    for ig in mul_range(1, nh):
        e = ig ** 16
        hint_witness(hp[e : e + 12], "va_hop")
    for ig in mul_range(1, ncr):
        e = ig ** 2
        hint_witness(cr[e : e + 2], "va_cr")
    for ig in mul_range(1, ne):
        e = ig ** 16
        hint_witness(en[e : e + 9], "va_e")
        assert log(en[e]) < 3
    for ig in mul_range(1, nc):
        e = ig ** 16
        hint_witness(co[e : e + 12], "va_c")
    for ig in mul_range(1, nn):
        e = ig ** 2
        hint_witness(nm[e : e + 2], "va_nm")
    for ig in mul_range(1, nv):
        e = ig ** 64
        hint_witness(vr[e : e + 41], "va_v")
        r = vr * e
        va_bit(r[GEN ** 2])
        va_bit(r[GEN ** 20])
        assert r[GEN ** 2] * (1 + r[GEN ** 20]) == 0
        va_bit(r[GEN ** 32])
        assert log(r[GEN ** 21]) < 4
        va_bit(r[GEN ** 27])
        va_bit(r[GEN ** 33])
        assert log(r[GEN ** 34]) < 3
        va_bit(r[GEN ** 35])
        assert log(r[GEN ** 36]) < 3
        va_bit(r[GEN ** 37])
        assert log(r[GEN ** 38]) < 256
        va_bit(r[GEN ** 39])
        assert log(r[GEN ** 40]) < 256
    for ig in mul_range(1, np):
        e = ig ** 16
        hint_witness(pb[e : e + 10], "va_p")
        va_bit(pb[e * GEN ** 2])
    # The zero rows: what a lookup that finds nothing reads.
    zl = lg * nl ** 8
    for i in unroll(0, 6):
        zl[GEN ** i] = 0
    zh = hp * nh ** 16
    for i in unroll(0, 12):
        zh[GEN ** i] = 0
    zc = co * nc ** 16
    for i in unroll(0, 12):
        zc[GEN ** i] = 0
    zv = vr * nv ** 64
    for i in unroll(0, 41):
        if const(i == 21):
            zv[GEN ** i] = 1
        elif const(i == 34):
            zv[GEN ** i] = 1
        elif const(i == 36):
            zv[GEN ** i] = 1
        elif const(i == 38):
            zv[GEN ** i] = 1
        elif const(i == 40):
            zv[GEN ** i] = 1
        else:
            zv[GEN ** i] = 0
    zp = pb * np ** 16
    for i in unroll(0, 10):
        zp[GEN ** i] = 0
    # The counts the values state are the hinted ones; the cores one a leg (Core's decode).
    assert hd[GEN ** 11] == nl
    assert tt[GEN ** 12] == ne
    assert tt[GEN ** 13] == nc
    assert tt[GEN ** 14] == nn
    assert log(bd[1]) < 3
    isw, icl, irl = va_bits3(bd[1])
    if isw == 1:
        assert bd[GEN ** 7] == nh
        assert bd[GEN ** 10] == ncr
        assert nh != 1
        assert nc == nh
    else:
        assert nh == 1
        assert ncr == 1
        assert nc == GEN
    if icl == 1:
        va_bit(bd[GEN ** 7])
    va_bit(tt[GEN ** 9])
    kb = va_consts()
    # FP_op.
    fp[1] = z + 1 + al * va_hr(al, hd, 12)
    fp[GEN] = va_fp_list(z, al, lg, 8, nl, 2, 6)
    bl = StackBuf(1)
    if isw == 1:
        bl[0] = (z + 3 + al * va_hr(al, bd, 11)) * va_fp_list(z, al, hp, 16, nh, 4, 12) * va_fp_list(z, al, cr, 2, ncr, 5, 2)
    elif icl == 1:
        bl[0] = z + 3 + al * va_hr(al, bd, 14)
    else:
        bl[0] = z + 3 + al * va_hr(al, bd, 19)
    fp[GEN ** 2] = bl[0]
    fp[GEN ** 3] = z + 6 + al * va_hr(al, tt, 15)
    fp[GEN ** 4] = va_fp_list(z, al, en, 16, ne, 7, 9)
    fp[GEN ** 5] = va_fp_list(z, al, co, 16, nc, 8, 12)
    fp[GEN ** 6] = va_fp_list(z, al, nm, 2, nn, 9, 2)
    fo = fp[1] * fp[GEN] * fp[GEN ** 2] * fp[GEN ** 3] * fp[GEN ** 4] * fp[GEN ** 5] * fp[GEN ** 6] * (z + 11 + al * mb)
    fe = va_fp_ev(z, al, vr, nv, pb, np)
    s, a, m = va_rule(kb, hd, bd, tt, lg, hp, cr, en, co, nm, vr, pb, ns, mb)
    # Core's Incomplete (a fact missing, no Invalid) has no verdict, so no proof.
    assert m * (1 + s) == 0
    fb[1] = 0
    fb[GEN] = VA_KFACT0
    fb[GEN ** 2] = VA_KFACT1
    fb[GEN ** 3] = z
    fb[GEN ** 4] = al
    fb[GEN ** 5] = 1 + s
    fb[GEN ** 6] = a
    fb[GEN ** 7] = fo
    fb[GEN ** 8] = fe
    # The release's outcome element horner(al, [o0, o1, o2, o3, g^len]) (zero for a swap or a close), for the carry's
    # ladder to hold to the terms' query or the duel's label; then g^branch.
    oe = StackBuf(1)
    if irl == 1:
        oe[0] = bd[GEN ** 9] + al * (bd[GEN ** 10] + al * (bd[GEN ** 11] + al * (bd[GEN ** 12] + al * bd[GEN ** 13])))
    else:
        oe[0] = 0
    fb[GEN ** 9] = oe[0]
    fb[GEN ** 10] = bd[1]
    fb[GEN ** 11] = 0
    e0, e1 = ss_hash(kb, fb, GEN ** (16 * 10))
    return 1, 1, VA_START0, VA_START1, e0, e1
