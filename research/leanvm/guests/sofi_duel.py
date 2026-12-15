# Research build: F_duel, what a computed escrow vault's match cell holds (SoFi §19.10, Amendment S22) and the label
# it gives, with wildstate-duel v1 (the one outcome program the production registry runs) played in the proof. The
# reference is crates/vault_step/src/sofi_duel_program.rs (resolve, checked against Core's match_occupant on every
# row of research/reserve_vectors/vectors/sofi_duel.bin); this file is its program, built from the release segment
# program's source (the successor program's streams, as_take, as_at, TAB) with this file's constants and functions
# after it.
#
# This file holds the duel's turn (sd_turn): wildstate_duel::DuelState::step on the duel's cells, as DuelProgress
# plays it once both sides' moves of a turn are open (or a side resigned). Every integer of the duel is small and
# carried as g^n: a sum is a product, n - m a quotient. A comparison is proven both ways from one hinted
# decomposition (sd_ge), and every choice is made by arithmetic (sd_sel) on 0/1 cells, so the turn is one straight
# line, the same instructions for every turn: what each value is decides only which candidate is kept.
#
# The duel's cells, SD_W of them (sofi_duel_program.rs, Duel::cells):
#   0, 1   the tiebreak seed (a digest's two cells)       2  seed[31]'s parity, 0 or 1 (equal HP at the end)
#   3      g^turn, turns played                          4  1 once the match ended, else 0
#   5      the winner once it ended (0 side A, 1 side B), else 0
#   6 + 43 s, side s (0 A, 1 B): g^poultices, g^tonics, g^active, 0, then three fighters of 13 cells: g^species,
#          g^level, g^hp, g^max_hp, g^charges of each of the four moves, the guard (0 or 1), g^turns left of each
#          status by its index (burn, root, stun, soaked; g^0 when the status is not on it). A team of fewer than
#          three creatures has its other fighters at g^0 throughout (their HP zero: never standing).
# Status order is not kept: no rule reads it (a status already held is not renewed, soaked washes off a burn, a
# tick lowers each by one).

# ======================================================================== sofi duel: constants
SD_SEED = 0
SD_TIE = 2
SD_TURN = 3
SD_DONE = 4
SD_WIN = 5
SD_SIDE = 6
SD_SW = 43
SD_W = 92
# A side's cells: the two item stocks, the active fighter, a zero cell, then the fighters.
SD_ACT = 2
SD_F = 4
SD_FW = 13
# A fighter's cells.
FS_SP = 0
FS_LV = 1
FS_HP = 2
FS_MH = 3
FS_CH = 4
FS_GD = 8
FS_ST = 9
# The duel's constants block: the move table (species s, move i, field k at 20 s + 5 i + k: g^element, g^kind (0
# damage, 1 guard, 2 heal), g^power or g^amount, g^status (g^4 for none), g^max charges), each species' element, the
# element multipliers x4 (attack a, defence d at 5 a + d: g^6, g^4, g^2), each level's charge bonus (levels 0..10),
# each status's turns, the first-actor stream (after its tag), then zero cells.
KD_MT = 0
KD_SPE = 140
KD_MUL = 147
KD_BON = 172
KD_STT = 183
KD_FA0 = 187
KD_Z = KD_FA0 + SS_SW
SD_KB = KD_Z + 8
SD_FA0 = SD_FA0_PLACEHOLDER
SD_TABLE = SD_TABLE_PLACEHOLDER

# The duel's level by an XP below 256 (g^min(10, 1 + xp div 20)), and each level's most HP (levels 0..10).
KD_LVL = KD_Z + 8
KD_MHP = KD_LVL + 256
SD_KB2 = KD_MHP + 11
SD_LVL = SD_LVL_PLACEHOLDER
#
# The read of a match cell's occupant, M = DSM/storage/cell-entry/v1 || 0 || bytes, in steps (dq_steps), each an arm
# the prover names that requires the state it is the step of (DQ_AT). The state between two steps, DQ_STW cells:
#   0 g^p, the position (a byte of M)     1 g^at, what the next step reads     2 g^run, entries or signatures left
#   3..8  three streams, each where it takes bytes from (g^x; 1 when taking none) and its state: the occupant's
#         cell-entry id, the setup's digest, the tiebreak seed
#   9 the occupant's kind (0 a transcript, 1 an equivocation)   10, 11 K_match   12, 13 the table's setup digest
#   14..17 the start commitments   18..25 the session keys, side A's then B's (4 cells each)
#   26..29 both start reveals, hinted where the tiebreak seed first needs them, checked where they lie
#   30 g^(the setup's end)   32..43 the six creature anchors (2 cells each, zero where a team has no creature)
#   44 g^(the next entry's index)   45, 46 the head   47, 48 g^(each side's last entry's index; g^0 for none)
#   49..52 the head at each side's last entry   53..60 each side's open commitment (0/1, g^index, 2 cells)
#   61 1 after a resignation   62 1 when the last entry opened   63 g^(the floor: the last turn's last reveal)
#   64..75 each side's revealed move of the turn in play (0/1, g^committed_at, g^revealed_at, its 3 cells)
#   76 g^(the side whose signature is next)   77 the fact's side when the kind is not a transcript (1 + the
#   equivocating side, a Withdraw's side, 0 for a Start)   78 the side whose key signs here (0, 1): an equivocation's,
#   a ready's, a Withdraw's   79 the cell holding an equivocation's index's bytes first   80, 81 its first head
#   (then its second)   82..174 the duel (SD_*)
DQ_P = 0
DQ_AT = 1
DQ_RUN = 2
DQ_IF = 3
DQ_ID = 4
DQ_SF = 5
DQ_SD = 6
DQ_TF = 7
DQ_TB = 8
DQ_KIND = 9
DQ_K = 10
DQ_SDT = 12
DQ_CA = 14
DQ_CB = 16
DQ_KEY = 18
DQ_RV = 26
DQ_SE = 30
DQ_AN = 32
DQ_E = 44
DQ_H = 45
DQ_LO = 47
DQ_HS = 49
DQ_OP = 53
DQ_RES = 61
DQ_LOPEN = 62
DQ_FL = 63
DQ_PD = 64
DQ_SGN = 76
DQ_FS = 77
DQ_EQS = 78
DQ_IDX = 79
DQ_EQH = 80
DQ_DU = 82
DQ_STW = 174
# What the next step reads (g^code).
DT_HEAD = 0
DT_SIDEA = 1
DT_SIDEB = 2
DT_REV = 3
DT_ENTRY = 4
DT_SIGHEAD = 5
DT_SIG = 6
DT_ESIG1 = 7
DT_ESIG2 = 8
DT_DONE = 9
DT_SSIG = 10
DT_SREV = 11
DQ_NARMS = 14
DQ_M_OFF = 26
DQ_SIG = 49856
# The read's constants block: a plain BLAKE3's stream, then the streams after their tags: the cell-entry id, tau_c,
# K_match, the setup digest, a start commitment, the tiebreak seed, h_0, a head step, a move commitment, a head
# statement, K_start, m_ready, m_withdraw; eight zero cells.
DC_E0 = 0
DC_ID0 = SS_SW
DC_TAU0 = 2 * SS_SW
DC_MAT0 = 3 * SS_SW
DC_SET0 = 4 * SS_SW
DC_ST0 = 5 * SS_SW
DC_TB0 = 6 * SS_SW
DC_TR0 = 7 * SS_SW
DC_STP0 = 8 * SS_SW
DC_MC0 = 9 * SS_SW
DC_HD0 = 10 * SS_SW
DC_KST0 = 11 * SS_SW
DC_RDY0 = 12 * SS_SW
DC_WD0 = 13 * SS_SW
DC_Z = 14 * SS_SW
DQ_KB = DC_Z + 8
DQ_STREAMS = DQ_STREAMS_PLACEHOLDER
DQ_PROG0 = DQ_PROG0_PLACEHOLDER
DQ_PROG1 = DQ_PROG1_PLACEHOLDER
DQ_DW = 2 + DQ_STW + 3 * SS_SW
DQ_STATE0 = DQ_STATE0_PLACEHOLDER
DQ_STATE1 = DQ_STATE1_PLACEHOLDER
DQ_START0 = DQ_START0_PLACEHOLDER
DQ_START1 = DQ_START1_PLACEHOLDER
# The fact's key: H(DSM/economic-proof/sofi-duel/v1 || 0).
DQ_KFACT0 = DQ_KFACT0_PLACEHOLDER
DQ_KFACT1 = DQ_KFACT1_PLACEHOLDER

# ======================================================================== sofi duel: functions


@inline
def sd_sel(c, x, y):
    # x where c is 1, y where c is 0.
    return c * x + (1 + c) * y


def sd_eq(a, b):
    # 1 when a = b, else 0.
    o = StackBuf(1)
    if a == b:
        o[0] = 1
    else:
        o[0] = 0
    return o[0]


def sd_ge(a, b):
    # 1 when log a >= log b, else 0, both under 2^16: g^(2^16 + log a - log b) is one bit over sixteen, each digit
    # range-checked and the two rebuilding it, so its high bit is the answer either way.
    c = a * GEN ** 65536 / b
    dh = StackBuf(1)
    hint_decompose_digits_exponent(dh, c, 17, 1, 1, 16)
    dl = StackBuf(1)
    hint_decompose_digits_exponent(dl, c, 17, 1, 16, 0)
    h = dh[0]
    l = dl[0]
    assert log(h) < 2
    assert log(l) < 65536
    assert ss_p256(ss_p256(h)) * l == c
    return TAB[h]


def sd_ssub(a, b):
    # g^(log a - log b), or g^0 when b is the larger (saturating).
    k = sd_ge(a, b)
    return sd_sel(k, a / b, 1)


def sd_min(a, b):
    k = sd_ge(b, a)
    return sd_sel(k, a, b)


def sd_round(d):
    # g^((log d + 2) div 4): the quotient's digit and the remainder's, each range-checked, rebuild g^(log d + 2).
    v = d * GEN ** 2
    dq = StackBuf(1)
    hint_decompose_digits_exponent(dq, v, 16, 1, 14, 2)
    q = dq[0]
    assert log(q) < 16384
    q2 = q * q
    r = v / (q2 * q2)
    assert log(r) < 4
    return q


def sd_half(d):
    # g^(log d / 2), log d even (every damage x4 is): the root's square is d.
    dq = StackBuf(1)
    hint_decompose_digits_exponent(dq, d, 16, 1, 15, 1)
    q = dq[0]
    assert log(q) < 32768
    assert q * q == d
    return q


def sd_mv(kb, sp, ix, k: Const):
    # Field k of move ix (g^0..g^3) of species sp.
    s2 = sp * sp
    s4 = s2 * s2
    s16 = s4 * s4
    s16 = s16 * s16
    i2 = ix * ix
    i4 = i2 * i2
    m = kb * GEN ** (KD_MT + k) * s16 * s4 * i4 * ix
    return m[1]


def sd_maxch(kb, sp, k: Const, lv):
    # A move's most charges at a level: none for a move without charges, else its base and the level's bonus.
    mx = sd_mv(kb, sp, GEN ** k, 4)
    b = kb * GEN ** KD_BON * lv
    z = sd_eq(mx, 1)
    return sd_sel(z, 1, mx * b[1])


def sd_bit(u):
    # Bit 0 of the cell u (its first byte's lowest bit), proven: the first byte from the cell's sixteen, then its
    # low bit and the seven above, rebuilding it.
    w = ss_bytes(u)
    b0 = w[0]
    db = StackBuf(1)
    hint_decompose_digits_exponent(db, b0, 8, 1, 1, 0)
    dh = StackBuf(1)
    hint_decompose_digits_exponent(dh, b0, 8, 1, 7, 1)
    lo = db[0]
    hi = dh[0]
    assert log(lo) < 2
    assert log(hi) < 128
    assert hi * hi * lo == b0
    return TAB[lo]


def sd_first(kb, d, ta, tb):
    # Which side acts first (0 A, 1 B): the higher level; on a tie bit 0 of H(first-actor/v1 || 0 || seed ||
    # u16be(turn)). ta, tb: the two active fighters.
    la = ta[GEN ** FS_LV]
    lb = tb[GEN ** FS_LV]
    hb = HeapBuf(9)
    for i in unroll(0, 4):
        hb[GEN ** i] = 0
    hb[GEN ** 4] = d[GEN ** SD_SEED]
    hb[GEN ** 5] = d[GEN ** (SD_SEED + 1)]
    hb[GEN ** 6] = TAB[d[GEN ** SD_TURN]] * GEN ** 8
    hb[GEN ** 7] = 0
    hb[GEN ** 8] = 0
    st = ss_run(kb * GEN ** KD_FA0, hb, GEN ** 64, GEN ** 34)
    dg = ss_final(st)
    par = sd_bit(dg[0])
    tie = sd_eq(la, lb)
    bh = sd_ge(lb, la * GEN)
    return sd_sel(tie, par, bh)


def sd_check(kb, d, s: Const, mv):
    # The move side s opened, as the rules play it (SideState::checked): act (0 a move, 1 an item, 2 a pass) and its
    # two arguments, each a valid index (g^0 for a pass). mv: g^kind (0 move, 1 item, 2 pass, 3 resign), g^a, g^b.
    o = HeapBuf(3)
    sb = d * GEN ** (SD_SIDE + SD_SW * s)
    kd = mv[1]
    a = mv[GEN]
    b = mv[GEN ** 2]
    act = sb[GEN ** SD_ACT]
    a2 = act * act
    a4 = a2 * a2
    tf = sb * GEN ** SD_F * a4 * a4 * a4 * act
    # A move: an index of the species' four, needing no charge or having one left.
    km = sd_eq(kd, 1)
    iv = 1 + sd_ge(a, GEN ** 4)
    ix = sd_sel(iv, a, 1)
    mx = sd_mv(kb, tf[GEN ** FS_SP], ix, 4)
    ch = tf * GEN ** FS_CH * ix
    nz = sd_eq(mx, 1)
    hv = nz + (1 + nz) * (1 + sd_eq(ch[1], 1))
    okm = km * iv * hv
    # An item: the bag's poultice or tonic in stock, on a standing creature of the team.
    ki = sd_eq(kd, GEN)
    it = 1 + sd_ge(a, GEN ** 2)
    item = sd_sel(it, a, 1)
    stk = sb * item
    tv = 1 + sd_ge(b, GEN ** 3)
    ti = sd_sel(tv, b, 1)
    t2 = ti * ti
    t4 = t2 * t2
    tg = sb * GEN ** SD_F * t4 * t4 * t4 * ti
    oki = ki * it * tv * (1 + sd_eq(stk[1], 1)) * (1 + sd_eq(tg[GEN ** FS_HP], 1))
    o[1] = sd_sel(okm, 1, sd_sel(oki, GEN, GEN ** 2))
    o[GEN] = sd_sel(okm, ix, sd_sel(oki, item, 1))
    o[GEN ** 2] = sd_sel(oki, ti, 1)
    return o


def sd_items(kb, d, u, s: Const, ck):
    # Side s after its item (SideState::use_item): the stock spent, a poultice's 15 HP (to the most) or a tonic's
    # refill on its target. Every other cell of the side as it was. u: where the side's cells go.
    sb = d * GEN ** (SD_SIDE + SD_SW * s)
    ub = u * GEN ** (SD_SIDE + SD_SW * s)
    isi = sd_eq(ck[1], GEN)
    item = ck[GEN]
    ti = ck[GEN ** 2]
    ip = isi * sd_eq(item, 1)
    itn = isi * (1 + sd_eq(item, 1))
    ub[1] = sd_sel(ip, sb[1] / GEN, sb[1])
    ub[GEN] = sd_sel(itn, sb[GEN] / GEN, sb[GEN])
    ub[GEN ** 2] = sb[GEN ** 2]
    ub[GEN ** 3] = 0
    for f in unroll(0, 3):
        fs = sb * GEN ** (SD_F + SD_FW * f)
        fu = ub * GEN ** (SD_F + SD_FW * f)
        hit = sd_eq(ti, GEN ** f)
        hp = hit * ip
        tn = hit * itn
        fu[GEN ** FS_SP] = fs[GEN ** FS_SP]
        fu[GEN ** FS_LV] = fs[GEN ** FS_LV]
        fu[GEN ** FS_HP] = sd_sel(hp, sd_min(fs[GEN ** FS_MH], fs[GEN ** FS_HP] * GEN ** 15), fs[GEN ** FS_HP])
        fu[GEN ** FS_MH] = fs[GEN ** FS_MH]
        for k in unroll(0, 4):
            fu[GEN ** (FS_CH + k)] = sd_sel(tn, sd_maxch(kb, fs[GEN ** FS_SP], k, fs[GEN ** FS_LV]), fs[GEN ** (FS_CH + k)])
        for k in unroll(FS_GD, SD_FW):
            fu[GEN ** k] = fs[GEN ** k]
    return 1


@inline
def sd_held(t):
    # A root or stun on t.
    return 1 + sd_eq(t[GEN ** (FS_ST + 1)], 1) * sd_eq(t[GEN ** (FS_ST + 2)], 1)


def sd_tick(t, o, go):
    # Where go is 1: t's statuses ticked into o (each one lower, a burn's 3 HP lost); where 0, t as it is. HP and
    # statuses only; the burn's damage is g^3 or g^0.
    bn = go * (1 + sd_eq(t[GEN ** FS_ST], 1))
    o[GEN ** FS_HP] = sd_sel(bn, sd_ssub(t[GEN ** FS_HP], GEN ** 3), t[GEN ** FS_HP])
    for k in unroll(0, 4):
        sk = t[GEN ** (FS_ST + k)]
        o[GEN ** (FS_ST + k)] = sd_sel(go, sd_ssub(sk, GEN), sk)
    return 1


def sd_status(kb, t, o, st, go):
    # Where go is 1, the status st (g^0..g^3; g^4 none) lands on t into o (statuses only): soaked washes off a burn,
    # one already held is not renewed.
    sk = go * sd_eq(st, GEN ** 3)
    for k in unroll(0, 4):
        cur = t[GEN ** (FS_ST + k)]
        put = go * sd_eq(st, GEN ** k) * sd_eq(cur, 1)
        tt = kb * GEN ** (KD_STT + k)
        v = sd_sel(put, tt[1], cur)
        if const(k == 0):
            v = sd_sel(sk, 1, v)
        o[GEN ** (FS_ST + k)] = v
    return 1


def sd_strike(kb, at, tg, power, el):
    # The damage of at's hit on tg (round(D / 4), D = (power + level - 1) x M, the soaked penalty and its floor, the
    # guard's halving).
    te = kb * GEN ** KD_SPE * tg[GEN ** FS_SP]
    e2 = el * el
    e4 = e2 * e2
    mm = kb * GEN ** KD_MUL * e4 * el * te[1]
    mult = mm[1]
    x = power * at[GEN ** FS_LV] / GEN
    x2 = x * x
    x4 = x2 * x2
    dm = sd_sel(sd_eq(mult, GEN ** 2), x2, sd_sel(sd_eq(mult, GEN ** 4), x4, x4 * x2))
    so = 1 + sd_eq(at[GEN ** (FS_ST + 3)], 1)
    dso = sd_sel(sd_ge(dm, GEN ** 12), dm / GEN ** 8, GEN ** 4)
    dm2 = sd_sel(so, dso, dm)
    dm3 = sd_sel(tg[GEN ** FS_GD], sd_half(dm2), dm2)
    return sd_round(dm3)


def sd_act(kb, x, y, xo, yo, ck, hd, first: Const):
    # One side's action in the exchange: x acts on y, xo and yo their cells after (every cell written). ck: its
    # checked move; hd: 1 when a root or stun holds it (no charge spent, nothing done). first: 1 for the first actor
    # (a charge spent without a floor), 0 for the second (with one).
    # Returns g^(the hit's damage) and the status it aims to land (g^4 none), for the caller's rules on statuses.
    ism = sd_eq(ck[1], 1)
    ix = ck[GEN]
    sp = x[GEN ** FS_SP]
    kd = sd_mv(kb, sp, ix, 1)
    pw = sd_mv(kb, sp, ix, 2)
    st = sd_mv(kb, sp, ix, 3)
    mx = sd_mv(kb, sp, ix, 4)
    el = sd_mv(kb, sp, ix, 0)
    go = ism * (1 + hd)
    spend = go * (1 + sd_eq(mx, 1))
    for k in unroll(0, 4):
        c = x[GEN ** (FS_CH + k)]
        if const(first == 1):
            xo[GEN ** (FS_CH + k)] = sd_sel(spend * sd_eq(ix, GEN ** k), c / GEN, c)
        else:
            xo[GEN ** (FS_CH + k)] = sd_sel(spend * sd_eq(ix, GEN ** k), sd_ssub(c, GEN), c)
    gd = go * sd_eq(kd, GEN)
    hl = go * sd_eq(kd, GEN ** 2)
    dg = go * sd_eq(kd, 1)
    xo[GEN ** FS_SP] = sp
    xo[GEN ** FS_LV] = x[GEN ** FS_LV]
    xo[GEN ** FS_MH] = x[GEN ** FS_MH]
    xo[GEN ** FS_HP] = sd_sel(hl, sd_min(x[GEN ** FS_MH], x[GEN ** FS_HP] * pw), x[GEN ** FS_HP])
    xo[GEN ** FS_GD] = sd_sel(gd, 1, x[GEN ** FS_GD])
    for k in unroll(0, 4):
        xo[GEN ** (FS_ST + k)] = x[GEN ** (FS_ST + k)]
    dmg = sd_strike(kb, x, y, pw, el)
    hit = sd_sel(dg, dmg, 1)
    for k in unroll(0, SD_FW):
        if const(k == FS_HP):
            yo[GEN ** k] = y[GEN ** k]
        elif const(k == FS_GD):
            yo[GEN ** k] = sd_sel(dg, 0, y[GEN ** k])
        else:
            yo[GEN ** k] = y[GEN ** k]
    sto = sd_sel(dg, st, GEN ** 4)
    return hit, sto


@inline
def sd_cp(a, b, k0: Const, k1: Const):
    for k in unroll(k0, k1):
        b[GEN ** k] = a[GEN ** k]
    return


def sd_exchange(kb, x, y, xo, yo, cx, cy):
    # The exchange on the two active fighters (engine::exchange): x the first actor with its checked move cx, y the
    # second with cy; xo and yo their cells after.
    # The first acts.
    x1 = HeapBuf(SD_FW)
    y1 = HeapBuf(SD_FW)
    h1, s1 = sd_act(kb, x, y, x1, y1, cx, sd_held(x), 1)
    y2 = HeapBuf(SD_FW)
    sd_cp(y1, y2, 0, FS_HP)
    sd_cp(y1, y2, FS_MH, FS_ST)
    hp1 = sd_ssub(y1[GEN ** FS_HP], h1)
    y2[GEN ** FS_HP] = hp1
    up1 = 1 + sd_eq(hp1, 1)
    sd_status(kb, y1, y2, s1, up1 * (1 + sd_eq(s1, GEN ** 4)))
    # The second's hold is read before its statuses tick; it ticks only standing.
    hy = sd_held(y2)
    y3 = HeapBuf(SD_FW)
    sd_cp(y2, y3, 0, FS_HP)
    sd_cp(y2, y3, FS_MH, FS_ST)
    sd_tick(y2, y3, up1)
    alive = 1 + sd_eq(y3[GEN ** FS_HP], 1)
    # The second acts (held as it was before its tick: then it spends nothing and does nothing).
    y4 = HeapBuf(SD_FW)
    x2 = HeapBuf(SD_FW)
    h2, s2 = sd_act(kb, y3, x1, y4, x2, cy, hy, 0)
    # A status aimed at the first lands only if the hit left it standing, after its own tick.
    aim = 1 + sd_eq(s2, GEN ** 4)
    land = aim * sd_ge(x2[GEN ** FS_HP], h2 * GEN)
    x3 = HeapBuf(SD_FW)
    sd_cp(x2, x3, 0, FS_HP)
    sd_cp(x2, x3, FS_MH, FS_ST)
    hp2 = sd_ssub(x2[GEN ** FS_HP], h2)
    x3[GEN ** FS_HP] = hp2
    sd_cp(x2, x3, FS_ST, SD_FW)
    x4 = HeapBuf(SD_FW)
    sd_cp(x3, x4, 0, FS_HP)
    sd_cp(x3, x4, FS_MH, FS_ST)
    sd_tick(x3, x4, 1 + sd_eq(hp2, 1))
    x5 = HeapBuf(SD_FW)
    sd_cp(x4, x5, 0, FS_ST)
    sd_status(kb, x4, x5, s2, land * (1 + sd_eq(x4[GEN ** FS_HP], 1)))
    # The second fainted before acting: nothing after its tick happens.
    for k in unroll(0, SD_FW):
        xo[GEN ** k] = sd_sel(alive, x5[GEN ** k], x1[GEN ** k])
        yo[GEN ** k] = sd_sel(alive, y4[GEN ** k], y3[GEN ** k])
    return 1


@inline
def sd_fighter(sb, act):
    a2 = act * act
    a4 = a2 * a2
    return sb * GEN ** SD_F * a4 * a4 * a4 * act


def sd_hp(u, s: Const):
    # g^(the side's total HP).
    sb = u * GEN ** (SD_SIDE + SD_SW * s)
    t = 1
    for f in unroll(0, 3):
        t = t * sb[GEN ** (SD_F + SD_FW * f + FS_HP)]
    return t


def sd_by_hp(u):
    # The winner on HP: more total HP; equal, the seed's parity.
    ha = sd_hp(u, 0)
    hb = sd_hp(u, 1)
    ga = sd_ge(ha, hb * GEN)
    gb = sd_ge(hb, ha * GEN)
    return sd_sel(ga, 0, sd_sel(gb, 1, u[GEN ** SD_TIE]))


def sd_play(kb, d, ma, mb, v):
    # A turn neither side resigned (the rest of DuelState::step) into v: who acts first, both moves checked, items,
    # the exchange, the fainted replaced (the second side first), a side with none standing loses, then the cap.
    ca = sd_check(kb, d, 0, ma)
    cb = sd_check(kb, d, 1, mb)
    u = HeapBuf(SD_W)
    sd_items(kb, d, u, 0, ca)
    sd_items(kb, d, u, 1, cb)
    sa = u * GEN ** SD_SIDE
    sbb = u * GEN ** (SD_SIDE + SD_SW)
    aa = sa[GEN ** SD_ACT]
    ab = sbb[GEN ** SD_ACT]
    ta = sd_fighter(sa, aa)
    tb = sd_fighter(sbb, ab)
    fb = sd_first(kb, d, sd_fighter(d * GEN ** SD_SIDE, aa), sd_fighter(d * GEN ** (SD_SIDE + SD_SW), ab))
    x = HeapBuf(SD_FW)
    y = HeapBuf(SD_FW)
    for k in unroll(0, SD_FW):
        x[GEN ** k] = sd_sel(fb, tb[GEN ** k], ta[GEN ** k])
        y[GEN ** k] = sd_sel(fb, ta[GEN ** k], tb[GEN ** k])
    cx = HeapBuf(3)
    cy = HeapBuf(3)
    for k in unroll(0, 3):
        cx[GEN ** k] = sd_sel(fb, cb[GEN ** k], ca[GEN ** k])
        cy[GEN ** k] = sd_sel(fb, ca[GEN ** k], cb[GEN ** k])
    xo = HeapBuf(SD_FW)
    yo = HeapBuf(SD_FW)
    sd_exchange(kb, x, y, xo, yo, cx, cy)
    na = HeapBuf(SD_FW)
    nb = HeapBuf(SD_FW)
    for k in unroll(0, SD_FW):
        na[GEN ** k] = sd_sel(fb, yo[GEN ** k], xo[GEN ** k])
        nb[GEN ** k] = sd_sel(fb, xo[GEN ** k], yo[GEN ** k])
    # The exchanged fighters in place; each side's standing creatures.
    w = HeapBuf(SD_W)
    for s in unroll(0, 2):
        us = u * GEN ** (SD_SIDE + SD_SW * s)
        ws = w * GEN ** (SD_SIDE + SD_SW * s)
        ws[1] = us[1]
        ws[GEN] = us[GEN]
        ws[GEN ** 3] = 0
        act = us[GEN ** SD_ACT]
        for f in unroll(0, 3):
            on = sd_eq(act, GEN ** f)
            for k in unroll(0, SD_FW):
                c = us[GEN ** (SD_F + SD_FW * f + k)]
                if const(s == 0):
                    ws[GEN ** (SD_F + SD_FW * f + k)] = sd_sel(on, na[GEN ** k], c)
                else:
                    ws[GEN ** (SD_F + SD_FW * f + k)] = sd_sel(on, nb[GEN ** k], c)
    # A fainted active creature is replaced by the first standing one in team order, the second side's first; a side
    # with none standing loses, and when the second side loses the first is left as it is.
    lose = HeapBuf(2)
    nact = HeapBuf(2)
    for s in unroll(0, 2):
        us = u * GEN ** (SD_SIDE + SD_SW * s)
        ws = w * GEN ** (SD_SIDE + SD_SW * s)
        s0 = 1 + sd_eq(ws[GEN ** (SD_F + FS_HP)], 1)
        s1 = 1 + sd_eq(ws[GEN ** (SD_F + SD_FW + FS_HP)], 1)
        s2 = 1 + sd_eq(ws[GEN ** (SD_F + 2 * SD_FW + FS_HP)], 1)
        act = us[GEN ** SD_ACT]
        at = sd_fighter(ws, act)
        up = 1 + sd_eq(at[GEN ** FS_HP], 1)
        nact[GEN ** s] = sd_sel(up, act, sd_sel(s0, 1, sd_sel(s1, GEN, sd_sel(s2, GEN ** 2, act))))
        lose[GEN ** s] = (1 + s0) * (1 + s1) * (1 + s2)
    l2 = sd_sel(fb, lose[1], lose[GEN])
    l1 = sd_sel(fb, lose[GEN], lose[1])
    ko = l2 + l1 + l2 * l1
    kw = sd_sel(l2, fb, 1 + fb)
    for s in unroll(0, 2):
        us = u * GEN ** (SD_SIDE + SD_SW * s)
        ws = w * GEN ** (SD_SIDE + SD_SW * s)
        if const(s == 0):
            keep = l2 * (1 + fb)
        else:
            keep = l2 * fb
        ws[GEN ** SD_ACT] = sd_sel(keep, us[GEN ** SD_ACT], nact[GEN ** s])
    t1 = d[GEN ** SD_TURN] * GEN
    cap = sd_eq(t1, GEN ** 60) * (1 + ko)
    w[1] = d[1]
    w[GEN] = d[GEN]
    w[GEN ** SD_TIE] = d[GEN ** SD_TIE]
    w[GEN ** SD_TURN] = t1
    w[GEN ** SD_DONE] = ko + cap
    w[GEN ** SD_WIN] = sd_sel(ko, kw, cap * sd_by_hp(w))
    for k in unroll(0, SD_W):
        v[GEN ** k] = w[GEN ** k]
    return 1


def sd_turn(kb, d, e, ma, mb):
    # One turn of the duel at d into e (DuelState::step), the match not ended: ma, mb each side's move. A side's
    # resignation ends the match for the other; both sides', on HP.
    assert d[GEN ** SD_DONE] == 0
    ra = sd_eq(ma[1], GEN ** 3)
    rb = sd_eq(mb[1], GEN ** 3)
    an = ra + rb + ra * rb
    v = HeapBuf(SD_W)
    sd_play(kb, d, ma, mb, v)
    rw = sd_sel(ra * rb, sd_by_hp(d), ra)
    for k in unroll(0, SD_W):
        if const(k == SD_TURN):
            e[GEN ** k] = v[GEN ** k]
        elif const(k == SD_DONE):
            e[GEN ** k] = sd_sel(an, 1, v[GEN ** k])
        elif const(k == SD_WIN):
            e[GEN ** k] = sd_sel(an, rw, v[GEN ** k])
        else:
            e[GEN ** k] = sd_sel(an, d[GEN ** k], v[GEN ** k])
    return 1


def sd_consts():
    kb = HeapBuf(SD_KB2)
    for i in unroll(KD_Z, KD_LVL):
        kb[GEN ** i] = 0
    for i in unroll(0, 256):
        kb[GEN ** (KD_LVL + i)] = SD_LVL[i]
    for i in unroll(0, 11):
        kb[GEN ** (KD_MHP + i)] = SD_LVL[256 + i]
    for i in unroll(0, KD_Z):
        if const((i + 256 - KD_FA0) // 256 == 0):
            kb[GEN ** i] = SD_TABLE[i]
        else:
            kb[GEN ** i] = SD_FA0[i - KD_FA0]
    return kb


# ---- the read of the match cell's occupant


@inline
def dq_ctl(t, p, at, run):
    t[1] = p
    t[GEN ** DQ_AT] = at
    t[GEN ** DQ_RUN] = run
    return


@inline
def dq_keep(s, t, a1: Const, b1: Const, a2: Const, b2: Const, a3: Const, b3: Const, a4: Const, b4: Const):
    # The cells from DQ_IF on, outside [a1, b1), [a2, b2), [a3, b3) and [a4, b4), as they were.
    for i in unroll(DQ_IF, DQ_STW):
        if const(((i + 256 - a1) // 256) * (1 - (i + 256 - b1) // 256) + ((i + 256 - a2) // 256) * (1 - (i + 256 - b2) // 256) + ((i + 256 - a3) // 256) * (1 - (i + 256 - b3) // 256) + ((i + 256 - a4) // 256) * (1 - (i + 256 - b4) // 256) == 0):
            t[GEN ** i] = s[GEN ** i]
    return


def dq_at(src, x):
    w = as_at(src, x)
    return w


@inline
def dq_u32(w, k: Const):
    a = ss_p256(w[k])
    b = ss_p256(w[k + 1] * a)
    c = ss_p256(w[k + 2] * b)
    return w[k + 3] * c


@inline
def dq_count(w, k: Const, cap: Const):
    n = dq_u32(w, k)
    ss_le(GEN, n)
    ss_le(n, GEN ** cap)
    return n


@inline
def dq_env(w, k: Const, hi: Const, lo: Const, schema: Const):
    assert w[k] == GEN ** hi
    assert w[k + 1] == GEN ** lo
    assert w[k + 2] == 1
    assert w[k + 3] == GEN ** schema
    return


def dq_d(kq, k: Const, src, x, ln):
    # BLAKE3 of the stream at the constants block's cell k after the bytes [x, x + L) of src (ln = g^L).
    st = ss_run(kq * GEN ** k, src, x, ln)
    d = ss_final(st)
    return d


def dq_buf(a, b, c, d):
    # Four cells as bytes 64.. of a buffer with written zeros around them (what a stream reads around them).
    o = HeapBuf(10)
    for i in unroll(0, 4):
        o[GEN ** i] = 0
    o[GEN ** 4] = a
    o[GEN ** 5] = b
    o[GEN ** 6] = c
    o[GEN ** 7] = d
    o[GEN ** 8] = 0
    o[GEN ** 9] = 0
    return o


def dq_table(src, kq, s, t, p):
    # The occupant's Y and table (36 bytes on): P (read here by no rule); the setup digest; two SPX256f keys (00 02,
    # 64), not one; the start commitments. tau_c over the table's 268 bytes, K_match = H(computed-match/v1 || 0 || Y ||
    # tau_c).
    sdt = as_take(src, p * GEN ** 68, GEN ** 2)
    for j in unroll(0, 2):
        w = dq_at(src, p * GEN ** (100 + 70 * j))
        assert w[0] == 1
        assert w[1] == GEN ** 2
        assert w[2] == 1
        assert w[3] == 1
        assert w[4] == 1
        assert w[5] == GEN ** 64
    ka = as_take(src, p * GEN ** 106, GEN ** 4)
    kb = as_take(src, p * GEN ** 176, GEN ** 4)
    # The keys differ in a cell the prover names.
    ne = hint_witness("dq_ne")
    assert log(ne) < 4
    assert ka[ne] != kb[ne]
    ca = as_take(src, p * GEN ** 240, GEN ** 2)
    cb = as_take(src, p * GEN ** 272, GEN ** 2)
    tau = dq_d(kq, DC_TAU0, src, p * GEN ** 36, GEN ** 268)
    k0 = ss_run(kq * GEN ** DC_MAT0, src, p * GEN ** 4, GEN ** 32)
    tb = dq_buf(tau[0], tau[1], 0, 0)
    k1 = ss_run(k0, tb, GEN ** 64, GEN ** 32)
    km = ss_final(k1)
    t[GEN ** DQ_K] = km[0]
    t[GEN ** (DQ_K + 1)] = km[1]
    t[GEN ** DQ_SDT] = sdt[1]
    t[GEN ** (DQ_SDT + 1)] = sdt[GEN]
    t[GEN ** DQ_CA] = ca[1]
    t[GEN ** (DQ_CA + 1)] = ca[GEN]
    t[GEN ** DQ_CB] = cb[1]
    t[GEN ** (DQ_CB + 1)] = cb[GEN]
    for i in unroll(0, 4):
        t[GEN ** (DQ_KEY + i)] = ka[GEN ** i]
        t[GEN ** (DQ_KEY + 4 + i)] = kb[GEN ** i]
    return 1


def dq_thead(src, kq, s, t):
    # A transcript outcome's head: 00 69 00 02, Y and the table; the setup's length (1..16,384) and its head: 57 03
    # 00 02, P, the nonce, the turn cap 60, both start commitments (the table's). The setup's digest begins taking
    # bytes; the tiebreak seed takes the nonce and both start reveals (hinted here, checked where they lie).
    p = s[1]
    assert s[GEN ** DQ_AT] == GEN ** DT_HEAD
    w = dq_at(src, p)
    dq_env(w, 0, 0, 105, 2)
    r = dq_table(src, kq, s, t, p)
    # The table pins wildstate-duel v1, the program the registry runs.
    tp = as_take(src, p * GEN ** 36, GEN ** 2)
    assert tp[1] == DQ_PROG0
    assert tp[GEN] == DQ_PROG1
    w2 = dq_at(src, p * GEN ** 304)
    ls = dq_count(w2, 0, 16384)
    sb = p * GEN ** 308
    dq_env(w2, 4, 87, 3, 2)
    pr = as_take(src, sb * GEN ** 4, GEN ** 2)
    assert pr[1] == DQ_PROG0
    assert pr[GEN] == DQ_PROG1
    w3 = dq_at(src, sb * GEN ** 68)
    assert w3[0] == 1
    assert w3[1] == GEN ** 60
    ca = as_take(src, sb * GEN ** 70, GEN ** 4)
    assert ca[1] == t[GEN ** DQ_CA]
    assert ca[GEN] == t[GEN ** (DQ_CA + 1)]
    assert ca[GEN ** 2] == t[GEN ** DQ_CB]
    assert ca[GEN ** 3] == t[GEN ** (DQ_CB + 1)]
    rv = StackBuf(4)
    hint_witness(rv, "dq_rv")
    tb0 = ss_run(kq * GEN ** DC_TB0, src, sb * GEN ** 36, GEN ** 32)
    rb = dq_buf(rv[0], rv[1], rv[2], rv[3])
    tb1 = ss_run(tb0, rb, GEN ** 64, GEN ** 64)
    dq_ctl(t, sb * GEN ** 134, GEN ** DT_SIDEA, 1)
    t[GEN ** DQ_SF] = sb
    t[GEN ** DQ_SD] = kq * GEN ** DC_SET0
    t[GEN ** DQ_TB] = tb1
    t[GEN ** DQ_KIND] = 0
    for i in unroll(0, 4):
        t[GEN ** (DQ_RV + i)] = rv[i]
    t[GEN ** DQ_SE] = sb * ls
    dq_keep(s, t, DQ_SF, DQ_SD + 1, DQ_TB, DQ_KIND + 1, DQ_K, DQ_KEY + 8, DQ_RV, DQ_SE + 1)
    return 1


def dq_creature(src, kd, x, tf, ta):
    # A creature (57 01 00 01, the anchor, the species, XP, HP, 00 00 00 04 and its four charges) as a fighter's
    # cells at tf, its anchor at ta: a known species; HP standing and at most the level's most; each charge at most
    # the move's most at the level.
    w = dq_at(src, x)
    dq_env(w, 0, 87, 1, 1)
    an = as_take(src, x * GEN ** 4, GEN ** 2)
    w2 = dq_at(src, x * GEN ** 36)
    sp = w2[0]
    assert log(sp) < 7
    hz = sd_eq(w2[1], 1) * sd_eq(w2[2], 1) * sd_eq(w2[3], 1)
    lt = kd * GEN ** KD_LVL * w2[4]
    lv = sd_sel(hz, lt[1], GEN ** 10)
    mt = kd * GEN ** KD_MHP * lv
    mh = mt[1]
    hp = ss_p256(w2[5]) * w2[6]
    assert hp != 1
    ss_le(hp, mh)
    assert w2[7] == 1
    assert w2[8] == 1
    assert w2[9] == 1
    assert w2[10] == GEN ** 4
    for k in unroll(0, 4):
        ss_le(w2[11 + k], sd_maxch(kd, sp, k, lv))
        tf[GEN ** (FS_CH + k)] = w2[11 + k]
    tf[GEN ** FS_SP] = sp
    tf[GEN ** FS_LV] = lv
    tf[GEN ** FS_HP] = hp
    tf[GEN ** FS_MH] = mh
    tf[GEN ** FS_GD] = 0
    for k in unroll(0, 4):
        tf[GEN ** (FS_ST + k)] = 1
    ta[1] = an[1]
    ta[GEN] = an[GEN]
    return 1


def dq_empty(tf, ta):
    for k in unroll(0, SD_FW):
        if const(k == FS_GD):
            tf[GEN ** k] = 0
        else:
            tf[GEN ** k] = 1
    ta[1] = 0
    ta[GEN] = 0
    return 1


def dq_side(src, kq, kd, s, t, sd: Const):
    # Side sd of the setup: the genesis and the device (read by no rule), the session key (1..4,096 bytes; the
    # tiebreak seed takes its length and bytes), the poultices and tonics, the team (1..3 creatures). After side B
    # the setup ends where its length said, and no anchor is fielded twice.
    p = s[1]
    assert s[GEN ** DQ_AT] == GEN ** (DT_SIDEA + sd)
    w = dq_at(src, p * GEN ** 64)
    k = dq_count(w, 0, 4096)
    tb = ss_run(s[GEN ** DQ_TB], src, p * GEN ** 64, k * GEN ** 4)
    q = p * GEN ** 68 * k
    w2 = dq_at(src, q)
    n = dq_count(w2, 2, 3)
    c = q * GEN ** 6
    db = t * GEN ** (DQ_DU + SD_SIDE + SD_SW * sd)
    db[1] = w2[0]
    db[GEN] = w2[1]
    db[GEN ** SD_ACT] = 1
    db[GEN ** 3] = 0
    for f in unroll(0, 3):
        tf = db * GEN ** (SD_F + SD_FW * f)
        ta = t * GEN ** (DQ_AN + 6 * sd + 2 * f)
        on = sd_ge(n, GEN ** (f + 1))
        if on == 1:
            r = dq_creature(src, kd, c * GEN ** (51 * f), tf, ta)
        else:
            r = dq_empty(tf, ta)
    e = c * n ** 51
    if const(sd == 0):
        dq_ctl(t, e, GEN ** DT_SIDEB, 1)
    else:
        assert e == s[GEN ** DQ_SE]
        # No anchor twice across both teams: a pair of fielded creatures with one anchor fails.
        # Two fielded creatures' anchors differ in a cell the prover names.
        for i in unroll(0, 6):
            for j in unroll(i + 1, 6):
                hh = hint_witness("dq_ne")
                assert log(hh) < 2
                hb = TAB[hh]
                d0 = dq_anc(s, t, i, 0) + dq_anc(s, t, j, 0)
                d1 = dq_anc(s, t, i, 1) + dq_anc(s, t, j, 1)
                x = sd_sel(dq_pres(s, t, i) * dq_pres(s, t, j), sd_sel(hb, d1, d0), 1)
                assert x != 0
        dq_ctl(t, e, GEN ** DT_REV, 1)
    t[GEN ** DQ_TB] = tb
    if const(sd == 0):
        dq_keep(s, t, DQ_TB, DQ_TB + 1, DQ_AN, DQ_AN + 6, DQ_DU + SD_SIDE, DQ_DU + SD_SIDE + SD_SW, 0, 0)
    else:
        dq_keep(s, t, DQ_TB, DQ_TB + 1, DQ_AN + 6, DQ_AN + 12, DQ_DU + SD_SIDE + SD_SW, DQ_DU + SD_W, 0, 0)
    return 1


@inline
def dq_anc(s, t, i: Const, h: Const):
    # Anchor i's cell h: side A's three from the state before (written by side A's step), side B's from this step.
    if const(i // 3 == 0):
        v = s[GEN ** (DQ_AN + 2 * i + h)]
    else:
        v = t[GEN ** (DQ_AN + 2 * i + h)]
    return v


@inline
def dq_pres(s, t, i: Const):
    # 1 when anchor i's creature is fielded (its HP cell is not g^0).
    if const(i // 3 == 0):
        v = 1 + sd_eq(s[GEN ** (DQ_DU + SD_SIDE + SD_F + SD_FW * i + FS_HP)], 1)
    else:
        v = 1 + sd_eq(t[GEN ** (DQ_DU + SD_SIDE + SD_SW + SD_F + SD_FW * (i - 3) + FS_HP)], 1)
    return v


def dq_parity(u, k: Const):
    # Bit 0 of byte k of the cell u, proven as sd_bit's.
    w = ss_bytes(u)
    b0 = w[k]
    db = StackBuf(1)
    hint_decompose_digits_exponent(db, b0, 8, 1, 1, 0)
    dh = StackBuf(1)
    hint_decompose_digits_exponent(dh, b0, 8, 1, 7, 1)
    lo = db[0]
    hi = dh[0]
    assert log(lo) < 2
    assert log(hi) < 128
    assert hi * hi * lo == b0
    return TAB[lo]


def dq_rev(src, kq, s, t):
    # The setup ends here: its digest is the table's. Both start reveals (the hinted ones) open the table's
    # commitments; the tiebreak seed ends, and the duel starts on it. The entries' count (1..1,024) and h_0 =
    # H(transcript/v1 || 0 || K_match || setup_digest).
    p = s[1]
    assert s[GEN ** DQ_AT] == GEN ** DT_REV
    sd1 = ss_flush(s[GEN ** DQ_SD], src, s[GEN ** DQ_SF], p)
    sdg = ss_final(sd1)
    assert sdg[0] == s[GEN ** DQ_SDT]
    assert sdg[1] == s[GEN ** (DQ_SDT + 1)]
    rv = as_take(src, p, GEN ** 4)
    for i in unroll(0, 4):
        assert rv[GEN ** i] == s[GEN ** (DQ_RV + i)]
    for j in unroll(0, 2):
        c = dq_d(kq, DC_ST0, src, p * GEN ** (32 * j), GEN ** 32)
        assert c[0] == s[GEN ** (DQ_CA + 2 * j)]
        assert c[1] == s[GEN ** (DQ_CA + 2 * j + 1)]
    seed = ss_final(s[GEN ** DQ_TB])
    w = dq_at(src, p * GEN ** 64)
    n = dq_count(w, 0, 1024)
    hb = dq_buf(s[GEN ** DQ_K], s[GEN ** (DQ_K + 1)], s[GEN ** DQ_SDT], s[GEN ** (DQ_SDT + 1)])
    h0 = dq_d(kq, DC_TR0, hb, GEN ** 64, GEN ** 64)
    dq_ctl(t, p * GEN ** 68, GEN ** DT_ENTRY, n)
    t[GEN ** DQ_SF] = 1
    t[GEN ** DQ_SD] = sd1
    t[GEN ** DQ_E] = GEN
    t[GEN ** DQ_H] = h0[0]
    t[GEN ** (DQ_H + 1)] = h0[1]
    t[GEN ** (DQ_DU + SD_SEED)] = seed[0]
    t[GEN ** (DQ_DU + SD_SEED + 1)] = seed[1]
    t[GEN ** (DQ_DU + SD_TIE)] = dq_parity(seed[1], 15)
    t[GEN ** (DQ_DU + SD_TURN)] = 1
    t[GEN ** (DQ_DU + SD_DONE)] = 0
    t[GEN ** (DQ_DU + SD_WIN)] = 0
    dq_keep(s, t, DQ_SF, DQ_SD + 1, DQ_E, DQ_H + 2, DQ_DU, DQ_DU + SD_SIDE, 0, 0)
    return 1


def dq_ehead(src, kq, s, t, p):
    # An entry's common part at p: its length (1..114), 00 68 00 01, its index (the next), its side (1, 2): the
    # length, where the entry begins, the side (0, 1), its head h_i = H(transcript-step/v1 || 0 || h_{i-1} || entry),
    # its kind's byte.
    w = dq_at(src, p)
    ln = dq_count(w, 0, 114)
    e = p * GEN ** 4
    dq_env(w, 4, 0, 104, 1)
    ix = dq_u32(w, 8)
    assert ix == s[GEN ** DQ_E]
    sb = w[12]
    assert log(sb) < 3
    assert sb != 1
    side = sd_eq(sb, GEN ** 2)
    hb = dq_buf(s[GEN ** DQ_H], s[GEN ** (DQ_H + 1)], 0, 0)
    h1 = ss_run(kq * GEN ** DC_STP0, hb, GEN ** 64, GEN ** 32)
    h2 = ss_run(h1, src, e, ln)
    hd = ss_final(h2)
    assert s[GEN ** DQ_RES] == 0
    return ln, e, side, hd[0], hd[1], w[13]


@inline
def dq_eside(s, t, side, h0, h1):
    # The entry's index as its side's last, its head as the head and the head at its side's last.
    ix = s[GEN ** DQ_E]
    t[GEN ** DQ_E] = ix * GEN
    t[GEN ** DQ_H] = h0
    t[GEN ** (DQ_H + 1)] = h1
    t[GEN ** DQ_LO] = sd_sel(side, s[GEN ** DQ_LO], ix)
    t[GEN ** (DQ_LO + 1)] = sd_sel(side, ix, s[GEN ** (DQ_LO + 1)])
    t[GEN ** DQ_HS] = sd_sel(side, s[GEN ** DQ_HS], h0)
    t[GEN ** (DQ_HS + 1)] = sd_sel(side, s[GEN ** (DQ_HS + 1)], h1)
    t[GEN ** (DQ_HS + 2)] = sd_sel(side, h0, s[GEN ** (DQ_HS + 2)])
    t[GEN ** (DQ_HS + 3)] = sd_sel(side, h1, s[GEN ** (DQ_HS + 3)])
    return


@inline
def dq_next(s, t, x):
    # The next entry, or after the last the signatures' count.
    r = s[GEN ** DQ_RUN]
    if r == GEN:
        dq_ctl(t, x, GEN ** DT_SIGHEAD, 1)
    else:
        dq_ctl(t, x, GEN ** DT_ENTRY, r / GEN)
    return


def dq_commit(src, kq, s, t):
    # A Commit (kind 1, 42 bytes): its side has no commitment open; it opens one at this index.
    p = s[1]
    assert s[GEN ** DQ_AT] == GEN ** DT_ENTRY
    ln, e, side, h0, h1, kd = dq_ehead(src, kq, s, t, p)
    assert kd == GEN
    assert ln == GEN ** 42
    cm = as_take(src, e * GEN ** 10, GEN ** 2)
    assert sd_sel(side, s[GEN ** (DQ_OP + 4)], s[GEN ** DQ_OP]) == 0
    for j in unroll(0, 2):
        if const(j == 0):
            on = 1 + side
        else:
            on = side
        t[GEN ** (DQ_OP + 4 * j)] = sd_sel(on, 1, s[GEN ** (DQ_OP + 4 * j)])
        t[GEN ** (DQ_OP + 4 * j + 1)] = sd_sel(on, s[GEN ** DQ_E], s[GEN ** (DQ_OP + 4 * j + 1)])
        t[GEN ** (DQ_OP + 4 * j + 2)] = sd_sel(on, cm[1], s[GEN ** (DQ_OP + 4 * j + 2)])
        t[GEN ** (DQ_OP + 4 * j + 3)] = sd_sel(on, cm[GEN], s[GEN ** (DQ_OP + 4 * j + 3)])
    dq_eside(s, t, side, h0, h1)
    t[GEN ** DQ_LOPEN] = 0
    dq_next(s, t, e * ln)
    dq_keep(s, t, DQ_E, DQ_HS + 4, DQ_OP, DQ_OP + 8, DQ_LOPEN, DQ_LOPEN + 1, 0, 0)
    return 1


def dq_move(src, e, ml):
    # The move the opened bytes play (DuelMoveV1::played): a canonical move's, a pass for any other bytes. Its
    # three cells (g^kind: 0 a move, 1 an item, 2 a pass, 3 a resignation; g^a; g^b).
    o = HeapBuf(3)
    w = dq_at(src, e)
    hd = sd_eq(w[0], GEN ** 87) * sd_eq(w[1], GEN ** 4) * sd_eq(w[2], 1) * sd_eq(w[3], GEN)
    im = hd * sd_eq(ml, GEN ** 6) * sd_eq(w[4], 1)
    ii = hd * sd_eq(ml, GEN ** 7) * sd_eq(w[4], GEN)
    ir = hd * sd_eq(ml, GEN ** 5) * sd_eq(w[4], GEN ** 3)
    o[1] = sd_sel(im, 1, sd_sel(ii, GEN, sd_sel(ir, GEN ** 3, GEN ** 2)))
    o[GEN] = sd_sel(im + ii, w[5], 1)
    o[GEN ** 2] = sd_sel(ii, w[6], 1)
    return o


def dq_play(kd, s, t, ma, mb, go):
    # The duel after a turn of moves ma, mb where go is 1; as it was where go is 0.
    if go == 1:
        r = sd_turn(kd, s * GEN ** DQ_DU, t * GEN ** DQ_DU, ma, mb)
    else:
        for i in unroll(0, SD_W):
            t[GEN ** (DQ_DU + i)] = s[GEN ** (DQ_DU + i)]
    return 1


def dq_reveal(src, kq, kd, s, t):
    # A Reveal (kind 2, 46 + |move| bytes, the move 1..64 bytes): it opens its side's commitment
    # (H(move-commit/v1 || 0 || salt || u32be(|move|) || move)). The program (DuelProgress::apply): the match not
    # ended; committed after the last turn's reveal, no second move of the side's in the turn, committed no later
    # than the other side's reveal of the turn; with both sides' moves open the turn is played.
    p = s[1]
    assert s[GEN ** DQ_AT] == GEN ** DT_ENTRY
    ln, e, side, h0, h1, kd2 = dq_ehead(src, kq, s, t, p)
    assert kd2 == GEN ** 2
    w = dq_at(src, e * GEN ** 42)
    ml = dq_count(w, 0, 64)
    assert ln == ml * GEN ** 46
    mc = dq_d(kq, DC_MC0, src, e * GEN ** 10, ml * GEN ** 36)
    oa = sd_sel(side, s[GEN ** (DQ_OP + 4)], s[GEN ** DQ_OP])
    assert oa == 1
    cat = sd_sel(side, s[GEN ** (DQ_OP + 5)], s[GEN ** (DQ_OP + 1)])
    assert mc[0] == sd_sel(side, s[GEN ** (DQ_OP + 6)], s[GEN ** (DQ_OP + 2)])
    assert mc[1] == sd_sel(side, s[GEN ** (DQ_OP + 7)], s[GEN ** (DQ_OP + 3)])
    for j in unroll(0, 2):
        if const(j == 0):
            on = 1 + side
        else:
            on = side
        t[GEN ** (DQ_OP + 4 * j)] = sd_sel(on, 0, s[GEN ** (DQ_OP + 4 * j)])
        t[GEN ** (DQ_OP + 4 * j + 1)] = sd_sel(on, 1, s[GEN ** (DQ_OP + 4 * j + 1)])
        t[GEN ** (DQ_OP + 4 * j + 2)] = sd_sel(on, 0, s[GEN ** (DQ_OP + 4 * j + 2)])
        t[GEN ** (DQ_OP + 4 * j + 3)] = sd_sel(on, 0, s[GEN ** (DQ_OP + 4 * j + 3)])
    assert s[GEN ** (DQ_DU + SD_DONE)] == 0
    ix = s[GEN ** DQ_E]
    assert sd_ge(cat, s[GEN ** DQ_FL] * GEN) == 1
    mine = sd_sel(side, s[GEN ** (DQ_PD + 6)], s[GEN ** DQ_PD])
    assert mine == 0
    oth = sd_sel(side, s[GEN ** DQ_PD], s[GEN ** (DQ_PD + 6)])
    ocat = sd_sel(side, s[GEN ** (DQ_PD + 1)], s[GEN ** (DQ_PD + 7)])
    orev = sd_sel(side, s[GEN ** (DQ_PD + 2)], s[GEN ** (DQ_PD + 8)])
    assert oth * (1 + sd_ge(orev, cat)) == 0
    assert oth * (1 + sd_ge(ix, ocat)) == 0
    mv = dq_move(src, e * GEN ** 46, ml)
    ma = HeapBuf(3)
    mb = HeapBuf(3)
    for k in unroll(0, 3):
        om = sd_sel(side, s[GEN ** (DQ_PD + 3 + k)], s[GEN ** (DQ_PD + 9 + k)])
        ma[GEN ** k] = sd_sel(side, om, mv[GEN ** k])
        mb[GEN ** k] = sd_sel(side, mv[GEN ** k], om)
    r = dq_play(kd, s, t, ma, mb, oth)
    # Both moves played: neither pending, the floor at this reveal. Else this side's move waits.
    for j in unroll(0, 2):
        if const(j == 0):
            on = (1 + side) * (1 + oth)
        else:
            on = side * (1 + oth)
        b = DQ_PD + 6 * j
        t[GEN ** b] = on
        t[GEN ** (b + 1)] = sd_sel(on, cat, 1)
        t[GEN ** (b + 2)] = sd_sel(on, ix, 1)
        for k in unroll(0, 3):
            t[GEN ** (b + 3 + k)] = sd_sel(on, mv[GEN ** k], 1)
    t[GEN ** DQ_FL] = sd_sel(oth, ix, s[GEN ** DQ_FL])
    dq_eside(s, t, side, h0, h1)
    t[GEN ** DQ_LOPEN] = 1
    dq_next(s, t, e * ln)
    dq_keep(s, t, DQ_E, DQ_HS + 4, DQ_OP, DQ_OP + 8, DQ_LOPEN, DQ_PD + 12, DQ_DU, DQ_DU + SD_W)
    return 1


def dq_resign(src, kq, kd, s, t):
    # A Resign (kind 3, 10 bytes): nothing follows it. The program plays its side's resignation against the other
    # side's revealed move of the turn, or a pass.
    p = s[1]
    assert s[GEN ** DQ_AT] == GEN ** DT_ENTRY
    ln, e, side, h0, h1, kd2 = dq_ehead(src, kq, s, t, p)
    assert kd2 == GEN ** 3
    assert ln == GEN ** 10
    assert s[GEN ** (DQ_DU + SD_DONE)] == 0
    oth = sd_sel(side, s[GEN ** DQ_PD], s[GEN ** (DQ_PD + 6)])
    ma = HeapBuf(3)
    mb = HeapBuf(3)
    for k in unroll(0, 3):
        om = sd_sel(side, s[GEN ** (DQ_PD + 3 + k)], s[GEN ** (DQ_PD + 9 + k)])
        if const(k == 0):
            ps = GEN ** 2
            rs = GEN ** 3
        else:
            ps = 1
            rs = 1
        om = sd_sel(oth, om, ps)
        ma[GEN ** k] = sd_sel(side, om, rs)
        mb[GEN ** k] = sd_sel(side, rs, om)
    r = dq_play(kd, s, t, ma, mb, 1)
    for j in unroll(0, 2):
        b = DQ_PD + 6 * j
        t[GEN ** b] = 0
        for k in unroll(1, 6):
            t[GEN ** (b + k)] = 1
    t[GEN ** DQ_FL] = s[GEN ** DQ_E]
    t[GEN ** DQ_RES] = 1
    dq_eside(s, t, side, h0, h1)
    t[GEN ** DQ_LOPEN] = 1
    dq_next(s, t, e * ln)
    dq_keep(s, t, DQ_E, DQ_HS + 4, DQ_RES, DQ_PD + 12, DQ_DU, DQ_DU + SD_W, 0, 0)
    return 1


def dq_sighead(src, s, t):
    # After the last entry: it opened and the match ended there. The signatures' count is the sides that made an
    # entry (1 or 2); side A's first when it played.
    p = s[1]
    assert s[GEN ** DQ_AT] == GEN ** DT_SIGHEAD
    assert s[GEN ** DQ_LOPEN] == 1
    assert s[GEN ** (DQ_DU + SD_DONE)] == 1
    w = dq_at(src, p)
    m = dq_u32(w, 0)
    pa = 1 + sd_eq(s[GEN ** DQ_LO], 1)
    pb = 1 + sd_eq(s[GEN ** (DQ_LO + 1)], 1)
    assert m == sd_sel(pa * pb, GEN ** 2, GEN)
    dq_ctl(t, p * GEN ** 4, GEN ** DT_SIG, m)
    t[GEN ** DQ_SGN] = sd_sel(pa, 1, GEN)
    dq_keep(s, t, DQ_SGN, DQ_SGN + 1, 0, 0, 0, 0, 0, 0)
    return 1


def dq_stmt(kq, k0, k1, ixc, h0, h1):
    # m_head = H(transcript-head/v1 || 0 || K_match || u32be(i) || h): ixc a cell whose first four bytes are i's.
    kb = dq_buf(k0, k1, 0, 0)
    st = ss_run(kq * GEN ** DC_HD0, kb, GEN ** 64, GEN ** 32)
    ib = dq_buf(ixc, 0, 0, 0)
    st2 = ss_run(st, ib, GEN ** 64, GEN ** 4)
    hb = dq_buf(h0, h1, 0, 0)
    st3 = ss_run(st2, hb, GEN ** 64, GEN ** 32)
    d = ss_final(st3)
    return d


def dq_sig(src, kq, s, t):
    # One side's signature (its side byte, 49,856, the bytes): its session key's over m_head(i, h_i), i its last
    # entry; verified where its bytes are, and the cell-entry id takes them from the cells the check wrote.
    p = s[1]
    assert s[GEN ** DQ_AT] == GEN ** DT_SIG
    sg = s[GEN ** DQ_SGN]
    side = sd_eq(sg, GEN)
    w = dq_at(src, p)
    assert w[0] == sg * GEN
    assert w[1] == 1
    assert w[2] == 1
    assert w[3] == GEN ** 194
    assert w[4] == GEN ** 192
    ix = sd_sel(side, s[GEN ** (DQ_LO + 1)], s[GEN ** DQ_LO])
    dq = StackBuf(1)
    hint_decompose_digits_exponent(dq, ix, 11, 1, 3, 8)
    hi = dq[0]
    assert log(hi) < 5
    lo = ix / ss_p256(hi)
    assert log(lo) < 256
    ixc = TAB[hi] * GEN ** 16 + TAB[lo] * GEN ** 24
    h0 = sd_sel(side, s[GEN ** (DQ_HS + 2)], s[GEN ** DQ_HS])
    h1 = sd_sel(side, s[GEN ** (DQ_HS + 3)], s[GEN ** (DQ_HS + 1)])
    m = dq_stmt(kq, s[GEN ** DQ_K], s[GEN ** (DQ_K + 1)], ixc, h0, h1)
    kc = HeapBuf(4)
    for i in unroll(0, 4):
        kc[GEN ** i] = sd_sel(side, s[GEN ** (DQ_KEY + 4 + i)], s[GEN ** (DQ_KEY + i)])
    x = p * GEN ** 5
    i1 = ss_flush(s[GEN ** DQ_ID], src, s[GEN ** DQ_IF], x)
    so = bs_sigbuf()
    sx_verify(kc[1], kc[GEN], kc[GEN ** 2], kc[GEN ** 3], m[0], m[1], so / GEN)
    i2 = ss_run(i1, so / GEN ** 4, GEN ** 64, GEN ** DQ_SIG)
    x2 = x * GEN ** DQ_SIG
    r = s[GEN ** DQ_RUN]
    if r == GEN:
        dq_ctl(t, x2, GEN ** DT_DONE, 1)
    else:
        dq_ctl(t, x2, GEN ** DT_SIG, r / GEN)
    t[GEN ** DQ_IF] = x2
    t[GEN ** DQ_ID] = i2
    t[GEN ** DQ_SGN] = GEN
    dq_keep(s, t, DQ_IF, DQ_ID + 1, DQ_SGN, DQ_SGN + 1, 0, 0, 0, 0)
    return 1


def dq_lt(a0, a1, b0, b1):
    # 1 when the digest (a0, a1) is below (b0, b1) as 32 big-endian bytes (Core's Ord on [u8; 32]), else 0: byte by
    # byte, the first that differs decides.
    wa = ss_bytes(a0)
    wb = ss_bytes(a1)
    wc = ss_bytes(b0)
    wd = ss_bytes(b1)
    eq = 1
    lt = 0
    for i in unroll(0, 32):
        if const(i // 16 == 0):
            x = wa[i]
            y = wc[i]
        else:
            x = wb[i - 16]
            y = wd[i - 16]
        e = sd_eq(x, y)
        l = 1 + sd_ge(x, y)
        lt = lt + eq * (1 + e) * l
        eq = eq * e
    return lt


def dq_ehd(src, kq, s, t):
    # An equivocation proof's head: 00 6a 00 02, Y and the table, its side (1, 2), its index (not 0), the first
    # head, its signature's length 49,856.
    p = s[1]
    assert s[GEN ** DQ_AT] == GEN ** DT_HEAD
    w = dq_at(src, p)
    dq_env(w, 0, 0, 106, 2)
    r = dq_table(src, kq, s, t, p)
    w2 = dq_at(src, p * GEN ** 304)
    sb = w2[0]
    assert log(sb) < 3
    assert sb != 1
    z = sd_eq(w2[1], 1) * sd_eq(w2[2], 1) * sd_eq(w2[3], 1) * sd_eq(w2[4], 1)
    assert z == 0
    ic = as_take(src, p * GEN ** 305, GEN)
    h = as_take(src, p * GEN ** 309, GEN ** 2)
    w3 = dq_at(src, p * GEN ** 341)
    assert w3[0] == 1
    assert w3[1] == 1
    assert w3[2] == GEN ** 194
    assert w3[3] == GEN ** 192
    dq_ctl(t, p * GEN ** 345, GEN ** DT_ESIG1, 1)
    t[GEN ** DQ_KIND] = 1
    eqs = sd_eq(sb, GEN ** 2)
    t[GEN ** DQ_FS] = 1 + eqs
    t[GEN ** DQ_EQS] = eqs
    t[GEN ** DQ_IDX] = ic[1]
    t[GEN ** DQ_EQH] = h[1]
    t[GEN ** (DQ_EQH + 1)] = h[GEN]
    dq_keep(s, t, DQ_KIND, DQ_KIND + 1, DQ_K, DQ_KEY + 8, DQ_FS, DQ_EQH + 2, 0, 0)
    return 1


def dq_esig(src, kq, s, t, k: Const):
    # Signature k of the equivocated side's key, over m_head(index, head k), verified where its bytes are. After the
    # first: the second head, above the first, and its signature's length.
    p = s[1]
    assert s[GEN ** DQ_AT] == GEN ** (DT_ESIG1 + k)
    side = s[GEN ** DQ_EQS]
    m = dq_stmt(kq, s[GEN ** DQ_K], s[GEN ** (DQ_K + 1)], s[GEN ** DQ_IDX], s[GEN ** DQ_EQH], s[GEN ** (DQ_EQH + 1)])
    kc = HeapBuf(4)
    for i in unroll(0, 4):
        kc[GEN ** i] = sd_sel(side, s[GEN ** (DQ_KEY + 4 + i)], s[GEN ** (DQ_KEY + i)])
    i1 = ss_flush(s[GEN ** DQ_ID], src, s[GEN ** DQ_IF], p)
    so = bs_sigbuf()
    sx_verify(kc[1], kc[GEN], kc[GEN ** 2], kc[GEN ** 3], m[0], m[1], so / GEN)
    i2 = ss_run(i1, so / GEN ** 4, GEN ** 64, GEN ** DQ_SIG)
    x = p * GEN ** DQ_SIG
    t[GEN ** DQ_IF] = x
    t[GEN ** DQ_ID] = i2
    if const(k == 0):
        h = as_take(src, x, GEN ** 2)
        assert dq_lt(s[GEN ** DQ_EQH], s[GEN ** (DQ_EQH + 1)], h[1], h[GEN]) == 1
        w = dq_at(src, x * GEN ** 32)
        assert w[0] == 1
        assert w[1] == 1
        assert w[2] == GEN ** 194
        assert w[3] == GEN ** 192
        dq_ctl(t, x * GEN ** 36, GEN ** DT_ESIG2, 1)
        t[GEN ** DQ_EQH] = h[1]
        t[GEN ** (DQ_EQH + 1)] = h[GEN]
        dq_keep(s, t, DQ_IF, DQ_ID + 1, DQ_EQH, DQ_EQH + 2, 0, 0, 0, 0)
    else:
        dq_ctl(t, x, GEN ** DT_DONE, 1)
        dq_keep(s, t, DQ_IF, DQ_ID + 1, 0, 0, 0, 0, 0, 0)
    return 1


def dq_steps(src, kq, kd, sts, n):
    # n steps from the state at sts, each writing the next DQ_STW cells on (a stride of 256).
    for ig in mul_range(1, n):
        i2 = ig * ig
        i4 = i2 * i2
        i8 = i4 * i4
        i16 = i8 * i8
        i32 = i16 * i16
        i64 = i32 * i32
        i128 = i64 * i64
        s = sts * i128 * i128
        t = s * GEN ** 256
        op = hint_witness("dq_op")
        assert log(op) < DQ_NARMS
        done = match(log(op), range(0, 1), lambda k: dq_thead(src, kq, s, t), range(1, 2), lambda k: dq_side(src, kq, kd, s, t, 0), range(2, 3), lambda k: dq_side(src, kq, kd, s, t, 1), range(3, 4), lambda k: dq_rev(src, kq, s, t), range(4, 5), lambda k: dq_commit(src, kq, s, t), range(5, 6), lambda k: dq_reveal(src, kq, kd, s, t), range(6, 7), lambda k: dq_resign(src, kq, kd, s, t), range(7, 8), lambda k: dq_sighead(src, s, t), range(8, 9), lambda k: dq_sig(src, kq, s, t), range(9, 10), lambda k: dq_ehd(src, kq, s, t), range(10, 11), lambda k: dq_esig2(src, kq, s, t), range(11, 12), lambda k: dq_shead(src, kq, s, t), range(12, 13), lambda k: dq_ssig(src, kq, s, t), range(13, 14), lambda k: dq_srev(src, kq, s, t))
    return 1


def dq_esig2(src, kq, s, t):
    # Either signature of an equivocation proof, by the state it is the step of.
    at = s[GEN ** DQ_AT]
    if at == GEN ** DT_ESIG1:
        r = dq_esig(src, kq, s, t, 0)
    else:
        r = dq_esig(src, kq, s, t, 1)
    return 1


def dq_shead(src, kq, s, t):
    # A MatchStart's head (00 6b 00 02, Y and the table), its kind: a Start (1), whose side A ready signature's
    # length is next; or a Withdraw (2), its side (1, 2), whose signature's length is next. No program is read.
    p = s[1]
    assert s[GEN ** DQ_AT] == GEN ** DT_HEAD
    w = dq_at(src, p)
    dq_env(w, 0, 0, 107, 2)
    r = dq_table(src, kq, s, t, p)
    w2 = dq_at(src, p * GEN ** 304)
    kb = w2[0]
    if kb == GEN:
        dq_ctl(t, p * GEN ** 305, GEN ** DT_SSIG, 1)
        t[GEN ** DQ_KIND] = 2
        t[GEN ** DQ_FS] = 0
        t[GEN ** DQ_EQS] = 0
    else:
        assert kb == GEN ** 2
        sb = w2[1]
        assert log(sb) < 3
        assert sb != 1
        side = sd_eq(sb, GEN ** 2)
        dq_ctl(t, p * GEN ** 306, GEN ** DT_SSIG, 1)
        t[GEN ** DQ_KIND] = 3
        t[GEN ** DQ_FS] = side
        t[GEN ** DQ_EQS] = side
    dq_keep(s, t, DQ_KIND, DQ_KIND + 1, DQ_K, DQ_KEY + 8, DQ_FS, DQ_EQS + 1, 0, 0)
    return 1


def dq_ssig(src, kq, s, t):
    # A MatchStart signature (its length 49,856, the bytes) under the key of side DQ_EQS: a Start's ready over m_ready
    # = H(computed-ready/v1 || 0 || K_match), side A's then side B's, then the reveals; or a Withdraw's over m_withdraw
    # = H(computed-start-statement/v1 || 0 || K_start || 02), K_start = H(computed-start/v1 || 0 || K_match), then the
    # end. Verified where its bytes are; the cell-entry id takes them from the cells the check wrote.
    p = s[1]
    assert s[GEN ** DQ_AT] == GEN ** DT_SSIG
    w = dq_at(src, p)
    assert w[0] == 1
    assert w[1] == 1
    assert w[2] == GEN ** 194
    assert w[3] == GEN ** 192
    side = s[GEN ** DQ_EQS]
    kn = s[GEN ** DQ_KIND]
    m = StackBuf(2)
    kc = dq_buf(s[GEN ** DQ_K], s[GEN ** (DQ_K + 1)], 0, 0)
    if kn == 3:
        ks = dq_d(kq, DC_KST0, kc, GEN ** 64, GEN ** 32)
        wb = dq_buf(ks[0], ks[1], 2, 0)
        mw = dq_d(kq, DC_WD0, wb, GEN ** 64, GEN ** 33)
        m[0] = mw[0]
        m[1] = mw[1]
    else:
        mr = dq_d(kq, DC_RDY0, kc, GEN ** 64, GEN ** 32)
        m[0] = mr[0]
        m[1] = mr[1]
    ky = HeapBuf(4)
    for i in unroll(0, 4):
        ky[GEN ** i] = sd_sel(side, s[GEN ** (DQ_KEY + 4 + i)], s[GEN ** (DQ_KEY + i)])
    x = p * GEN ** 4
    i1 = ss_flush(s[GEN ** DQ_ID], src, s[GEN ** DQ_IF], x)
    so = bs_sigbuf()
    sx_verify(ky[1], ky[GEN], ky[GEN ** 2], ky[GEN ** 3], m[0], m[1], so / GEN)
    i2 = ss_run(i1, so / GEN ** 4, GEN ** 64, GEN ** DQ_SIG)
    x2 = x * GEN ** DQ_SIG
    if kn == 3:
        dq_ctl(t, x2, GEN ** DT_DONE, 1)
        t[GEN ** DQ_EQS] = side
    else:
        if side == 0:
            dq_ctl(t, x2, GEN ** DT_SSIG, 1)
            t[GEN ** DQ_EQS] = 1
        else:
            dq_ctl(t, x2, GEN ** DT_SREV, 1)
            t[GEN ** DQ_EQS] = side
    t[GEN ** DQ_IF] = x2
    t[GEN ** DQ_ID] = i2
    dq_keep(s, t, DQ_IF, DQ_ID + 1, DQ_EQS, DQ_EQS + 1, 0, 0, 0, 0)
    return 1


def dq_srev(src, kq, s, t):
    # A Start's two start reveals, each opening its side's commitment in the table; then the end.
    p = s[1]
    assert s[GEN ** DQ_AT] == GEN ** DT_SREV
    for j in unroll(0, 2):
        c = dq_d(kq, DC_ST0, src, p * GEN ** (32 * j), GEN ** 32)
        assert c[0] == s[GEN ** (DQ_CA + 2 * j)]
        assert c[1] == s[GEN ** (DQ_CA + 2 * j + 1)]
    dq_ctl(t, p * GEN ** 64, GEN ** DT_DONE, 1)
    dq_keep(s, t, 0, 0, 0, 0, 0, 0, 0, 0)
    return 1


def dq_consts():
    kq = HeapBuf(DQ_KB)
    for i in unroll(0, SS_SW):
        kq[GEN ** (DC_E0 + i)] = SS_E0[i]
    for i in unroll(0, 13 * SS_SW):
        kq[GEN ** (DC_ID0 + i)] = DQ_STREAMS[i]
    for i in unroll(0, 8):
        kq[GEN ** (DC_Z + i)] = 0
    return kq


def dq_digest(kq, s):
    # The digest of the state s: its cells (the three stream pointers as zero) and the three streams' cells.
    b = HeapBuf(DQ_DW + 2)
    b[1] = 0
    b[GEN] = DQ_STATE0
    b[GEN ** 2] = DQ_STATE1
    for i in unroll(0, DQ_STW):
        if const(i == DQ_ID):
            b[GEN ** (3 + i)] = 0
        elif const(i == DQ_SD):
            b[GEN ** (3 + i)] = 0
        elif const(i == DQ_TB):
            b[GEN ** (3 + i)] = 0
        else:
            b[GEN ** (3 + i)] = s[GEN ** i]
    for k in unroll(0, 3):
        sk = s[GEN ** (DQ_ID + 2 * k)]
        bk = b * GEN ** (3 + DQ_STW + k * SS_SW)
        for xi in mul_range(1, GEN ** SS_SW):
            bk[xi] = sk[xi]
    b[GEN ** (DQ_DW + 1)] = 0
    d0, d1 = ss_hash(kq, b, GEN ** (16 * DQ_DW))
    return d0, d1


def dq_segment():
    # One segment proof's work: the read from the state the previous segment's digest names (or the occupant's
    # start) over M's bytes from that state's position, and the digest of the state it ends at or, the last, the
    # occupant's fact. The bytes are one hinted copy of M's cells (src): every check and every stream reads them.
    fi = hint_witness("dq_first")
    la = hint_witness("dq_last")
    c0 = hint_witness("dq_c0")
    nch = hint_witness("dq_nch")
    n = hint_witness("dq_steps")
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
    n256 = n128 * n128
    sts = HeapBuf(n256 * GEN ** 256)
    raw = HeapBuf(DQ_STW)
    sw = HeapBuf(3 * SS_SW)
    fs = HeapBuf(DQ_STW)
    fb = HeapBuf(10)
    io = StackBuf(2)
    oo = StackBuf(2)
    kq = dq_consts()
    kd = sd_consts()
    for cg in mul_range(1, nch):
        g2 = cg * cg
        g4 = g2 * g2
        g8 = g4 * g4
        g16 = g8 * g8
        hint_witness(buf[g16 : g16 + 16], "dq_src")
    src = buf / c0
    if fi == 1:
        for i in unroll(0, DQ_STW):
            if const(i == DQ_P):
                sts[GEN ** i] = GEN ** DQ_M_OFF
            elif const(i == DQ_AT):
                sts[GEN ** i] = GEN ** DT_HEAD
            elif const(i == DQ_RUN):
                sts[GEN ** i] = 1
            elif const(i == DQ_IF):
                sts[GEN ** i] = GEN ** DQ_M_OFF
            elif const(i == DQ_ID):
                sts[GEN ** i] = kq * GEN ** DC_ID0
            elif const(i == DQ_SF):
                sts[GEN ** i] = 1
            elif const(i == DQ_SD):
                sts[GEN ** i] = kq * GEN ** DC_SET0
            elif const(i == DQ_TF):
                sts[GEN ** i] = 1
            elif const(i == DQ_TB):
                sts[GEN ** i] = kq * GEN ** DC_TB0
            elif const(i == DQ_LO):
                sts[GEN ** i] = 1
            elif const(i == DQ_LO + 1):
                sts[GEN ** i] = 1
            elif const(i == DQ_OP + 1):
                sts[GEN ** i] = 1
            elif const(i == DQ_OP + 5):
                sts[GEN ** i] = 1
            elif const(i == DQ_FL):
                sts[GEN ** i] = 1
            elif const(i == DQ_SGN):
                sts[GEN ** i] = 1
            elif const(((i + 256 - DQ_PD) // 256) * (1 - (i + 256 - DQ_PD - 12) // 256) == 1):
                if const(i == DQ_PD):
                    sts[GEN ** i] = 0
                elif const(i == DQ_PD + 6):
                    sts[GEN ** i] = 0
                else:
                    sts[GEN ** i] = 1
            else:
                sts[GEN ** i] = 0
        io[0] = DQ_START0
        io[1] = DQ_START1
    else:
        hint_witness(raw[0:DQ_STW], "dq_s0")
        hint_witness(sw[0 : 3 * SS_SW], "dq_sw")
        for i in unroll(0, DQ_STW):
            if const(i == DQ_ID):
                sts[GEN ** i] = sw
            elif const(i == DQ_SD):
                sts[GEN ** i] = sw * GEN ** SS_SW
            elif const(i == DQ_TB):
                sts[GEN ** i] = sw * GEN ** (2 * SS_SW)
            else:
                sts[GEN ** i] = raw[GEN ** i]
        d0, d1 = dq_digest(kq, sts)
        io[0] = d0
        io[1] = d1
    p0 = sts[1]
    done = dq_steps(src, kq, kd, sts, n)
    f = sts * n256
    x1 = f[1]
    assert x1 != p0
    if la == 1:
        # The occupant's end: its id ends here, and the fact.
        assert f[GEN ** DQ_AT] == GEN ** DT_DONE
        idd = ss_flush(f[GEN ** DQ_ID], src, f[GEN ** DQ_IF], x1)
        cid = ss_final(idd)
        kn = f[GEN ** DQ_KIND]
        fb[1] = 0
        fb[GEN] = DQ_KFACT0
        fb[GEN ** 2] = DQ_KFACT1
        fb[GEN ** 3] = cid[0]
        fb[GEN ** 4] = cid[1]
        fb[GEN ** 5] = f[GEN ** DQ_K]
        fb[GEN ** 6] = f[GEN ** (DQ_K + 1)]
        fb[GEN ** 7] = kn
        fb[GEN ** 8] = sd_sel(sd_eq(kn, 0), f[GEN ** (DQ_DU + SD_WIN)], f[GEN ** DQ_FS])
        fb[GEN ** 9] = 0
        e0, e1 = ss_hash(kq, fb, GEN ** (16 * 8))
        oo[0] = e0
        oo[1] = e1
    else:
        # Every stream taking bytes takes them to the segment's end, and from there in the next.
        for k in unroll(0, 3):
            fr = f[GEN ** (DQ_IF + 2 * k)]
            st = f[GEN ** (DQ_ID + 2 * k)]
            if fr == 1:
                fs[GEN ** (DQ_IF + 2 * k)] = 1
                fs[GEN ** (DQ_ID + 2 * k)] = st
            else:
                nf = ss_flush(st, src, fr, x1)
                fs[GEN ** (DQ_IF + 2 * k)] = x1
                fs[GEN ** (DQ_ID + 2 * k)] = nf
        for i in unroll(0, DQ_STW):
            if const(((i + 256 - DQ_IF) // 256) * (1 - (i + 256 - DQ_KIND) // 256) == 0):
                fs[GEN ** i] = f[GEN ** i]
        o0, o1 = dq_digest(kq, fs)
        oo[0] = o0
        oo[1] = o1
    return fi, la, io[0], io[1], oo[0], oo[1]


def dq_statement(o):
    # A segment's statement cells at o (eight): 24, the mark of a SoFi computed-escrow segment; 0; the digest it
    # starts from; the digest it ends at or, the last, the fact; first; last.
    fi, la, i0, i1, o0, o1 = dq_segment()
    o[1] = 24
    o[GEN] = 0
    o[GEN ** 2] = i0
    o[GEN ** 3] = i1
    o[GEN ** 4] = o0
    o[GEN ** 5] = o1
    o[GEN ** 6] = fi
    o[GEN ** 7] = la
    return
