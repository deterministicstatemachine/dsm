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
    kb = HeapBuf(SD_KB)
    for i in unroll(0, SD_KB):
        if const((i + 256 - KD_FA0) // 256 == 0):
            kb[GEN ** i] = SD_TABLE[i]
        elif const((i + 256 - KD_Z) // 256 == 0):
            kb[GEN ** i] = SD_FA0[i - KD_FA0]
        else:
            kb[GEN ** i] = 0
    return kb
