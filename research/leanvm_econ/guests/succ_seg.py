# Research build: successor evidence read as a stream (DSM no-walk acceptance). The reference is
# crates/vault_step/src/successor_stream.rs; this file is its program, built by
# crates/vault_step/src/successor_seg_program.rs from this file's constants and functions, the SPX256f program's,
# and the stream functions of guests/bundle_seg.py (read, not changed: the bundle's program is built without this
# file).
#
# This file holds a stream's run feed and its digest (ss_run, ss_final), then the decode: one segment of the
# evidence's read (ss_segment), from the state a digest names to the state another names or, the last, to its
# fact (a debit's only in a payment's one proof, ss_segment_of(1)).
#
# Coordinates (under 2^21). The evidence's address hashes M = tag || 0 || evidence, a 39-byte prefix and at most
# 1,048,576 bytes of evidence, so a position is a byte of M under 2^21, carried as g^x, and the cells a stream
# reads are the cells of one array; byte y of it is byte y mod 16 of its cell y div 16.
#
# A stream's state, SS_SW cells (successor_seg_program.rs, stream_cells), the bundle's with SS_SLOTS slots:
#   0..4                the block not yet compressed, its bytes past r zero
#   4                   g^r, its bytes (0..64; 64 once a whole block waits for a byte after it)
#   5                   g^b, the blocks compressed in the current chunk (0..15)
#   6, 7                the current chunk's chaining value after them
#   8                   g^n, the chunks completed
#   9..9 + SS_SLOTS     n's bits, low first
#   SS_SL0..SS_SW       the subtree slots: slot l (2 cells) holds the subtree of 2^l chunks bit l names, zero when the
#                       bit is zero
#
# The run feed (ss_run). A stream takes the L bytes [x, x + L) of the cells, L and x values of the run. BLAKE3
# compresses a block once a byte follows it, so with r bytes waiting, nb = (r + L - 1) >> 6 blocks are compressed
# and the rest wait. No block compressed: the bytes join the waiting block (ss_wait, the only place a byte is
# realigned, at most 64 bytes of it). Otherwise:
#   1. the first 64 - r bytes fill the waiting block (ss_wait), which is compressed from the state's own cells;
#   2. every later whole block is read where it lies: the BLAKE3 instruction's shifted read of five cells of the
#      array, its message zero, the shift (x + 64 - r) mod 16 a value in the instruction's metadata. Blocks up to
#      the current chunk's end and blocks after the last whole chunk are straight-line code chosen by their count
#      (ss_part); a whole chunk is one iteration of 16 instructions with constant flags (ss_chunk);
#   3. the chunks completed are pushed on the subtree stack level by level (ss_stack): at each level the slot (when
#      its bit is set) and the level's nodes pair up in order, each pair one parent, and the node left over is the
#      level's new slot. Only the parents BLAKE3 itself computes are hashed: one a chunk, amortized;
#   4. the last (r + L - 1) mod 64 + 1 bytes wait (ss_wait), at least one.
# Every count is derived from the state's r, b, n and from L: the hints are digits, each range-checked, of values
# those fix, and the digits rebuild the values.
#
# What ss_run checks of what it is given: r <= 64, b < 16, n < 2^SS_SLOTS, 1 <= L <= 2^21, x under 2^21, and that
# the chunks after the run have a slot each (n + M < 2^SS_SLOTS). What it keeps and does not check: that the bits
# are n's, that the chaining value and the slots are the stream's, and that a state's cells are a stream's at all.
# A state is the start state or the state a run returned, and a segment's caller binds the one to the other. Nor
# does it know the array's length: the caller's x + L is within the bytes the array holds, and the array has a
# written cell after its last byte's (a range that ends in the array's last cell reads the cell after it, and uses
# no byte of it).

# ======================================================================== successor segments: constants
SS_SLOTS = SS_SLOTS_PLACEHOLDER
SS_SL0 = 9 + SS_SLOTS
SS_SW = 9 + 3 * SS_SLOTS
# The chunks a stream's slots hold are under 2^SS_SLOTS. A chunk's counter is read from the first window table
# (TAB[g^n], n < 4096), so SS_SLOTS is at most 12.
SS_NMAX = 2 ** SS_SLOTS
# A whole block's flags by its place in its chunk: CHUNK_START (1) at 0, CHUNK_END (2) at 15.
SS_FL = [1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]

# ---- the decode's constants
#
# The state between two steps, SS_STW cells (successor_seg_program.rs, Image::cells):
#   0  g^p, the position (a byte of M)             6..9    where each stream that is taking bytes takes them from
#   1  g^at, what the next step reads (SA_*)                (g^x; 1 when it is taking none): the tip's, the
#   2  g^last, the last evidence field read                 operation digest's, the policy's
#   3  g^end, where the operation ends (a byte of M) 9..12   those three streams (pointers; hashed as their cells)
#   4  g^run, a run's bytes left                    12      the operation's tag (0 before it is read)
#   5  g^k, the run's kind (SR_*)                   13, 14  the embedded parent      15, 16  field 7, C_dsm+
#   17, 18  the operation digest                    19, 20  a transfer's recipient device, 21, 22 its genesis
#   23      the amount's value, big-endian, as a fact's cell                         24, 25  the policy commit
#   26      1 when OnlineChecked                    27, 28  a claim's reserve id     29  its generation, as 23
# and the carried policy's parse (successor_stream.rs, Parse):
#   30  g^end, where the policy ends (a byte of M)  31  g^flags                      32  g^(signer keys left)
#   33  g^(32 s), s the UTF-8 automaton's state     34  g^(characters of the text)   35  g^(the key's length)
#   36  the key's Horner sum                        37..53  the keys' fingerprints, the latest first, zero where none
# and, past the SS_STD cells a state's digest holds, the address's stream as the other three are held (ss_digest takes
# it apart, the stream the segment hands on having taken every byte up to there):
#   53  where the address takes its bytes from (g^x; 1 in an anchored policy's read, which no address takes)
#   54  the address's stream (a pointer)
# A stream takes its bytes lazily: a step moves the position, and the bytes [from, p) are taken in one run when a
# step needs the stream (its digest, or bytes of another source next) or when the segment ends. So at a segment's
# end every stream has taken every byte up to there, and a stream that is taking bytes takes them from there.
SS_STW = 55
SS_STD = 53
SQ_AT = 1
SQ_LAST = 2
SQ_OPE = 3
SQ_RUN = 4
SQ_RK = 5
SQ_TIPF = 6
SQ_ODF = 7
SQ_POLF = 8
SQ_TIP = 9
SQ_OD = 10
SQ_POL = 11
SQ_KIND = 12
SQ_PAR = 13
SQ_C = 15
SQ_ODD = 17
SQ_TOD = 19
SQ_TOG = 21
SQ_AMT = 23
SQ_PC = 24
SQ_ONL = 26
SQ_RES = 27
SQ_GEN = 29
SQ_PEND = 30
SQ_FLG = 31
SQ_KEYS = 32
SQ_DFA = 33
SQ_CHR = 34
SQ_KLEN = 35
SQ_ACC = 36
SQ_FP = 37
SQ_ADF = 53
SQ_AD = 54
# What the next step reads (successor_stream.rs, At, in its order).
SA_EV = 0
SA_OPTAG = 1
SA_TODEV = 2
SA_TOGEN = 3
SA_AMOUNT = 4
SA_PC = 5
SA_TERMS = 6
SA_POLLEN = 7
SA_SIGLEN = 8
SA_OPEND = 9
SA_RES = 10
SA_GEN = 11
SA_RUN = 12
SA_TIDLEN = 14
SA_MSGLEN = 15
SA_PHEAD = 16
SA_PRULE = 17
SA_PKEY = 18
SA_PTICK = 19
SA_PALIAS = 20
SA_PDEC = 21
SA_PICON = 22
SA_PALLOW = 23
SA_FEE = 24
SA_SYMLEN = 25
SA_DECMETA = 26
# Research build: an anchored policy read to its end (the policy mode's last state).
SA_PDONE = 27
# Research build: a SoFi operation's head; signed escrow terms' branch count; one branch; computed terms' rest.
SA_SOFI = 28
SA_SBR = 29
SA_SBRANCH = 30
SA_SCOMP = 31
# A run's kind (successor_stream.rs, Run, in its order).
SR_OPSIG = 2
SR_ENT = 3
SR_ENC = 4
SR_TID = 5
SR_MSG = 6
SR_KEY = 7
SR_TICK = 8
SR_ALIAS = 9
SR_DESC = 10
SR_ICON = 11
SR_IDS = 12
SR_NAME = 13
SR_SYM = 14
SR_META = 15
# Research build (ec_payment alone): a payment's carried policy, a run of bytes the decode does not read.
SR_PAID = 16
# Research build: the operation kind the policy mode holds (no operation's tag: a creation's is 20).
SS_KPOLICY = 255
# The arms of a step (successor_seg_program.rs, arm): 0..7 an evidence field (1..7); 7, 8, 9 the operation's tag (a
# transfer's, a faucet claim's, a burn's); 10..15 a 32-byte field of the operation (F32_*); 15..19 the lengths of the
# carried policy, of the operation's signature field, of a burn's token id and of its message; 19 and 20 a
# transfer's end (without and with an authority policy); 21 the amount; 22 a claim's generation; 23 a piece of a run
# no byte of which is read; 24 a piece of a text, 25 of a signer key; 26..34 the carried policy's parts (SA_PHEAD on);
# research build: 34 a creation's tag, 35 its fee and its name's length, 36 its symbol's length, 37 its decimals and
# metadata flag; 38 an id of an anchored policy's allowlist that is its creator's device; 39 a SoFi operation's tag,
# 40..43 its head (a setup's, a market vault creation's, an escrow vault creation's), 43 signed escrow terms' branch
# count, 44 one branch, 45 computed escrow terms' rest.
SS_NARMS = 46
# Research build: a SoFi operation's head from its tag (successor_seg_program.rs, SOFI_*_HEAD), and where the genesis
# state's market slot lies in a creation's head.
SS_HSETUP = 247
SS_HVAULT = 551
SS_HESCROW = 471
SS_SLOT = 157
# "-wins", after a computed escrow's first two labels' first letters.
SS_WINS = [45, 119, 105, 110, 115]
# A 32-byte field of the operation: the state it is read in, the state after it, and where its value is kept (0:
# nowhere): the recipient device, the recipient genesis, the policy commit, the terms, a claim's reserve.
F32_AT = [2, 3, 5, 6, 10]
F32_TO = [3, 4, 6, 7, 11]
F32_ST = [19, 21, 24, 0, 27]
# The evidence's first byte in M: the address's tag and its zero byte come first.
SS_M_OFF = 39
# The longest evidence a storage node holds (successor_stream.rs, MAX_EVIDENCE_BYTES): its end in M.
SS_M_END = 1048615
# The device's signature: SPX256f's length.
SS_SIG = 49856
# The UTF-8 automaton (successor_stream.rs, utf8): a state s is held as g^(256 s), so P0 (a character that is not
# white space read, between characters) is 1 and U0 (none read, between characters) g^2048.
# Its tables: the state after a byte b in state s, g^(256 s'), at g^(256 s + b); whether a byte begins a character
# (g, else 1: a continuation byte), at g^b.
SS_TT = SS_TT_PLACEHOLDER
SS_LEAD = SS_LEAD_PLACEHOLDER
# The constants block: the stream of a plain BLAKE3, the streams the address, the chain tip, the operation digest
# and the policy commit begin from (each after its tag and zero byte), eight zero cells, then the automaton's
# tables.
SK_E0 = 0
SK_ADDR0 = 48
SK_TIP0 = 96
SK_OPD0 = 144
SK_POL0 = 192
SK_Z = 240
SK_TT = 248
SK_LEAD = 4856
# Research build: the streams escrow terms' inner digest and their address begin from (5112..5160 unused).
SK_ESC0 = 5160
SK_ADT0 = 5208
SS_KB = 5256
SS_ESC0 = SS_ESC0_PLACEHOLDER
SS_ADT0 = SS_ADT0_PLACEHOLDER
# Research build: the streams the digests a SoFi head's step computes of its bytes begin from (econ.rs, sofi_values
# and sofi_head_checks), each after its tag and zero byte, held in the head's step alone: a creation's vault id, state
# leaf value, record leaf value, market policy's inner digest and address; a setup's setup id, h0 and relationship
# leaf value (after its envelope); the values digest of each kind.
SS_VID0 = SS_VID0_PLACEHOLDER
SS_VLS0 = SS_VLS0_PLACEHOLDER
SS_LST0 = SS_LST0_PLACEHOLDER
SS_MKT0 = SS_MKT0_PLACEHOLDER
SS_MADT0 = SS_MADT0_PLACEHOLDER
SS_SID0 = SS_SID0_PLACEHOLDER
SS_RG0 = SS_RG0_PLACEHOLDER
SS_RLS0 = SS_RLS0_PLACEHOLDER
SS_XS0 = SS_XS0_PLACEHOLDER
SS_XV0 = SS_XV0_PLACEHOLDER
SS_XE0 = SS_XE0_PLACEHOLDER
SS_E0 = SS_E0_PLACEHOLDER
SS_ADDR0 = SS_ADDR0_PLACEHOLDER
SS_TIP0 = SS_TIP0_PLACEHOLDER
SS_OPD0 = SS_OPD0_PLACEHOLDER
SS_POL0 = SS_POL0_PLACEHOLDER
# A state's digest: BLAKE3 of the tag's two cells (H(DSM/economic-proof/successor-stream/state/v2 || 0)), the
# state's cells (a stream's pointer as zero) and the four streams' cells, the address's first.
SS_DW = 2 + SS_STD + 4 * SS_SW
SS_STATE0 = SS_STATE0_PLACEHOLDER
SS_STATE1 = SS_STATE1_PLACEHOLDER
# The digest of the state before the evidence's first byte.
SS_START0 = SS_START0_PLACEHOLDER
SS_START1 = SS_START1_PLACEHOLDER
# The three facts' tags (facts.rs: successor, credit_successor, faucet_successor), each H(tag || 0).
SS_KSUCC0 = SS_KSUCC0_PLACEHOLDER
SS_KSUCC1 = SS_KSUCC1_PLACEHOLDER
SS_KCSUCC0 = SS_KCSUCC0_PLACEHOLDER
SS_KCSUCC1 = SS_KCSUCC1_PLACEHOLDER
SS_KFSUCC0 = SS_KFSUCC0_PLACEHOLDER
SS_KFSUCC1 = SS_KFSUCC1_PLACEHOLDER
# Research build: a creation's successor fact's tag and the anchored policy fact's (facts.rs, create_successor,
# anchored_policy), each H(tag || 0); the constant a policy read's first segment starts from.
SS_KCREATE0 = SS_KCREATE0_PLACEHOLDER
SS_KCREATE1 = SS_KCREATE1_PLACEHOLDER
SS_KPOL0 = SS_KPOL0_PLACEHOLDER
SS_KPOL1 = SS_KPOL1_PLACEHOLDER
SS_PSTART0 = SS_PSTART0_PLACEHOLDER
SS_PSTART1 = SS_PSTART1_PLACEHOLDER
# Research build: the SoFi successor fact's tag (facts.rs, sofi_successor), H(tag || 0); the two pre-rooted commits
# (econ.rs, PRE_ROOTED), whose funded tokens carry no policy.
SS_KSOFI0 = SS_KSOFI0_PLACEHOLDER
SS_KSOFI1 = SS_KSOFI1_PLACEHOLDER
SS_PRE00 = SS_PRE00_PLACEHOLDER
SS_PRE01 = SS_PRE01_PLACEHOLDER
SS_PRE10 = SS_PRE10_PLACEHOLDER
SS_PRE11 = SS_PRE11_PLACEHOLDER
# The network's reserve (econ.rs, era_reserve_id).
SS_RESERVE0 = SS_RESERVE0_PLACEHOLDER
SS_RESERVE1 = SS_RESERVE1_PLACEHOLDER

# ======================================================================== successor segments: functions


def ss_mdpos(k: Const):
    # The metadata of a whole block at place k of its chunk, less its counter: 64 bytes and its flags.
    return const((64 + SS_FL[k] * TWO_32) * Y_TOWER)


@inline
def ss_cell(x):
    # A position x = 16 c + s under 2^21: g^s and g^c. A hinted digit is at most 16 bits, so c = 2 c1 + c0; each
    # digit is range-checked and the three rebuild x.
    ds = StackBuf(1)
    hint_decompose_digits_exponent(ds, x, 21, 1, 4, 0)
    sg = ds[0]
    d0 = StackBuf(1)
    hint_decompose_digits_exponent(d0, x, 21, 1, 1, 4)
    c0 = d0[0]
    d1 = StackBuf(1)
    hint_decompose_digits_exponent(d1, x, 21, 1, 16, 5)
    c1 = d1[0]
    assert log(sg) < 16
    assert log(c0) < 2
    assert log(c1) < 65536
    cg = c1 * c1 * c0
    assert bs_p16(cg) * sg == x
    return sg, cg


def ss_take(src, x, ln, rho):
    # bs_take_ro at these coordinates, for a range of at most 64 bytes: the bytes [x - rho, x + L) of the cells
    # src as cells from byte x - rho (ln = g^L, 1 <= L <= 64, rho < 16): the cells, their count g^J (J <= 5), and
    # g^(e - 1), e the bytes of the range the last cell holds. At a whole-cell offset the cells are src's own;
    # at another, cell J of src from the range's first is read too. x - rho = 16 c + s.
    sg, cg = ss_cell(x / rho)
    # J cells, J - 1 = (rho + L - 1) >> 4; the last holds e of the range's bytes, 1 <= e <= 16.
    u1 = rho * ln / GEN
    dj = StackBuf(1)
    hint_decompose_digits_exponent(dj, u1, 7, 1, 3, 4)
    jm = dj[0]
    assert log(jm) < 5
    em = u1 / bs_p16(jm)
    assert log(em) < 16
    jn = jm * GEN
    o = HeapBuf(jn)
    oc = match(log(sg), range(0, 16), lambda s: bs_realign_ro(src * cg, o, jn, s))
    return oc, jn, em


def ss_wait(wp, r, src, x, hg):
    # A waiting block: the four cells whose bytes below r are those of the cells wp (wp's bytes from r on zero),
    # whose bytes r .. r + h are the bytes [x, x + h) of the cells src, and whose other bytes are zero. r < 64,
    # h >= 1 (hg = g^h), r + h <= 64. Every byte taken from src is range-checked once.
    nw = HeapBuf(4)
    a = HeapBuf(8)
    # r = 16 rc + rho: the block's whole cells, and the bytes of its partial cell.
    dr = StackBuf(1)
    hint_decompose_digits_exponent(dr, r, 7, 1, 4, 0)
    rho = dr[0]
    dq = StackBuf(1)
    hint_decompose_digits_exponent(dq, r, 7, 1, 3, 4)
    rc = dq[0]
    assert log(rho) < 16
    assert log(rc) < 4
    assert bs_p16(rc) * rho == r
    assert log(r * hg) < 65
    o, jn, em = ss_take(src, x, hg, rho)
    jm = jn / GEN
    for ig in mul_range(1, rc):
        a[ig] = wp[ig]
    ar = a * rc
    pbc = wp[rc]
    if jn == GEN:
        ar[1] = bs_merge(pbc, bs_merge(o[1], 0, em * GEN), rho)
    else:
        ar[1] = bs_merge(pbc, o[1], rho)
        for jg in mul_range(GEN, jm):
            ar[jg] = o[jg]
        ar[jm] = bs_merge(o[jm], 0, em * GEN)
    # Zero cells to the block's end: rc + J <= 4.
    az = ar * jn
    zg = GEN ** 4 / (rc * jn)
    assert log(zg) < 5
    for ig in mul_range(1, zg):
        az[ig] = 0
    for i in unroll(0, 4):
        nw[GEN ** i] = a[GEN ** i]
    return nw


def ss_part(wp, c0, c1, mb, fs, fe, k: Const):
    # The chaining value c after k < 16 whole blocks of one chunk read where they lie: block j is the 64 bytes of
    # the cells wp + 4 j .. from the shift's byte on, its message zero. mb is the counter and the shift's selector;
    # fs (0 or 1) puts CHUNK_START on the first block, fe CHUNK_END on the last. k = 0: c itself.
    o = StackBuf(2)
    if const(k == 0):
        o[0] = c0
        o[1] = c1
    else:
        # The frame's cells are sized for 15 blocks: 61 cells read, a zero after the last read, two zero cells the
        # message.
        m = StackBuf(64)
        for j in unroll(0, 4 * k + 1):
            m[j] = wp[GEN ** j]
        m[4 * k + 1] = 0
        m[62] = 0
        m[63] = 0
        cv = StackBuf(32)
        cv[0] = c0
        cv[1] = c1
        md = const(64 * Y_TOWER) + mb
        for j in unroll(0, k):
            mdj = md
            if const(j == 0):
                mdj = mdj + fs * const(TWO_32 * Y_TOWER)
            if const(j == k - 1):
                mdj = mdj + fe * const(2 * TWO_32 * Y_TOWER)
            blake3(m[62:64], m[62:64], cv[2 * j : 2 * j + 2], mdj, cv[2 * j + 2 : 2 * j + 4], x=m[4 * j + 2 : 4 * j + 4], y=m[4 * j + 4 : 4 * j + 6], w=m[4 * j : 4 * j + 2])
        o[0] = cv[2 * k]
        o[1] = cv[2 * k + 1]
    return o[0], o[1]


@inline
def ss_chunk(wp, mb):
    # The chaining value of one whole chunk read where it lies: its 1,024 bytes are the bytes of the cells from wp
    # from the shift's byte on, each block the instruction's shifted read of five cells, its message zero, the
    # flags constant (CHUNK_START on the first block, CHUNK_END on the last). mb is the counter and the selector.
    m = StackBuf(67)
    for k in unroll(0, 65):
        m[k] = wp[GEN ** k]
    m[65] = 0
    m[66] = 0
    cv = StackBuf(34)
    cv[0] = B3_IV0
    cv[1] = B3_IV1
    mds = const((64 + TWO_32) * Y_TOWER) + mb
    mdm = const(64 * Y_TOWER) + mb
    mde = const((64 + 2 * TWO_32) * Y_TOWER) + mb
    blake3(m[65:67], m[65:67], cv[0:2], mds, cv[2:4], x=m[2:4], y=m[4:6], w=m[0:2])
    for k in unroll(1, 15):
        blake3(m[65:67], m[65:67], cv[2 * k : 2 * k + 2], mdm, cv[2 * k + 2 : 2 * k + 4], x=m[4 * k + 2 : 4 * k + 4], y=m[4 * k + 4 : 4 * k + 6], w=m[4 * k : 4 * k + 2])
    blake3(m[65:67], m[65:67], cv[30:32], mde, cv[32:34], x=m[62:64], y=m[64:66], w=m[60:62])
    o = StackBuf(2)
    o[0] = cv[32]
    o[1] = cv[33]
    return o


def ss_stack(st, ns, pb, mg, stride):
    # The subtree stack of the state st after M >= 1 more chunks (mg = g^M), written to the state ns: its bits and
    # its slots. The chunks' chaining values are the nodes of level 0, node j at the cells 2 + 2 j of pb; level
    # l's cells are pb's from l * stride (stride = g^(2 M + 4)), its first two the level's slot.
    # At each level the slot (when its bit is set) and then the level's nodes are paired in order: each pair's
    # parent is a node of the next level, and a node left over is the level's new slot, its bit set.
    cnt = mg
    pl = pb
    for l in unroll(0, SS_SLOTS):
        b = st[GEN ** (9 + l)]
        pl[1] = st[GEN ** (SS_SL0 + 2 * l)]
        pl[GEN] = st[GEN ** (SS_SL0 + 2 * l + 1)]
        # The sequence begins at the slot when its bit is set, at the first node when not: len = cnt + b.
        base = pl * (GEN ** 2 + b * (GEN ** 2 + 1))
        lg = cnt * (1 + b * (GEN + 1))
        # len = 2 p + left.
        dp = StackBuf(1)
        hint_decompose_digits_exponent(dp, lg, 12, 1, 11, 1)
        pg = dp[0]
        assert log(pg) < 2048
        lf = lg / (pg * pg)
        assert log(lf) < 2
        nxt = pl * stride
        for ig in mul_range(1, pg):
            i2 = ig * ig
            pr = base * i2 * i2
            pm = StackBuf(4)
            pm[0] = pr[1]
            pm[1] = pr[GEN]
            pm[2] = pr[GEN ** 2]
            pm[3] = pr[GEN ** 3]
            iv = StackBuf(2)
            iv[0] = B3_IV0
            iv[1] = B3_IV1
            up = StackBuf(2)
            blake3(pm[0:2], pm[2:4], iv, BS_MD_PARENT, up)
            nd = nxt * i2
            nd[GEN ** 2] = up[0]
            nd[GEN ** 3] = up[1]
        # The node left over, at 2 p of the sequence.
        ns[GEN ** (9 + l)] = (lf + 1) / (GEN + 1)
        if lf == GEN:
            lo = base * bs_p4(pg)
            ns[GEN ** (SS_SL0 + 2 * l)] = lo[1]
            ns[GEN ** (SS_SL0 + 2 * l + 1)] = lo[GEN]
        else:
            ns[GEN ** (SS_SL0 + 2 * l)] = 0
            ns[GEN ** (SS_SL0 + 2 * l + 1)] = 0
        cnt = pg
        pl = nxt
    # No pair at the top level: the stream has a slot for every subtree.
    assert cnt == 1
    return


def ss_long(st, ns, src, x, ln, nbg, rm):
    # ss_run where nb >= 1 blocks are compressed (nbg = g^nb), rm = g^(the bytes left waiting, less one).
    r = st[GEN ** 4]
    pos0 = st[GEN ** 5]
    n0 = st[GEN ** 8]
    assert log(pos0) < 16
    assert log(n0) < SS_NMAX
    # The waiting block is filled by the range's first h = 64 - r bytes; the whole blocks after it begin at
    # x1 = x + h = 16 c + s.
    hg = GEN ** 64 / r
    x1 = x * hg
    sg, cg = ss_cell(x1)
    bw = src * cg
    # The waiting block is at place b of its chunk. When it ends the chunk (b = 15) the blocks after it begin one.
    ps = StackBuf(2)
    if pos0 == GEN ** 15:
        ps[0] = 1
        ps[1] = GEN
    else:
        ps[0] = pos0 * GEN
        ps[1] = 1
    p1g = ps[0]
    ld0 = ps[1]
    # The a = nb - 1 blocks after it, the first at place p1: a + p1 = 16 qq + po.
    ag = nbg / GEN
    vg = ag * p1g
    dv = StackBuf(1)
    hint_decompose_digits_exponent(dv, vg, 22, 1, 12, 4)
    qqg = dv[0]
    dw = StackBuf(1)
    hint_decompose_digits_exponent(dw, vg, 22, 1, 4, 0)
    pog = dw[0]
    assert log(pog) < 16
    assert log(qqg) < 4096
    assert bs_p16(qqg) * pog == vg
    # pre blocks to the current chunk's end (e = 1 when they reach it), q whole chunks, post blocks after them.
    cs = StackBuf(4)
    if p1g == 1:
        cs[0] = 1
        cs[1] = 0
        cs[2] = qqg
        cs[3] = pog
    else:
        if qqg == 1:
            cs[0] = ag
            cs[1] = 0
            cs[2] = 1
            cs[3] = 1
        else:
            cs[0] = GEN ** 16 / p1g
            cs[1] = 1
            cs[2] = qqg / GEN
            cs[3] = pog
    preg = cs[0]
    e = cs[1]
    qg = cs[2]
    postg = cs[3]
    # The chunks completed: one by the waiting block or by the pre blocks (never both), and the whole ones.
    leadg = ld0 * (1 + e * (GEN + 1))
    mg = leadg * qg
    stride = mg * mg * GEN ** 4
    sz = stride
    for l in unroll(1, SS_SLOTS):
        sz = sz * stride
    pb = HeapBuf(sz)
    zb = HeapBuf(4)
    for i in unroll(0, 4):
        zb[GEN ** i] = 0
    ws = StackBuf(1)
    if r == GEN ** 64:
        ws[0] = st
    else:
        ws[0] = ss_wait(st, r, src, x, hg)
    wb = ws[0]
    mdx = match(log(sg), range(0, 16), lambda s: bs_selv(s))
    mp0 = match(log(pos0), range(0, 16), lambda k: ss_mdpos(k))
    # Block 0: the waiting block, from the state's own cells.
    m0 = StackBuf(4)
    for i in unroll(0, 4):
        m0[i] = wb[GEN ** i]
    cv0 = StackBuf(2)
    cv0[0] = st[GEN ** 6]
    cv0[1] = st[GEN ** 7]
    nx0 = StackBuf(2)
    blake3(m0[0:2], m0[2:4], cv0, mp0 + TAB[n0], nx0)
    ca = StackBuf(2)
    if pos0 == GEN ** 15:
        pb[GEN ** 2] = nx0[0]
        pb[GEN ** 3] = nx0[1]
        ca[0] = B3_IV0
        ca[1] = B3_IV1
    else:
        ca[0] = nx0[0]
        ca[1] = nx0[1]
    # The pre blocks, in the chunk n0 + ld0.
    n1g = n0 * ld0
    mb1 = TAB[n1g] + mdx
    ca0 = ca[0]
    ca1 = ca[1]
    c0, c1 = match(log(preg), range(0, 16), lambda k: ss_part(bw, ca0, ca1, mb1, 0, e, k))
    cb = StackBuf(2)
    if e == 1:
        pb[GEN ** 2] = c0
        pb[GEN ** 3] = c1
        cb[0] = B3_IV0
        cb[1] = B3_IV1
    else:
        cb[0] = c0
        cb[1] = c1
    # The whole chunks, from the chunk n0 + lead.
    n2g = n0 * leadg
    bw2 = bw * bs_p4(preg)
    for xi in mul_range(1, qg):
        o = ss_chunk(bw2 * bs_p64(xi), TAB[n2g * xi] + mdx)
        j1 = leadg * xi
        nd = pb * j1 * j1
        nd[GEN ** 2] = o[0]
        nd[GEN ** 3] = o[1]
    # The post blocks, in the chunk n0 + lead + q, which they begin.
    n3g = n2g * qg
    bw3 = bw2 * bs_p64(qg)
    mb3 = TAB[n3g] + mdx
    cb0 = cb[0]
    cb1 = cb[1]
    f0, f1 = match(log(postg), range(0, 16), lambda k: ss_part(bw3, cb0, cb1, mb3, 1, 0, k))
    # The bytes left waiting: the range's last rm + 1.
    rn = rm * GEN
    w2 = ss_wait(zb, 1, src, x * ln / rn, rn)
    for i in unroll(0, 4):
        ns[GEN ** i] = w2[GEN ** i]
    ns[GEN ** 4] = rn
    ns[GEN ** 5] = pog
    ns[GEN ** 6] = f0
    ns[GEN ** 7] = f1
    ns[GEN ** 8] = n3g
    if mg == 1:
        for i in unroll(9, SS_SW):
            ns[GEN ** i] = st[GEN ** i]
    else:
        ss_stack(st, ns, pb, mg, stride)
    return


def ss_run(st, src, x, ln):
    # The stream st after the bytes [x, x + L) of the cells src, ln = g^L, L >= 1: a new state.
    ns = HeapBuf(SS_SW)
    r = st[GEN ** 4]
    assert log(r) < 65
    # 1 <= L <= 2^21: a run takes a byte at least, and no more than the coordinates hold. L - 1 is three digits,
    # none over 16 bits (a range check touches the memory at its bound, so a bound of 2^21 would make every
    # program's memory 2^21 cells).
    lsg, lcg = ss_cell(ln / GEN)
    # T = r + L bytes from the waiting block's start: nb = (T - 1) >> 6 blocks are compressed, T - 64 nb wait.
    t1 = r * ln / GEN
    dn = StackBuf(1)
    hint_decompose_digits_exponent(dn, t1, 22, 1, 16, 6)
    nbg = dn[0]
    assert log(nbg) < 65536
    rm = t1 / bs_p64(nbg)
    assert log(rm) < 64
    if nbg == 1:
        # No block is compressed: the bytes join the waiting block.
        w = ss_wait(st, r, src, x, ln)
        for i in unroll(0, 4):
            ns[GEN ** i] = w[GEN ** i]
        ns[GEN ** 4] = r * ln
        for i in unroll(5, SS_SW):
            ns[GEN ** i] = st[GEN ** i]
    else:
        ss_long(st, ns, src, x, ln, nbg, rm)
    return ns


def ss_final(st):
    # The stream's digest (bs_final at SS_SLOTS slots): its waiting block, the chunk's last (CHUNK_END; CHUNK_START
    # when the chunk has no other; ROOT when no chunk precedes it), then the slots whose bits are set, lowest
    # first, ROOT on the highest.
    r = st[GEN ** 4]
    bk = st[GEN ** 5]
    n = st[GEN ** 8]
    fl = HeapBuf(2)
    if bk == 1:
        fl[1] = 1
    else:
        fl[1] = 0
    if n == 1:
        fl[GEN] = 8
    else:
        fl[GEN] = 0
    md = (TAB[r] + (2 + fl[1] + fl[GEN]) * TWO_32) * Y_TOWER + TAB[n]
    pb = StackBuf(4)
    for i in unroll(0, 4):
        pb[i] = st[GEN ** i]
    cv = StackBuf(2)
    cv[0] = st[GEN ** 6]
    cv[1] = st[GEN ** 7]
    c = StackBuf(2)
    blake3(pb[0:2], pb[2:4], cv, md, c)
    # above[l]: some bit above l is set.
    above = StackBuf(SS_SLOTS)
    above[SS_SLOTS - 1] = 0
    for i in unroll(1, SS_SLOTS):
        hb = st[GEN ** (9 + SS_SLOTS - i)]
        above[SS_SLOTS - 1 - i] = above[SS_SLOTS - i] + hb + above[SS_SLOTS - i] * hb
    c0 = c[0]
    c1 = c[1]
    for l in unroll(0, SS_SLOTS):
        b = st[GEN ** (9 + l)]
        rt = b * (1 + above[l])
        pm = StackBuf(4)
        pm[0] = st[GEN ** (SS_SL0 + 2 * l)]
        pm[1] = st[GEN ** (SS_SL0 + 2 * l + 1)]
        pm[2] = c0
        pm[3] = c1
        iv = StackBuf(2)
        iv[0] = B3_IV0
        iv[1] = B3_IV1
        pr = StackBuf(2)
        blake3(pm[0:2], pm[2:4], iv, BS_MD_PARENT + rt * const(8 * TWO_32 * Y_TOWER), pr)
        c0 = c0 + b * (pr[0] + c0)
        c1 = c1 + b * (pr[1] + c1)
    o = StackBuf(2)
    o[0] = c0
    o[1] = c1
    return o


def ss_push(st, h0, h1, l: Const):
    # The stream st at a chunk boundary after 2^l more whole chunks, the chaining value of their subtree (h0, h1)
    # given: a new state, its waiting block empty at the next chunk's start. The subtree is aligned: the chunks st
    # has completed are a multiple of 2^l (its bits below l clear), so the subtree is a node of BLAKE3's tree, and it
    # joins the slots as Stream::push joins a chunk, from level l: paired with each slot whose bit is set, and the
    # parent carried up, until a level whose bit is clear takes it.
    ns = HeapBuf(SS_SW)
    cy = StackBuf(SS_SLOTS + 1)
    cv = StackBuf(2 * SS_SLOTS + 2)
    for i in unroll(0, l):
        assert st[GEN ** (9 + i)] == 0
        ns[GEN ** (9 + i)] = 0
        ns[GEN ** (SS_SL0 + 2 * i)] = st[GEN ** (SS_SL0 + 2 * i)]
        ns[GEN ** (SS_SL0 + 2 * i + 1)] = st[GEN ** (SS_SL0 + 2 * i + 1)]
    cy[l] = 1
    cv[2 * l] = h0
    cv[2 * l + 1] = h1
    for i in unroll(l, SS_SLOTS):
        b = st[GEN ** (9 + i)]
        c = cy[i]
        s0 = st[GEN ** (SS_SL0 + 2 * i)]
        s1 = st[GEN ** (SS_SL0 + 2 * i + 1)]
        if c * b == 1:
            pm = StackBuf(4)
            pm[0] = s0
            pm[1] = s1
            pm[2] = cv[2 * i]
            pm[3] = cv[2 * i + 1]
            iv = StackBuf(2)
            iv[0] = B3_IV0
            iv[1] = B3_IV1
            blake3(pm[0:2], pm[2:4], iv, BS_MD_PARENT, cv[2 * i + 2 : 2 * i + 4])
            cy[i + 1] = 1
            ns[GEN ** (9 + i)] = 0
            ns[GEN ** (SS_SL0 + 2 * i)] = 0
            ns[GEN ** (SS_SL0 + 2 * i + 1)] = 0
        else:
            # The carry stops here (c = 1, b = 0: the level takes the node) or has stopped (c = 0: as it was).
            cy[i + 1] = 0
            cv[2 * i + 2] = 0
            cv[2 * i + 3] = 0
            ns[GEN ** (9 + i)] = b + c
            ns[GEN ** (SS_SL0 + 2 * i)] = s0 + c * (cv[2 * i] + s0)
            ns[GEN ** (SS_SL0 + 2 * i + 1)] = s1 + c * (cv[2 * i + 1] + s1)
    # No carry past the top level: the stream has a slot for every subtree.
    assert cy[SS_SLOTS] == 0
    for i in unroll(0, 4):
        ns[GEN ** i] = 0
    ns[GEN ** 4] = 1
    ns[GEN ** 5] = 1
    ns[GEN ** 6] = B3_IV0
    ns[GEN ** 7] = B3_IV1
    ns[GEN ** 8] = st[GEN ** 8] * GEN ** (2 ** l)
    return ns


def ss_skip(st, src, x, ln):
    # ss_run's state after the bytes [x, x + L) of the cells src (ln = g^L, L >= 1) that no step reads: the same
    # state, with the q whole chunks that lie after the range's first chunk boundary and end before its last byte
    # entering as their subtrees' chaining values, hinted, at their exact chunk counters, rather than compressed
    # from their bytes. The prover names q (ss_skq; 0: an ordinary run) and, for each level, whether a subtree of
    # 2^l chunks enters there (ss_skf), first rising (a subtree where the counter's bit l is set) and then falling,
    # with its value (ss_skh). Every subtree is aligned (ss_push) and the chunks they hold are q: the hinted values
    # are nodes of the very tree BLAKE3 builds over the stream's bytes, so the digest the stream ends in is the
    # digest of a message whose bytes outside those chunks, the bytes the decode reads among them, are src's.
    #
    # Binding rests on BLAKE3's collision resistance and on nothing more: a digest equal to the stream's real
    # digest, the address, the chain tip, the operation digest or the policy commit each is compared with, means
    # every node on the path from the root to each chunk the stream compressed is the real one (else two inputs of
    # one compression give one output), so those chunks' bytes are the real bytes at their counters. The bytes under
    # a hinted subtree are read by no step, so no predicate the decode establishes depends on them.
    qg = hint_witness("ss_skq")
    o = StackBuf(1)
    if qg == 1:
        o[0] = ss_run(st, src, x, ln)
    else:
        assert log(qg) < SS_NMAX
        # d bytes to the current chunk's end (none when its last block waits whole), then q chunks, then the t bytes
        # left, one at least: the stream's last chunk is compressed from its bytes.
        dg = GEN ** 1024 / (bs_p64(st[GEN ** 5]) * st[GEN ** 4])
        qb = bs_p64(bs_p16(qg))
        tg = ln / (dg * qb)
        ss_le(GEN, tg)
        sa = StackBuf(1)
        if dg == 1:
            sa[0] = st
        else:
            sa[0] = ss_run(st, src, x, dg)
        sd = sa[0]
        assert sd[GEN ** 4] == GEN ** 64
        assert sd[GEN ** 5] == GEN ** 15
        # The chunk ends: its last block, CHUNK_END, at its counter; its chaining value joins the slots.
        m0 = StackBuf(4)
        for i in unroll(0, 4):
            m0[i] = sd[GEN ** i]
        cv0 = StackBuf(2)
        cv0[0] = sd[GEN ** 6]
        cv0[1] = sd[GEN ** 7]
        ce = StackBuf(2)
        blake3(m0[0:2], m0[2:4], cv0, ss_mdpos(15) + TAB[sd[GEN ** 8]], ce)
        fl = StackBuf(2 * SS_SLOTS)
        hint_witness(fl[0 : 2 * SS_SLOTS], "ss_skf")
        hv = StackBuf(4 * SS_SLOTS)
        hint_witness(hv[0 : 4 * SS_SLOTS], "ss_skh")
        cur = StackBuf(2 * SS_SLOTS + 1)
        cur[0] = ss_push(sd, ce[0], ce[1], 0)
        for j in unroll(0, SS_SLOTS):
            f = fl[j]
            assert f * f == f
            if f == 1:
                cur[j + 1] = ss_push(cur[j], hv[2 * j], hv[2 * j + 1], j)
            else:
                cur[j + 1] = cur[j]
        for j in unroll(0, SS_SLOTS):
            f = fl[SS_SLOTS + j]
            assert f * f == f
            if f == 1:
                cur[SS_SLOTS + j + 1] = ss_push(cur[SS_SLOTS + j], hv[2 * (SS_SLOTS + j)], hv[2 * (SS_SLOTS + j) + 1], SS_SLOTS - 1 - j)
            else:
                cur[SS_SLOTS + j + 1] = cur[SS_SLOTS + j]
        sz = cur[2 * SS_SLOTS]
        # The chunks completed: the one just ended and the q hinted.
        assert sz[GEN ** 8] == sd[GEN ** 8] * GEN * qg
        o[0] = ss_run(sz, src, x * dg * qb, tg)
    return o[0]


# ======================================================================== successor segments: the decode
#
# The decode is crates/vault_step/src/successor_stream.rs's State::step, one step at a time, each step an arm the
# prover names. An arm requires the state it is the step of (SQ_AT) and reads the evidence's own cells at the
# position: the arm's number decides nothing the bytes and the state do not. A step reads the state at s and
# writes the next at t, SS_STW cells on.
#
# Every length, count and position is decoded from the evidence's bytes (each range-checked where it is split) or
# is the state's; the one value a prover chooses is how many of a run's bytes a step takes (1 <= take <= the run's
# bytes left), which is where a segment may end inside a run.
#
# The evidence's last field, the device's signature, has no arm: it is read by a last segment only (ss_end), from
# its key to the evidence's end, so the signature is checked whole in one proof and a segment that is not the last
# cannot go past field 7.


@inline
def ss_p128(x):
    y = x * x
    y = y * y
    y = y * y
    y = y * y
    y = y * y
    y = y * y
    return y * y


@inline
def ss_p256(x):
    y = ss_p128(x)
    return y * y


@inline
def ss_le(a, b):
    # log a <= log b, the gap under 2^21 (three digits, none over 16 bits).
    lg, lc = ss_cell(b / a)
    return


@inline
def ss_bytes(u):
    # The 16 bytes of the cell u: g^(byte k) at w[k] and its pattern at w[16 + k], each range-checked, the patterns
    # rebuilding u.
    w = StackBuf(32)
    hint_windows_exponent(w, u, 0, 8, 16, 0)
    lo = 0
    hi = 0
    for k in unroll(0, 16):
        dk = w[k]
        assert log(dk) < 256
        w[16 + k] = TAB[dk]
        if const(k // 8 == 0):
            lo = lo + w[16 + k] * GEN ** (8 * k)
        else:
            hi = hi + w[16 + k] * GEN ** (8 * (k - 8))
    assert lo + Y_TOWER * hi == u
    return w


def ss_head(u):
    # An evidence field's head in the cell u, the 16 bytes at the field's key: the key byte's pattern, g^len for
    # the length its varint holds, g^(1 + the varint's bytes), and the length as a pattern (its little-endian
    # bytes). The varint is the one prost writes (minimal), of one to three bytes: a longer one is a length past
    # the coordinates, which no evidence a storage node holds has.
    h = StackBuf(19)
    hint_windows_exponent(h, u, 0, 8, 1, 0)
    for k in unroll(1, 4):
        hint_windows_exponent(h, u, 8 * k, 7, 1, k)
        hint_windows_exponent(h, u, 8 * k + 7, 1, 1, 3 + k)
    hint_windows_exponent(h, u, 32, 8, 12, 7)
    kd = h[0]
    assert log(kd) < 256
    key = TAB[kd]
    lo = key
    for k in unroll(1, 4):
        a = h[k]
        b = h[3 + k]
        assert log(a) < 128
        assert log(b) < 2
        lo = lo + (TAB[a] + TAB[b] * GEN ** 7) * GEN ** (8 * k)
    hi = 0
    for k in unroll(4, 16):
        dk = h[3 + k]
        assert log(dk) < 256
        if const(k // 8 == 0):
            lo = lo + TAB[dk] * GEN ** (8 * k)
        else:
            hi = hi + TAB[dk] * GEN ** (8 * (k - 8))
    assert lo + Y_TOWER * hi == u
    l1 = h[1]
    l2 = h[2]
    l3 = h[3]
    v = StackBuf(3)
    if h[4] == 1:
        v[0] = l1
        v[1] = GEN ** 2
        v[2] = TAB[l1]
    else:
        if h[5] == 1:
            # Minimal: the last byte of a varint of more than one is not zero.
            assert l2 != 1
            v[0] = l1 * ss_p128(l2)
            v[1] = GEN ** 3
            v[2] = TAB[l1] + TAB[l2] * GEN ** 7
        else:
            assert h[6] == 1
            assert l3 != 1
            y = ss_p128(l3)
            v[0] = l1 * ss_p128(l2 * y)
            v[1] = GEN ** 4
            v[2] = TAB[l1] + TAB[l2] * GEN ** 7 + TAB[l3] * GEN ** 14
    return key, v[0], v[1], v[2]


def ss_flush(st, src, fr, to):
    # The stream st after the bytes [from, to) of the cells src (fr = g^from, to = g^to), itself when there are none.
    o = StackBuf(1)
    if fr == to:
        o[0] = st
    else:
        o[0] = ss_run(st, src, fr, to / fr)
    return o[0]


def ss_flskip(st, src, fr, x, x2):
    # A stream that takes the bytes [fr, x2) of the cells src, those from x on read by no step (fr = g^from, x = g^x,
    # x2 = g^x2, from <= x < x2): the bytes before x as ss_flush takes them, the rest as ss_skip does.
    a = ss_flush(st, src, fr, x)
    b = ss_skip(a, src, x, x2 / x)
    return b


@inline
def ss_ctl(t, p, at, last, ope, run, rk):
    t[1] = p
    t[GEN ** SQ_AT] = at
    t[GEN ** SQ_LAST] = last
    t[GEN ** SQ_OPE] = ope
    t[GEN ** SQ_RUN] = run
    t[GEN ** SQ_RK] = rk
    return


@inline
def ss_strs(t, tipf, odf, polf, tip, od, pol):
    t[GEN ** SQ_TIPF] = tipf
    t[GEN ** SQ_ODF] = odf
    t[GEN ** SQ_POLF] = polf
    t[GEN ** SQ_TIP] = tip
    t[GEN ** SQ_OD] = od
    t[GEN ** SQ_POL] = pol
    return


@inline
def ss_same(s, t):
    # The three streams as they were.
    ss_strs(t, s[GEN ** SQ_TIPF], s[GEN ** SQ_ODF], s[GEN ** SQ_POLF], s[GEN ** SQ_TIP], s[GEN ** SQ_OD], s[GEN ** SQ_POL])
    return


@inline
def ss_keep(s, t, a1: Const, b1: Const, a2: Const, b2: Const):
    # What has been read (the cells from SQ_KIND on), outside [a1, b1) and [a2, b2), as it was.
    for i in unroll(SQ_KIND, SS_STW):
        if const(((i + 256 - a1) // 256) * (1 - (i + 256 - b1) // 256) + ((i + 256 - a2) // 256) * (1 - (i + 256 - b2) // 256) == 0):
            t[GEN ** i] = s[GEN ** i]
    return


@inline
def ss_keep3(s, t, a1: Const, b1: Const, a2: Const, b2: Const, a3: Const, b3: Const):
    # ss_keep outside three ranges.
    for i in unroll(SQ_KIND, SS_STW):
        if const(((i + 256 - a1) // 256) * (1 - (i + 256 - b1) // 256) + ((i + 256 - a2) // 256) * (1 - (i + 256 - b2) // 256) + ((i + 256 - a3) // 256) * (1 - (i + 256 - b3) // 256) == 0):
            t[GEN ** i] = s[GEN ** i]
    return


def ss_takel(src, x, ln):
    # The bytes [x, x + L) of the cells src as cells from byte x (ln = g^L, 1 <= L <= 65,536): the cells, their count
    # g^J (J <= 4,096), and g^(e - 1), e the bytes of the range the last cell holds. x = 16 c + s.
    sg, cg = ss_cell(x)
    u1 = ln / GEN
    dj = StackBuf(1)
    hint_decompose_digits_exponent(dj, u1, 21, 1, 12, 4)
    jm = dj[0]
    assert log(jm) < 4096
    em = u1 / bs_p16(jm)
    assert log(em) < 16
    jn = jm * GEN
    o = HeapBuf(jn)
    oc = match(log(sg), range(0, 16), lambda s: bs_realign_ro(src * cg, o, jn, s))
    return oc, jn, em


@inline
def ss_u16(w, k: Const):
    # g^n for the big-endian u16 at bytes k, k + 1 of the cell whose bytes w holds (ss_bytes).
    return w[k + 1] * ss_p256(w[k])


def ss_flags(fl):
    # The flags g^f (f < 8) as their three bits, each 1 or g: the burn flag, the transferable flag, the allowlist flag.
    b = StackBuf(3)
    hint_decompose_digits_exponent(b, fl, 3, 3, 1, 0)
    assert log(b[0]) < 2
    assert log(b[1]) < 2
    assert log(b[2]) < 2
    assert b[0] * b[1] * b[1] * b[2] * b[2] * b[2] * b[2] == fl
    return b[0], b[1], b[2]


def ss_polfin(src, s, pst, pf, pend, found):
    # The carried policy is read to its end: Core's moved_token_policy requires its bytes to hash to the operation's
    # policy_commit (TokenPolicyNotTheToken); then a transfer's arm requires it transferable (TokenNotTransferable).
    # The policy's stream takes its bytes up to its end here; its digest is the policy's. Answers what the next step
    # reads, and the policy's stream. A burn's policy is never parsed: a burn is read in a payment's one proof
    # alone (ss_len, SR_PAID), and whether its token may burn is Core's own check.
    #
    # Research build: an anchored policy (the policy mode, verify_genesis_release) re-hashes to the commit the same
    # way ("policy bytes do not re-hash"), and admits its creator's device to issuance (admits_issuance_to): no
    # allowlist, or one of its ids is the device (found, 1 once ss_hit has read it). Its read ends here.
    #
    # Research build: a SoFi creation's funding policy (funded_tokens_permitted) is transferable
    # (check_market_leg_permitted) as a transfer's is. SQ_ONL counts a market vault creation's two policies: 1 while
    # the first is read (its commit SQ_PC), the second's following; 2 while the second is read (its commit SQ_RES).
    # Answers the count after the policy too. The policy's stream is pst, taking its bytes from pf (the state's own,
    # or after a piece that ends the policy, ss_piece's, having taken them to the piece's end).
    pl = ss_flush(pst, src, pf, pend)
    d = ss_final(pl)
    onl = s[GEN ** SQ_ONL]
    cm = StackBuf(2)
    if onl == 2:
        cm[0] = s[GEN ** SQ_RES]
        cm[1] = s[GEN ** (SQ_RES + 1)]
    else:
        cm[0] = s[GEN ** SQ_PC]
        cm[1] = s[GEN ** (SQ_PC + 1)]
    assert d[0] == cm[0]
    assert d[1] == cm[1]
    burn, move, allow = ss_flags(s[GEN ** SQ_FLG])
    nx = StackBuf(2)
    kind = s[GEN ** SQ_KIND]
    if kind == SS_KPOLICY:
        if allow == GEN:
            assert found == 1
        nx[0] = GEN ** SA_PDONE
        nx[1] = onl
    else:
        assert move == GEN
        if onl == 1:
            nx[0] = GEN ** SA_POLLEN
            nx[1] = 2
        else:
            nx[0] = GEN ** SA_SIGLEN
            nx[1] = onl
    return nx[0], pl, nx[1]


@inline
def ss_dfa_ok(d):
    # A text that is valid UTF-8 ends between characters: the automaton in P0 or U0.
    assert (d + 1) * (d + GEN ** 2048) == 0
    return


def ss_msgend(src, s, t, p2, od, odf):
    # A burn's message is read: the operation ends with it, and the operation digest is its stream's digest (the
    # stream od, taking its bytes from odf). That it is UTF-8 (get_str) is the caller's: ss_text's, or, in a
    # transition's one proof, Core's own check of the current operation.
    ope = s[GEN ** SQ_OPE]
    assert p2 == ope
    od1 = ss_flush(od, src, odf, ope)
    dd = ss_final(od1)
    t[GEN ** SQ_ODD] = dd[0]
    t[GEN ** (SQ_ODD + 1)] = dd[1]
    return od1


def ss_ef(src, kb, s, t, k: Const):
    # An evidence field, arm k: field k + 1 of 1..7. Its key (one byte, wire type 2) and its length; of a 32-byte
    # field (1, 2, 3, 7) its bytes too. Field 4 opens the operation, 5 and 6 a run.
    zb = HeapBuf(4)
    p = s[1]
    last = s[GEN ** SQ_LAST]
    ope = s[GEN ** SQ_OPE]
    tf0 = s[GEN ** SQ_TIPF]
    odf = s[GEN ** SQ_ODF]
    polf = s[GEN ** SQ_POLF]
    tp0 = s[GEN ** SQ_TIP]
    od = s[GEN ** SQ_OD]
    pol = s[GEN ** SQ_POL]
    assert s[GEN ** SQ_AT] == 1
    # The fields ascend, none read twice: the field after the last one read, or a later one where the fields
    # between are ones the evidence may leave out (5 and 6).
    if const(k // 5 == 0):
        assert last == GEN ** k
    if const(k == 5):
        assert (last + GEN ** 4) * (last + GEN ** 5) == 0
    if const(k == 6):
        assert (last + GEN ** 4) * (last + GEN ** 5) * (last + GEN ** 6) == 0
    o, jn, em = ss_take(src, p, GEN ** 16, 1)
    key, ln, hb, pat = ss_head(o[1])
    assert key == const(8 * (k + 1) + 2)
    body = p * hb
    zb[1] = 0
    zb[GEN ** 2] = 0
    zb[GEN ** 3] = 0
    if const(k // 3 == 0):
        # Fields 1, 2, 3: 32 bytes, which the tip takes; the second is the embedded parent.
        assert ln == GEN ** 32
        zb[GEN] = 0
        tp = ss_run(tp0, src, body, GEN ** 32)
        ss_ctl(t, body * GEN ** 32, 1, GEN ** (k + 1), ope, 1, 1)
        ss_strs(t, tf0, odf, polf, tp, od, pol)
        if const(k == 1):
            v, vn, ve = ss_take(src, body, GEN ** 32, 1)
            t[GEN ** SQ_PAR] = v[1]
            t[GEN ** (SQ_PAR + 1)] = v[GEN]
            ss_keep(s, t, SQ_PAR, SQ_PAR + 2, 0, 0)
        else:
            ss_keep(s, t, 0, 0, 0, 0)
    if const(k == 3):
        # Field 4, the operation: not empty. The tip takes its length (four bytes, little-endian) and then its
        # bytes, the operation digest its bytes, from here on.
        assert ln != 1
        zb[GEN] = pat
        tp = ss_run(tp0, zb, GEN ** 16, GEN ** 4)
        ss_ctl(t, body, GEN ** SA_OPTAG, GEN ** 4, body * ln, 1, 1)
        ss_strs(t, body, body, polf, tp, kb * GEN ** SK_OPD0, pol)
        ss_keep(s, t, 0, 0, 0, 0)
    if const(k == 4):
        # Field 5, the entropy: not empty when written. The tip has taken the operation; it takes the entropy's
        # length and then its bytes.
        assert ln != 1
        tp1 = ss_flush(tp0, src, tf0, p)
        zb[GEN] = pat
        tp = ss_run(tp1, zb, GEN ** 16, GEN ** 4)
        ss_ctl(t, body, GEN ** SA_RUN, GEN ** 5, ope, ln, GEN ** SR_ENT)
        ss_strs(t, body, odf, polf, tp, od, pol)
        ss_keep(s, t, 0, 0, 0, 0)
    if const(k == 5):
        # Field 6, the encapsulated part, which may be empty. The tip takes the entropy's length as zero when
        # field 5 was not written, then 01, this field's length and its bytes.
        tp1 = ss_flush(tp0, src, tf0, p)
        zc = StackBuf(2)
        if last == GEN ** 4:
            zc[0] = (1 + pat * GEN ** 8) * GEN ** 32
            zc[1] = GEN ** 9
        else:
            zc[0] = 1 + pat * GEN ** 8
            zc[1] = GEN ** 5
        zb[GEN] = zc[0]
        tp = ss_run(tp1, zb, GEN ** 16, zc[1])
        if ln == 1:
            ss_ctl(t, body, 1, GEN ** 6, ope, 1, 1)
        else:
            ss_ctl(t, body, GEN ** SA_RUN, GEN ** 6, ope, ln, GEN ** SR_ENC)
        ss_strs(t, body, odf, polf, tp, od, pol)
        ss_keep(s, t, 0, 0, 0, 0)
    if const(k == 6):
        # Field 7, C_dsm+: 32 bytes, equal to the tip (CommitmentMismatch). The tip takes the entropy's length as
        # zero when field 5 was not written and one zero byte when field 6 was not.
        assert ln == GEN ** 32
        zb[GEN] = 0
        tp1 = ss_flush(tp0, src, tf0, p)
        tq = StackBuf(1)
        if last == GEN ** 6:
            tq[0] = tp1
        else:
            if last == GEN ** 4:
                tq[0] = ss_run(tp1, zb, GEN ** 16, GEN ** 5)
            else:
                tq[0] = ss_run(tp1, zb, GEN ** 16, GEN)
        tp = tq[0]
        v, vn, ve = ss_take(src, body, GEN ** 32, 1)
        d = ss_final(tp)
        assert d[0] == v[1]
        assert d[1] == v[GEN]
        t[GEN ** SQ_C] = v[1]
        t[GEN ** (SQ_C + 1)] = v[GEN]
        ss_ctl(t, body * GEN ** 32, 1, GEN ** 7, ope, 1, 1)
        ss_strs(t, 1, odf, polf, tp, od, pol)
        ss_keep(s, t, SQ_C, SQ_C + 2, 0, 0)
    return 1


def ss_optag(src, kb, s, t, k: Const):
    # The operation's tag, its first byte: a transfer's (k 0), a faucet claim's (k 1), a burn's (k 2) or a
    # creation's (k 3). An operation of another kind has no arm.
    p = s[1]
    ope = s[GEN ** SQ_OPE]
    assert s[GEN ** SQ_AT] == GEN ** SA_OPTAG
    p2 = p * GEN
    ss_le(p2, ope)
    o, jn, em = ss_take(src, p, GEN ** 16, 1)
    w = ss_bytes(o[1])
    if const(k == 0):
        assert w[16] == 39
        ss_ctl(t, p2, GEN ** SA_TODEV, s[GEN ** SQ_LAST], ope, 1, 1)
        t[GEN ** SQ_KIND] = 39
    if const(k == 1):
        assert w[16] == 31
        ss_ctl(t, p2, GEN ** SA_RES, s[GEN ** SQ_LAST], ope, 1, 1)
        t[GEN ** SQ_KIND] = 31
    if const(k == 2):
        assert w[16] == 5
        ss_ctl(t, p2, GEN ** SA_AMOUNT, s[GEN ** SQ_LAST], ope, 1, 1)
        t[GEN ** SQ_KIND] = 5
    if const(k == 3):
        # Research build: a creation (CreateToken): its token id follows.
        assert w[16] == 20
        ss_ctl(t, p2, GEN ** SA_TIDLEN, s[GEN ** SQ_LAST], ope, 1, 1)
        t[GEN ** SQ_KIND] = 20
    if const(k == 4):
        # Research build: a SoFi setup (34), market vault creation (35) or escrow vault creation (38): its head
        # follows.
        tg = w[16]
        assert (tg + 34) * (tg + 35) * (tg + 38) == 0
        ss_ctl(t, p2, GEN ** SA_SOFI, s[GEN ** SQ_LAST], ope, 1, 1)
        t[GEN ** SQ_KIND] = tg
    ss_same(s, t)
    ss_keep(s, t, SQ_KIND, SQ_KIND + 1, 0, 0)
    return 1


def ss_f32(src, kb, s, t, k: Const):
    # A field of the operation that is 32 bytes behind its four length bytes (little-endian, exactly 32), arm k of
    # F32_*: within the operation, its value kept where the fact or a later check reads it. A burn's policy commit
    # is followed by its policy, a creation's by its fee, a transfer's by its terms.
    p = s[1]
    ope = s[GEN ** SQ_OPE]
    assert s[GEN ** SQ_AT] == GEN ** F32_AT[k]
    p2 = p * GEN ** 36
    ss_le(p2, ope)
    if const(F32_ST[k] != 0):
        # The cells from byte p - 12: the length is the first cell's last four bytes, the value the next two cells.
        o, jn, em = ss_take(src, p, GEN ** 36, GEN ** 12)
        w = ss_bytes(o[1])
        assert w[28] == 32
        assert w[29] == 0
        assert w[30] == 0
        assert w[31] == 0
        t[GEN ** F32_ST[k]] = o[GEN]
        t[GEN ** (F32_ST[k] + 1)] = o[GEN ** 2]
        ss_keep(s, t, F32_ST[k], F32_ST[k] + 2, 0, 0)
    else:
        o, jn, em = ss_take(src, p, GEN ** 16, 1)
        w = ss_bytes(o[1])
        assert w[16] == 32
        assert w[17] == 0
        assert w[18] == 0
        assert w[19] == 0
        ss_keep(s, t, 0, 0, 0, 0)
    if const(k == 2):
        nx = StackBuf(1)
        if s[GEN ** SQ_KIND] == 5:
            nx[0] = GEN ** SA_POLLEN
        else:
            if s[GEN ** SQ_KIND] == 20:
                nx[0] = GEN ** SA_FEE
            else:
                nx[0] = GEN ** SA_TERMS
        ss_ctl(t, p2, nx[0], s[GEN ** SQ_LAST], ope, 1, 1)
    else:
        ss_ctl(t, p2, GEN ** F32_TO[k], s[GEN ** SQ_LAST], ope, 1, 1)
    ss_same(s, t)
    return 1


def ss_amount(src, kb, s, t):
    # A transfer's or a burn's amount: 16 bytes behind their length, the value's eight (little-endian) then the
    # locked half's, which nothing on this path reads. The value is kept as a fact holds it: big-endian, beginning
    # a cell. A transfer's policy commit follows, a burn's token id; a creation's supply (its value half) is read the
    # same way, its policy commit following.
    p = s[1]
    ope = s[GEN ** SQ_OPE]
    assert s[GEN ** SQ_AT] == GEN ** SA_AMOUNT
    p2 = p * GEN ** 20
    ss_le(p2, ope)
    o, jn, em = ss_take(src, p, GEN ** 20, GEN ** 12)
    w = ss_bytes(o[1])
    assert w[28] == 16
    assert w[29] == 0
    assert w[30] == 0
    assert w[31] == 0
    a = ss_bytes(o[GEN])
    v = 0
    for j in unroll(0, 8):
        v = v + a[16 + 7 - j] * GEN ** (8 * j)
    t[GEN ** SQ_AMT] = v
    nx = StackBuf(1)
    if s[GEN ** SQ_KIND] == 5:
        nx[0] = GEN ** SA_TIDLEN
    else:
        nx[0] = GEN ** SA_PC
    ss_ctl(t, p2, nx[0], s[GEN ** SQ_LAST], ope, 1, 1)
    ss_same(s, t)
    ss_keep(s, t, SQ_AMT, SQ_AMT + 1, 0, 0)
    return 1


def ss_len(src, kb, s, t, k: Const, ns):
    # The four length bytes (little-endian) of the carried policy (k 0), of the operation's own signature field
    # (k 1), of a burn's or a creation's token id (k 2) or of a burn's message (k 3): a length within the operation. The policy is not
    # empty (parse_token_policy takes no empty policy) and its parse begins; a run of the others' bytes begins, or,
    # empty, has ended.
    #
    # Research build: in a transition's one proof (ns 1, ec_transition) no token policy is parsed: a transfer's or a
    # burn's carried policy, or a SoFi vault creation's funding policies. Whether the token may move, and whether a
    # policy re-hashes to its commit, is Core's own check of the current operation (moved_token_policy,
    # funded_tokens_permitted), and the claim's signature covers the operation. Its bytes are a run the decode does
    # not read (SR_PAID), hashed with the rest of the evidence (its address, the tip, the operation digest) and by
    # nothing else; the policy commits the operation carries stay bound as their 32 bytes.
    p = s[1]
    ope = s[GEN ** SQ_OPE]
    last = s[GEN ** SQ_LAST]
    if const(k == 0):
        assert s[GEN ** SQ_AT] == GEN ** SA_POLLEN
    if const(k == 1):
        assert s[GEN ** SQ_AT] == GEN ** SA_SIGLEN
    if const(k == 2):
        assert s[GEN ** SQ_AT] == GEN ** SA_TIDLEN
    if const(k == 3):
        assert s[GEN ** SQ_AT] == GEN ** SA_MSGLEN
    p2 = p * GEN ** 4
    o, jn, em = ss_take(src, p, GEN ** 16, 1)
    w = ss_bytes(o[1])
    # n = b0 + 2^8 b1 + 2^16 b2, its fourth byte zero: a longer field is past the operation's end.
    assert w[19] == 0
    y = ss_p256(w[2])
    n = w[0] * ss_p256(w[1] * y)
    ss_le(p2 * n, ope)
    if const(k == 0):
        if ns == 1:
            # A transfer's or a burn's: its signature field's length, or a burn's message's, follows the run. A SoFi
            # vault creation's funding policy: the second's length, or the signature field's (ss_piece).
            kd = s[GEN ** SQ_KIND]
            assert (kd + 39) * (kd + 5) * (kd + 35) * (kd + 38) == 0
            if n == 1:
                assert (kd + 39) * (kd + 5) == 0
                nx = StackBuf(1)
                if kd == 5:
                    nx[0] = GEN ** SA_MSGLEN
                else:
                    nx[0] = GEN ** SA_SIGLEN
                ss_ctl(t, p2, nx[0], last, ope, 1, 1)
            else:
                ss_ctl(t, p2, GEN ** SA_RUN, last, ope, n, GEN ** SR_PAID)
            ss_same(s, t)
            ss_keep(s, t, 0, 0, 0, 0)
        else:
            # The policy's digest begins; the operation digest goes on taking the bytes. Its parse begins afresh
            # (successor_stream.rs, Parse::default): each policy is parsed on its own (parse_token_policy, its signer
            # keys distinct within its own signer set, creator_and_signers), so the keys' fingerprints are this policy's
            # alone. A market vault creation's second funding policy may name a key its first names (one owner's two
            # tokens); a key twice within one policy is still refused at the key's end (ss_key).
            assert n != 1
            ss_ctl(t, p2, GEN ** SA_PHEAD, last, ope, 1, 1)
            ss_strs(t, s[GEN ** SQ_TIPF], s[GEN ** SQ_ODF], p2, s[GEN ** SQ_TIP], s[GEN ** SQ_OD], kb * GEN ** SK_POL0)
            t[GEN ** SQ_PEND] = p2 * n
            for i in unroll(SQ_FLG, SQ_ACC):
                t[GEN ** i] = 1
            t[GEN ** SQ_ACC] = 0
            for i in unroll(0, 16):
                t[GEN ** (SQ_FP + i)] = 0
            ss_keep(s, t, SQ_PEND, SQ_ADF, 0, 0)
    if const(k == 1):
        if n == 1:
            ss_ctl(t, p2, GEN ** SA_OPEND, last, ope, 1, 1)
        else:
            ss_ctl(t, p2, GEN ** SA_RUN, last, ope, n, GEN ** SR_OPSIG)
        ss_same(s, t)
        ss_keep(s, t, 0, 0, 0, 0)
    if const(k == 2):
        # A burn's token id is followed by its policy commit, a creation's by its supply.
        if n == 1:
            nt = StackBuf(1)
            if s[GEN ** SQ_KIND] == 20:
                nt[0] = GEN ** SA_AMOUNT
            else:
                nt[0] = GEN ** SA_PC
            ss_ctl(t, p2, nt[0], last, ope, 1, 1)
        else:
            ss_ctl(t, p2, GEN ** SA_RUN, last, ope, n, GEN ** SR_TID)
        ss_same(s, t)
        ss_keep(s, t, 0, 0, 0, 0)
    if const(k == 3):
        # The message is a string: the UTF-8 automaton begins.
        t[GEN ** SQ_DFA] = GEN ** 2048
        t[GEN ** SQ_CHR] = 1
        if n == 1:
            od1 = ss_msgend(src, s, t, p2, s[GEN ** SQ_OD], s[GEN ** SQ_ODF])
            ss_ctl(t, p2, 1, last, ope, 1, 1)
            ss_strs(t, s[GEN ** SQ_TIPF], 1, s[GEN ** SQ_POLF], s[GEN ** SQ_TIP], od1, s[GEN ** SQ_POL])
            ss_keep(s, t, SQ_ODD, SQ_ODD + 2, SQ_DFA, SQ_CHR + 1)
        else:
            ss_ctl(t, p2, GEN ** SA_RUN, last, ope, n, GEN ** SR_MSG)
            ss_same(s, t)
            ss_keep(s, t, SQ_DFA, SQ_CHR + 1, 0, 0)
    return 1


def ss_opend(src, kb, s, t, k: Const):
    # A transfer's end after its signature field: the operation's end (k 0), or its authority policy and then its
    # end (k 1). The operation digest is its stream's digest.
    p = s[1]
    ope = s[GEN ** SQ_OPE]
    assert s[GEN ** SQ_AT] == GEN ** SA_OPEND
    if const(k == 0):
        assert p == ope
        t[GEN ** SQ_ONL] = s[GEN ** SQ_ONL]
    else:
        # AuthorityPolicy: its tag (1), its mode, two 32-byte ids each behind its length, 74 bytes, and the
        # operation ends. The mode is OnlineChecked (0). OfflineBearerRequired (1) decodes in Core and has no
        # economic write set there (semantic_write_set: NoEconomicWriteSet), so no step carries it; any other
        # mode does not decode.
        assert ope == p * GEN ** 74
        # A creation ends with its signature field: only a transfer carries the policy.
        assert s[GEN ** SQ_KIND] == 39
        o, jn, em = ss_take(src, p, GEN ** 42, 1)
        w = ss_bytes(o[1])
        assert w[16] == 1
        assert w[17] == 0
        assert w[18] == 32
        assert w[19] == 0
        assert w[20] == 0
        assert w[21] == 0
        w2 = ss_bytes(o[GEN ** 2])
        assert w2[22] == 32
        assert w2[23] == 0
        assert w2[24] == 0
        assert w2[25] == 0
        t[GEN ** SQ_ONL] = 1
    od1 = ss_flush(s[GEN ** SQ_OD], src, s[GEN ** SQ_ODF], ope)
    dd = ss_final(od1)
    t[GEN ** SQ_ODD] = dd[0]
    t[GEN ** (SQ_ODD + 1)] = dd[1]
    ss_ctl(t, ope, 1, s[GEN ** SQ_LAST], ope, 1, 1)
    ss_strs(t, s[GEN ** SQ_TIPF], 1, s[GEN ** SQ_POLF], s[GEN ** SQ_TIP], od1, s[GEN ** SQ_POL])
    ss_keep(s, t, SQ_ODD, SQ_ODD + 2, SQ_ONL, SQ_ONL + 1)
    return 1


def ss_gen(src, kb, s, t):
    # A faucet claim's generation, eight bytes (little-endian), and the operation's end: kept as a fact holds it,
    # big-endian, beginning a cell. The operation digest is its stream's digest.
    p = s[1]
    ope = s[GEN ** SQ_OPE]
    assert s[GEN ** SQ_AT] == GEN ** SA_GEN
    assert ope == p * GEN ** 8
    o, jn, em = ss_take(src, p, GEN ** 16, 1)
    a = ss_bytes(o[1])
    v = 0
    for j in unroll(0, 8):
        v = v + a[16 + 7 - j] * GEN ** (8 * j)
    od1 = ss_flush(s[GEN ** SQ_OD], src, s[GEN ** SQ_ODF], ope)
    dd = ss_final(od1)
    t[GEN ** SQ_ODD] = dd[0]
    t[GEN ** (SQ_ODD + 1)] = dd[1]
    t[GEN ** SQ_GEN] = v
    ss_ctl(t, ope, 1, s[GEN ** SQ_LAST], ope, 1, 1)
    ss_strs(t, s[GEN ** SQ_TIPF], 1, s[GEN ** SQ_POLF], s[GEN ** SQ_TIP], od1, s[GEN ** SQ_POL])
    ss_keep(s, t, SQ_ODD, SQ_ODD + 2, SQ_GEN, SQ_GEN + 1)
    return 1


def ss_piece(src, kb, s, t, ns):
    # A piece of a run no byte of which the decode reads: the prover's count of its bytes, one at least and no more
    # than are left. Each stream that takes the run (the address, and of the tip, the operation digest and the
    # policy digest those taking bytes) takes its bytes up to the piece and then the piece itself, the piece's whole
    # chunks as hinted chaining values (ss_skip): none of its bytes is read, so only the chunks at its two ends are
    # compressed. Each then takes its bytes from the piece's end. When the piece ends the run: after the operation's
    # signature field its end follows; after the entropy or the encapsulated part the evidence's next field; after a
    # burn's token id its policy commit, after a creation's its supply; after the allowlist's ids the policy ends.
    #
    # Research build: in a transition's one proof (ns 1) a text is such a run too: a burn's message, a creation's
    # name, symbol and metadata. That each is UTF-8 (get_str) is Core's own check of the current operation, as the
    # carried policy's parse is (ss_len); the bytes are hashed by the digests that take them and read by nothing.
    p = s[1]
    run = s[GEN ** SQ_RUN]
    rk = s[GEN ** SQ_RK]
    assert s[GEN ** SQ_AT] == GEN ** SA_RUN
    # Not a run whose bytes the parse reads: a signer key, or a policy's text; outside a transition's one proof, no
    # text at all.
    assert (rk + GEN ** SR_KEY) * (rk + GEN ** SR_TICK) * (rk + GEN ** SR_ALIAS) * (rk + GEN ** SR_DESC) * (rk + GEN ** SR_ICON) != 0
    if ns == 0:
        assert (rk + GEN ** SR_MSG) * (rk + GEN ** SR_NAME) * (rk + GEN ** SR_SYM) * (rk + GEN ** SR_META) != 0
    tk = hint_witness("ss_take")
    ss_le(GEN, tk)
    ss_le(tk, run)
    r2 = run / tk
    p2 = p * tk
    # The four streams after the piece: each taking bytes takes them to p2 and from there.
    sf = StackBuf(8)
    for i in unroll(0, 3):
        fr = s[GEN ** (SQ_TIPF + i)]
        if fr == 1:
            sf[i] = 1
            sf[4 + i] = s[GEN ** (SQ_TIP + i)]
        else:
            sf[i] = p2
            sf[4 + i] = ss_flskip(s[GEN ** (SQ_TIP + i)], src, fr, p, p2)
    af = s[GEN ** SQ_ADF]
    if af == 1:
        sf[3] = 1
        sf[7] = s[GEN ** SQ_AD]
    else:
        sf[3] = p2
        sf[7] = ss_flskip(s[GEN ** SQ_AD], src, af, p, p2)
    t[GEN ** SQ_ADF] = sf[3]
    t[GEN ** SQ_AD] = sf[7]
    c = StackBuf(5)
    # The count of a market vault creation's funding policies after this piece (SQ_ONL), written once on each path.
    on = s[GEN ** SQ_ONL]
    # The operation digest, its stream and where it takes from: as they were, but where a message's last piece ends
    # the operation (research build, ns 1).
    me = StackBuf(1)
    if r2 == 1:
        if rk == GEN ** SR_MSG:
            me[0] = 1
        else:
            me[0] = 0
    else:
        me[0] = 0
    dm = StackBuf(2)
    if me[0] == 1:
        od1 = ss_msgend(src, s, t, p2, sf[5], sf[1])
        dm[0] = 1
        dm[1] = od1
    else:
        dm[0] = sf[1]
        dm[1] = sf[5]
        t[GEN ** SQ_ODD] = s[GEN ** SQ_ODD]
        t[GEN ** (SQ_ODD + 1)] = s[GEN ** (SQ_ODD + 1)]
    if r2 == 1:
        c[1] = 1
        if rk == GEN ** SR_IDS:
            nx, pl, on2 = ss_polfin(src, s, sf[6], sf[2], p2, s[GEN ** SQ_RES])
            c[0] = nx
            c[2] = 1
            c[3] = pl
            c[4] = on2
        else:
            c[2] = sf[2]
            c[3] = sf[6]
            if rk == GEN ** SR_OPSIG:
                c[0] = GEN ** SA_OPEND
                c[4] = on
            else:
                if rk == GEN ** SR_TID:
                    c[4] = on
                    if s[GEN ** SQ_KIND] == 20:
                        c[0] = GEN ** SA_AMOUNT
                    else:
                        c[0] = GEN ** SA_PC
                else:
                    if rk == GEN ** SR_PAID:
                        # A policy not parsed: after a burn's its message's length follows; after a market vault
                        # creation's first of two funding policies, the second's length (SQ_ONL 1, then 2, as
                        # ss_polfin counts them); else the signature field's.
                        pk = s[GEN ** SQ_KIND]
                        if pk == 5:
                            c[0] = GEN ** SA_MSGLEN
                            c[4] = on
                        else:
                            if (pk + 35) * (pk + 38) == 0:
                                if on == 1:
                                    c[0] = GEN ** SA_POLLEN
                                    c[4] = 2
                                else:
                                    c[0] = GEN ** SA_SIGLEN
                                    c[4] = on
                            else:
                                c[0] = GEN ** SA_SIGLEN
                                c[4] = on
                    else:
                        c[4] = on
                        # Research build (ns 1): a text not parsed. A message ends the operation: the operation
                        # digest is its stream's digest. A creation's name is followed by its symbol's length, its
                        # symbol by its decimals, its metadata by the signature field's length.
                        if rk == GEN ** SR_MSG:
                            c[0] = 1
                        else:
                            if rk == GEN ** SR_NAME:
                                c[0] = GEN ** SA_SYMLEN
                            else:
                                if rk == GEN ** SR_SYM:
                                    c[0] = GEN ** SA_DECMETA
                                else:
                                    if rk == GEN ** SR_META:
                                        c[0] = GEN ** SA_SIGLEN
                                    else:
                                        c[0] = 1
    else:
        c[0] = GEN ** SA_RUN
        c[1] = rk
        c[2] = sf[2]
        c[3] = sf[6]
        c[4] = on
    ss_ctl(t, p2, c[0], s[GEN ** SQ_LAST], s[GEN ** SQ_OPE], r2, c[1])
    ss_strs(t, sf[0], dm[0], c[2], sf[4], dm[1], c[3])
    t[GEN ** SQ_ONL] = c[4]
    ss_keep3(s, t, SQ_ODD, SQ_ODD + 2, SQ_ONL, SQ_ONL + 1, SQ_ADF, SQ_AD + 1)
    return 1


def ss_utf(u, d, kb, n: Const):
    # The first n bytes of the cell u through the UTF-8 automaton from the state d (g^(256 s)): the state after them.
    w = ss_bytes(u)
    tt = kb * GEN ** SK_TT
    dd = d
    for k in unroll(0, n):
        dd = tt[dd * w[k]]
    return dd


def ss_utfc(u, d, c, kb, n: Const):
    # ss_utf, and the characters counted (c = g^m): one more for each byte that begins one.
    w = ss_bytes(u)
    tt = kb * GEN ** SK_TT
    cl = kb * GEN ** SK_LEAD
    dd = d
    cc = c
    for k in unroll(0, n):
        dd = tt[dd * w[k]]
        cc = cc * cl[w[k]]
    return dd, cc


def ss_utfs(o, jn, em, d0, kb):
    # The bytes of the cells o (jn = g^J of them, the last holding e bytes, em = g^(e - 1)) through the automaton.
    jm = jn / GEN
    ds = HeapBuf(jn)
    ds[1] = d0
    for jg in mul_range(1, jm):
        ds[jg * GEN] = ss_utf(o[jg], ds[jg], kb, 16)
    dl = match(log(em), range(0, 16), lambda e: ss_utf(o[jm], ds[jm], kb, e + 1))
    return dl


def ss_utfsc(o, jn, em, d0, c0, kb):
    # ss_utfs, counting characters (the ticker's).
    jm = jn / GEN
    ds = HeapBuf(jn)
    cs = HeapBuf(jn)
    ds[1] = d0
    cs[1] = c0
    for jg in mul_range(1, jm):
        d2, c2 = ss_utfc(o[jg], ds[jg], cs[jg], kb, 16)
        ds[jg * GEN] = d2
        cs[jg * GEN] = c2
    dl, cn = match(log(em), range(0, 16), lambda e: ss_utfc(o[jm], ds[jm], cs[jm], kb, e + 1))
    return dl, cn


def ss_head_of(u, n: Const):
    # The cell holding the first n bytes of the cell u and zero bytes after them.
    w = ss_bytes(u)
    lo = 0
    hi = 0
    for k in unroll(0, n):
        if const(k // 8 == 0):
            lo = lo + w[16 + k] * GEN ** (8 * k)
        else:
            hi = hi + w[16 + k] * GEN ** (8 * (k - 8))
    return lo + Y_TOWER * hi


def ss_text(src, kb, s, t):
    # A piece of a text the parse reads byte by byte (the ticker, the alias, the description, the icon, a burn's
    # message, a creation's name, symbol and metadata): at most 65,536 bytes, one at least and no more than are left, through the UTF-8 automaton. When the
    # piece ends the text: each is valid UTF-8 (str::from_utf8, get_str); the ticker has two to eight characters,
    # the alias one that is not white space (not blank under str::trim). A message ends the operation.
    p = s[1]
    run = s[GEN ** SQ_RUN]
    rk = s[GEN ** SQ_RK]
    last = s[GEN ** SQ_LAST]
    ope = s[GEN ** SQ_OPE]
    assert s[GEN ** SQ_AT] == GEN ** SA_RUN
    assert (rk + GEN ** SR_MSG) * (rk + GEN ** SR_TICK) * (rk + GEN ** SR_ALIAS) * (rk + GEN ** SR_DESC) * (rk + GEN ** SR_ICON) * (rk + GEN ** SR_NAME) * (rk + GEN ** SR_SYM) * (rk + GEN ** SR_META) == 0
    tk = hint_witness("ss_take")
    ss_le(GEN, tk)
    ss_le(tk, run)
    r2 = run / tk
    p2 = p * tk
    o, jn, em = ss_takel(src, p, tk)
    # Characters are counted in the ticker alone (its length is two to eight of them); the other texts need only be
    # UTF-8, the alias not blank.
    dc = StackBuf(2)
    if rk == GEN ** SR_TICK:
        d1, c1 = ss_utfsc(o, jn, em, s[GEN ** SQ_DFA], s[GEN ** SQ_CHR], kb)
        dc[0] = d1
        dc[1] = c1
    else:
        dc[0] = ss_utfs(o, jn, em, s[GEN ** SQ_DFA], kb)
        dc[1] = s[GEN ** SQ_CHR]
    dl = dc[0]
    cn = dc[1]
    t[GEN ** SQ_DFA] = dl
    t[GEN ** SQ_CHR] = cn
    if r2 == 1:
        if rk == GEN ** SR_MSG:
            ss_dfa_ok(dl)
            od1 = ss_msgend(src, s, t, p2, s[GEN ** SQ_OD], s[GEN ** SQ_ODF])
            ss_ctl(t, p2, 1, last, ope, 1, 1)
            ss_strs(t, s[GEN ** SQ_TIPF], 1, s[GEN ** SQ_POLF], s[GEN ** SQ_TIP], od1, s[GEN ** SQ_POL])
            ss_keep(s, t, SQ_ODD, SQ_ODD + 2, SQ_DFA, SQ_CHR + 1)
        else:
            nx = StackBuf(1)
            if rk == GEN ** SR_TICK:
                ss_dfa_ok(dl)
                assert log(cn / GEN ** 2) < 7
                nx[0] = GEN ** SA_PALIAS
            else:
                if rk == GEN ** SR_ALIAS:
                    assert dl == 1
                    nx[0] = GEN ** SA_PDEC
                else:
                    ss_dfa_ok(dl)
                    if rk == GEN ** SR_DESC:
                        nx[0] = GEN ** SA_PICON
                    else:
                        if rk == GEN ** SR_ICON:
                            nx[0] = GEN ** SA_PALLOW
                        else:
                            # A creation's name, then its symbol, then its metadata (get_str: UTF-8).
                            if rk == GEN ** SR_NAME:
                                nx[0] = GEN ** SA_SYMLEN
                            else:
                                if rk == GEN ** SR_SYM:
                                    nx[0] = GEN ** SA_DECMETA
                                else:
                                    nx[0] = GEN ** SA_SIGLEN
            ss_ctl(t, p2, nx[0], last, ope, 1, 1)
            ss_same(s, t)
            ss_keep(s, t, SQ_DFA, SQ_CHR + 1, 0, 0)
    else:
        ss_ctl(t, p2, GEN ** SA_RUN, last, ope, r2, rk)
        ss_same(s, t)
        ss_keep(s, t, SQ_DFA, SQ_CHR + 1, 0, 0)
    return 1


def ss_keysum(o, jn, em, a0, r, r2):
    # The key's Horner sum a0 after the bytes of the cells o (as ss_utfs) at r, over its 16-byte chunks (the last
    # zero-padded), each chunk the cell of its bytes. A piece that does not end the key (r2, the bytes left after
    # it, g^0 when it ends the key) is whole chunks, so every piece starts at a chunk of the key and the sum is the
    # same however the key is cut.
    jm = jn / GEN
    acc = HeapBuf(jn)
    acc[1] = a0
    for jg in mul_range(1, jm):
        acc[jg * GEN] = acc[jg] * r + o[jg]
    lc = StackBuf(1)
    if r2 == 1:
        lc[0] = match(log(em), range(0, 16), lambda e: ss_head_of(o[jm], e + 1))
    else:
        assert em == GEN ** 15
        lc[0] = o[jm]
    return acc[jm] * r + lc[0]


def ss_key(src, kb, s, t):
    # A piece of a signer key: at most 65,536 bytes, one at least and no more than are left, into the key's Horner
    # sum at r, the policy commit's first cell. When the piece ends the key, its fingerprint (successor_stream.rs,
    # fingerprint: the sum, plus g^len r^65536) differs from every fingerprint kept of this policy's keys (ss_len
    # begins each policy with none kept; parse_token_policy refuses a signer set with a key twice; a key's bytes,
    # and so its fingerprint, differ from another key's but with probability 2^-112 at the commit, which the
    # policy's bytes fix), and is kept first.
    p = s[1]
    run = s[GEN ** SQ_RUN]
    rk = s[GEN ** SQ_RK]
    last = s[GEN ** SQ_LAST]
    ope = s[GEN ** SQ_OPE]
    assert s[GEN ** SQ_AT] == GEN ** SA_RUN
    assert rk == GEN ** SR_KEY
    tk = hint_witness("ss_take")
    ss_le(GEN, tk)
    ss_le(tk, run)
    r2 = run / tk
    p2 = p * tk
    o, jn, em = ss_takel(src, p, tk)
    r = s[GEN ** SQ_PC]
    an = ss_keysum(o, jn, em, s[GEN ** SQ_ACC], r, r2)
    t[GEN ** SQ_ACC] = an
    if r2 == 1:
        r16 = r
        for i in unroll(0, 16):
            r16 = r16 * r16
        f = an + s[GEN ** SQ_KLEN] * r16
        pr = 1
        for i in unroll(0, 16):
            pr = pr * (f + s[GEN ** (SQ_FP + i)])
        assert pr != 0
        t[GEN ** SQ_FP] = f
        for i in unroll(1, 16):
            t[GEN ** (SQ_FP + i)] = s[GEN ** (SQ_FP + i - 1)]
        k2 = s[GEN ** SQ_KEYS] / GEN
        t[GEN ** SQ_KEYS] = k2
        nx = StackBuf(1)
        if k2 == 1:
            nx[0] = GEN ** SA_PTICK
        else:
            nx[0] = GEN ** SA_PKEY
        ss_ctl(t, p2, nx[0], last, ope, 1, 1)
        ss_same(s, t)
        ss_keep(s, t, SQ_KEYS, SQ_KEYS + 1, SQ_ACC, SQ_FP + 16)
    else:
        ss_ctl(t, p2, GEN ** SA_RUN, last, ope, r2, rk)
        ss_same(s, t)
        ss_keep(s, t, SQ_ACC, SQ_ACC + 1, 0, 0)
    return 1


def ss_phead(src, kb, s, t):
    # The carried policy's head (parse_token_policy): TokenPolicyV3's one field, its key 0a and the blob's length,
    # minimal (ss_head), the blob running to the policy's end and not empty; then the blob's version 3, kind 0
    # (fungible), class 0 (native), its flags (no bit but the burn, transferable and allowlist flags) and its rule:
    # 0 all at creation, 1 faucet.
    p = s[1]
    pend = s[GEN ** SQ_PEND]
    assert s[GEN ** SQ_AT] == GEN ** SA_PHEAD
    o, jn, em = ss_take(src, p, GEN ** 16, 1)
    key, ln, hb, pat = ss_head(o[1])
    assert key == 10
    body = p * hb
    assert ln != 1
    assert body * ln == pend
    p2 = body * GEN ** 5
    ss_le(p2, pend)
    h, hn, he = ss_take(src, body, GEN ** 5, 1)
    w = ss_bytes(h[1])
    assert w[16] == 3
    assert w[17] == 0
    assert w[18] == 0
    assert log(w[3]) < 8
    assert log(w[4]) < 2
    t[GEN ** SQ_FLG] = w[3]
    if s[GEN ** SQ_KIND] == SS_KPOLICY:
        # Research build: an anchored policy releases its supply at creation (verify_genesis_release:
        # Release::AllAtCreation, else "the token's release rule does not release its supply at creation").
        assert w[4] == 1
    nx = StackBuf(1)
    if w[4] == 1:
        nx[0] = GEN ** SA_PRULE
    else:
        nx[0] = GEN ** SA_PTICK
    ss_ctl(t, p2, nx[0], s[GEN ** SQ_LAST], s[GEN ** SQ_OPE], 1, 1)
    ss_same(s, t)
    ss_keep(s, t, SQ_FLG, SQ_FLG + 1, 0, 0)
    return 1


def ss_prule(src, kb, s, t):
    # All at creation: the creator's genesis and device (64 bytes a carried policy's check does not read, an anchored
    # policy's fact names), the threshold and the signer count, 1 <= threshold <= count <= 16.
    p = s[1]
    pend = s[GEN ** SQ_PEND]
    assert s[GEN ** SQ_AT] == GEN ** SA_PRULE
    p2 = p * GEN ** 66
    ss_le(p2, pend)
    o, jn, em = ss_take(src, p * GEN ** 64, GEN ** 2, 1)
    w = ss_bytes(o[1])
    th = w[0]
    ct = w[1]
    assert log(ct / GEN) < 16
    assert log(th / GEN) < 16
    ss_le(th, ct)
    t[GEN ** SQ_KEYS] = ct
    ss_ctl(t, p2, GEN ** SA_PKEY, s[GEN ** SQ_LAST], s[GEN ** SQ_OPE], 1, 1)
    ss_same(s, t)
    if s[GEN ** SQ_KIND] == SS_KPOLICY:
        # Research build: an anchored policy's creator, its genesis and device, which its fact names (the step
        # owing it compares them with its register's).
        g, gn, ge = ss_take(src, p, GEN ** 64, 1)
        t[GEN ** SQ_TOG] = g[1]
        t[GEN ** (SQ_TOG + 1)] = g[GEN]
        t[GEN ** SQ_TOD] = g[GEN ** 2]
        t[GEN ** (SQ_TOD + 1)] = g[GEN ** 3]
        ss_keep(s, t, SQ_KEYS, SQ_KEYS + 1, SQ_TOD, SQ_TOG + 2)
    else:
        ss_keep(s, t, SQ_KEYS, SQ_KEYS + 1, 0, 0)
    return 1


def ss_pkey(src, kb, s, t):
    # A signer key's length (u16, big-endian), not zero, the key within the policy: its run begins.
    p = s[1]
    pend = s[GEN ** SQ_PEND]
    assert s[GEN ** SQ_AT] == GEN ** SA_PKEY
    p2 = p * GEN ** 2
    o, jn, em = ss_take(src, p, GEN ** 2, 1)
    w = ss_bytes(o[1])
    gn = ss_u16(w, 0)
    assert gn != 1
    ss_le(p2 * gn, pend)
    t[GEN ** SQ_KLEN] = gn
    t[GEN ** SQ_ACC] = 0
    ss_ctl(t, p2, GEN ** SA_RUN, s[GEN ** SQ_LAST], s[GEN ** SQ_OPE], gn, GEN ** SR_KEY)
    ss_same(s, t)
    ss_keep(s, t, SQ_KLEN, SQ_ACC + 1, 0, 0)
    return 1


def ss_ptext(src, kb, s, t, k: Const):
    # The length of a text of the policy and what is read with it: the ticker's (k 0, one byte), the alias's (k 1),
    # the decimals, the supply and the description's length (k 2: the decimals at most 18, the supply, 16 bytes
    # big-endian, not zero), the icon's (k 3). The text lies within the policy and its automaton begins; the ticker
    # and the alias are not empty (a ticker of no character, an alias of none, does not parse), and an empty
    # description or icon is read.
    p = s[1]
    pend = s[GEN ** SQ_PEND]
    gl = StackBuf(2)
    pm = StackBuf(1)
    if const(k != 2):
        pm[0] = 0
    if const(k == 0):
        assert s[GEN ** SQ_AT] == GEN ** SA_PTICK
        o, jn, em = ss_take(src, p, GEN, 1)
        w = ss_bytes(o[1])
        gl[0] = w[0]
        gl[1] = p * GEN
    if const(k == 1):
        assert s[GEN ** SQ_AT] == GEN ** SA_PALIAS
        o, jn, em = ss_take(src, p, GEN ** 2, 1)
        w = ss_bytes(o[1])
        gl[0] = ss_u16(w, 0)
        gl[1] = p * GEN ** 2
    if const(k == 2):
        assert s[GEN ** SQ_AT] == GEN ** SA_PDEC
        o, jn, em = ss_take(src, p, GEN ** 19, 1)
        w = ss_bytes(o[1])
        w2 = ss_bytes(o[GEN])
        assert log(w[0]) < 19
        # Bytes 1..15 of the first cell (its byte 0 taken off) and byte 0 of the second hold disjoint bits.
        assert o[1] + w[16] + w2[16] != 0
        gl[0] = ss_u16(w2, 1)
        gl[1] = p * GEN ** 19
        if s[GEN ** SQ_KIND] == SS_KPOLICY:
            # Research build: an anchored policy's genesis supply fits one balance (verify_genesis_release: its high
            # eight bytes zero) and is what its fact names: the low eight, big-endian, beginning a cell.
            for j in unroll(1, 9):
                assert w[j] == 1
            v = 0
            for j in unroll(0, 7):
                v = v + w[16 + 9 + j] * GEN ** (8 * j)
            t[GEN ** SQ_AMT] = v + w2[16] * GEN ** 56
            pm[0] = 1
        else:
            pm[0] = 0
    if const(k == 3):
        assert s[GEN ** SQ_AT] == GEN ** SA_PICON
        o, jn, em = ss_take(src, p, GEN ** 2, 1)
        w = ss_bytes(o[1])
        gl[0] = ss_u16(w, 0)
        gl[1] = p * GEN ** 2
    gn = gl[0]
    p2 = gl[1]
    ss_le(p2 * gn, pend)
    t[GEN ** SQ_DFA] = GEN ** 2048
    t[GEN ** SQ_CHR] = 1
    if const(k // 2 == 0):
        assert gn != 1
        ss_ctl(t, p2, GEN ** SA_RUN, s[GEN ** SQ_LAST], s[GEN ** SQ_OPE], gn, GEN ** const(SR_TICK + k))
    else:
        if gn == 1:
            ss_ctl(t, p2, GEN ** const(SA_PICON + k - 2), s[GEN ** SQ_LAST], s[GEN ** SQ_OPE], 1, 1)
        else:
            ss_ctl(t, p2, GEN ** SA_RUN, s[GEN ** SQ_LAST], s[GEN ** SQ_OPE], gn, GEN ** const(SR_TICK + k))
    ss_same(s, t)
    if pm[0] == 1:
        ss_keep(s, t, SQ_DFA, SQ_CHR + 1, SQ_AMT, SQ_AMT + 1)
    else:
        ss_keep(s, t, SQ_DFA, SQ_CHR + 1, 0, 0)
    return 1


def ss_pallow(src, kb, s, t):
    # The allowlist: its kind (0 none, its count 0; 1 inline, its count not 0) and its count (u16, big-endian); the
    # allowlist flag set exactly when ids are carried; the ids (32 bytes each) end the blob. Their run begins, or,
    # none, the policy has ended.
    p = s[1]
    pend = s[GEN ** SQ_PEND]
    assert s[GEN ** SQ_AT] == GEN ** SA_PALLOW
    o, jn, em = ss_take(src, p, GEN ** 3, 1)
    w = ss_bytes(o[1])
    assert log(w[0]) < 2
    gc = ss_u16(w, 1)
    burn, move, allow = ss_flags(s[GEN ** SQ_FLG])
    if w[0] == 1:
        assert gc == 1
        assert allow == 1
    else:
        assert gc != 1
        assert allow == GEN
    g2 = gc * gc
    g4 = g2 * g2
    g8 = g4 * g4
    g16 = g8 * g8
    g32 = g16 * g16
    p2 = p * GEN ** 3
    assert p2 * g32 == pend
    if gc == 1:
        nx, pl, on2 = ss_polfin(src, s, s[GEN ** SQ_POL], s[GEN ** SQ_POLF], p2, s[GEN ** SQ_RES])
        ss_ctl(t, p2, nx, s[GEN ** SQ_LAST], s[GEN ** SQ_OPE], 1, 1)
        ss_strs(t, s[GEN ** SQ_TIPF], s[GEN ** SQ_ODF], 1, s[GEN ** SQ_TIP], s[GEN ** SQ_OD], pl)
        t[GEN ** SQ_ONL] = on2
    else:
        ss_ctl(t, p2, GEN ** SA_RUN, s[GEN ** SQ_LAST], s[GEN ** SQ_OPE], g32, GEN ** SR_IDS)
        ss_same(s, t)
        t[GEN ** SQ_ONL] = s[GEN ** SQ_ONL]
    ss_keep(s, t, SQ_ONL, SQ_ONL + 1, 0, 0)
    return 1


def ss_fee(src, kb, s, t):
    # Research build: a creation's fee, eight bytes little-endian, and its name's length (four, little-endian, a
    # length within the operation): semantic_write_set's CreateToken arm requires a supply (NoEconomicWriteSet) and
    # the protocol's fee, TOKEN_CREATION_FEE_ERA (CreationFeeNotTheProtocols). The name's run begins, its automaton
    # from U0, or, empty, the symbol's length follows.
    p = s[1]
    ope = s[GEN ** SQ_OPE]
    last = s[GEN ** SQ_LAST]
    assert s[GEN ** SQ_AT] == GEN ** SA_FEE
    assert s[GEN ** SQ_AMT] != 0
    o, jn, em = ss_take(src, p, GEN ** 12, 1)
    w = ss_bytes(o[1])
    assert w[16] == 232
    assert w[17] == 3
    for j in unroll(18, 24):
        assert w[j] == 0
    assert w[27] == 0
    y = ss_p256(w[10])
    n = w[8] * ss_p256(w[9] * y)
    p2 = p * GEN ** 12
    ss_le(p2 * n, ope)
    t[GEN ** SQ_DFA] = GEN ** 2048
    t[GEN ** SQ_CHR] = 1
    if n == 1:
        ss_ctl(t, p2, GEN ** SA_SYMLEN, last, ope, 1, 1)
    else:
        ss_ctl(t, p2, GEN ** SA_RUN, last, ope, n, GEN ** SR_NAME)
    ss_same(s, t)
    ss_keep(s, t, SQ_DFA, SQ_CHR + 1, 0, 0)
    return 1


def ss_symlen(src, kb, s, t):
    # Research build: a creation's symbol's length: its run begins, or, empty, its decimals follow.
    p = s[1]
    ope = s[GEN ** SQ_OPE]
    last = s[GEN ** SQ_LAST]
    assert s[GEN ** SQ_AT] == GEN ** SA_SYMLEN
    o, jn, em = ss_take(src, p, GEN ** 16, 1)
    w = ss_bytes(o[1])
    assert w[19] == 0
    y = ss_p256(w[2])
    n = w[0] * ss_p256(w[1] * y)
    p2 = p * GEN ** 4
    ss_le(p2 * n, ope)
    t[GEN ** SQ_DFA] = GEN ** 2048
    t[GEN ** SQ_CHR] = 1
    if n == 1:
        ss_ctl(t, p2, GEN ** SA_DECMETA, last, ope, 1, 1)
    else:
        ss_ctl(t, p2, GEN ** SA_RUN, last, ope, n, GEN ** SR_SYM)
    ss_same(s, t)
    ss_keep(s, t, SQ_DFA, SQ_CHR + 1, 0, 0)
    return 1


def ss_decmeta(src, kb, s, t):
    # Research build: a creation's decimals (any byte: nothing on this path reads them) and its metadata's option
    # flag, 0 or 1 ("bad opt flag" otherwise); with 1 the metadata's length follows and its run begins, or, empty,
    # the signature field's length follows.
    p = s[1]
    ope = s[GEN ** SQ_OPE]
    last = s[GEN ** SQ_LAST]
    assert s[GEN ** SQ_AT] == GEN ** SA_DECMETA
    o, jn, em = ss_take(src, p, GEN ** 16, 1)
    w = ss_bytes(o[1])
    assert log(w[1]) < 2
    t[GEN ** SQ_DFA] = GEN ** 2048
    t[GEN ** SQ_CHR] = 1
    if w[1] == 1:
        p2 = p * GEN ** 2
        ss_le(p2, ope)
        ss_ctl(t, p2, GEN ** SA_SIGLEN, last, ope, 1, 1)
    else:
        assert w[21] == 0
        y = ss_p256(w[4])
        n = w[2] * ss_p256(w[3] * y)
        p6 = p * GEN ** 6
        ss_le(p6 * n, ope)
        if n == 1:
            ss_ctl(t, p6, GEN ** SA_SIGLEN, last, ope, 1, 1)
        else:
            ss_ctl(t, p6, GEN ** SA_RUN, last, ope, n, GEN ** SR_META)
    ss_same(s, t)
    ss_keep(s, t, SQ_DFA, SQ_CHR + 1, 0, 0)
    return 1


def ss_hit(src, kb, s, t):
    # Research build: in an anchored policy's allowlist (the policy mode), one id, 32 bytes at an id's start (the
    # bytes left in the run a multiple of 32), equal to the creator's device: admits_issuance_to holds. The run goes
    # on as a piece's (ss_piece); when the id is the last, the policy ends.
    p = s[1]
    run = s[GEN ** SQ_RUN]
    assert s[GEN ** SQ_AT] == GEN ** SA_RUN
    assert s[GEN ** SQ_RK] == GEN ** SR_IDS
    assert s[GEN ** SQ_KIND] == SS_KPOLICY
    dm = StackBuf(1)
    hint_decompose_digits_exponent(dm, run, 21, 1, 16, 5)
    m = dm[0]
    assert log(m) < 65536
    assert m != 1
    m2 = m * m
    m4 = m2 * m2
    m8 = m4 * m4
    m16 = m8 * m8
    assert m16 * m16 == run
    o, jn, em = ss_take(src, p, GEN ** 32, 1)
    assert o[1] == s[GEN ** SQ_TOD]
    assert o[GEN] == s[GEN ** (SQ_TOD + 1)]
    p2 = p * GEN ** 32
    r2 = run / GEN ** 32
    t[GEN ** SQ_RES] = 1
    if r2 == 1:
        nx, pl, on2 = ss_polfin(src, s, s[GEN ** SQ_POL], s[GEN ** SQ_POLF], p2, 1)
        ss_ctl(t, p2, nx, s[GEN ** SQ_LAST], s[GEN ** SQ_OPE], 1, 1)
        ss_strs(t, s[GEN ** SQ_TIPF], s[GEN ** SQ_ODF], 1, s[GEN ** SQ_TIP], s[GEN ** SQ_OD], pl)
        t[GEN ** SQ_ONL] = on2
    else:
        ss_ctl(t, p2, GEN ** SA_RUN, s[GEN ** SQ_LAST], s[GEN ** SQ_OPE], r2, GEN ** SR_IDS)
        ss_same(s, t)
        t[GEN ** SQ_ONL] = s[GEN ** SQ_ONL]
    ss_keep(s, t, SQ_ONL, SQ_RES + 1, 0, 0)
    return 1


# ---- research build: SoFi setups, market vault creations and escrow vault creations (successor_stream.rs,
# At::SofiHead, SofiBranches, SofiBranch, SofiComputed). This read is the one proof holding the operation's bytes, so
# every Core rule whose bytes the head holds is checked here, and every digest Core defines over a range of them is
# computed here (econ.rs, sofi_head_checks and sofi_values): the envelopes and lengths, the state's owner and
# position the preimage's, the status, the reserves the amounts, the vault id, a market vault's policy (its address
# the market slot, its pair the funded commits, strictly ordered), an escrow's three slots one object; the state leaf
# value, the record's leaf value, a setup's h0. What the step and V3 need of the head the read states in one digest X
# (econ.rs, sofi_values: the head's own byte runs and those digests, SQ_TOD); the address stream is the one hash over
# the whole head, which the step builds from the values
# it checks, so the step hashes no range of the operation's bytes. The read also checks the funding policies' count
# and each funding policy (re-hashing to its funded commit, parsing, transferable), and of an escrow its terms'
# structure (EscrowKind::decode, strict) and their address (the market slot).


def ss_b4(src, x, b0, b1, b2, b3):
    # The four bytes at x are b0, b1, b2, b3.
    o, jn, em = ss_take(src, x, GEN ** 16, 1)
    w = ss_bytes(o[1])
    assert w[16] == b0
    assert w[17] == b1
    assert w[18] == b2
    assert w[19] == b3
    return


def ss_pre(c0, c1):
    # 1 when the commit whose cells are c0, c1 is pre-rooted (econ.rs, PRE_ROOTED: its funded token carries no
    # policy), else 0. The hint (r, w, u0, u1, v0, v1): r the answer; when 1, the commit is pre-rooted commit w;
    # when 0, it differs from each (an inverse of a non-zero difference of a cell, u for the first, v for the second).
    h = HeapBuf(6)
    hint_witness(h[0:6], "ss_pre")
    r = h[1]
    w = h[GEN]
    assert r * r == r
    assert w * w == w
    if r == 1:
        assert c0 == SS_PRE00 + w * (SS_PRE00 + SS_PRE10)
        assert c1 == SS_PRE01 + w * (SS_PRE01 + SS_PRE11)
    else:
        assert (c0 + SS_PRE00) * h[GEN ** 2] + (c1 + SS_PRE01) * h[GEN ** 3] == 1
        assert (c0 + SS_PRE10) * h[GEN ** 4] + (c1 + SS_PRE11) * h[GEN ** 5] == 1
    return r


def ss_eq(src, xa, xb, n: Const):
    # The n bytes at xa are the n bytes at xb (n 16 or 32).
    a, ja, ea = ss_take(src, xa, GEN ** n, 1)
    b, jb, eb = ss_take(src, xb, GEN ** n, 1)
    for c in unroll(0, n // 16):
        assert a[GEN ** c] == b[GEN ** c]
    return


def ss_eq8(src, xa, xb):
    # The 8 bytes at xa are the 8 bytes at xb.
    a, ja, ea = ss_take(src, xa, GEN ** 8, 1)
    b, jb, eb = ss_take(src, xb, GEN ** 8, 1)
    wa = ss_bytes(a[1])
    wb = ss_bytes(b[1])
    for j in unroll(0, 8):
        assert wa[16 + j] == wb[16 + j]
    return


def ss_d32(src, x, d0, d1):
    # The 32 bytes at x are the digest d0, d1.
    a, ja, ea = ss_take(src, x, GEN ** 32, 1)
    assert a[1] == d0
    assert a[GEN] == d1
    return


def ss_one(d0, d1):
    # A digest's 32 bytes at byte 16 of four cells, the last written: a run's array.
    ab = HeapBuf(4)
    ab[1] = 0
    ab[GEN] = d0
    ab[GEN ** 2] = d1
    ab[GEN ** 3] = 0
    return ab


def ss_two(a0, a1, b0, b1):
    # Two digests' 64 bytes at byte 16 of six cells, the last written: the values digest's last run.
    cm = HeapBuf(6)
    cm[1] = 0
    cm[GEN] = a0
    cm[GEN ** 2] = a1
    cm[GEN ** 3] = b0
    cm[GEN ** 4] = b1
    cm[GEN ** 5] = 0
    return cm


def ss_vstate(t: Const):
    # One of the head step's stream starts (SS_VID0 .. SS_XE0), by number.
    k = HeapBuf(SS_SW)
    for i in unroll(0, SS_SW):
        if const(t == 0):
            k[GEN ** i] = SS_VID0[i]
        if const(t == 1):
            k[GEN ** i] = SS_VLS0[i]
        if const(t == 2):
            k[GEN ** i] = SS_LST0[i]
        if const(t == 3):
            k[GEN ** i] = SS_MKT0[i]
        if const(t == 4):
            k[GEN ** i] = SS_MADT0[i]
        if const(t == 5):
            k[GEN ** i] = SS_SID0[i]
        if const(t == 6):
            k[GEN ** i] = SS_RG0[i]
        if const(t == 7):
            k[GEN ** i] = SS_RLS0[i]
        if const(t == 8):
            k[GEN ** i] = SS_XS0[i]
        if const(t == 9):
            k[GEN ** i] = SS_XV0[i]
        if const(t == 10):
            k[GEN ** i] = SS_XE0[i]
    return k


def ss_creation(src, x0):
    # A creation's head (econ.rs, vault_preimage, vault_creation, sofi_head_checks): the preimage's envelope, the
    # state's, its status 1 or 2, the record's envelope; the state's owner and position the preimage's; the reserves
    # the amounts; the vault H(vault-id || 0 || G || D || p) of the head's own owner and position. Answers the state
    # leaf value H(vault-leaf-state || 0 || the state's 230 bytes) and the record's leaf value
    # H(economic-leaf-state || 0 || the record's 84 bytes).
    ss_b4(src, x0 * GEN ** 5, 0, 90, 0, 1)
    ss_b4(src, x0 * GEN ** 81, 0, 75, 0, 1)
    o, jn, em = ss_take(src, x0 * GEN ** 309, GEN ** 16, 1)
    w = ss_bytes(o[1])
    assert w[16] == 0
    assert (w[17] + 1) * (w[17] + 2) == 0
    ss_b4(src, x0 * GEN ** 315, 0, 91, 0, 1)
    ss_eq(src, x0 * GEN ** 9, x0 * GEN ** 85, 32)
    ss_eq(src, x0 * GEN ** 41, x0 * GEN ** 117, 32)
    ss_eq8(src, x0 * GEN ** 73, x0 * GEN ** 149)
    ss_eq(src, x0 * GEN ** 293, x0 * GEN ** 383, 16)
    vid = ss_final(ss_run(ss_vstate(0), src, x0 * GEN ** 9, GEN ** 72))
    ss_d32(src, x0 * GEN ** 319, vid[0], vid[1])
    sv = ss_final(ss_run(ss_vstate(1), src, x0 * GEN ** 81, GEN ** 230))
    rv = ss_final(ss_run(ss_vstate(2), src, x0 * GEN ** 315, GEN ** 84))
    return sv[0], sv[1], rv[0], rv[1]


def ss_lt(ga, pa, gb, pb, la, lb):
    # Byte strings A < B in byte order, a prefix first (EscrowTerms::decode's label and signer orders): the 64 bytes
    # of each as g^byte (ga, gb) and as patterns (pa, pb), each string zero past its length (g^0 there); la = g^|A|,
    # lb = g^|B|. The hint q[k] is 1 exactly before the first place they differ (all 64 when they agree there): the
    # bytes before it agree; at it A's byte is below B's; with no such place, A is the shorter.
    q = HeapBuf(64)
    hint_witness(q[0:64], "ss_lt")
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
    return


def ss_unpack(c, gs, ps, at: Const):
    # The 16 bytes of the cell c into gs, ps (g^byte, pattern) from place at.
    w = ss_bytes(c)
    for j in unroll(0, 16):
        gs[GEN ** (at + j)] = w[j]
        ps[GEN ** (at + j)] = w[16 + j]
    return


def ss_key64(src, x, gs, ps):
    # A signer (read_key: SPHINCS+-SPX256f, its 64-byte key): 00 02 00 00 00 40 at x, the key's bytes into gs, ps.
    o, jn, em = ss_takel(src, x, GEN ** 70)
    w0 = ss_bytes(o[1])
    assert w0[16] == 0
    assert w0[17] == 2
    assert w0[18] == 0
    assert w0[19] == 0
    assert w0[20] == 0
    assert w0[21] == 64
    for j in unroll(6, 16):
        gs[GEN ** (j - 6)] = w0[j]
        ps[GEN ** (j - 6)] = w0[16 + j]
    for c in unroll(1, 5):
        wc = ss_bytes(o[GEN ** c])
        for j in unroll(0, 16):
            if const((16 * c + j - 6) // 64 == 0):
                gs[GEN ** (16 * c + j - 6)] = wc[j]
                ps[GEN ** (16 * c + j - 6)] = wc[16 + j]
    return


def ss_signers(src, x, n: Const):
    # n signers from x, strictly ascending; answers where they end.
    # Room for the most signers a branch has (ESCROW_MAX_SIGNERS), whatever n is.
    gk = HeapBuf(256)
    pk = HeapBuf(256)
    for j in unroll(0, n):
        ss_key64(src, x * GEN ** (70 * j), gk * GEN ** (64 * j), pk * GEN ** (64 * j))
    for j in unroll(1, n):
        ss_lt(gk * GEN ** (64 * (j - 1)), pk * GEN ** (64 * (j - 1)), gk * GEN ** (64 * j), pk * GEN ** (64 * j), GEN ** 64, GEN ** 64)
    return x * GEN ** (70 * n)


def ss_tend(src, kb, s, t):
    # Escrow terms read to their last byte (SQ_PEND): their inner digest is the policy's stream's, taking its bytes up
    # to there; H(DSM/storage-object || 0 || DSM/escrow/terms-object/v1 || inner) is the object all three of the
    # genesis state's slots name (SQ_TOG). Then the funding policies' count (four bytes, little-endian): 1 with the
    # terms' token's policy following, 0 when the token is pre-rooted and the signature field follows.
    pend = s[GEN ** SQ_PEND]
    ope = s[GEN ** SQ_OPE]
    pl = ss_flush(s[GEN ** SQ_POL], src, s[GEN ** SQ_POLF], pend)
    inner = ss_final(pl)
    ab = HeapBuf(4)
    ab[1] = 0
    ab[GEN] = inner[0]
    ab[GEN ** 2] = inner[1]
    ab[GEN ** 3] = 0
    ad = ss_final(ss_run(kb * GEN ** SK_ADT0, ab, GEN ** 16, GEN ** 32))
    assert ad[0] == s[GEN ** SQ_TOG]
    assert ad[1] == s[GEN ** (SQ_TOG + 1)]
    p2 = pend * GEN ** 4
    ss_le(p2, ope)
    nx = StackBuf(1)
    ip = ss_pre(s[GEN ** SQ_PC], s[GEN ** (SQ_PC + 1)])
    if ip == 1:
        ss_b4(src, pend, 0, 0, 0, 0)
        nx[0] = GEN ** SA_SIGLEN
    else:
        ss_b4(src, pend, 1, 0, 0, 0)
        nx[0] = GEN ** SA_POLLEN
    ss_ctl(t, p2, nx[0], s[GEN ** SQ_LAST], ope, 1, 1)
    ss_strs(t, s[GEN ** SQ_TIPF], s[GEN ** SQ_ODF], 1, s[GEN ** SQ_TIP], s[GEN ** SQ_OD], pl)
    t[GEN ** SQ_CHR] = 1
    return


def ss_sofi(src, kb, s, t, k: Const):
    # A SoFi operation's head: a setup's (k 0), a market vault creation's (k 1), an escrow vault creation's (k 2);
    # its digest into SQ_TOD.
    p = s[1]
    ope = s[GEN ** SQ_OPE]
    last = s[GEN ** SQ_LAST]
    assert s[GEN ** SQ_AT] == GEN ** SA_SOFI
    x0 = p / GEN
    if const(k == 0):
        # The body behind its length, 242 bytes; the signature field follows.
        assert s[GEN ** SQ_KIND] == 34
        p2 = p * GEN ** (SS_HSETUP - 1)
        ss_le(p2, ope)
        ss_b4(src, p, 242, 0, 0, 0)
        # The body's envelope (SofiSetupBody 0x0036 v1), its key's algorithm (SPX256f) and length (64).
        ss_b4(src, x0 * GEN ** 5, 0, 54, 0, 1)
        o, jn, em = ss_take(src, x0 * GEN ** 177, GEN ** 16, 1)
        w = ss_bytes(o[1])
        assert w[16] == 0
        assert w[17] == 2
        assert w[18] == 0
        assert w[19] == 0
        assert w[20] == 0
        assert w[21] == 64
        # h0 = H(rel-genesis || 0 || H(setup-id || 0 || G || D || p || v)); the relationship leaf's value
        # H(economic-leaf-state || 0 || 00 4D 00 01 || v || h0).
        sid = ss_final(ss_run(ss_vstate(5), src, x0 * GEN ** 9, GEN ** 104))
        h0 = ss_final(ss_run(ss_vstate(6), ss_one(sid[0], sid[1]), GEN ** 16, GEN ** 32))
        rl = ss_run(ss_vstate(7), src, x0 * GEN ** 81, GEN ** 32)
        rv = ss_final(ss_run(rl, ss_one(h0[0], h0[1]), GEN ** 16, GEN ** 32))
        # X: G || D || p || v || claim_ref || R_T^setup, the key, the leaf value, h0.
        x1 = ss_run(ss_vstate(8), src, x0 * GEN ** 9, GEN ** 168)
        x2 = ss_run(x1, src, x0 * GEN ** 183, GEN ** 64)
        xd = ss_final(ss_run(x2, ss_two(rv[0], rv[1], h0[0], h0[1]), GEN ** 16, GEN ** 64))
        t[GEN ** SQ_TOD] = xd[0]
        t[GEN ** (SQ_TOD + 1)] = xd[1]
        ss_ctl(t, p2, GEN ** SA_SIGLEN, last, ope, 1, 1)
        ss_same(s, t)
        ss_keep(s, t, SQ_TOD, SQ_TOD + 2, 0, 0)
    if const(k == 1):
        # The preimage (306), the record (84), the market policy (72), the two funded commits (32 each), each behind
        # its length, and the funding policies' count: exactly the funded commits that are not pre-rooted, whose
        # policies follow in order (the first's commit SQ_PC, the second's SQ_RES), or the signature field.
        assert s[GEN ** SQ_KIND] == 35
        p2 = p * GEN ** (SS_HVAULT - 1)
        ss_le(p2, ope)
        ss_b4(src, p, 50, 1, 0, 0)
        ss_b4(src, p * GEN ** 310, 84, 0, 0, 0)
        ss_b4(src, p * GEN ** 398, 72, 0, 0, 0)
        ss_b4(src, p * GEN ** 474, 32, 0, 0, 0)
        ss_b4(src, p * GEN ** 510, 32, 0, 0, 0)
        fa, ja, ea = ss_take(src, p * GEN ** 478, GEN ** 32, 1)
        fb, jb, eb = ss_take(src, p * GEN ** 514, GEN ** 32, 1)
        ia = ss_pre(fa[1], fa[GEN])
        ib = ss_pre(fb[1], fb[GEN])
        xc = p * GEN ** 546
        c = StackBuf(6)
        if ia == 0:
            c[0] = fa[1]
            c[1] = fa[GEN]
            c[5] = GEN ** SA_POLLEN
            if ib == 0:
                ss_b4(src, xc, 2, 0, 0, 0)
                c[2] = fb[1]
                c[3] = fb[GEN]
                c[4] = 1
            else:
                ss_b4(src, xc, 1, 0, 0, 0)
                c[2] = s[GEN ** SQ_RES]
                c[3] = s[GEN ** (SQ_RES + 1)]
                c[4] = s[GEN ** SQ_ONL]
        else:
            c[2] = s[GEN ** SQ_RES]
            c[3] = s[GEN ** (SQ_RES + 1)]
            c[4] = s[GEN ** SQ_ONL]
            if ib == 0:
                ss_b4(src, xc, 1, 0, 0, 0)
                c[0] = fb[1]
                c[1] = fb[GEN]
                c[5] = GEN ** SA_POLLEN
            else:
                ss_b4(src, xc, 0, 0, 0, 0)
                c[0] = s[GEN ** SQ_PC]
                c[1] = s[GEN ** (SQ_PC + 1)]
                c[5] = GEN ** SA_SIGLEN
        sv0, sv1, rv0, rv1 = ss_creation(src, x0)
        # The market policy (decode_market_policy, strict: 0x0007 v1, the constant-product family, the beta
        # version) at the address the state's market slot names, its pair the funded commits, strictly ordered.
        ss_b4(src, x0 * GEN ** 403, 0, 7, 0, 1)
        ss_b4(src, x0 * GEN ** 407, 0, 1, 0, 1)
        inner = ss_final(ss_run(ss_vstate(3), src, x0 * GEN ** 403, GEN ** 72))
        ma = ss_final(ss_run(ss_vstate(4), ss_one(inner[0], inner[1]), GEN ** 16, GEN ** 32))
        ss_d32(src, x0 * GEN ** 157, ma[0], ma[1])
        ss_eq(src, x0 * GEN ** 411, x0 * GEN ** 479, 32)
        ss_eq(src, x0 * GEN ** 443, x0 * GEN ** 515, 32)
        ga = HeapBuf(64)
        pa = HeapBuf(64)
        gb = HeapBuf(64)
        pb = HeapBuf(64)
        ss_unpack(fa[1], ga, pa, 0)
        ss_unpack(fa[GEN], ga, pa, 16)
        ss_unpack(fb[1], gb, pb, 0)
        ss_unpack(fb[GEN], gb, pb, 16)
        for j in unroll(32, 64):
            ga[GEN ** j] = 1
            pa[GEN ** j] = 0
            gb[GEN ** j] = 1
            pb[GEN ** j] = 0
        ss_lt(ga, pa, gb, pb, GEN ** 32, GEN ** 32)
        # X: G || D || p, v || R_0 || a || b, the funded commits, the genesis state, the record's leaf value, the state
        # leaf value.
        x1 = ss_run(ss_vstate(9), src, x0 * GEN ** 9, GEN ** 72)
        x2 = ss_run(x1, src, x0 * GEN ** 319, GEN ** 80)
        x3 = ss_run(x2, src, x0 * GEN ** 479, GEN ** 32)
        x4 = ss_run(x3, src, x0 * GEN ** 515, GEN ** 32)
        x5 = ss_run(x4, src, x0 * GEN ** 81, GEN ** 230)
        xd = ss_final(ss_run(x5, ss_two(rv0, rv1, sv0, sv1), GEN ** 16, GEN ** 64))
        t[GEN ** SQ_TOD] = xd[0]
        t[GEN ** (SQ_TOD + 1)] = xd[1]
        t[GEN ** SQ_PC] = c[0]
        t[GEN ** (SQ_PC + 1)] = c[1]
        t[GEN ** SQ_ONL] = c[4]
        t[GEN ** SQ_RES] = c[2]
        t[GEN ** (SQ_RES + 1)] = c[3]
        ss_ctl(t, p2, c[5], last, ope, 1, 1)
        ss_same(s, t)
        ss_keep(s, t, SQ_TOD, SQ_TOD + 2, SQ_PC, SQ_RES + 2)
    if const(k == 2):
        # The preimage and the record behind their lengths, the terms' length (four bytes, little-endian, the terms
        # within the operation and at least their 68 first bytes) and their first 68 bytes: the class and schema
        # (EscrowTerms 0x0063 v1, signed, or ComputedEscrowTerms 0x0067 v2), the token (SQ_PC: its policy is funded
        # after the terms) and the external commitment. The terms' inner digest begins (the policy's stream, from
        # the class on); the genesis state's market slot is kept (SQ_TOG) for the terms' address; their end too
        # (SQ_PEND).
        assert s[GEN ** SQ_KIND] == 38
        ss_b4(src, p, 50, 1, 0, 0)
        ss_b4(src, p * GEN ** 310, 84, 0, 0, 0)
        o, jn, em = ss_take(src, p * GEN ** 398, GEN ** 16, 1)
        w = ss_bytes(o[1])
        assert w[19] == 0
        y = ss_p256(w[2])
        n = w[0] * ss_p256(w[1] * y)
        xt = p * GEN ** 402
        te = xt * n
        p2 = p * GEN ** (SS_HESCROW - 1)
        ss_le(p2, te)
        ss_le(te, ope)
        h, hn, he = ss_take(src, xt, GEN ** 16, 1)
        wh = ss_bytes(h[1])
        assert wh[16] == 0
        assert wh[18] == 0
        nx = StackBuf(1)
        if wh[17] == 99:
            assert wh[19] == 1
            nx[0] = GEN ** SA_SBR
        else:
            assert wh[17] == 103
            assert wh[19] == 2
            nx[0] = GEN ** SA_SCOMP
        tk, jt, et = ss_take(src, xt * GEN ** 4, GEN ** 32, 1)
        sl, js, es = ss_take(src, x0 * GEN ** SS_SLOT, GEN ** 32, 1)
        pl = ss_run(kb * GEN ** SK_ESC0, src, xt, GEN ** 68)
        sv0, sv1, rv0, rv1 = ss_creation(src, x0)
        # All three of the genesis state's slots name one object (the terms, their address checked against the market
        # slot where they end).
        ss_eq(src, x0 * GEN ** 189, x0 * GEN ** 157, 32)
        ss_eq(src, x0 * GEN ** 221, x0 * GEN ** 157, 32)
        # X: G || D || p, v || R_0 || a || b, the terms' token, no second token, the genesis state, the terms' class and
        # schema and external commitment, the leaf value, the state leaf value.
        x1 = ss_run(ss_vstate(10), src, x0 * GEN ** 9, GEN ** 72)
        x2 = ss_run(x1, src, x0 * GEN ** 319, GEN ** 80)
        x3 = ss_run(x2, src, x0 * GEN ** 407, GEN ** 32)
        x4 = ss_run(x3, kb * GEN ** SK_Z, GEN ** 16, GEN ** 32)
        x5 = ss_run(x4, src, x0 * GEN ** 81, GEN ** 230)
        x6 = ss_run(x5, src, x0 * GEN ** 403, GEN ** 4)
        x7 = ss_run(x6, src, x0 * GEN ** 439, GEN ** 32)
        xd = ss_final(ss_run(x7, ss_two(rv0, rv1, sv0, sv1), GEN ** 16, GEN ** 64))
        t[GEN ** SQ_TOD] = xd[0]
        t[GEN ** (SQ_TOD + 1)] = xd[1]
        t[GEN ** SQ_TOG] = sl[1]
        t[GEN ** (SQ_TOG + 1)] = sl[GEN]
        t[GEN ** SQ_AMT] = s[GEN ** SQ_AMT]
        t[GEN ** SQ_PC] = tk[1]
        t[GEN ** (SQ_PC + 1)] = tk[GEN]
        t[GEN ** SQ_PEND] = te
        ss_ctl(t, p2, nx[0], last, ope, 1, 1)
        ss_strs(t, s[GEN ** SQ_TIPF], s[GEN ** SQ_ODF], p2, s[GEN ** SQ_TIP], s[GEN ** SQ_OD], pl)
        ss_keep(s, t, SQ_TOD, SQ_PC + 2, SQ_PEND, SQ_PEND + 1)
    return 1


def ss_sbr(src, kb, s, t):
    # Signed escrow terms' branch count, a big-endian u32 of 1 to ESCROW_MAX_BRANCHES (16), kept as g^n (SQ_CHR); the
    # last label is none (SQ_FP's four cells zero, its length g^0 in SQ_KLEN).
    p = s[1]
    assert s[GEN ** SQ_AT] == GEN ** SA_SBR
    o, jn, em = ss_take(src, p, GEN ** 16, 1)
    w = ss_bytes(o[1])
    assert w[16] == 0
    assert w[17] == 0
    assert w[18] == 0
    assert w[3] != 1
    assert log(w[3]) < 17
    p2 = p * GEN ** 4
    ss_le(p2, s[GEN ** SQ_PEND])
    t[GEN ** SQ_CHR] = w[3]
    t[GEN ** SQ_KLEN] = 1
    t[GEN ** SQ_ACC] = s[GEN ** SQ_ACC]
    for c in unroll(0, 4):
        t[GEN ** (SQ_FP + c)] = 0
    ss_ctl(t, p2, GEN ** SA_SBRANCH, s[GEN ** SQ_LAST], s[GEN ** SQ_OPE], 1, 1)
    ss_same(s, t)
    ss_keep(s, t, SQ_CHR, SQ_FP + 4, 0, 0)
    return 1


def ss_sbranch(src, kb, s, t):
    # One branch of signed escrow terms: its label (a big-endian u32 of 1 to ESCROW_MAX_OUTCOME_BYTES (64), then its
    # bytes), after the last branch's in byte order; its signers (a big-endian u32 of 1 to ESCROW_MAX_SIGNERS (4),
    # then each a SPHINCS+-SPX256f key, strictly ascending); its recipient (genesis and device, 64 bytes). Within the
    # terms. The label is kept (SQ_FP's four cells, zero past its length; its length g^L in SQ_KLEN). After the
    # last branch the terms end (ss_tend).
    p = s[1]
    pend = s[GEN ** SQ_PEND]
    assert s[GEN ** SQ_AT] == GEN ** SA_SBRANCH
    o, jn, em = ss_take(src, p, GEN ** 16, 1)
    wl = ss_bytes(o[1])
    assert wl[16] == 0
    assert wl[17] == 0
    assert wl[18] == 0
    gl = wl[3]
    assert gl != 1
    assert log(gl) < 65
    xl = p * GEN ** 4
    lb, lj, le = ss_takel(src, xl, GEN ** 64)
    gc = HeapBuf(64)
    pc = HeapBuf(64)
    for c in unroll(0, 4):
        ss_unpack(lb[GEN ** c], gc, pc, 16 * c)
    # The label's bytes: m[k] is 1 exactly for k < L.
    m = HeapBuf(64)
    hint_witness(m[0:64], "ss_mask")
    pw = 1
    for k in unroll(0, 64):
        assert m[GEN ** k] * m[GEN ** k] == m[GEN ** k]
        pw = pw * (1 + m[GEN ** k] * (GEN + 1))
    for k in unroll(1, 64):
        assert m[GEN ** k] * (m[GEN ** (k - 1)] + 1) == 0
    assert pw == gl
    gn = HeapBuf(64)
    pn = HeapBuf(64)
    for k in unroll(0, 64):
        gn[GEN ** k] = 1 + m[GEN ** k] * (gc[GEN ** k] + 1)
        pn[GEN ** k] = m[GEN ** k] * pc[GEN ** k]
    gp_ = HeapBuf(64)
    pp_ = HeapBuf(64)
    for c in unroll(0, 4):
        ss_unpack(s[GEN ** (SQ_FP + c)], gp_, pp_, 16 * c)
    ss_lt(gp_, pp_, gn, pn, s[GEN ** SQ_KLEN], gl)
    for c in unroll(0, 4):
        lo = 0
        hi = 0
        for j in unroll(0, 8):
            lo = lo + pn[GEN ** (16 * c + j)] * GEN ** (8 * j)
            hi = hi + pn[GEN ** (16 * c + 8 + j)] * GEN ** (8 * j)
        t[GEN ** (SQ_FP + c)] = lo + Y_TOWER * hi
    t[GEN ** SQ_KLEN] = gl
    t[GEN ** SQ_ACC] = s[GEN ** SQ_ACC]
    xs = xl * gl
    so, sj, se = ss_take(src, xs, GEN ** 16, 1)
    ws = ss_bytes(so[1])
    assert ws[16] == 0
    assert ws[17] == 0
    assert ws[18] == 0
    gs = ws[3]
    assert gs != 1
    assert log(gs) < 5
    xe = match(log(gs / GEN), range(0, 4), lambda n: ss_signers(src, xs * GEN ** 4, n + 1))
    p2 = xe * GEN ** 64
    ss_le(p2, pend)
    left = s[GEN ** SQ_CHR] / GEN
    if left == 1:
        assert p2 == pend
        ss_tend(src, kb, s, t)
    else:
        t[GEN ** SQ_CHR] = left
        ss_ctl(t, p2, GEN ** SA_SBRANCH, s[GEN ** SQ_LAST], s[GEN ** SQ_OPE], 1, 1)
        ss_same(s, t)
    ss_keep(s, t, SQ_CHR, SQ_FP + 4, 0, 0)
    return 1


def ss_scomp(src, kb, s, t):
    # Computed escrow terms after their first 68 bytes (ComputedEscrowTerms::decode, schema 2): the table's program
    # and setup digests, its two keys (each a SPHINCS+-SPX256f signer, the two different), its two session starts;
    # three branches, labelled a-wins, b-wins and void in turn, each with its recipient. The terms end with them
    # (ss_tend).
    p = s[1]
    pend = s[GEN ** SQ_PEND]
    assert s[GEN ** SQ_AT] == GEN ** SA_SCOMP
    p2 = p * GEN ** 492
    assert p2 == pend
    ga = HeapBuf(64)
    pa = HeapBuf(64)
    gb = HeapBuf(64)
    pb = HeapBuf(64)
    ss_key64(src, p * GEN ** 64, ga, pa)
    ss_key64(src, p * GEN ** 134, gb, pb)
    # The keys differ: the hint names a byte where they do.
    e = HeapBuf(64)
    hint_witness(e[0:64], "ss_ne")
    dsum = 0
    esum = 0
    for k in unroll(0, 64):
        assert e[GEN ** k] * e[GEN ** k] == e[GEN ** k]
        dsum = dsum + e[GEN ** k] * (pa[GEN ** k] + pb[GEN ** k])
    assert dsum != 0
    ss_b4(src, p * GEN ** 268, 0, 0, 0, 3)
    o1, j1, e1 = ss_take(src, p * GEN ** 272, GEN ** 16, 1)
    w1 = ss_bytes(o1[1])
    o2, j2, e2 = ss_take(src, p * GEN ** 346, GEN ** 16, 1)
    w2 = ss_bytes(o2[1])
    o3, j3, e3 = ss_take(src, p * GEN ** 420, GEN ** 16, 1)
    w3 = ss_bytes(o3[1])
    for i in unroll(0, 3):
        assert w1[16 + i] == 0
        assert w2[16 + i] == 0
        assert w3[16 + i] == 0
    assert w1[19] == 6
    assert w2[19] == 6
    assert w3[19] == 4
    # "a-wins", "b-wins", "void".
    assert w1[20] == 97
    assert w2[20] == 98
    for i in unroll(0, 5):
        assert w1[21 + i] == const(SS_WINS[i])
        assert w2[21 + i] == const(SS_WINS[i])
    assert w3[20] == 118
    assert w3[21] == 111
    assert w3[22] == 105
    assert w3[23] == 100
    ss_tend(src, kb, s, t)
    ss_keep(s, t, SQ_CHR, SQ_CHR + 1, 0, 0)
    return 1


def ss_steps(src, kb, sts, n, ns):
    # n steps from the state at sts, each writing the next SS_STW cells on.
    for ig in mul_range(1, n):
        i2 = ig * ig
        i4 = i2 * i2
        i8 = i4 * i4
        i16 = i8 * i8
        i32 = i16 * i16
        # State j at sts + SS_STW j (SS_STW = 55 = 32 + 16 + 4 + 2 + 1).
        s = sts * i32 * i16 * i4 * i2 * ig
        t = s * GEN ** SS_STW
        op = hint_witness("ss_op")
        assert log(op) < SS_NARMS
        done = match(log(op), range(0, 7), lambda k: ss_ef(src, kb, s, t, k), range(7, 10), lambda k: ss_optag(src, kb, s, t, k - 7), range(10, 15), lambda k: ss_f32(src, kb, s, t, k - 10), range(15, 19), lambda k: ss_len(src, kb, s, t, k - 15, ns), range(19, 21), lambda k: ss_opend(src, kb, s, t, k - 19), range(21, 22), lambda k: ss_amount(src, kb, s, t), range(22, 23), lambda k: ss_gen(src, kb, s, t), range(23, 24), lambda k: ss_piece(src, kb, s, t, ns), range(24, 25), lambda k: ss_text(src, kb, s, t), range(25, 26), lambda k: ss_key(src, kb, s, t), range(26, 27), lambda k: ss_phead(src, kb, s, t), range(27, 28), lambda k: ss_prule(src, kb, s, t), range(28, 29), lambda k: ss_pkey(src, kb, s, t), range(29, 33), lambda k: ss_ptext(src, kb, s, t, k - 29), range(33, 34), lambda k: ss_pallow(src, kb, s, t), range(34, 35), lambda k: ss_optag(src, kb, s, t, 3), range(35, 36), lambda k: ss_fee(src, kb, s, t), range(36, 37), lambda k: ss_symlen(src, kb, s, t), range(37, 38), lambda k: ss_decmeta(src, kb, s, t), range(38, 39), lambda k: ss_hit(src, kb, s, t), range(39, 40), lambda k: ss_optag(src, kb, s, t, 4), range(40, 43), lambda k: ss_sofi(src, kb, s, t, k - 40), range(43, 44), lambda k: ss_sbr(src, kb, s, t), range(44, 45), lambda k: ss_sbranch(src, kb, s, t), range(45, 46), lambda k: ss_scomp(src, kb, s, t))
    return 1


def ss_consts():
    # The constants block (SK_*).
    kb = HeapBuf(SS_KB)
    for i in unroll(0, SS_SW):
        kb[GEN ** (SK_E0 + i)] = SS_E0[i]
        kb[GEN ** (SK_ADDR0 + i)] = SS_ADDR0[i]
        kb[GEN ** (SK_TIP0 + i)] = SS_TIP0[i]
        kb[GEN ** (SK_OPD0 + i)] = SS_OPD0[i]
        kb[GEN ** (SK_POL0 + i)] = SS_POL0[i]
        kb[GEN ** (SK_ESC0 + i)] = SS_ESC0[i]
        kb[GEN ** (SK_ADT0 + i)] = SS_ADT0[i]
    for i in unroll(0, 8):
        kb[GEN ** (SK_Z + i)] = 0
    for i in unroll(0, 4608):
        kb[GEN ** (SK_TT + i)] = SS_TT[i]
    for i in unroll(0, 256):
        kb[GEN ** (SK_LEAD + i)] = SS_LEAD[i]
    return kb


def ss_hash(kb, buf, n):
    # BLAKE3 of the bytes (n = g^(their count)) of the cells at buf[1..], buf[0] a zero cell and a written cell
    # after the last byte's: two cells.
    st = ss_run(kb * GEN ** SK_E0, buf, GEN ** 16, n)
    d = ss_final(st)
    return d[0], d[1]


def ss_digest(kb, s, ad):
    # The digest of the state s with the address's stream ad (SS_DW cells): what binds the state a segment ends in
    # to the state the next begins from. Every cell of the state and of its four streams is hashed: the state's first
    # SS_STD cells, the address's stream ad (the state's last two cells, the address's own, are where it takes from,
    # which at a segment's start is its position, and the stream, which is ad).
    b = HeapBuf(SS_DW + 2)
    b[1] = 0
    b[GEN] = SS_STATE0
    b[GEN ** 2] = SS_STATE1
    for i in unroll(0, SS_STD):
        if const(i == SQ_TIP):
            b[GEN ** (3 + i)] = 0
        elif const(i == SQ_OD):
            b[GEN ** (3 + i)] = 0
        elif const(i == SQ_POL):
            b[GEN ** (3 + i)] = 0
        else:
            b[GEN ** (3 + i)] = s[GEN ** i]
    tp = s[GEN ** SQ_TIP]
    od = s[GEN ** SQ_OD]
    pl = s[GEN ** SQ_POL]
    for i in unroll(0, SS_SW):
        b[GEN ** (3 + SS_STD + i)] = ad[GEN ** i]
        b[GEN ** (3 + SS_STD + SS_SW + i)] = tp[GEN ** i]
        b[GEN ** (3 + SS_STD + 2 * SS_SW + i)] = od[GEN ** i]
        b[GEN ** (3 + SS_STD + 3 * SS_SW + i)] = pl[GEN ** i]
    b[GEN ** (SS_DW + 1)] = 0
    d0, d1 = ss_hash(kb, b, GEN ** (16 * SS_DW))
    return d0, d1


def ss_start(kb, s):
    # The state before the evidence's first byte (successor_stream.rs, State::start): nothing read, the tip's
    # stream after its tag, the other two a plain BLAKE3's until their bytes begin; of the parse, every count zero
    # (its g-power 1), the policy's end at M's evidence offset, no sum or fingerprint; the address taking the bytes
    # from the evidence's first, its stream after its tag.
    for i in unroll(0, SS_STW):
        if const(i == 0):
            s[GEN ** i] = GEN ** SS_M_OFF
        elif const(i == SQ_OPE):
            s[GEN ** i] = GEN ** SS_M_OFF
        elif const(i == SQ_PEND):
            s[GEN ** i] = GEN ** SS_M_OFF
        elif const(i == SQ_ADF):
            s[GEN ** i] = GEN ** SS_M_OFF
        elif const(i == SQ_AD):
            s[GEN ** i] = kb * GEN ** SK_ADDR0
        elif const(i // SQ_TIP == 0):
            s[GEN ** i] = 1
        elif const(i == SQ_TIP):
            s[GEN ** i] = kb * GEN ** SK_TIP0
        elif const(i // SQ_KIND == 0):
            s[GEN ** i] = kb * GEN ** SK_E0
        elif const(((i + 256 - SQ_FLG) // 256) * (1 - (i + 256 - SQ_ACC) // 256) == 1):
            s[GEN ** i] = 1
        else:
            s[GEN ** i] = 0
    return


def ss_pstart(kb, s):
    # Research build: the state before an anchored policy's first byte (the policy mode, verify_genesis_release):
    # the policy's head next, the policy's digest taking its bytes from M's first evidence byte, no address, tip or
    # operation digest taking any; the commit it must re-hash to and its end hinted (the end within what a storage
    # node holds, the policy not empty). The commit and the end are checked where the policy ends (ss_polfin, its
    # head's length), and the fact names the commit.
    pc = StackBuf(2)
    hint_witness(pc, "ss_pcommit")
    pend = hint_witness("ss_pend")
    ss_le(GEN ** (SS_M_OFF + 1), pend)
    ss_le(pend, GEN ** SS_M_END)
    for i in unroll(0, SS_STW):
        if const(i == 0):
            s[GEN ** i] = GEN ** SS_M_OFF
        elif const(i == SQ_AT):
            s[GEN ** i] = GEN ** SA_PHEAD
        elif const(i == SQ_OPE):
            s[GEN ** i] = pend
        elif const(i == SQ_POLF):
            s[GEN ** i] = GEN ** SS_M_OFF
        elif const(i == SQ_PEND):
            s[GEN ** i] = pend
        elif const(i == SQ_ADF):
            s[GEN ** i] = 1
        elif const(i == SQ_AD):
            s[GEN ** i] = kb * GEN ** SK_ADDR0
        elif const(i // SQ_TIP == 0):
            s[GEN ** i] = 1
        elif const(i == SQ_TIP):
            s[GEN ** i] = kb * GEN ** SK_TIP0
        elif const(i == SQ_POL):
            s[GEN ** i] = kb * GEN ** SK_POL0
        elif const(i == SQ_OD):
            s[GEN ** i] = kb * GEN ** SK_E0
        elif const(i == SQ_KIND):
            s[GEN ** i] = SS_KPOLICY
        elif const(i == SQ_PC):
            s[GEN ** i] = pc[0]
        elif const(i == SQ_PC + 1):
            s[GEN ** i] = pc[1]
        elif const(((i + 256 - SQ_FLG) // 256) * (1 - (i + 256 - SQ_ACC) // 256) == 1):
            s[GEN ** i] = 1
        else:
            s[GEN ** i] = 0
    return


def ss_pend(kb, f):
    # Research build: an anchored policy's last segment's end: the policy is read to its end (ss_polfin), and the
    # fact (facts.rs, anchored_policy) names its commit, its creator's genesis and device and its genesis supply.
    fb = HeapBuf(12)
    assert f[GEN ** SQ_AT] == GEN ** SA_PDONE
    fb[1] = 0
    fb[GEN] = SS_KPOL0
    fb[GEN ** 2] = SS_KPOL1
    fb[GEN ** 3] = f[GEN ** SQ_PC]
    fb[GEN ** 4] = f[GEN ** (SQ_PC + 1)]
    fb[GEN ** 5] = f[GEN ** SQ_TOG]
    fb[GEN ** 6] = f[GEN ** (SQ_TOG + 1)]
    fb[GEN ** 7] = f[GEN ** SQ_TOD]
    fb[GEN ** 8] = f[GEN ** (SQ_TOD + 1)]
    fb[GEN ** 9] = f[GEN ** SQ_AMT]
    fb[GEN ** 10] = 0
    fb[GEN ** 11] = 0
    d0, d1 = ss_hash(kb, fb, GEN ** 160)
    return d0, d1


def ss_close(src, f, fs, x1):
    # The state a segment ends in, at fs: the state f after its last step, each stream that is taking bytes having
    # taken them up to the segment's end x1, and taking them from there.
    for i in unroll(0, 3):
        fr = f[GEN ** (SQ_TIPF + i)]
        st = f[GEN ** (SQ_TIP + i)]
        if fr == 1:
            fs[GEN ** (SQ_TIPF + i)] = 1
            fs[GEN ** (SQ_TIP + i)] = st
        else:
            nf = ss_flush(st, src, fr, x1)
            fs[GEN ** (SQ_TIPF + i)] = x1
            fs[GEN ** (SQ_TIP + i)] = nf
    for i in unroll(0, SS_STW):
        if const(((i + 256 - SQ_TIPF) // 256) * (1 - (i + 256 - SQ_KIND) // 256) == 0):
            fs[GEN ** i] = f[GEN ** i]
    return


def ss_end(src, kb, f, ns):
    # A last segment's end: the evidence's last field, the device's signature, from its key to the evidence's end,
    # and the fact. With ns (research build: a payment's one proof, ec_payment) the signature's 3,116 cells are
    # hinted to the cells the check would write, and not verified: the address still hashes those exact bytes, and the
    # fact names the hinted key and digest as ever. Only ec_payment passes ns = 1, and it never states the fact: it
    # compares it, in its own trace, with the fact its merge owes (the device's own signature is the receiver's to
    # verify natively in Core). Every other caller passes the constant 0. The state f is after field 7 (every other field read, C_dsm+ equal to the tip). The field is
    # its key and the length 49,856 (42 c0 85 03: a signature of another length does not verify), then the
    # signature; the evidence ends with it, for the address's digest is taken there.
    #
    # The signature is the one the SPX256f check verifies, under the hinted key over the hinted digest, both of
    # which the fact names (the proof that owes the fact requires the register's key and its substrate signing
    # digest). The check writes the signature's cells and the address's stream takes its bytes from those cells in
    # place, so the bytes verified are the bytes the address hashes.
    sgn = HeapBuf(6)
    fb = HeapBuf(27)
    so = bs_sigbuf()
    assert f[GEN ** SQ_AT] == 1
    assert f[GEN ** SQ_LAST] == GEN ** 7
    p = f[1]
    o, jn, em = ss_take(src, p, GEN ** 16, 1)
    w = ss_bytes(o[1])
    assert w[16] == 66
    assert w[17] == 192
    assert w[18] == 133
    assert w[19] == 3
    body = p * GEN ** 4
    # The evidence is no longer than a storage node holds (the reference's cap, MAX_EVIDENCE_BYTES).
    ss_le(body * GEN ** SS_SIG, GEN ** SS_M_END)
    # The address takes the evidence's bytes to the signature, where it takes them from (f's, SQ_ADF).
    ad1 = ss_flush(f[GEN ** SQ_AD], src, f[GEN ** SQ_ADF], body)
    hint_witness(sgn[0:6], "ss_signer")
    ac = StackBuf(1)
    if ns == 1:
        # The signature is read by nothing here (the receiver verifies it natively): its whole chunks enter the
        # address as hinted chaining values (ss_skip), its first and last chunks are compressed from the cells.
        ss_sig_cells(so / GEN)
        ac[0] = ss_skip(ad1, so / GEN ** 4, GEN ** 64, GEN ** SS_SIG)
    else:
        sx_verify(sgn[1], sgn[GEN], sgn[GEN ** 2], sgn[GEN ** 3], sgn[GEN ** 4], sgn[GEN ** 5], so / GEN)
        ac[0] = ss_run(ad1, so / GEN ** 4, GEN ** 64, GEN ** SS_SIG)
    ad2 = ac[0]
    a = ss_final(ad2)
    # The fact, by the operation's kind and, of a transfer, by the form the prover names (a credit's, or in a
    # payment's one proof a debit's: the fact's tag says which, and the proof that owes it requires the one it needs).
    kind = f[GEN ** SQ_KIND]
    cr = hint_witness("ss_credit")
    assert cr * cr == cr
    fb[1] = 0
    fb[GEN ** 3] = a[0]
    fb[GEN ** 4] = a[1]
    fb[GEN ** 5] = f[GEN ** SQ_C]
    fb[GEN ** 6] = f[GEN ** (SQ_C + 1)]
    fb[GEN ** 7] = f[GEN ** SQ_ODD]
    fb[GEN ** 8] = f[GEN ** (SQ_ODD + 1)]
    for i in unroll(23, 27):
        fb[GEN ** i] = 0
    q = StackBuf(1)
    if kind == 31:
        # facts::faucet_successor: the claim is on the network's reserve (verify_credit_source's canonical-id
        # rule), of the generation stated.
        assert cr == 0
        assert f[GEN ** SQ_RES] == SS_RESERVE0
        assert f[GEN ** (SQ_RES + 1)] == SS_RESERVE1
        fb[GEN] = SS_KFSUCC0
        fb[GEN ** 2] = SS_KFSUCC1
        fb[GEN ** 9] = f[GEN ** SQ_GEN]
        fb[GEN ** 10] = 0
        for i in unroll(0, 6):
            fb[GEN ** (11 + i)] = sgn[GEN ** i]
        for i in unroll(17, 23):
            fb[GEN ** i] = 0
        q[0] = GEN ** 256
    else:
        if kind == 20:
            # Research build: facts::create_successor, of a creation: the token it creates and its supply.
            assert cr == 0
            fb[GEN] = SS_KCREATE0
            fb[GEN ** 2] = SS_KCREATE1
            for i in unroll(0, 6):
                fb[GEN ** (9 + i)] = sgn[GEN ** i]
            fb[GEN ** 15] = f[GEN ** SQ_PC]
            fb[GEN ** 16] = f[GEN ** (SQ_PC + 1)]
            fb[GEN ** 17] = f[GEN ** SQ_AMT]
            for i in unroll(18, 23):
                fb[GEN ** i] = 0
            q[0] = GEN ** 288
        else:
            sk = (kind + 34) * (kind + 35) * (kind + 38)
            if sk == 0:
                # Research build: facts::sofi_successor, of a SoFi setup or vault creation: its head's digest.
                assert cr == 0
                fb[GEN] = SS_KSOFI0
                fb[GEN ** 2] = SS_KSOFI1
                for i in unroll(0, 6):
                    fb[GEN ** (9 + i)] = sgn[GEN ** i]
                fb[GEN ** 15] = f[GEN ** SQ_TOD]
                fb[GEN ** 16] = f[GEN ** (SQ_TOD + 1)]
                for i in unroll(17, 23):
                    fb[GEN ** i] = 0
                q[0] = GEN ** 256
            else:
                if cr == 1:
                    # facts::credit_successor, of a transfer: the embedded parent, then the recipient device, the policy
                    # commit and the amount of the payee's own transfer.
                    assert kind == 39
                    fb[GEN] = SS_KCSUCC0
                    fb[GEN ** 2] = SS_KCSUCC1
                    fb[GEN ** 9] = f[GEN ** SQ_PAR]
                    fb[GEN ** 10] = f[GEN ** (SQ_PAR + 1)]
                    for i in unroll(0, 6):
                        fb[GEN ** (11 + i)] = sgn[GEN ** i]
                    fb[GEN ** 17] = f[GEN ** SQ_TOD]
                    fb[GEN ** 18] = f[GEN ** (SQ_TOD + 1)]
                    fb[GEN ** 19] = f[GEN ** SQ_PC]
                    fb[GEN ** 20] = f[GEN ** (SQ_PC + 1)]
                    fb[GEN ** 21] = f[GEN ** SQ_AMT]
                    fb[GEN ** 22] = 0
                    q[0] = GEN ** 352
                else:
                    # facts::successor, of a debit: the recipient device and genesis (a burn's zero), the token, the amount
                    # and the kind (0 a transfer, 1 one declaring OnlineChecked, 2 a burn). Stated in a payment's one
                    # proof alone (ns 1, ec_payment), which compares it with the fact its merge owes: no other read
                    # states a debit's fact.
                    assert ns == 1
                    kd = StackBuf(1)
                    if kind == 5:
                        kd[0] = 2
                    else:
                        assert kind == 39
                        kd[0] = f[GEN ** SQ_ONL]
                    fb[GEN] = SS_KSUCC0
                    fb[GEN ** 2] = SS_KSUCC1
                    for i in unroll(0, 6):
                        fb[GEN ** (9 + i)] = sgn[GEN ** i]
                    fb[GEN ** 15] = f[GEN ** SQ_TOD]
                    fb[GEN ** 16] = f[GEN ** (SQ_TOD + 1)]
                    fb[GEN ** 17] = f[GEN ** SQ_TOG]
                    fb[GEN ** 18] = f[GEN ** (SQ_TOG + 1)]
                    fb[GEN ** 19] = f[GEN ** SQ_PC]
                    fb[GEN ** 20] = f[GEN ** (SQ_PC + 1)]
                    fb[GEN ** 21] = f[GEN ** SQ_AMT]
                    fb[GEN ** 22] = kd[0]
                    q[0] = GEN ** 352
    d0, d1 = ss_hash(kb, fb, q[0])
    return d0, d1


def ss_segment():
    # Every segment proof's, facts node's and successor run's read: its signature verified (ss_segment_of, ns 0).
    fi, la, i0, i1, o0, o1 = ss_segment_of(0)
    return fi, la, i0, i1, o0, o1


def ss_sig_cells(so):
    # Research build (ec_payment alone): a signature's 3,116 cells hinted to so[1..3117], where sx_verify writes the
    # cells it verifies, so the hashes that read them in place read exactly these bytes. Nothing is verified.
    hint_witness(so[1:3117], "ss_sig")
    return


def ss_segment_of(ns):
    # One segment proof's work: the read from the state the previous segment's digest names (or the evidence's
    # start) over M's bytes from that state's position to the segment's end, the address's stream taking them.
    # Answers whether it is the first, whether the last, the digest it starts from, and the digest it ends at or,
    # the last, the fact.
    #
    # The first segment starts from the start state, written here, whose digest is the program's constant; a last
    # segment ends in the fact. So a segment that is both hashes no state, and a state's digest is hashed only
    # where a proof hands the state to another.
    #
    # The evidence's bytes are one hinted copy of M's cells (src): the decode, every stream and the address read
    # those cells and no other copy, so what is decoded and digested is what the address names. The cells' place
    # in the buffer (c0) and their count are the prover's: they give no byte a second value.
    fi = hint_witness("ss_first")
    la = hint_witness("ss_last")
    c0 = hint_witness("ss_c0")
    nch = hint_witness("ss_nch")
    n = hint_witness("ss_steps")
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
    n32 = n16 * n16
    nst = n32 * n16 * n4 * n2 * n
    sts = HeapBuf(nst * GEN ** SS_STW)
    raw = HeapBuf(SS_STD)
    sa = HeapBuf(SS_SW)
    s1 = HeapBuf(SS_SW)
    s2 = HeapBuf(SS_SW)
    s3 = HeapBuf(SS_SW)
    fs = HeapBuf(SS_STW)
    io = StackBuf(3)
    oo = StackBuf(2)
    kb = ss_consts()
    for cg in mul_range(1, nch):
        g2 = cg * cg
        g4 = g2 * g2
        g8 = g4 * g4
        g16 = g8 * g8
        hint_witness(buf[g16 : g16 + 16], "ss_src")
    src = buf / c0
    if fi == 1:
        # Research build: the prover names the read, successor evidence's or an anchored policy's (ss_pstart),
        # whose first segment starts from a constant of its own.
        pm = hint_witness("ss_pmode")
        assert pm * pm == pm
        if pm == 1:
            ss_pstart(kb, sts)
            io[0] = SS_PSTART0
            io[1] = SS_PSTART1
        else:
            ss_start(kb, sts)
            io[0] = SS_START0
            io[1] = SS_START1
        io[2] = kb * GEN ** SK_ADDR0
    else:
        hint_witness(raw[0:SS_STD], "ss_s0")
        hint_witness(sa[0:SS_SW], "ss_sa")
        hint_witness(s1[0:SS_SW], "ss_s1")
        hint_witness(s2[0:SS_SW], "ss_s2")
        hint_witness(s3[0:SS_SW], "ss_s3")
        for i in unroll(0, SS_STD):
            if const(i == SQ_TIP):
                sts[GEN ** i] = s1
            elif const(i == SQ_OD):
                sts[GEN ** i] = s2
            elif const(i == SQ_POL):
                sts[GEN ** i] = s3
            else:
                sts[GEN ** i] = raw[GEN ** i]
        # The address takes the bytes from the segment's first (an anchored policy's read: none).
        if raw[GEN ** SQ_KIND] == SS_KPOLICY:
            sts[GEN ** SQ_ADF] = 1
        else:
            sts[GEN ** SQ_ADF] = raw[1]
        sts[GEN ** SQ_AD] = sa
        d0, d1 = ss_digest(kb, sts, sa)
        io[0] = d0
        io[1] = d1
        io[2] = sa
    p0 = sts[1]
    done = ss_steps(src, kb, sts, n, ns)
    f = sts * nst
    # Research build: an anchored policy's read (its kind SS_KPOLICY, from ss_pstart alone) is hashed by the
    # policy's digest only, not into an address, and ends in its fact.
    if la == 1:
        if f[GEN ** SQ_KIND] == SS_KPOLICY:
            a0, a1 = ss_pend(kb, f)
            oo[0] = a0
            oo[1] = a1
        else:
            a0, a1 = ss_end(src, kb, f, ns)
            oo[0] = a0
            oo[1] = a1
    else:
        # A segment that is not the last takes a byte at least, and ends where its last step did.
        x1 = f[1]
        assert x1 != p0
        ac = StackBuf(1)
        if f[GEN ** SQ_ADF] == 1:
            ac[0] = f[GEN ** SQ_AD]
        else:
            ac[0] = ss_flush(f[GEN ** SQ_AD], src, f[GEN ** SQ_ADF], x1)
        ad1 = ac[0]
        ss_close(src, f, fs, x1)
        o0, o1 = ss_digest(kb, fs, ad1)
        oo[0] = o0
        oo[1] = o1
    return fi, la, io[0], io[1], oo[0], oo[1]


def ss_statement(o):
    # A segment's statement cells at o (eight; a proof's own cells past them are zero): 7, the mark of a successor
    # segment; 0; the digest it starts from; the digest it ends at or, the last, the fact; first; last.
    fi, la, i0, i1, o0, o1 = ss_segment()
    o[1] = 7
    o[GEN] = 0
    o[GEN ** 2] = i0
    o[GEN ** 3] = i1
    o[GEN ** 4] = o0
    o[GEN ** 5] = o1
    o[GEN ** 6] = fi
    o[GEN ** 7] = la
    return
