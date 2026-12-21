# Core's Final reading of an economic root cell (economic::register::read_root_cell), as econ_final.rs states it.
#
# This file is appended to fact_open.py's functions (its table, byte placement, tree level and hash of a short
# message); the program is the two together. What it proves, for the claim it hashes and the parent root it is given:
#   - the claim decodes as a single-root claim naming the cell: its fixed fields, its device id H(DSM/devid, pk, att);
#   - the cell key K = H(root-key tag, G, DevID, q) and the route: s = H(position-seed tag, G, DevID, q, rho_prev), four
#     Fisher-Yates draws at counter 0 over the pinned set, whose id the program computes from the members it is given;
#   - the leader's first entry at the cell is the claim's position-0 copy, committed by the leader's ByteCommit;
#   - two later route positions each hold the copy carrying the leader's record, committed by their own seat's
#     ByteCommit, and each seat's view of the leader's ByteCommit (the leader's own, or another of its cycles) commits
#     the leader's record;
#   - every ByteCommit is at cycle 1 with the zero parent, or follows its member's previous one.
# Published: BLAKE3(set id || rho_prev || claim id || anchors), the anchors H(anchors tag, the five ByteCommit
# digests). The claimant's signature, part of recognition, is owed: the merge requires it.
#
# Layout. The claim is 50,169 bytes: 3 header bytes, a 306-byte body (schema 3: its field 10, the parent claim's entry
# digest, at claim bytes 277..309), 4 header bytes, a 49,856-byte signature.
#   claim id  I = tag(26) || claim                       50,195 bytes, 50 chunks (49 whole, 19 bytes)
#   a copy    E = tag(26) || head(80) || claim || tail    the head ends the value's length, so the claim sits at the same
#                                                         16-byte phase in I and E: E cell k+5 is I cell k from cell 2
# The claim's first 326 bytes are hinted byte by byte (the fields are read there). Its signature S1 is in no stream of
# its own: the claim's id reads it from the cells its check writes.

EF_TAG_ENTRY = EF_TAG_ENTRY_PLACEHOLDER
EF_TAG_ROOT_KEY = EF_TAG_ROOT_KEY_PLACEHOLDER
EF_TAG_DEVID = EF_TAG_DEVID_PLACEHOLDER
# The step's owed statement's tag (31 bytes and its zero byte), the facts' kind keys and the network's name hash,
# two cells each: the program is built for one network.
EF_TAG_DEBIT = EF_TAG_DEBIT_PLACEHOLDER
EF_TAG_FAUCET = EF_TAG_FAUCET_PLACEHOLDER
# Research build: a credit's statement's tag (32 bytes and its zero byte), a credit's successor fact's and the source
# fact's kind keys. The asset a credit's carry names for the payee's own operation is its statement's policy commit.
EF_TAG_CREDIT = EF_TAG_CREDIT_PLACEHOLDER
FX_KCSUCC0 = FX_KCSUCC0_PLACEHOLDER
FX_KCSUCC1 = FX_KCSUCC1_PLACEHOLDER
FX_KSRC0 = FX_KSRC0_PLACEHOLDER
FX_KSRC1 = FX_KSRC1_PLACEHOLDER
FX_KSUCC0 = FX_KSUCC0_PLACEHOLDER
FX_KSUCC1 = FX_KSUCC1_PLACEHOLDER
# Research build: a token creation's statement's tag (32 bytes and its zero byte) and its successor fact's kind key.
EF_TAG_CREATE = EF_TAG_CREATE_PLACEHOLDER
FX_KCREATE0 = FX_KCREATE0_PLACEHOLDER
FX_KCREATE1 = FX_KCREATE1_PLACEHOLDER
EF_TAG_SOFI = EF_TAG_SOFI_PLACEHOLDER
FX_KSOFI0 = FX_KSOFI0_PLACEHOLDER
FX_KSOFI1 = FX_KSOFI1_PLACEHOLDER
# Facts (crates/vault_step/src/facts.rs): the empty list's digest, two cells; a 64-byte message hashed alone
# (CHUNK_START | CHUNK_END | ROOT).
FX_L0_0 = FX_L0_0_PLACEHOLDER
FX_L0_1 = FX_L0_1_PLACEHOLDER
FX_MD_64 = (64 + 11 * TWO_32) * Y_TOWER
# Where the claim's signature S1 sits in the claim's copy (econ_final_program::CLAIM_SIG_AT pins it against Core's
# vectors). Successor evidence has no layout here: guests/succ_seg.py decodes it as Core does.
EF_S1_AT = EF_S1_AT_PLACEHOLDER
# A faucet claim's successor fact's kind key.
FX_KFSUCC0 = FX_KFSUCC0_PLACEHOLDER
FX_KFSUCC1 = FX_KFSUCC1_PLACEHOLDER
# Research build: the reserve step's constants (crates/vault_step/src/reserve.rs, placeholders): the reserve state's
# message before the remaining supply (its tag, the reserve id, the policy commit) and R_0's before its set (that,
# the whole supply, generation 0); the generation digest's message before the generation and the genesis digest's
# before X_0 (each tag, the class, schema and kind, the reserve id); the genesis step and the policy commit as bytes;
# the genesis step and the reserve id as cells; g to the last generation and to the genesis supply; F_res's key.
RS_XHEAD = RS_XHEAD_PLACEHOLDER
RS_X0HEAD = RS_X0HEAD_PLACEHOLDER
RS_DHEAD = RS_DHEAD_PLACEHOLDER
RS_D0HEAD = RS_D0HEAD_PLACEHOLDER
RS_GSTEP = RS_GSTEP_PLACEHOLDER
RS_POLICY = RS_POLICY_PLACEHOLDER
RS_GSTEP0 = RS_GSTEP0_PLACEHOLDER
RS_GSTEP1 = RS_GSTEP1_PLACEHOLDER
RS_RID0 = RS_RID0_PLACEHOLDER
RS_RID1 = RS_RID1_PLACEHOLDER
RS_G_LAST = RS_G_LAST_PLACEHOLDER
RS_G_SUPPLY = RS_G_SUPPLY_PLACEHOLDER
FX_KRES0 = FX_KRES0_PLACEHOLDER
FX_KRES1 = FX_KRES1_PLACEHOLDER
FX_KREL0 = FX_KREL0_PLACEHOLDER
FX_KREL1 = FX_KREL1_PLACEHOLDER
FX_KAUTH0 = FX_KAUTH0_PLACEHOLDER
FX_KAUTH1 = FX_KAUTH1_PLACEHOLDER
FX_NET0 = FX_NET0_PLACEHOLDER
FX_NET1 = FX_NET1_PLACEHOLDER
# Core's lineage::activation_parent, the parent claim reference at position 1 (the entry digest of the empty economic
# root), two cells: a first step's claim before.
EF_ACT_PARENT0 = EF_ACT_PARENT0_PLACEHOLDER
EF_ACT_PARENT1 = EF_ACT_PARENT1_PLACEHOLDER
EF_PREFIX = 326
# The claim's fixed bytes: its header, the body's envelope, the algorithm and key length, the signature's header.
EF_FIXED_AT = [0, 1, 2, 3, 4, 5, 6, 175, 176, 177, 178, 179, 180, 309, 310, 311, 312]
EF_FIXED = [10, 178, 2, 0, 27, 0, 3, 0, 2, 0, 0, 0, 64, 18, 192, 133, 3]


# ======================================================================== finality: functions

def ef_bytes(m, at: Const, n: Const):
    # n hinted bytes (stream ef_bytes, in cells of up to 16) as patterns at byte `at` of m.
    for c in unroll(0, (n + 15) // 16):
        v = hint_witness("ef_bytes")
        if const((16 * c + 15) // n == 0):
            fo_put_bytes(m, at + 16 * c, v, 16)
        else:
            fo_put_bytes(m, at + 16 * c, v, n - 16 * c)
    return


def ef_pow2k(x, k: Const):
    # x^(2^k).
    y = x
    for i in unroll(0, k):
        y = y * y
    return y


def ef_copy(dst, at: Const, src, from_: Const, n: Const):
    for k in unroll(0, n):
        dst[GEN ** (at + k)] = src[GEN ** (from_ + k)]
    return


def ef_cell(m, at: Const):
    # The cell of the 16 bytes whose patterns m holds from byte `at`.
    lo = 0
    hi = 0
    for k in unroll(0, 8):
        lo = lo + m[GEN ** (at + k)] * GEN ** (8 * k)
        hi = hi + m[GEN ** (at + 8 + k)] * GEN ** (8 * k)
    return lo + Y_TOWER * hi


def ef_same32(m, at: Const, d0, d1):
    # The 32 bytes at `at` of m are the value (d0, d1).
    a = ef_cell(m, at)
    b = ef_cell(m, at + 16)
    assert a == d0
    assert b == d1
    return


def ef_chunk(pc, ctr, nbk, last_len, endfl):
    # The chaining value of one BLAKE3 chunk of nbk = g^(blocks) blocks, the cells from pc, its last block last_len
    # bytes long, its counter ctr; not the root.
    cb = HeapBuf(34)
    cb[1] = B3_IV0
    cb[GEN] = B3_IV1
    for jg in mul_range(1, nbk):
        pb = pc * ef_pow2k(jg, 2)
        mc = StackBuf(4)
        mc[0] = pb[1]
        mc[1] = pb[GEN]
        mc[2] = pb[GEN ** 2]
        mc[3] = pb[GEN ** 3]
        fl = HeapBuf(3)
        if jg == 1:
            fl[1] = 1
        else:
            fl[1] = 0
        if jg * GEN == nbk:
            fl[GEN] = endfl
            fl[GEN ** 2] = last_len
        else:
            fl[GEN] = 0
            fl[GEN ** 2] = 64
        j2 = jg * jg
        cv = StackBuf(2)
        cv[0] = cb[j2]
        cv[1] = cb[j2 * GEN]
        md = StackBuf(1)
        md[0] = (fl[GEN ** 2] + (fl[1] + fl[GEN]) * TWO_32) * Y_TOWER + ctr
        nxt = StackBuf(2)
        blake3(mc[0:2], mc[2:4], cv, md[0], nxt)
        cb[j2 * GEN ** 2] = nxt[0]
        cb[j2 * GEN ** 3] = nxt[1]
    k2 = nbk * nbk
    o = StackBuf(2)
    o[0] = cb[k2]
    o[1] = cb[k2 * GEN]
    return o


def ef_parent(l0, l1, r0, r1, root: Const):
    m = StackBuf(4)
    m[0] = l0
    m[1] = l1
    m[2] = r0
    m[3] = r1
    cv = StackBuf(2)
    cv[0] = B3_IV0
    cv[1] = B3_IV1
    o = StackBuf(2)
    if const(root == 1):
        blake3(m[0:2], m[2:4], cv, const((64 + 12 * TWO_32) * Y_TOWER), o)
    else:
        blake3(m[0:2], m[2:4], cv, const((64 + 4 * TWO_32) * Y_TOWER), o)
    return o


# ======================================================================== finality: main

def ef_carry_of(step, sd0, sd1, carry, act):
    # The window tables are read at TAB (spx256f.py), T_0 the plain one.
    #
    # Research build: the merge of a transition's one proof (ec_transition): the step (a debit or a burn, a credit, a
    # faucet claim, a token creation or a SoFi step) merged in the same trace as its step. The claim's signature S1
    # is hinted to the cells its check would write and not verified (the claim id still hashes those exact bytes):
    # the device's own signature is the receiver's to verify natively in Core. No authority evidence is read: a
    # first step (act 1) states its authority fact, every later step inherits it (its parent carry's, the step's
    # cells 20-21, is this one), and Core checks the current claim's authority natively. The carry is written owing
    # nothing; the list of the facts its step's evidence must give is returned for ec_transition to close in its own
    # trace (the successor evidence's fact, and a credit's source or a faucet claim's reserve fact).
    cm = HeapBuf(EF_PREFIX)
    dm = HeapBuf(128)
    km = HeapBuf(128)
    ep = HeapBuf(432)
    im = HeapBuf(128)
    ip = HeapBuf(32)
    ich = HeapBuf(100)
    om = HeapBuf(544)
    fab = HeapBuf(28)
    fub = HeapBuf(24)
    fm = HeapBuf(465)
    frb = HeapBuf(20)
    oh = HeapBuf(2)
    ov = HeapBuf(16)
    au = HeapBuf(12)
    crm = HeapBuf(600)
    crv = HeapBuf(6)
    fso = HeapBuf(12)
    fcs = HeapBuf(24)
    # The step it merges: a step, never a carry.
    assert step[GEN ** 0] == 2

    # ---- the claim's first 326 bytes, byte by byte; its fixed bytes; its device id.
    ef_bytes(cm, 0, EF_PREFIX)
    for f in unroll(0, len(EF_FIXED)):
        assert cm[GEN ** EF_FIXED_AT[f]] == EF_FIXED[f]
    for k in unroll(0, len(EF_TAG_DEVID)):
        dm[GEN ** (0 + k)] = EF_TAG_DEVID[k]
    ef_copy(dm, len(EF_TAG_DEVID), cm, 181, 96)
    dv0, dv1 = fo_hash(dm, len(EF_TAG_DEVID) + 96)
    ef_same32(cm, 39, dv0, dv1)
    # The claim names the step: its network, genesis, device, position, root after and manifest.
    ef_same32(cm, 7, step[GEN ** 4], step[GEN ** 5])
    ef_same32(cm, 39, step[GEN ** 6], step[GEN ** 7])
    ef_same32(cm, 79, step[GEN ** 10], step[GEN ** 11])
    ef_same32(cm, 111, step[GEN ** 22], step[GEN ** 23])
    ef_same32(cm, 143, step[GEN ** 2], step[GEN ** 3])
    qv = 0
    for k in unroll(0, 8):
        qv = qv + cm[GEN ** (71 + k)] * GEN ** (8 * (7 - k))
    assert qv == step[GEN ** 1]
    # The claim's parent (field 10, Core's parent_claim_ref) is the step's claim before: the entry digest of the claim
    # at the position before, or at the first step the activation parent the step states.
    ef_same32(cm, 277, step[GEN ** 12], step[GEN ** 13])

    # ---- K = H(root-key tag, G || DevID || q), with G, DevID and q the claim's own: the claim's cells below are laid
    # out as a copy's (tag, header naming K, claim), so that the claim's own chunks fall on whole cells.
    for k in unroll(0, len(EF_TAG_ROOT_KEY)):
        km[GEN ** (0 + k)] = EF_TAG_ROOT_KEY[k]
    ef_copy(km, len(EF_TAG_ROOT_KEY), cm, 7, 72)
    k0, k1 = fo_hash(km, len(EF_TAG_ROOT_KEY) + 72)
    # ---- the claim's head, laid out as a copy's (the tag, the header naming K, the claim's first 326 bytes).
    for k in unroll(0, len(EF_TAG_ENTRY)):
        ep[GEN ** (0 + k)] = EF_TAG_ENTRY[k]
    ep[GEN ** (26 + 0)] = 10
    ep[GEN ** (26 + 1)] = 40
    for k in unroll(0, len(FO_NS)):
        ep[GEN ** (28 + k)] = FO_NS[k]
    ep[GEN ** (68 + 0)] = 18
    ep[GEN ** (68 + 1)] = 32
    fo_put32(ep, 70, k0, k1)
    ep[GEN ** (102 + 0)] = 26
    ep[GEN ** (102 + 1)] = 249
    ep[GEN ** (102 + 2)] = 135
    ep[GEN ** (102 + 3)] = 3
    ef_copy(ep, 106, cm, 0, EF_PREFIX)

    # ---- S1, the claim's signature: its last 49,856 bytes, hinted to the cells the claim id reads in place, not
    # verified (Core verifies the current claim's signature natively). The claim's key, as cells, for the facts.
    ky = StackBuf(4)
    for k in unroll(0, 4):
        ky[k] = ef_cell(cm, 181 + 16 * k)
    sb = fx_srcbuf(3116)
    ss_sig_cells(sb * GEN ** 3)

    # ---- the claim's id: I = the entry tag || the claim, 50 chunks. Its own cells are the tag and the claim's
    # bytes before the signature (the head's from its byte 112: I's byte 32 on), zero under the signature, which
    # runs from I's byte EF_S1_AT - 80 to its end and is read in place (fx_edge): im holds chunk 0 and chunk 49.
    #
    # Chunks 1 to 48 lie wholly in S1, which nothing here reads: they enter as hinted chaining values (ef_s1cv), the
    # aligned subtrees BLAKE3's tree has over them (chunk 1; chunks 2-3, 4-7, 8-15, 16-31, 32-47; chunk 48), and only
    # chunks 0 and 49 are compressed. Binding rests on BLAKE3's collision resistance alone: an id equal to the claim
    # id the carry names means every node from the root to chunk 0 is the real one, so the claim's body (every byte
    # this merge reads) is the claim's.
    for k in unroll(0, len(EF_TAG_ENTRY)):
        ip[GEN ** (0 + k)] = EF_TAG_ENTRY[k]
    ef_copy(ip, 26, cm, 0, 6)
    im[1] = ef_cell(ip, 0)
    im[GEN] = ef_cell(ip, 16)
    for c in unroll(2, (EF_S1_AT - 80) // 16):
        im[GEN ** c] = ef_cell(ep, 16 * (c + 5))
    im[GEN ** ((EF_S1_AT - 80) // 16)] = fx_value(ep, 16 * ((EF_S1_AT - 80) // 16) + 80, (EF_S1_AT - 80) % 16)
    for c in unroll((EF_S1_AT - 80) // 16 + 1, 64):
        im[GEN ** c] = 0
    for c in unroll(64, 128):
        im[GEN ** c] = 0
    fx_edge(im, 0, ich, 0, EF_S1_AT - 80 + 49856, sb, EF_S1_AT - 80, 3116, sb, 549755813888, 0)
    fx_edge(im, 64 * 48, ich, 49, EF_S1_AT - 80 + 49856, sb, EF_S1_AT - 80, 3116, sb, 549755813888, 0)
    sv = StackBuf(14)
    hint_witness(sv[0:14], "ef_s1cv")
    # BLAKE3's tree over 50 chunks: 32 | (16 | (1 | 1)), its first 32 chunks 1 | 1 | 2 | 4 | 8 | 16 from chunk 0.
    ja = ef_parent(ich[1], ich[GEN], sv[0], sv[1], 0)
    jb = ef_parent(ja[0], ja[1], sv[2], sv[3], 0)
    jc = ef_parent(jb[0], jb[1], sv[4], sv[5], 0)
    jd = ef_parent(jc[0], jc[1], sv[6], sv[7], 0)
    ia = ef_parent(jd[0], jd[1], sv[8], sv[9], 0)
    ic = ef_parent(sv[12], sv[13], ich[GEN ** 98], ich[GEN ** 99], 0)
    ir = ef_parent(sv[10], sv[11], ic[0], ic[1], 0)
    cid = ef_parent(ia[0], ia[1], ir[0], ir[1], 1)

    # ---- what stays owed, as a list of facts.
    # The step's owed statement, opened: Core's fields, the hinted ones bound by the hash equal to the step's cell.
    # ov: C, the substrate signing digest, the successor's address, the authority evidence's address, the witness's
    # address (two cells each); then a debit's token (its policy commit), recipient device and genesis (a burn's
    # zero), a credit's token, or a faucet claim's release address. Cells 12-15 are read by the debit arm alone (the
    # other arms' prover writes zeros there).
    # The kind is the statement's tag's.
    hint_witness(ov[0:16], "ef_owed")
    assert ov[GEN ** 8] == step[GEN ** 18]
    assert ov[GEN ** 9] == step[GEN ** 19]
    kind = hint_witness("ef_kind")
    assert kind * kind == kind
    credit = hint_witness("ef_credit")
    assert credit * credit == credit
    assert credit * kind == 0
    # Research build: a token creation (es_create), neither a faucet claim nor a credit.
    cre = hint_witness("ef_create")
    assert cre * cre == cre
    assert cre * (kind + credit) == 0
    # Research build: a SoFi setup or vault creation (es_sofi), none of the others.
    sofi = hint_witness("ef_sofi")
    assert sofi * sofi == sofi
    assert sofi * (kind + credit + cre) == 0
    # The claim's key, as cells; the authority's root key, delegated key and the two signing digests, hinted (au)
    # and bound by the authority fact.
    hint_witness(au[0:12], "ef_authority")
    # F_auth: the evidence at the authority address proves the claim's key for G, DevID at the authority position.
    fab[1] = FX_KAUTH0
    fab[GEN] = FX_KAUTH1
    fab[GEN ** 2] = ov[GEN ** 6]
    fab[GEN ** 3] = ov[GEN ** 7]
    for i in unroll(4, 8):
        fab[GEN ** i] = step[GEN ** i]
    fab[GEN ** 8] = step[GEN ** 24]
    fab[GEN ** 9] = step[GEN ** 25]
    fab[GEN ** 10] = FX_NET0
    fab[GEN ** 11] = FX_NET1
    for k in unroll(0, 4):
        fab[GEN ** (12 + k)] = ky[k]
    for k in unroll(0, 12):
        fab[GEN ** (16 + k)] = au[GEN ** k]
    fa = ef_chunk(fab, 0, GEN ** 7, 64, 10)
    # The authority fact is stated at the register's first step and inherited at every later one: the parent carry's
    # (the step's cells 20-21) is this one, the same evidence at the same address for the same key. No authority
    # evidence is read and no authority fact is owed: Core checks the current claim's authority natively.
    if act == 0:
        assert fa[0] == step[GEN ** 20]
        assert fa[1] == step[GEN ** 21]
    if kind == 1:
        # A faucet claim's statement (es_faucet).
        for k in unroll(0, 33):
            fm[GEN ** k] = EF_TAG_FAUCET[k]
        fo_put32(fm, 33, step[GEN ** 4], step[GEN ** 5])
        fo_put32(fm, 65, step[GEN ** 6], step[GEN ** 7])
        ef_copy(fm, 97, cm, 71, 8)
        fo_put32(fm, 105, step[GEN ** 8], step[GEN ** 9])
        fo_put32(fm, 137, step[GEN ** 10], step[GEN ** 11])
        fo_put32(fm, 169, step[GEN ** 22], step[GEN ** 23])
        fo_put32(fm, 201, step[GEN ** 16], step[GEN ** 17])
        fo_put32(fm, 233, ov[1], ov[GEN])
        fo_put32(fm, 265, ov[GEN ** 2], ov[GEN ** 3])
        fo_put32(fm, 297, ov[GEN ** 4], ov[GEN ** 5])
        fo_put32(fm, 329, step[GEN ** 24], step[GEN ** 25])
        fo_put32(fm, 361, ov[GEN ** 6], ov[GEN ** 7])
        fo_put32(fm, 393, step[GEN ** 18], step[GEN ** 19])
        gen = hint_witness("ef_generation")
        fo_put_bytes(fm, 425, gen, 8)
        fo_put32(fm, 433, ov[GEN ** 10], ov[GEN ** 11])
        fs0, fs1 = fo_hash(fm, 465)
        assert fs0 == step[GEN ** 32]
        assert fs1 == step[GEN ** 33]
        # F_succ of a faucet claim: the evidence at the successor address carries C and the step's operation digest,
        # the faucet claim of the network's reserve at the generation the step names.
        fub[1] = FX_KFSUCC0
        fub[GEN] = FX_KFSUCC1
        fub[GEN ** 2] = ov[GEN ** 4]
        fub[GEN ** 3] = ov[GEN ** 5]
        fub[GEN ** 4] = ov[1]
        fub[GEN ** 5] = ov[GEN]
        fub[GEN ** 6] = step[GEN ** 16]
        fub[GEN ** 7] = step[GEN ** 17]
        fub[GEN ** 8] = gen
        fub[GEN ** 9] = 0
        for k in unroll(0, 4):
            fub[GEN ** (10 + k)] = ky[k]
        fub[GEN ** 14] = ov[GEN ** 2]
        fub[GEN ** 15] = ov[GEN ** 3]
        f5 = ef_chunk(fub, 0, GEN ** 4, 64, 10)
        # F_res: the release at the address the step names is the reserve's step at the step's generation under the
        # step's set, releasing to this register at this position for its operation, its claimant the claim's key.
        # A facts node proves it from the reserve-lineage carry RC_n (fx_reserve_fact). The generation, eight bytes
        # big-endian in the statement, as a value (its integer bits); the position is the step's cell.
        gv = 0
        for k in unroll(0, 8):
            gv = gv + fm[GEN ** (425 + k)] * GEN ** (8 * (7 - k))
        frb[1] = FX_KRES0
        frb[GEN] = FX_KRES1
        frb[GEN ** 2] = ov[GEN ** 10]
        frb[GEN ** 3] = ov[GEN ** 11]
        frb[GEN ** 4] = gv
        frb[GEN ** 5] = 0
        frb[GEN ** 6] = step[GEN ** 2]
        frb[GEN ** 7] = step[GEN ** 3]
        for i in unroll(4, 8):
            frb[GEN ** (4 + i)] = step[GEN ** i]
        frb[GEN ** 12] = step[GEN ** 1]
        frb[GEN ** 13] = 0
        frb[GEN ** 14] = step[GEN ** 16]
        frb[GEN ** 15] = step[GEN ** 17]
        for k in unroll(0, 4):
            frb[GEN ** (16 + k)] = ky[k]
        f6 = ef_chunk(frb, 0, GEN ** 5, 64, 10)
        b0, b1 = fx_append(FX_L0_0, FX_L0_1, f5[0], f5[1])
        b0, b1 = fx_append(b0, b1, f6[0], f6[1])
        oh[1] = b0
        oh[GEN] = b1
    else:
        if credit == 1:
            # A credit's statement (es_credit): the common fields, then the payer's terms, genesis and device (crv), the
            # payer's position (eight bytes, little-endian: its cell is the payer carry's cell 1) and the amount,
            # hinted and bound by the hash.
            hint_witness(crv[0:6], "ef_credit_owed")
            for k in unroll(0, 33):
                crm[GEN ** k] = EF_TAG_CREDIT[k]
            fo_put32(crm, 33, step[GEN ** 4], step[GEN ** 5])
            fo_put32(crm, 65, step[GEN ** 6], step[GEN ** 7])
            ef_copy(crm, 97, cm, 71, 8)
            fo_put32(crm, 105, step[GEN ** 8], step[GEN ** 9])
            fo_put32(crm, 137, step[GEN ** 10], step[GEN ** 11])
            fo_put32(crm, 169, step[GEN ** 22], step[GEN ** 23])
            fo_put32(crm, 201, step[GEN ** 16], step[GEN ** 17])
            fo_put32(crm, 233, ov[1], ov[GEN])
            fo_put32(crm, 265, ov[GEN ** 2], ov[GEN ** 3])
            fo_put32(crm, 297, ov[GEN ** 4], ov[GEN ** 5])
            fo_put32(crm, 329, step[GEN ** 24], step[GEN ** 25])
            fo_put32(crm, 361, ov[GEN ** 6], ov[GEN ** 7])
            fo_put32(crm, 393, step[GEN ** 18], step[GEN ** 19])
            for f in unroll(0, 3):
                fo_put32(crm, 425 + 32 * f, crv[GEN ** (2 * f)], crv[GEN ** (2 * f + 1)])
            pq = hint_witness("ef_payer_position")
            fo_put_bytes(crm, 521, pq, 8)
            amt = hint_witness("ef_amount")
            fo_put_bytes(crm, 529, amt, 8)
            # The token: the payer's debit statement's (ov cells 10-11, the payer's carried policy commit, which the
            # payee's own transfer carries: es_credit).
            fo_put32(crm, 537, ov[GEN ** 10], ov[GEN ** 11])
            cs0, cs1 = fo_hash(crm, 569)
            assert cs0 == step[GEN ** 32]
            assert cs1 == step[GEN ** 33]
            # F_src: the payer's carry at its debit, owing nothing, on this network, for the payer's genesis, device
            # and position, holding these terms (the payer's debit statement with no authority policy, which itself
            # names that genesis, device and position).
            fso[1] = FX_KSRC0
            fso[GEN] = FX_KSRC1
            fso[GEN ** 2] = step[GEN ** 2]
            fso[GEN ** 3] = step[GEN ** 3]
            for i in unroll(0, 4):
                fso[GEN ** (4 + i)] = crv[GEN ** (2 + i)]
            fso[GEN ** 8] = pq
            fso[GEN ** 9] = 0
            fso[GEN ** 10] = crv[1]
            fso[GEN ** 11] = crv[GEN]
            fsr_ = ef_chunk(fso, 0, GEN ** 3, 64, 10)
            # F_succ of a credit: the evidence at the successor address carries C over its embedded parent and the
            # step's operation digest, and that operation, the payee's own, is what Core holds a credit's to
            # (semantic_write_set's Transfer arm, verify_credit_source's asset and amount): a transfer to this
            # register's device (the step's cells 6-7), of the credit's token (the statement's policy commit) and of
            # its amount (the statement's, opened above: the balance's delta and the payer's terms' amount in
            # es_credit). The
            # embedded parent is the evidence's own, as the successor leaf reads it: no check outside the acceptance
            # bundle reads it, so it is hinted here and not compared with anything.
            bp = StackBuf(2)
            hint_witness(bp, "ef_credit_parent")
            fcs[1] = FX_KCSUCC0
            fcs[GEN] = FX_KCSUCC1
            fcs[GEN ** 2] = ov[GEN ** 4]
            fcs[GEN ** 3] = ov[GEN ** 5]
            fcs[GEN ** 4] = ov[1]
            fcs[GEN ** 5] = ov[GEN]
            fcs[GEN ** 6] = step[GEN ** 16]
            fcs[GEN ** 7] = step[GEN ** 17]
            fcs[GEN ** 8] = bp[0]
            fcs[GEN ** 9] = bp[1]
            for k in unroll(0, 4):
                fcs[GEN ** (10 + k)] = ky[k]
            fcs[GEN ** 14] = ov[GEN ** 2]
            fcs[GEN ** 15] = ov[GEN ** 3]
            fcs[GEN ** 16] = step[GEN ** 6]
            fcs[GEN ** 17] = step[GEN ** 7]
            fcs[GEN ** 18] = ov[GEN ** 10]
            fcs[GEN ** 19] = ov[GEN ** 11]
            fcs[GEN ** 20] = amt
            for k in unroll(21, 24):
                fcs[GEN ** k] = 0
            fc = ef_chunk(fcs, 0, GEN ** 6, 32, 10)
            # F_succ, then F_src.
            b0, b1 = fx_append(FX_L0_0, FX_L0_1, fc[0], fc[1])
            b0, b1 = fx_append(b0, b1, fsr_[0], fsr_[1])
            oh[1] = b0
            oh[GEN] = b1
        else:
            if cre == 1:
                # A creation's statement (econ_create_program::create_statement): the common fields, the token and
                # the supply (opened from the hints, bound by the hash).
                for k in unroll(0, 33):
                    fm[GEN ** k] = EF_TAG_CREATE[k]
                fo_put32(fm, 33, step[GEN ** 4], step[GEN ** 5])
                fo_put32(fm, 65, step[GEN ** 6], step[GEN ** 7])
                ef_copy(fm, 97, cm, 71, 8)
                fo_put32(fm, 105, step[GEN ** 8], step[GEN ** 9])
                fo_put32(fm, 137, step[GEN ** 10], step[GEN ** 11])
                fo_put32(fm, 169, step[GEN ** 22], step[GEN ** 23])
                fo_put32(fm, 201, step[GEN ** 16], step[GEN ** 17])
                fo_put32(fm, 233, ov[GEN ** 10], ov[GEN ** 11])
                fo_put32(fm, 265, ov[1], ov[GEN])
                fo_put32(fm, 297, ov[GEN ** 2], ov[GEN ** 3])
                fo_put32(fm, 329, ov[GEN ** 4], ov[GEN ** 5])
                fo_put32(fm, 361, step[GEN ** 24], step[GEN ** 25])
                fo_put32(fm, 393, ov[GEN ** 6], ov[GEN ** 7])
                fo_put32(fm, 425, step[GEN ** 18], step[GEN ** 19])
                sup = hint_witness("ef_amount")
                fo_put_bytes(fm, 457, sup, 8)
                cr0, cr1 = fo_hash(fm, 465)
                assert cr0 == step[GEN ** 32]
                assert cr1 == step[GEN ** 33]
                # F_succ of a creation (facts::create_successor): the evidence at the successor address carries C and
                # the step's operation digest, a creation of this token with this supply paying the protocol's fee.
                fub[1] = FX_KCREATE0
                fub[GEN] = FX_KCREATE1
                fub[GEN ** 2] = ov[GEN ** 4]
                fub[GEN ** 3] = ov[GEN ** 5]
                fub[GEN ** 4] = ov[1]
                fub[GEN ** 5] = ov[GEN]
                fub[GEN ** 6] = step[GEN ** 16]
                fub[GEN ** 7] = step[GEN ** 17]
                for k in unroll(0, 4):
                    fub[GEN ** (8 + k)] = ky[k]
                fub[GEN ** 12] = ov[GEN ** 2]
                fub[GEN ** 13] = ov[GEN ** 3]
                fub[GEN ** 14] = ov[GEN ** 10]
                fub[GEN ** 15] = ov[GEN ** 11]
                fub[GEN ** 16] = sup
                for k in unroll(17, 20):
                    fub[GEN ** k] = 0
                fcr = ef_chunk(fub, 0, GEN ** 5, 32, 10)
                # No policy fact: the token policy is not parsed in the proof. Core checks the policy the creation
                # anchors natively when the creation is current.
                b0, b1 = fx_append(FX_L0_0, FX_L0_1, fcr[0], fcr[1])
                oh[1] = b0
                oh[GEN] = b1
            else:
                if sofi == 1:
                    # A SoFi step's statement (econ_sofi_program::sofi_statement): the common fields and the values
                    # digest X (econ.rs, sofi_step_values; ov cells 10-11, bound by the hash).
                    for k in unroll(0, 31):
                        fm[GEN ** k] = EF_TAG_SOFI[k]
                    fo_put32(fm, 31, step[GEN ** 4], step[GEN ** 5])
                    fo_put32(fm, 63, step[GEN ** 6], step[GEN ** 7])
                    ef_copy(fm, 95, cm, 71, 8)
                    fo_put32(fm, 103, step[GEN ** 8], step[GEN ** 9])
                    fo_put32(fm, 135, step[GEN ** 10], step[GEN ** 11])
                    fo_put32(fm, 167, step[GEN ** 22], step[GEN ** 23])
                    fo_put32(fm, 199, step[GEN ** 16], step[GEN ** 17])
                    fo_put32(fm, 231, ov[GEN ** 10], ov[GEN ** 11])
                    fo_put32(fm, 263, ov[1], ov[GEN])
                    fo_put32(fm, 295, ov[GEN ** 2], ov[GEN ** 3])
                    fo_put32(fm, 327, ov[GEN ** 4], ov[GEN ** 5])
                    fo_put32(fm, 359, step[GEN ** 24], step[GEN ** 25])
                    fo_put32(fm, 391, ov[GEN ** 6], ov[GEN ** 7])
                    fo_put32(fm, 423, step[GEN ** 18], step[GEN ** 19])
                    so0, so1 = fo_hash(fm, 455)
                    assert so0 == step[GEN ** 32]
                    assert so1 == step[GEN ** 33]
                    # F_ss (facts::sofi_successor): the evidence at the successor address carries C and the step's
                    # operation digest, and that operation's head states the X the statement names (the read computes
                    # it from the head's bytes, the step from the values it checks), its funding policies and an
                    # escrow's terms as the operation needs them.
                    fub[1] = FX_KSOFI0
                    fub[GEN] = FX_KSOFI1
                    fub[GEN ** 2] = ov[GEN ** 4]
                    fub[GEN ** 3] = ov[GEN ** 5]
                    fub[GEN ** 4] = ov[1]
                    fub[GEN ** 5] = ov[GEN]
                    fub[GEN ** 6] = step[GEN ** 16]
                    fub[GEN ** 7] = step[GEN ** 17]
                    for k in unroll(0, 4):
                        fub[GEN ** (8 + k)] = ky[k]
                    fub[GEN ** 12] = ov[GEN ** 2]
                    fub[GEN ** 13] = ov[GEN ** 3]
                    fub[GEN ** 14] = ov[GEN ** 10]
                    fub[GEN ** 15] = ov[GEN ** 11]
                    fsf = ef_chunk(fub, 0, GEN ** 4, 64, 10)
                    b0, b1 = fx_append(FX_L0_0, FX_L0_1, fsf[0], fsf[1])
                    oh[1] = b0
                    oh[GEN] = b1
                else:
                    for k in unroll(0, 32):
                        om[GEN ** k] = EF_TAG_DEBIT[k]
                    fo_put32(om, 32, step[GEN ** 4], step[GEN ** 5])
                    fo_put32(om, 64, step[GEN ** 6], step[GEN ** 7])
                    ef_copy(om, 96, cm, 71, 8)
                    fo_put32(om, 104, step[GEN ** 8], step[GEN ** 9])
                    fo_put32(om, 136, step[GEN ** 10], step[GEN ** 11])
                    fo_put32(om, 168, step[GEN ** 22], step[GEN ** 23])
                    fo_put32(om, 200, step[GEN ** 16], step[GEN ** 17])
                    fo_put32(om, 232, ov[GEN ** 10], ov[GEN ** 11])
                    fo_put32(om, 264, ov[1], ov[GEN])
                    fo_put32(om, 296, ov[GEN ** 2], ov[GEN ** 3])
                    fo_put32(om, 328, ov[GEN ** 4], ov[GEN ** 5])
                    fo_put32(om, 360, step[GEN ** 24], step[GEN ** 25])
                    fo_put32(om, 392, ov[GEN ** 6], ov[GEN ** 7])
                    fo_put32(om, 424, step[GEN ** 18], step[GEN ** 19])
                    fo_put32(om, 456, ov[GEN ** 12], ov[GEN ** 13])
                    fo_put32(om, 488, ov[GEN ** 14], ov[GEN ** 15])
                    amt = hint_witness("ef_amount")
                    fo_put_bytes(om, 520, amt, 8)
                    # The statement's last byte: the debit's kind (es_debit): 0 a transfer, 1 one declaring OnlineChecked,
                    # 2 a burn.
                    okd = hint_witness("ef_opkind")
                    assert okd * (okd + 1) * (okd + 2) == 0
                    om[GEN ** 528] = okd
                    st0, st1 = fo_hash(om, 529)
                    assert st0 == step[GEN ** 32]
                    assert st1 == step[GEN ** 33]
                    # F_succ (facts::successor, v2): the evidence at the successor address carries C and the step's
                    # operation digest, and that operation is the debit the statement holds: to its device and genesis, of
                    # its token, of its amount, of its kind.
                    fub[1] = FX_KSUCC0
                    fub[GEN] = FX_KSUCC1
                    fub[GEN ** 2] = ov[GEN ** 4]
                    fub[GEN ** 3] = ov[GEN ** 5]
                    fub[GEN ** 4] = ov[1]
                    fub[GEN ** 5] = ov[GEN]
                    fub[GEN ** 6] = step[GEN ** 16]
                    fub[GEN ** 7] = step[GEN ** 17]
                    for k in unroll(0, 4):
                        fub[GEN ** (8 + k)] = ky[k]
                    fub[GEN ** 12] = ov[GEN ** 2]
                    fub[GEN ** 13] = ov[GEN ** 3]
                    fub[GEN ** 14] = ov[GEN ** 12]
                    fub[GEN ** 15] = ov[GEN ** 13]
                    fub[GEN ** 16] = ov[GEN ** 14]
                    fub[GEN ** 17] = ov[GEN ** 15]
                    fub[GEN ** 18] = ov[GEN ** 10]
                    fub[GEN ** 19] = ov[GEN ** 11]
                    fub[GEN ** 20] = amt
                    fub[GEN ** 21] = okd
                    for k in unroll(22, 24):
                        fub[GEN ** k] = 0
                    f5 = ef_chunk(fub, 0, GEN ** 6, 32, 10)
                    # A debit's own fact: F_succ.
                    b0, b1 = fx_append(FX_L0_0, FX_L0_1, f5[0], f5[1])
                    oh[1] = b0
                    oh[GEN] = b1
    ow0 = oh[1]
    ow1 = oh[GEN]

    # ---- the carry: the step's statement, its own digest as the proof, the claim it is registered as. It names no
    # storage evidence: which claim DSM accepted is read by the endpoint, not proven here. Cells 20-21 hold the step's
    # terms, the owed statement this merge opened above (a debit's token, recipient, amount and kind among them), so
    # that a payee's credit opens them from the payer's carry and never re-hashes the payer's operation.
    carry[1] = 3
    for i in unroll(1, 20):
        carry[GEN ** i] = step[GEN ** i]
    carry[GEN ** 20] = step[GEN ** 32]
    carry[GEN ** 21] = step[GEN ** 33]
    for i in unroll(22, 24):
        carry[GEN ** i] = step[GEN ** i]
    carry[GEN ** 24] = fa[0]
    carry[GEN ** 25] = fa[1]
    carry[GEN ** 26] = step[GEN ** 26]
    carry[GEN ** 27] = step[GEN ** 27]
    carry[GEN ** 28] = sd0
    carry[GEN ** 29] = sd1
    carry[GEN ** 30] = cid[0]
    carry[GEN ** 31] = cid[1]
    carry[GEN ** 32] = 0
    carry[GEN ** 33] = 0
    # ---- the history: this position's leaf (the register, the position, the claim, the root after) written into
    # the empty leaf q of the step's history root before, by the same siblings (`guests/history.py`).
    he = HeapBuf(11)
    for i in unroll(0, 6):
        he[GEN ** i] = step[GEN ** (2 + i)]
    he[GEN ** 6] = step[GEN ** 1]
    he[GEN ** 7] = cid[0]
    he[GEN ** 8] = cid[1]
    he[GEN ** 9] = step[GEN ** 10]
    he[GEN ** 10] = step[GEN ** 11]
    h0, h1 = hx_fixed(he, step[GEN ** 34], step[GEN ** 35])
    carry[GEN ** 34] = h0
    carry[GEN ** 35] = h1
    # ---- cells 36-37: unused (zero) since the carry no longer holds EK keys.
    carry[GEN ** 36] = 0
    carry[GEN ** 37] = 0
    return ow0, ow1


# ======================================================================== facts

def fx_append(l0, l1, f0, f1):
    # A list's digest after appending the fact (f0, f1): BLAKE3 of the 64 bytes L || f.
    iv = [B3_IV0, B3_IV1]
    a = [l0, l1]
    b = [f0, f1]
    o = StackBuf(2)
    blake3(a, b, iv, FX_MD_64, o)
    return o[0], o[1]


def fx_srcbuf(n: Const):
    # A message's source of n whole cells read in place by the hashes that hold its bytes: four zero cells, the
    # n cells, four zero cells. Returned: the buffer; the source's cell j is its cell 4 + j. Whoever fills the n
    # cells (a hint, a signature's check) writes each once.
    b = HeapBuf(GEN ** (n + 8))
    for i in unroll(0, 4):
        b[GEN ** i] = 0
        b[GEN ** (n + 4 + i)] = 0
    return b


def fx_edge(pc, po: Const, ch, c: Const, ln: Const, s1, a1: Const, n1: Const, s2, a2: Const, n2: Const):
    # The chaining value of chunk c of a message of ln bytes (more than one chunk) that is not wholly in one
    # source: each block is the message's own cells pc (zero under a source, and past the message's end) XOR, where
    # a source's bytes lie in the block, the instruction's shifted read of that source's cells (zero around it,
    # fx_srcbuf). A block reads one source: the first of the two that lies in it. fx_hash1's and fx_hash2's sources
    # are more than 64 bytes apart, so no block of theirs holds two; fx_hash3 says what a block holding two is. The
    # chunk has min(16, the blocks left) blocks; the message's last block has the bytes left and ends its chunk.
    # pc holds only the cells of such chunks: the message's cell e is its cell e - po.
    cv = StackBuf(34)
    cv[0] = B3_IV0
    cv[1] = B3_IV1
    for k in unroll(0, (((ln - 1024 * c + 63) // 64) * (1 - ((((ln - 1024 * c + 63) // 64) + 1099511627776 - 17) // 1099511627776)) + 16 * ((((ln - 1024 * c + 63) // 64) + 1099511627776 - 17) // 1099511627776))):
        mc = StackBuf(4)
        for i in unroll(0, 4):
            mc[i] = pc[GEN ** (64 * c + 4 * k + i - po)]
        if const(((64 * (16 * c + k) + 63 + 1099511627776 - a1) // 1099511627776) * (1 - (64 * (16 * c + k) + 1099511627776 - a1 - 16 * n1) // 1099511627776) == 1):
            wc = StackBuf(6)
            for i in unroll(0, 5):
                wc[i] = s1[GEN ** (4 * (16 * c + k) + 4 - (a1 + 15) // 16 + i)]
            wc[5] = 0
            blake3(mc[0:2], mc[2:4], cv[2 * k : 2 * k + 2], const(((64 * (1 - ((64 * (16 * c + k) + 64) // ln)) + ((64 * (16 * c + k) + 64) // ln) * (ln - 64 * (16 * c + k))) + BS_SHSEL[(16 - a1 % 16) % 16] + ((1 - (k + 15) // 16) + 2 * ((k + 1) // 16) + 2 * ((64 * (16 * c + k) + 64) // ln) * (1 - ((k + 1) // 16))) * TWO_32) * Y_TOWER + c), cv[2 * k + 2 : 2 * k + 4], x=wc[2:4], y=wc[4:6], w=wc[0:2])
        elif const(((64 * (16 * c + k) + 63 + 1099511627776 - a2) // 1099511627776) * (1 - (64 * (16 * c + k) + 1099511627776 - a2 - 16 * n2) // 1099511627776) == 1):
            wd = StackBuf(6)
            for i in unroll(0, 5):
                wd[i] = s2[GEN ** (4 * (16 * c + k) + 4 - (a2 + 15) // 16 + i)]
            wd[5] = 0
            blake3(mc[0:2], mc[2:4], cv[2 * k : 2 * k + 2], const(((64 * (1 - ((64 * (16 * c + k) + 64) // ln)) + ((64 * (16 * c + k) + 64) // ln) * (ln - 64 * (16 * c + k))) + BS_SHSEL[(16 - a2 % 16) % 16] + ((1 - (k + 15) // 16) + 2 * ((k + 1) // 16) + 2 * ((64 * (16 * c + k) + 64) // ln) * (1 - ((k + 1) // 16))) * TWO_32) * Y_TOWER + c), cv[2 * k + 2 : 2 * k + 4], x=wd[2:4], y=wd[4:6], w=wd[0:2])
        else:
            blake3(mc[0:2], mc[2:4], cv[2 * k : 2 * k + 2], const(((64 * (1 - ((64 * (16 * c + k) + 64) // ln)) + ((64 * (16 * c + k) + 64) // ln) * (ln - 64 * (16 * c + k))) + ((1 - (k + 15) // 16) + 2 * ((k + 1) // 16) + 2 * ((64 * (16 * c + k) + 64) // ln) * (1 - ((k + 1) // 16))) * TWO_32) * Y_TOWER + c), cv[2 * k + 2 : 2 * k + 4])
    ch[GEN ** (2 * c)] = cv[2 * (((ln - 1024 * c + 63) // 64) * (1 - ((((ln - 1024 * c + 63) // 64) + 1099511627776 - 17) // 1099511627776)) + 16 * ((((ln - 1024 * c + 63) // 64) + 1099511627776 - 17) // 1099511627776))]
    ch[GEN ** (2 * c + 1)] = cv[2 * (((ln - 1024 * c + 63) // 64) * (1 - ((((ln - 1024 * c + 63) // 64) + 1099511627776 - 17) // 1099511627776)) + 16 * ((((ln - 1024 * c + 63) // 64) + 1099511627776 - 17) // 1099511627776)) + 1]
    return


def fx_value(m, at: Const, n: Const):
    # The value of the n <= 16 bytes at `at` of m, as they begin a cell.
    lo = 0
    hi = 0
    for k in unroll(0, n):
        if const(k // 8 == 0):
            lo = lo + m[GEN ** (at + k)] * GEN ** (8 * k)
        else:
            hi = hi + m[GEN ** (at + k)] * GEN ** (8 * (k - 8))
    return lo + Y_TOWER * hi


def fx_source_fact(car, so):
    # A credit's source fact: of a carry child owing nothing (discharged), whose cells name the payer's network (2-3),
    # genesis (4-5), device (6-7), position (cell 1) and terms (20-21: its step's statement, a debit's, which names
    # that genesis, device and position itself).
    assert car[GEN ** 0] == 3
    assert car[GEN ** 32] == 0
    assert car[GEN ** 33] == 0
    so[1] = FX_KSRC0
    so[GEN] = FX_KSRC1
    for i in unroll(2, 8):
        so[GEN ** i] = car[GEN ** i]
    so[GEN ** 8] = car[GEN ** 1]
    so[GEN ** 9] = 0
    so[GEN ** 10] = car[GEN ** 20]
    so[GEN ** 11] = car[GEN ** 21]
    fq = ef_chunk(so, 0, GEN ** 3, 64, 10)
    return fq


def fx_reserve_fact(rc, rq):
    # Research build: F_res of a reserve-lineage carry child owing nothing (mark 8): its step's address (cells 8-9),
    # its generation (cell 1, a value), its set (2-3), the recipient's genesis and device (12-15), the position (cell
    # 18, a value; 19 is zero), the operation digest (16-17), the claimant's key (20-23).
    assert rc[GEN ** 0] == 8
    assert rc[GEN ** 32] == 0
    assert rc[GEN ** 33] == 0
    rq[1] = FX_KRES0
    rq[GEN] = FX_KRES1
    rq[GEN ** 2] = rc[GEN ** 8]
    rq[GEN ** 3] = rc[GEN ** 9]
    rq[GEN ** 4] = rc[GEN ** 1]
    rq[GEN ** 5] = 0
    rq[GEN ** 6] = rc[GEN ** 2]
    rq[GEN ** 7] = rc[GEN ** 3]
    for i in unroll(0, 4):
        rq[GEN ** (8 + i)] = rc[GEN ** (12 + i)]
    rq[GEN ** 12] = rc[GEN ** 18]
    rq[GEN ** 13] = rc[GEN ** 19]
    rq[GEN ** 14] = rc[GEN ** 16]
    rq[GEN ** 15] = rc[GEN ** 17]
    for i in unroll(0, 4):
        rq[GEN ** (16 + i)] = rc[GEN ** (20 + i)]
    fq = ef_chunk(rq, 0, GEN ** 5, 64, 10)
    return fq


def rs_be8(v, m, at: Const):
    # Research build: the value v below 2^64 (a cell of its integer bits): its eight bytes, big-endian, as patterns
    # at byte `at` of m, each in the exponent and below 256, rebuilding v. Returned: g^v.
    d = StackBuf(8)
    hint_windows_exponent(d, v, 0, 8, 8, 0)
    lo = 0
    for k in unroll(0, 8):
        dk = d[k]
        assert log(dk) < 256
        pk = TAB[dk]
        m[GEN ** (at + 7 - k)] = pk
        lo = lo + pk * GEN ** (8 * k)
    assert lo == v
    e = d[7]
    for k in unroll(1, 8):
        e = ef_pow2k(e, 8) * d[7 - k]
    return e


def rs_pow10000(x):
    # x^10000, 10000 = 2^13 + 2^10 + 2^9 + 2^8 + 2^4.
    a = ef_pow2k(x, 4)
    b = ef_pow2k(a, 4)
    c = b * b
    d = c * c
    f = ef_pow2k(d, 3)
    return a * b * c * d * f


def rs_bound(n, xm):
    # Research build: n is a generation the reserve has, and the supply remaining after it. n + t = 800,000,000 with
    # t below 2^64 (so n is at most 800,000,000); r + 10,000 n = S with r below 2^64 (so r is the supply remaining
    # after n, and it covers the payout of every generation up to n). Their bytes, big-endian, at bytes 100 (n) and
    # 92 (r) of the reserve state's message xm. Returned: g^n.
    tb = HeapBuf(8)
    en = rs_be8(n, xm, 100)
    t = hint_witness("rs_t")
    et = rs_be8(t, tb, 0)
    assert en * et == RS_G_LAST
    r = hint_witness("rs_r")
    er = rs_be8(r, xm, 92)
    assert er * rs_pow10000(en) == RS_G_SUPPLY
    return en


def rs_step(cv, ncg, cpi, own, stride: Const, off: Const):
    # Research build: the reserve step RS_n (crates/vault_step/src/reserve.rs, reserve_step), one proof. Release n,
    # read whole in this trace (rr_segment: the release read as Core reads it, the faucet claimant's two signatures,
    # its entry's and its release's, verified where their bytes are, the one place they are checked), its fact F_rel'
    # the one the values below give, extends the reserve-lineage carry RC_{n-1} (a child of mark 8 owing nothing) or,
    # at n = 1, R_0 of the reserve under the release's set. As Core's release_constructible checks
    # it against the parent: n = g + 1 (n = 1 from R_0), n at most 800,000,000 (the remaining supply covers the
    # payout), the release's parent root X_{n-1}, its set the parent's. It states RC_n's cells: mark 8, n, the set,
    # X_n (the state of remaining supply S - 10,000 n, generation n, predecessor the release's address), d_n, the
    # release's address, step_{n-1}, the recipient, operation digest, position and key, the entry's authority fact,
    # the parent's statement digest, the history with leaf n written, owing nothing: the entry's authority fact is
    # stated, not proven (no authority evidence is read; Core checks the release's entry natively).
    rl = HeapBuf(26)
    au = HeapBuf(12)
    fr = HeapBuf(28)
    fa = HeapBuf(28)
    xm = HeapBuf(172)
    dm = HeapBuf(174)
    zm = HeapBuf(172)
    gm = HeapBuf(131)
    tb = HeapBuf(8)
    pv = HeapBuf(8)
    e = HeapBuf(11)
    # The release fact's values: the address, the parent root, n, q, the recipient's genesis and device, the
    # operation digest, the set, the key, the entry's evidence address and authority position, the signing digests.
    hint_witness(rl[0:26], "rs_rel")
    fr[1] = FX_KREL0
    fr[GEN] = FX_KREL1
    for i in unroll(0, 26):
        fr[GEN ** (2 + i)] = rl[GEN ** i]
    fq = ef_chunk(fr, 0, GEN ** 7, 64, 10)
    rf, rz, ri0, ri1, ro0, ro1 = rr_segment()
    assert rf == 1
    assert rz == 1
    assert ro0 == fq[0]
    assert ro1 == fq[1]
    en = rs_bound(rl[GEN ** 4], xm)
    # X_n's message: the tag, the reserve id, the policy commit; r, n; the set; the release's address.
    for i in unroll(0, 92):
        xm[GEN ** i] = RS_XHEAD[i]
    fo_put32(xm, 108, rl[GEN ** 12], rl[GEN ** 13])
    fo_put32(xm, 140, rl[GEN ** 0], rl[GEN ** 1])
    first = hint_witness("rs_first")
    assert first * first == first
    if first == 1:
        # From R_0 under the release's set: n = 1; X_0, d_0, the genesis step and the empty history.
        assert en == GEN
        for i in unroll(0, 108):
            zm[GEN ** i] = RS_X0HEAD[i]
        ef_copy(zm, 108, xm, 108, 32)
        for i in unroll(0, 32):
            zm[GEN ** (140 + i)] = RS_GSTEP[i]
        z0, z1 = fo_hash(zm, 172)
        pv[1] = z0
        pv[GEN] = z1
        for i in unroll(0, 67):
            gm[GEN ** i] = RS_D0HEAD[i]
        fo_put32(gm, 67, z0, z1)
        for i in unroll(0, 32):
            gm[GEN ** (99 + i)] = RS_POLICY[i]
        g0, g1 = fo_hash(gm, 131)
        pv[GEN ** 2] = g0
        pv[GEN ** 3] = g1
        pv[GEN ** 4] = RS_GSTEP0
        pv[GEN ** 5] = RS_GSTEP1
        pv[GEN ** 6] = HX_EMPTY[2 * HX_DEPTH]
        pv[GEN ** 7] = HX_EMPTY[2 * HX_DEPTH + 1]
        own[GEN ** 26] = 0
        own[GEN ** 27] = 0
    else:
        # From RC_{n-1}: a reserve-lineage carry owing nothing, of the release's set, at generation n - 1.
        xc = hint_witness("rs_carry")
        assert log(xc) < log(ncg)
        car = cv * xc ** stride * GEN ** off
        assert car[GEN ** 0] == 8
        assert car[GEN ** 32] == 0
        assert car[GEN ** 33] == 0
        assert car[GEN ** 2] == rl[GEN ** 12]
        assert car[GEN ** 3] == rl[GEN ** 13]
        ep = rs_be8(car[GEN ** 1], tb, 0)
        assert en == ep * GEN
        pv[1] = car[GEN ** 4]
        pv[GEN] = car[GEN ** 5]
        pv[GEN ** 2] = car[GEN ** 6]
        pv[GEN ** 3] = car[GEN ** 7]
        pv[GEN ** 4] = car[GEN ** 8]
        pv[GEN ** 5] = car[GEN ** 9]
        pv[GEN ** 6] = car[GEN ** 34]
        pv[GEN ** 7] = car[GEN ** 35]
        rpi = xc * xc
        own[GEN ** 26] = cpi[rpi]
        own[GEN ** 27] = cpi[rpi * GEN]
    # The release succeeds X_{n-1}.
    assert rl[GEN ** 2] == pv[1]
    assert rl[GEN ** 3] == pv[GEN]
    x0, x1 = fo_hash(xm, 172)
    # d_n's message: the tag, the class, schema and kind, the reserve id; n; d_{n-1}; X_n; the release's address.
    for i in unroll(0, 70):
        dm[GEN ** i] = RS_DHEAD[i]
    ef_copy(dm, 70, xm, 100, 8)
    fo_put32(dm, 78, pv[GEN ** 2], pv[GEN ** 3])
    fo_put32(dm, 110, x0, x1)
    ef_copy(dm, 142, xm, 140, 32)
    d0, d1 = fo_hash(dm, 174)
    # The entry's authority fact, stated: its evidence's address, the recipient, its authority position, the network,
    # the key (all the release fact's), and the authority values hinted.
    hint_witness(au[0:12], "rs_au")
    fa[1] = FX_KAUTH0
    fa[GEN] = FX_KAUTH1
    fa[GEN ** 2] = rl[GEN ** 18]
    fa[GEN ** 3] = rl[GEN ** 19]
    for i in unroll(0, 4):
        fa[GEN ** (4 + i)] = rl[GEN ** (6 + i)]
    fa[GEN ** 8] = rl[GEN ** 20]
    fa[GEN ** 9] = rl[GEN ** 21]
    fa[GEN ** 10] = FX_NET0
    fa[GEN ** 11] = FX_NET1
    for i in unroll(0, 4):
        fa[GEN ** (12 + i)] = rl[GEN ** (14 + i)]
    for i in unroll(0, 12):
        fa[GEN ** (16 + i)] = au[GEN ** i]
    ff = ef_chunk(fa, 0, GEN ** 7, 64, 10)
    # Leaf n of the history: the set, X_n, the release's address, n, d_n, the reserve id.
    e[1] = rl[GEN ** 12]
    e[GEN] = rl[GEN ** 13]
    e[GEN ** 2] = x0
    e[GEN ** 3] = x1
    e[GEN ** 4] = rl[GEN ** 0]
    e[GEN ** 5] = rl[GEN ** 1]
    e[GEN ** 6] = rl[GEN ** 4]
    e[GEN ** 7] = d0
    e[GEN ** 8] = d1
    e[GEN ** 9] = RS_RID0
    e[GEN ** 10] = RS_RID1
    h0, h1 = hx_fixed(e, pv[GEN ** 6], pv[GEN ** 7])
    own[GEN ** 0] = 8
    own[GEN ** 1] = rl[GEN ** 4]
    own[GEN ** 2] = rl[GEN ** 12]
    own[GEN ** 3] = rl[GEN ** 13]
    own[GEN ** 4] = x0
    own[GEN ** 5] = x1
    own[GEN ** 6] = d0
    own[GEN ** 7] = d1
    own[GEN ** 8] = rl[GEN ** 0]
    own[GEN ** 9] = rl[GEN ** 1]
    own[GEN ** 10] = pv[GEN ** 4]
    own[GEN ** 11] = pv[GEN ** 5]
    for i in unroll(0, 6):
        own[GEN ** (12 + i)] = rl[GEN ** (6 + i)]
    own[GEN ** 18] = rl[GEN ** 5]
    own[GEN ** 19] = 0
    for i in unroll(0, 4):
        own[GEN ** (20 + i)] = rl[GEN ** (14 + i)]
    own[GEN ** 24] = ff[0]
    own[GEN ** 25] = ff[1]
    for i in unroll(28, 32):
        own[GEN ** i] = 0
    own[GEN ** 32] = 0
    own[GEN ** 33] = 0
    own[GEN ** 34] = h0
    own[GEN ** 35] = h1
    own[GEN ** 36] = 0
    own[GEN ** 37] = 0
    return


def main():
    # The carry alone, its step's statement and digest given: published, BLAKE3 of the carry's 38 cells.
    tabs = StackBuf(TAB_CELLS)
    assert addr(tabs) == TAB
    sx_tab_fill0(tabs)
    sx_tab_fill123(tabs)
    step = HeapBuf(38)
    carry = HeapBuf(40)
    hint_witness(step[0:38], "ef_step")
    sd = StackBuf(2)
    hint_witness(sd, "ef_step_digest")
    act = hint_witness("ef_act")
    assert act * act == act
    ow0, ow1 = ef_carry_of(step, sd[0], sd[1], carry, act)
    carry[GEN ** 38] = 0
    carry[GEN ** 39] = 0
    o = ef_chunk(carry, 0, GEN ** 10, 32, 10)
    pub = GEN ** 0
    pub[1] = o[0]
    pub[GEN] = o[1]
    return

