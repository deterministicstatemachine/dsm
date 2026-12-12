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
# Layout. The claim is 50,137 bytes: 3 header bytes, a 274-byte body, 4 header bytes, a 49,856-byte signature.
#   claim id  I = tag(26) || claim                       50,163 bytes, 49 chunks
#   a copy    E = tag(26) || head(80) || claim || tail    the head ends the value's length, so the claim sits at the same
#                                                         16-byte phase in I and E: E cell k+5 is I cell k from cell 2
# The claim's first 294 bytes are hinted byte by byte (the fields are read there); the next 49,840 as whole cells,
# which only the hashes read; its last 3 bytes byte by byte, where they share a cell with the padding or the tail.
# Every copy's first 49 chunks are the same bytes, hashed once.

EF_TAG_ENTRY = EF_TAG_ENTRY_PLACEHOLDER
EF_TAG_ROOT_KEY = EF_TAG_ROOT_KEY_PLACEHOLDER
EF_TAG_DEVID = EF_TAG_DEVID_PLACEHOLDER
EF_TAG_SIGN = EF_TAG_SIGN_PLACEHOLDER
# The step's owed statement's tag (31 bytes and its zero byte), the facts' kind keys and the network's name hash,
# two cells each: the program is built for one network.
EF_TAG_DEBIT = EF_TAG_DEBIT_PLACEHOLDER
EF_TAG_FAUCET = EF_TAG_FAUCET_PLACEHOLDER
# Research build: a credit's statement's tag (32 bytes and its zero byte), a credit's successor fact's and the source
# fact's kind keys.
EF_TAG_CREDIT = EF_TAG_CREDIT_PLACEHOLDER
FX_KCSUCC0 = FX_KCSUCC0_PLACEHOLDER
FX_KCSUCC1 = FX_KCSUCC1_PLACEHOLDER
FX_KSRC0 = FX_KSRC0_PLACEHOLDER
FX_KSRC1 = FX_KSRC1_PLACEHOLDER
FX_KSUCC0 = FX_KSUCC0_PLACEHOLDER
FX_KSUCC1 = FX_KSUCC1_PLACEHOLDER
# Facts (crates/vault_step/src/facts.rs): the empty list's digest and the SPX fact's key, two cells each; a 64-byte
# message hashed alone (CHUNK_START | CHUNK_END | ROOT); a facts node's own signatures and facts children, and the
# most facts a child's list replays.
FX_L0_0 = FX_L0_0_PLACEHOLDER
FX_L0_1 = FX_L0_1_PLACEHOLDER
FX_KSPX0 = FX_KSPX0_PLACEHOLDER
FX_KSPX1 = FX_KSPX1_PLACEHOLDER
FX_MD_64 = (64 + 11 * TWO_32) * Y_TOWER
FX_SPX = 2
# Where each signature a program hashes sits in the message it holds (econ_final_program::*_SIG_AT pins them against
# Core's vectors): the authority evidence's delegation and transition, the successor evidence's device signature (a
# transfer's, a faucet claim's), the release's own and its entry's, and the claim's in the merge's copy of it (its
# last 3 bytes in the merge's tail cell).
AU_SIG1_AT = AU_SIG1_AT_PLACEHOLDER
AU_SIG2_AT = AU_SIG2_AT_PLACEHOLDER
SU_S2_AT = SU_S2_AT_PLACEHOLDER
SF_S2_AT = SF_S2_AT_PLACEHOLDER
RL_SIG_AT = RL_SIG_AT_PLACEHOLDER
RL_ESIG_AT = RL_ESIG_AT_PLACEHOLDER
EF_S1_AT = EF_S1_AT_PLACEHOLDER
# A whole message a signature fact may name: the operation a transfer request signs (bundle_stream::OPERATION_BYTES),
# its cells, the blocks of BLAKE3 over it and its last block's length, and the SPX256f H_msg input's.
FX_MCELLS = FX_MCELLS_PLACEHOLDER
FX_MBLK = FX_MBLK_PLACEHOLDER
FX_MLAST = FX_MLAST_PLACEHOLDER
FX_XCELLS = FX_XCELLS_PLACEHOLDER
FX_XNBLK = FX_XNBLK_PLACEHOLDER
FX_XLAST = FX_XLAST_PLACEHOLDER
FX_KMSG0 = FX_KMSG0_PLACEHOLDER
FX_KMSG1 = FX_KMSG1_PLACEHOLDER
FX_KIDS = 2
FX_MAX = 8
# The authority evidence (Core's verify_authority_evidence: one delegation, one transition, the device alone in its
# tree, the program's network), its message being its tag, the zero byte and its 100,294 bytes. Its structure is in
# three regions, from message bytes 0, 50,208 and 100,208 (368, 160 and 128 bytes); the two signatures between them
# only the address hashes. AU_*_AT and AU_*_IS: where a region's bytes are Core's constants, and those constants.
AU_A_AT = AU_A_AT_PLACEHOLDER
AU_A_IS = AU_A_IS_PLACEHOLDER
AU_B_AT = AU_B_AT_PLACEHOLDER
AU_B_IS = AU_B_IS_PLACEHOLDER
AU_C_AT = AU_C_AT_PLACEHOLDER
AU_C_IS = AU_C_IS_PLACEHOLDER
AU_TAG_GEN = AU_TAG_GEN_PLACEHOLDER
AU_TAG_DLG = AU_TAG_DLG_PLACEHOLDER
AU_TAG_DLGS = AU_TAG_DLGS_PLACEHOLDER
AU_TAG_TRN = AU_TAG_TRN_PLACEHOLDER
AU_TAG_TRNS = AU_TAG_TRNS_PLACEHOLDER
AU_TAG_DEVID = AU_TAG_DEVID_PLACEHOLDER
AU_TAG_LEAF = AU_TAG_LEAF_PLACEHOLDER
SU_OH_AT = SU_OH_AT_PLACEHOLDER
SU_OH_IS = SU_OH_IS_PLACEHOLDER
SU_OT_AT = SU_OT_AT_PLACEHOLDER
SU_OT_IS = SU_OT_IS_PLACEHOLDER
SU_TH_AT = SU_TH_AT_PLACEHOLDER
SU_TH_IS = SU_TH_IS_PLACEHOLDER
SU_TT_AT = SU_TT_AT_PLACEHOLDER
SU_TT_IS = SU_TT_IS_PLACEHOLDER
SU_AH_AT = SU_AH_AT_PLACEHOLDER
SU_AH_IS = SU_AH_IS_PLACEHOLDER
SU_AT_AT = SU_AT_AT_PLACEHOLDER
SU_AT_IS = SU_AT_IS_PLACEHOLDER
SU_AL_AT = SU_AL_AT_PLACEHOLDER
SU_AL_IS = SU_AL_IS_PLACEHOLDER
SU_TAG_OP = SU_TAG_OP_PLACEHOLDER
SF_H_AT = SF_H_AT_PLACEHOLDER
SF_H_IS = SF_H_IS_PLACEHOLDER
SF_T_AT = SF_T_AT_PLACEHOLDER
SF_T_IS = SF_T_IS_PLACEHOLDER
SF_TAG_TIP = SF_TAG_TIP_PLACEHOLDER
FX_KFSUCC0 = FX_KFSUCC0_PLACEHOLDER
FX_KFSUCC1 = FX_KFSUCC1_PLACEHOLDER
RL_W1_AT = RL_W1_AT_PLACEHOLDER
RL_W1_IS = RL_W1_IS_PLACEHOLDER
RL_W2_AT = RL_W2_AT_PLACEHOLDER
RL_W2_IS = RL_W2_IS_PLACEHOLDER
RL_W3_AT = RL_W3_AT_PLACEHOLDER
RL_W3_IS = RL_W3_IS_PLACEHOLDER
RL_W4_AT = RL_W4_AT_PLACEHOLDER
RL_W4_IS = RL_W4_IS_PLACEHOLDER
RL_TAG_B = RL_TAG_B_PLACEHOLDER
RL_TAG_C = RL_TAG_C_PLACEHOLDER
RL_TAG_D = RL_TAG_D_PLACEHOLDER
RL_TAG_OUT = RL_TAG_OUT_PLACEHOLDER
RL_R0 = RL_R0_PLACEHOLDER
FX_KREL0 = FX_KREL0_PLACEHOLDER
FX_KREL1 = FX_KREL1_PLACEHOLDER
FX_KAUTH0 = FX_KAUTH0_PLACEHOLDER
FX_KAUTH1 = FX_KAUTH1_PLACEHOLDER
FX_NET0 = FX_NET0_PLACEHOLDER
FX_NET1 = FX_NET1_PLACEHOLDER
EF_CLAIM_LEN = 50137
EF_PREFIX = 294
EF_WORDS = 3115
# The claim's fixed bytes: its header, the body's envelope, the algorithm and key length, the signature's header.
EF_FIXED_AT = [0, 1, 2, 3, 4, 5, 6, 175, 176, 177, 178, 179, 180, 277, 278, 279, 280]
EF_FIXED = [10, 146, 2, 0, 27, 0, 2, 0, 2, 0, 0, 0, 64, 18, 192, 133, 3]


# ======================================================================== finality: functions

def ef_bytes(tab, m, at: Const, n: Const):
    # n hinted bytes (stream ef_bytes, in cells of up to 16) as patterns at byte `at` of m.
    for c in unroll(0, (n + 15) // 16):
        v = hint_witness("ef_bytes")
        if const((16 * c + 15) // n == 0):
            fo_put_bytes(tab, m, at + 16 * c, v, 16)
        else:
            fo_put_bytes(tab, m, at + 16 * c, v, n - 16 * c)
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


def ef_subtree(ch, base: Const, k: Const):
    # The BLAKE3 parent over the 2^k chunk values from chunk `base`, not the root.
    lv = StackBuf(128)
    for i in unroll(0, 2 ** (k + 1)):
        lv[i] = ch[GEN ** (2 * base + i)]
    for l in unroll(0, k):
        for i in unroll(0, 2 ** (k - l - 1)):
            o = ef_parent(lv[2 * (2 ** (k + 1) - 2 ** (k - l + 1)) + 4 * i], lv[2 * (2 ** (k + 1) - 2 ** (k - l + 1)) + 4 * i + 1], lv[2 * (2 ** (k + 1) - 2 ** (k - l + 1)) + 4 * i + 2], lv[2 * (2 ** (k + 1) - 2 ** (k - l + 1)) + 4 * i + 3], 0)
            lv[2 * (2 ** (k + 1) - 2 ** (k - l)) + 2 * i] = o[0]
            lv[2 * (2 ** (k + 1) - 2 ** (k - l)) + 2 * i + 1] = o[1]
    t = StackBuf(2)
    t[0] = lv[2 * (2 ** (k + 1) - 2)]
    t[1] = lv[2 * (2 ** (k + 1) - 2) + 1]
    return t


# ======================================================================== finality: main

def ef_carry(tab, step, sd0, sd1, carry):
    cm = HeapBuf(EF_PREFIX)
    dm = HeapBuf(128)
    km = HeapBuf(128)
    ep = HeapBuf(400)
    eb = HeapBuf(3141)
    tl = HeapBuf(16)
    ip = HeapBuf(32)
    ct = HeapBuf(50)
    ich = HeapBuf(98)
    i0 = HeapBuf(64)
    i48 = HeapBuf(64)
    sgm = HeapBuf(320)
    om = HeapBuf(544)
    fab = HeapBuf(32)
    fsb = HeapBuf(48)
    fub = HeapBuf(12)
    fm = HeapBuf(465)
    frb = HeapBuf(28)
    fsr = HeapBuf(24)
    oh = HeapBuf(2)
    ov = HeapBuf(16)
    au = HeapBuf(16)
    s2 = HeapBuf(2)
    rsg = HeapBuf(4)
    s1st = HeapBuf(BS_SW)
    tlc = HeapBuf(2)
    crm = HeapBuf(600)
    crv = HeapBuf(10)
    kpv = HeapBuf(20)
    aav = HeapBuf(20)
    fpa = HeapBuf(32)
    fso = HeapBuf(16)
    fcs = HeapBuf(16)
    # The step it merges: a step, never a carry.
    assert step[GEN ** 0] == 2

    # ---- the claim's first 294 bytes, byte by byte; its fixed bytes; its device id.
    ef_bytes(tab, cm, 0, EF_PREFIX)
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

    # ---- K = H(root-key tag, G || DevID || q), with G, DevID and q the claim's own: the claim's cells below are laid
    # out as a copy's (tag, header naming K, claim), so that the claim's own chunks fall on whole cells.
    for k in unroll(0, len(EF_TAG_ROOT_KEY)):
        km[GEN ** (0 + k)] = EF_TAG_ROOT_KEY[k]
    ef_copy(km, len(EF_TAG_ROOT_KEY), cm, 7, 72)
    k0, k1 = fo_hash(km, len(EF_TAG_ROOT_KEY) + 72)
    # ---- the claim's cells. eb holds a copy's cells 0 .. 3139: the tag, the head, the claim to its last 3 bytes.
    for k in unroll(0, len(EF_TAG_ENTRY)):
        ep[GEN ** (0 + k)] = EF_TAG_ENTRY[k]
    ep[GEN ** (26 + 0)] = 10
    ep[GEN ** (26 + 1)] = 40
    for k in unroll(0, len(FO_NS)):
        ep[GEN ** (28 + k)] = FO_NS[k]
    ep[GEN ** (68 + 0)] = 18
    ep[GEN ** (68 + 1)] = 32
    fo_put32(tab, ep, 70, k0, k1)
    ep[GEN ** (102 + 0)] = 26
    ep[GEN ** (102 + 1)] = 217
    ep[GEN ** (102 + 2)] = 135
    ep[GEN ** (102 + 3)] = 3
    ef_copy(ep, 106, cm, 0, EF_PREFIX)
    for c in unroll(0, 25):
        eb[GEN ** c] = ef_cell(ep, 16 * c)
    hint_witness(eb[25 : 25 + EF_WORDS], "ef_words")
    ef_bytes(tab, tl, 0, 3)

    # ---- the claim's id: I's 49 chunks. Chunk 0 and chunk 48 are assembled; chunks 1 .. 47 are eb from cell 5.
    for k in unroll(0, len(EF_TAG_ENTRY)):
        ip[GEN ** (0 + k)] = EF_TAG_ENTRY[k]
    ef_copy(ip, 26, cm, 0, 6)
    for c in unroll(0, 50):
        ct[GEN ** c] = c
    i0[1] = ef_cell(ip, 0)
    i0[GEN] = ef_cell(ip, 16)
    for c in unroll(2, 64):
        i0[GEN ** c] = eb[GEN ** (c + 5)]
    o = ef_chunk(i0, 0, GEN ** 16, 64, 2)
    ich[1] = o[0]
    ich[GEN] = o[1]
    ib = eb * GEN ** 5
    for cg in mul_range(GEN, GEN ** 48):
        o = ef_chunk(ib * ef_pow2k(cg, 6), ct[cg], GEN ** 16, 64, 2)
        c2 = cg * cg
        ich[c2] = o[0]
        ich[c2 * GEN] = o[1]
    for c in unroll(0, 63):
        i48[GEN ** c] = eb[GEN ** (3077 + c)]
    for k in unroll(3, 16):
        tl[GEN ** k] = 0
    i48[GEN ** 63] = ef_cell(tl, 0)
    o = ef_chunk(i48, 48, GEN ** 16, 51, 2)
    ich[GEN ** 96] = o[0]
    ich[GEN ** 97] = o[1]
    ia = ef_subtree(ich, 0, 5)
    ibt = ef_subtree(ich, 32, 4)
    ir = ef_parent(ibt[0], ibt[1], ich[GEN ** 96], ich[GEN ** 97], 0)
    cid = ef_parent(ia[0], ia[1], ir[0], ir[1], 1)

    # ---- what stays owed, as a list of facts. The claimant's signing digest of the claim's body:
    for k in unroll(0, len(EF_TAG_SIGN)):
        sgm[GEN ** k] = EF_TAG_SIGN[k]
    ef_copy(sgm, len(EF_TAG_SIGN), cm, 3, 274)
    sg0, sg1 = fo_hash(sgm, len(EF_TAG_SIGN) + 274)
    # The claimant's signature's digest, from the claim's own bytes the claim id hashed: 49,853 of them in eb from
    # byte EF_S1_AT, its last 3 in the tail.
    bt = bs_table()
    for i in unroll(0, BS_SW):
        s1st[GEN ** i] = BS_SIG0[i]
    sa1 = bs_absorb(bt, s1st, eb, GEN ** EF_S1_AT, GEN ** 49853)
    tlc[1] = 0
    tlc[GEN] = ef_cell(tl, 0)
    sa2 = bs_absorb(bt, sa1, tlc, GEN ** 16, GEN ** 3)
    sd1d = bs_final(bt, sa2)
    # The device's successor signature's digest, as the successor's fact names it.
    hint_witness(s2[0:2], "ef_s2_sig")
    # The step's owed statement, opened: Core's fields, the hinted ones bound by the hash equal to the step's cell.
    # ov: C, the substrate signing digest, the successor's address, the authority evidence's address, the witness's
    # address (two cells each); then a transfer's cleared digest, recipient device and genesis, or a faucet claim's
    # release address, release signing digest and entry signing digest. The kind is the statement's tag's.
    hint_witness(ov[0:16], "ef_owed")
    assert ov[GEN ** 8] == step[GEN ** 18]
    assert ov[GEN ** 9] == step[GEN ** 19]
    kind = hint_witness("ef_kind")
    assert kind * kind == kind
    credit = hint_witness("ef_credit")
    assert credit * credit == credit
    assert credit * kind == 0
    # The claim's key, as cells; the authority's root key, delegated key and the two signing digests, hinted (au)
    # and bound by the authority fact.
    hint_witness(au[0:16], "ef_authority")
    ky = StackBuf(4)
    for k in unroll(0, 4):
        ky[k] = ef_cell(cm, 181 + 16 * k)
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
    for k in unroll(0, 16):
        fab[GEN ** (16 + k)] = au[GEN ** k]
    fa = ef_chunk(fab, 0, GEN ** 8, 64, 10)
    # F_spx, each naming its signature's digest: the root key's delegation, the delegated key's transition (the
    # authority fact names both digests), the device's successor (the successor's fact names it), the claim (hashed
    # above from the claim's bytes).
    for k in unroll(0, 4):
        fsb[GEN ** (2 + k)] = au[GEN ** k]
        fsb[GEN ** (14 + k)] = au[GEN ** (4 + k)]
        fsb[GEN ** (26 + k)] = ky[k]
        fsb[GEN ** (38 + k)] = ky[k]
    fsb[GEN ** 6] = au[GEN ** 8]
    fsb[GEN ** 7] = au[GEN ** 9]
    fsb[GEN ** 8] = au[GEN ** 12]
    fsb[GEN ** 9] = au[GEN ** 13]
    fsb[GEN ** 18] = au[GEN ** 10]
    fsb[GEN ** 19] = au[GEN ** 11]
    fsb[GEN ** 20] = au[GEN ** 14]
    fsb[GEN ** 21] = au[GEN ** 15]
    fsb[GEN ** 30] = ov[GEN ** 2]
    fsb[GEN ** 31] = ov[GEN ** 3]
    fsb[GEN ** 32] = s2[1]
    fsb[GEN ** 33] = s2[GEN]
    fsb[GEN ** 42] = sg0
    fsb[GEN ** 43] = sg1
    fsb[GEN ** 44] = sd1d[0]
    fsb[GEN ** 45] = sd1d[1]
    for f in unroll(0, 4):
        fsb[GEN ** (12 * f)] = FX_KSPX0
        fsb[GEN ** (12 * f + 1)] = FX_KSPX1
        fsb[GEN ** (12 * f + 10)] = 0
        fsb[GEN ** (12 * f + 11)] = 0
    f1 = ef_chunk(fsb, 0, GEN ** 3, 32, 10)
    f2 = ef_chunk(fsb * GEN ** 12, 0, GEN ** 3, 32, 10)
    f3 = ef_chunk(fsb * GEN ** 24, 0, GEN ** 3, 32, 10)
    f4 = ef_chunk(fsb * GEN ** 36, 0, GEN ** 3, 32, 10)
    # The authority is proven once per authority fact: when the parent carry's (the step's cells 20-21) is this one,
    # the same evidence at the same address proved this key for this register, and its three facts are not owed
    # again. Otherwise they are listed first.
    inh = hint_witness("ef_inherit")
    assert inh * inh == inh
    if kind == 1:
        # A faucet claim's statement (es_faucet).
        for k in unroll(0, 33):
            fm[GEN ** k] = EF_TAG_FAUCET[k]
        fo_put32(tab, fm, 33, step[GEN ** 4], step[GEN ** 5])
        fo_put32(tab, fm, 65, step[GEN ** 6], step[GEN ** 7])
        ef_copy(fm, 97, cm, 71, 8)
        fo_put32(tab, fm, 105, step[GEN ** 8], step[GEN ** 9])
        fo_put32(tab, fm, 137, step[GEN ** 10], step[GEN ** 11])
        fo_put32(tab, fm, 169, step[GEN ** 22], step[GEN ** 23])
        fo_put32(tab, fm, 201, step[GEN ** 16], step[GEN ** 17])
        fo_put32(tab, fm, 233, ov[1], ov[GEN])
        fo_put32(tab, fm, 265, ov[GEN ** 2], ov[GEN ** 3])
        fo_put32(tab, fm, 297, ov[GEN ** 4], ov[GEN ** 5])
        fo_put32(tab, fm, 329, step[GEN ** 24], step[GEN ** 25])
        fo_put32(tab, fm, 361, ov[GEN ** 6], ov[GEN ** 7])
        fo_put32(tab, fm, 393, step[GEN ** 18], step[GEN ** 19])
        gen = hint_witness("ef_generation")
        fo_put_bytes(tab, fm, 425, gen, 8)
        fo_put32(tab, fm, 433, ov[GEN ** 10], ov[GEN ** 11])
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
        fub[GEN ** 10] = s2[1]
        fub[GEN ** 11] = s2[GEN]
        f5 = ef_chunk(fub, 0, GEN ** 3, 64, 10)
        # F_rel: the release at the address the step names releases the payout to this register at this position
        # for its operation, its claimant the claim's key, its entry's authority evidence the step's authority
        # evidence at the step's authority position (Core's own case for proving it once); its two signing digests.
        frb[1] = FX_KREL0
        frb[GEN] = FX_KREL1
        frb[GEN ** 2] = ov[GEN ** 10]
        frb[GEN ** 3] = ov[GEN ** 11]
        for i in unroll(4, 8):
            frb[GEN ** i] = step[GEN ** i]
        frb[GEN ** 8] = step[GEN ** 16]
        frb[GEN ** 9] = step[GEN ** 17]
        frb[GEN ** 10] = step[GEN ** 2]
        frb[GEN ** 11] = step[GEN ** 3]
        for k in unroll(0, 4):
            frb[GEN ** (12 + k)] = ky[k]
        frb[GEN ** 16] = ov[GEN ** 6]
        frb[GEN ** 17] = ov[GEN ** 7]
        frb[GEN ** 18] = step[GEN ** 24]
        frb[GEN ** 19] = step[GEN ** 25]
        frb[GEN ** 20] = ov[GEN ** 12]
        frb[GEN ** 21] = ov[GEN ** 13]
        frb[GEN ** 22] = ov[GEN ** 14]
        frb[GEN ** 23] = ov[GEN ** 15]
        hint_witness(rsg[0:4], "ef_release_sigs")
        for k in unroll(0, 4):
            frb[GEN ** (24 + k)] = rsg[GEN ** k]
        f6 = ef_chunk(frb, 0, GEN ** 7, 64, 10)
        # The claimant's key signed the release and the entry, each fact naming its signature's digest.
        for f in unroll(0, 2):
            fsr[GEN ** (12 * f)] = FX_KSPX0
            fsr[GEN ** (12 * f + 1)] = FX_KSPX1
            for k in unroll(0, 4):
                fsr[GEN ** (12 * f + 2 + k)] = ky[k]
            fsr[GEN ** (12 * f + 8)] = rsg[GEN ** (2 * f)]
            fsr[GEN ** (12 * f + 9)] = rsg[GEN ** (2 * f + 1)]
            fsr[GEN ** (12 * f + 10)] = 0
            fsr[GEN ** (12 * f + 11)] = 0
        fsr[GEN ** 6] = ov[GEN ** 12]
        fsr[GEN ** 7] = ov[GEN ** 13]
        fsr[GEN ** 18] = ov[GEN ** 14]
        fsr[GEN ** 19] = ov[GEN ** 15]
        f7 = ef_chunk(fsr, 0, GEN ** 3, 32, 10)
        f8 = ef_chunk(fsr * GEN ** 12, 0, GEN ** 3, 32, 10)
        if inh == 1:
            assert fa[0] == step[GEN ** 20]
            assert fa[1] == step[GEN ** 21]
            b0, b1 = fx_append(FX_L0_0, FX_L0_1, f3[0], f3[1])
            b0, b1 = fx_append(b0, b1, f4[0], f4[1])
            b0, b1 = fx_append(b0, b1, f5[0], f5[1])
            b0, b1 = fx_append(b0, b1, f6[0], f6[1])
            b0, b1 = fx_append(b0, b1, f7[0], f7[1])
            b0, b1 = fx_append(b0, b1, f8[0], f8[1])
            oh[1] = b0
            oh[GEN] = b1
        else:
            a0, a1 = fx_append(FX_L0_0, FX_L0_1, fa[0], fa[1])
            a0, a1 = fx_append(a0, a1, f1[0], f1[1])
            a0, a1 = fx_append(a0, a1, f2[0], f2[1])
            a0, a1 = fx_append(a0, a1, f3[0], f3[1])
            a0, a1 = fx_append(a0, a1, f4[0], f4[1])
            a0, a1 = fx_append(a0, a1, f5[0], f5[1])
            a0, a1 = fx_append(a0, a1, f6[0], f6[1])
            a0, a1 = fx_append(a0, a1, f7[0], f7[1])
            a0, a1 = fx_append(a0, a1, f8[0], f8[1])
            oh[1] = a0
            oh[GEN] = a1
    else:
        if credit == 1:
            # A credit's statement (es_credit): the common fields, then the payer's terms, cleared digest and C, the
            # acceptance evidence's address, the amount and the acceptance part, hinted and bound by the hash.
            hint_witness(crv[0:10], "ef_credit_owed")
            for k in unroll(0, 33):
                crm[GEN ** k] = EF_TAG_CREDIT[k]
            fo_put32(tab, crm, 33, step[GEN ** 4], step[GEN ** 5])
            fo_put32(tab, crm, 65, step[GEN ** 6], step[GEN ** 7])
            ef_copy(crm, 97, cm, 71, 8)
            fo_put32(tab, crm, 105, step[GEN ** 8], step[GEN ** 9])
            fo_put32(tab, crm, 137, step[GEN ** 10], step[GEN ** 11])
            fo_put32(tab, crm, 169, step[GEN ** 22], step[GEN ** 23])
            fo_put32(tab, crm, 201, step[GEN ** 16], step[GEN ** 17])
            fo_put32(tab, crm, 233, ov[1], ov[GEN])
            fo_put32(tab, crm, 265, ov[GEN ** 2], ov[GEN ** 3])
            fo_put32(tab, crm, 297, ov[GEN ** 4], ov[GEN ** 5])
            fo_put32(tab, crm, 329, step[GEN ** 24], step[GEN ** 25])
            fo_put32(tab, crm, 361, ov[GEN ** 6], ov[GEN ** 7])
            fo_put32(tab, crm, 393, step[GEN ** 18], step[GEN ** 19])
            for f in unroll(0, 4):
                fo_put32(tab, crm, 425 + 32 * f, crv[GEN ** (2 * f)], crv[GEN ** (2 * f + 1)])
            amt = hint_witness("ef_amount")
            fo_put_bytes(tab, crm, 553, amt, 8)
            fo_put32(tab, crm, 561, crv[GEN ** 8], crv[GEN ** 9])
            cs0, cs1 = fo_hash(crm, 593)
            assert cs0 == step[GEN ** 32]
            assert cs1 == step[GEN ** 33]
            # The acceptance part, opened: the owed list the step started, the payer's keys, both AKs, B's
            # successor's embedded parent, the payer's genesis, device and position. B's AK is the claim's key, the
            # key this register's authority fact proves.
            hint_witness(kpv[0:20], "ef_credit_part")
            kh = ef_chunk(kpv, 0, GEN ** 5, 64, 10)
            assert kh[0] == crv[GEN ** 8]
            assert kh[1] == crv[GEN ** 9]
            for k in unroll(0, 4):
                assert kpv[GEN ** (8 + k)] == ky[k]
            # The payer's authority fact, for its AK (the payer's carry names it, cells 24-25).
            hint_witness(aav[0:20], "ef_payer_authority")
            fpa[1] = FX_KAUTH0
            fpa[GEN] = FX_KAUTH1
            fpa[GEN ** 2] = aav[1]
            fpa[GEN ** 3] = aav[GEN]
            for i in unroll(0, 4):
                fpa[GEN ** (4 + i)] = kpv[GEN ** (14 + i)]
            fpa[GEN ** 8] = aav[GEN ** 2]
            fpa[GEN ** 9] = aav[GEN ** 3]
            fpa[GEN ** 10] = FX_NET0
            fpa[GEN ** 11] = FX_NET1
            for i in unroll(0, 4):
                fpa[GEN ** (12 + i)] = kpv[GEN ** (4 + i)]
            for i in unroll(0, 16):
                fpa[GEN ** (16 + i)] = aav[GEN ** (4 + i)]
            pa = ef_chunk(fpa, 0, GEN ** 8, 64, 10)
            # F_src: the payer's carry at its debit, owing nothing, on this network, holding these terms, this
            # authority fact and these keys.
            fso[1] = FX_KSRC0
            fso[GEN] = FX_KSRC1
            fso[GEN ** 2] = step[GEN ** 2]
            fso[GEN ** 3] = step[GEN ** 3]
            for i in unroll(0, 6):
                fso[GEN ** (4 + i)] = kpv[GEN ** (14 + i)]
            fso[GEN ** 10] = crv[1]
            fso[GEN ** 11] = crv[GEN]
            fso[GEN ** 12] = pa[0]
            fso[GEN ** 13] = pa[1]
            fso[GEN ** 14] = kpv[GEN ** 2]
            fso[GEN ** 15] = kpv[GEN ** 3]
            fsr_ = ef_chunk(fso, 0, GEN ** 4, 64, 10)
            # F_succ of a credit: the evidence at the successor address carries C over B's embedded parent, the
            # step's operation digest and the payer's cleared digest.
            fcs[1] = FX_KCSUCC0
            fcs[GEN] = FX_KCSUCC1
            fcs[GEN ** 2] = ov[GEN ** 4]
            fcs[GEN ** 3] = ov[GEN ** 5]
            fcs[GEN ** 4] = ov[1]
            fcs[GEN ** 5] = ov[GEN]
            fcs[GEN ** 6] = step[GEN ** 16]
            fcs[GEN ** 7] = step[GEN ** 17]
            fcs[GEN ** 8] = crv[GEN ** 2]
            fcs[GEN ** 9] = crv[GEN ** 3]
            fcs[GEN ** 10] = kpv[GEN ** 12]
            fcs[GEN ** 11] = kpv[GEN ** 13]
            fcs[GEN ** 12] = s2[1]
            fcs[GEN ** 13] = s2[GEN]
            fcs[GEN ** 14] = 0
            fcs[GEN ** 15] = 0
            fc = ef_chunk(fcs, 0, GEN ** 4, 32, 10)
            # After the list the step started: the authority's facts unless inherited, F_succ, the device's two
            # signatures, F_src.
            if inh == 1:
                assert fa[0] == step[GEN ** 20]
                assert fa[1] == step[GEN ** 21]
                b0, b1 = fx_append(kpv[1], kpv[GEN], fc[0], fc[1])
                b0, b1 = fx_append(b0, b1, f3[0], f3[1])
                b0, b1 = fx_append(b0, b1, f4[0], f4[1])
                b0, b1 = fx_append(b0, b1, fsr_[0], fsr_[1])
                oh[1] = b0
                oh[GEN] = b1
            else:
                a0, a1 = fx_append(kpv[1], kpv[GEN], fa[0], fa[1])
                a0, a1 = fx_append(a0, a1, f1[0], f1[1])
                a0, a1 = fx_append(a0, a1, f2[0], f2[1])
                a0, a1 = fx_append(a0, a1, fc[0], fc[1])
                a0, a1 = fx_append(a0, a1, f3[0], f3[1])
                a0, a1 = fx_append(a0, a1, f4[0], f4[1])
                a0, a1 = fx_append(a0, a1, fsr_[0], fsr_[1])
                oh[1] = a0
                oh[GEN] = a1
        else:
            for k in unroll(0, 32):
                om[GEN ** k] = EF_TAG_DEBIT[k]
            fo_put32(tab, om, 32, step[GEN ** 4], step[GEN ** 5])
            fo_put32(tab, om, 64, step[GEN ** 6], step[GEN ** 7])
            ef_copy(om, 96, cm, 71, 8)
            fo_put32(tab, om, 104, step[GEN ** 8], step[GEN ** 9])
            fo_put32(tab, om, 136, step[GEN ** 10], step[GEN ** 11])
            fo_put32(tab, om, 168, step[GEN ** 22], step[GEN ** 23])
            fo_put32(tab, om, 200, step[GEN ** 16], step[GEN ** 17])
            fo_put32(tab, om, 232, ov[GEN ** 10], ov[GEN ** 11])
            fo_put32(tab, om, 264, ov[1], ov[GEN])
            fo_put32(tab, om, 296, ov[GEN ** 2], ov[GEN ** 3])
            fo_put32(tab, om, 328, ov[GEN ** 4], ov[GEN ** 5])
            fo_put32(tab, om, 360, step[GEN ** 24], step[GEN ** 25])
            fo_put32(tab, om, 392, ov[GEN ** 6], ov[GEN ** 7])
            fo_put32(tab, om, 424, step[GEN ** 18], step[GEN ** 19])
            fo_put32(tab, om, 456, ov[GEN ** 12], ov[GEN ** 13])
            fo_put32(tab, om, 488, ov[GEN ** 14], ov[GEN ** 15])
            amt = hint_witness("ef_amount")
            fo_put_bytes(tab, om, 520, amt, 8)
            st0, st1 = fo_hash(om, 528)
            assert st0 == step[GEN ** 32]
            assert st1 == step[GEN ** 33]
            # F_succ: the evidence at the successor address carries C, the step's operation digest and its cleared
            # digest.
            fub[1] = FX_KSUCC0
            fub[GEN] = FX_KSUCC1
            fub[GEN ** 2] = ov[GEN ** 4]
            fub[GEN ** 3] = ov[GEN ** 5]
            fub[GEN ** 4] = ov[1]
            fub[GEN ** 5] = ov[GEN]
            fub[GEN ** 6] = step[GEN ** 16]
            fub[GEN ** 7] = step[GEN ** 17]
            fub[GEN ** 8] = ov[GEN ** 10]
            fub[GEN ** 9] = ov[GEN ** 11]
            fub[GEN ** 10] = s2[1]
            fub[GEN ** 11] = s2[GEN]
            f5 = ef_chunk(fub, 0, GEN ** 3, 64, 10)
            # A transfer's own facts in the order its facts proofs make them: F_succ, then the device's two signatures.
            # A facts node lists its child's facts before its own, so the successor's fact, the costly one, is proven
            # first, alone, and each signature in a node of its own that takes the list before it.
            if inh == 1:
                assert fa[0] == step[GEN ** 20]
                assert fa[1] == step[GEN ** 21]
                b0, b1 = fx_append(FX_L0_0, FX_L0_1, f5[0], f5[1])
                b0, b1 = fx_append(b0, b1, f3[0], f3[1])
                b0, b1 = fx_append(b0, b1, f4[0], f4[1])
                oh[1] = b0
                oh[GEN] = b1
            else:
                a0, a1 = fx_append(FX_L0_0, FX_L0_1, fa[0], fa[1])
                a0, a1 = fx_append(a0, a1, f1[0], f1[1])
                a0, a1 = fx_append(a0, a1, f2[0], f2[1])
                a0, a1 = fx_append(a0, a1, f5[0], f5[1])
                a0, a1 = fx_append(a0, a1, f3[0], f3[1])
                a0, a1 = fx_append(a0, a1, f4[0], f4[1])
                oh[1] = a0
                oh[GEN] = a1
    ow0 = oh[1]
    ow1 = oh[GEN]

    # ---- the carry: the step's statement, its own digest as the proof, the claim it is registered as. It names no
    # storage evidence: which claim DSM accepted is read by the endpoint, not proven here. Cells 20-21 hold the step's
    # terms, the owed statement this merge opened above (a transfer's cleared digest, recipient and amount among
    # them), so that a payee's credit opens them from the payer's carry and never re-hashes the payer's operation.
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
    carry[GEN ** 32] = ow0
    carry[GEN ** 33] = ow1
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
    # ---- the EK keys: the step's.
    carry[GEN ** 36] = step[GEN ** 36]
    carry[GEN ** 37] = step[GEN ** 37]
    return


# ======================================================================== facts

def fx_sig_digest(bt, src, x, st):
    # H(DSM/research/sig-bytes/v1 || 0 || sig) of the 49,856 bytes from byte x = g^offset of the cells src (the cell
    # before them written), as a signature fact names the signature: st is the caller's stream buffer.
    for i in unroll(0, BS_SW):
        st[GEN ** i] = BS_SIG0[i]
    s1 = bs_absorb(bt, st, src, x, GEN ** 49856)
    d = bs_final(bt, s1)
    return d[0], d[1]


def fx_append(l0, l1, f0, f1):
    # A list's digest after appending the fact (f0, f1): BLAKE3 of the 64 bytes L || f.
    iv = [B3_IV0, B3_IV1]
    a = [l0, l1]
    b = [f0, f1]
    o = StackBuf(2)
    blake3(a, b, iv, FX_MD_64, o)
    return o[0], o[1]


def fx_parent(l0, l1, r0, r1, root: Const):
    # A BLAKE3 parent node over two chaining values, flagged the root at the top.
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


def fx_tree(ch, base: Const, k: Const):
    # The BLAKE3 parent over the 2^k chunk values from chunk `base` (1 <= k <= 5), not the root. Level l of the tree
    # sits at cell 2 (2^(k+1) - 2^(k-l+1)) of one buffer.
    lv = StackBuf(126)
    for i in unroll(0, 2 ** (k + 1)):
        lv[i] = ch[GEN ** (2 * base + i)]
    for l in unroll(0, k):
        for i in unroll(0, 2 ** (k - l - 1)):
            o = fx_parent(lv[2 * (2 ** (k + 1) - 2 ** (k - l + 1)) + 4 * i], lv[2 * (2 ** (k + 1) - 2 ** (k - l + 1)) + 4 * i + 1], lv[2 * (2 ** (k + 1) - 2 ** (k - l + 1)) + 4 * i + 2], lv[2 * (2 ** (k + 1) - 2 ** (k - l + 1)) + 4 * i + 3], 0)
            lv[2 * (2 ** (k + 1) - 2 ** (k - l)) + 2 * i] = o[0]
            lv[2 * (2 ** (k + 1) - 2 ** (k - l)) + 2 * i + 1] = o[1]
    t = StackBuf(2)
    t[0] = lv[2 * (2 ** (k + 1) - 2)]
    t[1] = lv[2 * (2 ** (k + 1) - 2) + 1]
    return t


def fx_bytes(tab, d, e, n: Const):
    # The n bytes hinted in d, each in the exponent and below 256, as patterns in e.
    for xi in mul_range(1, GEN ** n):
        v = d[xi]
        assert log(v) < 256
        e[xi] = tab[v]
    return


def fx_chunk16(pc, ctr):
    # The chaining value of one whole BLAKE3 chunk (16 blocks of 64 bytes), the cells from pc, its counter ctr; not
    # the root. ef_chunk's value for 16 blocks, its flags constant: CHUNK_START on the first block, CHUNK_END on the
    # last. Its 64 cells are read once, and no block allocates or branches.
    m = StackBuf(64)
    for k in unroll(0, 64):
        m[k] = pc[GEN ** k]
    cv = StackBuf(34)
    cv[0] = B3_IV0
    cv[1] = B3_IV1
    blake3(m[0:2], m[2:4], cv[0:2], const((64 + TWO_32) * Y_TOWER) + ctr, cv[2:4])
    blake3(m[4:6], m[6:8], cv[2:4], const(64 * Y_TOWER) + ctr, cv[4:6])
    blake3(m[8:10], m[10:12], cv[4:6], const(64 * Y_TOWER) + ctr, cv[6:8])
    blake3(m[12:14], m[14:16], cv[6:8], const(64 * Y_TOWER) + ctr, cv[8:10])
    blake3(m[16:18], m[18:20], cv[8:10], const(64 * Y_TOWER) + ctr, cv[10:12])
    blake3(m[20:22], m[22:24], cv[10:12], const(64 * Y_TOWER) + ctr, cv[12:14])
    blake3(m[24:26], m[26:28], cv[12:14], const(64 * Y_TOWER) + ctr, cv[14:16])
    blake3(m[28:30], m[30:32], cv[14:16], const(64 * Y_TOWER) + ctr, cv[16:18])
    blake3(m[32:34], m[34:36], cv[16:18], const(64 * Y_TOWER) + ctr, cv[18:20])
    blake3(m[36:38], m[38:40], cv[18:20], const(64 * Y_TOWER) + ctr, cv[20:22])
    blake3(m[40:42], m[42:44], cv[20:22], const(64 * Y_TOWER) + ctr, cv[22:24])
    blake3(m[44:46], m[46:48], cv[22:24], const(64 * Y_TOWER) + ctr, cv[24:26])
    blake3(m[48:50], m[50:52], cv[24:26], const(64 * Y_TOWER) + ctr, cv[26:28])
    blake3(m[52:54], m[54:56], cv[26:28], const(64 * Y_TOWER) + ctr, cv[28:30])
    blake3(m[56:58], m[58:60], cv[28:30], const(64 * Y_TOWER) + ctr, cv[30:32])
    blake3(m[60:62], m[62:64], cv[30:32], const((64 + 2 * TWO_32) * Y_TOWER) + ctr, cv[32:34])
    o = StackBuf(2)
    o[0] = cv[32]
    o[1] = cv[33]
    return o


def fx_chunks(oc, ch, ct, nfull: Const, last_blocks: Const, last_len: Const):
    # The chaining values of a message's chunks: nfull whole ones, then one of last_blocks blocks, its last
    # last_len bytes long.
    for cg in mul_range(1, GEN ** nfull):
        o = fx_chunk16(oc * ef_pow2k(cg, 6), ct[cg])
        c2 = cg * cg
        ch[c2] = o[0]
        ch[c2 * GEN] = o[1]
    o = ef_chunk(oc * GEN ** (64 * nfull), nfull, GEN ** last_blocks, last_len, 2)
    ch[GEN ** (2 * nfull)] = o[0]
    ch[GEN ** (2 * nfull + 1)] = o[1]
    return


def fx_authority():
    # The fact F_auth of the authority evidence at its address: its bytes hashed (the address), its structure
    # Core's, and what verify_authority_evidence checks of it: the genesis its parameters recompute to (P0), the
    # delegation and transition bound to it, chained from the sentinels, the transition to the delegation (P1, P2),
    # the position the transition is (P3), the device id of the key and AttA, alone in the tree the transition
    # installs (P5, P4). Its two signatures are owed as facts by the merge, over the digests it states.
    tab = fo_table()
    da = HeapBuf(368)
    db = HeapBuf(160)
    dc = HeapBuf(128)
    ea = HeapBuf(368)
    eb = HeapBuf(160)
    ec = HeapBuf(128)
    oc = HeapBuf(6272)
    ch = HeapBuf(196)
    ct = HeapBuf(98)
    gm = HeapBuf(140)
    dm = HeapBuf(205)
    dsm = HeapBuf(210)
    tm = HeapBuf(163)
    tsm = HeapBuf(168)
    im = HeapBuf(106)
    lm = HeapBuf(45)
    fab = HeapBuf(32)
    sta = HeapBuf(BS_SW)
    stb = HeapBuf(BS_SW)
    hint_witness(da[0:368], "au_a")
    hint_witness(db[0:160], "au_b")
    hint_witness(dc[0:128], "au_c")
    fx_bytes(tab, da, ea, 368)
    fx_bytes(tab, db, eb, 160)
    fx_bytes(tab, dc, ec, 128)
    for i in unroll(0, len(AU_A_AT)):
        assert ea[GEN ** AU_A_AT[i]] == AU_A_IS[i]
    for i in unroll(0, len(AU_B_AT)):
        assert eb[GEN ** AU_B_AT[i]] == AU_B_IS[i]
    for i in unroll(0, len(AU_C_AT)):
        assert ec[GEN ** AU_C_AT[i]] == AU_C_IS[i]
    # The inclusion proof's direction byte, with no siblings: 0 or 1.
    fl = ec[GEN ** 16]
    assert fl * fl == fl
    # P0: the genesis.
    for i in unroll(0, 15):
        gm[GEN ** i] = AU_TAG_GEN[i]
    ef_copy(gm, 15, ea, 37, 125)
    g0, g1 = fo_hash(gm, 140)
    # P1, P2: the delegation's and the transition's genesis; the transition names the delegation's digest.
    ef_same32(ea, 173, g0, g1)
    ef_same32(eb, 14, g0, g1)
    for i in unroll(0, 23):
        dm[GEN ** i] = AU_TAG_DLG[i]
        tm[GEN ** i] = AU_TAG_TRN[i]
    for i in unroll(0, 28):
        dsm[GEN ** i] = AU_TAG_DLGS[i]
        tsm[GEN ** i] = AU_TAG_TRNS[i]
    ef_copy(dm, 23, ea, 169, 182)
    ef_copy(dsm, 28, ea, 169, 182)
    ef_copy(tm, 23, eb, 10, 140)
    ef_copy(tsm, 28, eb, 10, 140)
    l0, l1 = fo_hash(dm, 205)
    ef_same32(eb, 118, l0, l1)
    dd0, dd1 = fo_hash(dsm, 210)
    # P3: the position is the transition's digest.
    ps0, ps1 = fo_hash(tm, 163)
    td0, td1 = fo_hash(tsm, 168)
    # P5, P4: the device id of the key and AttA is the tree's one leaf, the root the transition installs.
    for i in unroll(0, 10):
        im[GEN ** i] = AU_TAG_DEVID[i]
    ef_copy(im, 10, ec, 23, 64)
    ef_copy(im, 74, ec, 89, 32)
    dv0, dv1 = fo_hash(im, 106)
    for i in unroll(0, 13):
        lm[GEN ** i] = AU_TAG_LEAF[i]
    fo_put32(tab, lm, 13, dv0, dv1)
    lf0, lf1 = fo_hash(lm, 45)
    ef_same32(eb, 78, lf0, lf1)
    # The address: the regions' cells, the signatures' hinted (only this hash reads them), 98 chunks.
    for i in unroll(0, 23):
        oc[GEN ** i] = ef_cell(ea, 16 * i)
    hint_witness(oc[23:3138], "au_sig")
    for i in unroll(0, 10):
        oc[GEN ** (3138 + i)] = ef_cell(eb, 16 * i)
    hint_witness(oc[3148:6263], "au_sig")
    for i in unroll(0, 8):
        oc[GEN ** (6263 + i)] = ef_cell(ec, 16 * i)
    oc[GEN ** 6271] = 0
    for c in unroll(0, 98):
        ct[GEN ** c] = c
    fx_chunks(oc, ch, ct, 97, 16, 41)
    ta = fx_tree(ch, 0, 5)
    tb = fx_tree(ch, 32, 5)
    tc = fx_tree(ch, 64, 5)
    s64 = fx_parent(ta[0], ta[1], tb[0], tb[1], 0)
    s2 = fx_parent(ch[GEN ** 192], ch[GEN ** 193], ch[GEN ** 194], ch[GEN ** 195], 0)
    s34 = fx_parent(tc[0], tc[1], s2[0], s2[1], 0)
    ad = fx_parent(s64[0], s64[1], s34[0], s34[1], 1)
    # F_auth, as the merge computes it.
    fab[1] = FX_KAUTH0
    fab[GEN] = FX_KAUTH1
    fab[GEN ** 2] = ad[0]
    fab[GEN ** 3] = ad[1]
    fab[GEN ** 4] = g0
    fab[GEN ** 5] = g1
    fab[GEN ** 6] = dv0
    fab[GEN ** 7] = dv1
    fab[GEN ** 8] = ps0
    fab[GEN ** 9] = ps1
    fab[GEN ** 10] = FX_NET0
    fab[GEN ** 11] = FX_NET1
    for k in unroll(0, 4):
        fab[GEN ** (12 + k)] = ef_cell(ec, 23 + 16 * k)
        fab[GEN ** (16 + k)] = ef_cell(ea, 98 + 16 * k)
        fab[GEN ** (20 + k)] = ef_cell(ea, 215 + 16 * k)
    fab[GEN ** 24] = dd0
    fab[GEN ** 25] = dd1
    fab[GEN ** 26] = td0
    fab[GEN ** 27] = td1
    # The two signatures' digests, from the very bytes the address hashed.
    bt = bs_table()
    x0, x1 = fx_sig_digest(bt, oc, GEN ** AU_SIG1_AT, sta)
    y0, y1 = fx_sig_digest(bt, oc, GEN ** AU_SIG2_AT, stb)
    fab[GEN ** 28] = x0
    fab[GEN ** 29] = x1
    fab[GEN ** 30] = y0
    fab[GEN ** 31] = y1
    f = ef_chunk(fab, 0, GEN ** 8, 64, 10)
    return f


@inline
def fx_unit(tab, u):
    # The 16 bytes of the cell u (a cell of the operation digest's message) in six pieces, cut where the other two
    # messages' cells begin: the chain tip's 3 bytes in (a cut at 3, and at 11 in the high limb), the address's 4 in
    # (at 4 and 12), and at 8, between the limbs. Pieces: bytes 0-3, 3, 4-8, 8-11, 11, 12-16, each range-checked once
    # in 12-bit or 8-bit windows and rebuilding u. Returned: the first 3 bytes (p0), bytes 3-16 moved to 0 (r3), the
    # first 4 (q4), bytes 4-16 moved to 0 (r4).
    w = StackBuf(12)
    hint_windows_exponent(w, u, 0, 12, 2, 0)
    hint_windows_exponent(w, u, 24, 8, 1, 2)
    hint_windows_exponent(w, u, 32, 12, 2, 3)
    hint_windows_exponent(w, u, 56, 8, 1, 5)
    hint_windows_exponent(w, u, 64, 12, 2, 6)
    hint_windows_exponent(w, u, 88, 8, 1, 8)
    hint_windows_exponent(w, u, 96, 12, 2, 9)
    hint_windows_exponent(w, u, 120, 8, 1, 11)
    w0 = w[0]
    w1 = w[1]
    w2 = w[2]
    w3 = w[3]
    w4 = w[4]
    w5 = w[5]
    w6 = w[6]
    w7 = w[7]
    w8 = w[8]
    w9 = w[9]
    w10 = w[10]
    w11 = w[11]
    assert log(w0) < 4096
    assert log(w1) < 4096
    assert log(w2) < 256
    assert log(w3) < 4096
    assert log(w4) < 4096
    assert log(w5) < 256
    assert log(w6) < 4096
    assert log(w7) < 4096
    assert log(w8) < 256
    assert log(w9) < 4096
    assert log(w10) < 4096
    assert log(w11) < 256
    p0 = tab[w0] + tab[w1] * GEN ** 12
    p1 = tab[w2]
    p2 = tab[w3] + tab[w4] * GEN ** 12 + tab[w5] * GEN ** 24
    p3 = tab[w6] + tab[w7] * GEN ** 12
    p4 = tab[w8]
    p5 = tab[w9] + tab[w10] * GEN ** 12 + tab[w11] * GEN ** 24
    assert p0 + p1 * GEN ** 24 + p2 * GEN ** 32 + Y_TOWER * (p3 + p4 * GEN ** 24 + p5 * GEN ** 32) == u
    r3 = p1 + p2 * GEN ** 8 + p3 * GEN ** 40 + Y_TOWER * (p4 + p5 * GEN ** 8)
    q4 = p0 + p1 * GEN ** 24
    r4 = p2 + p3 * GEN ** 32 + p4 * GEN ** 56 + Y_TOWER * p5
    return p0, r3, q4, r4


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


def fx_successor():
    # The fact F_succ of the successor evidence at its address: its bytes hashed (the address), the relationship
    # chain tip over its fields equal to the C it carries (Core's successor()), the operation's digest and its
    # cleared digest, the operation a native transfer of Core's encoding with a 49,856-byte signature. The
    # operation's signature is read by three hashes at three alignments: its 3,115 whole cells of the digest's
    # message are cut once into pieces (fx_unit) that make all three. The device's signature after it is read
    # only by the address.
    tab = fo_table()
    doh = HeapBuf(256)
    dot = HeapBuf(16)
    dth = HeapBuf(352)
    dtt = HeapBuf(64)
    dah = HeapBuf(368)
    dat = HeapBuf(96)
    dal = HeapBuf(16)
    oh = HeapBuf(256)
    ot = HeapBuf(16)
    th = HeapBuf(352)
    tt = HeapBuf(64)
    ah = HeapBuf(368)
    at_ = HeapBuf(96)
    al = HeapBuf(16)
    od = HeapBuf(3132)
    tp = HeapBuf(3140)
    ad = HeapBuf(6260)
    sst = HeapBuf(BS_SW)
    lr3 = HeapBuf(520)
    lr4 = HeapBuf(520)
    cm = HeapBuf(250)
    ch = HeapBuf(196)
    ch2 = HeapBuf(100)
    ch3 = HeapBuf(196)
    ct = HeapBuf(98)
    fub = HeapBuf(12)
    hint_witness(doh[0:256], "su_od_head")
    hint_witness(dot[0:16], "su_od_tail")
    hint_witness(dth[0:352], "su_tip_head")
    hint_witness(dtt[0:64], "su_tip_tail")
    hint_witness(dah[0:368], "su_addr_head")
    hint_witness(dat[0:96], "su_addr_tail")
    hint_witness(dal[0:16], "su_addr_last")
    fx_bytes(tab, doh, oh, 256)
    fx_bytes(tab, dot, ot, 16)
    fx_bytes(tab, dth, th, 352)
    fx_bytes(tab, dtt, tt, 64)
    fx_bytes(tab, dah, ah, 368)
    fx_bytes(tab, dat, at_, 96)
    fx_bytes(tab, dal, al, 16)
    for i in unroll(0, len(SU_OH_AT)):
        assert oh[GEN ** SU_OH_AT[i]] == SU_OH_IS[i]
    for i in unroll(0, len(SU_OT_AT)):
        assert ot[GEN ** SU_OT_AT[i]] == SU_OT_IS[i]
    for i in unroll(0, len(SU_TH_AT)):
        assert th[GEN ** SU_TH_AT[i]] == SU_TH_IS[i]
    for i in unroll(0, len(SU_TT_AT)):
        assert tt[GEN ** SU_TT_AT[i]] == SU_TT_IS[i]
    for i in unroll(0, len(SU_AH_AT)):
        assert ah[GEN ** SU_AH_AT[i]] == SU_AH_IS[i]
    for i in unroll(0, len(SU_AT_AT)):
        assert at_[GEN ** SU_AT_AT[i]] == SU_AT_IS[i]
    for i in unroll(0, len(SU_AL_AT)):
        assert al[GEN ** SU_AL_AT[i]] == SU_AL_IS[i]
    # One operation in all three: its first 219 bytes (fields and the signature's first 6), its last 10; one
    # relationship key, parent and counterparty, one entropy, in the tip's message and the evidence.
    for o in unroll(0, 219):
        assert th[GEN ** (130 + o)] == oh[GEN ** (37 + o)]
        assert ah[GEN ** (145 + o)] == oh[GEN ** (37 + o)]
    for o in unroll(0, 10):
        assert tt[GEN ** (13 + o)] == ot[GEN ** o]
        assert at_[GEN ** (12 + o)] == ot[GEN ** o]
    for i in unroll(0, 32):
        assert th[GEN ** (30 + i)] == ah[GEN ** (41 + i)]
        assert th[GEN ** (62 + i)] == ah[GEN ** (75 + i)]
        assert th[GEN ** (94 + i)] == ah[GEN ** (109 + i)]
        assert tt[GEN ** (27 + i)] == at_[GEN ** (24 + i)]
    # The signature's whole cells of the digest's message, each cut once (fx_unit), and as each is cut the tip's
    # cell and the evidence's cell that end with its first bytes are written: the tip's cell i is unit i's bytes
    # 3-16 and unit i+1's first 3, the evidence's unit i's bytes 4-16 and unit i+1's first 4. Six units an
    # iteration; only the last unit's two remainders pass to the next iteration, through lr3 and lr4.
    hint_witness(od[16:3131], "su_unit")
    ub = od * GEN ** 16
    tb = tp * GEN ** 22
    abb = ad * GEN ** 23
    p0_0, r3_0, q4_0, r4_0 = fx_unit(tab, ub[1])
    lr3[1] = r3_0
    lr4[1] = r4_0
    ub1 = ub * GEN
    for xi in mul_range(1, GEN ** 519):
        x2 = xi * xi
        x6 = x2 * x2 * x2
        bp = ub1 * x6
        tq = tb * x6
        aq = abb * x6
        pr3 = lr3[xi]
        pr4 = lr4[xi]
        p0_0, r3_0, q4_0, r4_0 = fx_unit(tab, bp[1])
        tq[1] = pr3 + Y_TOWER * GEN ** 40 * p0_0
        aq[1] = pr4 + Y_TOWER * GEN ** 32 * q4_0
        p0_1, r3_1, q4_1, r4_1 = fx_unit(tab, bp[GEN])
        tq[GEN] = r3_0 + Y_TOWER * GEN ** 40 * p0_1
        aq[GEN] = r4_0 + Y_TOWER * GEN ** 32 * q4_1
        p0_2, r3_2, q4_2, r4_2 = fx_unit(tab, bp[GEN ** 2])
        tq[GEN ** 2] = r3_1 + Y_TOWER * GEN ** 40 * p0_2
        aq[GEN ** 2] = r4_1 + Y_TOWER * GEN ** 32 * q4_2
        p0_3, r3_3, q4_3, r4_3 = fx_unit(tab, bp[GEN ** 3])
        tq[GEN ** 3] = r3_2 + Y_TOWER * GEN ** 40 * p0_3
        aq[GEN ** 3] = r4_2 + Y_TOWER * GEN ** 32 * q4_3
        p0_4, r3_4, q4_4, r4_4 = fx_unit(tab, bp[GEN ** 4])
        tq[GEN ** 4] = r3_3 + Y_TOWER * GEN ** 40 * p0_4
        aq[GEN ** 4] = r4_3 + Y_TOWER * GEN ** 32 * q4_4
        p0_5, r3_5, q4_5, r4_5 = fx_unit(tab, bp[GEN ** 5])
        tq[GEN ** 5] = r3_4 + Y_TOWER * GEN ** 40 * p0_5
        aq[GEN ** 5] = r4_4 + Y_TOWER * GEN ** 32 * q4_5
        lr3[xi * GEN] = r3_5
        lr4[xi * GEN] = r4_5
    # Where the heads and tails meet the pieces.
    assert fx_value(th, 349, 3) == p0_0
    assert fx_value(ah, 364, 4) == q4_0
    assert fx_value(tt, 0, 13) == lr3[GEN ** 519]
    assert fx_value(at_, 0, 12) == lr4[GEN ** 519]
    # The digest's message: 37 + 50,069 bytes, 49 chunks.
    for i in unroll(0, 16):
        od[GEN ** i] = ef_cell(oh, 16 * i)
    od[GEN ** 3131] = ef_cell(ot, 0)
    for c in unroll(0, 98):
        ct[GEN ** c] = c
    fx_chunks(od, ch, ct, 48, 15, 58)
    oa = fx_tree(ch, 0, 5)
    ob = fx_tree(ch, 32, 4)
    oc_ = fx_parent(ob[0], ob[1], ch[GEN ** 96], ch[GEN ** 97], 0)
    dg = fx_parent(oa[0], oa[1], oc_[0], oc_[1], 1)
    # The tip's message: 30 + 96 + 4 + 50,069 + 4 + 32 + 1 bytes, 50 chunks.
    for i in unroll(0, 22):
        tp[GEN ** i] = ef_cell(th, 16 * i)
    for i in unroll(0, 4):
        tp[GEN ** (3136 + i)] = ef_cell(tt, 16 * i)
    fx_chunks(tp, ch2, ct, 49, 1, 60)
    ta = fx_tree(ch2, 0, 5)
    tb2 = fx_tree(ch2, 32, 4)
    tc2 = fx_parent(ch2[GEN ** 96], ch2[GEN ** 97], ch2[GEN ** 98], ch2[GEN ** 99], 0)
    td2 = fx_parent(tb2[0], tb2[1], tc2[0], tc2[1], 0)
    tip = fx_parent(ta[0], ta[1], td2[0], td2[1], 1)
    ef_same32(at_, 58, tip[0], tip[1])
    # The evidence's message: 39 + 100,103 bytes, 98 chunks.
    for i in unroll(0, 23):
        ad[GEN ** i] = ef_cell(ah, 16 * i)
    for i in unroll(0, 6):
        ad[GEN ** (3137 + i)] = ef_cell(at_, 16 * i)
    hint_witness(ad[3143:6258], "su_s2")
    ad[GEN ** 6258] = ef_cell(al, 0)
    ad[GEN ** 6259] = 0
    fx_chunks(ad, ch3, ct, 97, 13, 46)
    aa = fx_tree(ch3, 0, 5)
    ab = fx_tree(ch3, 32, 5)
    ac = fx_tree(ch3, 64, 5)
    a64 = fx_parent(aa[0], aa[1], ab[0], ab[1], 0)
    a2 = fx_parent(ch3[GEN ** 192], ch3[GEN ** 193], ch3[GEN ** 194], ch3[GEN ** 195], 0)
    a34 = fx_parent(ac[0], ac[1], a2[0], a2[1], 0)
    addr = fx_parent(a64[0], a64[1], a34[0], a34[1], 1)
    # The cleared digest: the operation up to its signature's length, then four zero bytes.
    for i in unroll(0, 37):
        cm[GEN ** i] = SU_TAG_OP[i]
    ef_copy(cm, 37, oh, 37, 209)
    for i in unroll(246, 250):
        cm[GEN ** i] = 0
    cl0, cl1 = fo_hash(cm, 250)
    # F_succ.
    fub[1] = FX_KSUCC0
    fub[GEN] = FX_KSUCC1
    fub[GEN ** 2] = addr[0]
    fub[GEN ** 3] = addr[1]
    fub[GEN ** 4] = tip[0]
    fub[GEN ** 5] = tip[1]
    fub[GEN ** 6] = dg[0]
    fub[GEN ** 7] = dg[1]
    fub[GEN ** 8] = cl0
    fub[GEN ** 9] = cl1
    # The device's signature's digest, from the very bytes the address hashed.
    bt = bs_table()
    z0, z1 = fx_sig_digest(bt, ad, GEN ** SU_S2_AT, sst)
    fub[GEN ** 10] = z0
    fub[GEN ** 11] = z1
    f = ef_chunk(fub, 0, GEN ** 3, 64, 10)
    return f


def fx_faucet_successor():
    # Research build: the fact F_succ of a faucet claim's successor evidence: from the one copy of its bytes, its
    # address, the relationship chain tip (Core's successor(): equal to the C it carries) and the operation digest,
    # the operation FaucetClaim(the network's reserve, generation) by the template; the generation stated. The
    # device's signature is read only by the address: its 3,115 whole cells as they are hinted.
    tab = fo_table()
    dh = HeapBuf(272)
    dt = HeapBuf(16)
    hh = HeapBuf(272)
    ht = HeapBuf(16)
    hint_witness(dh[0:272], "sf_head")
    hint_witness(dt[0:16], "sf_tail")
    fx_bytes(tab, dh, hh, 272)
    fx_bytes(tab, dt, ht, 16)
    for i in unroll(0, len(SF_H_AT)):
        assert hh[GEN ** SF_H_AT[i]] == SF_H_IS[i]
    for i in unroll(0, len(SF_T_AT)):
        assert ht[GEN ** SF_T_AT[i]] == SF_T_IS[i]
    # The address: 39 + 50,077 bytes, 49 chunks.
    ad = HeapBuf(3136)
    sst = HeapBuf(BS_SW)
    for i in unroll(0, 17):
        ad[GEN ** i] = ef_cell(hh, 16 * i)
    hint_witness(ad[17:3132], "sf_sig")
    ad[GEN ** 3132] = ef_cell(ht, 0)
    for i in unroll(3133, 3136):
        ad[GEN ** i] = 0
    ch = HeapBuf(98)
    ct = HeapBuf(49)
    for c in unroll(0, 49):
        ct[GEN ** c] = c
    fx_chunks(ad, ch, ct, 48, 16, 4)
    oa = fx_tree(ch, 0, 5)
    ob = fx_tree(ch, 32, 4)
    oc_ = fx_parent(ob[0], ob[1], ch[GEN ** 96], ch[GEN ** 97], 0)
    addr = fx_parent(oa[0], oa[1], oc_[0], oc_[1], 1)
    # The chain tip over the fields, from the same bytes: equal to C.
    tm = HeapBuf(212)
    for i in unroll(0, 30):
        tm[GEN ** i] = SF_TAG_TIP[i]
    ef_copy(tm, 30, hh, 41, 32)
    ef_copy(tm, 62, hh, 75, 32)
    ef_copy(tm, 94, hh, 109, 32)
    tm[GEN ** 126] = 45
    for i in unroll(127, 130):
        tm[GEN ** i] = 0
    ef_copy(tm, 130, hh, 143, 45)
    tm[GEN ** 175] = 32
    for i in unroll(176, 179):
        tm[GEN ** i] = 0
    ef_copy(tm, 179, hh, 190, 32)
    tm[GEN ** 211] = 0
    t0, t1 = fo_hash(tm, 212)
    ef_same32(hh, 224, t0, t1)
    # The operation digest, once.
    om = HeapBuf(82)
    for i in unroll(0, 37):
        om[GEN ** i] = SU_TAG_OP[i]
    ef_copy(om, 37, hh, 143, 45)
    d0, d1 = fo_hash(om, 82)
    # The generation, big-endian in 32 bytes.
    gb = HeapBuf(32)
    for k in unroll(0, 8):
        gb[GEN ** k] = hh[GEN ** (187 - k)]
    for k in unroll(8, 32):
        gb[GEN ** k] = 0
    fub = HeapBuf(12)
    fub[1] = FX_KFSUCC0
    fub[GEN] = FX_KFSUCC1
    fub[GEN ** 2] = addr[0]
    fub[GEN ** 3] = addr[1]
    fub[GEN ** 4] = t0
    fub[GEN ** 5] = t1
    fub[GEN ** 6] = d0
    fub[GEN ** 7] = d1
    fub[GEN ** 8] = ef_cell(gb, 0)
    fub[GEN ** 9] = ef_cell(gb, 16)
    bt = bs_table()
    z0, z1 = fx_sig_digest(bt, ad, GEN ** SF_S2_AT, sst)
    fub[GEN ** 10] = z0
    fub[GEN ** 11] = z1
    f = ef_chunk(fub, 0, GEN ** 3, 64, 10)
    return f


@inline
def fx_cut(tab, u):
    # The 16 bytes of the cell u (a cell of the release's address message) in six pieces, cut where the other three
    # messages' cells and limbs begin: at 5 and 13 (the evidence address's), at 7 and 15 (the two signing digests'),
    # and at 8, between the limbs. Pieces: bytes 0-5, 5-7, 7-8, 8-13, 13-15, 15-16, each range-checked once in 12-bit
    # or 8-bit windows and rebuilding u. Returned: bytes 7-15 moved to 0 (x); byte 15 (p5); bytes 0-7 moved to 1
    # (wv); bytes 5-8 and 8-13 moved to 0, then 13-16 moved to 0 in the high limb (f); bytes 0-5 moved to 3 (v).
    w = StackBuf(14)
    hint_windows_exponent(w, u, 0, 12, 2, 0)
    hint_windows_exponent(w, u, 24, 8, 5, 2)
    hint_windows_exponent(w, u, 64, 12, 2, 7)
    hint_windows_exponent(w, u, 88, 8, 5, 9)
    w0 = w[0]
    w1 = w[1]
    w2 = w[2]
    w3 = w[3]
    w4 = w[4]
    w5 = w[5]
    w6 = w[6]
    w7 = w[7]
    w8 = w[8]
    w9 = w[9]
    w10 = w[10]
    w11 = w[11]
    w12 = w[12]
    w13 = w[13]
    assert log(w0) < 4096
    assert log(w1) < 4096
    assert log(w2) < 256
    assert log(w3) < 256
    assert log(w4) < 256
    assert log(w5) < 256
    assert log(w6) < 256
    assert log(w7) < 4096
    assert log(w8) < 4096
    assert log(w9) < 256
    assert log(w10) < 256
    assert log(w11) < 256
    assert log(w12) < 256
    assert log(w13) < 256
    p0 = tab[w0] + tab[w1] * GEN ** 12 + tab[w2] * GEN ** 24 + tab[w3] * GEN ** 32
    p1 = tab[w4] + tab[w5] * GEN ** 8
    p2 = tab[w6]
    p3 = tab[w7] + tab[w8] * GEN ** 12 + tab[w9] * GEN ** 24 + tab[w10] * GEN ** 32
    p4 = tab[w11] + tab[w12] * GEN ** 8
    p5 = tab[w13]
    assert p0 + p1 * GEN ** 40 + p2 * GEN ** 56 + Y_TOWER * (p3 + p4 * GEN ** 40 + p5 * GEN ** 56) == u
    x = p2 + p3 * GEN ** 8 + p4 * GEN ** 48
    wv = p0 * GEN ** 8 + p1 * GEN ** 48
    f = p1 + p2 * GEN ** 16 + p3 * GEN ** 24 + Y_TOWER * (p4 + p5 * GEN ** 16)
    v = p0 * GEN ** 24
    return x, p5, wv, f, v


def fx_differ(a0, a1, a2, a3, b0, b1, b2, b3):
    # The 64-byte values (a0..a3) and (b0..b3) differ: in the cell the hinted bits name, its difference inverted.
    s = StackBuf(4)
    hint_witness(s[0:4], "rl_sel")
    for k in unroll(0, 4):
        assert s[k] * s[k] == s[k]
    assert s[0] + s[1] + s[2] + s[3] == 1
    t = s[0] * (a0 + b0) + s[1] * (a1 + b1) + s[2] * (a2 + b2) + s[3] * (a3 + b3)
    iv = hint_witness("rl_inv")
    assert t * iv == 1
    return


def fx_release():
    # Research build: the fact F_rel of a faucet claimant's reserve release at its address. From one copy of its
    # 201,868 bytes, as the cells of its address's message: that address, the digest the claimant signs (the body),
    # the digest the entry's AK signs (the entry's body) and the entry's authority evidence's address. The cells
    # the other three messages read are cut once into pieces (fx_cut) that make all three; the release's signature,
    # which only the address reads, is not cut. The fields as Core's encoding places them, by the template: the
    # network's reserve, generation 1, the payout, position 1, a counter of 1, the lengths. Checked as
    # release_constructible and claimant_entitled check them from R_0 of the reserve under the set it names: the
    # parent root R_0, the claimant's device id the recipient's, the entry naming the recipient and the claimant's
    # key and AttA, the entry's three keys distinct. Its two signatures are owed, and the entry's authority evidence.
    tab = fo_table()
    d1 = HeapBuf(1776)
    d2 = HeapBuf(192)
    d3 = HeapBuf(32)
    d4 = HeapBuf(16)
    w1e = HeapBuf(1776)
    w2e = HeapBuf(192)
    w3e = HeapBuf(32)
    w4e = HeapBuf(16)
    u = HeapBuf(12672)
    xb = HeapBuf(9500)
    pb = HeapBuf(9500)
    wb = HeapBuf(9500)
    fb = HeapBuf(9500)
    vb = HeapBuf(9500)
    bm = HeapBuf(9536)
    cm = HeapBuf(6400)
    dm = HeapBuf(6272)
    cha = HeapBuf(396)
    chb = HeapBuf(298)
    chc = HeapBuf(200)
    chd = HeapBuf(196)
    ct = HeapBuf(198)
    hbb = HeapBuf(48)
    hbc = HeapBuf(32)
    hbd = HeapBuf(48)
    hlb = HeapBuf(16)
    hlc = HeapBuf(16)
    hld = HeapBuf(16)
    om = HeapBuf(80)
    im = HeapBuf(106)
    r0m = HeapBuf(172)
    fab = HeapBuf(28)
    sta = HeapBuf(BS_SW)
    stb = HeapBuf(BS_SW)
    hint_witness(d1[0:1776], "rl_w1")
    hint_witness(d2[0:192], "rl_w2")
    hint_witness(d3[0:32], "rl_w3")
    hint_witness(d4[0:16], "rl_w4")
    fx_bytes(tab, d1, w1e, 1776)
    fx_bytes(tab, d2, w2e, 192)
    fx_bytes(tab, d3, w3e, 32)
    fx_bytes(tab, d4, w4e, 16)
    for i in unroll(0, len(RL_W1_AT)):
        assert w1e[GEN ** RL_W1_AT[i]] == RL_W1_IS[i]
    for i in unroll(0, len(RL_W2_AT)):
        assert w2e[GEN ** RL_W2_AT[i]] == RL_W2_IS[i]
    for i in unroll(0, len(RL_W3_AT)):
        assert w3e[GEN ** RL_W3_AT[i]] == RL_W3_IS[i]
    for i in unroll(0, len(RL_W4_AT)):
        assert w4e[GEN ** RL_W4_AT[i]] == RL_W4_IS[i]
    # The address's message: the windows' cells, and the cells between them hinted.
    for i in unroll(0, 111):
        u[GEN ** i] = ef_cell(w1e, 16 * i)
    hint_witness(u[111:6376], "rl_cells")
    for i in unroll(0, 12):
        u[GEN ** (6376 + i)] = ef_cell(w2e, 16 * i)
    hint_witness(u[6388:9501], "rl_cells")
    u[GEN ** 9501] = ef_cell(w3e, 0)
    u[GEN ** 9502] = ef_cell(w3e, 16)
    hint_witness(u[9503:12618], "rl_cells")
    u[GEN ** 12618] = ef_cell(w4e, 0)
    for i in unroll(12619, 12672):
        u[GEN ** i] = 0
    # Cells 2 to 9501, cut once.
    ub = u * GEN ** 2
    for xi in mul_range(1, GEN ** 9500):
        x, p5, wv, f, v = fx_cut(tab, ub[xi])
        xb[xi] = x
        pb[xi] = p5
        wb[xi] = wv
        fb[xi] = f
        vb[xi] = v
    # The body's signing message: 35 + 152,004 bytes, 149 chunks; its byte b is the address message's b - 1.
    for i in unroll(0, 35):
        hbb[GEN ** i] = RL_TAG_B[i]
    for i in unroll(35, 48):
        hbb[GEN ** i] = w1e[GEN ** (i - 1)]
    for i in unroll(0, 3):
        bm[GEN ** i] = ef_cell(hbb, 16 * i)
    bb = bm * GEN ** 3
    for xi in mul_range(1, GEN ** 9499):
        bb[xi] = pb[xi] + wb[xi * GEN] + Y_TOWER * xb[xi * GEN]
    for i in unroll(0, 7):
        hlb[GEN ** i] = w3e[GEN ** (15 + i)]
    for i in unroll(7, 16):
        hlb[GEN ** i] = 0
    bm[GEN ** 9502] = ef_cell(hlb, 0)
    for i in unroll(9503, 9536):
        bm[GEN ** i] = 0
    # The entry's signing message: 30 + 101,821 bytes, 100 chunks; its byte c is the address message's c + 327.
    for i in unroll(0, 30):
        hbc[GEN ** i] = RL_TAG_C[i]
    hbc[GEN ** 30] = w1e[GEN ** 357]
    hbc[GEN ** 31] = w1e[GEN ** 358]
    cm[GEN ** 0] = ef_cell(hbc, 0)
    cm[GEN ** 1] = ef_cell(hbc, 16)
    cb = cm * GEN ** 2
    x20 = xb * GEN ** 20
    p20 = pb * GEN ** 20
    w20 = wb * GEN ** 20
    for xi in mul_range(1, GEN ** 6363):
        cb[xi] = x20[xi] + Y_TOWER * (p20[xi] + w20[xi * GEN])
    for i in unroll(0, 11):
        hlc[GEN ** i] = w2e[GEN ** (151 + i)]
    for i in unroll(11, 16):
        hlc[GEN ** i] = 0
    cm[GEN ** 6365] = ef_cell(hlc, 0)
    for i in unroll(6366, 6400):
        cm[GEN ** i] = 0
    # The entry's evidence's address message: 35 + 100,294 bytes, 98 chunks; its byte d is the address message's
    # d + 1,717.
    for i in unroll(0, 35):
        hbd[GEN ** i] = RL_TAG_D[i]
    for i in unroll(35, 48):
        hbd[GEN ** i] = w1e[GEN ** (i + 1717)]
    for i in unroll(0, 3):
        dm[GEN ** i] = ef_cell(hbd, 16 * i)
    db = dm * GEN ** 3
    f108 = fb * GEN ** 108
    v108 = vb * GEN ** 108
    for xi in mul_range(1, GEN ** 6267):
        db[xi] = f108[xi] + Y_TOWER * v108[xi * GEN]
    for i in unroll(0, 9):
        hld[GEN ** i] = w2e[GEN ** (21 + i)]
    for i in unroll(9, 16):
        hld[GEN ** i] = 0
    dm[GEN ** 6270] = ef_cell(hld, 0)
    dm[GEN ** 6271] = 0
    # The four hashes.
    for c in unroll(0, 198):
        ct[GEN ** c] = c
    fx_chunks(u, cha, ct, 197, 3, 42)
    fx_chunks(bm, chb, ct, 148, 8, 39)
    fx_chunks(cm, chc, ct, 99, 8, 27)
    fx_chunks(dm, chd, ct, 97, 16, 41)
    a0 = fx_tree(cha, 0, 5)
    a1 = fx_tree(cha, 32, 5)
    a2 = fx_tree(cha, 64, 5)
    a3 = fx_tree(cha, 96, 5)
    a4 = fx_tree(cha, 128, 5)
    a5 = fx_tree(cha, 160, 5)
    a6 = fx_tree(cha, 192, 2)
    a7 = fx_tree(cha, 196, 1)
    a01 = fx_parent(a0[0], a0[1], a1[0], a1[1], 0)
    a23 = fx_parent(a2[0], a2[1], a3[0], a3[1], 0)
    a03 = fx_parent(a01[0], a01[1], a23[0], a23[1], 0)
    a45 = fx_parent(a4[0], a4[1], a5[0], a5[1], 0)
    a67 = fx_parent(a6[0], a6[1], a7[0], a7[1], 0)
    a47 = fx_parent(a45[0], a45[1], a67[0], a67[1], 0)
    inner = fx_parent(a03[0], a03[1], a47[0], a47[1], 1)
    b0 = fx_tree(chb, 0, 5)
    b1 = fx_tree(chb, 32, 5)
    b2 = fx_tree(chb, 64, 5)
    b3 = fx_tree(chb, 96, 5)
    b4 = fx_tree(chb, 128, 4)
    b5 = fx_tree(chb, 144, 2)
    b01 = fx_parent(b0[0], b0[1], b1[0], b1[1], 0)
    b23 = fx_parent(b2[0], b2[1], b3[0], b3[1], 0)
    b03 = fx_parent(b01[0], b01[1], b23[0], b23[1], 0)
    b56 = fx_parent(b5[0], b5[1], chb[GEN ** 296], chb[GEN ** 297], 0)
    b46 = fx_parent(b4[0], b4[1], b56[0], b56[1], 0)
    rsd = fx_parent(b03[0], b03[1], b46[0], b46[1], 1)
    c0 = fx_tree(chc, 0, 5)
    c1 = fx_tree(chc, 32, 5)
    c2 = fx_tree(chc, 64, 5)
    c3 = fx_tree(chc, 96, 2)
    c01 = fx_parent(c0[0], c0[1], c1[0], c1[1], 0)
    c23 = fx_parent(c2[0], c2[1], c3[0], c3[1], 0)
    esd = fx_parent(c01[0], c01[1], c23[0], c23[1], 1)
    e0 = fx_tree(chd, 0, 5)
    e1 = fx_tree(chd, 32, 5)
    e2 = fx_tree(chd, 64, 5)
    e01 = fx_parent(e0[0], e0[1], e1[0], e1[1], 0)
    e3 = fx_parent(chd[GEN ** 192], chd[GEN ** 193], chd[GEN ** 194], chd[GEN ** 195], 0)
    e23 = fx_parent(e2[0], e2[1], e3[0], e3[1], 0)
    eaddr = fx_parent(e01[0], e01[1], e23[0], e23[1], 1)
    # The release's address: immutable_addr over the namespace and that digest.
    for i in unroll(0, 48):
        om[GEN ** i] = RL_TAG_OUT[i]
    fo_put32(tab, om, 48, inner[0], inner[1])
    ad0, ad1 = fo_hash(om, 80)
    # release_constructible from R_0 of the reserve under the set the release names.
    for i in unroll(0, 108):
        r0m[GEN ** i] = RL_R0[i]
    ef_copy(r0m, 108, w1e, 213, 32)
    for i in unroll(140, 172):
        r0m[GEN ** i] = RL_R0[i]
    q0, q1 = fo_hash(r0m, 172)
    ef_same32(w1e, 70, q0, q1)
    # The claimant's device id is the recipient's; the entry names the recipient, the key and the AttA.
    for i in unroll(0, 10):
        im[GEN ** i] = AU_TAG_DEVID[i]
    ef_copy(im, 10, w1e, 251, 64)
    ef_copy(im, 74, w1e, 317, 32)
    dv0, dv1 = fo_hash(im, 106)
    ef_same32(w1e, 143, dv0, dv1)
    for i in unroll(0, 32):
        assert w1e[GEN ** (359 + i)] == w1e[GEN ** (109 + i)]
        assert w1e[GEN ** (393 + i)] == w1e[GEN ** (143 + i)]
        assert w1e[GEN ** (493 + i)] == w1e[GEN ** (317 + i)]
    for i in unroll(0, 64):
        assert w1e[GEN ** (427 + i)] == w1e[GEN ** (251 + i)]
    # The entry's three keys distinct: the first-inbox lock and the cell lock from the AK, and from each other.
    k0 = ef_cell(w1e, 427)
    k1 = ef_cell(w1e, 443)
    k2 = ef_cell(w1e, 459)
    k3 = ef_cell(w1e, 475)
    i0 = ef_cell(w2e, 32)
    i1 = ef_cell(w2e, 48)
    i2 = ef_cell(w2e, 64)
    i3 = ef_cell(w2e, 80)
    l0 = ef_cell(w2e, 98)
    l1 = ef_cell(w2e, 114)
    l2 = ef_cell(w2e, 130)
    l3 = ef_cell(w2e, 146)
    fx_differ(i0, i1, i2, i3, k0, k1, k2, k3)
    fx_differ(l0, l1, l2, l3, k0, k1, k2, k3)
    fx_differ(l0, l1, l2, l3, i0, i1, i2, i3)
    # F_rel.
    fab[1] = FX_KREL0
    fab[GEN] = FX_KREL1
    fab[GEN ** 2] = ad0
    fab[GEN ** 3] = ad1
    fab[GEN ** 4] = ef_cell(w1e, 109)
    fab[GEN ** 5] = ef_cell(w1e, 125)
    fab[GEN ** 6] = ef_cell(w1e, 143)
    fab[GEN ** 7] = ef_cell(w1e, 159)
    fab[GEN ** 8] = ef_cell(w1e, 179)
    fab[GEN ** 9] = ef_cell(w1e, 195)
    fab[GEN ** 10] = ef_cell(w1e, 213)
    fab[GEN ** 11] = ef_cell(w1e, 229)
    fab[GEN ** 12] = k0
    fab[GEN ** 13] = k1
    fab[GEN ** 14] = k2
    fab[GEN ** 15] = k3
    fab[GEN ** 16] = eaddr[0]
    fab[GEN ** 17] = eaddr[1]
    fab[GEN ** 18] = ef_cell(w1e, 1716)
    fab[GEN ** 19] = ef_cell(w1e, 1732)
    fab[GEN ** 20] = rsd[0]
    fab[GEN ** 21] = rsd[1]
    fab[GEN ** 22] = esd[0]
    fab[GEN ** 23] = esd[1]
    # The release's and the entry's signatures' digests, from the very bytes the address hashed.
    bt = bs_table()
    x0, x1 = fx_sig_digest(bt, u, GEN ** RL_SIG_AT, sta)
    y0, y1 = fx_sig_digest(bt, u, GEN ** RL_ESIG_AT, stb)
    fab[GEN ** 24] = x0
    fab[GEN ** 25] = x1
    fab[GEN ** 26] = y0
    fab[GEN ** 27] = y1
    f = ef_chunk(fab, 0, GEN ** 7, 64, 10)
    return f


def fx_facts(cv, ncg, own, stride: Const, off: Const):
    # A facts node: the lists of up to FX_KIDS facts children (each child's facts hinted and replayed from the empty
    # list to the digest it states), then up to FX_SPX signatures it verifies; it states the list of them all.
    lb = HeapBuf(2 * (FX_KIDS + FX_SPX) + 14)
    so = HeapBuf(16)
    rbs = HeapBuf(FX_KIDS * 2 * (FX_MAX + 1))
    cbs = HeapBuf(FX_KIDS * 2 * (FX_MAX + 1))
    sb = HeapBuf(FX_SPX * 12)
    sgo = HeapBuf(FX_SPX * 3118)
    sts = HeapBuf(FX_SPX * BS_SW)
    mms = HeapBuf(FX_SPX * 16)
    xcs = HeapBuf(FX_SPX * FX_XCELLS)
    lb[1] = FX_L0_0
    lb[GEN] = FX_L0_1
    for c in unroll(0, FX_KIDS):
        on = hint_witness("fx_kid_on")
        assert on * on == on
        rb = rbs * GEN ** (c * 2 * (FX_MAX + 1))
        cb = cbs * GEN ** (c * 2 * (FX_MAX + 1))
        if on == 1:
            xc = hint_witness("fx_kid")
            assert ncg != 1
            assert log(xc) < log(ncg)
            kid = cv * xc ** stride * GEN ** off
            assert kid[GEN ** 0] == 4
            nk = hint_witness("fx_count")
            assert log(nk) < FX_MAX + 1
            rb[1] = FX_L0_0
            rb[GEN] = FX_L0_1
            cb[1] = lb[GEN ** (2 * c)]
            cb[GEN] = lb[GEN ** (2 * c + 1)]
            for jg in mul_range(1, nk):
                f = StackBuf(2)
                hint_witness(f, "fx_fact")
                j2 = jg * jg
                r0, r1 = fx_append(rb[j2], rb[j2 * GEN], f[0], f[1])
                rb[j2 * GEN ** 2] = r0
                rb[j2 * GEN ** 3] = r1
                c0, c1 = fx_append(cb[j2], cb[j2 * GEN], f[0], f[1])
                cb[j2 * GEN ** 2] = c0
                cb[j2 * GEN ** 3] = c1
            k2 = nk * nk
            assert rb[k2] == kid[GEN ** 2]
            assert rb[k2 * GEN] == kid[GEN ** 3]
            lb[GEN ** (2 * c + 2)] = cb[k2]
            lb[GEN ** (2 * c + 3)] = cb[k2 * GEN]
        else:
            lb[GEN ** (2 * c + 2)] = lb[GEN ** (2 * c)]
            lb[GEN ** (2 * c + 3)] = lb[GEN ** (2 * c + 1)]
    tab = sx_tables()
    bt = bs_table()
    for s in unroll(0, FX_SPX):
        on = hint_witness("fx_spx_on")
        assert on * on == on
        at = 2 * (FX_KIDS + s)
        if on == 1:
            # The signature's fact names its key, its message (a 32-byte one, or the BLAKE3 of the whole operation it
            # signs) and the digest of its bytes, hashed from the very cells the check verified and wrote out.
            wh = hint_witness("fx_spx_whole")
            assert wh * wh == wh
            pk = StackBuf(4)
            hint_witness(pk, "sx_pk")
            so = sgo * GEN ** (3118 * s)
            so[1] = 0
            so[GEN ** 3117] = 0
            b = sb * GEN ** (12 * s)
            if wh == 1:
                mm = mms * GEN ** (16 * s)
                hint_witness(mm[0:FX_MCELLS], "sx_msg")
                for k in unroll(FX_MCELLS, 16):
                    mm[GEN ** k] = 0
                xc = xcs * GEN ** (FX_XCELLS * s)
                for k in unroll(0, FX_MCELLS):
                    xc[GEN ** (6 + k)] = mm[GEN ** k]
                for k in unroll(FX_MCELLS, FX_XCELLS - 6):
                    xc[GEN ** (6 + k)] = 0
                sx_verify_x(tab, pk[0], pk[1], pk[2], pk[3], xc, so, FX_XNBLK, FX_XLAST)
                mo = ef_chunk(mm, 0, GEN ** FX_MBLK, FX_MLAST, 10)
                b[1] = FX_KMSG0
                b[GEN] = FX_KMSG1
                b[GEN ** 6] = mo[0]
                b[GEN ** 7] = mo[1]
            else:
                m = StackBuf(2)
                hint_witness(m, "sx_msg")
                sx_verify(tab, pk[0], pk[1], pk[2], pk[3], m[0], m[1], so)
                b[1] = FX_KSPX0
                b[GEN] = FX_KSPX1
                b[GEN ** 6] = m[0]
                b[GEN ** 7] = m[1]
            for k in unroll(0, 4):
                b[GEN ** (2 + k)] = pk[k]
            st = sts * GEN ** (BS_SW * s)
            for i in unroll(0, BS_SW):
                st[GEN ** i] = BS_SIG0[i]
            s1 = bs_absorb(bt, st, so, GEN ** 16, GEN ** 49856)
            d = bs_final(bt, s1)
            b[GEN ** 8] = d[0]
            b[GEN ** 9] = d[1]
            b[GEN ** 10] = 0
            b[GEN ** 11] = 0
            o = ef_chunk(b, 0, GEN ** 3, 32, 10)
            n0, n1 = fx_append(lb[GEN ** at], lb[GEN ** (at + 1)], o[0], o[1])
            lb[GEN ** (at + 2)] = n0
            lb[GEN ** (at + 3)] = n1
        else:
            lb[GEN ** (at + 2)] = lb[GEN ** at]
            lb[GEN ** (at + 3)] = lb[GEN ** (at + 1)]
    # The authority evidence's fact, last.
    au = hint_witness("fx_auth_on")
    assert au * au == au
    if au == 1:
        fa = fx_authority()
        a0, a1 = fx_append(lb[GEN ** (2 * (FX_KIDS + FX_SPX))], lb[GEN ** (2 * (FX_KIDS + FX_SPX) + 1)], fa[0], fa[1])
        lb[GEN ** (2 * (FX_KIDS + FX_SPX) + 2)] = a0
        lb[GEN ** (2 * (FX_KIDS + FX_SPX) + 3)] = a1
    else:
        lb[GEN ** (2 * (FX_KIDS + FX_SPX) + 2)] = lb[GEN ** (2 * (FX_KIDS + FX_SPX))]
        lb[GEN ** (2 * (FX_KIDS + FX_SPX) + 3)] = lb[GEN ** (2 * (FX_KIDS + FX_SPX) + 1)]
    # The successor evidence's fact, after it.
    su = hint_witness("fx_succ_on")
    assert su * su == su
    if su == 1:
        fs = fx_successor()
        s0, s1 = fx_append(lb[GEN ** (2 * (FX_KIDS + FX_SPX) + 2)], lb[GEN ** (2 * (FX_KIDS + FX_SPX) + 3)], fs[0], fs[1])
        lb[GEN ** (2 * (FX_KIDS + FX_SPX) + 4)] = s0
        lb[GEN ** (2 * (FX_KIDS + FX_SPX) + 5)] = s1
    else:
        lb[GEN ** (2 * (FX_KIDS + FX_SPX) + 4)] = lb[GEN ** (2 * (FX_KIDS + FX_SPX) + 2)]
        lb[GEN ** (2 * (FX_KIDS + FX_SPX) + 5)] = lb[GEN ** (2 * (FX_KIDS + FX_SPX) + 3)]
    # A faucet claim's successor evidence's fact, after it.
    fs_on = hint_witness("fx_fsucc_on")
    assert fs_on * fs_on == fs_on
    if fs_on == 1:
        ff = fx_faucet_successor()
        q0, q1 = fx_append(lb[GEN ** (2 * (FX_KIDS + FX_SPX) + 4)], lb[GEN ** (2 * (FX_KIDS + FX_SPX) + 5)], ff[0], ff[1])
        lb[GEN ** (2 * (FX_KIDS + FX_SPX) + 6)] = q0
        lb[GEN ** (2 * (FX_KIDS + FX_SPX) + 7)] = q1
    else:
        lb[GEN ** (2 * (FX_KIDS + FX_SPX) + 6)] = lb[GEN ** (2 * (FX_KIDS + FX_SPX) + 4)]
        lb[GEN ** (2 * (FX_KIDS + FX_SPX) + 7)] = lb[GEN ** (2 * (FX_KIDS + FX_SPX) + 5)]
    # A reserve release's fact, after it.
    rl_on = hint_witness("fx_rel_on")
    assert rl_on * rl_on == rl_on
    if rl_on == 1:
        fr = fx_release()
        q0, q1 = fx_append(lb[GEN ** (2 * (FX_KIDS + FX_SPX) + 6)], lb[GEN ** (2 * (FX_KIDS + FX_SPX) + 7)], fr[0], fr[1])
        lb[GEN ** (2 * (FX_KIDS + FX_SPX) + 8)] = q0
        lb[GEN ** (2 * (FX_KIDS + FX_SPX) + 9)] = q1
    else:
        lb[GEN ** (2 * (FX_KIDS + FX_SPX) + 8)] = lb[GEN ** (2 * (FX_KIDS + FX_SPX) + 6)]
        lb[GEN ** (2 * (FX_KIDS + FX_SPX) + 9)] = lb[GEN ** (2 * (FX_KIDS + FX_SPX) + 7)]
    # A credit's source, after it: a carry child owing nothing (discharged), whose cells name the payer's network,
    # genesis, device, position, terms, authority fact and keys.
    so_on = hint_witness("fx_src_on")
    assert so_on * so_on == so_on
    if so_on == 1:
        xs = hint_witness("fx_src")
        assert ncg != 1
        assert log(xs) < log(ncg)
        car = cv * xs ** stride * GEN ** off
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
        so[GEN ** 12] = car[GEN ** 24]
        so[GEN ** 13] = car[GEN ** 25]
        so[GEN ** 14] = car[GEN ** 36]
        so[GEN ** 15] = car[GEN ** 37]
        fq = ef_chunk(so, 0, GEN ** 4, 64, 10)
        q0, q1 = fx_append(lb[GEN ** (2 * (FX_KIDS + FX_SPX) + 8)], lb[GEN ** (2 * (FX_KIDS + FX_SPX) + 9)], fq[0], fq[1])
        lb[GEN ** (2 * (FX_KIDS + FX_SPX) + 10)] = q0
        lb[GEN ** (2 * (FX_KIDS + FX_SPX) + 11)] = q1
    else:
        lb[GEN ** (2 * (FX_KIDS + FX_SPX) + 10)] = lb[GEN ** (2 * (FX_KIDS + FX_SPX) + 8)]
        lb[GEN ** (2 * (FX_KIDS + FX_SPX) + 11)] = lb[GEN ** (2 * (FX_KIDS + FX_SPX) + 9)]
    # Research build: an acceptance bundle's fact, last: a child that is a run of the bundle's segments from its
    # first byte to its last (bundle_seg.py), whose end is the acceptance fact.
    ac_on = hint_witness("fx_acc_on")
    assert ac_on * ac_on == ac_on
    if ac_on == 1:
        xa = hint_witness("fx_acc")
        assert ncg != 1
        assert log(xa) < log(ncg)
        bk = cv * xa ** stride * GEN ** off
        assert bk[GEN ** 0] == 5
        assert bk[GEN ** 6] == 1
        assert bk[GEN ** 7] == 1
        q0, q1 = fx_append(lb[GEN ** (2 * (FX_KIDS + FX_SPX) + 10)], lb[GEN ** (2 * (FX_KIDS + FX_SPX) + 11)], bk[GEN ** 4], bk[GEN ** 5])
        lb[GEN ** (2 * (FX_KIDS + FX_SPX) + 12)] = q0
        lb[GEN ** (2 * (FX_KIDS + FX_SPX) + 13)] = q1
    else:
        lb[GEN ** (2 * (FX_KIDS + FX_SPX) + 12)] = lb[GEN ** (2 * (FX_KIDS + FX_SPX) + 10)]
        lb[GEN ** (2 * (FX_KIDS + FX_SPX) + 13)] = lb[GEN ** (2 * (FX_KIDS + FX_SPX) + 11)]
    own[GEN ** 0] = 4
    own[GEN ** 1] = 0
    own[GEN ** 2] = lb[GEN ** (2 * (FX_KIDS + FX_SPX) + 12)]
    own[GEN ** 3] = lb[GEN ** (2 * (FX_KIDS + FX_SPX) + 13)]
    for i in unroll(4, 38):
        own[GEN ** i] = 0
    return


def fx_discharge(cv, ncg, own, stride: Const, off: Const):
    # A carry child and a facts child whose list is exactly what the carry owes: the carry, owing nothing.
    xc = hint_witness("dc_carry")
    xf = hint_witness("dc_facts")
    assert ncg != 1
    assert log(xc) < log(ncg)
    assert log(xf) < log(ncg)
    car = cv * xc ** stride * GEN ** off
    fac = cv * xf ** stride * GEN ** off
    assert car[GEN ** 0] == 3
    assert fac[GEN ** 0] == 4
    assert fac[GEN ** 2] == car[GEN ** 32]
    assert fac[GEN ** 3] == car[GEN ** 33]
    for i in unroll(0, 32):
        own[GEN ** i] = car[GEN ** i]
    own[GEN ** 32] = 0
    own[GEN ** 33] = 0
    own[GEN ** 34] = car[GEN ** 34]
    own[GEN ** 35] = car[GEN ** 35]
    own[GEN ** 36] = car[GEN ** 36]
    own[GEN ** 37] = car[GEN ** 37]
    return


def main():
    # The carry alone, its step's statement and digest given: published, BLAKE3 of the carry's 38 cells.
    step = HeapBuf(38)
    carry = HeapBuf(40)
    hint_witness(step[0:38], "ef_step")
    sd = StackBuf(2)
    hint_witness(sd, "ef_step_digest")
    tab = fo_table()
    ef_carry(tab, step, sd[0], sd[1], carry)
    carry[GEN ** 38] = 0
    carry[GEN ** 39] = 0
    o = ef_chunk(carry, 0, GEN ** 10, 32, 10)
    pub = GEN ** 0
    pub[1] = o[0]
    pub[GEN] = o[1]
    return

