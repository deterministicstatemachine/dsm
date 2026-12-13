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
# The claim's first 294 bytes are hinted byte by byte (the fields are read there). Its signature S1 is in no stream of
# its own: the claim's id reads it from the cells its check writes.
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
# fact's kind keys; the native token's policy commit, two cells: the one asset the step program credits (its
# ES_COMMIT), which a credit's carry names as the asset of the payee's own operation.
EF_TAG_CREDIT = EF_TAG_CREDIT_PLACEHOLDER
FX_KCSUCC0 = FX_KCSUCC0_PLACEHOLDER
FX_KCSUCC1 = FX_KCSUCC1_PLACEHOLDER
FX_KSRC0 = FX_KSRC0_PLACEHOLDER
FX_KSRC1 = FX_KSRC1_PLACEHOLDER
FX_ERA0 = FX_ERA0_PLACEHOLDER
FX_ERA1 = FX_ERA1_PLACEHOLDER
FX_KSUCC0 = FX_KSUCC0_PLACEHOLDER
FX_KSUCC1 = FX_KSUCC1_PLACEHOLDER
# Facts (crates/vault_step/src/facts.rs): the empty list's digest, two cells; a 64-byte message hashed alone
# (CHUNK_START | CHUNK_END | ROOT); a facts node's facts children, and the most facts a child's list replays.
FX_L0_0 = FX_L0_0_PLACEHOLDER
FX_L0_1 = FX_L0_1_PLACEHOLDER
FX_MD_64 = (64 + 11 * TWO_32) * Y_TOWER
# Where each signature a program hashes sits in the message it holds (econ_final_program::*_SIG_AT pins them against
# Core's vectors): the authority evidence's delegation and transition, the successor evidence's device signature (a
# transfer's, a faucet claim's), the release's own and its entry's, and the claim's in the claim.
AU_SIG1_AT = AU_SIG1_AT_PLACEHOLDER
AU_SIG2_AT = AU_SIG2_AT_PLACEHOLDER
SU_S2_AT = SU_S2_AT_PLACEHOLDER
SF_S2_AT = SF_S2_AT_PLACEHOLDER
RL_SIG_AT = RL_SIG_AT_PLACEHOLDER
RL_ESIG_AT = RL_ESIG_AT_PLACEHOLDER
EF_S1_AT = EF_S1_AT_PLACEHOLDER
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
SU_TAG_OP = SU_TAG_OP_PLACEHOLDER
# The same regions of evidence whose operation carries an OnlineChecked authority policy (74 bytes after its
# signature): econ_final_program::successor_templates(74).
SV_OH_AT = SV_OH_AT_PLACEHOLDER
SV_OH_IS = SV_OH_IS_PLACEHOLDER
SV_OT_AT = SV_OT_AT_PLACEHOLDER
SV_OT_IS = SV_OT_IS_PLACEHOLDER
SV_TH_AT = SV_TH_AT_PLACEHOLDER
SV_TH_IS = SV_TH_IS_PLACEHOLDER
SV_TT_AT = SV_TT_AT_PLACEHOLDER
SV_TT_IS = SV_TT_IS_PLACEHOLDER
SV_AH_AT = SV_AH_AT_PLACEHOLDER
SV_AH_IS = SV_AH_IS_PLACEHOLDER
SV_AT_AT = SV_AT_AT_PLACEHOLDER
SV_AT_IS = SV_AT_IS_PLACEHOLDER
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
RL_HEAD = RL_HEAD_PLACEHOLDER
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
# The claim's fixed bytes: its header, the body's envelope, the algorithm and key length, the signature's header.
EF_FIXED_AT = [0, 1, 2, 3, 4, 5, 6, 175, 176, 177, 178, 179, 180, 277, 278, 279, 280]
EF_FIXED = [10, 146, 2, 0, 27, 0, 2, 0, 2, 0, 0, 0, 64, 18, 192, 133, 3]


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

def ef_carry(step, sd0, sd1, carry):
    # The window tables are read at TAB (spx256f.py), T_0 the plain one.
    cm = HeapBuf(EF_PREFIX)
    dm = HeapBuf(128)
    km = HeapBuf(128)
    ep = HeapBuf(400)
    im = HeapBuf(128)
    ip = HeapBuf(32)
    ct = HeapBuf(50)
    ich = HeapBuf(98)
    sgm = HeapBuf(320)
    om = HeapBuf(544)
    fab = HeapBuf(28)
    fub = HeapBuf(16)
    fm = HeapBuf(465)
    frb = HeapBuf(24)
    oh = HeapBuf(2)
    ov = HeapBuf(16)
    au = HeapBuf(12)
    crm = HeapBuf(600)
    crv = HeapBuf(10)
    kpv = HeapBuf(20)
    aav = HeapBuf(16)
    fpa = HeapBuf(28)
    fso = HeapBuf(16)
    fcs = HeapBuf(24)
    # The step it merges: a step, never a carry.
    assert step[GEN ** 0] == 2

    # ---- the claim's first 294 bytes, byte by byte; its fixed bytes; its device id.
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

    # ---- K = H(root-key tag, G || DevID || q), with G, DevID and q the claim's own: the claim's cells below are laid
    # out as a copy's (tag, header naming K, claim), so that the claim's own chunks fall on whole cells.
    for k in unroll(0, len(EF_TAG_ROOT_KEY)):
        km[GEN ** (0 + k)] = EF_TAG_ROOT_KEY[k]
    ef_copy(km, len(EF_TAG_ROOT_KEY), cm, 7, 72)
    k0, k1 = fo_hash(km, len(EF_TAG_ROOT_KEY) + 72)
    # ---- the claim's head, laid out as a copy's (the tag, the header naming K, the claim's first 294 bytes).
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
    ep[GEN ** (102 + 1)] = 217
    ep[GEN ** (102 + 2)] = 135
    ep[GEN ** (102 + 3)] = 3
    ef_copy(ep, 106, cm, 0, EF_PREFIX)

    # ---- S1: the claim's key signed the claim's signing digest of the claim's body. The signature is the claim's
    # last 49,856 bytes; its check writes the signature it verified to the cells the claim id then reads.
    for k in unroll(0, len(EF_TAG_SIGN)):
        sgm[GEN ** k] = EF_TAG_SIGN[k]
    ef_copy(sgm, len(EF_TAG_SIGN), cm, 3, 274)
    sg0, sg1 = fo_hash(sgm, len(EF_TAG_SIGN) + 274)
    ky = StackBuf(4)
    for k in unroll(0, 4):
        ky[k] = ef_cell(cm, 181 + 16 * k)
    sb = fx_srcbuf(3116)
    sx_verify(ky[0], ky[1], ky[2], ky[3], sg0, sg1, sb * GEN ** 3)

    # ---- the claim's id: I = the entry tag || the claim, 49 chunks. Its own cells are the tag and the claim's
    # bytes before the signature (the head's from its byte 112: I's byte 32 on), zero under the signature, which
    # runs from I's byte EF_S1_AT - 80 to its end and is read in place (fx_hash1): im holds chunk 0 and chunk 48.
    for k in unroll(0, len(EF_TAG_ENTRY)):
        ip[GEN ** (0 + k)] = EF_TAG_ENTRY[k]
    ef_copy(ip, 26, cm, 0, 6)
    for c in unroll(0, 50):
        ct[GEN ** c] = c
    im[1] = ef_cell(ip, 0)
    im[GEN] = ef_cell(ip, 16)
    for c in unroll(2, (EF_S1_AT - 80) // 16):
        im[GEN ** c] = ef_cell(ep, 16 * (c + 5))
    im[GEN ** ((EF_S1_AT - 80) // 16)] = fx_value(ep, 16 * ((EF_S1_AT - 80) // 16) + 80, (EF_S1_AT - 80) % 16)
    for c in unroll((EF_S1_AT - 80) // 16 + 1, 64):
        im[GEN ** c] = 0
    for c in unroll(64, 128):
        im[GEN ** c] = 0
    fx_hash1(im, ich, ct, EF_S1_AT - 80 + 49856, sb, EF_S1_AT - 80, 3116)
    ia = ef_subtree(ich, 0, 5)
    ibt = ef_subtree(ich, 32, 4)
    ir = ef_parent(ibt[0], ibt[1], ich[GEN ** 96], ich[GEN ** 97], 0)
    cid = ef_parent(ia[0], ia[1], ir[0], ir[1], 1)

    # ---- what stays owed, as a list of facts.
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
    # The authority is proven once per authority fact: when the parent carry's (the step's cells 20-21) is this one,
    # the same evidence at the same address proved this key for this register, and its three facts are not owed
    # again. Otherwise it is listed first. No signature is owed: each is verified where its bytes are (S1 above, the
    # others by the leaf that opens their evidence, whose fact names the key and the digest signed).
    inh = hint_witness("ef_inherit")
    assert inh * inh == inh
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
        f6 = ef_chunk(frb, 0, GEN ** 6, 64, 10)
        if inh == 1:
            assert fa[0] == step[GEN ** 20]
            assert fa[1] == step[GEN ** 21]
            b0, b1 = fx_append(FX_L0_0, FX_L0_1, f5[0], f5[1])
            b0, b1 = fx_append(b0, b1, f6[0], f6[1])
            oh[1] = b0
            oh[GEN] = b1
        else:
            a0, a1 = fx_append(FX_L0_0, FX_L0_1, fa[0], fa[1])
            a0, a1 = fx_append(a0, a1, f5[0], f5[1])
            a0, a1 = fx_append(a0, a1, f6[0], f6[1])
            oh[1] = a0
            oh[GEN] = a1
    else:
        if credit == 1:
            # A credit's statement (es_credit): the common fields, then the payer's terms, cleared digest and C, the
            # acceptance evidence's address, the amount and the acceptance part, hinted and bound by the hash.
            hint_witness(crv[0:10], "ef_credit_owed")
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
            for f in unroll(0, 4):
                fo_put32(crm, 425 + 32 * f, crv[GEN ** (2 * f)], crv[GEN ** (2 * f + 1)])
            amt = hint_witness("ef_amount")
            fo_put_bytes(crm, 553, amt, 8)
            fo_put32(crm, 561, crv[GEN ** 8], crv[GEN ** 9])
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
            hint_witness(aav[0:16], "ef_payer_authority")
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
            for i in unroll(0, 12):
                fpa[GEN ** (16 + i)] = aav[GEN ** (4 + i)]
            pa = ef_chunk(fpa, 0, GEN ** 7, 64, 10)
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
            # F_succ of a credit: the evidence at the successor address carries C over B's embedded parent and the
            # step's operation digest, and that operation, the payee's own, is what Core holds a credit's to
            # (semantic_write_set's Transfer arm, verify_credit_source's asset and amount): a transfer to this
            # register's device (the step's cells 6-7), of the step program's one token, of the credit's amount (the
            # statement's, opened above: the balance's delta and the payer's terms' amount in es_credit). The
            # payer's cleared digest is not in it: Core compares the payer's operation with the bundle's request
            # (the acceptance fact the step owes), never with the payee's own operation.
            fcs[1] = FX_KCSUCC0
            fcs[GEN] = FX_KCSUCC1
            fcs[GEN ** 2] = ov[GEN ** 4]
            fcs[GEN ** 3] = ov[GEN ** 5]
            fcs[GEN ** 4] = ov[1]
            fcs[GEN ** 5] = ov[GEN]
            fcs[GEN ** 6] = step[GEN ** 16]
            fcs[GEN ** 7] = step[GEN ** 17]
            fcs[GEN ** 8] = kpv[GEN ** 12]
            fcs[GEN ** 9] = kpv[GEN ** 13]
            for k in unroll(0, 4):
                fcs[GEN ** (10 + k)] = ky[k]
            fcs[GEN ** 14] = ov[GEN ** 2]
            fcs[GEN ** 15] = ov[GEN ** 3]
            fcs[GEN ** 16] = step[GEN ** 6]
            fcs[GEN ** 17] = step[GEN ** 7]
            fcs[GEN ** 18] = FX_ERA0
            fcs[GEN ** 19] = FX_ERA1
            fcs[GEN ** 20] = amt
            for k in unroll(21, 24):
                fcs[GEN ** k] = 0
            fc = ef_chunk(fcs, 0, GEN ** 6, 32, 10)
            # After the list the step started: the authority's fact unless inherited, F_succ, F_src.
            if inh == 1:
                assert fa[0] == step[GEN ** 20]
                assert fa[1] == step[GEN ** 21]
                b0, b1 = fx_append(kpv[1], kpv[GEN], fc[0], fc[1])
                b0, b1 = fx_append(b0, b1, fsr_[0], fsr_[1])
                oh[1] = b0
                oh[GEN] = b1
            else:
                a0, a1 = fx_append(kpv[1], kpv[GEN], fa[0], fa[1])
                a0, a1 = fx_append(a0, a1, fc[0], fc[1])
                a0, a1 = fx_append(a0, a1, fsr_[0], fsr_[1])
                oh[1] = a0
                oh[GEN] = a1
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
            for k in unroll(0, 4):
                fub[GEN ** (10 + k)] = ky[k]
            fub[GEN ** 14] = ov[GEN ** 2]
            fub[GEN ** 15] = ov[GEN ** 3]
            f5 = ef_chunk(fub, 0, GEN ** 4, 64, 10)
            # A transfer's own fact: F_succ (its leaf verified the device's signature).
            if inh == 1:
                assert fa[0] == step[GEN ** 20]
                assert fa[1] == step[GEN ** 21]
                b0, b1 = fx_append(FX_L0_0, FX_L0_1, f5[0], f5[1])
                oh[1] = b0
                oh[GEN] = b1
            else:
                a0, a1 = fx_append(FX_L0_0, FX_L0_1, fa[0], fa[1])
                a0, a1 = fx_append(a0, a1, f5[0], f5[1])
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

def fx_spx_in(k0, k1, k2, k3, m0, m1, src, c: Const, s: Const):
    # The SPX256f signature whose 49,856 bytes start at byte 16 c + s of the cells src, verified where its bytes sit:
    # they are realigned once (every byte range-checked) into the very cells the check writes the signature it
    # verified to, so the check holds only for these bytes. The key k (four cells) signed the 32-byte message m.
    so = HeapBuf(3118)
    bs_realign_g(src * GEN ** c, so * GEN, GEN ** 3116, GEN ** 164, s, 19)
    sx_verify(k0, k1, k2, k3, m0, m1, so)
    return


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


def fx_bytes(d, e, n: Const):
    # The n bytes hinted in d, each in the exponent and below 256, as patterns in e.
    for xi in mul_range(1, GEN ** n):
        v = d[xi]
        assert log(v) < 256
        e[xi] = TAB[v]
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


def fx_valat(m, at: Const, off: Const, n: Const):
    # The cell whose bytes off .. off + n are the n bytes at `at` of m, its other bytes zero.
    lo = 0
    hi = 0
    for k in unroll(0, n):
        if const((off + k) // 8 == 0):
            lo = lo + m[GEN ** (at + k)] * GEN ** (8 * (off + k))
        else:
            hi = hi + m[GEN ** (at + k)] * GEN ** (8 * (off + k - 8))
    return lo + Y_TOWER * hi


def fx_srcbuf(n: Const):
    # A message's source of n whole cells read in place by the hashes that hold its bytes: four zero cells, the
    # n cells, four zero cells. Returned: the buffer; the source's cell j is its cell 4 + j. Whoever fills the n
    # cells (a hint, a signature's check) writes each once.
    b = HeapBuf(GEN ** (n + 8))
    for i in unroll(0, 4):
        b[GEN ** i] = 0
        b[GEN ** (n + 4 + i)] = 0
    return b


def fx_chunk16s(wp, ctr, s: Const):
    # The chaining value of one whole BLAKE3 chunk whose 1,024 bytes are the bytes of the cells from wp from byte
    # s on (s < 16): each block the instruction's shifted read of five cells, its message zero. fx_chunk16's value
    # for those bytes.
    m = StackBuf(67)
    for k in unroll(0, 65):
        m[k] = wp[GEN ** k]
    m[65] = 0
    m[66] = 0
    cv = StackBuf(34)
    cv[0] = B3_IV0
    cv[1] = B3_IV1
    for k in unroll(0, 16):
        blake3(m[65:67], m[65:67], cv[2 * k : 2 * k + 2], const((64 + BS_SHSEL[s] + ((1 - (k + 15) // 16) + 2 * (k // 15)) * TWO_32) * Y_TOWER) + ctr, cv[2 * k + 2 : 2 * k + 4], x=m[4 * k + 2 : 4 * k + 4], y=m[4 * k + 4 : 4 * k + 6], w=m[4 * k : 4 * k + 2])
    o = StackBuf(2)
    o[0] = cv[32]
    o[1] = cv[33]
    return o


def fx_inner(sp, ch, ct, a: Const, n: Const):
    # The chaining values of the chunks that lie wholly in the source at byte a of the message (n cells, in sp
    # as fx_srcbuf lays them): chunk c's block 0 starts 1,024 c - a bytes into the source, at the byte
    # (16 - a mod 16) mod 16 of its cell 64 c - ceil(a / 16).
    wp = sp * GEN ** (64 * ((a + 1023) // 1024) + 4 - (a + 15) // 16)
    for jg in mul_range(1, GEN ** ((a + 16 * n) // 1024 - (a + 1023) // 1024)):
        cg = jg * GEN ** ((a + 1023) // 1024)
        o = fx_chunk16s(wp * ef_pow2k(jg, 6), ct[cg], (16 - a % 16) % 16)
        c2 = cg * cg
        ch[c2] = o[0]
        ch[c2 * GEN] = o[1]
    return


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


def fx_hash1(pc, ch, ct, ln: Const, s1, a1: Const, n1: Const):
    # The chaining values of the chunks of a message of ln bytes (more than one chunk) holding one source: the
    # chunks wholly in it read it in place (fx_inner), the others are the message's own cells and its ends
    # (fx_edge). pc holds the cells of those others only, one after another: the chunks before the source's whole
    # chunks, then the chunks after them, so the message's cell e past them is pc's cell e - 64 (whole chunks).
    for c in unroll(0, (a1 + 1023) // 1024):
        fx_edge(pc, 0, ch, c, ln, s1, a1, n1, s1, 549755813888, 0)
    fx_inner(s1, ch, ct, a1, n1)
    for c in unroll((a1 + 16 * n1) // 1024, (ln + 1023) // 1024):
        fx_edge(pc, 64 * ((a1 + 16 * n1) // 1024 - (a1 + 1023) // 1024), ch, c, ln, s1, a1, n1, s1, 549755813888, 0)
    return


def fx_hash2(pc, ch, ct, ln: Const, s1, a1: Const, n1: Const, s2, a2: Const, n2: Const):
    # fx_hash1 for a message holding two sources, the second after the first: pc holds the chunks before the
    # first's whole chunks, those between the two's, those after the second's. The second starts in a later block
    # than the first ends in (fx_edge reads one source a block), or no run completes.
    if const(a2 // 64 == (a1 + 16 * n1 - 1) // 64):
        assert ct == 0
        assert ct == 1
    for c in unroll(0, (a1 + 1023) // 1024):
        fx_edge(pc, 0, ch, c, ln, s1, a1, n1, s2, a2, n2)
    fx_inner(s1, ch, ct, a1, n1)
    for c in unroll((a1 + 16 * n1) // 1024, (a2 + 1023) // 1024):
        fx_edge(pc, 64 * ((a1 + 16 * n1) // 1024 - (a1 + 1023) // 1024), ch, c, ln, s1, a1, n1, s2, a2, n2)
    fx_inner(s2, ch, ct, a2, n2)
    for c in unroll((a2 + 16 * n2) // 1024, (ln + 1023) // 1024):
        fx_edge(pc, 64 * ((a1 + 16 * n1) // 1024 - (a1 + 1023) // 1024) + 64 * ((a2 + 16 * n2) // 1024 - (a2 + 1023) // 1024), ch, c, ln, s1, a1, n1, s2, a2, n2)
    return


def fx_hash3(pc, ch, ct, ln: Const, s1, a1: Const, n1: Const, s2, a2: Const, n2: Const, s3, a3: Const, n3: Const):
    # fx_hash2 for a message holding three sources in order: pc holds the chunks before the first's whole chunks,
    # those between the first's and the second's, those between the second's and the third's, those after the
    # third's. A chunk before the second's whole chunks holds no byte of the third, and one after them none of the
    # first (fx_edge is given two sources), and the second starts in a later block than the first ends in, or no run
    # completes. The third may start in the block the second ends in: that block reads the second in place, and the
    # third's bytes in it are the message's own cells, which the caller makes of the third's cells; every later
    # block of the third reads it in place.
    if const(a2 // 64 == (a1 + 16 * n1 - 1) // 64):
        assert ct == 0
        assert ct == 1
    if const((a3 // 1024 + 1099511627776 - (a2 + 1023) // 1024) // 1099511627776 == 0):
        assert ct == 0
        assert ct == 1
    if const(((a2 + 16 * n2) // 1024 + 1099511627776 - (a1 + 16 * n1 + 1023) // 1024) // 1099511627776 == 0):
        assert ct == 0
        assert ct == 1
    for c in unroll(0, (a1 + 1023) // 1024):
        fx_edge(pc, 0, ch, c, ln, s1, a1, n1, s2, a2, n2)
    fx_inner(s1, ch, ct, a1, n1)
    for c in unroll((a1 + 16 * n1) // 1024, (a2 + 1023) // 1024):
        fx_edge(pc, 64 * ((a1 + 16 * n1) // 1024 - (a1 + 1023) // 1024), ch, c, ln, s1, a1, n1, s2, a2, n2)
    fx_inner(s2, ch, ct, a2, n2)
    for c in unroll((a2 + 16 * n2) // 1024, (a3 + 1023) // 1024):
        fx_edge(pc, 64 * ((a1 + 16 * n1) // 1024 - (a1 + 1023) // 1024) + 64 * ((a2 + 16 * n2) // 1024 - (a2 + 1023) // 1024), ch, c, ln, s2, a2, n2, s3, a3, n3)
    fx_inner(s3, ch, ct, a3, n3)
    for c in unroll((a3 + 16 * n3) // 1024, (ln + 1023) // 1024):
        fx_edge(pc, 64 * ((a1 + 16 * n1) // 1024 - (a1 + 1023) // 1024) + 64 * ((a2 + 16 * n2) // 1024 - (a2 + 1023) // 1024) + 64 * ((a3 + 16 * n3) // 1024 - (a3 + 1023) // 1024), ch, c, ln, s2, a2, n2, s3, a3, n3)
    return


def fx_authority():
    # The fact F_auth of the authority evidence at its address: its bytes hashed (the address), its structure
    # Core's, and what verify_authority_evidence checks of it: the genesis its parameters recompute to (P0), the
    # delegation and transition bound to it, chained from the sentinels, the transition to the delegation (P1, P2),
    # the position the transition is (P3), the device id of the key and AttA, alone in the tree the transition
    # installs (P5, P4), and its two signatures: the root key's over the delegation, the delegated key's over the
    # transition, each verified in the bytes the address hashed.
    da = HeapBuf(368)
    db = HeapBuf(160)
    dc = HeapBuf(128)
    ea = HeapBuf(368)
    eb = HeapBuf(160)
    ec = HeapBuf(128)
    oc = HeapBuf(192)
    ch = HeapBuf(196)
    ct = HeapBuf(98)
    kr = HeapBuf(8)
    gm = HeapBuf(140)
    dm = HeapBuf(205)
    dsm = HeapBuf(210)
    tm = HeapBuf(163)
    tsm = HeapBuf(168)
    im = HeapBuf(106)
    lm = HeapBuf(45)
    fab = HeapBuf(28)
    hint_witness(da[0:368], "au_a")
    hint_witness(db[0:160], "au_b")
    hint_witness(dc[0:128], "au_c")
    fx_bytes(da, ea, 368)
    fx_bytes(db, eb, 160)
    fx_bytes(dc, ec, 128)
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
    fo_put32(lm, 13, dv0, dv1)
    lf0, lf1 = fo_hash(lm, 45)
    ef_same32(eb, 78, lf0, lf1)
    # The delegation's signature by the root key (from byte AU_SIG1_AT of the address's message), the
    # transition's by the delegated key (from AU_SIG2_AT): each check writes the signature it verified to the cells
    # the address then reads.
    for k in unroll(0, 4):
        kr[GEN ** k] = ef_cell(ea, 98 + 16 * k)
        kr[GEN ** (4 + k)] = ef_cell(ea, 215 + 16 * k)
    s1 = fx_srcbuf(3116)
    sx_verify(kr[1], kr[GEN], kr[GEN ** 2], kr[GEN ** 3], dd0, dd1, s1 * GEN ** 3)
    s2 = fx_srcbuf(3116)
    sx_verify(kr[GEN ** 4], kr[GEN ** 5], kr[GEN ** 6], kr[GEN ** 7], td0, td1, s2 * GEN ** 3)
    # The address: 98 chunks. Its own cells are the regions' bytes outside the two signatures (region a from byte
    # 0, b from byte 50,208, c from byte 100,208), zero under them and past the message's end; the signatures are
    # read in place (fx_hash2).
    for i in unroll(0, AU_SIG1_AT // 16):
        oc[GEN ** i] = ef_cell(ea, 16 * i)
    oc[GEN ** (AU_SIG1_AT // 16)] = fx_value(ea, 16 * (AU_SIG1_AT // 16), AU_SIG1_AT % 16)
    for i in unroll(AU_SIG1_AT // 16 + 1, 64):
        oc[GEN ** i] = 0
    # Chunk 49 (the message's cells 3,136 on) is oc's cells 64 on; chunk 97 (cells 6,208 on) its cells 128 on.
    for i in unroll(3136, (AU_SIG1_AT + 49856) // 16):
        oc[GEN ** (i - 3072)] = 0
    oc[GEN ** ((AU_SIG1_AT + 49856) // 16 - 3072)] = fx_valat(eb, AU_SIG1_AT + 49856 - 50208, (AU_SIG1_AT + 49856) % 16, 16 - (AU_SIG1_AT + 49856) % 16)
    for i in unroll((AU_SIG1_AT + 49856) // 16 + 1, AU_SIG2_AT // 16):
        oc[GEN ** (i - 3072)] = ef_cell(eb, 16 * i - 50208)
    oc[GEN ** (AU_SIG2_AT // 16 - 3072)] = fx_value(eb, 16 * (AU_SIG2_AT // 16) - 50208, AU_SIG2_AT % 16)
    for i in unroll(AU_SIG2_AT // 16 + 1, 3200):
        oc[GEN ** (i - 3072)] = 0
    for i in unroll(6208, (AU_SIG2_AT + 49856) // 16):
        oc[GEN ** (i - 6080)] = 0
    oc[GEN ** ((AU_SIG2_AT + 49856) // 16 - 6080)] = fx_valat(ec, AU_SIG2_AT + 49856 - 100208, (AU_SIG2_AT + 49856) % 16, 16 - (AU_SIG2_AT + 49856) % 16)
    for i in unroll((AU_SIG2_AT + 49856) // 16 + 1, 6271):
        oc[GEN ** (i - 6080)] = ef_cell(ec, 16 * i - 100208)
    oc[GEN ** (6271 - 6080)] = 0
    for c in unroll(0, 98):
        ct[GEN ** c] = c
    fx_hash2(oc, ch, ct, 100329, s1, AU_SIG1_AT, 3116, s2, AU_SIG2_AT, 3116)
    ta = fx_tree(ch, 0, 5)
    tb = fx_tree(ch, 32, 5)
    tc = fx_tree(ch, 64, 5)
    s64 = fx_parent(ta[0], ta[1], tb[0], tb[1], 0)
    sp2 = fx_parent(ch[GEN ** 192], ch[GEN ** 193], ch[GEN ** 194], ch[GEN ** 195], 0)
    s34 = fx_parent(tc[0], tc[1], sp2[0], sp2[1], 0)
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
        fab[GEN ** (16 + k)] = kr[GEN ** k]
        fab[GEN ** (20 + k)] = kr[GEN ** (4 + k)]
    fab[GEN ** 24] = dd0
    fab[GEN ** 25] = dd1
    fab[GEN ** 26] = td0
    fab[GEN ** 27] = td1
    f = ef_chunk(fab, 0, GEN ** 7, 64, 10)
    return f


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


def fx_be8(m, at: Const):
    # The cell beginning with the eight bytes at `at` of m in reverse order, its other bytes zero: a little-endian
    # u64 of m as the merge holds an amount (its big-endian bytes beginning a cell).
    v = 0
    for k in unroll(0, 8):
        v = v + m[GEN ** (at + 7 - k)] * GEN ** (8 * k)
    return v


def fx_successor(t: Const, cr):
    # The fact F_succ of the successor evidence at its address: its bytes hashed (the address), the relationship
    # chain tip over its fields equal to the C it carries (Core's successor()), the operation's digest and its
    # cleared digest, the operation a native transfer of Core's encoding with a 49,856-byte signature and t bytes
    # after it: none, or the 74 of an OnlineChecked authority policy (its tag, mode 0, its two ids; the templates fix
    # all but the ids), which the cleared digest keeps after the emptied signature. With cr 1 the evidence is a
    # credit's (the payee's own successor), and the fact is the credit's: it names the embedded parent (field 2,
    # bytes 62-93 of the tip's message), the parent the acceptance's countersign names, and, in place of the cleared
    # digest, what Core holds of a payee's own operation (semantic_write_set's Transfer arm, verify_credit_source):
    # its recipient device, its policy commit and its amount, read from the digest's message (the operation from its
    # byte 37: the device at 5, the amount's value at 77, little-endian, the commit at 97). Its recipient genesis,
    # the locked half of its amount, its terms commitment, its signature field and its policy's ids are in no fact
    # of a credit's: Core holds a payee's own operation to none of them. The
    # operation's signature is read by three hashes at three alignments: its 3,115 whole cells of the digest's
    # message (the units) are hinted once and each hash reads them in place at its own alignment, through the
    # BLAKE3 instruction's shift (fx_hash1, fx_hash2): no byte of them is cut or moved. The device's signature
    # after it, read by the address, is verified under the key and over the signing digest the fact names, and the
    # address reads it from the very cells the check wrote the signature it verified to.
    doh = HeapBuf(256)
    dot = HeapBuf(96)
    dth = HeapBuf(352)
    dtt = HeapBuf(144)
    dah = HeapBuf(368)
    dat = HeapBuf(176)
    oh = HeapBuf(256)
    ot = HeapBuf(96)
    th = HeapBuf(352)
    tt = HeapBuf(144)
    ah = HeapBuf(368)
    at_ = HeapBuf(176)
    od = HeapBuf(132)
    tp = HeapBuf(76)
    ad = HeapBuf(184)
    cm = HeapBuf(324)
    ch = HeapBuf(196)
    ch2 = HeapBuf(100)
    ch3 = HeapBuf(196)
    ct = HeapBuf(98)
    fub = HeapBuf(16)
    fcr = HeapBuf(24)
    sgn = HeapBuf(6)
    hint_witness(doh[0:256], "su_od_head")
    hint_witness(dot[0:(((25 + t) // 16) * 16)], "su_od_tail")
    hint_witness(dth[0:352], "su_tip_head")
    hint_witness(dtt[0:(((75 + t) // 16) * 16)], "su_tip_tail")
    hint_witness(dah[0:368], "su_addr_head")
    hint_witness(dat[0:(((109 + t) // 16) * 16)], "su_addr_tail")
    fx_bytes(doh, oh, 256)
    fx_bytes(dot, ot, (((25 + t) // 16) * 16))
    fx_bytes(dth, th, 352)
    fx_bytes(dtt, tt, (((75 + t) // 16) * 16))
    fx_bytes(dah, ah, 368)
    fx_bytes(dat, at_, (((109 + t) // 16) * 16))
    if const(t == 0):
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
    else:
        for i in unroll(0, len(SV_OH_AT)):
            assert oh[GEN ** SV_OH_AT[i]] == SV_OH_IS[i]
        for i in unroll(0, len(SV_OT_AT)):
            assert ot[GEN ** SV_OT_AT[i]] == SV_OT_IS[i]
        for i in unroll(0, len(SV_TH_AT)):
            assert th[GEN ** SV_TH_AT[i]] == SV_TH_IS[i]
        for i in unroll(0, len(SV_TT_AT)):
            assert tt[GEN ** SV_TT_AT[i]] == SV_TT_IS[i]
        for i in unroll(0, len(SV_AH_AT)):
            assert ah[GEN ** SV_AH_AT[i]] == SV_AH_IS[i]
        for i in unroll(0, len(SV_AT_AT)):
            assert at_[GEN ** SV_AT_AT[i]] == SV_AT_IS[i]
    # One operation in all three: its first 219 bytes (fields and the signature's first 6), its last 10 + t; one
    # relationship key, parent and counterparty, one entropy, in the tip's message and the evidence.
    for o in unroll(0, 219):
        assert th[GEN ** (130 + o)] == oh[GEN ** (37 + o)]
        assert ah[GEN ** (145 + o)] == oh[GEN ** (37 + o)]
    for o in unroll(0, 10 + t):
        assert tt[GEN ** (13 + o)] == ot[GEN ** o]
        assert at_[GEN ** (12 + o)] == ot[GEN ** o]
    for i in unroll(0, 32):
        assert th[GEN ** (30 + i)] == ah[GEN ** (41 + i)]
        assert th[GEN ** (62 + i)] == ah[GEN ** (75 + i)]
        assert th[GEN ** (94 + i)] == ah[GEN ** (109 + i)]
        assert tt[GEN ** (27 + t + i)] == at_[GEN ** (24 + t + i)]
    # The units: the operation's signature's whole cells of the digest's message (its bytes 256 .. 50,096), hinted
    # once. They lie at byte 349 of the tip's message and byte 364 of the evidence.
    ub = fx_srcbuf(3115)
    hint_witness(ub[4:3119], "su_unit")
    # The device's signature (the evidence's last 49,856 bytes, from byte 50,286 + t), verified under the key and
    # over the signing digest the fact names (the merge requires the claim's key and the step's substrate signing
    # digest); the check writes the signature it verified to the cells the address then reads.
    sb = fx_srcbuf(3116)
    hint_witness(sgn[0:6], "su_signer")
    sx_verify(sgn[1], sgn[GEN], sgn[GEN ** 2], sgn[GEN ** 3], sgn[GEN ** 4], sgn[GEN ** 5], sb * GEN ** 3)
    for c in unroll(0, 98):
        ct[GEN ** c] = c
    # The digest's message: 37 + 50,069 + t bytes, 49 chunks (t 0) or 50. Its own cells: the head's, zero under
    # the units, the tail's, zero past its end. od holds chunk 0, then the chunks from 48 (the message's cells
    # 3,072 on are its cells 64 on); the tip's and the evidence's buffers likewise hold only the chunks not wholly
    # in a source.
    for i in unroll(0, 16):
        od[GEN ** i] = ef_cell(oh, 16 * i)
    for i in unroll(16, 64):
        od[GEN ** i] = 0
    for i in unroll(3072, 3131):
        od[GEN ** (i - 3008)] = 0
    for i in unroll(0, (((25 + t) // 16) * 16) // 16):
        od[GEN ** (3131 + i - 3008)] = ef_cell(ot, 16 * i)
    for i in unroll(3131 + (((25 + t) // 16) * 16) // 16, 4 * ((50106 + t + 63) // 64)):
        od[GEN ** (i - 3008)] = 0
    fx_hash1(od, ch, ct, 50106 + t, ub, 256, 3115)
    oa = fx_tree(ch, 0, 5)
    ob = fx_tree(ch, 32, 4)
    oc_ = StackBuf(2)
    if const(t == 0):
        o1 = fx_parent(ob[0], ob[1], ch[GEN ** 96], ch[GEN ** 97], 0)
        oc_[0] = o1[0]
        oc_[1] = o1[1]
    else:
        o2 = fx_parent(ch[GEN ** 96], ch[GEN ** 97], ch[GEN ** 98], ch[GEN ** 99], 0)
        o3 = fx_parent(ob[0], ob[1], o2[0], o2[1], 0)
        oc_[0] = o3[0]
        oc_[1] = o3[1]
    dg = fx_parent(oa[0], oa[1], oc_[0], oc_[1], 1)
    # The tip's message: 30 + 96 + 4 + 50,069 + t + 4 + 32 + 1 bytes, 50 chunks. The units from its byte 349: the
    # head's cells to there (its last three bytes are the units' and are not read), the tail's from its byte 13
    # (its first 13 are the units').
    for i in unroll(0, 21):
        tp[GEN ** i] = ef_cell(th, 16 * i)
    tp[GEN ** 21] = fx_value(th, 336, 13)
    for i in unroll(22, 64):
        tp[GEN ** i] = 0
    tp[GEN ** 64] = fx_valat(tt, 13, 13, 3)
    for i in unroll(1, (((75 + t) // 16) * 16) // 16):
        tp[GEN ** (64 + i)] = ef_cell(tt, 16 * i)
    for i in unroll(3136 + (((75 + t) // 16) * 16) // 16, 4 * ((50236 + t + 63) // 64)):
        tp[GEN ** (i - 3072)] = 0
    fx_hash1(tp, ch2, ct, 50236 + t, ub, 349, 3115)
    ta = fx_tree(ch2, 0, 5)
    tb2 = fx_tree(ch2, 32, 4)
    tc2 = fx_parent(ch2[GEN ** 96], ch2[GEN ** 97], ch2[GEN ** 98], ch2[GEN ** 99], 0)
    td2 = fx_parent(tb2[0], tb2[1], tc2[0], tc2[1], 0)
    tip = fx_parent(ta[0], ta[1], td2[0], td2[1], 1)
    ef_same32(at_, 58 + t, tip[0], tip[1])
    # The evidence's message: 39 + 100,103 + t bytes, 98 chunks. The units from its byte 364, the device's
    # signature from its byte 50,286 + t to its end: the head's cells to the units, the tail's between the two (its
    # first 12 bytes are the units', its bytes from 94 + t the signature's), zero under both and past the end.
    for i in unroll(0, 22):
        ad[GEN ** i] = ef_cell(ah, 16 * i)
    ad[GEN ** 22] = fx_value(ah, 352, 12)
    for i in unroll(23, 64):
        ad[GEN ** i] = 0
    ad[GEN ** 64] = 0
    ad[GEN ** 65] = fx_valat(at_, 12, 12, 4)
    for i in unroll(1, (94 + t) // 16):
        ad[GEN ** (65 + i)] = ef_cell(at_, 16 * i)
    ad[GEN ** (65 + (94 + t) // 16)] = fx_value(at_, 16 * ((94 + t) // 16), (94 + t) % 16)
    for i in unroll(3138 + (94 + t) // 16, 3200):
        ad[GEN ** (i - 3072)] = 0
    for i in unroll(6208, 4 * ((100142 + t + 63) // 64)):
        ad[GEN ** (i - 6080)] = 0
    fx_hash2(ad, ch3, ct, 100142 + t, ub, 364, 3115, sb, SU_S2_AT + t, 3116)
    aa = fx_tree(ch3, 0, 5)
    ab = fx_tree(ch3, 32, 5)
    ac = fx_tree(ch3, 64, 5)
    a64 = fx_parent(aa[0], aa[1], ab[0], ab[1], 0)
    a2 = fx_parent(ch3[GEN ** 192], ch3[GEN ** 193], ch3[GEN ** 194], ch3[GEN ** 195], 0)
    a34 = fx_parent(ac[0], ac[1], a2[0], a2[1], 0)
    addr = fx_parent(a64[0], a64[1], a34[0], a34[1], 1)
    # F_succ, or a credit's. The device's signature: the key and the digest it signs, as the fact names them (the
    # merge requires the claim's key and the step's substrate signing digest).
    f = StackBuf(2)
    if cr == 1:
        # A credit's: the embedded parent, then the operation's recipient device, policy commit and amount as its
        # bytes hold them, at 37 + 5, 37 + 97 and 37 + 77 of the digest's message (the merge requires the register's
        # device, the native token and the credit's amount).
        fcr[1] = FX_KCSUCC0
        fcr[GEN] = FX_KCSUCC1
        fcr[GEN ** 2] = addr[0]
        fcr[GEN ** 3] = addr[1]
        fcr[GEN ** 4] = tip[0]
        fcr[GEN ** 5] = tip[1]
        fcr[GEN ** 6] = dg[0]
        fcr[GEN ** 7] = dg[1]
        fcr[GEN ** 8] = ef_cell(th, 62)
        fcr[GEN ** 9] = ef_cell(th, 78)
        for i in unroll(0, 6):
            fcr[GEN ** (10 + i)] = sgn[GEN ** i]
        fcr[GEN ** 16] = ef_cell(oh, 42)
        fcr[GEN ** 17] = ef_cell(oh, 58)
        fcr[GEN ** 18] = ef_cell(oh, 134)
        fcr[GEN ** 19] = ef_cell(oh, 150)
        fcr[GEN ** 20] = fx_be8(oh, 114)
        for i in unroll(21, 24):
            fcr[GEN ** i] = 0
        fc = ef_chunk(fcr, 0, GEN ** 6, 32, 10)
        f[0] = fc[0]
        f[1] = fc[1]
    else:
        # The cleared digest: the operation up to its signature's length, then four zero bytes, then the t bytes
        # after the signature (the operation's last t, in the digest's tail from byte 10).
        for i in unroll(0, 37):
            cm[GEN ** i] = SU_TAG_OP[i]
        ef_copy(cm, 37, oh, 37, 209)
        for i in unroll(246, 250):
            cm[GEN ** i] = 0
        if const(t != 0):
            ef_copy(cm, 250, ot, 10, t)
        cl0, cl1 = fo_hash(cm, 250 + t)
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
        for i in unroll(0, 6):
            fub[GEN ** (10 + i)] = sgn[GEN ** i]
        fs_ = ef_chunk(fub, 0, GEN ** 4, 64, 10)
        f[0] = fs_[0]
        f[1] = fs_[1]
    return f


def fx_faucet_successor():
    # Research build: the fact F_succ of a faucet claim's successor evidence: from the one copy of its bytes, its
    # address, the relationship chain tip (Core's successor(): equal to the C it carries) and the operation digest,
    # the operation FaucetClaim(the network's reserve, generation) by the template; the generation stated. The
    # device's signature, read by the address, is verified in those bytes under the key and over the signing digest
    # the fact names.
    dh = HeapBuf(272)
    dt = HeapBuf(16)
    hh = HeapBuf(272)
    ht = HeapBuf(16)
    hint_witness(dh[0:272], "sf_head")
    hint_witness(dt[0:16], "sf_tail")
    fx_bytes(dh, hh, 272)
    fx_bytes(dt, ht, 16)
    for i in unroll(0, len(SF_H_AT)):
        assert hh[GEN ** SF_H_AT[i]] == SF_H_IS[i]
    for i in unroll(0, len(SF_T_AT)):
        assert ht[GEN ** SF_T_AT[i]] == SF_T_IS[i]
    # The address: 39 + 50,077 bytes, 49 chunks.
    ad = HeapBuf(3136)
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
    fub = HeapBuf(16)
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
    hint_witness(fub[10:16], "sf_signer")
    fx_spx_in(fub[GEN ** 10], fub[GEN ** 11], fub[GEN ** 12], fub[GEN ** 13], fub[GEN ** 14], fub[GEN ** 15], ad, SF_S2_AT // 16, SF_S2_AT % 16)
    f = ef_chunk(fub, 0, GEN ** 4, 64, 10)
    return f


def fx_cell_bytes(u, e, at: Const):
    # The 16 bytes of the cell u as patterns at byte `at` of e: its sixteen 8-bit windows, each range-checked, that
    # rebuild u. No stream gives them: they are u's own.
    w = StackBuf(16)
    hint_windows_exponent(w, u, 0, 8, 8, 0)
    hint_windows_exponent(w, u, 64, 8, 8, 8)
    lo = 0
    hi = 0
    for k in unroll(0, 8):
        a = w[k]
        b = w[8 + k]
        assert log(a) < 256
        assert log(b) < 256
        pa = TAB[a]
        pb = TAB[b]
        e[GEN ** (at + k)] = pa
        e[GEN ** (at + 8 + k)] = pb
        lo = lo + pa * GEN ** (8 * k)
        hi = hi + pb * GEN ** (8 * k)
    assert lo + Y_TOWER * hi == u
    return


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
    # 201,868 bytes: that address, the digest the claimant signs (the body), the digest the entry's AK signs (the
    # entry's body) and the entry's authority evidence's address. The four messages are the same bytes at four
    # alignments; no byte is cut or moved to make them. The bytes from byte 1,776 to 102,016 of the address's
    # message (the entry's evidence but its first 24 bytes and last 30) are 6,265 cells hinted once, which each of
    # the four hashes reads in place at its own alignment through the BLAKE3 instruction's shift (fx_hash1,
    # fx_hash2, fx_hash3). The entry's signature and the release's are each verified into the cells the hashes
    # holding it then read in place: the entry's by the body's digest and the address, the release's by the
    # address. The fields before the cells, and those between them and the entry's signature, are two byte windows,
    # read by every hash that holds them and by the checks; no window byte lies under the cells or a signature. The
    # fields as Core's encoding places them, by the template: the network's reserve, generation 1,
    # the payout, position 1, a counter of 1, the lengths. Checked as release_constructible and claimant_entitled
    # check them from R_0 of the reserve under the set it names: the parent root R_0, the claimant's device id the
    # recipient's, the entry naming the recipient and the claimant's key and AttA, the entry's three keys distinct.
    # Its two signatures, the release's and the entry's, both by the claimant's key; the entry's authority evidence
    # is owed.
    d1 = HeapBuf(1776)
    d2 = HeapBuf(166)
    w1e = HeapBuf(1776)
    w2e = HeapBuf(166)
    hbb = HeapBuf(48)
    hbc = HeapBuf(32)
    hbd = HeapBuf(48)
    hs = HeapBuf(36)
    am = HeapBuf(268)
    bm = HeapBuf(224)
    cm = HeapBuf(160)
    dm = HeapBuf(128)
    cha = HeapBuf(396)
    chb = HeapBuf(298)
    chc = HeapBuf(200)
    chd = HeapBuf(196)
    ct = HeapBuf(198)
    om = HeapBuf(80)
    im = HeapBuf(106)
    r0m = HeapBuf(172)
    fab = HeapBuf(24)
    # The windows: bytes 0 .. 1,776 of the address's message (every field before the entry's evidence, and its
    # first 24 bytes), and bytes 102,016 .. 102,182 (the evidence's last 30 bytes, the two lock keys, the entry
    # signature's header).
    hint_witness(d1[0:1776], "rl_w1")
    hint_witness(d2[0:166], "rl_w2")
    fx_bytes(d1, w1e, 1776)
    fx_bytes(d2, w2e, 166)
    for i in unroll(0, len(RL_W1_AT)):
        assert w1e[GEN ** RL_W1_AT[i]] == RL_W1_IS[i]
    for i in unroll(0, len(RL_W2_AT)):
        assert w2e[GEN ** RL_W2_AT[i]] == RL_W2_IS[i]
    # The program's layout: the entry's signature follows the second window, the release's follows the entry's and
    # its four header bytes, and ends the message.
    if const(RL_ESIG_AT != 102182):
        assert ct == 0
        assert ct == 1
    if const(RL_SIG_AT != 152042):
        assert ct == 0
        assert ct == 1
    # The cells between the windows, hinted once: bytes 1,776 .. 102,016 of the address's message.
    ub = fx_srcbuf(6265)
    hint_witness(ub[4:6269], "rl_cells")
    for c in unroll(0, 198):
        ct[GEN ** c] = c
    # The entry's evidence's address message: 35 + 100,294 bytes, 98 chunks; its byte d is the address message's
    # d + 1,717, so the cells lie from its byte 59. dm holds chunk 0, then chunk 97 (the message's cells 6,208 on
    # are its cells 64 on): the tag and the first window's last 24 bytes; the second window's first 30.
    for i in unroll(0, 35):
        hbd[GEN ** i] = RL_TAG_D[i]
    for i in unroll(35, 48):
        hbd[GEN ** i] = w1e[GEN ** (i + 1717)]
    for i in unroll(0, 3):
        dm[GEN ** i] = ef_cell(hbd, 16 * i)
    dm[GEN ** 3] = fx_value(w1e, 1765, 11)
    for i in unroll(4, 124):
        dm[GEN ** i] = 0
    dm[GEN ** 124] = fx_valat(w2e, 0, 11, 5)
    dm[GEN ** 125] = ef_cell(w2e, 5)
    dm[GEN ** 126] = fx_value(w2e, 21, 9)
    dm[GEN ** 127] = 0
    fx_hash1(dm, chd, ct, 100329, ub, 59, 6265)
    e0 = fx_tree(chd, 0, 5)
    e1 = fx_tree(chd, 32, 5)
    e2 = fx_tree(chd, 64, 5)
    e01 = fx_parent(e0[0], e0[1], e1[0], e1[1], 0)
    e3 = fx_parent(chd[GEN ** 192], chd[GEN ** 193], chd[GEN ** 194], chd[GEN ** 195], 0)
    e23 = fx_parent(e2[0], e2[1], e3[0], e3[1], 0)
    eaddr = fx_parent(e01[0], e01[1], e23[0], e23[1], 1)
    # The entry's signing message: 30 + 101,821 bytes, 100 chunks; its byte c is the address message's c + 327, so
    # the cells lie from its byte 1,449. cm holds chunks 0 and 1, then chunk 99 (the message's cells 6,336 on are
    # its cells 128 on): the tag and the first window from its byte 357; the second window's first 162 bytes.
    for i in unroll(0, 30):
        hbc[GEN ** i] = RL_TAG_C[i]
    hbc[GEN ** 30] = w1e[GEN ** 357]
    hbc[GEN ** 31] = w1e[GEN ** 358]
    cm[GEN ** 0] = ef_cell(hbc, 0)
    cm[GEN ** 1] = ef_cell(hbc, 16)
    for i in unroll(2, 90):
        cm[GEN ** i] = ef_cell(w1e, 16 * i + 327)
    cm[GEN ** 90] = fx_value(w1e, 1767, 9)
    for i in unroll(91, 147):
        cm[GEN ** i] = 0
    cm[GEN ** 147] = fx_valat(w2e, 0, 9, 7)
    for i in unroll(0, 9):
        cm[GEN ** (148 + i)] = ef_cell(w2e, 16 * i + 7)
    cm[GEN ** 157] = fx_value(w2e, 151, 11)
    cm[GEN ** 158] = 0
    cm[GEN ** 159] = 0
    fx_hash1(cm, chc, ct, 101851, ub, 1449, 6265)
    c0 = fx_tree(chc, 0, 5)
    c1 = fx_tree(chc, 32, 5)
    c2 = fx_tree(chc, 64, 5)
    c3 = fx_tree(chc, 96, 2)
    c01 = fx_parent(c0[0], c0[1], c1[0], c1[1], 0)
    c23 = fx_parent(c2[0], c2[1], c3[0], c3[1], 0)
    esd = fx_parent(c01[0], c01[1], c23[0], c23[1], 1)
    # The entry's signature by its AK over that digest: the check writes the signature it verified to the cells the
    # body's digest and the address then read.
    k0 = ef_cell(w1e, 427)
    k1 = ef_cell(w1e, 443)
    k2 = ef_cell(w1e, 459)
    k3 = ef_cell(w1e, 475)
    se = fx_srcbuf(3116)
    sx_verify(k0, k1, k2, k3, esd[0], esd[1], se * GEN ** 3)
    # The body's signing message: 35 + 152,004 bytes, 149 chunks; its byte b is the address message's b - 1, so
    # the cells lie from its byte 1,777 and the entry's signature from RL_ESIG_AT + 1 to its end. bm holds chunks 0
    # and 1, then chunk 99 (the message's cells 6,336 on are its cells 128 on), then chunk 148 (its cells 192 on):
    # the tag and the first window from its byte 34; the second window; zero under the signature.
    for i in unroll(0, 35):
        hbb[GEN ** i] = RL_TAG_B[i]
    for i in unroll(35, 48):
        hbb[GEN ** i] = w1e[GEN ** (i - 1)]
    for i in unroll(0, 3):
        bm[GEN ** i] = ef_cell(hbb, 16 * i)
    for i in unroll(3, 111):
        bm[GEN ** i] = ef_cell(w1e, 16 * i - 1)
    bm[GEN ** 111] = fx_value(w1e, 1775, 1)
    for i in unroll(112, 168):
        bm[GEN ** i] = 0
    bm[GEN ** 168] = fx_valat(w2e, 0, 1, 15)
    for i in unroll(1, 10):
        bm[GEN ** (168 + i)] = ef_cell(w2e, 16 * i - 1)
    bm[GEN ** 178] = fx_value(w2e, 159, 7)
    for i in unroll(179, 224):
        bm[GEN ** i] = 0
    fx_hash2(bm, chb, ct, 152039, ub, 1777, 6265, se, RL_ESIG_AT + 1, 3116)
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
    # The release's signature by the claimant's key (the entry's AK: the entry names the claimant's, below) over
    # that digest: the check writes the signature it verified to the cells the address then reads.
    sr = fx_srcbuf(3116)
    sx_verify(k0, k1, k2, k3, rsd[0], rsd[1], sr * GEN ** 3)
    # The address's message: 30 + 201,868 bytes, 198 chunks. The cells from its byte 1,776, the entry's signature
    # from RL_ESIG_AT, the release's from RL_SIG_AT to its end. am holds chunks 0 and 1, then chunk 99 (the
    # message's cells 6,336 on are its cells 128 on), chunk 148 (its cells 192 on) and chunk 197 (its cells 256
    # on): the first window; the second; zero under the signatures. The entry's signature ends, and the release's
    # begins four bytes later, in one block (bytes 152,000 .. 152,064): that block reads the entry's in place
    # (fx_hash3), and its last 26 bytes are the message's own cells, the release signature's four header bytes
    # (the template's) and the first 22 bytes of the release's signature, which are the bytes of the first two
    # cells its check wrote (fx_cell_bytes).
    for i in unroll(0, 4):
        hs[GEN ** i] = RL_HEAD[i]
    fx_cell_bytes(sr[GEN ** 4], hs, 4)
    fx_cell_bytes(sr[GEN ** 5], hs, 20)
    for i in unroll(0, 111):
        am[GEN ** i] = ef_cell(w1e, 16 * i)
    for i in unroll(111, 168):
        am[GEN ** i] = 0
    for i in unroll(0, 10):
        am[GEN ** (168 + i)] = ef_cell(w2e, 16 * i)
    am[GEN ** 178] = fx_value(w2e, 160, 6)
    for i in unroll(179, 222):
        am[GEN ** i] = 0
    am[GEN ** 222] = fx_valat(hs, 0, 6, 10)
    am[GEN ** 223] = ef_cell(hs, 10)
    for i in unroll(224, 268):
        am[GEN ** i] = 0
    fx_hash3(am, cha, ct, 201898, ub, 1776, 6265, se, RL_ESIG_AT, 3116, sr, RL_SIG_AT, 3116)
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
    # The release's address: immutable_addr over the namespace and that digest.
    for i in unroll(0, 48):
        om[GEN ** i] = RL_TAG_OUT[i]
    fo_put32(om, 48, inner[0], inner[1])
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
    f = ef_chunk(fab, 0, GEN ** 6, 64, 10)
    return f


def fx_facts(cv, ncg, own, stride: Const, off: Const):
    # A facts node: the lists of up to FX_KIDS facts children (each child's facts hinted and replayed from the empty
    # list to the digest it states), then the facts of the evidence it holds; it states the list of them all. Each
    # signature is verified where its bytes are, in the leaf or segment that hashes them, never in a node of its own.
    lb = HeapBuf(2 * FX_KIDS + 14)
    so = HeapBuf(16)
    rbs = HeapBuf(FX_KIDS * 2 * (FX_MAX + 1))
    cbs = HeapBuf(FX_KIDS * 2 * (FX_MAX + 1))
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
    # Research build (an experiment): an open facts node takes the acceptance fact and the source fact as given and
    # states them (kind 6); it checks no child. No node takes kind 6: before one could, the node verifying the run and
    # the payer's carry would have to assert the two.
    op = hint_witness("fx_open")
    assert op * op == op
    ins = StackBuf(4)
    # Research build: an acceptance bundle's fact, first after the children's lists (a credit's owed list has it
    # before its authority, successor and source, so one node can state them all): a child that is a run of the bundle's segments from its
    # first byte to its last (bundle_seg.py), whose end is the acceptance fact.
    ac_on = hint_witness("fx_acc_on")
    assert ac_on * ac_on == ac_on
    if ac_on == 1:
        af = StackBuf(2)
        if op == 1:
            hint_witness(af, "fx_acc_fact")
        else:
            xa = hint_witness("fx_acc")
            assert ncg != 1
            assert log(xa) < log(ncg)
            bk = cv * xa ** stride * GEN ** off
            assert bk[GEN ** 0] == 5
            assert bk[GEN ** 6] == 1
            assert bk[GEN ** 7] == 1
            af[0] = bk[GEN ** 4]
            af[1] = bk[GEN ** 5]
        ins[0] = af[0]
        ins[1] = af[1]
        q0, q1 = fx_append(lb[GEN ** (2 * FX_KIDS)], lb[GEN ** (2 * FX_KIDS + 1)], af[0], af[1])
        lb[GEN ** (2 * FX_KIDS + 2)] = q0
        lb[GEN ** (2 * FX_KIDS + 3)] = q1
    else:
        ins[0] = 0
        ins[1] = 0
        lb[GEN ** (2 * FX_KIDS + 2)] = lb[GEN ** (2 * FX_KIDS)]
        lb[GEN ** (2 * FX_KIDS + 3)] = lb[GEN ** (2 * FX_KIDS + 1)]
    # The authority evidence's fact, after it.
    au = hint_witness("fx_auth_on")
    assert au * au == au
    if au == 1:
        fa = fx_authority()
        a0, a1 = fx_append(lb[GEN ** (2 * FX_KIDS + 2)], lb[GEN ** (2 * FX_KIDS + 3)], fa[0], fa[1])
        lb[GEN ** (2 * FX_KIDS + 4)] = a0
        lb[GEN ** (2 * FX_KIDS + 5)] = a1
    else:
        lb[GEN ** (2 * FX_KIDS + 4)] = lb[GEN ** (2 * FX_KIDS + 2)]
        lb[GEN ** (2 * FX_KIDS + 5)] = lb[GEN ** (2 * FX_KIDS + 3)]
    # The successor evidence's fact, after it.
    su = hint_witness("fx_succ_on")
    assert su * su == su
    if su == 1:
        # Its operation with no authority policy, or with an OnlineChecked one (74 bytes after the signature); a
        # transfer's fact, or a credit's own successor's (naming the embedded parent and what Core holds of a payee's
        # own operation). Core takes either operation as a credit's: only the payer's is held to no policy.
        stl = hint_witness("fx_succ_tail")
        assert stl * stl == stl
        scr = hint_witness("fx_succ_credit")
        assert scr * scr == scr
        fs = StackBuf(2)
        if stl == 1:
            f74 = fx_successor(74, scr)
            fs[0] = f74[0]
            fs[1] = f74[1]
        else:
            f0 = fx_successor(0, scr)
            fs[0] = f0[0]
            fs[1] = f0[1]
        s0, s1 = fx_append(lb[GEN ** (2 * FX_KIDS + 4)], lb[GEN ** (2 * FX_KIDS + 5)], fs[0], fs[1])
        lb[GEN ** (2 * FX_KIDS + 6)] = s0
        lb[GEN ** (2 * FX_KIDS + 7)] = s1
    else:
        lb[GEN ** (2 * FX_KIDS + 6)] = lb[GEN ** (2 * FX_KIDS + 4)]
        lb[GEN ** (2 * FX_KIDS + 7)] = lb[GEN ** (2 * FX_KIDS + 5)]
    # A faucet claim's successor evidence's fact, after it.
    fs_on = hint_witness("fx_fsucc_on")
    assert fs_on * fs_on == fs_on
    if fs_on == 1:
        ff = fx_faucet_successor()
        q0, q1 = fx_append(lb[GEN ** (2 * FX_KIDS + 6)], lb[GEN ** (2 * FX_KIDS + 7)], ff[0], ff[1])
        lb[GEN ** (2 * FX_KIDS + 8)] = q0
        lb[GEN ** (2 * FX_KIDS + 9)] = q1
    else:
        lb[GEN ** (2 * FX_KIDS + 8)] = lb[GEN ** (2 * FX_KIDS + 6)]
        lb[GEN ** (2 * FX_KIDS + 9)] = lb[GEN ** (2 * FX_KIDS + 7)]
    # A reserve release's fact, after it.
    rl_on = hint_witness("fx_rel_on")
    assert rl_on * rl_on == rl_on
    if rl_on == 1:
        fr = fx_release()
        q0, q1 = fx_append(lb[GEN ** (2 * FX_KIDS + 8)], lb[GEN ** (2 * FX_KIDS + 9)], fr[0], fr[1])
        lb[GEN ** (2 * FX_KIDS + 10)] = q0
        lb[GEN ** (2 * FX_KIDS + 11)] = q1
    else:
        lb[GEN ** (2 * FX_KIDS + 10)] = lb[GEN ** (2 * FX_KIDS + 8)]
        lb[GEN ** (2 * FX_KIDS + 11)] = lb[GEN ** (2 * FX_KIDS + 9)]
    # A credit's source, after it: a carry child owing nothing (discharged), whose cells name the payer's network,
    # genesis, device, position, terms, authority fact and keys.
    so_on = hint_witness("fx_src_on")
    assert so_on * so_on == so_on
    if so_on == 1:
        sf = StackBuf(2)
        if op == 1:
            hint_witness(sf, "fx_src_fact")
        else:
            xs = hint_witness("fx_src")
            assert ncg != 1
            assert log(xs) < log(ncg)
            car = cv * xs ** stride * GEN ** off
            fq = fx_source_fact(car, so)
            sf[0] = fq[0]
            sf[1] = fq[1]
        ins[2] = sf[0]
        ins[3] = sf[1]
        q0, q1 = fx_append(lb[GEN ** (2 * FX_KIDS + 10)], lb[GEN ** (2 * FX_KIDS + 11)], sf[0], sf[1])
        lb[GEN ** (2 * FX_KIDS + 12)] = q0
        lb[GEN ** (2 * FX_KIDS + 13)] = q1
    else:
        ins[2] = 0
        ins[3] = 0
        lb[GEN ** (2 * FX_KIDS + 12)] = lb[GEN ** (2 * FX_KIDS + 10)]
        lb[GEN ** (2 * FX_KIDS + 13)] = lb[GEN ** (2 * FX_KIDS + 11)]
    own[GEN ** 0] = 4 + 2 * op
    own[GEN ** 1] = 0
    own[GEN ** 2] = lb[GEN ** (2 * FX_KIDS + 12)]
    own[GEN ** 3] = lb[GEN ** (2 * FX_KIDS + 13)]
    # An open node's given facts; zero in a closed one.
    own[GEN ** 4] = ins[0] * op
    own[GEN ** 5] = ins[1] * op
    own[GEN ** 6] = ins[2] * op
    own[GEN ** 7] = ins[3] * op
    for i in unroll(8, 38):
        own[GEN ** i] = 0
    return


def fx_source_fact(car, so):
    # A credit's source fact: of a carry child owing nothing (discharged), whose cells name the payer's network,
    # genesis, device, position, terms, authority fact and keys.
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
    return fq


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
    tabs = StackBuf(TAB_CELLS)
    assert addr(tabs) == TAB
    sx_tab_fill0(tabs)
    sx_tab_fill123(tabs)
    step = HeapBuf(38)
    carry = HeapBuf(40)
    hint_witness(step[0:38], "ef_step")
    sd = StackBuf(2)
    hint_witness(sd, "ef_step_digest")
    ef_carry(step, sd[0], sd[1], carry)
    carry[GEN ** 38] = 0
    carry[GEN ** 39] = 0
    o = ef_chunk(carry, 0, GEN ** 10, 32, 10)
    pub = GEN ** 0
    pub[1] = o[0]
    pub[GEN] = o[1]
    return

