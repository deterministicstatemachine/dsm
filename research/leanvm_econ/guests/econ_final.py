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
EF_TAG_SIGN = EF_TAG_SIGN_PLACEHOLDER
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
# Research build: a token creation's statement's tag (32 bytes and its zero byte), its successor fact's and its
# anchored policy fact's kind keys.
EF_TAG_CREATE = EF_TAG_CREATE_PLACEHOLDER
FX_KCREATE0 = FX_KCREATE0_PLACEHOLDER
FX_KCREATE1 = FX_KCREATE1_PLACEHOLDER
EF_TAG_SOFI = EF_TAG_SOFI_PLACEHOLDER
FX_KSOFI0 = FX_KSOFI0_PLACEHOLDER
FX_KSOFI1 = FX_KSOFI1_PLACEHOLDER
FX_KPOLICY0 = FX_KPOLICY0_PLACEHOLDER
FX_KPOLICY1 = FX_KPOLICY1_PLACEHOLDER
# Facts (crates/vault_step/src/facts.rs): the empty list's digest, two cells; a 64-byte message hashed alone
# (CHUNK_START | CHUNK_END | ROOT); a facts node's facts children, and the most facts a child's list replays.
FX_L0_0 = FX_L0_0_PLACEHOLDER
FX_L0_1 = FX_L0_1_PLACEHOLDER
FX_MD_64 = (64 + 11 * TWO_32) * Y_TOWER
# Where each signature a program hashes sits in the message it holds (econ_final_program::*_SIG_AT pins them against
# Core's vectors): the authority evidence's delegation and transition, the release's own and its entry's, and the
# claim's in the claim. Successor evidence has no layout here: guests/succ_seg.py decodes it as Core does.
AU_SIG1_AT = AU_SIG1_AT_PLACEHOLDER
AU_SIG2_AT = AU_SIG2_AT_PLACEHOLDER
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
FX_KFSUCC0 = FX_KFSUCC0_PLACEHOLDER
FX_KFSUCC1 = FX_KFSUCC1_PLACEHOLDER
# The release's fixed bytes in its first window from the tail on (RL_W1, from the tail's byte 0) and in its second
# window (RL_W2), the same in every layout; its signature's four header bytes.
RL_W1_AT = RL_W1_AT_PLACEHOLDER
RL_W1_IS = RL_W1_IS_PLACEHOLDER
RL_W2_AT = RL_W2_AT_PLACEHOLDER
RL_W2_IS = RL_W2_IS_PLACEHOLDER
RL_HEAD = RL_HEAD_PLACEHOLDER
RL_TAG_B = RL_TAG_B_PLACEHOLDER
RL_TAG_C = RL_TAG_C_PLACEHOLDER
RL_TAG_D = RL_TAG_D_PLACEHOLDER
RL_TAG_OUT = RL_TAG_OUT_PLACEHOLDER
# Research build: the release's layouts. Its generation's first byte and its position's (in the layout of one-byte
# varints) in the address message, where the cells begin there in that layout, and the end of the 64-byte block in
# which its entry's signature ends and its own begins; the widest varint, the layouts (one for each pair of widths)
# and the shifts (the bytes a layout moves its tail by, from 0). RL_H0: the bytes before the generation every layout
# fixes alike; RL_HL: each layout's other fixed bytes before its tail, layout l's from RL_HL_OFF[l] to RL_HL_OFF[l + 1].
RL_GEN_AT = RL_GEN_AT_PLACEHOLDER
RL_POS_AT = RL_POS_AT_PLACEHOLDER
RL_CELLS_AT = RL_CELLS_AT_PLACEHOLDER
RL_HEAD_END = RL_HEAD_END_PLACEHOLDER
RL_WMAX = RL_WMAX_PLACEHOLDER
RL_LAYOUTS = RL_LAYOUTS_PLACEHOLDER
RL_SHIFTS = RL_SHIFTS_PLACEHOLDER
RL_H0_AT = RL_H0_AT_PLACEHOLDER
RL_H0_IS = RL_H0_IS_PLACEHOLDER
RL_HL_AT = RL_HL_AT_PLACEHOLDER
RL_HL_IS = RL_HL_IS_PLACEHOLDER
RL_HL_OFF = RL_HL_OFF_PLACEHOLDER
# Research build: where the release's address message is cut between its head and its leaf (fx_release_head,
# fx_release_tail): the chunk the header's block is in (RL_HEAD_END - 64 .. RL_HEAD_END), and the blocks of it the
# head hashes, through that block. Every block after it is the release's signature's alone.
RL_CUT_C = RL_CUT_C_PLACEHOLDER
RL_CUT_B = RL_CUT_B_PLACEHOLDER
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
EF_CLAIM_LEN = 50169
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
    # The merge's carry (ef_carry_of, pay 0): the claim's signature verified, the carry owing what stays owed.
    ow0, ow1 = ef_carry_of(step, sd0, sd1, carry, 0)
    return


def ef_carry_of(step, sd0, sd1, carry, pay):
    # The window tables are read at TAB (spx256f.py), T_0 the plain one.
    #
    # Research build: with pay (ec_payment alone; every other caller passes the constant 0) the step is a debit or a
    # burn merged in the same trace as its step, with its authority inherited; the claim's signature S1 is hinted to
    # the cells its check would write and not verified (the claim id still hashes those exact bytes); the carry is
    # written owing nothing, and the list it would owe is returned for ec_payment to discharge in its own trace
    # against the successor evidence's fact. Returned in every mode: the list of the facts the carry owes otherwise.
    cm = HeapBuf(EF_PREFIX)
    dm = HeapBuf(128)
    km = HeapBuf(128)
    ep = HeapBuf(432)
    im = HeapBuf(128)
    ip = HeapBuf(32)
    ct = HeapBuf(50)
    ich = HeapBuf(100)
    sgm = HeapBuf(352)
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

    # ---- S1: the claim's key signed the claim's signing digest of the claim's body. The signature is the claim's
    # last 49,856 bytes; its check writes the signature it verified to the cells the claim id then reads.
    for k in unroll(0, len(EF_TAG_SIGN)):
        sgm[GEN ** k] = EF_TAG_SIGN[k]
    ef_copy(sgm, len(EF_TAG_SIGN), cm, 3, 306)
    sg0, sg1 = fo_hash(sgm, len(EF_TAG_SIGN) + 306)
    ky = StackBuf(4)
    for k in unroll(0, 4):
        ky[k] = ef_cell(cm, 181 + 16 * k)
    sb = fx_srcbuf(3116)
    if pay == 1:
        ss_sig_cells(sb * GEN ** 3)
    else:
        sx_verify(ky[0], ky[1], ky[2], ky[3], sg0, sg1, sb * GEN ** 3)

    # ---- the claim's id: I = the entry tag || the claim, 50 chunks. Its own cells are the tag and the claim's
    # bytes before the signature (the head's from its byte 112: I's byte 32 on), zero under the signature, which
    # runs from I's byte EF_S1_AT - 80 to its end and is read in place (fx_hash1): im holds chunk 0 and chunk 49.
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
    # BLAKE3's tree over 50 chunks: 32 | (16 | (1 | 1)).
    ia = ef_subtree(ich, 0, 5)
    ibt = ef_subtree(ich, 32, 4)
    ic = ef_parent(ich[GEN ** 96], ich[GEN ** 97], ich[GEN ** 98], ich[GEN ** 99], 0)
    ir = ef_parent(ibt[0], ibt[1], ic[0], ic[1], 0)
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
    # The authority is proven once per authority fact: when the parent carry's (the step's cells 20-21) is this one,
    # the same evidence at the same address proved this key for this register, and its three facts are not owed
    # again. Otherwise it is listed first. No signature is owed: each is verified where its bytes are (S1 above, the
    # others by the leaf that opens their evidence, whose fact names the key and the digest signed).
    inh = hint_witness("ef_inherit")
    assert inh * inh == inh
    if pay == 1:
        # A payment's one proof: a debit or a burn (the debit arm below), its authority inherited from its parent.
        assert kind == 0
        assert credit == 0
        assert cre == 0
        assert sofi == 0
        assert inh == 1
    else:
        # A merge of a step's statement: a faucet claim, a credit, a token creation or a SoFi step. A debit or a burn
        # is no step: it is merged only in its payment's one proof (pay 1).
        assert kind + credit + cre + sofi == 1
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
            # The authority's fact unless inherited, F_succ, F_src.
            if inh == 1:
                assert fa[0] == step[GEN ** 20]
                assert fa[1] == step[GEN ** 21]
                b0, b1 = fx_append(FX_L0_0, FX_L0_1, fc[0], fc[1])
                b0, b1 = fx_append(b0, b1, fsr_[0], fsr_[1])
                oh[1] = b0
                oh[GEN] = b1
            else:
                a0, a1 = fx_append(FX_L0_0, FX_L0_1, fa[0], fa[1])
                a0, a1 = fx_append(a0, a1, fc[0], fc[1])
                a0, a1 = fx_append(a0, a1, fsr_[0], fsr_[1])
                oh[1] = a0
                oh[GEN] = a1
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
                # F_policy (facts::anchored_policy): the policy anchored at the token re-hashes to it, releases all its
                # supply at creation, names this register (the step's genesis and device) as its creator, admits its
                # device, and its genesis supply is this supply.
                frb[1] = FX_KPOLICY0
                frb[GEN] = FX_KPOLICY1
                frb[GEN ** 2] = ov[GEN ** 10]
                frb[GEN ** 3] = ov[GEN ** 11]
                for i in unroll(4, 8):
                    frb[GEN ** i] = step[GEN ** i]
                frb[GEN ** 8] = sup
                for k in unroll(9, 12):
                    frb[GEN ** k] = 0
                fpo = ef_chunk(frb, 0, GEN ** 3, 32, 10)
                if inh == 1:
                    assert fa[0] == step[GEN ** 20]
                    assert fa[1] == step[GEN ** 21]
                    b0, b1 = fx_append(FX_L0_0, FX_L0_1, fcr[0], fcr[1])
                    b0, b1 = fx_append(b0, b1, fpo[0], fpo[1])
                    oh[1] = b0
                    oh[GEN] = b1
                else:
                    a0, a1 = fx_append(FX_L0_0, FX_L0_1, fa[0], fa[1])
                    a0, a1 = fx_append(a0, a1, fcr[0], fcr[1])
                    a0, a1 = fx_append(a0, a1, fpo[0], fpo[1])
                    oh[1] = a0
                    oh[GEN] = a1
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
                    if inh == 1:
                        assert fa[0] == step[GEN ** 20]
                        assert fa[1] == step[GEN ** 21]
                        b0, b1 = fx_append(FX_L0_0, FX_L0_1, fsf[0], fsf[1])
                        oh[1] = b0
                        oh[GEN] = b1
                    else:
                        a0, a1 = fx_append(FX_L0_0, FX_L0_1, fa[0], fa[1])
                        a0, a1 = fx_append(a0, a1, fsf[0], fsf[1])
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
                    # A transfer's own fact: F_succ (its leaf verified the device's signature). Its authority is
                    # inherited (pay 1 asserted it): the parent carry's fact is this one.
                    assert fa[0] == step[GEN ** 20]
                    assert fa[1] == step[GEN ** 21]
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
    if pay == 1:
        carry[GEN ** 32] = 0
        carry[GEN ** 33] = 0
    else:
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


def fx_edge_span(pc, po: Const, i0, i1, c: Const, ln: Const, kb: Const, ke: Const, s1, a1: Const, n1: Const, s2, a2: Const, n2: Const):
    # Research build: blocks kb .. ke - 1 of chunk c of a message of ln bytes, each as fx_edge makes it (the
    # message's own cells pc XOR, where a source lies in the block, the instruction's shifted read of the first such
    # source), from the chaining value (i0, i1) the chunk has after its block kb - 1 (the IV at kb = 0). Returned: the
    # chaining value after block ke - 1, the chunk's own when that block ends it. A message cut inside a chunk is
    # hashed by two proofs from the chaining value at the cut, the bytes on each side in one proof only.
    # The blocks are the chunk's: at most 16, from 0 (whole chunks only: ln reaches past chunk c).
    if const((1024 * c + 1024 + 1099511627776 - ln) // 1099511627776 == 1):
        assert i0 == 0
        assert i0 == 1
    if const((ke + 1099511627776 - 17) // 1099511627776 == 1):
        assert i0 == 0
        assert i0 == 1
    cv = StackBuf(34)
    cv[0] = i0
    cv[1] = i1
    for k in unroll(kb, ke):
        mc = StackBuf(4)
        for i in unroll(0, 4):
            mc[i] = pc[GEN ** (64 * c + 4 * k + i - po)]
        if const(((64 * (16 * c + k) + 63 + 1099511627776 - a1) // 1099511627776) * (1 - (64 * (16 * c + k) + 1099511627776 - a1 - 16 * n1) // 1099511627776) == 1):
            wc = StackBuf(6)
            for i in unroll(0, 5):
                wc[i] = s1[GEN ** (4 * (16 * c + k) + 4 - (a1 + 15) // 16 + i)]
            wc[5] = 0
            blake3(mc[0:2], mc[2:4], cv[2 * (k - kb) : 2 * (k - kb) + 2], const(((64 * (1 - ((64 * (16 * c + k) + 64) // ln)) + ((64 * (16 * c + k) + 64) // ln) * (ln - 64 * (16 * c + k))) + BS_SHSEL[(16 - a1 % 16) % 16] + ((1 - (k + 15) // 16) + 2 * ((k + 1) // 16) + 2 * ((64 * (16 * c + k) + 64) // ln) * (1 - ((k + 1) // 16))) * TWO_32) * Y_TOWER + c), cv[2 * (k - kb) + 2 : 2 * (k - kb) + 4], x=wc[2:4], y=wc[4:6], w=wc[0:2])
        elif const(((64 * (16 * c + k) + 63 + 1099511627776 - a2) // 1099511627776) * (1 - (64 * (16 * c + k) + 1099511627776 - a2 - 16 * n2) // 1099511627776) == 1):
            wd = StackBuf(6)
            for i in unroll(0, 5):
                wd[i] = s2[GEN ** (4 * (16 * c + k) + 4 - (a2 + 15) // 16 + i)]
            wd[5] = 0
            blake3(mc[0:2], mc[2:4], cv[2 * (k - kb) : 2 * (k - kb) + 2], const(((64 * (1 - ((64 * (16 * c + k) + 64) // ln)) + ((64 * (16 * c + k) + 64) // ln) * (ln - 64 * (16 * c + k))) + BS_SHSEL[(16 - a2 % 16) % 16] + ((1 - (k + 15) // 16) + 2 * ((k + 1) // 16) + 2 * ((64 * (16 * c + k) + 64) // ln) * (1 - ((k + 1) // 16))) * TWO_32) * Y_TOWER + c), cv[2 * (k - kb) + 2 : 2 * (k - kb) + 4], x=wd[2:4], y=wd[4:6], w=wd[0:2])
        else:
            blake3(mc[0:2], mc[2:4], cv[2 * (k - kb) : 2 * (k - kb) + 2], const(((64 * (1 - ((64 * (16 * c + k) + 64) // ln)) + ((64 * (16 * c + k) + 64) // ln) * (ln - 64 * (16 * c + k))) + ((1 - (k + 15) // 16) + 2 * ((k + 1) // 16) + 2 * ((64 * (16 * c + k) + 64) // ln) * (1 - ((k + 1) // 16))) * TWO_32) * Y_TOWER + c), cv[2 * (k - kb) + 2 : 2 * (k - kb) + 4])
    o = StackBuf(2)
    o[0] = cv[2 * (ke - kb)]
    o[1] = cv[2 * (ke - kb) + 1]
    return o


def fx_hash2_cut(pc, ch, ct, ln: Const, s1, a1: Const, n1: Const, s2, a2: Const, n2: Const, kb: Const):
    # Research build: fx_hash3's chunks up to the one the second source ends in, and that chunk's first kb blocks
    # (fx_edge_span): the release address's head. pc holds the chunks before the first's whole chunks, those between
    # the two's, then the cut chunk's first kb blocks, as fx_hash3 lays them. Returned: the cut chunk's chaining value
    # after its block kb - 1; the chunks before it are in ch.
    if const(a2 // 64 == (a1 + 16 * n1 - 1) // 64):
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
    o = fx_edge_span(pc, 64 * ((a1 + 16 * n1) // 1024 - (a1 + 1023) // 1024) + 64 * ((a2 + 16 * n2) // 1024 - (a2 + 1023) // 1024), B3_IV0, B3_IV1, (a2 + 16 * n2) // 1024, ln, 0, kb, s2, a2, n2, s2, 549755813888, 0)
    return o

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


def fx_wcell(w, ws: Const, we: Const, c: Const):
    # Cell c of a message (its bytes 16 c .. 16 c + 16) as the message's window of bytes ws .. we places it, whose
    # patterns w holds from its byte 0: the window's bytes in it, every other byte zero.
    v = 0
    if const((ws + 1099511627776 - 16 * c) // 1099511627776 == 0):
        # The window begins before the cell: it covers the cell to its end or to the window's.
        if const((we + 1099511627776 - 16 * c - 16) // 1099511627776 == 0):
            if const((16 * c + 1099511627776 - we) // 1099511627776 == 0):
                v = fx_valat(w, 16 * c - ws, 0, we - 16 * c)
        else:
            v = fx_valat(w, 16 * c - ws, 0, 16)
    else:
        # The window begins in the cell, or after it.
        if const((ws + 1099511627776 - 16 * c - 16) // 1099511627776 == 0):
            if const((we + 1099511627776 - 16 * c - 16) // 1099511627776 == 0):
                v = fx_valat(w, 0, ws - 16 * c, we - ws)
            else:
                v = fx_valat(w, 0, ws - 16 * c, 16 * c + 16 - ws)
    return v


def fx_rl_varint(d, e, at: Const, w: Const, inv):
    # The varint of w bytes at byte `at` of the release's address message (exponents in d, patterns in e) as Core's
    # encoding writes a uint64: its first w - 1 bytes carry the continuation bit, its last does not and is not zero
    # (Core refuses a zero written out, and a longer varint ending in zero is not minimal); of RL_WMAX bytes, the last
    # is 1 (the value is below 2^64). Returned: its value, a cell of its integer bits.
    v = 0
    for i in unroll(0, w - 1):
        q = d[GEN ** (at + i)] / GEN ** 128
        assert log(q) < 128
        v = v + (e[GEN ** (at + i)] + 128) * GEN ** (7 * i)
    assert log(d[GEN ** (at + w - 1)]) < 128
    assert e[GEN ** (at + w - 1)] * inv == 1
    if const(w == RL_WMAX):
        assert e[GEN ** (at + w - 1)] == 1
    v = v + e[GEN ** (at + w - 1)] * GEN ** (7 * (w - 1))
    return v


def fx_rl_layout(d1, me, l: Const):
    # The release's layout l: its generation a varint of l // RL_WMAX + 1 bytes, its position of l % RL_WMAX + 1, so
    # the fields between them sit l // RL_WMAX bytes later than in the layout of one-byte varints and the fields
    # after the position (the tail) the shift, the two widths less two, later. The first window, which ends where the
    # cells begin, the shift later: its bytes hinted (d1) and as patterns (me). The bytes Core's encoding fixes before
    # the tail that are this layout's own (the fields between the varints, the body's length). The two varints, read
    # as values. Returned: where the fields between the varints begin and where the tail begins (pointers into me),
    # the generation, the position, and g to the shift.
    hint_witness(d1[0 : RL_CELLS_AT + l // RL_WMAX + l % RL_WMAX], "rl_w1")
    fx_bytes(d1, me, RL_CELLS_AT + l // RL_WMAX + l % RL_WMAX)
    for i in unroll(RL_HL_OFF[l], RL_HL_OFF[l + 1]):
        assert me[GEN ** RL_HL_AT[i]] == RL_HL_IS[i]
    nz = StackBuf(2)
    hint_witness(nz, "rl_nz")
    gv = fx_rl_varint(d1, me, RL_GEN_AT, l // RL_WMAX + 1, nz[0])
    pv = fx_rl_varint(d1, me, RL_POS_AT + l // RL_WMAX, l % RL_WMAX + 1, nz[1])
    return me * GEN ** (RL_GEN_AT + l // RL_WMAX + 1), me * GEN ** (RL_POS_AT + l // RL_WMAX + l % RL_WMAX + 1), gv, pv, GEN ** (l // RL_WMAX + l % RL_WMAX)


def fx_rl_body(me, w2e, bm, chb, ct, ub, se, k: Const):
    # The body's signing message at shift k: 35 + 152,004 + k bytes, 149 chunks at every shift; its byte b is the
    # address message's b - 1, so the cells lie from its byte RL_CELLS_AT + 1 + k and the entry's signature from
    # RL_ESIG_AT + 1 + k to its end. bm's cells that depend on the shift: where the first window ends (cells 111 and
    # 112) and the second window (the message's cells 6,376 .. 6,388, bm's 168 .. 180); the caller writes the others.
    # Returned: the digest the claimant signs.
    bm[GEN ** 111] = fx_wcell(me, 1, RL_CELLS_AT + 1 + k, 111)
    bm[GEN ** 112] = fx_wcell(me, 1, RL_CELLS_AT + 1 + k, 112)
    for c in unroll(6376, 6388):
        bm[GEN ** (c - 6208)] = fx_wcell(w2e, RL_ESIG_AT - 165 + k, RL_ESIG_AT + 1 + k, c)
    fx_hash2(bm, chb, ct, 152039 + k, ub, RL_CELLS_AT + 1 + k, 6265, se, RL_ESIG_AT + 1 + k, 3116)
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
    return rsd[0], rsd[1]


def fx_rl_address_head(me, w2e, hs, am, cha, ct, ub, se, k: Const):
    # The address's message at shift k (30 + 201,868 + k bytes, 198 chunks at every shift) up to its cut: its chunks
    # 0 .. RL_CUT_C - 1 and its chunk RL_CUT_C's first RL_CUT_B blocks, through the header's block. The cells from its
    # byte RL_CELLS_AT + k, the entry's signature from RL_ESIG_AT + k (both read in place, fx_hash2_cut). am's cells
    # that depend on the shift: where the first window ends (cells 111 and 112), the second window (the message's cells
    # 6,376 .. 6,388, am's 168 .. 180), and the header's block (bytes RL_HEAD_END - 64 .. RL_HEAD_END), which reads the
    # entry's signature in place and whose bytes from the entry's end are the message's own cells: the release
    # signature's four header bytes and the first bytes of the release's signature, hs's from its byte 0 (am's cells
    # 222 and 223). The caller writes the others. Returned: the chaining values of chunks 0 .. 127, 128 .. 143 and
    # 144 .. 147 (the subtrees the leaf's tree takes them as), and of chunk 148 after its block 7.
    if const(RL_CUT_C != 148):
        assert ct == 0
        assert ct == 1
    if const(RL_CUT_B != 8):
        assert ct == 0
        assert ct == 1
    am[GEN ** 111] = fx_wcell(me, 0, RL_CELLS_AT + k, 111)
    am[GEN ** 112] = fx_wcell(me, 0, RL_CELLS_AT + k, 112)
    for c in unroll(6376, 6388):
        am[GEN ** (c - 6208)] = fx_wcell(w2e, RL_ESIG_AT - 166 + k, RL_ESIG_AT + k, c)
    am[GEN ** 222] = fx_wcell(hs, RL_SIG_AT - 4 + k, RL_HEAD_END, 9502)
    am[GEN ** 223] = fx_wcell(hs, RL_SIG_AT - 4 + k, RL_HEAD_END, 9503)
    cut = fx_hash2_cut(am, cha, ct, 201898 + k, ub, RL_CELLS_AT + k, 6265, se, RL_ESIG_AT + k, 3116, RL_CUT_B)
    a0 = fx_tree(cha, 0, 5)
    a1 = fx_tree(cha, 32, 5)
    a2 = fx_tree(cha, 64, 5)
    a3 = fx_tree(cha, 96, 5)
    a01 = fx_parent(a0[0], a0[1], a1[0], a1[1], 0)
    a23 = fx_parent(a2[0], a2[1], a3[0], a3[1], 0)
    a03 = fx_parent(a01[0], a01[1], a23[0], a23[1], 0)
    p16 = fx_tree(cha, 128, 4)
    p4 = fx_tree(cha, 144, 2)
    return a03[0], a03[1], p16[0], p16[1], p4[0], p4[1], cut[0], cut[1]


def fx_rl_address_tail(hd, cha, ct, pz, sr, k: Const):
    # The address's message at shift k from its cut on: chunk 148's blocks 8 .. 15, chunks 149 .. 197, every byte the
    # release's signature's (from its byte RL_HEAD_END - RL_SIG_AT - k, read in place; it ends the message), from the
    # chaining values the head states (hd cells 28 .. 35). pz: zero cells, the message's own cells under the
    # signature. Returned: the message's BLAKE3 digest, the tree fx_hash3's chunks make.
    o = fx_edge_span(pz, 64 * RL_CUT_C, hd[GEN ** 34], hd[GEN ** 35], RL_CUT_C, 201898 + k, RL_CUT_B, 16, sr, RL_SIG_AT + k, 3116, sr, 549755813888, 0)
    cha[GEN ** (2 * RL_CUT_C)] = o[0]
    cha[GEN ** (2 * RL_CUT_C + 1)] = o[1]
    fx_inner(sr, cha, ct, RL_SIG_AT + k, 3116)
    fx_edge(pz, 64 * ((201898 + k) // 1024), cha, (201898 + k) // 1024, 201898 + k, sr, RL_SIG_AT + k, 3116, sr, 549755813888, 0)
    q4 = fx_tree(cha, 148, 2)
    q8 = fx_parent(hd[GEN ** 32], hd[GEN ** 33], q4[0], q4[1], 0)
    r8 = fx_tree(cha, 152, 3)
    q16 = fx_parent(q8[0], q8[1], r8[0], r8[1], 0)
    a4 = fx_parent(hd[GEN ** 30], hd[GEN ** 31], q16[0], q16[1], 0)
    a5 = fx_tree(cha, 160, 5)
    a6 = fx_tree(cha, 192, 2)
    a7 = fx_tree(cha, 196, 1)
    a45 = fx_parent(a4[0], a4[1], a5[0], a5[1], 0)
    a67 = fx_parent(a6[0], a6[1], a7[0], a7[1], 0)
    a47 = fx_parent(a45[0], a45[1], a67[0], a67[1], 0)
    inner = fx_parent(hd[GEN ** 28], hd[GEN ** 29], a47[0], a47[1], 1)
    return inner[0], inner[1]


def fx_release_head(hd):
    # Research build: the fact F_rel of a faucet claimant's reserve release at its address. Core's encoding writes
    # the release's generation and recipient position as varints of one to RL_WMAX bytes, so the release has a layout
    # for each pair of widths (RL_LAYOUTS): the prover names its layout (rl_layout), and the program reads the varints'
    # bytes as that layout places them and refuses a layout they do not have. From one copy of the release's bytes:
    # its address, the digest the claimant signs (the body), the digest the entry's AK signs (the entry's body) and the
    # entry's authority evidence's address. The four messages are the same bytes at four alignments; no byte is cut or
    # moved to make them. The bytes from byte RL_CELLS_AT + shift to RL_ESIG_AT - 166 + shift of the address's message
    # (the entry's evidence but its first 24 bytes and last 30) are 6,265 cells hinted once, which each of the four
    # hashes reads in place at its own alignment through the BLAKE3 instruction's shift (fx_hash1, fx_hash2,
    # fx_hash3). The entry's signature and the release's are each verified into the cells the hashes holding it then
    # read in place: the entry's by the body's digest and the address, the release's by the address. The fields
    # before the cells, and those between them and the entry's signature, are two byte windows, read by every hash
    # that holds them and by the checks; no window byte lies under the cells or a signature. The entry's evidence and
    # entry's body sit after both varints, so their two messages are the same at every shift (one program for them);
    # the body's and the address's hold the varints, and each has a program for each shift (fx_rl_body,
    # fx_rl_address_head, fx_rl_address_tail). The fields as Core's encoding places them, by the template: the network's reserve, the payout, a
    # counter of 1, the lengths; the generation and the position read as values. Checked as release_constructible and
    # claimant_entitled check what is not about the parent: the claimant's device id the recipient's, the entry
    # naming the recipient and the claimant's key and AttA, the entry's three keys distinct. The parent root, the
    # generation and the set are stated in the fact, for the reserve step to check against the carry it extends. Its
    # two signatures, the release's and the entry's, both by the claimant's key; the entry's authority evidence is
    # owed.
    #
    # In two proofs, each signature verified in the proof that holds its bytes: this head (mark 9, no child) holds
    # every byte but the release's signature's past the header's block (RL_HEAD_END), verifies the entry's signature,
    # makes the entry's evidence's address, the entry's and the body's signing digests and the address's message up
    # to its cut (fx_rl_address_head), and runs every check; the release leaf (fx_release_tail) verifies the release's
    # signature over the body's digest, hashes the address's message from the cut on, and states F_rel. The head
    # states what the leaf reads, in hd's cells: 0 its mark; 2, 3 the first 32 bytes of the release's signature (its
    # bytes in the header's block, hinted here, rl_sr: the leaf verifies the signature and that it begins with
    # them); 4 .. 27 F_rel's cells 4 .. 27 (all but its address); 28 .. 35 the address's chaining values at the cut;
    # 36 g to the shift; 1 and 37 zero. Two proofs, one hash: no byte is hashed in both, and the address's message
    # runs across them as one BLAKE3 hash, cut between two blocks of a chunk.
    d1 = HeapBuf(RL_CELLS_AT + RL_SHIFTS - 1)
    d2 = HeapBuf(166)
    me = HeapBuf(RL_CELLS_AT + RL_SHIFTS - 1)
    w2e = HeapBuf(166)
    hbb = HeapBuf(48)
    hbc = HeapBuf(32)
    hbd = HeapBuf(48)
    hs = HeapBuf(36)
    am = HeapBuf(224)
    bm = HeapBuf(224)
    cm = HeapBuf(160)
    dm = HeapBuf(128)
    cha = HeapBuf(296)
    chb = HeapBuf(298)
    chc = HeapBuf(200)
    chd = HeapBuf(196)
    ct = HeapBuf(198)
    im = HeapBuf(106)
    # The second window: bytes RL_ESIG_AT - 166 + shift .. RL_ESIG_AT + shift of the address's message (the evidence's
    # last 30 bytes, the two lock keys, the entry signature's header), the same bytes at every shift.
    hint_witness(d2[0:166], "rl_w2")
    fx_bytes(d2, w2e, 166)
    for i in unroll(0, len(RL_W2_AT)):
        assert w2e[GEN ** RL_W2_AT[i]] == RL_W2_IS[i]
    # The layout, and the first window: bytes 0 .. RL_CELLS_AT + shift of the address's message (every field before
    # the entry's evidence, and its first 24 bytes). s1 points at the fields between the varints (from the payout's
    # tag), s2 at the tail (from the operation digest's tag): every field the checks read sits at the same place from
    # one of them, or from the message's start, in every layout.
    lx = hint_witness("rl_layout")
    assert log(lx) < RL_LAYOUTS
    s1, s2, gv, pv, kx = match(log(lx), range(0, RL_LAYOUTS), lambda l: fx_rl_layout(d1, me, l))
    for i in unroll(0, len(RL_H0_AT)):
        assert me[GEN ** RL_H0_AT[i]] == RL_H0_IS[i]
    for i in unroll(0, len(RL_W1_AT)):
        assert s2[GEN ** RL_W1_AT[i]] == RL_W1_IS[i]
    # The program's layout: the entry's signature follows the second window, the release's follows the entry's and
    # its four header bytes, and ends the message.
    if const(RL_ESIG_AT != 102182):
        assert ct == 0
        assert ct == 1
    if const(RL_SIG_AT != 152042):
        assert ct == 0
        assert ct == 1
    # The cells between the windows, hinted once.
    ub = fx_srcbuf(6265)
    hint_witness(ub[4:6269], "rl_cells")
    for c in unroll(0, 198):
        ct[GEN ** c] = c
    # The entry's evidence's address message: 35 + 100,294 bytes, 98 chunks; its byte d is the tail's d + 1,540, so
    # the cells lie from its byte 59. dm holds chunk 0, then chunk 97 (the message's cells 6,208 on are its cells 64
    # on): the tag and the first window's last 24 bytes; the second window's first 30.
    for i in unroll(0, 35):
        hbd[GEN ** i] = RL_TAG_D[i]
    for i in unroll(35, 48):
        hbd[GEN ** i] = s2[GEN ** (i + 1540)]
    for i in unroll(0, 3):
        dm[GEN ** i] = ef_cell(hbd, 16 * i)
    dm[GEN ** 3] = fx_value(s2, 1588, 11)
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
    # The entry's signing message: 30 + 101,821 bytes, 100 chunks; its byte c is the tail's c + 150, so the cells lie
    # from its byte 1,449. cm holds chunks 0 and 1, then chunk 99 (the message's cells 6,336 on are its cells 128 on):
    # the tag and the first window from the tail's byte 180; the second window's first 162 bytes.
    for i in unroll(0, 30):
        hbc[GEN ** i] = RL_TAG_C[i]
    hbc[GEN ** 30] = s2[GEN ** 180]
    hbc[GEN ** 31] = s2[GEN ** 181]
    cm[GEN ** 0] = ef_cell(hbc, 0)
    cm[GEN ** 1] = ef_cell(hbc, 16)
    for i in unroll(2, 90):
        cm[GEN ** i] = ef_cell(s2, 16 * i + 150)
    cm[GEN ** 90] = fx_value(s2, 1590, 9)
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
    k0 = ef_cell(s2, 250)
    k1 = ef_cell(s2, 266)
    k2 = ef_cell(s2, 282)
    k3 = ef_cell(s2, 298)
    se = fx_srcbuf(3116)
    sx_verify(k0, k1, k2, k3, esd[0], esd[1], se * GEN ** 3)
    # The body's signing message (fx_rl_body): bm holds chunks 0 and 1, then chunk 99 (the message's cells 6,336 on
    # are its cells 128 on), then chunk 148 (its cells 192 on): the tag and the first window from its byte 34, the
    # second window, zero under the cells and the signature. The cells every shift has alike here.
    for i in unroll(0, 35):
        hbb[GEN ** i] = RL_TAG_B[i]
    for i in unroll(35, 48):
        hbb[GEN ** i] = me[GEN ** (i - 1)]
    for i in unroll(0, 3):
        bm[GEN ** i] = ef_cell(hbb, 16 * i)
    for i in unroll(3, 111):
        bm[GEN ** i] = ef_cell(me, 16 * i - 1)
    for i in unroll(113, 168):
        bm[GEN ** i] = 0
    for i in unroll(180, 224):
        bm[GEN ** i] = 0
    assert log(kx) < RL_SHIFTS
    r0, r1 = match(log(kx), range(0, RL_SHIFTS), lambda k: fx_rl_body(me, w2e, bm, chb, ct, ub, se, k))
    # The release's signature's first two cells (rl_sr): their bytes in the header's block are the address's, which
    # the head hashes. The leaf verifies the release's signature, by the claimant's key (the entry's AK: the entry
    # names the claimant's, below) over that digest, and that it begins with these cells.
    srh = StackBuf(2)
    hint_witness(srh, "rl_sr")
    # The address's message to its cut (fx_rl_address_head): am holds chunks 0 and 1, then chunk 99 (the message's
    # cells 6,336 on are its cells 128 on) and chunk 148's first eight blocks (its cells 192 on): the first window;
    # the second; the header block's bytes after the entry's signature; zero under the cells and the signature. hs:
    # the release signature's four header bytes (the template's) and the first 32 bytes of the release's signature,
    # the bytes of srh's two cells (fx_cell_bytes). The cells every shift has alike here.
    for i in unroll(0, 4):
        hs[GEN ** i] = RL_HEAD[i]
    fx_cell_bytes(srh[0], hs, 4)
    fx_cell_bytes(srh[1], hs, 20)
    for i in unroll(0, 111):
        am[GEN ** i] = ef_cell(me, 16 * i)
    for i in unroll(113, 168):
        am[GEN ** i] = 0
    for i in unroll(180, 222):
        am[GEN ** i] = 0
    x0, x1, x2, x3, x4, x5, x6, x7 = match(log(kx), range(0, RL_SHIFTS), lambda k: fx_rl_address_head(me, w2e, hs, am, cha, ct, ub, se, k))
    # The claimant's device id is the recipient's; the entry names the recipient, the key and the AttA.
    for i in unroll(0, 10):
        im[GEN ** i] = AU_TAG_DEVID[i]
    ef_copy(im, 10, s2, 74, 64)
    ef_copy(im, 74, s2, 140, 32)
    dv0, dv1 = fo_hash(im, 106)
    ef_same32(s1, 39, dv0, dv1)
    for i in unroll(0, 32):
        assert s2[GEN ** (182 + i)] == s1[GEN ** (5 + i)]
        assert s2[GEN ** (216 + i)] == s1[GEN ** (39 + i)]
        assert s2[GEN ** (316 + i)] == s2[GEN ** (140 + i)]
    for i in unroll(0, 64):
        assert s2[GEN ** (250 + i)] == s2[GEN ** (74 + i)]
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
    # What the leaf reads: F_rel's cells but its address (the parent root, the generation and the position, each a
    # cell of its integer bits, the recipient, its operation digest, the set, the key, the entry's evidence address
    # and authority position, the two signing digests), the address's chaining values at the cut, the shift. Which
    # state the release succeeds is the reserve step's (rs_step), from the parent root, the generation and the set
    # named here.
    hd[GEN ** 0] = 9
    hd[GEN ** 1] = 0
    hd[GEN ** 2] = srh[0]
    hd[GEN ** 3] = srh[1]
    hd[GEN ** 4] = ef_cell(me, 70)
    hd[GEN ** 5] = ef_cell(me, 86)
    hd[GEN ** 6] = gv
    hd[GEN ** 7] = pv
    hd[GEN ** 8] = ef_cell(s1, 5)
    hd[GEN ** 9] = ef_cell(s1, 21)
    hd[GEN ** 10] = ef_cell(s1, 39)
    hd[GEN ** 11] = ef_cell(s1, 55)
    hd[GEN ** 12] = ef_cell(s2, 2)
    hd[GEN ** 13] = ef_cell(s2, 18)
    hd[GEN ** 14] = ef_cell(s2, 36)
    hd[GEN ** 15] = ef_cell(s2, 52)
    hd[GEN ** 16] = k0
    hd[GEN ** 17] = k1
    hd[GEN ** 18] = k2
    hd[GEN ** 19] = k3
    hd[GEN ** 20] = eaddr[0]
    hd[GEN ** 21] = eaddr[1]
    hd[GEN ** 22] = ef_cell(s2, 1539)
    hd[GEN ** 23] = ef_cell(s2, 1555)
    hd[GEN ** 24] = r0
    hd[GEN ** 25] = r1
    hd[GEN ** 26] = esd[0]
    hd[GEN ** 27] = esd[1]
    hd[GEN ** 28] = x0
    hd[GEN ** 29] = x1
    hd[GEN ** 30] = x2
    hd[GEN ** 31] = x3
    hd[GEN ** 32] = x4
    hd[GEN ** 33] = x5
    hd[GEN ** 34] = x6
    hd[GEN ** 35] = x7
    hd[GEN ** 36] = kx
    hd[GEN ** 37] = 0
    return


def fx_release_tail(hd):
    # Research build: the release leaf's own work over its head's cells (hd, fx_release_head): the release's
    # signature by the key the head names over the body's digest it names, verified into the cells the address then
    # reads in place, its first two cells the head's (the bytes it hashed in the header's block); the address's
    # message from the cut on, from the chaining values the head states (fx_rl_address_tail), at the head's shift;
    # the release's address, immutable_addr over the namespace and that digest. Returned: F_rel', the address and
    # the head's cells 4 .. 27.
    kx = hd[GEN ** 36]
    assert log(kx) < RL_SHIFTS
    sr = fx_srcbuf(3116)
    sx_verify(hd[GEN ** 16], hd[GEN ** 17], hd[GEN ** 18], hd[GEN ** 19], hd[GEN ** 24], hd[GEN ** 25], sr * GEN ** 3)
    assert sr[GEN ** 4] == hd[GEN ** 2]
    assert sr[GEN ** 5] == hd[GEN ** 3]
    cha = HeapBuf(396)
    ct = HeapBuf(198)
    for c in unroll(149, 197):
        ct[GEN ** c] = c
    pz = HeapBuf(64)
    for i in unroll(0, 64):
        pz[GEN ** i] = 0
    n0, n1 = match(log(kx), range(0, RL_SHIFTS), lambda k: fx_rl_address_tail(hd, cha, ct, pz, sr, k))
    om = HeapBuf(80)
    for i in unroll(0, 48):
        om[GEN ** i] = RL_TAG_OUT[i]
    fo_put32(om, 48, n0, n1)
    ad0, ad1 = fo_hash(om, 80)
    fab = HeapBuf(28)
    fab[1] = FX_KREL0
    fab[GEN] = FX_KREL1
    fab[GEN ** 2] = ad0
    fab[GEN ** 3] = ad1
    for i in unroll(4, 28):
        fab[GEN ** i] = hd[GEN ** i]
    f = ef_chunk(fab, 0, GEN ** 7, 64, 10)
    return f


def fx_release():
    # The release's head and leaf in one program (the review's harness): the same fact, the head's cells handed over
    # in memory rather than in a statement.
    hd = HeapBuf(38)
    fx_release_head(hd)
    f = fx_release_tail(hd)
    return f


def fx_facts(cv, ncg, own, stride: Const, off: Const):
    # A facts node: the lists of up to FX_KIDS facts children (each child's facts hinted and replayed from the empty
    # list to the digest it states), then the facts of the evidence it holds; it states the list of them all. Each
    # signature is verified where its bytes are, in the leaf or segment that hashes them, never in a node of its own.
    lb = HeapBuf(2 * FX_KIDS + 14)
    so = HeapBuf(12)
    rq = HeapBuf(20)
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
    lb[GEN ** (2 * FX_KIDS + 2)] = lb[GEN ** (2 * FX_KIDS)]
    lb[GEN ** (2 * FX_KIDS + 3)] = lb[GEN ** (2 * FX_KIDS + 1)]
    # The authority evidence's fact, after it: the child that is the run of all the evidence's segments
    # (guests/auth_seg.py, mark 10), from its first byte to its last, its end the fact. The evidence is read as Core
    # reads it, whatever its layout, each walked object's signature verified in the segment holding its bytes. The
    # value taken from the child is a cell of the statement this node verified it against.
    au = hint_witness("fx_auth_on")
    assert au * au == au
    if au == 1:
        xa = hint_witness("fx_auth_kid")
        assert ncg != 1
        assert log(xa) < log(ncg)
        ak = cv * xa ** stride * GEN ** off
        assert ak[GEN ** 0] == 10
        assert ak[GEN ** 6] == 1
        assert ak[GEN ** 7] == 1
        a0, a1 = fx_append(lb[GEN ** (2 * FX_KIDS + 2)], lb[GEN ** (2 * FX_KIDS + 3)], ak[GEN ** 4], ak[GEN ** 5])
        lb[GEN ** (2 * FX_KIDS + 4)] = a0
        lb[GEN ** (2 * FX_KIDS + 5)] = a1
    else:
        lb[GEN ** (2 * FX_KIDS + 4)] = lb[GEN ** (2 * FX_KIDS + 2)]
        lb[GEN ** (2 * FX_KIDS + 5)] = lb[GEN ** (2 * FX_KIDS + 3)]
    # The successor evidence's fact, after it: the evidence read as Core reads it (guests/succ_seg.py, ss_segment),
    # whatever its layout, from its first byte to its device's signature, which is verified whole in the proof that
    # reads it. The fact is a transfer's (a debit's, or a credit's own successor's, naming the embedded parent and
    # what Core holds of a payee's own operation) or a faucet claim's: the operation's kind and the form the prover
    # names decide which, and the fact's tag says which.
    #
    # Three ways, the prover's choice, each the whole evidence:
    # - read here as one segment that is the first and the last (no child);
    # - its last segment read here, and a child that is the run of the segments before it: a successor run (mark 7)
    #   from the evidence's first byte, not ended, whose end digest is the digest of the state this segment starts
    #   from;
    # - a child that is the run of all its segments: from the first byte to the last, its end the fact.
    # Every value taken from a child is a cell of the statement this node verified the child against.
    su = hint_witness("fx_succ_on")
    assert su * su == su
    if su == 1:
        sr = hint_witness("fx_succ_run")
        sh = hint_witness("fx_succ_here")
        assert sr * sr == sr
        assert sh * sh == sh
        assert (1 + sr) * (1 + sh) == 0
        zz = StackBuf(2)
        if sh == 1:
            zf, zl, zi0, zi1, zo0, zo1 = ss_segment()
            assert zl == 1
            if sr == 1:
                xr = hint_witness("fx_succ_kid")
                assert ncg != 1
                assert log(xr) < log(ncg)
                rk = cv * xr ** stride * GEN ** off
                assert rk[GEN ** 0] == 7
                assert rk[GEN ** 6] == 1
                assert rk[GEN ** 7] == 0
                assert rk[GEN ** 4] == zi0
                assert rk[GEN ** 5] == zi1
                assert zf == 0
            else:
                assert zf == 1
            zz[0] = zo0
            zz[1] = zo1
        else:
            xw = hint_witness("fx_succ_kid")
            assert ncg != 1
            assert log(xw) < log(ncg)
            wk = cv * xw ** stride * GEN ** off
            assert wk[GEN ** 0] == 7
            assert wk[GEN ** 6] == 1
            assert wk[GEN ** 7] == 1
            zz[0] = wk[GEN ** 4]
            zz[1] = wk[GEN ** 5]
        s0, s1 = fx_append(lb[GEN ** (2 * FX_KIDS + 4)], lb[GEN ** (2 * FX_KIDS + 5)], zz[0], zz[1])
        lb[GEN ** (2 * FX_KIDS + 6)] = s0
        lb[GEN ** (2 * FX_KIDS + 7)] = s1
    else:
        lb[GEN ** (2 * FX_KIDS + 6)] = lb[GEN ** (2 * FX_KIDS + 4)]
        lb[GEN ** (2 * FX_KIDS + 7)] = lb[GEN ** (2 * FX_KIDS + 5)]
    # A reserve release's fact, after it: the child that is the run of all the release's segments
    # (guests/rel_seg.py, mark 11), from its first byte to its last, its end the fact. The release is read as Core
    # reads it, whatever its layout, each signature verified in the segment holding its bytes. The value taken from
    # the child is a cell of the statement this node verified it against.
    rl_on = hint_witness("fx_rel_on")
    assert rl_on * rl_on == rl_on
    if rl_on == 1:
        xh = hint_witness("fx_rel_kid")
        assert ncg != 1
        assert log(xh) < log(ncg)
        hd = cv * xh ** stride * GEN ** off
        assert hd[GEN ** 0] == 11
        assert hd[GEN ** 6] == 1
        assert hd[GEN ** 7] == 1
        q0, q1 = fx_append(lb[GEN ** (2 * FX_KIDS + 6)], lb[GEN ** (2 * FX_KIDS + 7)], hd[GEN ** 4], hd[GEN ** 5])
        lb[GEN ** (2 * FX_KIDS + 8)] = q0
        lb[GEN ** (2 * FX_KIDS + 9)] = q1
    else:
        lb[GEN ** (2 * FX_KIDS + 8)] = lb[GEN ** (2 * FX_KIDS + 6)]
        lb[GEN ** (2 * FX_KIDS + 9)] = lb[GEN ** (2 * FX_KIDS + 7)]
    # A credit's source, after it: a carry child owing nothing (discharged), whose cells name the payer's network,
    # genesis, device, position and terms.
    so_on = hint_witness("fx_src_on")
    assert so_on * so_on == so_on
    if so_on == 1:
        xs = hint_witness("fx_src")
        assert ncg != 1
        assert log(xs) < log(ncg)
        car = cv * xs ** stride * GEN ** off
        sf = fx_source_fact(car, so)
        q0, q1 = fx_append(lb[GEN ** (2 * FX_KIDS + 8)], lb[GEN ** (2 * FX_KIDS + 9)], sf[0], sf[1])
        lb[GEN ** (2 * FX_KIDS + 10)] = q0
        lb[GEN ** (2 * FX_KIDS + 11)] = q1
    else:
        lb[GEN ** (2 * FX_KIDS + 10)] = lb[GEN ** (2 * FX_KIDS + 8)]
        lb[GEN ** (2 * FX_KIDS + 11)] = lb[GEN ** (2 * FX_KIDS + 9)]
    # Research build: a faucet claim's reserve fact F_res, after it: a reserve-lineage carry child owing nothing
    # (RC_n, mark 8), whose cells name the generation, the set, the release's address, recipient, position,
    # operation digest and claimant key.
    rs_on = hint_witness("fx_res_on")
    assert rs_on * rs_on == rs_on
    if rs_on == 1:
        xq = hint_witness("fx_res")
        assert ncg != 1
        assert log(xq) < log(ncg)
        rc = cv * xq ** stride * GEN ** off
        rf = fx_reserve_fact(rc, rq)
        q0, q1 = fx_append(lb[GEN ** (2 * FX_KIDS + 10)], lb[GEN ** (2 * FX_KIDS + 11)], rf[0], rf[1])
        lb[GEN ** (2 * FX_KIDS + 12)] = q0
        lb[GEN ** (2 * FX_KIDS + 13)] = q1
    else:
        lb[GEN ** (2 * FX_KIDS + 12)] = lb[GEN ** (2 * FX_KIDS + 10)]
        lb[GEN ** (2 * FX_KIDS + 13)] = lb[GEN ** (2 * FX_KIDS + 11)]
    own[GEN ** 0] = 4
    own[GEN ** 1] = 0
    own[GEN ** 2] = lb[GEN ** (2 * FX_KIDS + 12)]
    own[GEN ** 3] = lb[GEN ** (2 * FX_KIDS + 13)]
    for i in unroll(4, 38):
        own[GEN ** i] = 0
    return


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
    # Research build: the reserve step RS_n (crates/vault_step/src/reserve.rs, reserve_step). Release n, whose fact
    # F_rel' a facts child states as its whole list, extends the reserve-lineage carry RC_{n-1} (a child of mark 8
    # owing nothing) or, at n = 1, R_0 of the reserve under the release's set. As Core's release_constructible checks
    # it against the parent: n = g + 1 (n = 1 from R_0), n at most 800,000,000 (the remaining supply covers the
    # payout), the release's parent root X_{n-1}, its set the parent's. It states RC_n's cells: mark 8, n, the set,
    # X_n (the state of remaining supply S - 10,000 n, generation n, predecessor the release's address), d_n, the
    # release's address, step_{n-1}, the recipient, operation digest, position and key, the entry's authority fact,
    # the parent's statement digest, owing that authority fact, the history with leaf n written. It holds no
    # signature and no evidence bytes.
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
    xf = hint_witness("rs_facts")
    assert ncg != 1
    assert log(xf) < log(ncg)
    fac = cv * xf ** stride * GEN ** off
    assert fac[GEN ** 0] == 4
    l0, l1 = fx_append(FX_L0_0, FX_L0_1, fq[0], fq[1])
    assert fac[GEN ** 2] == l0
    assert fac[GEN ** 3] == l1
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
    # The entry's authority fact, owed: its evidence's address, the recipient, its authority position, the network,
    # the key (all the release fact's), and the authority values hinted, which the authority leaf states.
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
    o0, o1 = fx_append(FX_L0_0, FX_L0_1, ff[0], ff[1])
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
    own[GEN ** 32] = o0
    own[GEN ** 33] = o1
    own[GEN ** 34] = h0
    own[GEN ** 35] = h1
    own[GEN ** 36] = 0
    own[GEN ** 37] = 0
    return


def fx_discharge(cv, ncg, own, stride: Const, off: Const):
    # A carry child and a facts child whose list is exactly what the carry owes: the carry, owing nothing. The carry
    # is a register's (mark 3) or, research build, a reserve step's (mark 8, rs_step), whose owed list is its
    # release's entry's authority fact: discharged, it is the reserve-lineage carry RC_n.
    xc = hint_witness("dc_carry")
    xf = hint_witness("dc_facts")
    assert ncg != 1
    assert log(xc) < log(ncg)
    assert log(xf) < log(ncg)
    car = cv * xc ** stride * GEN ** off
    fac = cv * xf ** stride * GEN ** off
    assert (car[GEN ** 0] + 3) * (car[GEN ** 0] + 8) == 0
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

