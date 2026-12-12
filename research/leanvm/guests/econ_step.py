# One step of a device's economic register, a transfer the device pays (DSM Amendment A46), as a leanVM program over
# the BLAKE3 instruction. Research build; the Rust reference it must agree with is crates/vault_step/src/econ.rs, a
# port of DSM Core's checks held to Core's own bytes (dsm/tests/vectors/economic_debit_step.bin).
#
# This program states the part of a step that needs none of its long byte strings: the operation's write set, the
# balance leaf under both roots, and the commitments that tie them to the step's manifest. From the device, the
# state before, the transfer's fields and the digests of the step's other objects, it proves:
# - the cleared operation (the transfer's bytes with its own signature empty) and its digest;
# - the amount is not zero, the recipient is another device, the token is the native one;
# - the balance before is the balance after plus the amount, and a balance of zero is no leaf;
# - the balance leaf before folds to the root before, and the leaf after, over the same siblings, to the root;
# - the manifest's address over the authority position and the three evidence addresses;
# - the digest the device's key signs for its successor.
# - the transition witness's bytes, hashed to the address the step names.
# What it takes as given, and names in its statement for another proof to hold: the relationship commitment C and
# the operation digest, which the successor evidence's own proof computes from the one copy of its bytes (with the
# cleared digest this program computes, the binding to the transfer's fields), the address of the successor evidence,
# and the authority position and the address of its evidence.
#
# It is compiled with vault_step.py's value, integer and hashing routines (crates/vault_step/src/econ_program.rs).
from snark_lib import *

ES_TAG_OP_DIGEST = ES_TAG_OP_DIGEST_PLACEHOLDER
ES_TAG_BALANCE_KEY = ES_TAG_BALANCE_KEY_PLACEHOLDER
ES_TAG_LEAF_STATE = ES_TAG_LEAF_STATE_PLACEHOLDER
ES_TAG_MANIFEST = ES_TAG_MANIFEST_PLACEHOLDER
ES_TAG_SUBSTRATE = ES_TAG_SUBSTRATE_PLACEHOLDER
ES_TAG_STATEMENT = ES_TAG_STATEMENT_PLACEHOLDER
ES_TAG_ACTIVATION = ES_TAG_ACTIVATION_PLACEHOLDER
ES_TAG_OPID = ES_TAG_OPID_PLACEHOLDER
ES_TAG_WITNESS = ES_TAG_WITNESS_PLACEHOLDER
# The transition witness's envelope (0x001D v2), and what follows its four digests up to the balance before: one
# mutation (u32be), the mutation's envelope (0x001E v1), its shape (a balance mutation from a balance).
ES_W_ENV = ES_W_ENV_PLACEHOLDER
ES_W_MID = ES_W_MID_PLACEHOLDER
# x^(-8t) for t < 8, entry t: a limb's bytes from t on, moved to its start.
ES_XINV = ES_XINV_PLACEHOLDER
# The economic register's activation root, the empty tree's, as a byte list.
ES_EMPTY_ROOT = ES_EMPTY_ROOT_PLACEHOLDER
# The empty EK key tree's commitment (vault_step::ek::KeyTree), two cells.
EK_EMPTY0 = EK_EMPTY0_PLACEHOLDER
EK_EMPTY1 = EK_EMPTY1_PLACEHOLDER
# The native token's policy and its commitment, as byte lists.
ES_POLICY = ES_POLICY_PLACEHOLDER
ES_COMMIT = ES_COMMIT_PLACEHOLDER
# Core's envelopes: a balance leaf (0x001F v1) and an admission manifest (0x001C v1).
ES_ENV_BALANCE = [0, 31, 0, 1]
ES_ENV_MANIFEST = [0, 28, 0, 1]
ES_OP_TRANSFER = 39
# A faucet claim (research build): its statement's tag; what follows the witness's four digests up to the balance
# after (one mutation, its envelope, from absent, to present); the reserve-release source's envelope; the network's
# reserve id; the payout as eight big-endian bytes.
ES_TAG_FAUCET = ES_TAG_FAUCET_PLACEHOLDER
ES_W_MID_CREDIT = ES_W_MID_CREDIT_PLACEHOLDER
ES_ENV_RELEASE_SOURCE = [0, 93, 0, 1]
ES_RESERVE_ID = ES_RESERVE_ID_PLACEHOLDER
ES_PAYOUT = ES_PAYOUT_PLACEHOLDER
# A peer credit (research build): its statement's tag; the source-id and consumed-source-key tags; the envelopes of a
# mutation (0x001E v1), a consumed-source leaf (0x0022 v1) and a validated peer debit source (0x0025 v1).
ES_TAG_CREDIT = ES_TAG_CREDIT_PLACEHOLDER
ES_TAG_SOURCE = ES_TAG_SOURCE_PLACEHOLDER
ES_TAG_CONSUMED_KEY = ES_TAG_CONSUMED_KEY_PLACEHOLDER
ES_ENV_MUTATION = [0, 30, 0, 1]
ES_ENV_CONSUMED = [0, 34, 0, 1]
ES_ENV_PEER_SOURCE = [0, 37, 0, 1]
# A credit's EK keys (research build, crates/vault_step/src/credit_facts.rs): the key leaf's tag and zero byte, one
# cell; the relationship's, the certificate's and the receipt targets' tags, as byte lists; the facts' kind keys
# (sync, acceptance) and the empty list, two cells each; the most
# steps a credit takes in before it.
EK_TAG_LEAF = EK_TAG_LEAF_PLACEHOLDER
EK_TAG_SMT = EK_TAG_SMT_PLACEHOLDER
EK_TAG_CERT = EK_TAG_CERT_PLACEHOLDER
EK_TAG_BIND = EK_TAG_BIND_PLACEHOLDER
EK_TAG_BCAN = EK_TAG_BCAN_PLACEHOLDER
EK_KSYNC0 = EK_KSYNC0_PLACEHOLDER
EK_KSYNC1 = EK_KSYNC1_PLACEHOLDER
EK_KACC0 = EK_KACC0_PLACEHOLDER
EK_KACC1 = EK_KACC1_PLACEHOLDER
EK_L0_0 = EK_L0_0_PLACEHOLDER
EK_L0_1 = EK_L0_1_PLACEHOLDER
EK_SYNC_MAX = 16
EK_MD_NODE = (64 + 4 * 4294967296) * 18446744073709551616
EK_MD_TOP = (64 + 12 * 4294967296) * 18446744073709551616
EK_MD_LIST = (64 + 11 * 4294967296) * 18446744073709551616
# The default node at each height as the 512 cells of a sibling list, deepest first; and each cut of them (es_cut).
ES_DEF = ES_DEF_PLACEHOLDER
ES_DF3 = ES_DF3_PLACEHOLDER
ES_DR3 = ES_DR3_PLACEHOLDER
ES_DF7 = ES_DF7_PLACEHOLDER
ES_DR7 = ES_DR7_PLACEHOLDER
ES_DF9 = ES_DF9_PLACEHOLDER
ES_DR9 = ES_DR9_PLACEHOLDER
ES_DF11 = ES_DF11_PLACEHOLDER
ES_DR11 = ES_DR11_PLACEHOLDER
ES_DF13 = ES_DF13_PLACEHOLDER
ES_DR13 = ES_DR13_PLACEHOLDER

# ---- body ----


def es_byte_table():
    # T[g^b] = b as a bit pattern, b < 256.
    t = HeapBuf(256)
    for b in unroll(0, 256):
        t[GEN ** b] = b
    return t


@inline
def es_half(tab, h, t: Const):
    # The 16 bytes of the cell h, each hinted in the exponent and below 256, rebuilding it. Returned as two pieces:
    # its first t bytes (t < 8) where they begin, and its last 16 - t bytes where they fall at the start of a cell
    # (bytes t..8 at 0, bytes 8..8+t at 8-t, bytes 8+t..16 in the high limb at 0). Each limb's first t bytes (a, c)
    # are its partial sums; the rest (b, d) is (h + a + Y c) x^(-8t): x^(8t) is in the 64-bit subfield, so it acts
    # on each limb alone.
    d = StackBuf(16)
    hint_windows_exponent(d, h, 0, 8, 16, 0)
    lo = 0
    hi = 0
    a = 0
    c = 0
    for k in unroll(0, 8):
        dl = d[k]
        dh = d[8 + k]
        assert log(dl) < 256
        assert log(dh) < 256
        lo = lo + tab[dl] * GEN ** (8 * k)
        hi = hi + tab[dh] * GEN ** (8 * k)
        if const(k == t - 1):
            a = lo
            c = hi
    assert lo + Y_TOWER * hi == h
    r = (h + a + Y_TOWER * c) * ES_XINV[t] + c * GEN ** (8 * (8 - t))
    return a, r


def es_witness(wm, path, hb: Const, wt, nt: Const, tl: Const):
    # BLAKE3 of the transition witness's message (its tag, the zero byte, then its bytes): the first hb bytes as
    # nibble patterns in wm (zero to the end of their last cell), then the 256 siblings from the path's 512 cells,
    # then its tl bytes after them: the credit sources. The siblings begin at byte hb % 16 of a cell, so each half's
    # first 16 - hb % 16 bytes end a cell and the rest begin the next. When the tail is the empty credit list (four
    # zero bytes, nt = 0) it is the zero the last cells already hold; otherwise wt holds it as nibble patterns from
    # the cell the siblings end in, zero before byte hb % 16, over nt cells. hb + 8,192 + tl bytes: 8 chunks, then
    # hb + tl bytes.
    tab = es_byte_table()
    oc = HeapBuf(532)
    pa = HeapBuf(512)
    pr = HeapBuf(512)
    ch = HeapBuf(18)
    ct = HeapBuf(9)
    for c in unroll(0, 9):
        ct[GEN ** c] = c
    for i in unroll(0, hb // 16):
        oc[GEN ** i] = es_cell(wm * GEN ** (32 * i))
    for xi in mul_range(1, GEN ** 512):
        a, r = es_half(tab, path[xi], 16 - hb % 16)
        pa[xi] = a
        pr[xi] = r
    ob = oc * GEN ** (hb // 16)
    ob[1] = es_cell(wm * GEN ** (32 * (hb // 16))) + Y_TOWER * GEN ** (8 * (hb % 16 - 8)) * pa[1]
    for xi in mul_range(1, GEN ** 511):
        ob[xi * GEN] = pr[xi] + Y_TOWER * GEN ** (8 * (hb % 16 - 8)) * pa[xi * GEN]
    if const(nt == 0):
        ob[GEN ** 512] = pr[GEN ** 511]
        for i in unroll(hb // 16 + 513, 532):
            oc[GEN ** i] = 0
    else:
        ob[GEN ** 512] = pr[GEN ** 511] + es_cell(wt)
        for i in unroll(1, nt):
            ob[GEN ** (512 + i)] = es_cell(wt * GEN ** (32 * i))
        for i in unroll(hb // 16 + 512 + nt, 532):
            oc[GEN ** i] = 0
    for cg in mul_range(1, GEN ** 8):
        es_op_chunk(oc, cg, GEN ** 16, 64, ct, ch)
    es_op_chunk(oc, GEN ** 8, GEN ** ((hb + tl + 63) // 64), const(hb + tl - 64 * ((hb + tl - 1) // 64)), ct, ch)
    a8 = es_subtree(ch, 0, 3)
    w = es_parent(a8[0], a8[1], ch[GEN ** 16], ch[GEN ** 17], 1)
    return w

def es_value(nib):
    # The next 32-byte value of the stream `es_value`: its two cells, then its nibbles.
    c = StackBuf(2)
    hint_witness(c, "es_value")
    p, d = value_nibbles(c[0], c[1], nib)
    return c[0], c[1], p, d


def es_digits(n: Const):
    # The next integer of the stream `es_digits`, n digits, each range-checked.
    d = HeapBuf(GEN ** n)
    hint_witness(d[0:n], "es_digits")
    for k in unroll(0, n):
        assert log(d[GEN ** k]) < 16
    return d


def es_put_u64_le(m, at: Const, d, nib):
    # A 16-digit integer as 8 little-endian bytes at byte `at`: a byte's low nibble is the lower digit.
    for j in unroll(0, 16):
        m[GEN ** (2 * at + j)] = nib[d[GEN ** j]]
    return


def es_put_le32(m, at: Const, v: Const):
    # u32le(v) at byte `at`, v < 256.
    m[GEN ** (2 * at)] = const(v % 16)
    m[GEN ** (2 * at + 1)] = const(v // 16)
    for i in unroll(2, 8):
        m[GEN ** (2 * at + i)] = 0
    return


def es_hash(m, n: Const):
    # BLAKE3 of the n bytes whose nibble patterns m holds, n <= 1024: hash_msg's one chunk, its full blocks in a loop
    # (the program stays short), the last block read only up to byte n.
    cb = HeapBuf(34)
    cb[1] = B3_IV0
    cb[GEN] = B3_IV1
    for jg in mul_range(1, GEN ** ((n - 1) // 64)):
        pb = m * pow2k(jg, 7)
        mc = StackBuf(4)
        for c in unroll(0, 4):
            lo = 0
            hi = 0
            for k in unroll(0, 16):
                lo = lo + pb[GEN ** (32 * c + k)] * GEN ** (4 * k)
                hi = hi + pb[GEN ** (32 * c + 16 + k)] * GEN ** (4 * k)
            mc[c] = lo + Y_TOWER * hi
        fl = HeapBuf(1)
        if jg == 1:
            fl[1] = 1
        else:
            fl[1] = 0
        j2 = jg * jg
        cv = StackBuf(2)
        cv[0] = cb[j2]
        cv[1] = cb[j2 * GEN]
        md = StackBuf(1)
        md[0] = (64 + fl[1] * TWO_32) * Y_TOWER
        nxt = StackBuf(2)
        blake3(mc[0:2], mc[2:4], cv, md[0], nxt)
        cb[j2 * GEN ** 2] = nxt[0]
        cb[j2 * GEN ** 3] = nxt[1]
    blk = (n - 1) // 64
    mc = StackBuf(4)
    for c in unroll(0, 4):
        lo = 0
        hi = 0
        for k in unroll(0, 16):
            if const((2 * (64 * blk + 16 * c) + k) // (2 * n) == 0):
                lo = lo + m[GEN ** (2 * (64 * blk + 16 * c) + k)] * GEN ** (4 * k)
            if const((2 * (64 * blk + 16 * c) + k + 16) // (2 * n) == 0):
                hi = hi + m[GEN ** (2 * (64 * blk + 16 * c) + k + 16)] * GEN ** (4 * k)
        mc[c] = lo + Y_TOWER * hi
    cv = StackBuf(2)
    cv[0] = cb[GEN ** (2 * blk)]
    cv[1] = cb[GEN ** (2 * blk + 1)]
    out = StackBuf(2)
    if const(blk == 0):
        blake3(mc[0:2], mc[2:4], cv, const((n + 11 * TWO_32) * Y_TOWER), out)
    else:
        blake3(mc[0:2], mc[2:4], cv, const((n - 64 * blk + 10 * TWO_32) * Y_TOWER), out)
    return out


def es_cell(p):
    # The cell of the 16 bytes whose 32 nibble patterns p holds.
    lo = 0
    hi = 0
    for k in unroll(0, 16):
        lo = lo + p[GEN ** k] * GEN ** (4 * k)
        hi = hi + p[GEN ** (16 + k)] * GEN ** (4 * k)
    return lo + Y_TOWER * hi


def es_op_chunk(oc, cg, nbk, last_len, ct, ch):
    # Chunk c (cg = g^c) of the operation's message, 64 cells from cell 64 c, nbk = g^(its blocks), its last block
    # last_len bytes long; its chaining value to ch at 2c.
    pc = oc * pow2k(cg, 6)
    cb = HeapBuf(34)
    cb[1] = B3_IV0
    cb[GEN] = B3_IV1
    for jg in mul_range(1, nbk):
        pb = pc * pow2k(jg, 2)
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
            fl[GEN] = 2
            fl[GEN ** 2] = last_len
        else:
            fl[GEN] = 0
            fl[GEN ** 2] = 64
        j2 = jg * jg
        cv = StackBuf(2)
        cv[0] = cb[j2]
        cv[1] = cb[j2 * GEN]
        md = StackBuf(1)
        md[0] = (fl[GEN ** 2] + (fl[1] + fl[GEN]) * TWO_32) * Y_TOWER + ct[cg]
        nxt = StackBuf(2)
        blake3(mc[0:2], mc[2:4], cv, md[0], nxt)
        cb[j2 * GEN ** 2] = nxt[0]
        cb[j2 * GEN ** 3] = nxt[1]
    c2 = cg * cg
    k2 = nbk * nbk
    ch[c2] = cb[k2]
    ch[c2 * GEN] = cb[k2 * GEN]
    return


def es_parent(l0, l1, r0, r1, root: Const):
    # A BLAKE3 parent node over two chaining values, flagged the root at the top (vault_step.py's `parent`).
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


def es_subtree(ch, base: Const, k: Const):
    # The BLAKE3 parent over the 2^k chunk values from chunk `base` (k <= 5), not the root. Level l of the tree sits
    # at cell 2 (2^(k+1) - 2^(k-l+1)) of one buffer.
    lv = StackBuf(128)
    for i in unroll(0, 2 ** (k + 1)):
        lv[i] = ch[GEN ** (2 * base + i)]
    for l in unroll(0, k):
        for i in unroll(0, 2 ** (k - l - 1)):
            o = es_parent(lv[2 * (2 ** (k + 1) - 2 ** (k - l + 1)) + 4 * i], lv[2 * (2 ** (k + 1) - 2 ** (k - l + 1)) + 4 * i + 1], lv[2 * (2 ** (k + 1) - 2 ** (k - l + 1)) + 4 * i + 2], lv[2 * (2 ** (k + 1) - 2 ** (k - l + 1)) + 4 * i + 3], 0)
            lv[2 * (2 ** (k + 1) - 2 ** (k - l)) + 2 * i] = o[0]
            lv[2 * (2 ** (k + 1) - 2 ** (k - l)) + 2 * i + 1] = o[1]
    t = StackBuf(2)
    t[0] = lv[2 * (2 ** (k + 1) - 2)]
    t[1] = lv[2 * (2 ** (k + 1) - 2) + 1]
    return t


def es_debit(out):
    # The step's cells in `out`, two cells a value: 0 the genesis, 2 the device, 4 the root before, 6 the root after,
    # 8 and 9 the position before and after (`int_limb`), 10 what the step owes (its digest of the facts it takes as
    # given), 12 the authority position, 14 the operation digest, 16 the witness's address, 18 the manifest's
    # address, 20 the network, 22 A46's activation commitment c_0 over the network, the device and the root before,
    # 24 1 when the step is the first, from the activation root at position 0.
    nib = nib_table()
    bt = bit_table()
    node_m = HeapBuf(4)
    leaf_m = HeapBuf(4)
    for c in unroll(0, 4):
        node_m[GEN ** c] = NODE_M[c]
        leaf_m[GEN ** c] = LEAF_M[c]

    # ---- the values ----
    g0, g1, gp, gd_ = es_value(nib)  # the genesis
    dv0, dv1, dvp, dvd = es_value(nib)  # the device
    rp0, rp1, rpp, rpd = es_value(nib)  # the root before
    cp0, cp1, cpp, cpd = es_value(nib)  # the relationship commitment C
    td0, td1, tdp, tdd = es_value(nib)  # the recipient's device
    tg0, tg1, tgp, tgd = es_value(nib)  # the recipient's genesis
    tm0, tm1, tmp, tmd = es_value(nib)  # the transfer's terms commitment
    ap0, ap1, app, apd = es_value(nib)  # the authority position
    aa0, aa1, aap, aad = es_value(nib)  # the authority evidence's address
    sa0, sa1, sap, sad = es_value(nib)  # the successor evidence's address
    wa0, wa1, wap, wad = es_value(nib)  # the witness's address
    nw0, nw1, nwp, nwd = es_value(nib)  # the network: the register's storage set
    od0, od1, odp, odd = es_value(nib)  # the operation digest, owed: the successor evidence's proof computes it
    position = es_digits(16)  # the position before
    amount = es_digits(16)
    locked = es_digits(16)
    after = es_digits(16)
    gone = hint_witness("es_gone")  # the balance is spent whole and its leaf removed
    assert gone * gone == gone
    side = hint_witness("es_side")  # which half of the recipient differs from the device
    assert side * side == side
    act = hint_witness("es_act")  # the first step, from the activation root at position 0
    assert act * act == act
    pol = hint_witness("es_pol")  # the transfer declares the OnlineChecked authority policy (its 74-byte tail)
    assert pol * pol == pol
    if act == 1:
        assert gval(position, 16) == 1
        for i in unroll(0, 32):
            assert rpp[GEN ** (2 * i)] == const(ES_EMPTY_ROOT[i] % 16)
            assert rpp[GEN ** (2 * i + 1)] == const(ES_EMPTY_ROOT[i] // 16)

    # ---- the write set: a pure debit of exactly the operation's amount ----
    assert gval(amount, 16) != 1
    before = HeapBuf(16)
    add_digits(after, 16, amount, 16, before, 16, 1)
    # The balance after is zero exactly when the leaf is removed (char 2: gone + 1 is not gone).
    left = gval(after, 16)
    assert gone * (left + 1) == 0
    assert left + 1 + gone != 0
    # A transfer to the device itself is a credit, not this step: one half of the recipient differs.
    assert side * (td0 + dv0) + (side + 1) * (td1 + dv1) != 0
    # The position is the successor, and there is one: a carry out of the top digit is refused.
    one = HeapBuf(1)
    one[1] = GEN
    position2 = HeapBuf(16)
    add_digits(position, 16, one, 1, position2, 16, 1)

    # ---- the cleared operation: Operation::Transfer's bytes with an empty signature, then the authority policy's
    # tail when it declares one (AuthorityPolicy::append_canonical: tag 1, mode OnlineChecked 0, the policy id and the
    # anchor set id, each 32 bytes after its length); an OfflineBearerRequired transfer has no write set ----
    om = HeapBuf(648)
    for i in unroll(0, len(ES_TAG_OP_DIGEST)):
        om[GEN ** (2 * i)] = const(ES_TAG_OP_DIGEST[i] % 16)
        om[GEN ** (2 * i + 1)] = const(ES_TAG_OP_DIGEST[i] // 16)
    om[GEN ** 72] = 0
    om[GEN ** 73] = 0
    om[GEN ** 74] = const(ES_OP_TRANSFER % 16)
    om[GEN ** 75] = const(ES_OP_TRANSFER // 16)
    es_put_le32(om, 38, 32)
    put_value(om, 42, tdp)
    es_put_le32(om, 74, 32)
    put_value(om, 78, tgp)
    es_put_le32(om, 110, 16)
    es_put_u64_le(om, 114, amount, nib)
    es_put_u64_le(om, 122, locked, nib)
    es_put_le32(om, 130, 32)
    for i in unroll(0, 32):
        om[GEN ** (268 + 2 * i)] = const(ES_COMMIT[i] % 16)
        om[GEN ** (269 + 2 * i)] = const(ES_COMMIT[i] // 16)
    es_put_le32(om, 166, 32)
    put_value(om, 170, tmp)
    es_put_le32(om, 202, 40)
    for i in unroll(0, 40):
        om[GEN ** (412 + 2 * i)] = const(ES_POLICY[i] % 16)
        om[GEN ** (413 + 2 * i)] = const(ES_POLICY[i] // 16)
    es_put_le32(om, 246, 0)
    cleared = StackBuf(2)
    if pol == 1:
        pi0, pi1, pip, pid = es_value(nib)  # the policy id
        pa0, pa1, pap, pad = es_value(nib)  # the anchor set id
        om[GEN ** 500] = 1
        om[GEN ** 501] = 0
        om[GEN ** 502] = 0
        om[GEN ** 503] = 0
        es_put_le32(om, 252, 32)
        put_value(om, 256, pip)
        es_put_le32(om, 288, 32)
        put_value(om, 292, pap)
        ct = es_hash(om, 324)
        cleared[0] = ct[0]
        cleared[1] = ct[1]
    else:
        cn = es_hash(om, 250)
        cleared[0] = cn[0]
        cleared[1] = cn[1]
    clp, cld = value_nibbles(cleared[0], cleared[1], nib)

    # ---- the balance leaf: its key, and its value before and after ----
    km = HeapBuf(248)
    for i in unroll(0, len(ES_TAG_BALANCE_KEY)):
        km[GEN ** (2 * i)] = const(ES_TAG_BALANCE_KEY[i] % 16)
        km[GEN ** (2 * i + 1)] = const(ES_TAG_BALANCE_KEY[i] // 16)
    km[GEN ** 54] = 0
    km[GEN ** 55] = 0
    put_value(km, 28, gp)
    put_value(km, 60, dvp)
    for i in unroll(0, 32):
        km[GEN ** (184 + 2 * i)] = const(ES_COMMIT[i] % 16)
        km[GEN ** (185 + 2 * i)] = const(ES_COMMIT[i] // 16)
    key = es_hash(km, 124)
    kp, kd = value_nibbles(key[0], key[1], nib)
    lm = HeapBuf(142)
    lm2 = HeapBuf(142)
    for i in unroll(0, len(ES_TAG_LEAF_STATE)):
        lm[GEN ** (2 * i)] = const(ES_TAG_LEAF_STATE[i] % 16)
        lm[GEN ** (2 * i + 1)] = const(ES_TAG_LEAF_STATE[i] // 16)
        lm2[GEN ** (2 * i)] = const(ES_TAG_LEAF_STATE[i] % 16)
        lm2[GEN ** (2 * i + 1)] = const(ES_TAG_LEAF_STATE[i] // 16)
    lm[GEN ** 52] = 0
    lm[GEN ** 53] = 0
    lm2[GEN ** 52] = 0
    lm2[GEN ** 53] = 0
    for i in unroll(0, 4):
        lm[GEN ** (54 + 2 * i)] = const(ES_ENV_BALANCE[i] % 16)
        lm[GEN ** (55 + 2 * i)] = const(ES_ENV_BALANCE[i] // 16)
        lm2[GEN ** (54 + 2 * i)] = const(ES_ENV_BALANCE[i] % 16)
        lm2[GEN ** (55 + 2 * i)] = const(ES_ENV_BALANCE[i] // 16)
    for i in unroll(0, 32):
        lm[GEN ** (62 + 2 * i)] = const(ES_COMMIT[i] % 16)
        lm[GEN ** (63 + 2 * i)] = const(ES_COMMIT[i] // 16)
        lm2[GEN ** (62 + 2 * i)] = const(ES_COMMIT[i] % 16)
        lm2[GEN ** (63 + 2 * i)] = const(ES_COMMIT[i] // 16)
    put_u64_be(lm, 63, before, nib)
    put_u64_be(lm2, 63, after, nib)
    value_pre = es_hash(lm, 71)
    value_post = es_hash(lm2, 71)

    # ---- the tree: the leaf before against the root before; the same siblings give the root ----
    rb = HeapBuf(256)
    for i in unroll(0, 256):
        # Iteration i is level 255 - i; Core's get_bit takes bit 7 - level % 8 of byte level / 8, MSB first.
        rb[GEN ** i] = bt[GEN ** (16 * ((7 - (255 - i) % 8) % 4)) * kd[GEN ** (2 * ((255 - i) // 8) + (7 - (255 - i) % 8) // 4)]]
    path = HeapBuf(512)
    hint_witness(path[0:512], "es_path")
    p = HeapBuf(514)
    q = HeapBuf(514)
    l1 = tree_node(0, key[0], key[1], value_pre[0], value_pre[1], leaf_m)
    p[1] = l1[0]
    p[GEN] = l1[1]
    # A removed leaf is the absent leaf, 32 zero bytes, not a hash.
    l2 = tree_node(0, key[0], key[1], value_post[0], value_post[1], leaf_m)
    q[1] = (gone + 1) * l2[0]
    q[GEN] = (gone + 1) * l2[1]
    for xi in mul_range(1, GEN ** 256):
        x2 = xi * xi
        b = rb[xi]
        s0 = path[x2]
        s1 = path[x2 * GEN]
        a1 = tree_node(b, p[x2], p[x2 * GEN], s0, s1, node_m)
        p[x2 * GEN ** 2] = a1[0]
        p[x2 * GEN ** 3] = a1[1]
        a2 = tree_node(b, q[x2], q[x2 * GEN], s0, s1, node_m)
        q[x2 * GEN ** 2] = a2[0]
        q[x2 * GEN ** 3] = a2[1]
    assert p[GEN ** 512] == rp0
    assert p[GEN ** 513] == rp1
    rn0 = q[GEN ** 512]
    rn1 = q[GEN ** 513]
    rnp, rnd = value_nibbles(rn0, rn1, nib)

    # ---- the transition witness: its bytes hashed to the address the step names ----
    # The operation id: H(DSM/economic-operation-id/dsm/v2 ‖ G ‖ DevID ‖ C).
    im = HeapBuf(258)
    for i in unroll(0, 32):
        im[GEN ** (2 * i)] = const(ES_TAG_OPID[i] % 16)
        im[GEN ** (2 * i + 1)] = const(ES_TAG_OPID[i] // 16)
    im[GEN ** 64] = 0
    im[GEN ** 65] = 0
    put_value(im, 33, gp)
    put_value(im, 65, dvp)
    put_value(im, 97, cpp)
    oid = es_hash(im, 129)
    oip, oidd = value_nibbles(oid[0], oid[1], nib)
    # Its first bytes: the tag, the envelope, the roots before and after, the operation id and digest, one balance
    # mutation from the native token's balance before; then the balance after unless the leaf is removed.
    wm = HeapBuf(544)
    for i in unroll(0, 34):
        wm[GEN ** (2 * i)] = const(ES_TAG_WITNESS[i] % 16)
        wm[GEN ** (2 * i + 1)] = const(ES_TAG_WITNESS[i] // 16)
    wm[GEN ** 68] = 0
    wm[GEN ** 69] = 0
    for i in unroll(0, 4):
        wm[GEN ** (70 + 2 * i)] = const(ES_W_ENV[i] % 16)
        wm[GEN ** (71 + 2 * i)] = const(ES_W_ENV[i] // 16)
    put_value(wm, 39, rpp)
    put_value(wm, 71, rnp)
    put_value(wm, 103, oip)
    put_value(wm, 135, odp)
    for i in unroll(0, 9):
        wm[GEN ** (334 + 2 * i)] = const(ES_W_MID[i] % 16)
        wm[GEN ** (335 + 2 * i)] = const(ES_W_MID[i] // 16)
    for i in unroll(0, 4):
        wm[GEN ** (352 + 2 * i)] = const(ES_ENV_BALANCE[i] % 16)
        wm[GEN ** (353 + 2 * i)] = const(ES_ENV_BALANCE[i] // 16)
    for i in unroll(0, 32):
        wm[GEN ** (360 + 2 * i)] = const(ES_COMMIT[i] % 16)
        wm[GEN ** (361 + 2 * i)] = const(ES_COMMIT[i] // 16)
    put_u64_be(wm, 212, before, nib)
    wh = HeapBuf(2)
    if gone == 1:
        for i in unroll(440, 448):
            wm[GEN ** i] = 0
        wg = es_witness(wm, path, 221, wm, 0, 4)
        wh[1] = wg[0]
        wh[GEN] = wg[1]
    else:
        wm[GEN ** 440] = 1
        wm[GEN ** 441] = 0
        for i in unroll(0, 4):
            wm[GEN ** (442 + 2 * i)] = const(ES_ENV_BALANCE[i] % 16)
            wm[GEN ** (443 + 2 * i)] = const(ES_ENV_BALANCE[i] // 16)
        for i in unroll(0, 32):
            wm[GEN ** (450 + 2 * i)] = const(ES_COMMIT[i] % 16)
            wm[GEN ** (451 + 2 * i)] = const(ES_COMMIT[i] // 16)
        put_u64_be(wm, 257, after, nib)
        for i in unroll(530, 544):
            wm[GEN ** i] = 0
        wk = es_witness(wm, path, 265, wm, 0, 4)
        wh[1] = wk[0]
        wh[GEN] = wk[1]
    assert wh[1] == wa0
    assert wh[GEN] == wa1

    # ---- the manifest's address: the authority position, the witness, the authority evidence, the successor ----
    mm = HeapBuf(346)
    for i in unroll(0, len(ES_TAG_MANIFEST)):
        mm[GEN ** (2 * i)] = const(ES_TAG_MANIFEST[i] % 16)
        mm[GEN ** (2 * i + 1)] = const(ES_TAG_MANIFEST[i] // 16)
    mm[GEN ** 68] = 0
    mm[GEN ** 69] = 0
    for i in unroll(0, 4):
        mm[GEN ** (70 + 2 * i)] = const(ES_ENV_MANIFEST[i] % 16)
        mm[GEN ** (71 + 2 * i)] = const(ES_ENV_MANIFEST[i] // 16)
    put_value(mm, 39, app)
    put_value(mm, 71, wap)
    put_value(mm, 103, aap)
    mm[GEN ** 270] = 1  # a DSM successor is present
    mm[GEN ** 271] = 0
    put_value(mm, 136, sap)
    for i in unroll(336, 346):
        mm[GEN ** i] = 0  # no offline boundary, and an empty provenance index
    manifest = es_hash(mm, 173)
    mfp, mfd = value_nibbles(manifest[0], manifest[1], nib)

    # ---- what the device's key signs for its successor ----
    sm = HeapBuf(318)
    for i in unroll(0, len(ES_TAG_SUBSTRATE)):
        sm[GEN ** (2 * i)] = const(ES_TAG_SUBSTRATE[i] % 16)
        sm[GEN ** (2 * i + 1)] = const(ES_TAG_SUBSTRATE[i] // 16)
    sm[GEN ** 60] = 0
    sm[GEN ** 61] = 0
    put_value(sm, 31, gp)
    put_value(sm, 63, dvp)
    put_value(sm, 95, cpp)
    put_value(sm, 127, odp)
    signed = es_hash(sm, 159)
    sgp, sgd = value_nibbles(signed[0], signed[1], nib)

    # ---- the statement ----
    st = HeapBuf(1056)
    for i in unroll(0, len(ES_TAG_STATEMENT)):
        st[GEN ** (2 * i)] = const(ES_TAG_STATEMENT[i] % 16)
        st[GEN ** (2 * i + 1)] = const(ES_TAG_STATEMENT[i] // 16)
    st[GEN ** 62] = 0
    st[GEN ** 63] = 0
    put_value(st, 32, gp)
    put_value(st, 64, dvp)
    put_u64_be(st, 96, position2, nib)
    put_value(st, 104, rpp)
    put_value(st, 136, rnp)
    put_value(st, 168, mfp)
    put_value(st, 200, odp)
    put_value(st, 232, clp)
    put_value(st, 264, cpp)
    put_value(st, 296, sgp)
    put_value(st, 328, sap)
    put_value(st, 360, app)
    put_value(st, 392, aap)
    put_value(st, 424, wap)
    put_value(st, 456, tdp)
    put_value(st, 488, tgp)
    put_u64_be(st, 520, amount, nib)
    statement = es_hash(st, 528)

    # ---- A46's activation commitment: c_0 = H(DSM/economic-proof/activation/v1 ‖ N ‖ G ‖ DevID ‖ ρ_0) ----
    am = HeapBuf(322)
    for i in unroll(0, len(ES_TAG_ACTIVATION)):
        am[GEN ** (2 * i)] = const(ES_TAG_ACTIVATION[i] % 16)
        am[GEN ** (2 * i + 1)] = const(ES_TAG_ACTIVATION[i] // 16)
    am[GEN ** 64] = 0
    am[GEN ** 65] = 0
    put_value(am, 33, nwp)
    put_value(am, 65, gp)
    put_value(am, 97, dvp)
    put_value(am, 129, rpp)
    c0 = es_hash(am, 161)
    out[GEN ** 0] = g0
    out[GEN ** 1] = g1
    out[GEN ** 2] = dv0
    out[GEN ** 3] = dv1
    out[GEN ** 4] = rp0
    out[GEN ** 5] = rp1
    out[GEN ** 6] = rn0
    out[GEN ** 7] = rn1
    out[GEN ** 8] = int_limb(position, nib, 16)
    out[GEN ** 9] = int_limb(position2, nib, 16)
    out[GEN ** 10] = statement[0]
    out[GEN ** 11] = statement[1]
    out[GEN ** 12] = ap0
    out[GEN ** 13] = ap1
    out[GEN ** 14] = od0
    out[GEN ** 15] = od1
    out[GEN ** 16] = wa0
    out[GEN ** 17] = wa1
    out[GEN ** 18] = manifest[0]
    out[GEN ** 19] = manifest[1]
    out[GEN ** 20] = nw0
    out[GEN ** 21] = nw1
    out[GEN ** 22] = c0[0]
    out[GEN ** 23] = c0[1]
    out[GEN ** 24] = act
    ek = es_keys(out)
    out[GEN ** 27] = ek[0]
    out[GEN ** 28] = ek[1]
    return



def es_faucet(out):
    # Research build: the first step, a faucet claim from the activation root at position 0 (Core's
    # advance_validated from activate(fresh), verify_operation_write_set's faucet arm). The step's cells in `out` as
    # es_debit's. It proves: the activation state; the write set, the payout of ERA credited at the balance leaf from
    # absent, both leaves over the same siblings; the witness's bytes, its source the release at the address it
    # names, of the network's reserve at the generation it names; the operation id; the manifest's address, its
    # provenance index that release; the digest the device's key signs. It takes as owed, in its statement: C and the
    # operation digest (and that the operation is FaucetClaim(reserve, generation)), which the successor evidence's
    # proof computes; and that the release at that address funds this position and operation, which the release's.
    nib = nib_table()
    bt = bit_table()
    node_m = HeapBuf(4)
    leaf_m = HeapBuf(4)
    for c in unroll(0, 4):
        node_m[GEN ** c] = NODE_M[c]
        leaf_m[GEN ** c] = LEAF_M[c]
    g0, g1, gp, gd_ = es_value(nib)  # the genesis
    dv0, dv1, dvp, dvd = es_value(nib)  # the device
    rp0, rp1, rpp, rpd = es_value(nib)  # the root before: the activation root
    cp0, cp1, cpp, cpd = es_value(nib)  # the relationship commitment C, owed
    ap0, ap1, app, apd = es_value(nib)  # the authority position
    aa0, aa1, aap, aad = es_value(nib)  # the authority evidence's address
    sa0, sa1, sap, sad = es_value(nib)  # the successor evidence's address
    wa0, wa1, wap, wad = es_value(nib)  # the witness's address
    nw0, nw1, nwp, nwd = es_value(nib)  # the network: the register's storage set
    od0, od1, odp, odd = es_value(nib)  # the operation digest, owed
    ra0, ra1, rap, rad = es_value(nib)  # the release's address
    position = es_digits(16)  # the position before: 0
    generation = es_digits(16)  # the reserve's generation the release installs
    # The activation state: position 0, the empty tree's root.
    assert gval(position, 16) == 1
    for i in unroll(0, 32):
        assert rpp[GEN ** (2 * i)] == const(ES_EMPTY_ROOT[i] % 16)
        assert rpp[GEN ** (2 * i + 1)] == const(ES_EMPTY_ROOT[i] // 16)
    one = HeapBuf(1)
    one[1] = GEN
    position2 = HeapBuf(16)
    add_digits(position, 16, one, 1, position2, 16, 1)

    # ---- the balance leaf: its key, absent before, the payout after ----
    km = HeapBuf(248)
    for i in unroll(0, len(ES_TAG_BALANCE_KEY)):
        km[GEN ** (2 * i)] = const(ES_TAG_BALANCE_KEY[i] % 16)
        km[GEN ** (2 * i + 1)] = const(ES_TAG_BALANCE_KEY[i] // 16)
    km[GEN ** 54] = 0
    km[GEN ** 55] = 0
    put_value(km, 28, gp)
    put_value(km, 60, dvp)
    for i in unroll(0, 32):
        km[GEN ** (184 + 2 * i)] = const(ES_COMMIT[i] % 16)
        km[GEN ** (185 + 2 * i)] = const(ES_COMMIT[i] // 16)
    key = es_hash(km, 124)
    kp, kd = value_nibbles(key[0], key[1], nib)
    lm = HeapBuf(142)
    for i in unroll(0, len(ES_TAG_LEAF_STATE)):
        lm[GEN ** (2 * i)] = const(ES_TAG_LEAF_STATE[i] % 16)
        lm[GEN ** (2 * i + 1)] = const(ES_TAG_LEAF_STATE[i] // 16)
    lm[GEN ** 52] = 0
    lm[GEN ** 53] = 0
    for i in unroll(0, 4):
        lm[GEN ** (54 + 2 * i)] = const(ES_ENV_BALANCE[i] % 16)
        lm[GEN ** (55 + 2 * i)] = const(ES_ENV_BALANCE[i] // 16)
    for i in unroll(0, 32):
        lm[GEN ** (62 + 2 * i)] = const(ES_COMMIT[i] % 16)
        lm[GEN ** (63 + 2 * i)] = const(ES_COMMIT[i] // 16)
    for i in unroll(0, 8):
        lm[GEN ** (126 + 2 * i)] = const(ES_PAYOUT[i] % 16)
        lm[GEN ** (127 + 2 * i)] = const(ES_PAYOUT[i] // 16)
    value_post = es_hash(lm, 71)

    # ---- the tree: the absent leaf against the activation root; the same siblings give the root ----
    rb = HeapBuf(256)
    for i in unroll(0, 256):
        rb[GEN ** i] = bt[GEN ** (16 * ((7 - (255 - i) % 8) % 4)) * kd[GEN ** (2 * ((255 - i) // 8) + (7 - (255 - i) % 8) // 4)]]
    path = HeapBuf(512)
    hint_witness(path[0:512], "es_path")
    p = HeapBuf(514)
    q = HeapBuf(514)
    p[1] = 0
    p[GEN] = 0
    l2 = tree_node(0, key[0], key[1], value_post[0], value_post[1], leaf_m)
    q[1] = l2[0]
    q[GEN] = l2[1]
    for xi in mul_range(1, GEN ** 256):
        x2 = xi * xi
        b = rb[xi]
        s0 = path[x2]
        s1 = path[x2 * GEN]
        a1 = tree_node(b, p[x2], p[x2 * GEN], s0, s1, node_m)
        p[x2 * GEN ** 2] = a1[0]
        p[x2 * GEN ** 3] = a1[1]
        a2 = tree_node(b, q[x2], q[x2 * GEN], s0, s1, node_m)
        q[x2 * GEN ** 2] = a2[0]
        q[x2 * GEN ** 3] = a2[1]
    assert p[GEN ** 512] == rp0
    assert p[GEN ** 513] == rp1
    rn0 = q[GEN ** 512]
    rn1 = q[GEN ** 513]
    rnp, rnd = value_nibbles(rn0, rn1, nib)

    # ---- the transition witness ----
    im = HeapBuf(258)
    for i in unroll(0, 32):
        im[GEN ** (2 * i)] = const(ES_TAG_OPID[i] % 16)
        im[GEN ** (2 * i + 1)] = const(ES_TAG_OPID[i] // 16)
    im[GEN ** 64] = 0
    im[GEN ** 65] = 0
    put_value(im, 33, gp)
    put_value(im, 65, dvp)
    put_value(im, 97, cpp)
    oid = es_hash(im, 129)
    oip, oidd = value_nibbles(oid[0], oid[1], nib)
    wm = HeapBuf(448)
    for i in unroll(0, 34):
        wm[GEN ** (2 * i)] = const(ES_TAG_WITNESS[i] % 16)
        wm[GEN ** (2 * i + 1)] = const(ES_TAG_WITNESS[i] // 16)
    wm[GEN ** 68] = 0
    wm[GEN ** 69] = 0
    for i in unroll(0, 4):
        wm[GEN ** (70 + 2 * i)] = const(ES_W_ENV[i] % 16)
        wm[GEN ** (71 + 2 * i)] = const(ES_W_ENV[i] // 16)
    put_value(wm, 39, rpp)
    put_value(wm, 71, rnp)
    put_value(wm, 103, oip)
    put_value(wm, 135, odp)
    for i in unroll(0, 10):
        wm[GEN ** (334 + 2 * i)] = const(ES_W_MID_CREDIT[i] % 16)
        wm[GEN ** (335 + 2 * i)] = const(ES_W_MID_CREDIT[i] // 16)
    for i in unroll(0, 4):
        wm[GEN ** (354 + 2 * i)] = const(ES_ENV_BALANCE[i] % 16)
        wm[GEN ** (355 + 2 * i)] = const(ES_ENV_BALANCE[i] // 16)
    for i in unroll(0, 32):
        wm[GEN ** (362 + 2 * i)] = const(ES_COMMIT[i] % 16)
        wm[GEN ** (363 + 2 * i)] = const(ES_COMMIT[i] // 16)
    for i in unroll(0, 8):
        wm[GEN ** (426 + 2 * i)] = const(ES_PAYOUT[i] % 16)
        wm[GEN ** (427 + 2 * i)] = const(ES_PAYOUT[i] // 16)
    for i in unroll(442, 448):
        wm[GEN ** i] = 0
    # After the siblings, from byte 13 of their last cell: one source, its envelope, index 0, the reserve, the
    # generation, the release's address.
    wt = HeapBuf(224)
    for i in unroll(0, 32):
        wt[GEN ** i] = 0
    wt[GEN ** 32] = 1
    wt[GEN ** 33] = 0
    for i in unroll(0, 4):
        wt[GEN ** (34 + 2 * i)] = const(ES_ENV_RELEASE_SOURCE[i] % 16)
        wt[GEN ** (35 + 2 * i)] = const(ES_ENV_RELEASE_SOURCE[i] // 16)
    for i in unroll(42, 50):
        wt[GEN ** i] = 0
    for i in unroll(0, 32):
        wt[GEN ** (50 + 2 * i)] = const(ES_RESERVE_ID[i] % 16)
        wt[GEN ** (51 + 2 * i)] = const(ES_RESERVE_ID[i] // 16)
    put_u64_be(wt, 57, generation, nib)
    put_value(wt, 65, rap)
    for i in unroll(194, 224):
        wt[GEN ** i] = 0
    wg = es_witness(wm, path, 221, wt, 7, 84)
    assert wg[0] == wa0
    assert wg[1] == wa1

    # ---- the manifest: the authority position, the witness, the authority evidence, the successor, the release ----
    mm = HeapBuf(410)
    for i in unroll(0, len(ES_TAG_MANIFEST)):
        mm[GEN ** (2 * i)] = const(ES_TAG_MANIFEST[i] % 16)
        mm[GEN ** (2 * i + 1)] = const(ES_TAG_MANIFEST[i] // 16)
    mm[GEN ** 68] = 0
    mm[GEN ** 69] = 0
    for i in unroll(0, 4):
        mm[GEN ** (70 + 2 * i)] = const(ES_ENV_MANIFEST[i] % 16)
        mm[GEN ** (71 + 2 * i)] = const(ES_ENV_MANIFEST[i] // 16)
    put_value(mm, 39, app)
    put_value(mm, 71, wap)
    put_value(mm, 103, aap)
    mm[GEN ** 270] = 1
    mm[GEN ** 271] = 0
    put_value(mm, 136, sap)
    for i in unroll(336, 344):
        mm[GEN ** i] = 0
    mm[GEN ** 344] = 1  # one release in the provenance index
    mm[GEN ** 345] = 0
    put_value(mm, 173, rap)
    manifest = es_hash(mm, 205)
    mfp, mfd = value_nibbles(manifest[0], manifest[1], nib)

    # ---- what the device's key signs for its successor ----
    sm = HeapBuf(318)
    for i in unroll(0, len(ES_TAG_SUBSTRATE)):
        sm[GEN ** (2 * i)] = const(ES_TAG_SUBSTRATE[i] % 16)
        sm[GEN ** (2 * i + 1)] = const(ES_TAG_SUBSTRATE[i] // 16)
    sm[GEN ** 60] = 0
    sm[GEN ** 61] = 0
    put_value(sm, 31, gp)
    put_value(sm, 63, dvp)
    put_value(sm, 95, cpp)
    put_value(sm, 127, odp)
    signed = es_hash(sm, 159)
    sgp, sgd = value_nibbles(signed[0], signed[1], nib)

    # ---- the statement ----
    st = HeapBuf(1008)
    for i in unroll(0, len(ES_TAG_FAUCET)):
        st[GEN ** (2 * i)] = const(ES_TAG_FAUCET[i] % 16)
        st[GEN ** (2 * i + 1)] = const(ES_TAG_FAUCET[i] // 16)
    st[GEN ** 64] = 0
    st[GEN ** 65] = 0
    put_value(st, 33, gp)
    put_value(st, 65, dvp)
    put_u64_be(st, 97, position2, nib)
    put_value(st, 105, rpp)
    put_value(st, 137, rnp)
    put_value(st, 169, mfp)
    put_value(st, 201, odp)
    put_value(st, 233, cpp)
    put_value(st, 265, sgp)
    put_value(st, 297, sap)
    put_value(st, 329, app)
    put_value(st, 361, aap)
    put_value(st, 393, wap)
    put_u64_be(st, 425, generation, nib)
    put_value(st, 433, rap)
    for i in unroll(930, 1008):
        st[GEN ** i] = 0
    statement = es_hash(st, 465)

    # ---- A46's activation commitment c_0 ----
    am = HeapBuf(322)
    for i in unroll(0, len(ES_TAG_ACTIVATION)):
        am[GEN ** (2 * i)] = const(ES_TAG_ACTIVATION[i] % 16)
        am[GEN ** (2 * i + 1)] = const(ES_TAG_ACTIVATION[i] // 16)
    am[GEN ** 64] = 0
    am[GEN ** 65] = 0
    put_value(am, 33, nwp)
    put_value(am, 65, gp)
    put_value(am, 97, dvp)
    put_value(am, 129, rpp)
    c0 = es_hash(am, 161)
    out[GEN ** 0] = g0
    out[GEN ** 1] = g1
    out[GEN ** 2] = dv0
    out[GEN ** 3] = dv1
    out[GEN ** 4] = rp0
    out[GEN ** 5] = rp1
    out[GEN ** 6] = rn0
    out[GEN ** 7] = rn1
    out[GEN ** 8] = int_limb(position, nib, 16)
    out[GEN ** 9] = int_limb(position2, nib, 16)
    out[GEN ** 10] = statement[0]
    out[GEN ** 11] = statement[1]
    out[GEN ** 12] = ap0
    out[GEN ** 13] = ap1
    out[GEN ** 14] = od0
    out[GEN ** 15] = od1
    out[GEN ** 16] = wa0
    out[GEN ** 17] = wa1
    out[GEN ** 18] = manifest[0]
    out[GEN ** 19] = manifest[1]
    out[GEN ** 20] = nw0
    out[GEN ** 21] = nw1
    out[GEN ** 22] = c0[0]
    out[GEN ** 23] = c0[1]
    out[GEN ** 24] = 1
    ek = es_keys(out)
    out[GEN ** 27] = ek[0]
    out[GEN ** 28] = ek[1]
    return


# ---- a peer credit (research build) ----

def es_nib(m, at: Const, v: Const):
    # The byte v at byte `at` of the nibble patterns m.
    m[GEN ** (2 * at)] = const(v % 16)
    m[GEN ** (2 * at + 1)] = const(v // 16)
    return


def es_pcell(p, first: Const, lo: Const, hi: Const):
    # A message cell whose byte positions lo..hi hold bytes first .. first + hi - lo of the nibble patterns p, zero
    # elsewhere.
    l = 0
    h = 0
    for q in unroll(lo, hi):
        for j in unroll(0, 2):
            if const(q // 8 == 0):
                l = l + p[GEN ** (2 * (first + q - lo) + j)] * GEN ** (4 * (2 * q + j))
            else:
                h = h + p[GEN ** (2 * (first + q - lo) + j)] * GEN ** (4 * (2 * q - 16 + j))
    return l + Y_TOWER * h


@inline
def es_cut(tab, h, c: Const):
    # The 16 bytes of the sibling cell h, each hinted in the exponent and below 256, rebuilding it, cut after byte c
    # (c % 8 != 0): its first c bytes placed at the end of a message cell (f, bytes 16 - c..16), its last 16 - c at the
    # start of the next (r, bytes 0..16 - c). As es_half: a and e are each limb's first c % 8 bytes, its partial sums;
    # each limb's rest is (limb + partial) x^(-8 (c % 8)), x^(8k) acting on each limb alone.
    d = StackBuf(16)
    hint_windows_exponent(d, h, 0, 8, 16, 0)
    lo = 0
    hi = 0
    a = 0
    e = 0
    for k in unroll(0, 8):
        dl = d[k]
        dh = d[8 + k]
        assert log(dl) < 256
        assert log(dh) < 256
        lo = lo + tab[dl] * GEN ** (8 * k)
        hi = hi + tab[dh] * GEN ** (8 * k)
        if const(k == c % 8 - 1):
            a = lo
            e = hi
    assert lo + Y_TOWER * hi == h
    bl = (lo + a) * ES_XINV[c % 8]
    bh = (hi + e) * ES_XINV[c % 8]
    if const(c // 8 == 0):
        f = Y_TOWER * a * GEN ** (8 * (8 - c))
        r = bl + e * GEN ** (8 * (8 - c)) + Y_TOWER * bh
    else:
        f = a * GEN ** (8 * (16 - c)) + Y_TOWER * (bl + e * GEN ** (8 * (16 - c)))
        r = bh
    return f, r


def es_key_bits(kd, bt):
    # The key's bits in fold order: entry i is level 255 - i, Core's get_bit, bit 7 - level % 8 of byte level / 8.
    rb = HeapBuf(256)
    for i in unroll(0, 256):
        rb[GEN ** i] = bt[GEN ** (16 * ((7 - (255 - i) % 8) % 4)) * kd[GEN ** (2 * ((255 - i) // 8) + (7 - (255 - i) % 8) // 4)]]
    return rb


def es_fold(rb, path, p0, p1, q0, q1, node_m):
    # The leaf before (p) and after (q) folded over the same 256 siblings: the root before and the root after.
    p = HeapBuf(514)
    q = HeapBuf(514)
    p[1] = p0
    p[GEN] = p1
    q[1] = q0
    q[GEN] = q1
    for xi in mul_range(1, GEN ** 256):
        x2 = xi * xi
        b = rb[xi]
        s0 = path[x2]
        s1 = path[x2 * GEN]
        a1 = tree_node(b, p[x2], p[x2 * GEN], s0, s1, node_m)
        p[x2 * GEN ** 2] = a1[0]
        p[x2 * GEN ** 3] = a1[1]
        a2 = tree_node(b, q[x2], q[x2 * GEN], s0, s1, node_m)
        q[x2 * GEN ** 2] = a2[0]
        q[x2 * GEN ** 3] = a2[1]
    return p[GEN ** 512], p[GEN ** 513], q[GEN ** 512], q[GEN ** 513]


def es_order(r1, r2):
    # The key with bits r1 sorts before the key with bits r2 (Core's ascending key order): at the first level they
    # differ, the hinted one-hot `es_meet` (in fold order), the first has 0 and the second 1, and above it they agree.
    e = HeapBuf(256)
    hint_witness(e[0:256], "es_meet")
    f = HeapBuf(257)
    f[1] = 0
    for xi in mul_range(1, GEN ** 256):
        ei = e[xi]
        assert ei * ei == ei
        fp = f[xi]
        assert fp * ei == 0
        fi = fp + ei
        f[xi * GEN] = fi
        b1 = r1[xi]
        b2 = r2[xi]
        assert (fi + ei) * (b1 + b2) == 0
        assert ei * b1 == 0
        assert ei * (b2 + 1) == 0
    assert f[GEN ** 256] == 1
    return


def es_hdr_consumed(m, at: Const, up, oip):
    # A consumed-source mutation's bytes before its siblings: its envelope, absent before, the leaf (0x0022 v1, the
    # source id, the consuming operation). 74 bytes.
    for i in unroll(0, 4):
        es_nib(m, at + i, const(ES_ENV_MUTATION[i]))
    es_nib(m, at + 4, 0)
    es_nib(m, at + 5, 1)
    for i in unroll(0, 4):
        es_nib(m, at + 6 + i, const(ES_ENV_CONSUMED[i]))
    put_value(m, at + 10, up)
    put_value(m, at + 42, oip)
    return


def es_hdr_balance(m, at: Const, present: Const, before, after, nib):
    # A balance mutation's bytes before its siblings: its envelope; the balance before when present (94 bytes in
    # all), else absent (50); the balance after.
    for i in unroll(0, 4):
        es_nib(m, at + i, const(ES_ENV_MUTATION[i]))
    if const(present == 1):
        es_nib(m, at + 4, 1)
        for i in unroll(0, 4):
            es_nib(m, at + 5 + i, const(ES_ENV_BALANCE[i]))
            es_nib(m, at + 50 + i, const(ES_ENV_BALANCE[i]))
        for i in unroll(0, 32):
            es_nib(m, at + 9 + i, const(ES_COMMIT[i]))
            es_nib(m, at + 54 + i, const(ES_COMMIT[i]))
        put_u64_be(m, at + 41, before, nib)
        es_nib(m, at + 49, 1)
        put_u64_be(m, at + 86, after, nib)
    else:
        es_nib(m, at + 4, 0)
        es_nib(m, at + 5, 1)
        for i in unroll(0, 4):
            es_nib(m, at + 6 + i, const(ES_ENV_BALANCE[i]))
        for i in unroll(0, 32):
            es_nib(m, at + 10 + i, const(ES_COMMIT[i]))
        put_u64_be(m, at + 42, after, nib)
    return


def es_tail(m, idx: Const, pgp, pdp, qa, accp, nib):
    # The credit list: one source, a validated peer debit (0x0025 v1) funding mutation idx, the payer, its position,
    # its debit's index 0, the acceptance evidence's address. 120 bytes.
    for i in unroll(0, 3):
        es_nib(m, i, 0)
    es_nib(m, 3, 1)
    for i in unroll(0, 4):
        es_nib(m, 4 + i, const(ES_ENV_PEER_SOURCE[i]))
    for i in unroll(0, 3):
        es_nib(m, 8 + i, 0)
    es_nib(m, 11, idx)
    put_value(m, 12, pgp)
    put_value(m, 44, pdp)
    put_u64_be(m, 76, qa, nib)
    for i in unroll(0, 4):
        es_nib(m, 84 + i, 0)
    put_value(m, 88, accp)
    return


def es_wprefix(m, rpp, rnp, oip, odp):
    # The witness message's first 171 bytes: its tag, the zero byte, the envelope (0x001D v2), the roots before and
    # after, the operation id and digest, two mutations.
    for i in unroll(0, 34):
        es_nib(m, i, const(ES_TAG_WITNESS[i]))
    es_nib(m, 34, 0)
    for i in unroll(0, 4):
        es_nib(m, 35 + i, const(ES_W_ENV[i]))
    put_value(m, 39, rpp)
    put_value(m, 71, rnp)
    put_value(m, 103, oip)
    put_value(m, 135, odp)
    for i in unroll(0, 3):
        es_nib(m, 167 + i, 0)
    es_nib(m, 170, 2)
    return


def es_def_cut(c: Const, df, dr):
    # The default siblings' cells cut after byte c: their first pieces in df, their last in dr.
    if const(c == 3):
        for i in unroll(0, 512):
            df[GEN ** i] = ES_DF3[i]
            dr[GEN ** i] = ES_DR3[i]
    if const(c == 7):
        for i in unroll(0, 512):
            df[GEN ** i] = ES_DF7[i]
            dr[GEN ** i] = ES_DR7[i]
    if const(c == 9):
        for i in unroll(0, 512):
            df[GEN ** i] = ES_DF9[i]
            dr[GEN ** i] = ES_DR9[i]
    if const(c == 11):
        for i in unroll(0, 512):
            df[GEN ** i] = ES_DF11[i]
            dr[GEN ** i] = ES_DR11[i]
    if const(c == 13):
        for i in unroll(0, 512):
            df[GEN ** i] = ES_DF13[i]
            dr[GEN ** i] = ES_DR13[i]
    return


def es_credit_wit(tab, pm, ab: Const, mm, mb: Const, tm, pa_, pb_, ea, eb):
    # BLAKE3 of the credit witness's message: the ab bytes of pm, the first sibling list, the mb bytes of mm, the
    # second list, the 120 bytes of tm. 17 chunks: 16 whole and the rest. A sibling cell flagged in ea or eb is the
    # default node's cell at its height, so its pieces are the table's; any other is cut from its hinted bytes.
    dc = HeapBuf(512)
    for i in unroll(0, 512):
        dc[GEN ** i] = ES_DEF[i]
    dfa = HeapBuf(512)
    dra = HeapBuf(512)
    es_def_cut(16 - (ab % 16), dfa, dra)
    dfb = HeapBuf(512)
    drb = HeapBuf(512)
    es_def_cut(16 - ((ab + mb) % 16), dfb, drb)
    oc = HeapBuf(1088)
    ra = HeapBuf(513)
    rb = HeapBuf(513)
    for c in unroll(0, (ab // 16)):
        oc[GEN ** c] = es_pcell(pm, 16 * c, 0, 16)
    for c in unroll((ab // 16) + 513, ((ab + 8192 + mb) // 16)):
        oc[GEN ** c] = es_pcell(mm, 16 * c - ab - 8192, 0, 16)
    # Each list's cells: the partial cell before it, then each sibling's first piece ending the cell its predecessor's
    # last piece began, then the partial cell after it.
    ra[1] = es_pcell(pm, 16 * (ab // 16), 0, (ab % 16))
    rb[1] = es_pcell(mm, 16 * ((ab + 8192 + mb) // 16) - ab - 8192, 0, ((ab + mb) % 16))
    oa = oc * GEN ** (ab // 16)
    ob = oc * GEN ** ((ab + 8192 + mb) // 16)
    for xi in mul_range(1, GEN ** 512):
        e1 = ea[xi]
        assert e1 * e1 == e1
        if e1 == 1:
            assert pa_[xi] == dc[xi]
            oa[xi] = ra[xi] + dfa[xi]
            ra[xi * GEN] = dra[xi]
        else:
            f1, r1 = es_cut(tab, pa_[xi], 16 - (ab % 16))
            oa[xi] = ra[xi] + f1
            ra[xi * GEN] = r1
        e2 = eb[xi]
        assert e2 * e2 == e2
        if e2 == 1:
            assert pb_[xi] == dc[xi]
            ob[xi] = rb[xi] + dfb[xi]
            rb[xi * GEN] = drb[xi]
        else:
            f2, r2 = es_cut(tab, pb_[xi], 16 - ((ab + mb) % 16))
            ob[xi] = rb[xi] + f2
            rb[xi * GEN] = r2
    oc[GEN ** ((ab // 16) + 512)] = ra[GEN ** 512] + es_pcell(mm, 0, (ab % 16), 16)
    oc[GEN ** (((ab + 8192 + mb) // 16) + 512)] = rb[GEN ** 512] + es_pcell(tm, 0, ((ab + mb) % 16), 16)
    for c in unroll(((ab + 8192 + mb) // 16) + 513, ((ab + mb + 16504) + 15) // 16):
        if const(((ab + mb + 16504) - 16 * c) // 16 == 0):
            oc[GEN ** c] = es_pcell(tm, 16 * c - (ab + 8192 + mb) - 8192, 0, (ab + mb + 16504) - 16 * c)
        else:
            oc[GEN ** c] = es_pcell(tm, 16 * c - (ab + 8192 + mb) - 8192, 0, 16)
    for c in unroll(((ab + mb + 16504) + 15) // 16, 4 * (((ab + mb + 16504) + 63) // 64)):
        oc[GEN ** c] = 0
    ct = HeapBuf(17)
    for c in unroll(0, 17):
        ct[GEN ** c] = c
    ch = HeapBuf(34)
    for cg in mul_range(1, GEN ** 16):
        es_op_chunk(oc, cg, GEN ** 16, 64, ct, ch)
    es_op_chunk(oc, GEN ** 16, GEN ** (((ab + mb + 16504) - 16384 + 63) // 64), const((ab + mb + 16504) - 16384 - 64 * (((ab + mb + 16504) - 16384 - 1) // 64)), ct, ch)
    a = es_subtree(ch, 0, 4)
    w = es_parent(a[0], a[1], ch[GEN ** 32], ch[GEN ** 33], 1)
    return w


def es_credit_shape(tab, cfirst: Const, present: Const, rpp, rnp, oip, odp, up, before, after, pgp, pdp, qa, accp, pc, pb, ec, eb, nib):
    # The witness's address for one shape: which mutation is first (Core's key order) and whether the balance was
    # present before.
    pm = HeapBuf(2 * (171 + 94))
    mm = HeapBuf(2 * 94)
    tm = HeapBuf(240)
    es_wprefix(pm, rpp, rnp, oip, odp)
    if const(cfirst == 1):
        es_hdr_consumed(pm, 171, up, oip)
        es_hdr_balance(mm, 0, present, before, after, nib)
        es_tail(tm, 1, pgp, pdp, qa, accp, nib)
        w = es_credit_wit(tab, pm, 245, mm, 50 + 44 * present, tm, pc, pb, ec, eb)
    else:
        es_hdr_balance(pm, 171, present, before, after, nib)
        es_hdr_consumed(mm, 0, up, oip)
        es_tail(tm, 0, pgp, pdp, qa, accp, nib)
        w = es_credit_wit(tab, pm, 221 + 44 * present, mm, 74, tm, pb, pc, eb, ec)
    return w[0], w[1]


def es_credit(out):
    # Research build: a credit to the device of a peer's debit (Core's Transfer arm for a recipient,
    # write_set.rs 421-458, 1433-1525, with the consumed-source rule, provenance.rs 1345-1393). The step's cells in
    # `out` as es_debit's. It proves: the payer's terms, the owed statement of the payer's step that its carry holds
    # (cells 20-21), name this device as recipient and this amount; the source id of the payer's debit (mutation 0
    # of its position) and the consumed-source key; the write set, the consumed leaf from absent naming this
    # operation and the balance up by exactly the amount, chained root to root in Core's key order; the witness's
    # bytes at the address the step names; the manifest naming the acceptance evidence; the digest the device's key
    # signs. It owes in its statement: that a carry owing nothing holds the payer's terms, the acceptance evidence's
    # relations and signatures, C and the operation digest.
    nib = nib_table()
    bt = bit_table()
    tab = es_byte_table()
    node_m = HeapBuf(4)
    leaf_m = HeapBuf(4)
    for c in unroll(0, 4):
        node_m[GEN ** c] = NODE_M[c]
        leaf_m[GEN ** c] = LEAF_M[c]

    # ---- the values ----
    g0, g1, gp, gd_ = es_value(nib)  # the genesis
    dv0, dv1, dvp, dvd = es_value(nib)  # the device
    rp0, rp1, rpp, rpd = es_value(nib)  # the root before
    cp0, cp1, cpp, cpd = es_value(nib)  # the relationship commitment C, owed
    ap0, ap1, app, apd = es_value(nib)  # the authority position
    aa0, aa1, aap, aad = es_value(nib)  # the authority evidence's address
    sa0, sa1, sap, sad = es_value(nib)  # the successor evidence's address
    wa0, wa1, wap, wad = es_value(nib)  # the witness's address
    nw0, nw1, nwp, nwd = es_value(nib)  # the network
    od0, od1, odp, odd = es_value(nib)  # the operation digest, owed
    ac0, ac1, acp_, acd = es_value(nib)  # the acceptance evidence's address
    pg0, pg1, pgp, pgd = es_value(nib)  # the payer's genesis
    pd0, pd1, pdp, pdd = es_value(nib)  # the payer's device
    # The payer's terms: the rest of its step's owed statement.
    t00, t01, t0p, t0d = es_value(nib)  # the payer's root before
    t10, t11, t1p, t1d = es_value(nib)  # the payer's root after
    t20, t21, t2p, t2d = es_value(nib)  # the payer's manifest
    t30, t31, t3p, t3d = es_value(nib)  # the payer's operation digest
    t40, t41, t4p, t4d = es_value(nib)  # the payer's cleared operation digest
    t50, t51, t5p, t5d = es_value(nib)  # the payer's relationship commitment C
    t60, t61, t6p, t6d = es_value(nib)  # the payer's signing digest
    t70, t71, t7p, t7d = es_value(nib)  # the payer's successor evidence's address
    t80, t81, t8p, t8d = es_value(nib)  # the payer's authority position
    t90, t91, t9p, t9d = es_value(nib)  # the payer's authority evidence's address
    t100, t101, t10p, t10d = es_value(nib)  # the payer's witness's address
    position = es_digits(16)  # the position before
    qa = es_digits(16)  # the payer's position
    amount = es_digits(16)
    before = es_digits(16)  # the balance before, zero when absent
    act = hint_witness("es_act")
    assert act * act == act
    cfirst = hint_witness("es_cfirst")  # the consumed-source leaf's key sorts first
    assert cfirst * cfirst == cfirst
    present = hint_witness("es_present")  # the balance leaf was present before
    assert present * present == present
    if act == 1:
        assert gval(position, 16) == 1
        for i in unroll(0, 32):
            assert rpp[GEN ** (2 * i)] == const(ES_EMPTY_ROOT[i] % 16)
            assert rpp[GEN ** (2 * i + 1)] == const(ES_EMPTY_ROOT[i] // 16)
    assert gval(amount, 16) != 1
    # Absent before is a balance of zero; present, it is not zero.
    assert (present + 1) * (gval(before, 16) + 1) == 0
    assert gval(before, 16) + present != 0
    after = HeapBuf(16)
    add_digits(before, 16, amount, 16, after, 16, 1)
    one = HeapBuf(1)
    one[1] = GEN
    position2 = HeapBuf(16)
    add_digits(position, 16, one, 1, position2, 16, 1)

    # ---- the payer's terms: its step's statement, naming this device, this genesis, this amount ----
    st = HeapBuf(1056)
    for i in unroll(0, len(ES_TAG_STATEMENT)):
        es_nib(st, i, const(ES_TAG_STATEMENT[i]))
    es_nib(st, 31, 0)
    put_value(st, 32, pgp)
    put_value(st, 64, pdp)
    put_u64_be(st, 96, qa, nib)
    put_value(st, 104, t0p)
    put_value(st, 136, t1p)
    put_value(st, 168, t2p)
    put_value(st, 200, t3p)
    put_value(st, 232, t4p)
    put_value(st, 264, t5p)
    put_value(st, 296, t6p)
    put_value(st, 328, t7p)
    put_value(st, 360, t8p)
    put_value(st, 392, t9p)
    put_value(st, 424, t10p)
    put_value(st, 456, dvp)
    put_value(st, 488, gp)
    put_u64_be(st, 520, amount, nib)
    terms = es_hash(st, 528)
    tmp_, tmd = value_nibbles(terms[0], terms[1], nib)

    # ---- the operation id, the source id, the keys ----
    im = HeapBuf(258)
    for i in unroll(0, 32):
        es_nib(im, i, const(ES_TAG_OPID[i]))
    es_nib(im, 32, 0)
    put_value(im, 33, gp)
    put_value(im, 65, dvp)
    put_value(im, 97, cpp)
    oid = es_hash(im, 129)
    oip, oidd = value_nibbles(oid[0], oid[1], nib)
    um = HeapBuf(232)
    for i in unroll(0, 39):
        es_nib(um, i, const(ES_TAG_SOURCE[i]))
    es_nib(um, 39, 0)
    put_value(um, 40, pgp)
    put_value(um, 72, pdp)
    put_u64_be(um, 104, qa, nib)
    for i in unroll(112, 116):
        es_nib(um, i, 0)
    u = es_hash(um, 116)
    up, ud = value_nibbles(u[0], u[1], nib)
    cm = HeapBuf(264)
    for i in unroll(0, 35):
        es_nib(cm, i, const(ES_TAG_CONSUMED_KEY[i]))
    es_nib(cm, 35, 0)
    put_value(cm, 36, gp)
    put_value(cm, 68, dvp)
    put_value(cm, 100, up)
    kc = es_hash(cm, 132)
    kcp, kcd = value_nibbles(kc[0], kc[1], nib)
    km = HeapBuf(248)
    for i in unroll(0, len(ES_TAG_BALANCE_KEY)):
        es_nib(km, i, const(ES_TAG_BALANCE_KEY[i]))
    es_nib(km, 27, 0)
    put_value(km, 28, gp)
    put_value(km, 60, dvp)
    for i in unroll(0, 32):
        es_nib(km, 92 + i, const(ES_COMMIT[i]))
    kb = es_hash(km, 124)
    kbp, kbd = value_nibbles(kb[0], kb[1], nib)

    # ---- the leaves: the consumed source's after; the balance's before (absent: zero) and after ----
    vm = HeapBuf(190)
    for i in unroll(0, len(ES_TAG_LEAF_STATE)):
        es_nib(vm, i, const(ES_TAG_LEAF_STATE[i]))
    es_nib(vm, 26, 0)
    for i in unroll(0, 4):
        es_nib(vm, 27 + i, const(ES_ENV_CONSUMED[i]))
    put_value(vm, 31, up)
    put_value(vm, 63, oip)
    vc = es_hash(vm, 95)
    lm = HeapBuf(142)
    lm2 = HeapBuf(142)
    for i in unroll(0, len(ES_TAG_LEAF_STATE)):
        es_nib(lm, i, const(ES_TAG_LEAF_STATE[i]))
        es_nib(lm2, i, const(ES_TAG_LEAF_STATE[i]))
    es_nib(lm, 26, 0)
    es_nib(lm2, 26, 0)
    for i in unroll(0, 4):
        es_nib(lm, 27 + i, const(ES_ENV_BALANCE[i]))
        es_nib(lm2, 27 + i, const(ES_ENV_BALANCE[i]))
    for i in unroll(0, 32):
        es_nib(lm, 31 + i, const(ES_COMMIT[i]))
        es_nib(lm2, 31 + i, const(ES_COMMIT[i]))
    put_u64_be(lm, 63, before, nib)
    put_u64_be(lm2, 63, after, nib)
    vb = es_hash(lm, 71)
    vb2 = es_hash(lm2, 71)
    lc = tree_node(0, kc[0], kc[1], vc[0], vc[1], leaf_m)
    lb = tree_node(0, kb[0], kb[1], vb[0], vb[1], leaf_m)
    lb2 = tree_node(0, kb[0], kb[1], vb2[0], vb2[1], leaf_m)

    # ---- the write set: two folds chained in Core's key order ----
    pc = HeapBuf(512)
    hint_witness(pc[0:512], "es_path_c")
    pb = HeapBuf(512)
    hint_witness(pb[0:512], "es_path_b")
    ec = HeapBuf(512)
    hint_witness(ec[0:512], "es_def_c")
    eb = HeapBuf(512)
    hint_witness(eb[0:512], "es_def_b")
    rbc = es_key_bits(kcd, bt)
    rbb = es_key_bits(kbd, bt)
    c_pre0, c_pre1, c_post0, c_post1 = es_fold(rbc, pc, 0, 0, lc[0], lc[1], node_m)
    b_pre0, b_pre1, b_post0, b_post1 = es_fold(rbb, pb, present * lb[0], present * lb[1], lb2[0], lb2[1], node_m)
    rn = HeapBuf(2)
    if cfirst == 1:
        es_order(rbc, rbb)
        assert c_pre0 == rp0
        assert c_pre1 == rp1
        assert b_pre0 == c_post0
        assert b_pre1 == c_post1
        rn[1] = b_post0
        rn[GEN] = b_post1
    else:
        es_order(rbb, rbc)
        assert b_pre0 == rp0
        assert b_pre1 == rp1
        assert c_pre0 == b_post0
        assert c_pre1 == b_post1
        rn[1] = c_post0
        rn[GEN] = c_post1
    rn0 = rn[1]
    rn1 = rn[GEN]
    rnp, rnd = value_nibbles(rn0, rn1, nib)

    # ---- the witness's bytes, hashed to the address the step names ----
    wh = HeapBuf(2)
    if cfirst == 1:
        if present == 1:
            w0, w1 = es_credit_shape(tab, 1, 1, rpp, rnp, oip, odp, up, before, after, pgp, pdp, qa, acp_, pc, pb, ec, eb, nib)
            wh[1] = w0
            wh[GEN] = w1
        else:
            w0, w1 = es_credit_shape(tab, 1, 0, rpp, rnp, oip, odp, up, before, after, pgp, pdp, qa, acp_, pc, pb, ec, eb, nib)
            wh[1] = w0
            wh[GEN] = w1
    else:
        if present == 1:
            w0, w1 = es_credit_shape(tab, 0, 1, rpp, rnp, oip, odp, up, before, after, pgp, pdp, qa, acp_, pc, pb, ec, eb, nib)
            wh[1] = w0
            wh[GEN] = w1
        else:
            w0, w1 = es_credit_shape(tab, 0, 0, rpp, rnp, oip, odp, up, before, after, pgp, pdp, qa, acp_, pc, pb, ec, eb, nib)
            wh[1] = w0
            wh[GEN] = w1
    assert wh[1] == wa0
    assert wh[GEN] == wa1

    # ---- the manifest: the authority position, the witness, the authority evidence, the successor, the
    # acceptance evidence as its one provenance entry ----
    mm = HeapBuf(410)
    for i in unroll(0, len(ES_TAG_MANIFEST)):
        es_nib(mm, i, const(ES_TAG_MANIFEST[i]))
    es_nib(mm, 34, 0)
    for i in unroll(0, 4):
        es_nib(mm, 35 + i, const(ES_ENV_MANIFEST[i]))
    put_value(mm, 39, app)
    put_value(mm, 71, wap)
    put_value(mm, 103, aap)
    es_nib(mm, 135, 1)
    put_value(mm, 136, sap)
    for i in unroll(168, 172):
        es_nib(mm, i, 0)
    es_nib(mm, 172, 1)
    put_value(mm, 173, acp_)
    manifest = es_hash(mm, 205)
    mfp, mfd = value_nibbles(manifest[0], manifest[1], nib)

    # ---- what the device's key signs for its successor ----
    sm = HeapBuf(318)
    for i in unroll(0, len(ES_TAG_SUBSTRATE)):
        es_nib(sm, i, const(ES_TAG_SUBSTRATE[i]))
    es_nib(sm, 30, 0)
    put_value(sm, 31, gp)
    put_value(sm, 63, dvp)
    put_value(sm, 95, cpp)
    put_value(sm, 127, odp)
    signed = es_hash(sm, 159)
    sgp, sgd = value_nibbles(signed[0], signed[1], nib)

    # ---- the acceptance part: the steps taken in, each EK predecessor, the two new steps, the owed facts ----
    ek = es_keys(out)
    ka0, ka1, ke0, ke1 = es_credit_keys(ek[0], ek[1], nib, bt, pg0, pg1, qa, pd0, pd1, pdp, pdd, dv0, dv1, dvp, dvd, ac0, ac1, t40, t41, t50, t51, cp0, cp1, cpp)
    kap, kad = value_nibbles(ka0, ka1, nib)

    # ---- the statement ----
    cs = HeapBuf(1186)
    for i in unroll(0, 32):
        es_nib(cs, i, const(ES_TAG_CREDIT[i]))
    es_nib(cs, 32, 0)
    put_value(cs, 33, gp)
    put_value(cs, 65, dvp)
    put_u64_be(cs, 97, position2, nib)
    put_value(cs, 105, rpp)
    put_value(cs, 137, rnp)
    put_value(cs, 169, mfp)
    put_value(cs, 201, odp)
    put_value(cs, 233, cpp)
    put_value(cs, 265, sgp)
    put_value(cs, 297, sap)
    put_value(cs, 329, app)
    put_value(cs, 361, aap)
    put_value(cs, 393, wap)
    put_value(cs, 425, tmp_)
    put_value(cs, 457, t4p)
    put_value(cs, 489, t5p)
    put_value(cs, 521, acp_)
    put_u64_be(cs, 553, amount, nib)
    put_value(cs, 561, kap)
    statement = es_hash(cs, 593)

    # ---- A46's activation commitment ----
    am = HeapBuf(322)
    for i in unroll(0, len(ES_TAG_ACTIVATION)):
        es_nib(am, i, const(ES_TAG_ACTIVATION[i]))
    es_nib(am, 32, 0)
    put_value(am, 33, nwp)
    put_value(am, 65, gp)
    put_value(am, 97, dvp)
    put_value(am, 129, rpp)
    c0 = es_hash(am, 161)
    out[GEN ** 0] = g0
    out[GEN ** 1] = g1
    out[GEN ** 2] = dv0
    out[GEN ** 3] = dv1
    out[GEN ** 4] = rp0
    out[GEN ** 5] = rp1
    out[GEN ** 6] = rn0
    out[GEN ** 7] = rn1
    out[GEN ** 8] = int_limb(position, nib, 16)
    out[GEN ** 9] = int_limb(position2, nib, 16)
    out[GEN ** 10] = statement[0]
    out[GEN ** 11] = statement[1]
    out[GEN ** 12] = ap0
    out[GEN ** 13] = ap1
    out[GEN ** 14] = od0
    out[GEN ** 15] = od1
    out[GEN ** 16] = wa0
    out[GEN ** 17] = wa1
    out[GEN ** 18] = manifest[0]
    out[GEN ** 19] = manifest[1]
    out[GEN ** 20] = nw0
    out[GEN ** 21] = nw1
    out[GEN ** 22] = c0[0]
    out[GEN ** 23] = c0[1]
    out[GEN ** 24] = act
    out[GEN ** 27] = ke0
    out[GEN ** 28] = ke1
    return


# ---- a credit's EK keys ----

def ek_c(a0, a1, b0, b1, md):
    # One compression from the IV of the 64 bytes (a0, a1, b0, b1).
    m = StackBuf(4)
    m[0] = a0
    m[1] = a1
    m[2] = b0
    m[3] = b1
    cv = StackBuf(2)
    cv[0] = B3_IV0
    cv[1] = B3_IV1
    o = StackBuf(2)
    blake3(m[0:2], m[2:4], cv, md, o)
    return o[0], o[1]


def ek_hcells(c, n: Const):
    # BLAKE3 of the n cells of c (16 bytes each, n <= 64): one chunk, its blocks of four cells.
    cv = StackBuf(2)
    cv[0] = B3_IV0
    cv[1] = B3_IV1
    for b in unroll(0, (n + 3) // 4):
        m = StackBuf(4)
        for k in unroll(0, 4):
            if const((4 * b + k) // n == 0):
                m[k] = c[GEN ** (4 * b + k)]
            else:
                m[k] = 0
        o = StackBuf(2)
        if const(b == (n + 3) // 4 - 1):
            if const(b == 0):
                blake3(m[0:2], m[2:4], cv, const((16 * (n - 4 * b) + 11 * TWO_32) * Y_TOWER), o)
            else:
                blake3(m[0:2], m[2:4], cv, const((16 * (n - 4 * b) + 10 * TWO_32) * Y_TOWER), o)
        else:
            if const(b == 0):
                blake3(m[0:2], m[2:4], cv, const((64 + TWO_32) * Y_TOWER), o)
            else:
                blake3(m[0:2], m[2:4], cv, const(64 * Y_TOWER), o)
        cv = o
    return cv[0], cv[1]


def ek_bits():
    # The next 32 binary digits of the stream `ek_bits`, low first, each pinned Boolean.
    b = HeapBuf(32)
    hint_witness(b[0:32], "ek_bits")
    for l in unroll(0, 32):
        bl = b[GEN ** l]
        assert bl * bl == bl
    return b


def ek_cell(b):
    # The count whose 32 digits b holds, as the cell `position_bytes` gives.
    v = 0
    for l in unroll(0, 32):
        v = v + b[GEN ** l] * GEN ** l
    return v


def ek_inc(b):
    # The digits of the count plus one, below 2^32.
    nb = HeapBuf(32)
    c = 1
    for l in unroll(0, 32):
        bl = b[GEN ** l]
        nb[GEN ** l] = bl + c
        c = bl * c
    assert c == 0
    return nb


def ek_lt(ib, cb):
    # The index whose digits are ib is below the count whose digits are cb.
    lt = 0
    eq = 1
    for l in unroll(0, 32):
        i = ib[GEN ** (31 - l)]
        c = cb[GEN ** (31 - l)]
        lt = lt + eq * (i + 1) * c
        eq = eq * (i + c + 1)
    assert lt == 1
    return


def ek_fold(b, s, p0, p1, q0, q1):
    # The leaves p and q at the index whose digits are b, folded over the same 32 siblings s: the two roots.
    p = HeapBuf(66)
    q = HeapBuf(66)
    p[1] = p0
    p[GEN] = p1
    q[1] = q0
    q[GEN] = q1
    for xl in mul_range(1, GEN ** 32):
        x2 = xl * xl
        bl = b[xl]
        s0 = s[x2]
        s1 = s[x2 * GEN]
        y0 = p[x2] + s0
        y1 = p[x2 * GEN] + s1
        t0, t1 = ek_c(p[x2] + bl * y0, p[x2 * GEN] + bl * y1, s0 + bl * y0, s1 + bl * y1, EK_MD_NODE)
        p[x2 * GEN ** 2] = t0
        p[x2 * GEN ** 3] = t1
        z0 = q[x2] + s0
        z1 = q[x2 * GEN] + s1
        u0, u1 = ek_c(q[x2] + bl * z0, q[x2 * GEN] + bl * z1, s0 + bl * z0, s1 + bl * z1, EK_MD_NODE)
        q[x2 * GEN ** 2] = u0
        q[x2 * GEN ** 3] = u1
    return p[GEN ** 64], p[GEN ** 65], q[GEN ** 64], q[GEN ** 65]


def ek_leaf(s0, s1, r0, r1, a0, a1, k):
    # The key leaf (vault_step::ek::key_leaf): BLAKE3(tag || 0 || signer || relationship || step address || key).
    m = HeapBuf(11)
    m[1] = EK_TAG_LEAF
    m[GEN] = s0
    m[GEN ** 2] = s1
    m[GEN ** 3] = r0
    m[GEN ** 4] = r1
    m[GEN ** 5] = a0
    m[GEN ** 6] = a1
    for i in unroll(0, 4):
        m[GEN ** (7 + i)] = k[GEN ** i]
    l0, l1 = ek_hcells(m, 11)
    return l0, l1


def ek_append(e0, e1, nb, s, l0, l1):
    # The keys (e0, e1) at the count whose digits are nb: its empty leaf, by the siblings s, folds to a root whose top
    # is the keys; the leaf l written there gives the keys after, at the count plus one.
    z0, z1, r0, r1 = ek_fold(nb, s, 0, 0, l0, l1)
    t0, t1 = ek_c(z0, z1, ek_cell(nb), 0, EK_MD_TOP)
    assert t0 == e0
    assert t1 == e1
    n1 = ek_inc(nb)
    a0, a1 = ek_c(r0, r1, ek_cell(n1), 0, EK_MD_TOP)
    return a0, a1, n1


def ek_prev(has, s0, s1, r0, r1, a0, a1, ak, eo0, eo1, ep0, ep1):
    # An EK predecessor: the signer's AK when the step names none; else the key whose leaf, under the signer, the
    # relationship and the named address, is opened at an index below the count in the register's keys after the
    # syncs (eo) or in the payer's (ep), as `ek_where` says.
    pk = HeapBuf(4)
    sib = HeapBuf(64)
    if has == 1:
        wh = hint_witness("ek_where")
        assert wh * wh == wh
        hint_witness(pk[0:4], "ek_key")
        hint_witness(sib[0:64], "ek_sib")
        ib = ek_bits()
        cb = ek_bits()
        l0, l1 = ek_leaf(s0, s1, r0, r1, a0, a1, pk)
        f0, f1, g0, g1 = ek_fold(ib, sib, l0, l1, l0, l1)
        ek_lt(ib, cb)
        t0, t1 = ek_c(f0, f1, ek_cell(cb), 0, EK_MD_TOP)
        assert t0 == eo0 + wh * (eo0 + ep0)
        assert t1 == eo1 + wh * (eo1 + ep1)
    else:
        for i in unroll(0, 4):
            pk[GEN ** i] = ak[GEN ** i]
    return pk


def ek_cert(pk, htp, nib):
    # derive_ek_cert_hash: H(DSM/ek-cert || 0 || ek_pk || h_n).
    m = HeapBuf(216)
    for i in unroll(0, len(EK_TAG_CERT)):
        es_nib(m, i, const(EK_TAG_CERT[i]))
    es_nib(m, len(EK_TAG_CERT), 0)
    lp, ld = value_nibbles(pk[1], pk[GEN], nib)
    hp, hd = value_nibbles(pk[GEN ** 2], pk[GEN ** 3], nib)
    put_value(m, len(EK_TAG_CERT) + 1, lp)
    put_value(m, len(EK_TAG_CERT) + 33, hp)
    put_value(m, len(EK_TAG_CERT) + 65, htp)
    o = es_hash(m, len(EK_TAG_CERT) + 97)
    return o


def ek_sync(e0, e1, ak_a, ak_b, pd0, pd1, dv0, dv1):
    # One step taken in: its side (1 the payer's), its address and the keys after it; its sync fact, from the keys
    # (e0, e1). Returns the fact and the keys after.
    fm = HeapBuf(16)
    sv = HeapBuf(4)
    side = hint_witness("ek_side")
    assert side * side == side
    hint_witness(sv[0:4], "ek_sync")
    fm[1] = EK_KSYNC0
    fm[GEN] = EK_KSYNC1
    fm[GEN ** 2] = dv0 + side * (dv0 + pd0)
    fm[GEN ** 3] = dv1 + side * (dv1 + pd1)
    for i in unroll(0, 4):
        fm[GEN ** (4 + i)] = ak_b[GEN ** i] + side * (ak_b[GEN ** i] + ak_a[GEN ** i])
    fm[GEN ** 8] = pd0 + side * (pd0 + dv0)
    fm[GEN ** 9] = pd1 + side * (pd1 + dv1)
    fm[GEN ** 10] = sv[1]
    fm[GEN ** 11] = sv[GEN]
    fm[GEN ** 12] = e0
    fm[GEN ** 13] = e1
    fm[GEN ** 14] = sv[GEN ** 2]
    fm[GEN ** 15] = sv[GEN ** 3]
    f0, f1 = ek_hcells(fm, 16)
    return f0, f1, sv[GEN ** 2], sv[GEN ** 3]


def ek_order(r1, r2):
    # es_order over the stream `ek_meet`: the value with bits r1 sorts before the value with bits r2.
    e = HeapBuf(256)
    hint_witness(e[0:256], "ek_meet")
    f = HeapBuf(257)
    f[1] = 0
    for xi in mul_range(1, GEN ** 256):
        ei = e[xi]
        assert ei * ei == ei
        fp = f[xi]
        assert fp * ei == 0
        fi = fp + ei
        f[xi * GEN] = fi
        b1 = r1[xi]
        b2 = r2[xi]
        assert (fi + ei) * (b1 + b2) == 0
        assert ei * b1 == 0
        assert ei * (b2 + 1) == 0
    assert f[GEN ** 256] == 1
    return


def es_credit_keys(ek0, ek1, nib, bt, pg0, pg1, qa, pd0, pd1, pdp, pdd, dv0, dv1, dvp, dvd, ac0, ac1, t40, t41, t50, t51, cp0, cp1, cpp):
    # The credit's acceptance part (credit_facts::CreditKeys::part). From the acceptance fact's values (hinted, owed
    # as the acceptance fact) and the register's keys before (ek): the steps taken in first, each owed as a sync
    # fact; each side's EK predecessor (its AK at the relationship's first step, else opened); the two new steps
    # appended; the key and message each of the bundle's signatures verified under, named in the acceptance fact (the
    # payer's AK for SIG A, each predecessor for its certificate, Core's messages). Returns the digest the statement names (over the owed list it starts, the
    # payer's keys, both AKs, B's successor's embedded parent, and the payer's genesis, device and position, which
    # name its carry) and the keys after.
    v = HeapBuf(32)
    rm = HeapBuf(152)
    eb = HeapBuf(34)
    lb = HeapBuf(34)
    sa = HeapBuf(64)
    sb = HeapBuf(64)
    fa = HeapBuf(58)
    tm = HeapBuf(178)
    bm = HeapBuf(246)
    kp = HeapBuf(20)
    hint_witness(v[0:32], "ek_vals")
    ak_a = v
    ak_b = v * GEN ** 4
    epay = v * GEN ** 8
    bpar = v * GEN ** 10
    acc = v * GEN ** 12
    pk_a = v * GEN ** 16
    pk_b = v * GEN ** 20
    a_has = hint_witness("ek_a_has")
    assert a_has * a_has == a_has
    b_has = hint_witness("ek_b_has")
    assert b_has * b_has == b_has
    # An absent predecessor is named by zero.
    assert (a_has + 1) * v[GEN ** 24] == 0
    assert (a_has + 1) * v[GEN ** 25] == 0
    assert (b_has + 1) * v[GEN ** 26] == 0
    assert (b_has + 1) * v[GEN ** 27] == 0

    # ---- the relationship: H(DSM/smt-key || 0 || the lower device || the higher) ----
    rbp = es_key_bits(pdd, bt)
    rbd = es_key_bits(dvd, bt)
    lo = hint_witness("ek_lo")
    assert lo * lo == lo
    for i in unroll(0, len(EK_TAG_SMT)):
        es_nib(rm, i, const(EK_TAG_SMT[i]))
    es_nib(rm, len(EK_TAG_SMT), 0)
    if lo == 1:
        ek_order(rbp, rbd)
        put_value(rm, len(EK_TAG_SMT) + 1, pdp)
        put_value(rm, len(EK_TAG_SMT) + 33, dvp)
    else:
        ek_order(rbd, rbp)
        put_value(rm, len(EK_TAG_SMT) + 1, dvp)
        put_value(rm, len(EK_TAG_SMT) + 33, pdp)
    rel = es_hash(rm, len(EK_TAG_SMT) + 65)
    r0 = rel[0]
    r1 = rel[1]

    # ---- the steps taken in first: each a sync fact from the keys before it to the keys it names after ----
    ns = hint_witness("ek_syncs")
    assert log(ns) < EK_SYNC_MAX + 1
    eb[1] = ek0
    eb[GEN] = ek1
    lb[1] = EK_L0_0
    lb[GEN] = EK_L0_1
    for jg in mul_range(1, ns):
        j2 = jg * jg
        f0, f1, a0, a1 = ek_sync(eb[j2], eb[j2 * GEN], ak_a, ak_b, pd0, pd1, dv0, dv1)
        eb[j2 * GEN ** 2] = a0
        eb[j2 * GEN ** 3] = a1
        n0, n1 = ek_c(lb[j2], lb[j2 * GEN], f0, f1, EK_MD_LIST)
        lb[j2 * GEN ** 2] = n0
        lb[j2 * GEN ** 3] = n1
    n2 = ns * ns
    es0 = eb[n2]
    es1 = eb[n2 * GEN]
    nb = ek_bits()

    # ---- each side's predecessor, in Core's order ----
    prev_a = ek_prev(a_has, pd0, pd1, r0, r1, v[GEN ** 24], v[GEN ** 25], ak_a, es0, es1, epay[1], epay[GEN])
    prev_b = ek_prev(b_has, dv0, dv1, r0, r1, v[GEN ** 26], v[GEN ** 27], ak_b, es0, es1, epay[1], epay[GEN])

    # ---- the two new steps appended: A's, then B's ----
    hint_witness(sa[0:64], "ek_sib")
    la0, la1 = ek_leaf(pd0, pd1, r0, r1, v[GEN ** 28], v[GEN ** 29], pk_a)
    m0, m1, nb1 = ek_append(es0, es1, nb, sa, la0, la1)
    hint_witness(sb[0:64], "ek_sib")
    lb0, lb1 = ek_leaf(dv0, dv1, r0, r1, v[GEN ** 30], v[GEN ** 31], pk_b)
    e0, e1, nb2 = ek_append(m0, m1, nb1, sb, lb0, lb1)

    # ---- the messages Core's check derives: each certificate's, SIG a's, sig b's ----
    htp, htd = value_nibbles(acc[1], acc[GEN], nib)
    cmp_, cmd = value_nibbles(acc[GEN ** 2], acc[GEN ** 3], nib)
    bpp, bpd = value_nibbles(bpar[1], bpar[GEN], nib)
    ca = ek_cert(pk_a, htp, nib)
    for i in unroll(0, len(EK_TAG_BIND)):
        es_nib(tm, i, const(EK_TAG_BIND[i]))
    es_nib(tm, len(EK_TAG_BIND), 0)
    put_value(tm, len(EK_TAG_BIND) + 1, cmp_)
    put_value(tm, len(EK_TAG_BIND) + 33, cmp_)
    at = es_hash(tm, len(EK_TAG_BIND) + 65)
    cb_ = ek_cert(pk_b, htp, nib)
    atp, atd = value_nibbles(at[0], at[1], nib)
    for i in unroll(0, len(EK_TAG_BCAN)):
        es_nib(bm, i, const(EK_TAG_BCAN[i]))
    es_nib(bm, len(EK_TAG_BCAN), 0)
    put_value(bm, len(EK_TAG_BCAN) + 1, atp)
    put_value(bm, len(EK_TAG_BCAN) + 33, bpp)
    put_value(bm, len(EK_TAG_BCAN) + 65, cpp)
    bt_ = es_hash(bm, len(EK_TAG_BCAN) + 97)

    # ---- the acceptance fact (credit_facts::AcceptanceFact::digest) ----
    fa[1] = EK_KACC0
    fa[GEN] = EK_KACC1
    fa[GEN ** 2] = ac0
    fa[GEN ** 3] = ac1
    fa[GEN ** 4] = t40
    fa[GEN ** 5] = t41
    fa[GEN ** 6] = pd0
    fa[GEN ** 7] = pd1
    fa[GEN ** 8] = dv0
    fa[GEN ** 9] = dv1
    fa[GEN ** 10] = t50
    fa[GEN ** 11] = t51
    # the parent tip, the commitment, A's and B's new keys
    for i in unroll(0, 12):
        fa[GEN ** (12 + i)] = acc[GEN ** i]
    # SIG A's key (the payer's AK), each certificate's (its side's predecessor)
    for i in unroll(0, 4):
        fa[GEN ** (24 + i)] = ak_a[GEN ** i]
        fa[GEN ** (28 + i)] = prev_a[GEN ** i]
        fa[GEN ** (32 + i)] = prev_b[GEN ** i]
    fa[GEN ** 36] = ca[0]
    fa[GEN ** 37] = ca[1]
    fa[GEN ** 38] = at[0]
    fa[GEN ** 39] = at[1]
    fa[GEN ** 40] = cb_[0]
    fa[GEN ** 41] = cb_[1]
    fa[GEN ** 42] = bt_[0]
    fa[GEN ** 43] = bt_[1]
    fa[GEN ** 44] = bpar[1]
    fa[GEN ** 45] = bpar[GEN]
    fa[GEN ** 46] = cp0
    fa[GEN ** 47] = cp1
    fa[GEN ** 48] = a_has + b_has * GEN ** 8
    fa[GEN ** 49] = 0
    for i in unroll(0, 8):
        fa[GEN ** (50 + i)] = v[GEN ** (24 + i)]
    q0, q1 = ek_hcells(fa, 58)
    l0, l1 = ek_c(lb[n2], lb[n2 * GEN], q0, q1, EK_MD_LIST)

    # ---- what the statement names ----
    kp[1] = l0
    kp[GEN] = l1
    kp[GEN ** 2] = epay[1]
    kp[GEN ** 3] = epay[GEN]
    for i in unroll(0, 4):
        kp[GEN ** (4 + i)] = ak_a[GEN ** i]
        kp[GEN ** (8 + i)] = ak_b[GEN ** i]
    kp[GEN ** 12] = bpar[1]
    kp[GEN ** 13] = bpar[GEN]
    kp[GEN ** 14] = pg0
    kp[GEN ** 15] = pg1
    kp[GEN ** 16] = pd0
    kp[GEN ** 17] = pd1
    kp[GEN ** 18] = int_limb(qa, nib, 16)
    kp[GEN ** 19] = 0
    k0, k1 = ek_hcells(kp, 20)
    return k0, k1, e0, e1


def es_keys(out):
    # The register's EK keys before the step, hinted, in cells 25-26 of `out`: the node holds them to its parent
    # carry's (or the empty tree's at the first step). The keys after the step are cells 27-28.
    ek = StackBuf(2)
    hint_witness(ek, "es_keys")
    out[GEN ** 25] = ek[0]
    out[GEN ** 26] = ek[1]
    return ek


def es_step(out):
    # A step of a kind the program covers: a credit of a peer's debit (es_credit 1), else by es_kind 0 a transfer the
    # device pays, 1 the faucet claim at position 1. The kind is in the statement's tag, so a step's statement names
    # which it proved.
    credit = hint_witness("es_credit")
    assert credit * credit == credit
    if credit == 1:
        es_credit(out)
    else:
        kind = hint_witness("es_kind")
        assert kind * kind == kind
        if kind == 1:
            es_faucet(out)
        else:
            es_debit(out)
    return


# ---- main ----

def main():
    # The standalone step: its BLAKE3 statement digest is the public input.
    out = HeapBuf(29)
    es_step(out)
    public = GEN ** 0
    public[1] = out[GEN ** 10]
    public[GEN] = out[GEN ** 11]
    return
