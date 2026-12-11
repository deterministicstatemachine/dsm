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

    # ---- the cleared operation: Operation::Transfer's bytes with an empty signature and no authority policy ----
    om = HeapBuf(500)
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
    cleared = es_hash(om, 250)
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
    return


def es_step(out):
    # A step of either kind the program covers: 0 a transfer the device pays, 1 the faucet claim at position 1. The
    # kind is in the statement's tag, so a step's statement names which it proved.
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
    out = HeapBuf(25)
    es_step(out)
    public = GEN ** 0
    public[1] = out[GEN ** 10]
    public[GEN] = out[GEN ** 11]
    return
