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
# What it takes as given, and names in its statement for another proof or a native check to hold: the operation's
# digest and the relationship commitment C (both hash the signed operation), the address of the successor evidence,
# the authority position and the address of its evidence, and the address of the witness.
#
# It is compiled with vault_step.py's value, integer and hashing routines (crates/vault_step/src/econ_program.rs).
from snark_lib import *

ES_TAG_OP_DIGEST = ES_TAG_OP_DIGEST_PLACEHOLDER
ES_TAG_BALANCE_KEY = ES_TAG_BALANCE_KEY_PLACEHOLDER
ES_TAG_LEAF_STATE = ES_TAG_LEAF_STATE_PLACEHOLDER
ES_TAG_MANIFEST = ES_TAG_MANIFEST_PLACEHOLDER
ES_TAG_SUBSTRATE = ES_TAG_SUBSTRATE_PLACEHOLDER
ES_TAG_STATEMENT = ES_TAG_STATEMENT_PLACEHOLDER
# The native token's policy and its commitment, as byte lists.
ES_POLICY = ES_POLICY_PLACEHOLDER
ES_COMMIT = ES_COMMIT_PLACEHOLDER
# Core's envelopes: a balance leaf (0x001F v1) and an admission manifest (0x001C v1).
ES_ENV_BALANCE = [0, 31, 0, 1]
ES_ENV_MANIFEST = [0, 28, 0, 1]
ES_OP_TRANSFER = 39

# ---- body ----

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


def es_debit(out):
    # The step's cells in `out`: the genesis and the device, the root before and after (two cells each), the
    # position before and after (`int_limb`), the statement digest, the authority position (two cells each).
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
    od0, od1, odp, odd = es_value(nib)  # the operation's digest
    td0, td1, tdp, tdd = es_value(nib)  # the recipient's device
    tg0, tg1, tgp, tgd = es_value(nib)  # the recipient's genesis
    tm0, tm1, tmp, tmd = es_value(nib)  # the transfer's terms commitment
    ap0, ap1, app, apd = es_value(nib)  # the authority position
    aa0, aa1, aap, aad = es_value(nib)  # the authority evidence's address
    sa0, sa1, sap, sad = es_value(nib)  # the successor evidence's address
    wa0, wa1, wap, wad = es_value(nib)  # the witness's address
    position = es_digits(16)  # the position before
    amount = es_digits(16)
    locked = es_digits(16)
    after = es_digits(16)
    gone = hint_witness("es_gone")  # the balance is spent whole and its leaf removed
    assert gone * gone == gone
    side = hint_witness("es_side")  # which half of the recipient differs from the device
    assert side * side == side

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
    cleared = hash_msg(om, 250)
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
    key = hash_msg(km, 124)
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
    value_pre = hash_msg(lm, 71)
    value_post = hash_msg(lm2, 71)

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
    manifest = hash_msg(mm, 173)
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
    signed = hash_msg(sm, 159)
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
    statement = hash_msg(st, 528)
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
    return



# ---- main ----

def main():
    # The standalone step: its BLAKE3 statement digest is the public input.
    out = HeapBuf(14)
    es_debit(out)
    public = GEN ** 0
    public[1] = out[GEN ** 10]
    public[GEN] = out[GEN ** 11]
    return
