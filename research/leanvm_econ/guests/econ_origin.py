# Research build: where a trade's vaults came from. The Rust reference is crates/vault_step/src/econ_origin.rs.
#
# A vault's chain starts at its generation-0 state, whose root R_0 any prover can write down. The owner's creation step
# is what debits the owner by the reserves in it (guests/econ_sofi.py), and its carry states R_0 in its cells 36-37.
# So the first step of a vault's chain takes that carry as a child (`or_creation`), and the trade's carry states in its
# own cells 36-37 the creation of each of its vaults (`or_trade`). A later step of the vault extends the trade's proof
# and takes the vault's creation from it (`or_extended`): nothing before that proof is read.
#
# A creation is named by its owner's register and position, the claim registered there and the root before it: what
# finds the one cell that claim must be final at. That it is final there is not in the proof (members sign nothing):
# Core checks it.

# The tags, each with its zero byte one cell.
OR_TAG_CREATION = OR_TAG_CREATION_PLACEHOLDER
OR_TAG_TRADE = OR_TAG_TRADE_PLACEHOLDER

# ---- body ----


def or_creation(ec, r0, r1, out):
    # The child's economic cells `ec` are the carry of the creation of the vault whose genesis root is (r0, r1), owing
    # nothing: `out` gets the creation's digest, BLAKE3(tag ‖ 0 ‖ network ‖ G ‖ DevID ‖ position ‖ claim ‖ root before).
    # A carry's cells 36-37 are a genesis root (a creation's), a tagged digest (a trade's) or zero, so the root says
    # which it is.
    assert ec[1] == 3
    assert ec[GEN ** 32] == 0
    assert ec[GEN ** 33] == 0
    assert ec[GEN ** 36] == r0
    assert ec[GEN ** 37] == r1
    m = StackBuf(12)
    m[0] = OR_TAG_CREATION
    for i in unroll(0, 6):
        m[1 + i] = ec[GEN ** (2 + i)]
    m[7] = ec[GEN]
    m[8] = ec[GEN ** 30]
    m[9] = ec[GEN ** 31]
    m[10] = ec[GEN ** 8]
    m[11] = ec[GEN ** 9]
    c0 = StackBuf(2)
    c0[0] = B3_IV0
    c0[1] = B3_IV1
    c1 = StackBuf(2)
    blake3(m[0:2], m[2:4], c0, HX_MD_START, c1)
    c2 = StackBuf(2)
    blake3(m[4:6], m[6:8], c1, HX_MD_MID, c2)
    c3 = StackBuf(2)
    blake3(m[8:10], m[10:12], c2, HX_MD_LAST, c3)
    out[1] = c3[0]
    out[GEN] = c3[1]
    return


def or_trade(os):
    # BLAKE3(tag ‖ 0 ‖ 16 zero bytes ‖ the first vault's creation ‖ the second's, or zeros ‖ 32 zero bytes), of the
    # four cells os.
    m = StackBuf(8)
    m[0] = OR_TAG_TRADE
    m[1] = 0
    for i in unroll(0, 4):
        m[2 + i] = os[GEN ** i]
    m[6] = 0
    m[7] = 0
    c0 = StackBuf(2)
    c0[0] = B3_IV0
    c0[1] = B3_IV1
    c1 = StackBuf(2)
    blake3(m[0:2], m[2:4], c0, HX_MD_START, c1)
    c2 = StackBuf(2)
    blake3(m[4:6], m[6:8], c1, HX_MD_LAST, c2)
    return c2[0], c2[1]


def or_extended(ec, xs, out):
    # The child's economic cells `ec` are a trade's carry whose chain in slot xs (in the exponent) a step extends:
    # `out` gets that vault's creation.
    os = HeapBuf(4)
    hint_witness(os[0:4], "or_opened")
    t0, t1 = or_trade(os)
    assert ec[GEN ** 36] == t0
    assert ec[GEN ** 37] == t1
    o = os * xs * xs
    out[1] = o[1]
    out[GEN] = o[GEN]
    return
