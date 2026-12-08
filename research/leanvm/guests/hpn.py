# H(P): the hash of a proof's bytes derived inside a program: the measured piece of build step 1.
#
# The function is plain BLAKE3 over one tag cell and the bytes, H = BLAKE3(tag || 0 || bytes), so a member and a
# reader compute it with the ordinary library. Here it is BLAKE3's own tree: chunks of 1024 bytes, sixteen
# compressions each, then the parents over the chunks' chaining values; one BLAKE3 instruction a compression.
#
# The bytes come as cells (16 bytes, little-endian in the limbs). The length is the program's own (the host's
# constants below), so the tree's shape is fixed. The last cell's bytes past the length are proven zero; the length is
# a multiple of four bytes and longer than one chunk.
from snark_lib import *

Y_TOWER = 18446744073709551616
TWO_32 = 4294967296
B3_IV0 = B3_IV0_PLACEHOLDER
B3_IV1 = B3_IV1_PLACEHOLDER
# The tag and its zero byte: one cell.
HP_TAG = HP_TAG_PLACEHOLDER
# The chunks; the last chunk's blocks, the bytes of its last block, its cells, and the bytes of its last cell (0 for
# a whole cell).
HP_CHUNKS = HP_CHUNKS_PLACEHOLDER
HP_LAST_BLOCKS = HP_LAST_BLOCKS_PLACEHOLDER
HP_LAST_LEN = HP_LAST_LEN_PLACEHOLDER
HP_LAST_CELLS = HP_LAST_CELLS_PLACEHOLDER
HP_TAIL_BYTES = HP_TAIL_BYTES_PLACEHOLDER
# The tree's parents in the order they are computed: parent k hashes nodes HP_LEFT[k] and HP_RIGHT[k] and is node
# HP_CHUNKS + k. Nodes below HP_CHUNKS are the chunks; the last parent is the root.
HP_LEFT = HP_LEFT_PLACEHOLDER
HP_RIGHT = HP_RIGHT_PLACEHOLDER
# Block metadata: the chunk counter in the low limb; the length, then the flags (1 CHUNK_START, 2 CHUNK_END,
# 4 PARENT, 8 ROOT), in the high limb.
HP_MD_START = (64 + TWO_32) * Y_TOWER
HP_MD_MID = 64 * Y_TOWER
HP_MD_END = (64 + 2 * TWO_32) * Y_TOWER
HP_MD_LAST = (HP_LAST_LEN + 2 * TWO_32) * Y_TOWER
HP_MD_ONLY = (HP_LAST_LEN + 3 * TWO_32) * Y_TOWER
HP_MD_PARENT = (64 + 4 * TWO_32) * Y_TOWER
HP_MD_ROOT = (64 + 12 * TWO_32) * Y_TOWER


def hp_chunk(head: Const, c):
    # One whole chunk, `c` its counter as a bit pattern: sixteen compressions. The first chunk starts with the tag.
    d = StackBuf(64)
    if const(head == 1):
        d[0] = HP_TAG
        hint_witness(d[1:64], "hp_bytes")
    else:
        hint_witness(d, "hp_bytes")
    first = c + HP_MD_START
    mid = c + HP_MD_MID
    last = c + HP_MD_END
    iv = [B3_IV0, B3_IV1]
    t = StackBuf(32)
    blake3(d[0:2], d[2:4], iv, first, t[0:2])
    for k in unroll(1, 15):
        blake3(d[4 * k:4 * k + 2], d[4 * k + 2:4 * k + 4], t[2 * k - 2:2 * k], mid, t[2 * k:2 * k + 2])
    blake3(d[60:62], d[62:64], t[28:30], last, t[30:32])
    return t[30], t[31]


def hp_word(v):
    # v is a 32-bit word: its bits, each pinned Boolean, rebuilding it.
    b = StackBuf(32)
    hint_decompose_bits(b, v, 32)
    for k in unroll(0, 32):
        b[k] = b[k] * b[k]
    w = b[0]
    for k in unroll(1, 32):
        w = w + b[k] * GEN ** k
    assert w == v
    return


def hp_last(c):
    # The last chunk: HP_LAST_BLOCKS blocks, the last of HP_LAST_LEN bytes. The cells past the bytes are zero, and so
    # are the last cell's bytes past them.
    d = StackBuf(4 * HP_LAST_BLOCKS)
    hint_witness(d[0:HP_LAST_CELLS], "hp_bytes")
    for j in unroll(HP_LAST_CELLS, 4 * HP_LAST_BLOCKS):
        d[j] = 0
    if const(HP_TAIL_BYTES == 4):
        assert_in_k(d[HP_LAST_CELLS - 1], d[HP_LAST_CELLS - 1])
        hp_word(d[HP_LAST_CELLS - 1])
    if const(HP_TAIL_BYTES == 8):
        assert_in_k(d[HP_LAST_CELLS - 1], d[HP_LAST_CELLS - 1])
    if const(HP_TAIL_BYTES == 12):
        l = StackBuf(2)
        hint_f128_limbs(l, d[HP_LAST_CELLS - 1])
        assert_in_k(l[0], l[1])
        assert l[0] + Y_TOWER * l[1] == d[HP_LAST_CELLS - 1]
        hp_word(l[1])
    iv = [B3_IV0, B3_IV1]
    t = StackBuf(2 * HP_LAST_BLOCKS)
    if const(HP_LAST_BLOCKS == 1):
        only = c + HP_MD_ONLY
        blake3(d[0:2], d[2:4], iv, only, t[0:2])
    else:
        first = c + HP_MD_START
        mid = c + HP_MD_MID
        last = c + HP_MD_LAST
        blake3(d[0:2], d[2:4], iv, first, t[0:2])
        for k in unroll(1, HP_LAST_BLOCKS - 1):
            blake3(d[4 * k:4 * k + 2], d[4 * k + 2:4 * k + 4], t[2 * k - 2:2 * k], mid, t[2 * k:2 * k + 2])
        blake3(d[4 * HP_LAST_BLOCKS - 4:4 * HP_LAST_BLOCKS - 2], d[4 * HP_LAST_BLOCKS - 2:4 * HP_LAST_BLOCKS], t[2 * HP_LAST_BLOCKS - 4:2 * HP_LAST_BLOCKS - 2], last, t[2 * HP_LAST_BLOCKS - 2:2 * HP_LAST_BLOCKS])
    return t[2 * HP_LAST_BLOCKS - 2], t[2 * HP_LAST_BLOCKS - 1]


def hp_hash():
    # Node i's chaining value is cells 2i and 2i + 1: the chunks first, then the parents.
    n = StackBuf(4 * HP_CHUNKS - 2)
    a0, a1 = hp_chunk(1, 0)
    n[0] = a0
    n[1] = a1
    for i in unroll(1, HP_CHUNKS - 1):
        b0, b1 = hp_chunk(0, i)
        n[2 * i] = b0
        n[2 * i + 1] = b1
    z0, z1 = hp_last(const(HP_CHUNKS - 1))
    n[2 * HP_CHUNKS - 2] = z0
    n[2 * HP_CHUNKS - 1] = z1
    iv = [B3_IV0, B3_IV1]
    for k in unroll(0, HP_CHUNKS - 2):
        blake3(n[2 * HP_LEFT[k]:2 * HP_LEFT[k] + 2], n[2 * HP_RIGHT[k]:2 * HP_RIGHT[k] + 2], iv, HP_MD_PARENT, n[2 * HP_CHUNKS + 2 * k:2 * HP_CHUNKS + 2 * k + 2])
    blake3(n[2 * HP_LEFT[HP_CHUNKS - 2]:2 * HP_LEFT[HP_CHUNKS - 2] + 2], n[2 * HP_RIGHT[HP_CHUNKS - 2]:2 * HP_RIGHT[HP_CHUNKS - 2] + 2], iv, HP_MD_ROOT, n[4 * HP_CHUNKS - 4:4 * HP_CHUNKS - 2])
    return n[4 * HP_CHUNKS - 4], n[4 * HP_CHUNKS - 3]


def main():
    s0, s1 = hp_hash()
    p = GEN ** 0
    p[1] = s0
    p[GEN] = s1
    return
