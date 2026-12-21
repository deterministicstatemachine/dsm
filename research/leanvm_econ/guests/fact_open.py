# The hashing helpers the merge (guests/econ_final.py) takes in: a 32-byte value or a few bytes placed byte by byte
# into a message (fo_put32, fo_put_bytes, each byte hinted in the exponent and range-checked) and the hash of a short
# message (fo_hash). The file keeps its first program's name: until 2026-12-21 it also held the opening of one storage
# fact under a member's ByteCommit (fo_open), which no proof takes; its reference stays in
# crates/vault_step/src/fact.rs, which the endpoint's reading of a cell uses.
#
# Representations: a 32-byte value is two cells, its bytes little-endian in the limbs (BLAKE3's word order); a byte
# that is looked up is in the exponent, g^w, range-checked wherever it is hinted.
from snark_lib import *

Y_TOWER = 18446744073709551616
TWO_32 = 4294967296
B3_IV0 = B3_IV0_PLACEHOLDER
B3_IV1 = B3_IV1_PLACEHOLDER
# The cell's namespace.
FO_NS = FO_NS_PLACEHOLDER
# Block metadata: the length, then the flags (1 CHUNK_START, 2 CHUNK_END, 8 ROOT), in the high limb.
FO_MD_64_START = (64 + TWO_32) * Y_TOWER
FO_MD_64 = 64 * Y_TOWER


# T_0, the window table, in main's frame from its first local cell (g^2): T_0[g^w] = w as a bit pattern, w < 4096 (a
# byte or a 12-bit window, by its range check). A lookup TAB[w] is one DEREF from the window itself. The program that
# takes these functions in fills the cells before any lookup (sx_tab_fill0 in the node).
TAB = GEN ** 2

# ======================================================================== fact opening: functions

# ------------------------------------------------------------------ messages hashed byte by byte

def fo_put32(m, at: Const, c0, c1):
    # The 32 bytes of the value (c0, c1) at byte `at` of the message m: each byte hinted in the exponent and below
    # 256, the patterns rebuilding both cells.
    d = StackBuf(32)
    hint_windows_exponent(d, c0, 0, 8, 16, 0)
    hint_windows_exponent(d, c1, 0, 8, 16, 16)
    for c in unroll(0, 2):
        lo = 0
        hi = 0
        for k in unroll(0, 8):
            dl = d[16 * c + k]
            dh = d[16 * c + 8 + k]
            assert log(dl) < 256
            assert log(dh) < 256
            pl = TAB[dl]
            ph = TAB[dh]
            m[GEN ** (at + 16 * c + k)] = pl
            m[GEN ** (at + 16 * c + 8 + k)] = ph
            lo = lo + pl * GEN ** (8 * k)
            hi = hi + ph * GEN ** (8 * k)
        if const(c == 0):
            assert lo + Y_TOWER * hi == c0
        else:
            assert lo + Y_TOWER * hi == c1
    return


def fo_put_bytes(m, at: Const, v, n: Const):
    # The n <= 16 bytes of the cell v, which holds no others, at byte `at` of the message m.
    d = StackBuf(16)
    hint_windows_exponent(d, v, 0, 8, n, 0)
    lo = 0
    hi = 0
    for k in unroll(0, n):
        dk = d[k]
        assert log(dk) < 256
        pk = TAB[dk]
        m[GEN ** (at + k)] = pk
        if const(k // 8 == 0):
            lo = lo + pk * GEN ** (8 * k)
        else:
            hi = hi + pk * GEN ** (8 * (k % 8))
    assert lo + Y_TOWER * hi == v
    return


def fo_hash(m, n: Const):
    # BLAKE3 of the n bytes whose patterns m holds, n <= 1024: one chunk, chained compressions.
    cv = StackBuf(2)
    cv[0] = B3_IV0
    cv[1] = B3_IV1
    for blk in unroll(0, (n + 63) // 64):
        mc = StackBuf(4)
        for c in unroll(0, 4):
            lo = 0
            hi = 0
            for k in unroll(0, 8):
                if const((64 * blk + 16 * c + k) // n == 0):
                    lo = lo + m[GEN ** (64 * blk + 16 * c + k)] * GEN ** (8 * k)
                if const((64 * blk + 16 * c + 8 + k) // n == 0):
                    hi = hi + m[GEN ** (64 * blk + 16 * c + 8 + k)] * GEN ** (8 * k)
            mc[c] = lo + Y_TOWER * hi
        nxt = StackBuf(2)
        if const(blk == 0):
            if const((n - 1) // 64 == 0):
                blake3(mc[0:2], mc[2:4], cv, const((n + 11 * TWO_32) * Y_TOWER), nxt)
            else:
                blake3(mc[0:2], mc[2:4], cv, FO_MD_64_START, nxt)
        else:
            if const(blk == (n + 63) // 64 - 1):
                blake3(mc[0:2], mc[2:4], cv, const((n - 64 * blk + 10 * TWO_32) * Y_TOWER), nxt)
            else:
                blake3(mc[0:2], mc[2:4], cv, FO_MD_64, nxt)
        cv = nxt
    return cv[0], cv[1]
