//! Monolithic BLAKE2s compression-function R1CS: one R1CS instance per
//! `compress(h, m, t, f0, f1) → h'` call, encoding the 16-word state init, all
//! **ten** rounds, and the finalization XORs in one sparse system.
//!
//! ## Why this fits where the naive encoding does not
//!
//! BLAKE2s's G is BLAKE2s's G (same lane schedule, same rotations 16/12/8/7),
//! so the only difference that matters here is 10 rounds against 7: 80 G
//! calls instead of 56. The block dimension is the same `k_log = 14`, and the
//! slot budget is unforgiving:
//!
//! ```text
//!   16,384 slots − 1,280 prefix                        = 15,104 for G blocks
//!   80 G × 250 (blake2s's pinned stride)                = 20,000   over by 4,896
//!   80 G × 186 (unpinned, chained three-operand adds)  = 14,880   fits, 224 spare
//!   80 G × 184 (unpinned, fused three-operand adds)    = 14,720   fits, 384 spare
//! ```
//!
//! `184 = 61 + 31 + 61 + 31` is the multiplicative-complexity floor for the
//! four ADDs of one G (31 products is the optimum for a 32-bit two-operand
//! add, 61 for a three-operand one), so this encoding is not merely tight, it
//! is the smallest possible at 10 rounds.
//!
//! ## No lin-id pins: every lane cascades
//!
//! Pinning `b_new`/`d_new` per G (64 slots) would break the affine cascade for
//! half the lanes, but it costs 250 slots per G, i.e. 19,840 at 80 G, which the 2^14-slot block does not
//! have. Nor is a cheaper partial break available: resetting the cascade means
//! materializing all 16 lanes at some round boundary, 512 slots against the 384
//! spare. So **every** lane cascades through all ten rounds, making materialized matrices impractical.
//!
//! It never carries them, because they are never built. The committed block is
//! 2^14 bits whatever the density, and nothing reads a matrix entry: the two
//! directions a proof needs are walks of this circuit, [`bilinear_walk_pair`]
//! forwards (also [`row_values_walk`], the same pass keeping its per-row values)
//! and [`marginal_walk`] backwards. Density is therefore free, which is what
//! makes the slot-minimal encoding above the right trade. See doc/leanvm,
//! Annex C "Evaluating the matrices".
//!
//! ## Witness layout per compression block (`k_log = 14`, `k = 16,384`)
//!
//! ```text
//!   z[0      ..    256)        = h[0..8]    (input chaining value, free)
//!   z[256    ..    512)        = out[0..8]  = h[i] ^ v[i] ^ v[i+8]
//!   z[512]                     = 1                    (constant wire)
//!   z[513    ..    640)        = padding (forced to 0 by empty rows)
//!   z[640    ..  1,152)        = m[0..16]   (16 × 32-bit words, free)
//!   z[1,152  ..  1,184)        = t_lo       (free input)
//!   z[1,184  ..  1,216)        = t_hi       (free input)
//!   z[1,216  ..  1,248)        = f0         (free input)
//!   z[1,248  ..  1,280)        = f1         (free input)
//!   z[1,280  .. 16,000)        = 80 G blocks × 184 bits each
//!   z[16,000 .. 16,384)        = padding (forced to 0 by empty rows)
//! ```
//!
//! Per G block layout (184 bits), all products, no materialized words:
//! ```text
//!   [0   .. 31)    majority products, ADD3_A1 = a + b + mx        (→ a_1)
//!   [31  .. 61)    ripple products,   ADD3_A1
//!   [61  .. 92)    carry_aux for ADD_C1      = c + d_1            (→ c_1)
//!   [92  .. 123)   majority products, ADD3_A2 = a_1 + b_1 + my    (→ a_new)
//!   [123 .. 153)   ripple products,   ADD3_A2
//!   [153 .. 184)   carry_aux for ADD_C2      = c_1 + d_2          (→ c_new)
//! ```
//!
//! `h` and `out` each fill one clean 256-bit slot, the same I/O alignment
//! `blake2s` uses, so an embedding protocol can fold a chaining step with a
//! single tensor opening. Nothing else is materialized: every intermediate
//! word, every state write and the whole message schedule stay symbolic
//! affine forms substituted into their consumers.
//!
//! ## Constraint shape (`C = I`)
//!
//! Identical to `blake2s`: every z slot is the output of exactly one row, with
//! the row kinds being the constant wire, free inputs, lin-id words (only
//! `out` here) and the ADD product rows. See the `gf2` module for the adder row
//! algebra, which both circuits share.
//!
//! ## What this does NOT enforce
//!
//! **Input binding**: `h`, `m`, `t` and the finalization flags are free
//! witness bits. Pinning them to a caller's values is the embedding
//! protocol's job, via PCS openings at fixed indices.

use crate::compat::pack::{LOG_PACKING, PACKING_WIDTH};
use crate::gf2::{
    ADD3_BITS, CARRY_BITS_PER_ADD, MatrixSide, WireWord, back_add, back_add3_fused, walk_add, walk_add3_fused,
    wire_from_const, wire_from_slot_base, wire_rotl, wire_rotr, wire_xor,
};
use crate::witness::packed_bytes;
use crate::witness::{
    BitRecord, add_carry_parts, add3_fused_parts, drive_witness_packed_and_lincheck, or_bit_at,
    write_lin_word_ab_packed,
};
use pcs::RingSwitchOpen;
use primitives::field::F128;

// ---------------------------------------------------------------------------
// Public constants
// ---------------------------------------------------------------------------

/// Block dim: one BLAKE2s compression occupies `2^K_LOG = 16,384` z slots.
pub const K_LOG: usize = 14;
/// `k = 2^K_LOG`.
pub const K: usize = 1 << K_LOG;
/// Univariate-skip dim, must match [`crate::zerocheck::K_SKIP`].
pub const K_SKIP: usize = 6;

// A claim's `2^K_SKIP` slices are a ring-switch claim on `q_flock` only if that
// matches the packing width; otherwise `ring_claim` fails at run time.
const _: () = assert!(
    K_SKIP == LOG_PACKING,
    "the univariate skip must match the PCS packing width"
);

/// Number of BLAKE2s rounds.
pub const N_ROUNDS: usize = crate::compat::blake::ROUNDS;
/// Number of G calls per round (4 column + 4 diagonal).
pub const N_G_PER_ROUND: usize = 8;
/// Total G calls per compression.
pub const N_G: usize = N_ROUNDS * N_G_PER_ROUND; // 80
/// Bits per BLAKE2s word.
pub const WORD_BITS: usize = crate::gf2::WORD_BITS;

/// Bits per G block: two fused three-operand ADDs and two two-operand ADDs,
/// nothing materialized.
pub const G_STRIDE: usize = 2 * ADD3_BITS + 2 * CARRY_BITS_PER_ADD; // 184

/// BLAKE2s initial values, the SHA-256 IV.
pub use crate::compat::blake::IV as BLAKE2S_IV;

/// BLAKE2s message schedule and per-G lane assignment, from the native hash so
/// the circuit provably encodes the same schedule the prover computes.
pub use crate::compat::blake::{G_LANES, SIGMA};

// ---------------------------------------------------------------------------
// Layout positions (bit indices into the per-block z slice of length K)
// ---------------------------------------------------------------------------

/// One 256-bit chaining value, `2^8`, so `cv` and `out` are aligned slots.
pub const SLOT_BITS: usize = 256;
pub const CV_BASE: usize = 0; // the input chaining value, slot 0: [0, 256)
pub const OUT_BASE: usize = SLOT_BITS; // the compression result, slot 1: [256, 512)
pub const Z_CONST_POS: usize = 2 * SLOT_BITS; // 512
pub const MSG_BASE: usize = (Z_CONST_POS + 1).div_ceil(128) * 128; // the 512-bit message block, 640 (128-aligned)
pub const COUNTER_LO_BASE: usize = MSG_BASE + 16 * WORD_BITS; // 1152
pub const COUNTER_HI_BASE: usize = COUNTER_LO_BASE + WORD_BITS; // 1184
pub const FINAL_BASE: usize = COUNTER_HI_BASE + WORD_BITS; // 1216
pub const LAST_NODE_BASE: usize = FINAL_BASE + WORD_BITS; // 1248
pub const GS_BASE: usize = LAST_NODE_BASE + WORD_BITS; // 1280
/// Three 32-byte inputs the circuit places into the message block itself, exactly, at the byte offsets a 25-byte
/// prefix leaves (a 24-byte DSM domain tag and its NUL): `X` at bytes 25..57, the first 7 bytes of `Y` at 57..64, and
/// the last 25 bytes of `W` at 0..25. The block hashed is the message slots XOR those placements, so a tree node
/// `tag ‖ 0 ‖ L ‖ R` is two compressions with `L`, `R` in their natural limbs: `X = L, Y = R`, then `W = R`.
pub const X_BASE: usize = GS_BASE + N_G * G_STRIDE; // 11,584
pub const Y_BASE: usize = X_BASE + SLOT_BITS;
pub const W_BASE: usize = Y_BASE + SLOT_BITS;
/// The shift's rows. The bytes the circuit places are 64 consecutive bytes of `S = W ‖ X ‖ Y`, from byte `s` of it,
/// `s` in `0..16`: `s = 7` is the placement above (`W`'s last 25 bytes, `X`, `Y`'s first 7). `s` is read from the
/// compression's own inputs: bits 8..12 of the block-length word hold `s XOR 7`, so a block length under 256 keeps
/// `s = 7`, and those four bits are selector only, not part of the length the compression hashes. Four stages move
/// the bytes by 8, 4, 2 and 1 where the stage's bit of `s` is set; a stage's row per output bit is the product
/// `bit of s · (byte i XOR byte i + step)`, and its output is byte `i` XOR that product.
pub const SHIFT_BASE: usize = W_BASE + SLOT_BITS; // 12,352
/// Where the four selector bits sit: bits 8..12 of the block-length word.
pub const SHIFT_SEL_BASE: usize = FINAL_BASE + 8;
pub const SHIFT_SEL_BITS: usize = 4;
/// The shift a zero selector means.
pub const SHIFT_DEFAULT: usize = 7;
/// The stages in order: (the bit of `s` that turns it on, the bytes it moves, the bytes it outputs). A stage reads
/// `output + step` bytes, so the first reads 79 bytes of `S` and the last outputs the block's 64.
pub const SHIFT_STAGES: [(usize, usize, usize); 4] = [(3, 8, 71), (2, 4, 67), (1, 2, 65), (0, 1, 64)];
/// The bytes of `S` the first stage reads.
pub const SHIFT_SRC_BYTES: usize = 79;
pub const SHIFT_ROWS: usize = 8 * (71 + 67 + 65 + 64); // 2,136
pub const USEFUL_BITS: usize = SHIFT_BASE + SHIFT_ROWS; // 14,488

const _: () = {
    // Each stage outputs what the next reads, and the last outputs the block.
    let mut need = SHIFT_SRC_BYTES;
    let mut rows = 0;
    let mut j = 0;
    while j < SHIFT_STAGES.len() {
        let (_, step, out) = SHIFT_STAGES[j];
        assert!(out + step == need);
        need = out;
        rows += 8 * out;
        j += 1;
    }
    assert!(need == 64 && rows == SHIFT_ROWS);
    // The largest shift reads no byte past the 79 the first stage takes.
    assert!((1 << SHIFT_SEL_BITS) - 1 + 64 == SHIFT_SRC_BYTES);
    assert!(SHIFT_SEL_BASE + SHIFT_SEL_BITS <= FINAL_BASE + WORD_BITS);
};

const _: () = assert!(USEFUL_BITS <= K, "BLAKE2s does not fit the 2^K_LOG block");

// Sub-block offsets within one G's `G_STRIDE` slots. A fused ADD owns two
// consecutive runs (majorities then ripple); a two-operand ADD owns one.
const G_ADD3_A1: usize = 0; // h + b + mx  → a_1
const G_ADD_C1: usize = G_ADD3_A1 + ADD3_BITS; // c + d_1 → c_1
const G_ADD3_A2: usize = G_ADD_C1 + CARRY_BITS_PER_ADD; // a_1 + b_1 + my → a_new
const G_ADD_C2: usize = G_ADD3_A2 + ADD3_BITS; // c_1 + d_2 → c_new

#[inline]
fn h_bit(w: usize, b: usize) -> usize {
    debug_assert!(w < 8 && b < WORD_BITS);
    CV_BASE + WORD_BITS * w + b
}
#[inline]
fn m_bit(i: usize, b: usize) -> usize {
    debug_assert!(i < 16 && b < WORD_BITS);
    MSG_BASE + WORD_BITS * i + b
}
#[inline]
fn out_bit(w: usize, b: usize) -> usize {
    debug_assert!(w < 8 && b < WORD_BITS);
    OUT_BASE + WORD_BITS * w + b
}
/// Base slot of the sub-block at offset `off` (one of the `G_*` constants)
/// within G `g`'s block.
#[inline]
fn g_slot(g: usize, off: usize) -> usize {
    debug_assert!(g < N_G && off < G_STRIDE);
    GS_BASE + G_STRIDE * g + off
}

// ---------------------------------------------------------------------------
// Reference BLAKE2s compression, the witness oracle.
// ---------------------------------------------------------------------------

#[inline]
fn g_fn(v: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize, mx: u32, my: u32) {
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(mx);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(12);
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(my);
    v[d] = (v[d] ^ v[a]).rotate_right(8);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(7);
}

/// The 16-word working state a compression starts from: the chaining value,
/// the first four IV words, and the last four IV words XOR'd with the counter
/// and the finalization flags.
fn initial_state(h: &[u32; 8], t: u64, f0: u32, f1: u32) -> [u32; 16] {
    let mut v = [0u32; 16];
    v[..8].copy_from_slice(h);
    v[8..12].copy_from_slice(&BLAKE2S_IV[..4]);
    v[12] = t as u32;
    v[13] = (t >> 32) as u32;
    v[14] = f0;
    v[15] = f1;
    v
}

/// BLAKE2s compression function (RFC 7693 §3.2). Returns the new chaining
/// value `h'[i] = h[i] ^ v[i] ^ v[i+8]`.
pub fn blake2s_compress(h: &[u32; 8], m: &[u32; 16], t: u64, f0: u32, f1: u32) -> [u32; 8] {
    let mut v = initial_state(h, t, f0, f1);
    for r in 0..N_ROUNDS {
        for g in 0..N_G_PER_ROUND {
            let [la, lb, lc, ld] = G_LANES[g];
            g_fn(&mut v, la, lb, lc, ld, m[SIGMA[r][2 * g]], m[SIGMA[r][2 * g + 1]]);
        }
    }
    std::array::from_fn(|i| v[i] ^ v[i + 8])
}

/// One compression input: `(h, m, t, f0, f1, xyw)`, `xyw` the words of `X`, `Y`, `W` ([`X_BASE`]); the block hashed is
/// [`effective_message`], and the block length hashed is [`hashed_len`] of `f0`.
pub type Compression = ([u32; 8], [u32; 16], u64, u32, u32, [u32; 24]);

/// The z position of bit `k` of byte `q` of `S = W ‖ X ‖ Y`.
pub fn shift_source(q: usize, k: usize) -> usize {
    debug_assert!(q < 96 && k < 8);
    match q {
        0..32 => W_BASE + 8 * q + k,
        32..64 => X_BASE + 8 * (q - 32) + k,
        _ => Y_BASE + 8 * (q - 64) + k,
    }
}

/// Where the witness's last run of equal blocks begins, for the zerocheck to sum that run from one block: a hash
/// witness is padded to a power of two with zero blocks. `usize::MAX` if the last block is not
/// repeated. `A·z` and `B·z` of equal blocks are equal, so `z` decides.
fn repeated_tail(z_packed: &[u64]) -> usize {
    let words = K / 64;
    let n = z_packed.len() / words;
    let last = &z_packed[(n - 1) * words..];
    let mut first = n - 1;
    while first > 0 && z_packed[(first - 1) * words..first * words] == *last {
        first -= 1;
    }
    if first + 1 < n { first } else { usize::MAX }
}

/// The shift a block-length word selects: its bits 8..12, XOR [`SHIFT_DEFAULT`].
pub fn shift_of(f0: u32) -> usize {
    ((f0 >> 8) as usize & ((1 << SHIFT_SEL_BITS) - 1)) ^ SHIFT_DEFAULT
}

/// The block length a compression hashes: the word without its selector bits.
pub fn hashed_len(f0: u32) -> u32 {
    f0 & !(((1 << SHIFT_SEL_BITS) - 1) << 8)
}

/// The bytes of `S = W ‖ X ‖ Y`, from `xyw`'s words (`X`, `Y`, `W`, each little-endian).
fn shift_bytes(xyw: &[u32; 24]) -> [u8; 96] {
    let word_bytes = |words: &[u32], out: &mut [u8]| {
        for (i, w) in words.iter().enumerate() {
            out[4 * i..4 * i + 4].copy_from_slice(&w.to_le_bytes());
        }
    };
    let mut s = [0u8; 96];
    word_bytes(&xyw[16..24], &mut s[0..32]);
    word_bytes(&xyw[0..8], &mut s[32..64]);
    word_bytes(&xyw[8..16], &mut s[64..96]);
    s
}

/// The block a compression hashes: the message slots XOR the 64 bytes of `S = W ‖ X ‖ Y` from byte
/// [`shift_of`]`(f0)`.
pub fn effective_message(m: &[u32; 16], f0: u32, xyw: &[u32; 24]) -> [u32; 16] {
    let s = shift_bytes(xyw);
    let shift = shift_of(f0);
    let mut out = *m;
    for p in 0..64 {
        out[p / 4] ^= (s[p + shift] as u32) << (8 * (p % 4));
    }
    out
}

/// The new chaining value of a [`Compression`]: what the circuit's `out` slots hold.
pub fn compress(c: &Compression) -> [u32; 8] {
    let (h, m, t, f0, f1, xyw) = c;
    blake2s_compress(h, &effective_message(m, *f0, xyw), *t, hashed_len(*f0), *f1)
}

/// BLAKE3's initial chaining value, its IV (the key words of an unkeyed hash).
pub const fn param_iv() -> [u32; 8] {
    crate::compat::blake::IV
}

/// The chunk counter of a one-block message: chunk 0.
pub const PINNED_T: u64 = 0;
/// The block length of a one-block 64-byte message.
pub const PINNED_F0: u32 = 64;
/// The flags of a one-block message: `CHUNK_START | CHUNK_END | ROOT`.
pub const PINNED_F1: u32 = 1 | 2 | 8;

/// A one-block hash [`Compression`] of `m`: its first 8 words are exactly `blake3(m)` for a 64-byte message. The
/// circuit itself accepts arbitrary chaining values, counters, block lengths and flags.
pub fn pinned_compression(m: [u32; 16]) -> Compression {
    (param_iv(), m, PINNED_T, PINNED_F0, PINNED_F1, [0; 24])
}


/// Minimum `n_blocks_log` needed to prove `n_blocks` compressions.
pub fn min_n_blocks_log(n_blocks: usize) -> usize {
    assert!(n_blocks >= 1, "n_blocks must be ≥ 1");
    n_blocks.next_power_of_two().trailing_zeros() as usize
}

// ---------------------------------------------------------------------------
// Circuit-walk evaluation: `(uᵀ A_0 w, uᵀ B_0 w)` in O(circuit) field ops,
// over matrices that are never materialized. The row assignment these walks
// encode is specified in doc/leanvm, Annex C "Evaluating the matrices".
// ---------------------------------------------------------------------------

/// One byte's wire values, bit `k` the F128 combination `⟨lin_func_k, w⟩`.
type WireByte = [F128; 8];

/// The first row of each shift stage.
const fn shift_stage_base(stage: usize) -> usize {
    let mut base = SHIFT_BASE;
    let mut j = 0;
    while j < stage {
        base += 8 * SHIFT_STAGES[j].2;
        j += 1;
    }
    base
}

/// A stage's selector wire: its bit of `s`, the slot XOR the constant wire where [`SHIFT_DEFAULT`] has the bit.
/// Returns the slot and whether the constant wire is added.
const fn shift_selector(bit: usize) -> (usize, bool) {
    (SHIFT_SEL_BASE + bit, (SHIFT_DEFAULT >> bit) & 1 == 1)
}

/// Walk the shift: report every stage's product rows to `sink` and return the 64 placed bytes' wires.
///
///   stage row base+8i+k:  A = sel,  B = in[i][k] ⊕ in[i+step][k]
///   out[i][k]           = in[i][k] ⊕ w[base+8i+k]
fn walk_shift(sink: &mut crate::gf2::RowValues, w: &[F128]) -> Vec<WireByte> {
    let mut cur: Vec<WireByte> =
        (0..SHIFT_SRC_BYTES).map(|q| std::array::from_fn(|k| w[shift_source(q, k)])).collect();
    for (stage, &(bit, step, out)) in SHIFT_STAGES.iter().enumerate() {
        let base = shift_stage_base(stage);
        let (slot, with_const) = shift_selector(bit);
        let sel = if with_const { w[slot] + w[Z_CONST_POS] } else { w[slot] };
        cur = (0..out)
            .map(|i| {
                std::array::from_fn(|k| {
                    let row = base + 8 * i + k;
                    sink.product(row, sel, cur[i][k] + cur[i + step][k]);
                    cur[i][k] + w[row]
                })
            })
            .collect();
    }
    cur
}

/// Transpose of [`walk_shift`], whose rows it mirrors exactly. `adj` is the adjoint of the 64 placed bytes; deposits
/// the marginal entries of the stage rows' slots, the selector slots and the bytes of `S` into `m`, and returns the
/// adjoint of the constant wire.
///
/// A stage's output bit reads its input bit and its row's slot. Its row reads the selector on the A side, and its
/// input bits `i` and `i + step` on the B side. The stages are undone last to first, so an input's adjoint is
/// complete before the stage that produced it is transposed.
fn back_shift(m: &mut [F128], u: &[F128], adj: Vec<WireByte>, side: MatrixSide) -> F128 {
    let mut const_adj = F128::ZERO;
    let mut adj_out = adj;
    for (stage, &(bit, step, out)) in SHIFT_STAGES.iter().enumerate().rev() {
        debug_assert_eq!(adj_out.len(), out);
        let base = shift_stage_base(stage);
        let mut adj_in = vec![[F128::ZERO; 8]; out + step];
        let mut sel_adj = F128::ZERO;
        for i in 0..out {
            for k in 0..8 {
                let row = base + 8 * i + k;
                let o = adj_out[i][k];
                m[row] += o;
                adj_in[i][k] += o;
                let (pa, pb) = side.split(u[row]);
                sel_adj += pa;
                adj_in[i][k] += pb;
                adj_in[i + step][k] += pb;
            }
        }
        let (slot, with_const) = shift_selector(bit);
        m[slot] += sel_adj;
        if with_const {
            const_adj += sel_adj;
        }
        adj_out = adj_in;
    }
    debug_assert_eq!(adj_out.len(), SHIFT_SRC_BYTES);
    for (q, byte) in adj_out.iter().enumerate() {
        for k in 0..8 {
            m[shift_source(q, k)] += byte[k];
        }
    }
    const_adj
}

/// One forward pass of the circuit against column weights `w`, storing every row's operand pair.
fn forward_walk(sink: &mut crate::gf2::RowValues, w: &[F128]) {
    sink.bconst(Z_CONST_POS, w[Z_CONST_POS]);
    // Free-input rows: A = [slot], B = [Z_CONST].
    for (base, len) in [
        (CV_BASE, 8 * WORD_BITS),
        (MSG_BASE, 16 * WORD_BITS),
        (COUNTER_LO_BASE, 4 * WORD_BITS),
        (X_BASE, 3 * SLOT_BITS),
    ] {
        for s in base..base + len {
            sink.bconst(s, w[s]);
        }
    }
    // The effective message words: the slots, XOR the shifted bytes of W ‖ X ‖ Y.
    let placed = walk_shift(sink, w);
    let msg: [WireWord; 16] = std::array::from_fn(|i| {
        let mut word = wire_from_slot_base(w, m_bit(i, 0));
        for (j, bit) in word.iter_mut().enumerate() {
            let n = WORD_BITS * i + j;
            *bit += placed[n / 8][n % 8];
        }
        word
    });

    let mut state: [WireWord; 16] = std::array::from_fn(|_| [F128::ZERO; WORD_BITS]);
    for wd in 0..8 {
        state[wd] = wire_from_slot_base(w, h_bit(wd, 0));
    }
    for i in 0..4 {
        state[8 + i] = wire_from_const(w, BLAKE2S_IV[i], Z_CONST_POS);
    }
    for (i, base) in [COUNTER_LO_BASE, COUNTER_HI_BASE, FINAL_BASE, LAST_NODE_BASE]
        .into_iter()
        .enumerate()
    {
        state[12 + i] = wire_from_slot_base(w, base);
    }
    // The block-length word's selector bits are not part of the length hashed.
    for b in 0..SHIFT_SEL_BITS {
        state[14][SHIFT_SEL_BASE - FINAL_BASE + b] = F128::ZERO;
    }

    for r in 0..N_ROUNDS {
        for g_in_round in 0..N_G_PER_ROUND {
            let g = r * N_G_PER_ROUND + g_in_round;
            let [la, lb, lc, ld] = G_LANES[g_in_round];
            let (a, b, c, d) = (state[la], state[lb], state[lc], state[ld]);
            let mx = msg[SIGMA[r][2 * g_in_round]];
            let my = msg[SIGMA[r][2 * g_in_round + 1]];

            let a_1 = walk_add3_fused(sink, w, &a, &b, &mx, g_slot(g, G_ADD3_A1));
            let d_1 = wire_rotr(&wire_xor(&d, &a_1), 16);
            let c_1 = walk_add(sink, w, &c, &d_1, g_slot(g, G_ADD_C1));
            let b_1 = wire_rotr(&wire_xor(&b, &c_1), 12);
            let a_2 = walk_add3_fused(sink, w, &a_1, &b_1, &my, g_slot(g, G_ADD3_A2));
            let d_2 = wire_rotr(&wire_xor(&d_1, &a_2), 8);
            let c_2 = walk_add(sink, w, &c_1, &d_2, g_slot(g, G_ADD_C2));
            let b_2 = wire_rotr(&wire_xor(&b_1, &c_2), 7);

            state[la] = a_2;
            state[lb] = b_2;
            state[lc] = c_2;
            state[ld] = d_2;
        }
    }

    // Finalization: out[w] = h[w] ^ v[w] ^ v[w+8], the only lin-id rows.
    for wd in 0..8 {
        let out = wire_xor(&state[wd], &state[wd + 8]);
        for i in 0..WORD_BITS {
            sink.bconst(out_bit(wd, i), out[i]);
        }
    }
}

pub fn bilinear_walk_pair(u: &[F128], w: &[F128]) -> (F128, F128) {
    assert_eq!(u.len(), K);
    assert_eq!(w.len(), K);
    let (a, b) = row_values_walk(w);
    let mut va = F128::ZERO;
    let mut vb = F128::ZERO;
    for ((&ui, &ai), &bi) in u.iter().zip(&a).zip(&b) {
        va += ui * ai;
        vb += ui * bi;
    }
    (va, vb)
}

/// The matrix-vector products `(A_0 w, B_0 w)`, i.e. every row's inner product
/// with `w`, by one forward walk. This takes O(circuit) additions instead of one
/// pass over the nonzeros, and neither matrix is materialized.
pub fn row_values_walk(w: &[F128]) -> (Vec<F128>, Vec<F128>) {
    assert_eq!(w.len(), K);
    let mut sink = crate::gf2::RowValues::new(K, w[Z_CONST_POS]);
    forward_walk(&mut sink, w);
    (sink.a, sink.b)
}

/// One matrix's column marginal, by one backward walk of the circuit.
///
/// ```text
///   M[j] = Σ_k D_0(k,j)·u[k],   j < K
/// ```
///
fn marginal_walk_side(side: MatrixSide, u: &[F128]) -> Vec<F128> {
    assert_eq!(u.len(), K);
    let mut m = vec![F128::ZERO; K];
    // Σ u[row] over rows whose B side is the lone constant wire: the free
    // inputs and the lin-id `out` words, folded in once at the end.
    let mut u_bconst = F128::ZERO;

    // Free-input rows: A = [slot], B = [Z_CONST].
    for (base, len) in [
        (CV_BASE, 8 * WORD_BITS),
        (MSG_BASE, 16 * WORD_BITS),
        (COUNTER_LO_BASE, 4 * WORD_BITS),
        (X_BASE, 3 * SLOT_BITS),
    ] {
        for s in base..base + len {
            let (a, b) = side.split(u[s]);
            m[s] += a;
            u_bconst += b;
        }
    }
    // A message word's adjoint lands on its slot and on the placed byte's bit there, whose adjoints the shift's
    // transpose takes once the rounds are done.
    let mut placed_adj = vec![[F128::ZERO; 8]; 64];
    let mut add_msg = |m: &mut Vec<F128>, word: usize, adj: &WireWord| {
        for i in 0..WORD_BITS {
            m[m_bit(word, i)] += adj[i];
            let n = WORD_BITS * word + i;
            placed_adj[n / 8][n % 8] += adj[i];
        }
    };

    // Finalization rows `out[w] = h[w] ^ v[w] ^ v[w+8]`: A is that affine word,
    // B = [Z_CONST]. Seed the lane adjoints with the A side, and take the `h`
    // leaf directly.
    let mut adj: [WireWord; 16] = std::array::from_fn(|_| [F128::ZERO; WORD_BITS]);
    for wd in 0..8 {
        for i in 0..WORD_BITS {
            let (a, b) = side.split(u[out_bit(wd, i)]);
            adj[wd][i] += a;
            adj[wd + 8][i] += a;
            u_bconst += b;
        }
    }

    // The ten rounds, backwards. Within one G the reverse topological order is
    // b_2, c_2, d_2, a_2, b_1, c_1, d_1, a_1, so every lane's adjoint is
    // complete before the gadget that produced it is transposed.
    for r in (0..N_ROUNDS).rev() {
        for g_in_round in (0..N_G_PER_ROUND).rev() {
            let g = r * N_G_PER_ROUND + g_in_round;
            let [la, lb, lc, ld] = G_LANES[g_in_round];
            let (mut aa2, ab2, mut ac2, mut ad2) = (adj[la], adj[lb], adj[lc], adj[ld]);

            // b_2 = rotr(b_1 ^ c_2, 7)
            let t = wire_rotl(&ab2, 7);
            let mut ab1 = t;
            ac2 = wire_xor(&ac2, &t);
            // c_2 = c_1 + d_2
            let (mut ac1, ad2_c2) = back_add(&mut m, u, &ac2, g_slot(g, G_ADD_C2), side);
            ad2 = wire_xor(&ad2, &ad2_c2);
            // d_2 = rotr(d_1 ^ a_2, 8)
            let t = wire_rotl(&ad2, 8);
            let mut ad1 = t;
            aa2 = wire_xor(&aa2, &t);
            // a_2 = a_1 + b_1 + my
            let (mut aa1, ab1_a2, amy) = back_add3_fused(&mut m, u, &aa2, g_slot(g, G_ADD3_A2), side);
            ab1 = wire_xor(&ab1, &ab1_a2);
            add_msg(&mut m, SIGMA[r][2 * g_in_round + 1], &amy);
            // b_1 = rotr(b ^ c_1, 12)
            let t = wire_rotl(&ab1, 12);
            let mut ab = t;
            ac1 = wire_xor(&ac1, &t);
            // c_1 = c + d_1
            let (ac, ad1_c1) = back_add(&mut m, u, &ac1, g_slot(g, G_ADD_C1), side);
            ad1 = wire_xor(&ad1, &ad1_c1);
            // d_1 = rotr(d ^ a_1, 16)
            let ad = wire_rotl(&ad1, 16);
            aa1 = wire_xor(&aa1, &ad);
            // a_1 = a + b + mx
            let (aa, ab_a1, amx) = back_add3_fused(&mut m, u, &aa1, g_slot(g, G_ADD3_A1), side);
            ab = wire_xor(&ab, &ab_a1);
            add_msg(&mut m, SIGMA[r][2 * g_in_round], &amx);

            adj[la] = aa;
            adj[lb] = ab;
            adj[lc] = ac;
            adj[ld] = ad;
        }
    }

    // The initial state: v[0..8] = h, v[8..12] = IV[0..4], and
    // v[12..16] = IV[4..8] ^ (t_lo, t_hi, f0, f1). A set constant bit reads the
    // constant wire, so its adjoint lands on Z_CONST.
    for wd in 0..8 {
        for i in 0..WORD_BITS {
            m[h_bit(wd, i)] += adj[wd][i];
        }
    }
    let mut const_adj = F128::ZERO;
    for i in 0..4 {
        for b in 0..WORD_BITS {
            if (BLAKE2S_IV[i] >> b) & 1 == 1 {
                const_adj += adj[8 + i][b];
            }
        }
    }
    for (i, base) in [COUNTER_LO_BASE, COUNTER_HI_BASE, FINAL_BASE, LAST_NODE_BASE]
        .into_iter()
        .enumerate()
    {
        for b in 0..WORD_BITS {
            // The block-length word's selector bits are not in the state.
            let selector = base == FINAL_BASE && (8..8 + SHIFT_SEL_BITS).contains(&b);
            if !selector {
                m[base + b] += adj[12 + i][b];
            }
        }
    }
    const_adj += back_shift(&mut m, u, placed_adj, side);

    // The constant row itself plus the B-side constant shared by every non-product row.
    m[Z_CONST_POS] += const_adj + u[Z_CONST_POS] + u_bconst;
    m
}

/// The two column marginals `(A_0ᵀ u, B_0ᵀ u)`, by one backward walk per matrix.
/// Neither matrix is materialized.
pub fn marginal_walk_pair(u: &[F128]) -> (Vec<F128>, Vec<F128>) {
    (
        marginal_walk_side(MatrixSide::A, u),
        marginal_walk_side(MatrixSide::B, u),
    )
}

/// The α-batched column marginal `(A_0 + α B_0)ᵀ u` used by lincheck.
pub fn marginal_walk(alpha: F128, u: &[F128]) -> Vec<F128> {
    let (mut a, b) = marginal_walk_pair(u);
    for (a, b) in a.iter_mut().zip(b) {
        *a += alpha * b;
    }
    a
}

/// The BLAKE2s R1CS as a [`crate::lincheck::LincheckCircuit`]: `fold_alpha_batched`
/// walks the circuit backwards ([`marginal_walk`]), so no matrix is materialized.
pub struct WalkLincheckCircuit;

impl crate::lincheck::LincheckCircuit for WalkLincheckCircuit {
    fn n_cols(&self) -> usize {
        K
    }
    fn const_pin_col(&self) -> usize {
        Z_CONST_POS
    }
    fn fold_alpha_batched(&self, alpha: F128, eq_inner: &[F128]) -> Vec<F128> {
        marginal_walk(alpha, eq_inner)
    }
}

// ---------------------------------------------------------------------------
// Witness generation: emits the R1CS row-witnesses directly from the BLAKE2s
// computation, as bit-packed u64 words. Row-witness semantics match the row
// assignment of doc/leanvm, Annex C, the same one the walks above encode.
// ---------------------------------------------------------------------------

// Record-relative positions, mirroring the `G_*` sub-block offsets.
const REC_MAJ_A1: usize = G_ADD3_A1;
const REC_RIP_A1: usize = G_ADD3_A1 + CARRY_BITS_PER_ADD;
const REC_C1: usize = G_ADD_C1;
const REC_MAJ_A2: usize = G_ADD3_A2;
const REC_RIP_A2: usize = G_ADD3_A2 + CARRY_BITS_PER_ADD;
const REC_C2: usize = G_ADD_C2;
/// One G's rows are composed in a `BitRecord<3>`, so its whole stride, and the
/// last sub-block offset within it, must fit 192 bits.
const _: () = assert!(G_STRIDE <= 3 * 64 && REC_C2 < 3 * 64);

/// Build the (z, a, b) blocks for ONE compression instance, into this
/// instance's `K / 64` words of each packed table. Buffers must be zero on
/// entry.
///
/// **No c buffer.** Since `C = I`, `c == z` byte-for-byte; callers use
/// `z_packed` directly as the c-side input to zerocheck.
fn build_block_witness_ab_packed_into(
    h: &[u32; 8],
    m: &[u32; 16],
    t: u64,
    f0: u32,
    f1: u32,
    xyw: &[u32; 24],
    z: &mut [u64],
    a: &mut [u64],
    b: &mut [u64],
) {
    const U64_PER_BLOCK: usize = K / 64;
    debug_assert_eq!(z.len(), U64_PER_BLOCK);
    debug_assert_eq!(a.len(), U64_PER_BLOCK);
    debug_assert_eq!(b.len(), U64_PER_BLOCK);

    or_bit_at(z, Z_CONST_POS);
    or_bit_at(a, Z_CONST_POS);
    or_bit_at(b, Z_CONST_POS);

    for w in 0..8 {
        write_lin_word_ab_packed(h_bit(w, 0), h[w], z, a, b);
    }
    for i in 0..16 {
        write_lin_word_ab_packed(m_bit(i, 0), m[i], z, a, b);
    }
    write_lin_word_ab_packed(COUNTER_LO_BASE, t as u32, z, a, b);
    write_lin_word_ab_packed(COUNTER_HI_BASE, (t >> 32) as u32, z, a, b);
    write_lin_word_ab_packed(FINAL_BASE, f0, z, a, b);
    write_lin_word_ab_packed(LAST_NODE_BASE, f1, z, a, b);
    for (j, &word) in xyw.iter().enumerate() {
        write_lin_word_ab_packed(X_BASE + WORD_BITS * j, word, z, a, b);
    }
    // The shift's rows: a = the stage's bit of s on every row, b = byte i XOR byte i + step, z = their product.
    let mut cur = shift_bytes(xyw).to_vec();
    let shift = shift_of(f0);
    for (stage, &(bit, step, out)) in SHIFT_STAGES.iter().enumerate() {
        let base = shift_stage_base(stage);
        let on = (shift >> bit) & 1 == 1;
        for i in 0..out {
            let diff = cur[i] ^ cur[i + step];
            let pos = base + 8 * i;
            let (word, sh) = (pos >> 6, pos & 63);
            b[word] |= (diff as u64) << sh;
            if on {
                a[word] |= 0xFF << sh;
                z[word] |= (diff as u64) << sh;
                cur[i] = cur[i + step];
            }
        }
        cur.truncate(out);
    }
    let plain = m;
    let m = &effective_message(m, f0, xyw);
    debug_assert!((0..64).all(|p| ((m[p / 4] ^ plain[p / 4]) >> (8 * (p % 4))) as u8 == cur[p]));

    let mut v = initial_state(h, t, hashed_len(f0), f1);
    for r in 0..N_ROUNDS {
        for g_in_round in 0..N_G_PER_ROUND {
            let g = r * N_G_PER_ROUND + g_in_round;
            let [la, lb, lc, ld] = G_LANES[g_in_round];
            let mx = m[SIGMA[r][2 * g_in_round]];
            let my = m[SIGMA[r][2 * g_in_round + 1]];
            let (a_val, b_val, c_val, d_val) = (v[la], v[lb], v[lc], v[ld]);

            // `G_STRIDE = 184` fits a 192-bit record.
            let mut rz = BitRecord::<3>::new();
            let mut ra = BitRecord::<3>::new();
            let mut rb = BitRecord::<3>::new();

            macro_rules! add_into {
                ($pos:ident, $x:expr, $y:expr) => {{
                    let (sum, left, right, carry) = add_carry_parts($x, $y);
                    rz.push::<$pos>(carry);
                    ra.push::<$pos>(left);
                    rb.push::<$pos>(right);
                    sum
                }};
            }
            macro_rules! add3_into {
                ($maj:ident, $rip:ident, $x:expr, $y:expr, $z:expr) => {{
                    let (sum, maj, rip) = add3_fused_parts($x, $y, $z);
                    rz.push::<$maj>(maj.2);
                    ra.push::<$maj>(maj.0);
                    rb.push::<$maj>(maj.1);
                    rz.push::<$rip>(rip.2);
                    ra.push::<$rip>(rip.0);
                    rb.push::<$rip>(rip.1);
                    sum
                }};
            }

            let a_1 = add3_into!(REC_MAJ_A1, REC_RIP_A1, a_val, b_val, mx);
            let d_1 = (d_val ^ a_1).rotate_right(16);
            let c_1 = add_into!(REC_C1, c_val, d_1);
            let b_1 = (b_val ^ c_1).rotate_right(12);
            let a_2 = add3_into!(REC_MAJ_A2, REC_RIP_A2, a_1, b_1, my);
            let d_2 = (d_1 ^ a_2).rotate_right(8);
            let c_2 = add_into!(REC_C2, c_1, d_2);
            let b_2 = (b_1 ^ c_2).rotate_right(7);

            let g_base = GS_BASE + G_STRIDE * g;
            rz.flush(z, g_base);
            ra.flush(a, g_base);
            rb.flush(b, g_base);

            v[la] = a_2;
            v[lb] = b_2;
            v[lc] = c_2;
            v[ld] = d_2;
        }
    }

    for w in 0..8 {
        write_lin_word_ab_packed(out_bit(w, 0), v[w] ^ v[w + 8], z, a, b);
    }
}

/// Produce `(z, a, b, z_lincheck)` for `blocks.len()` compressions padded to
/// `2^n_blocks_log` slots. Mirror of `blake2s`'s generator; see it for the
/// buffer shapes and the lincheck stripe indexing.
pub fn generate_witness_with_ab_packed_and_lincheck(
    blocks: &[Compression],
    n_blocks_log: usize,
) -> (Vec<u64>, Vec<u64>, Vec<u64>, Vec<u8>) {
    drive_witness_packed_and_lincheck(
        blocks,
        None,
        n_blocks_log,
        K_LOG,
        |&(ref h, ref m, t, f0, f1, ref xyw), z, a, b| {
            build_block_witness_ab_packed_into(h, m, t, f0, f1, xyw, z, a, b)
        },
    )
}

/// [`generate_witness_with_ab_packed_and_lincheck`] without the lincheck stripe, which
/// [`Blake2sSetup::prove_reduction_owned`] builds from `z` when the lincheck's turn comes.
pub fn generate_witness_with_ab_packed(blocks: &[Compression], n_blocks_log: usize) -> (Vec<u64>, Vec<u64>, Vec<u64>) {
    let (z, a, b, _) = crate::witness::drive_witness_packed(
        blocks,
        None,
        n_blocks_log,
        K_LOG,
        crate::witness::Tables::Zab,
        |&(ref h, ref m, t, f0, f1, ref xyw), z, a, b| build_block_witness_ab_packed_into(h, m, t, f0, f1, xyw, z, a, b),
    );
    (z, a, b)
}

/// The packed `z` alone, as [`generate_witness_with_ab_packed_and_lincheck`] builds it: what a commitment to the
/// witness reads.
pub fn generate_witness_packed(blocks: &[Compression], n_blocks_log: usize) -> Vec<u64> {
    crate::witness::drive_witness_packed(
        blocks,
        None,
        n_blocks_log,
        K_LOG,
        crate::witness::Tables::Z,
        |&(ref h, ref m, t, f0, f1, ref xyw), z, a, b| build_block_witness_ab_packed_into(h, m, t, f0, f1, xyw, z, a, b),
    )
    .0
}

/// `log_2` of the blocks of a run of [`StreamedWitness`]: 8 MiB of each table, few runs for the pool to take turns
/// between and a peak under the commitment's.
const RUN_LOG: usize = 12;

/// An instance's packed words in one table, edited before anything reads them: see [`StreamedWitness::new`].
pub type Edit<'a> = &'a (dyn Fn(usize, &mut [u64]) + Sync);

/// The packed witness of `blocks`, `2^n_blocks_log` instances, the ones past the blocks zero, built where it is read,
/// a run of [`RUN_LOG`] blocks at a time: the whole witness, `z`, `A·z` and `B·z` (three times the committed
/// `q_flock`), is never held. A run is the same function of the same blocks as [`generate_witness_with_ab_packed`]'s
/// words there, so whatever reads it reads the same bits.
pub struct StreamedWitness<'a> {
    blocks: &'a [Compression],
    n_blocks_log: usize,
    edit: Option<Edit<'a>>,
}

impl<'a> StreamedWitness<'a> {
    /// `edit(instance, words)`, a research build's, edits each block's words in each table it builds.
    pub fn new(blocks: &'a [Compression], n_blocks_log: usize, edit: Option<Edit<'a>>) -> Self {
        assert!(blocks.len() <= 1 << n_blocks_log, "the instances hold the blocks");
        Self {
            blocks,
            n_blocks_log,
            edit,
        }
    }

    /// `log_2` of the blocks of a run.
    pub fn run_log(&self) -> usize {
        RUN_LOG.min(self.n_blocks_log)
    }

    /// The `2^log` instances from `first`: `z` into `z` and, with `ab`, `A·z` and `B·z` into it, `K / 64` words an
    /// instance.
    pub fn fill(&self, first: usize, log: usize, z: &mut [u64], ab: Option<(&mut [u64], &mut [u64])>) {
        let blocks = &self.blocks[first.min(self.blocks.len())..(first + (1 << log)).min(self.blocks.len())];
        let mut ab = ab;
        crate::witness::drive_witness_packed_into(
            blocks,
            log,
            K_LOG,
            z,
            ab.as_mut().map(|(a, b)| (&mut **a, &mut **b)),
            |&(ref h, ref m, t, f0, f1, ref xyw), z, a, b| build_block_witness_ab_packed_into(h, m, t, f0, f1, xyw, z, a, b),
        );
        if let Some(edit) = self.edit {
            let words = K / 64;
            for i in 0..blocks.len() {
                edit(first + i, &mut z[i * words..][..words]);
                if let Some((a, b)) = ab.as_mut() {
                    edit(first + i, &mut a[i * words..][..words]);
                    edit(first + i, &mut b[i * words..][..words]);
                }
            }
        }
    }

    /// The last instance's `(z, A·z, B·z)`.
    fn last(&self) -> [Vec<u64>; 3] {
        let mut t: [Vec<u64>; 3] = std::array::from_fn(|_| vec![0u64; K / 64]);
        let [z, a, b] = &mut t;
        self.fill((1 << self.n_blocks_log) - 1, 0, z, Some((a, b)));
        t
    }

    /// [`repeated_tail`] of the witness, its instances read backwards a run at a time from the last, as far as they
    /// equal it.
    fn repeated_tail(&self) -> usize {
        let (words, n) = (K / 64, 1usize << self.n_blocks_log);
        let [last, _, _] = self.last();
        // The instances past the blocks are zero, and the last is one of them, or a block.
        let mut first = if self.blocks.len() < n { self.blocks.len() } else { n - 1 };
        let mut z = Vec::new();
        'runs: while first > 0 {
            // Instance `first - 1` and the ones before it in its run, or that one instance on its own first: the
            // run of equal instances most often ends right there.
            let log = if z.is_empty() { 0 } else { self.run_log() };
            let start = (first - 1) >> log << log;
            z.resize(words << log, 0);
            self.fill(start, log, &mut z, None);
            for i in (start..first).rev() {
                if z[(i - start) * words..][..words] != *last {
                    break 'runs;
                }
                first = i;
            }
        }
        if first + 1 < n { first } else { usize::MAX }
    }

    /// `sum_i eq[i] z_i` over the instances, `z_i` the instance's `K` bits: the lincheck's fold of `z`, from each
    /// run's stripe, its runs past the blocks being zero. `held` is a run's `z` built already, with its index: that run
    /// is folded first, and its buffer then takes the others'.
    fn fold_z(&self, eq: &[F128], held: Option<(usize, Vec<u64>)>) -> Vec<F128> {
        let (n_log, run_log) = (self.n_blocks_log, self.run_log());
        let words = (K / 64) << run_log;
        let (first, mut z) = held.map_or((None, Vec::new()), |(i, z)| (Some(i), z));
        if run_log == n_log || run_log < 3 {
            // One run, the witness's stripe, as the held witness's lincheck folds it.
            if first != Some(0) {
                z.resize(words, 0);
                self.fill(0, n_log, &mut z, None);
            }
            let stripe = crate::witness::lincheck_stripe(&z, n_log, K_LOG);
            return crate::lincheck::partial_fold_packed_z_best(&stripe, K_LOG + n_log.max(3), K_LOG, USEFUL_BITS, eq);
        }
        let runs = self.blocks.len().div_ceil(1 << run_log);
        let first = first.filter(|&i| i < runs);
        let mut sum = vec![F128::ZERO; K];
        for i in first.into_iter().chain((0..runs).filter(|&i| Some(i) != first)) {
            let start = i << run_log;
            if Some(i) != first {
                z.resize(words, 0);
                self.fill(start, run_log, &mut z, None);
            }
            let stripe = crate::witness::lincheck_stripe(&z, run_log, K_LOG);
            let run = crate::lincheck::partial_fold_packed_z_best(
                &stripe,
                K_LOG + run_log,
                K_LOG,
                USEFUL_BITS,
                &eq[start..start + (1 << run_log)],
            );
            sum.iter_mut().zip(run).for_each(|(s, r)| *s += r);
        }
        sum
    }
}

/// [`StreamedWitness`]'s runs as the zerocheck reads them, built into buffers kept from one run to the next.
struct WitnessRuns<'w, 'a> {
    witness: &'w StreamedWitness<'a>,
    tables: [Vec<u64>; 3],
    /// The run `tables` hold: a read of it again does not build it again, so a witness of one run is built once for
    /// every pass.
    held: Option<usize>,
}

impl crate::zerocheck::BitRuns for WitnessRuns<'_, '_> {
    fn run_log(&self) -> usize {
        self.witness.run_log()
    }

    fn read(&mut self, i: usize, read: &mut dyn FnMut(crate::zerocheck::multilinear::PackedWitness<'_>)) {
        let log = self.run_log();
        let [z, a, b] = &mut self.tables;
        if self.held != Some(i) {
            for t in [&mut *z, &mut *a, &mut *b] {
                t.resize((K / 64) << log, 0);
            }
            self.witness.fill(i << log, log, z, Some((a, b)));
            self.held = Some(i);
        }
        read(crate::zerocheck::multilinear::PackedWitness {
            a: packed_bytes(a),
            b: packed_bytes(b),
            c: packed_bytes(z),
        });
    }
}

// ---------------------------------------------------------------------------
// Convenience API: Blake2sSetup
// ---------------------------------------------------------------------------

/// Bundles the monolithic BLAKE2s compression R1CS for the smallest supported
/// power-of-two shape that can hold `n_blocks` compressions.
#[derive(Clone, Debug)]
pub struct Blake2sSetup {
    n_blocks_log: usize,
}

impl Blake2sSetup {
    /// Build a setup for `n_blocks` BLAKE2s compressions.
    pub fn new(n_blocks: usize) -> Self {
        Self {
            n_blocks_log: min_n_blocks_log(n_blocks),
        }
    }

    pub fn m(&self) -> usize {
        K_LOG + self.n_blocks_log
    }
    pub fn n_blocks_log(&self) -> usize {
        self.n_blocks_log
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

// The zerocheck, lincheck, and ring-switch scalars use the shared transcript;
// the caller carries the WHIR opening.

/// The one claim on the committed witness `q_flock` left by the Flock BLAKE2s
/// zerocheck + lincheck reduction, for the PCS to discharge: the `2^k_skip`
/// bit-slice values of `z` at `suffix_point`, transmitted and pinned inside the
/// reduction by lincheck's terminal identity (which batches A, B, the
/// constant-wire pin and C), so the PCS only has to bind them to the
/// commitment.
///
/// This is the clean seam between Flock's reduction and the PCS.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SliceClaim {
    pub suffix_point: Vec<F128>,
    pub s_hat_v: Vec<F128>,
}

/// The variable count (`log2` length) of the committed `q_flock` column for
/// `n_blocks` executed compressions: `K_LOG + min_n_blocks_log − LOG_PACKING`.
/// Always at least one instance: `n_blocks = 0` still commits one padding
/// instance, keeping the proof shape uniform.
pub fn qflock_kappa(n_blocks: usize) -> usize {
    K_LOG + min_n_blocks_log(n_blocks.max(1)) - LOG_PACKING
}

/// Package the prover's reduction claim as a [`RingSwitchOpen`], so the PCS discharges flock's validity in the same
/// opening as the embedder's own point claims. `offset` is `q_flock`'s place in the committed stack. The point is the
/// WHOLE multilinear tail of the quirky point (`q_flock` has `2^qflock_vars` words, and the packing prefix is exactly
/// the skipped coordinates). The 64 slices were sent by the lincheck, which checked them against its terminal claim;
/// the opening binds them to the commitment.
pub fn ring_switch_open(n_blocks: usize, offset: usize, reduced: &SliceClaim) -> RingSwitchOpen {
    let qflock_vars = qflock_kappa(n_blocks);
    assert_eq!(
        reduced.suffix_point.len(),
        qflock_vars,
        "ring-switch suffix must span the q_flock cube"
    );
    assert_eq!(reduced.s_hat_v.len(), PACKING_WIDTH);
    RingSwitchOpen {
        offset,
        points: vec![reduced.suffix_point.clone()],
        scale: F128::ONE,
        term: false,
    }
}

/// The lincheck input point carried over from the zerocheck claim: the
/// univariate-skip coordinate, then the multilinear challenges split at
/// `inner_rest_len` into the inner-rest and outer halves.
fn x_ab_of(zc: &crate::zerocheck::ZerocheckClaim, inner_rest_len: usize) -> crate::lincheck::QuirkyPoint {
    crate::lincheck::QuirkyPoint {
        z_skip: zc.z,
        x_inner_rest: zc.mlv_challenges[..inner_rest_len].to_vec(),
        x_outer: zc.mlv_challenges[inner_rest_len..].to_vec(),
    }
}

/// The claim the reduction leaves for the PCS: lincheck's output point, whose
/// 64 slice values are `lc.s_hat_v`.
fn reduction_claim(lc: &crate::lincheck::LincheckClaim, x_outer: &[F128]) -> SliceClaim {
    let mut suffix_point = lc.r_inner_rest.clone();
    suffix_point.extend_from_slice(x_outer);
    SliceClaim {
        suffix_point,
        s_hat_v: lc.s_hat_v.clone(),
    }
}

/// What the zerocheck stage hands the lincheck stage: the zerocheck claim and
/// the quirky point lincheck runs at. Opaque; the two stages of
/// [`Blake2sSetup::prove_reduction_precomputed`] are split only so a caller can
/// time or profile them apart.
#[derive(Clone, Debug)]
pub struct ZerocheckStage {
    x_ab: crate::lincheck::QuirkyPoint,
}

impl Blake2sSetup {
    /// **Flock reduction (prover).** Run the BLAKE2s zerocheck and lincheck on
    /// the shared transcript, reducing R1CS validity of the blocks to ONE
    /// evaluation claim on the committed packed witness `q_flock`. (The
    /// statement is already transcript-bound: the embedding protocol seeds
    /// with the R1CS digest and announces the count.)
    ///
    /// The embedder has already generated the packed `z`, `A·z`, `B·z`, and
    /// lincheck-stripe buffers (`generate_witness_with_ab_packed_and_lincheck`)
    /// before committing the flattened witness. It is [`Self::prove_zerocheck`]
    /// then [`Self::prove_lincheck`], and returns the [`SliceClaim`] on
    /// `q_flock`, with its ring-switch weights.
    ///
    /// Does NOT open the PCS; the caller discharges the returned claim in the
    /// one stacked opening (`leanvm_core`'s `pcs::open`).
    pub fn prove_reduction_precomputed(
        &self,
        z_packed: &[u64],
        a_packed_words: &[u64],
        b_packed_words: &[u64],
        z_packed_lincheck: &[u8],
        ps: &mut primitives::transcript::ProverState,
    ) -> SliceClaim {
        let stage = self.prove_zerocheck(z_packed, a_packed_words, b_packed_words, ps);
        self.prove_lincheck(stage, z_packed_lincheck, ps)
    }

    /// [`Self::prove_reduction_precomputed`] on a witness it owns, the same transcript and claim, holding less at
    /// its peak: `A·z` and `B·z` are freed once the zerocheck has read the packed bits for the last time (its tables
    /// are stored then, and their rounds follow), and the lincheck stripe is built from `z` only after the
    /// zerocheck, `z` freed with it.
    pub fn prove_reduction_owned(
        &self,
        z_packed: Vec<u64>,
        a_packed_words: Vec<u64>,
        b_packed_words: Vec<u64>,
        ps: &mut primitives::transcript::ProverState,
    ) -> SliceClaim {
        let span = tracing::info_span!("Zerocheck").entered();
        let packed_len = 1usize << (self.m() - 6);
        assert_eq!(z_packed.len(), packed_len, "wrong packed witness length");
        assert_eq!(a_packed_words.len(), packed_len, "wrong packed A·z length");
        assert_eq!(b_packed_words.len(), packed_len, "wrong packed B·z length");
        let padding = crate::zerocheck::PaddingSpec::blocks(K_LOG, USEFUL_BITS).with_live_blocks(repeated_tail(&z_packed));
        let bits = crate::zerocheck::prove_bit_rounds(
            packed_bytes(&a_packed_words),
            packed_bytes(&b_packed_words),
            packed_bytes(&z_packed), // C = I, so c == z
            self.m(),
            &padding,
            ps,
        );
        drop((a_packed_words, b_packed_words));
        let zc_claim = crate::zerocheck::prove_table_rounds(bits, ps);
        let stage = ZerocheckStage {
            x_ab: x_ab_of(&zc_claim, K_LOG - K_SKIP),
        };
        drop(span);
        let stripe = tracing::info_span!("Lincheck stripe")
            .in_scope(|| crate::witness::lincheck_stripe(&z_packed, self.n_blocks_log, K_LOG));
        drop(z_packed);
        self.prove_lincheck(stage, &stripe, ps)
    }

    /// [`Self::prove_reduction_owned`] on a witness built where it is read ([`StreamedWitness`]): the same
    /// transcript and claim, the witness never held. Every pass of the zerocheck over the packed bits, and the
    /// lincheck's fold of `z`, builds its runs again from the blocks.
    pub fn prove_reduction_streamed(
        &self,
        witness: &StreamedWitness<'_>,
        ps: &mut primitives::transcript::ProverState,
    ) -> SliceClaim {
        assert_eq!(witness.n_blocks_log, self.n_blocks_log, "the witness's instances");
        let span = tracing::info_span!("Zerocheck").entered();
        let padding = crate::zerocheck::PaddingSpec::blocks(K_LOG, USEFUL_BITS).with_live_blocks(witness.repeated_tail());
        let [z, a, b] = witness.last();
        let last = crate::zerocheck::multilinear::PackedWitness {
            a: packed_bytes(&a),
            b: packed_bytes(&b),
            c: packed_bytes(&z),
        };
        let mut runs = WitnessRuns {
            witness,
            tables: Default::default(),
            held: None,
        };
        let bits = crate::zerocheck::prove_bit_rounds_in_runs(&mut runs, last, self.m(), &padding, ps);
        // The run read last keeps its `z` for the lincheck's fold, which would build it again.
        let [z_run, a_run, b_run] = runs.tables;
        drop((a_run, b_run));
        let mut held = runs.held.map(|i| (i, z_run));
        let zc_claim = crate::zerocheck::prove_table_rounds(bits, ps);
        let stage = ZerocheckStage {
            x_ab: x_ab_of(&zc_claim, K_LOG - K_SKIP),
        };
        drop(span);
        let _span = tracing::info_span!("Lincheck").entered();
        let lc_claim = crate::lincheck::prove_padded_folding_z(
            self.m(),
            K_LOG,
            K_SKIP,
            USEFUL_BITS,
            &WalkLincheckCircuit,
            &stage.x_ab,
            &mut |eq| witness.fold_z(eq, held.take()),
            ps,
        );
        reduction_claim(&lc_claim, &stage.x_ab.x_outer)
    }

    /// **Flock reduction, first stage (prover): the zerocheck.** Reduces
    /// `a·b ⊕ c = 0` over the cube to evaluation claims on `(â, b̂, ĉ)`, all
    /// three at one point.
    pub fn prove_zerocheck(
        &self,
        z_packed: &[u64],
        a_packed_words: &[u64],
        b_packed_words: &[u64],
        ps: &mut primitives::transcript::ProverState,
    ) -> ZerocheckStage {
        let _span = tracing::info_span!("Zerocheck").entered();

        // The fused generator packs 64 Boolean coordinates per word.
        let packed_len = 1usize << (self.m() - 6);
        assert_eq!(z_packed.len(), packed_len, "wrong packed witness length");
        assert_eq!(a_packed_words.len(), packed_len, "wrong packed A·z length");
        assert_eq!(b_packed_words.len(), packed_len, "wrong packed B·z length");

        // No bind_statement here: the embedding protocol (leanVM) seeds its
        // transcript with the R1CS digest and binds the instance
        // count and commitment root before any challenge, so the statement is
        // already fully transcript-bound.

        let padding = crate::zerocheck::PaddingSpec::blocks(K_LOG, USEFUL_BITS).with_live_blocks(repeated_tail(z_packed));
        let zc_claim = crate::zerocheck::prove_packed_padded(
            packed_bytes(a_packed_words),
            packed_bytes(b_packed_words),
            packed_bytes(z_packed), // C = I, so c == z
            self.m(),
            &padding,
            ps,
        );

        ZerocheckStage {
            x_ab: x_ab_of(&zc_claim, K_LOG - K_SKIP),
        }
    }

    /// **Flock reduction, second stage (prover): the lincheck.** Reduces the
    /// zerocheck's `(â, b̂, ĉ)` claims to the `2^k_skip` bit slices of `z` at
    /// one point, against the per-block matrices.
    pub fn prove_lincheck(
        &self,
        stage: ZerocheckStage,
        z_packed_lincheck: &[u8],
        ps: &mut primitives::transcript::ProverState,
    ) -> SliceClaim {
        let _span = tracing::info_span!("Lincheck").entered();
        assert_eq!(
            z_packed_lincheck.len(),
            K << self.n_blocks_log.saturating_sub(3),
            "wrong lincheck stripe length"
        );

        let ZerocheckStage { x_ab } = stage;
        let lc_claim = crate::lincheck::prove_padded_capture_s_hat_v(
            z_packed_lincheck,
            self.m(),
            K_LOG,
            K_SKIP,
            USEFUL_BITS,
            &WalkLincheckCircuit,
            &x_ab,
            ps,
        );

        reduction_claim(&lc_claim, &x_ab.x_outer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compat::test_rng::Rng;

    /// Does `z` satisfy the block-diagonal R1CS, `(A_0 z) ⊙ (B_0 z) = z` per block?
    ///
    /// Checked through [`row_values_walk`], which returns exactly the two row values
    /// `(⟨A_0(k,·), z⟩, ⟨B_0(k,·), z⟩)` that the relation compares, so no matrix is
    /// needed. `z` is the whole batch, `2^n_blocks_log` blocks of `K` bits.
    fn satisfies(z: &[bool], n_blocks_log: usize) -> bool {
        assert_eq!(z.len(), K << n_blocks_log, "z must be one K-bit block per instance");
        let bit = |b: bool| if b { F128::ONE } else { F128::ZERO };
        (0..1usize << n_blocks_log).all(|t| {
            let block: Vec<F128> = z[t * K..(t + 1) * K].iter().map(|&b| bit(b)).collect();
            let (a, b) = row_values_walk(&block);
            (0..K).all(|k| a[k] * b[k] == block[k])
        })
    }

    /// Unpack the first `n_bits` logical bits of a packed witness.
    fn unpack_bits(z: &[u64], n_bits: usize) -> Vec<bool> {
        (0..n_bits).map(|i| (z[i / 64] >> (i % 64)) & 1 == 1).collect()
    }

    fn generate_witness(blocks: &[Compression], n_blocks_log: usize) -> Vec<bool> {
        let z = generate_witness_with_ab_packed_and_lincheck(blocks, n_blocks_log).0;
        unpack_bits(&z, (1usize << n_blocks_log) * K)
    }

    /// Every slot a layout region claims is the output of one non-degenerate
    /// row, and every slot outside is padding. Guards the sub-block tiling:
    /// an overlap would leave a product unconstrained, and the overwritten row
    /// stays non-empty, so only the whole tiling catches it.
    #[test]
    fn constrained_rows_tile_the_layout() {
        let mut rng = Rng::new(0x7113D);
        let w: Vec<F128> = (0..K).map(|_| F128::new(rng.next_u64(), rng.next_u64())).collect();
        let (va, vb) = row_values_walk(&w);
        let mut expected = vec![false; K];
        let mut claim = |base: usize, len: usize| {
            for s in base..base + len {
                assert!(!expected[s], "slot {s} is claimed by two layout regions");
                expected[s] = true;
            }
        };
        claim(CV_BASE, 8 * WORD_BITS);
        claim(OUT_BASE, 8 * WORD_BITS);
        claim(Z_CONST_POS, 1);
        claim(MSG_BASE, 16 * WORD_BITS);
        claim(COUNTER_LO_BASE, 4 * WORD_BITS);
        claim(GS_BASE, N_G * G_STRIDE);
        claim(X_BASE, 3 * SLOT_BITS);
        claim(SHIFT_BASE, SHIFT_ROWS);
        assert_eq!(expected.iter().filter(|&&e| e).count(), USEFUL_BITS - (MSG_BASE - Z_CONST_POS - 1));
        for s in 0..K {
            // A row is empty exactly when it sums nothing; at a random `w` a
            // non-empty row is nonzero but for a `2^-192` accident.
            let constrained = va[s] != F128::ZERO || vb[s] != F128::ZERO;
            assert_eq!(
                constrained, expected[s],
                "slot {s} constrained={constrained}, want {}",
                expected[s]
            );
        }
    }

    #[test]
    fn witness_encodes_correct_output() {
        let mut rng = Rng::new(0xB25C0DE);
        let h: [u32; 8] = std::array::from_fn(|_| rng.next_u32());
        let m: [u32; 16] = std::array::from_fn(|_| rng.next_u32());
        let xyw: [u32; 24] = std::array::from_fn(|_| rng.next_u32());
        let blocks = vec![(h, m, 0x1234_5678_9ABC_DEF0u64, u32::MAX, 0u32, xyw)];
        let z = generate_witness(&blocks, 3);
        let expected = compress(&blocks[0]);
        for w in 0..8 {
            let got = (0..WORD_BITS).fold(0u32, |acc, b| acc | ((z[out_bit(w, b)] as u32) << b));
            assert_eq!(got, expected[w], "out[{w}] mismatch");
        }
    }

    /// At every batch size, eight instances or fewer included, the witness
    /// satisfies the R1CS and its lincheck stripes are its transpose.
    #[test]
    fn honest_witness_satisfies_r1cs() {
        let mut rng = Rng::new(0xB25A7157);
        for n_blocks in [1usize, 2, 3, 5, 8, 9] {
            let blocks: Vec<Compression> = (0..n_blocks)
                .map(|i| {
                    (
                        std::array::from_fn(|_| rng.next_u32()),
                        std::array::from_fn(|_| rng.next_u32()),
                        64 * (i as u64 + 1),
                        if i % 2 == 0 { u32::MAX } else { 0 },
                        0,
                        std::array::from_fn(|_| rng.next_u32()),
                    )
                })
                .collect();
            let n_blocks_log = min_n_blocks_log(n_blocks);
            let (z_packed, a_packed, b_packed, z_lincheck) =
                generate_witness_with_ab_packed_and_lincheck(&blocks, n_blocks_log);
            // The stripe built afterwards from z, and the witness built without one, are the same tables.
            assert_eq!(
                crate::witness::lincheck_stripe(&z_packed, n_blocks_log, K_LOG),
                z_lincheck,
                "{n_blocks} compressions: the stripe from z"
            );
            assert_eq!(
                generate_witness_with_ab_packed(&blocks, n_blocks_log),
                (z_packed.clone(), a_packed, b_packed),
                "{n_blocks} compressions: the witness without its stripe"
            );
            assert_eq!(generate_witness_packed(&blocks, n_blocks_log), z_packed, "{n_blocks} compressions: z alone");
            let z = unpack_bits(&z_packed, K << n_blocks_log);
            assert!(
                satisfies(&z, n_blocks_log),
                "witness for {n_blocks} compressions fails R1CS"
            );
            let m = K_LOG + n_blocks_log;
            assert_eq!(
                z_lincheck,
                crate::lincheck::pack_z_lincheck(&z, m, K_LOG),
                "{n_blocks} compressions"
            );
        }
    }

    /// The words of a block-length word that selects shift `s` with length `len`.
    fn len_word(len: u32, s: usize) -> u32 {
        len | ((s ^ SHIFT_DEFAULT) as u32) << 8
    }

    /// Every shift: the block hashed is the message XOR the 64 bytes of `W ‖ X ‖ Y` from byte `s`, computed here
    /// byte by byte without [`effective_message`]; the length hashed is the word without its selector; the witness
    /// satisfies the R1CS and its `out` slots hold that compression.
    #[test]
    fn every_shift_places_its_bytes() {
        let mut rng = Rng::new(0x5417F7);
        for s in 0..1usize << SHIFT_SEL_BITS {
            let h: [u32; 8] = std::array::from_fn(|_| rng.next_u32());
            let m: [u32; 16] = std::array::from_fn(|_| rng.next_u32());
            let xyw: [u32; 24] = std::array::from_fn(|_| rng.next_u32());
            let f0 = len_word(64, s);
            assert_eq!((shift_of(f0), hashed_len(f0)), (s, 64));
            let le = |ws: &[u32]| ws.iter().flat_map(|w| w.to_le_bytes()).collect::<Vec<u8>>();
            let src = [le(&xyw[16..24]), le(&xyw[0..8]), le(&xyw[8..16])].concat();
            let plain = le(&m);
            let block: Vec<u8> = (0..64).map(|p| plain[p] ^ src[p + s]).collect();
            let words: [u32; 16] =
                std::array::from_fn(|i| u32::from_le_bytes(block[4 * i..4 * i + 4].try_into().expect("4 bytes")));
            let expected = blake2s_compress(&h, &words, 7, 64, 3);
            let c: Compression = (h, m, 7, f0, 3, xyw);
            assert_eq!(compress(&c), expected, "shift {s}");
            let z = generate_witness(&[c], 0);
            assert!(satisfies(&z, 0), "shift {s}: the witness fails the R1CS");
            for w in 0..8 {
                let got = (0..WORD_BITS).fold(0u32, |acc, b| acc | ((z[out_bit(w, b)] as u32) << b));
                assert_eq!(got, expected[w], "shift {s}: out[{w}]");
            }
        }
        // A zero selector is the placement a block length under 256 always had.
        assert_eq!(shift_of(64), SHIFT_DEFAULT);
    }

    /// The shift's rows have one solution: from the free inputs alone, each stage's slots are the products of
    /// wires already fixed, so recomputing them stage by stage from a witness with those slots cleared gives the
    /// witness back; and a witness with any one shift slot flipped, or with its selector changed and nothing
    /// else, fails the R1CS.
    #[test]
    fn shift_rows_are_determined() {
        let mut rng = Rng::new(0xD37E2);
        let bit = |b: bool| if b { F128::ONE } else { F128::ZERO };
        for s in [0usize, 5, 7, 10, 15] {
            let c: Compression = (
                std::array::from_fn(|_| rng.next_u32()),
                std::array::from_fn(|_| rng.next_u32()),
                0,
                len_word(64, s),
                11,
                std::array::from_fn(|_| rng.next_u32()),
            );
            let z = generate_witness(&[c], 0);
            let mut partial: Vec<F128> = z.iter().map(|&b| bit(b)).collect();
            for slot in &mut partial[SHIFT_BASE..SHIFT_BASE + SHIFT_ROWS] {
                *slot = F128::ZERO;
            }
            for stage in 0..SHIFT_STAGES.len() {
                let (a, b) = row_values_walk(&partial);
                let (base, rows) = (shift_stage_base(stage), 8 * SHIFT_STAGES[stage].2);
                for k in base..base + rows {
                    partial[k] = a[k] * b[k];
                }
            }
            let rebuilt: Vec<bool> = partial.iter().map(|&v| v == F128::ONE).collect();
            assert!(partial.iter().all(|&v| v == F128::ONE || v == F128::ZERO));
            assert_eq!(rebuilt, z, "shift {s}: the stages' slots are not a function of the inputs");

            for _ in 0..64 {
                let mut bad = z.clone();
                let k = SHIFT_BASE + (rng.next_u32() as usize) % SHIFT_ROWS;
                bad[k] = !bad[k];
                assert!(!satisfies(&bad, 0), "shift {s}: slot {k} flipped and still accepted");
            }
            for b in 0..SHIFT_SEL_BITS {
                let mut bad = z.clone();
                bad[SHIFT_SEL_BASE + b] = !bad[SHIFT_SEL_BASE + b];
                assert!(!satisfies(&bad, 0), "shift {s}: selector bit {b} flipped and still accepted");
            }
        }
    }

    /// The backward walk is the forward walk's transpose on both matrices: `⟨u, D w⟩ = ⟨Dᵀ u, w⟩` at random `u`, `w`.
    #[test]
    fn marginal_walk_is_the_transpose() {
        let mut rng = Rng::new(0x7A2A5);
        for _ in 0..4 {
            let u: Vec<F128> = (0..K).map(|_| F128::new(rng.next_u64(), rng.next_u64())).collect();
            let w: Vec<F128> = (0..K).map(|_| F128::new(rng.next_u64(), rng.next_u64())).collect();
            let (va, vb) = bilinear_walk_pair(&u, &w);
            let (ma, mb) = marginal_walk_pair(&u);
            let dot = |m: &[F128]| m.iter().zip(&w).fold(F128::ZERO, |acc, (&x, &y)| acc + x * y);
            assert_eq!(dot(&ma), va, "A");
            assert_eq!(dot(&mb), vb, "B");
        }
    }

    /// An instance whose constant wire is zero is zero, so a padding slot, whose constant wire the verifier's claim
    /// fixes at zero, holds nothing a prover chose. `C = I`: a row's wire is the product of its two sums, so it is
    /// zero once either sum reads zero wires alone. From the constant wire the rule reaches every wire: the free
    /// inputs (`B` is the constant wire), then each carry and shifted byte from the ones before it, then the result.
    /// A sum is read at random weights on the wires not yet known zero, so it vanishes only if it reads none of
    /// them, but for a chance of `2^-128` a sum.
    #[test]
    fn an_instance_whose_constant_wire_is_zero_is_zero() {
        // The wires the rule leaves free, and its passes, from the constant wire at zero or from nothing.
        let free = |constant_is_zero: bool| {
            let mut rng = Rng::new(0x2E80);
            let mut zero = vec![false; K];
            zero[Z_CONST_POS] = constant_is_zero;
            for pass in 0.. {
                let w: Vec<F128> = zero
                    .iter()
                    .map(|&z| if z { F128::ZERO } else { F128::new(rng.next_u64() | 1, rng.next_u64()) })
                    .collect();
                let (a, b) = row_values_walk(&w);
                let found: Vec<usize> =
                    (0..K).filter(|&k| !zero[k] && (a[k] == F128::ZERO || b[k] == F128::ZERO)).collect();
                if found.is_empty() {
                    return (zero.iter().filter(|&&z| !z).count(), pass);
                }
                found.into_iter().for_each(|k| zero[k] = true);
            }
            unreachable!()
        };
        let (left, passes) = free(true);
        assert_eq!(left, 0, "wires the constant wire does not fix at zero");
        assert!(passes > 32, "a carry is fixed after the one before it: {passes} passes");
        // Without it the rule fixes only the rows nothing constrains and two rows one of whose sums is empty (1709
        // and 1893, in the first round's third and fourth G).
        assert_eq!(free(false), (USEFUL_BITS - (MSG_BASE - Z_CONST_POS - 1) - 2, 1));
    }

    /// The all-zero block satisfies the homogeneous rows, and is what a padding slot holds: the constant-wire pin
    /// tells the two kinds of slot apart, 1 in a compression's block and 0 in a padding slot's, so the verifier's
    /// claim on the constant column is the extension of `[slot < compressions]`.
    #[test]
    fn the_constant_wire_marks_the_compressions() {
        use crate::lincheck::LincheckCircuit;
        assert_eq!(WalkLincheckCircuit.const_pin_col(), Z_CONST_POS);
        let z_zero = vec![false; K << 3];
        assert!(satisfies(&z_zero, 3), "homogeneous rows accept zero without the pin");
        let blocks = [pinned_compression([0u32; 16]), pinned_compression([7u32; 16]), pinned_compression([9u32; 16])];
        let z = generate_witness(&blocks, 3);
        for slot in 0..8 {
            assert_eq!(z[slot * K + Z_CONST_POS], slot < blocks.len(), "slot {slot}'s constant wire");
            assert!(slot < blocks.len() || z[slot * K..(slot + 1) * K].iter().all(|bit| !bit), "a padding slot is zero");
        }
        assert!(satisfies(&z, 3));
    }
}
