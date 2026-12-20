// CREDIT: https://github.com/succinctlabs/flock (flock-prover), MIT OR Apache-2.0.
//! Bit-packing and R1CS-row helpers for the monolithic hash R1CS modules
//! (only `hash` in this vendored subset).

use crate::compat::bits::bit_transpose_64bytes;
use crate::compat::stream::Stream;

/// OR the low 32 bits of `val` into `buf` starting at bit-offset `bit_off`.
/// Handles u64 straddling when `bit_off % 64 > 32`.
#[inline(always)]
pub(crate) fn or_u32_at_bit(buf: &mut [u64], bit_off: usize, val: u32) {
    let u64_idx = bit_off >> 6;
    let shift = bit_off & 63;
    buf[u64_idx] |= (val as u64) << shift;
    if shift > 32 {
        buf[u64_idx + 1] |= (val as u64) >> (64 - shift);
    }
}

/// Set bit `bit_off` of `buf` (low-bit-first within each u64).
#[inline(always)]
pub(crate) fn or_bit_at(buf: &mut [u64], bit_off: usize) {
    buf[bit_off >> 6] |= 1u64 << (bit_off & 63);
}

/// A `64·NW`-bit record composed in registers and flushed into the block once.
pub(crate) struct BitRecord<const NW: usize> {
    w: [u64; NW],
}

impl<const NW: usize> BitRecord<NW> {
    #[inline(always)]
    pub(crate) fn new() -> Self {
        Self { w: [0u64; NW] }
    }

    /// OR a (pre-masked) value into record bits `[POS, POS + width)`.
    /// `POS` is const so the straddle branch and shifts fold at compile time.
    #[inline(always)]
    pub(crate) fn push<const POS: usize>(&mut self, val: u32) {
        let v = val as u64;
        let idx = POS >> 6;
        let s = POS & 63;
        self.w[idx] |= v << s;
        if s > 32 {
            self.w[idx + 1] |= v >> (64 - s);
        }
    }

    /// OR the record into `buf` starting at bit `base_bit`.
    #[inline(always)]
    pub(crate) fn flush(&self, buf: &mut [u64], base_bit: usize) {
        let bi = base_bit >> 6;
        let s = base_bit & 63;
        let mut spill = 0u64;
        for j in 0..NW {
            buf[bi + j] |= (self.w[j] << s) | spill;
            // `(x >> 1) >> (63 - s)` = `x >> (64 - s)` without the s = 0 UB.
            spill = (self.w[j] >> 1) >> (63 - s);
        }
        buf[bi + NW] |= spill;
    }
}

/// One 32-bit ADD's witness parts: `(sum, left, right, carry_aux)` with
/// `left/right/carry_aux` masked to the low 31 bits (bit 31 is the discarded
/// mod-2³² carry-out; the carry slot is 31 bits wide).
#[inline(always)]
pub(crate) fn add_carry_parts(x: u32, y: u32) -> (u32, u32, u32, u32) {
    let sum = x.wrapping_add(y);
    let cin = sum ^ x ^ y;
    const MASK_LO31: u32 = 0x7FFF_FFFF;
    let left = (x ^ cin) & MASK_LO31;
    let right = (y ^ cin) & MASK_LO31;
    let carry_aux = left & right;
    (sum, left, right, carry_aux)
}

/// One fused three-operand ADD's witness parts (see
/// `gf2::walk_add3_fused` for the row algebra): the sum, then each
/// layer's `(left, right, product)` triple.
///
/// The majority triple is masked to bits 0..=30. The ripple triple is masked
/// to bits 1..=30 **and shifted down by one**, so its slot `j` holds bit
/// `j + 1`, matching the 30-slot ripple run.
#[inline(always)]
pub(crate) fn add3_fused_parts(x: u32, y: u32, z: u32) -> (u32, (u32, u32, u32), (u32, u32, u32)) {
    const MASK_LO31: u32 = 0x7FFF_FFFF;
    const MASK_LO30: u32 = 0x3FFF_FFFF;
    let maj_left = (x ^ z) & MASK_LO31;
    let maj_right = (y ^ z) & MASK_LO31;
    let maj_aux = maj_left & maj_right;
    // p + 2·maj, where maj[i] = maj_aux[i] ⊕ z[i] is the bitwise majority.
    let p = x ^ y ^ z;
    let q = (maj_aux ^ (z & MASK_LO31)) << 1;
    let sum = p.wrapping_add(q);
    let cin = sum ^ p ^ q;
    let rip_left = ((p ^ cin) >> 1) & MASK_LO30;
    let rip_right = ((q ^ cin) >> 1) & MASK_LO30;
    let rip_aux = rip_left & rip_right;
    (sum, (maj_left, maj_right, maj_aux), (rip_left, rip_right, rip_aux))
}

/// Write a 32-bit lin-id (or input) slot: (z, a) = val, b = all-ones.
/// **c is not written**: since `C = I`, `c == z` byte-for-byte.
#[inline]
pub(crate) fn write_lin_word_ab_packed(bit_off: usize, val: u32, z: &mut [u64], a: &mut [u64], b: &mut [u64]) {
    or_u32_at_bit(z, bit_off, val);
    or_u32_at_bit(a, bit_off, val);
    or_u32_at_bit(b, bit_off, 0xFFFF_FFFF);
}

/// of the `u64` words on a little-endian target.
pub(crate) fn packed_bytes(words: &[u64]) -> &[u8] {
    const _: () = assert!(
        cfg!(target_endian = "little"),
        "packed witness bytes assume little-endian"
    );
    // SAFETY: `u64` has no padding or invalid bit patterns, and `u8`'s
    // alignment divides `u64`'s, so the words are a valid `8 · len` byte slice.
    unsafe { core::slice::from_raw_parts(words.as_ptr().cast::<u8>(), words.len() * 8) }
}

// ---------------------------------------------------------------------------
// Generic witness packing driver.
// ---------------------------------------------------------------------------

/// Drive the parallel chunked witness build for `n_blocks` instances padded
/// to `2^n_blocks_log` slots. Returns `(z, a, b, z_lincheck)`: the three
/// bit-packed `u64` tables (`K / 64` words per instance) and the lincheck
/// byte stripe.
///
/// `per_block(initial, z_u64, a_u64, b_u64)` populates one block's worth of
/// `(z, a, b)` data: 3 zero-initialized `u64`-buffers of length `K / 64`.
/// `K` is derived from `k_log`. `initial_states.len()` may be less than
/// `2^n_blocks_log`.
///
/// `padding` controls what fills the trailing `2^n_blocks_log −
/// initial_states.len()` slots:
/// - `None`: leave them all-zero (trivial constraint satisfaction).
/// - `Some(p)`: build a real block from `p` in every padding slot. Encoders
///   that pin a constant wire need this so the constant column is all-ones
///   across *every* batched instance (see `lincheck's `LincheckCircuit::const_pin_col``).
pub(crate) fn drive_witness_packed_and_lincheck<S: Sync, F>(
    initial_states: &[S],
    padding: Option<&S>,
    n_blocks_log: usize,
    k_log: usize,
    per_block: F,
) -> (Vec<u64>, Vec<u64>, Vec<u64>, Vec<u8>)
where
    F: Fn(&S, &mut [u64], &mut [u64], &mut [u64]) + Sync,
{
    drive_witness_packed(initial_states, padding, n_blocks_log, k_log, Tables::All, per_block)
}

/// Which of the witness's tables [`drive_witness_packed`] builds; one it leaves out comes back empty.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Tables {
    /// `z` alone, what the commitment reads.
    Z,
    /// `z`, `A·z` and `B·z`, the zerocheck's; the stripe is built from `z` later ([`lincheck_stripe`]).
    Zab,
    /// All four.
    All,
}

/// The lincheck byte stripe of a packed `z`: each group of eight blocks bit-transposed, as
/// [`drive_witness_packed_and_lincheck`] writes it. A prover that holds `z` through the zerocheck builds the stripe
/// from it afterwards, so the stripe (as large as `z`) is not held while the zerocheck is at its peak.
pub(crate) fn lincheck_stripe(z: &[u64], n_blocks_log: usize, k_log: usize) -> Vec<u8> {
    let k = 1usize << k_log;
    let u64_per_block = k / 64;
    let n_total = 1usize << n_blocks_log;
    assert_eq!(z.len(), n_total * u64_per_block, "a packed witness of 2^{n_blocks_log} blocks");
    let group_blocks = n_total.min(8);
    // SAFETY: every group writes its whole chunk of `k` bytes below, 64 at a time, and the chunks cover the stripe.
    let mut stripe = unsafe { crate::compat::uninit_vec::<u8>(n_total / group_blocks * k) };
    parallel::chunks_mut(&mut stripe, k, |g, out| {
        for (i, out) in out.as_chunks_mut::<64>().0.iter_mut().enumerate() {
            // A group of fewer than eight blocks leaves the stripe's other bits zero.
            let rows: [[u8; 8]; 8] = std::array::from_fn(|l| {
                if l < group_blocks { z[(8 * g + l) * u64_per_block + i].to_le_bytes() } else { [0; 8] }
            });
            bit_transpose_64bytes(rows.as_flattened().try_into().expect("64 bytes"), out);
        }
    });
    stripe
}

/// [`drive_witness_packed_and_lincheck`], building only the tables `tables` names.
pub(crate) fn drive_witness_packed<S: Sync, F>(
    initial_states: &[S],
    padding: Option<&S>,
    n_blocks_log: usize,
    k_log: usize,
    tables: Tables,
    per_block: F,
) -> (Vec<u64>, Vec<u64>, Vec<u64>, Vec<u8>)
where
    F: Fn(&S, &mut [u64], &mut [u64], &mut [u64]) + Sync,
{
    let k = 1usize << k_log;
    let u64_per_block = k / 64;
    let n_total = 1usize << n_blocks_log;
    let n_blocks = initial_states.len();
    assert!(
        n_blocks <= n_total,
        "{n_blocks} blocks > 2^{n_blocks_log} = {n_total} slots"
    );
    // A group is one stripe's eight blocks; below eight, one group holds them all and its stripe's other bits stay zero.
    let group_blocks = n_total.min(8);
    let n_groups = n_total / group_blocks;

    let total_words = n_total * u64_per_block;
    let (with_ab, with_stripe) = (tables != Tables::Z, tables == Tables::All);
    let ab_words = if with_ab { total_words } else { 0 };
    let stripe_bytes = if with_stripe { n_groups * k } else { 0 };
    // With no padding block the groups past the blocks are zero. The tables then come zeroed from the allocator and
    // those groups are not written, so the pages they span are never touched: a witness of 38,277 blocks in 65,536
    // slots holds 160 MiB less across z, A.z and B.z.
    let zero_tail = padding.is_none();
    let (mut z, mut a, mut b, mut z_lincheck) = if zero_tail {
        (vec![0u64; total_words], vec![0u64; ab_words], vec![0u64; ab_words], vec![0u8; stripe_bytes])
    } else {
        // SAFETY (x4): group `g` publishes chunk `g` of every table in full below, and the chunk counts match.
        // The z/a/b chunks are a group's blocks of packed words, and the stripe chunk is the transpose's k bytes.
        unsafe {
            (
                crate::compat::uninit_vec::<u64>(total_words),
                crate::compat::uninit_vec::<u64>(ab_words),
                crate::compat::uninit_vec::<u64>(ab_words),
                crate::compat::uninit_vec::<u8>(stripe_bytes),
            )
        }
    };

    // Four output tables at two widths, indexed by the same group: `z`/`a`/`b`
    // take the group's blocks' packed words, `z_lincheck` takes one byte stripe.
    let group_words = group_blocks * u64_per_block;
    let scratch_words = 8 * u64_per_block;
    let z_chunks = parallel::Chunks::new(&mut z, group_words);
    let a_chunks = parallel::Chunks::new(&mut a, group_words);
    let b_chunks = parallel::Chunks::new(&mut b, group_words);
    let stripe_chunks = parallel::Chunks::new(&mut z_lincheck, k);
    debug_assert!(!with_stripe || z_chunks.count() == stripe_chunks.count());

    // A group wholly past the blocks is the padding block eight times: built once here, and streamed out for each.
    let build_group = |g: usize, scratch: &mut [u64], stripe: &mut [u8]| {
        scratch.fill(0);
        let (z_grp, rest) = scratch.split_at_mut(scratch_words);
        let (a_grp, b_grp) = rest.split_at_mut(scratch_words);
        for k_in in 0..group_blocks {
            let global_idx = 8 * g + k_in;
            let init: &S = if global_idx < n_blocks {
                &initial_states[global_idx]
            } else if let Some(p) = padding {
                // Fill the padding slot with a real block so its constant
                // wire is set (see `padding` docs above).
                p
            } else {
                // No padding block, leave this slot zero.
                continue;
            };
            let range = k_in * u64_per_block..(k_in + 1) * u64_per_block;
            per_block(
                init,
                &mut z_grp[range.clone()],
                &mut a_grp[range.clone()],
                &mut b_grp[range],
            );
        }

        // Bit-transpose 8 z chunks into the lincheck stripe.
        if with_stripe {
            for (i, out) in stripe.as_chunks_mut::<64>().0.iter_mut().enumerate() {
                let rows: [[u8; 8]; 8] = std::array::from_fn(|l| z_grp[l * u64_per_block + i].to_le_bytes());
                bit_transpose_64bytes(rows.as_flattened().try_into().expect("64 bytes"), out);
            }
        }
    };
    let first_padding_group = n_blocks.div_ceil(group_blocks);
    // The groups to write: all of them, or with a zero tail those holding a block.
    let written_groups = if zero_tail { first_padding_group.min(n_groups) } else { z_chunks.count() };
    let padding_group = (!zero_tail && first_padding_group < n_groups).then(|| {
        let (mut scratch, mut stripe) = (vec![0u64; 3 * scratch_words], vec![0u8; k]);
        build_group(first_padding_group, &mut scratch, &mut stripe);
        (scratch, stripe)
    });

    // Each group builds in its worker's scratch, which stays in cache, then streams out.
    //
    //     scratch  z | a | b   8 blocks each, zeroed then ORed into
    //     stripe               the bit transpose of the 8 z blocks
    //
    // Building in place instead would fetch every output line before writing it.
    parallel::map_reduce_with_state(
        written_groups,
        || (vec![0u64; 3 * scratch_words], vec![0u8; k]),
        || (),
        |(scratch, stripe), (), g| {
            let (scratch, stripe): (&[u64], &[u8]) = match &padding_group {
                Some((scratch, stripe)) if g >= first_padding_group => (scratch, stripe),
                _ => {
                    build_group(g, scratch, stripe);
                    (scratch, stripe)
                }
            };
            let (z_grp, rest) = scratch.split_at(scratch_words);
            let (a_grp, b_grp) = rest.split_at(scratch_words);

            // SAFETY: each group `g` takes chunk `g` of each table exactly once, and
            // all four tables stay borrowed for the whole dispatch.
            let stream = Stream::new();
            unsafe {
                stream.copy(z_chunks.get(g), &z_grp[..group_words]);
                if with_ab {
                    stream.copy(a_chunks.get(g), &a_grp[..group_words]);
                    stream.copy(b_chunks.get(g), &b_grp[..group_words]);
                }
                if with_stripe {
                    stream.copy(stripe_chunks.get(g), stripe);
                }
            }
        },
        |(), ()| (),
    );

    (z, a, b, z_lincheck)
}

/// [`drive_witness_packed`] into buffers its caller holds, every word written: `z` and, with `ab`, `A·z` and `B·z`,
/// for `2^n_blocks_log` instances, the first `initial_states.len()` of them blocks and the rest zero. A prover that
/// reads the witness a run of blocks at a time builds each run into the same buffers, never the whole witness.
pub(crate) fn drive_witness_packed_into<S: Sync, F>(
    initial_states: &[S],
    n_blocks_log: usize,
    k_log: usize,
    z: &mut [u64],
    ab: Option<(&mut [u64], &mut [u64])>,
    per_block: F,
) where
    F: Fn(&S, &mut [u64], &mut [u64], &mut [u64]) + Sync,
{
    let u64_per_block = (1usize << k_log) / 64;
    let n_total = 1usize << n_blocks_log;
    let n_blocks = initial_states.len();
    assert!(n_blocks <= n_total, "{n_blocks} blocks > 2^{n_blocks_log} = {n_total} slots");
    assert_eq!(z.len(), n_total * u64_per_block, "z holds every instance");
    let group_blocks = n_total.min(8);
    let (group_words, scratch_words) = (group_blocks * u64_per_block, 8 * u64_per_block);
    let with_ab = ab.is_some();
    let (a, b): (&mut [u64], &mut [u64]) = ab.unwrap_or((&mut [], &mut []));
    assert!(!with_ab || (a.len() == z.len() && b.len() == z.len()), "A·z and B·z hold every instance");
    let z_chunks = parallel::Chunks::new(z, group_words);
    let a_chunks = parallel::Chunks::new(a, group_words);
    let b_chunks = parallel::Chunks::new(b, group_words);
    // As [`drive_witness_packed`]'s groups: built in the worker's scratch, then streamed out; a group past the
    // blocks is zero.
    parallel::map_reduce_with_state(
        n_total / group_blocks,
        || vec![0u64; 3 * scratch_words],
        || (),
        |scratch, (), g| {
            // SAFETY: each group `g` takes chunk `g` of each table exactly once, and the tables stay borrowed for
            // the whole dispatch.
            let (zc, ac, bc) = unsafe { (z_chunks.get(g), with_ab.then(|| a_chunks.get(g)), with_ab.then(|| b_chunks.get(g))) };
            if group_blocks * g >= n_blocks {
                for out in [Some(zc), ac, bc].into_iter().flatten() {
                    out.fill(0);
                }
                return;
            }
            scratch.fill(0);
            let (z_grp, rest) = scratch.split_at_mut(scratch_words);
            let (a_grp, b_grp) = rest.split_at_mut(scratch_words);
            for k_in in 0..group_blocks.min(n_blocks - group_blocks * g) {
                let range = k_in * u64_per_block..(k_in + 1) * u64_per_block;
                per_block(
                    &initial_states[group_blocks * g + k_in],
                    &mut z_grp[range.clone()],
                    &mut a_grp[range.clone()],
                    &mut b_grp[range],
                );
            }
            let stream = Stream::new();
            stream.copy(zc, &z_grp[..group_words]);
            if let (Some(ac), Some(bc)) = (ac, bc) {
                stream.copy(ac, &a_grp[..group_words]);
                stream.copy(bc, &b_grp[..group_words]);
            }
        },
        |(), ()| (),
    );
}
