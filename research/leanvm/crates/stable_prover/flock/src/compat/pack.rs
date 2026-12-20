// CREDIT: https://github.com/succinctlabs/flock (flock-core), MIT OR Apache-2.0.
//! Pack each 64 consecutive witness bits into one `F64`, least significant bit first.

/// `log_2` of the packing width. F_{2^64} holds 64 bits = 2^6.
pub const LOG_PACKING: usize = 6;

/// Packing width (number of bits per F_{2^64} element).
pub const PACKING_WIDTH: usize = 1 << LOG_PACKING;

/// Describes zero padding within each logical witness block, and the blocks a kernel is to leave out.
#[derive(Clone, Copy, Debug)]
pub struct PaddingSpec {
    pub k_log: usize,
    pub useful_bits_per_block: usize,
    /// The kernels sum over blocks `[0, live_blocks)` only, and store zeros for the rest. `usize::MAX`: every block.
    /// The zerocheck sets it to where a run of equal blocks begins (a hash witness ends in its padding instance,
    /// repeated), and accounts for that run from one of its blocks.
    pub live_blocks: usize,
}

impl PaddingSpec {
    /// Treat every bit as useful.
    pub fn dense(m: usize) -> Self {
        Self {
            k_log: m,
            useful_bits_per_block: 1usize << m,
            live_blocks: usize::MAX,
        }
    }

    /// Bits `[0, useful_bits_per_block)` of every `2^k_log`-bit block are useful, and every block is summed.
    pub fn blocks(k_log: usize, useful_bits_per_block: usize) -> Self {
        Self {
            k_log,
            useful_bits_per_block,
            live_blocks: usize::MAX,
        }
    }

    /// This padding with only its first `live_blocks` blocks summed.
    pub fn with_live_blocks(self, live_blocks: usize) -> Self {
        Self { live_blocks, ..self }
    }

    /// Whether the `index`-th unit of `2^unit_log` bits lies in a block the kernels leave out.
    #[inline(always)]
    pub fn unit_is_dead(&self, index: usize, unit_log: usize) -> bool {
        self.live_blocks != usize::MAX && (index >> (self.k_log - unit_log)) >= self.live_blocks
    }
}
