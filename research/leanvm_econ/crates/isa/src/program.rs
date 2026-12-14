//! A compiled program with its stacked bytecode, shared by both provers.

use crate::{CompiledProgram, Op};
use std::ops::Deref;
use std::sync::OnceLock;
use verifier::K;
use verifier::layout::{BUS_BITS, OP_BLAKE3, OP_DEREF, OP_JUMP, OP_KECCAK, OP_MUL, OP_SET, OP_XOR};

/// Operand slots of a bytecode tuple, after the opcode.
const BYTECODE_OPERANDS: usize = 12;

/// The bus tuple coordinate of the opcode: a bytecode tuple leads with its tag, pc and read count.
const OPCODE_SLOT: usize = 3;
const _: () = assert!(OPCODE_SLOT + 1 + BYTECODE_OPERANDS <= 1 << BUS_BITS);

/// A compiled program and its stacked bytecode.
///
/// The stacked bytecode is not kept: it is `2^BUS_BITS` words an instruction (128 MiB at `2^20` instructions), all
/// of them a function of the instruction, so a prover reads an instruction's tuple from it ([`Self::bytecode_slots`])
/// and builds the whole table only where it needs it ([`Self::stacked_bytecode`]).
#[derive(Debug)]
pub struct Program {
    compiled: CompiledProgram,
    /// The stacked bytecode prepared for the verifier.
    bytecode: verifier::Bytecode,
    /// The slots from the first to the last that hold a nonzero word.
    live_slots: std::ops::Range<usize>,
}

/// # Panics
///
/// If the bytecode is not a power of two long, or longer than `2^MAX_LOG_BYTECODE`.
impl From<CompiledProgram> for Program {
    fn from(compiled: CompiledProgram) -> Self {
        let n = compiled.prog.len();
        assert!(n.is_power_of_two(), "the bytecode must be a power of two long, not {n}");
        let stacked = stack(&compiled.prog);
        let live = |s: &usize| stacked[s * n..(s + 1) * n].iter().any(|&w| w != 0);
        let start = (0..1 << BUS_BITS).find(live).expect("an instruction has an opcode");
        let end = (0..1 << BUS_BITS).rfind(live).expect("an instruction has an opcode") + 1;
        let bytecode = verifier::Bytecode::new(&stacked).expect("encode gives the encoding of a program");
        Self {
            compiled,
            bytecode,
            live_slots: start..end,
        }
    }
}

/// Bus coordinate `s` of every instruction at `s * prog.len()`, for `s < 2^BUS_BITS`: each thread encodes a run of
/// instructions once and writes its words into every slot.
fn stack(prog: &[Op]) -> Vec<u64> {
    let n = prog.len();
    let mut stacked = vec![0; n << BUS_BITS];
    let threads = std::thread::available_parallelism().map_or(1, usize::from).min(n.div_ceil(1 << 12)).max(1);
    let run = n.div_ceil(threads);
    // Thread t's runs: its share of each operand slot's column.
    let mut runs: Vec<Vec<&mut [u64]>> = (0..threads).map(|_| Vec::with_capacity(1 + BYTECODE_OPERANDS)).collect();
    for column in stacked.chunks_mut(n).skip(OPCODE_SLOT).take(1 + BYTECODE_OPERANDS) {
        for (t, part) in column.chunks_mut(run).enumerate() {
            runs[t].push(part);
        }
    }
    std::thread::scope(|scope| {
        for (ops, mut columns) in prog.chunks(run).zip(runs) {
            scope.spawn(move || {
                for (k, op) in ops.iter().enumerate() {
                    for (column, word) in columns.iter_mut().zip(encode(op)) {
                        column[k] = word;
                    }
                }
            });
        }
    });
    stacked
}

impl Deref for Program {
    type Target = CompiledProgram;

    fn deref(&self) -> &CompiledProgram {
        &self.compiled
    }
}

impl Program {
    /// The stacked bytecode (§sec:e2e-bc), built from the instructions on each call.
    pub fn stacked_bytecode(&self) -> Vec<u64> {
        stack(&self.compiled.prog)
    }

    /// Instruction `pc`'s column of the stacked bytecode: `stacked_bytecode()[s * prog.len() + pc]` at slot `s`.
    #[inline]
    pub fn bytecode_slots(&self, pc: usize) -> [u64; 1 << BUS_BITS] {
        let mut slots = [0; 1 << BUS_BITS];
        slots[OPCODE_SLOT..OPCODE_SLOT + 1 + BYTECODE_OPERANDS].copy_from_slice(&encode(&self.compiled.prog[pc]));
        slots
    }

    /// The slots of the stacked bytecode from its first nonzero one to its last.
    pub fn live_slots(&self) -> std::ops::Range<usize> {
        self.live_slots.clone()
    }

    /// The stacked bytecode prepared for the verifier, with its Fiat-Shamir IV.
    pub fn bytecode(&self) -> &verifier::Bytecode {
        &self.bytecode
    }
}

/// An instruction's bytecode tuple after its pc: the opcode `g^op`, then the operand slots, offsets as g-powers, a
/// `SET` immediate as its two limbs and the flags as 0 or 1. Unused slots are zero.
fn encode(op: &Op) -> [u64; 1 + BYTECODE_OPERANDS] {
    let flag = u64::from;
    let mut tuple = [0; 1 + BYTECODE_OPERANDS];
    let mut put = |opcode: usize, offsets: &[u32], words: &[u64]| {
        let operands = std::iter::once(opcode as u32).chain(offsets.iter().copied()).map(g_pow);
        for (slot, word) in tuple.iter_mut().zip(operands.chain(words.iter().copied())) {
            *slot = word;
        }
    };
    match *op {
        Op::Xor { a, b, c } => put(OP_XOR, &[a, b, c], &[]),
        Op::Mul { a, b, c } => put(OP_MUL, &[a, b, c], &[]),
        Op::Set { o, k } => put(OP_SET, &[o], &[k.c0, k.c1]),
        Op::Deref { o1, o2, o3, mode } => put(OP_DEREF, &[o1, o2, o3], &[flag(mode.f_pc()), flag(mode.f_fp())]),
        Op::Jump { oc, od, of } => put(OP_JUMP, &[oc, od, of], &[]),
        Op::Keccak {
            m: [m0, m1, m2, m3],
            tail,
            b8,
            cap,
            out,
            in_odd,
            out_odd,
            out_cells,
        } => {
            let (out_two, out_all) = out_cells.flags();
            put(
                OP_KECCAK,
                &[m0, m1, m2, m3, tail, b8, cap, out],
                &[in_odd, out_odd, out_two, out_all].map(flag),
            )
        }
        Op::Blake3 {
            m: [m0, m1, m2, m3],
            cv,
            out,
            md,
            x,
            y,
            w,
        } => put(OP_BLAKE3, &[m0, m1, m2, m3, cv, out, md, x, y, w], &[]),
    }
    tuple
}

/// `g^e`, the word of `K`, from two tables of `2^16` powers built once, `e = hi 2^16 + lo`: one load, or two and a
/// product.
pub fn g_pow(e: u32) -> u64 {
    static TABLES: OnceLock<[Vec<K>; 2]> = OnceLock::new();
    let [low, high] = TABLES.get_or_init(|| {
        let powers = |step: K| -> Vec<K> {
            std::iter::successors(Some(K(1)), |&power| Some(power * step))
                .take(1 << 16)
                .collect()
        };
        let low = powers(K(2));
        let high = powers(low[(1 << 16) - 1] * K(2));
        [low, high]
    });
    match e >> 16 {
        0 => low[e as usize].0,
        hi => (low[e as usize & 0xFFFF] * high[hi as usize]).0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use verifier::E;
    use verifier::layout::gpow;

    /// The split tables against square-and-multiply, on both sides of the `2^16` boundary and at the ends of the range.
    #[test]
    fn g_pow_matches_square_and_multiply() {
        for e in [0, 1, 63, 64, (1 << 16) - 1, 1 << 16, (1 << 16) + 1, 1 << 28, u32::MAX] {
            assert_eq!(E::from(K(g_pow(e))), gpow(u64::from(e)), "g^{e}");
        }
    }
}
