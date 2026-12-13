//! Review probes for the BLAKE3 table in two pieces (independent soundness review; not part of the change).
//!
//! Brute-force checks of `verifier::layout::blake3_pieces` against the recursion guest's formula, dense references for
//! the two-term opening weights, and what the verifier answers to the one malicious prover the tree has a hook for.

extern crate stable_lean_vm_core as lean_vm_core;

use isa::Program;
use lean_vm_core::cpu::{prove, prove_padding_compressions, verify};
use primitives::field::F128;
use std::collections::BTreeMap;
use verifier::E;
use verifier::blake3::{IV, compress, limb};
use verifier::layout::{
    BLAKE3_COLUMNS, BLAKE3_PIECE_STEPS, GLOBAL_COLUMN_BASES, N_TABLES, OP_BLAKE3, QFLOCK, QFLOCK_SLOT_BITS,
    TABLE_LOG_FLOORS, blake3_pieces, build_layout, qflock_slot,
};
use zkdsl_compiler::{compile, f128_literal, parse_with_replacements};

const ZERO: E = E::new(0, 0);
const ONE: E = E::new(1, 0);

fn cell(w: &[u32]) -> F128 {
    F128::new(limb(w[0], w[1]), limb(w[2], w[3]))
}

fn digest_cells(h: &[u32; 8]) -> [F128; 2] {
    [cell(&h[..4]), cell(&h[4..])]
}

fn lit(v: F128) -> String {
    f128_literal(E::new(v.c0, v.c1))
}

/// As `tests/blake3.rs`: a chain of `N` one-block hashes.
const CHAIN: &str = r#"
from snark_lib import *

N = N_PLACEHOLDER

def step(x0, x1):
    x = StackBuf(2)
    x[0] = x0
    x[1] = x1
    cv = StackBuf(2)
    cv[0] = CV0
    cv[1] = CV1
    y = StackBuf(2)
    blake3(x, x, cv, MD, y)
    return y[0], y[1]

def main():
    c0 = HeapBuf(N + 1)
    c1 = HeapBuf(N + 1)
    c0[1] = X0
    c1[1] = X1
    for index in mul_range(1, GEN ** N):
        y0, y1 = step(c0[index], c1[index])
        c0[index * GEN] = y0
        c1[index * GEN] = y1
    public = GEN ** 0
    public[1] = c0[GEN ** N]
    public[GEN] = c1[GEN ** N]
    return
"#;

fn chain_program(n: usize) -> (Program, [F128; 2]) {
    let flags = 1 | 2 | 8;
    let x0: [u32; 8] = std::array::from_fn(|i| 0x0101_0101u32.wrapping_mul(i as u32 + 1));
    let mut x = x0;
    for _ in 0..n {
        let mut block = [0u32; 16];
        block[..8].copy_from_slice(&x);
        block[8..].copy_from_slice(&x);
        x = compress(&IV, &block, 0, 64, flags);
    }
    let iv = digest_cells(&IV);
    let start = digest_cells(&x0);
    let replacements: BTreeMap<String, String> = [
        ("N_PLACEHOLDER", n.to_string()),
        ("CV0", lit(iv[0])),
        ("CV1", lit(iv[1])),
        ("MD", lit(F128::new(0, limb(64, flags)))),
        ("X0", lit(start[0])),
        ("X1", lit(start[1])),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v))
    .collect();
    let ast = parse_with_replacements(CHAIN, &replacements).expect("parse zkDSL program");
    (Program::from(compile(&ast)), digest_cells(&x))
}

fn rng() -> impl FnMut() -> E {
    let mut state = 0x9E37_79B9_7F4A_7C15u64;
    move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        E::new(state, state.rotate_left(29) ^ 0x5DEECE66D)
    }
}

/// eq(point, i) for every i, least significant coordinate first. Written here, not the verifier's.
fn eq_table(point: &[E]) -> Vec<E> {
    let mut out = vec![ONE];
    for &r in point {
        let mut next = Vec::with_capacity(out.len() * 2);
        next.extend(out.iter().map(|&v| v * (ONE + r)));
        next.extend(out.iter().map(|&v| v * r));
        out = next;
    }
    out
}

fn eq_eval(a: &[E], b: &[E]) -> E {
    assert_eq!(a.len(), b.len());
    a.iter().zip(b).fold(ONE, |acc, (&x, &y)| acc * (ONE + x + y))
}

/// The multilinear extension of `values` at `point`, by the definition.
fn mle(values: &[E], point: &[E]) -> E {
    assert_eq!(values.len(), 1 << point.len());
    eq_table(point).iter().zip(values).fold(ZERO, |acc, (&e, &v)| acc + e * v)
}

fn height_of(rows: u64) -> usize {
    let ceil = (64 - rows.saturating_sub(1).leading_zeros()) as usize;
    ceil.max(TABLE_LOG_FLOORS[OP_BLAKE3])
}

/// The guest's `padding_weight` reading of `g^steps` (guests/lean_ethereum.py), from the advice bits it pins: the
/// complements of the rows' low `tau` bits, then the rows' bit `tau`.
fn guest_steps(rows: u64, tau: usize) -> usize {
    assert!(rows <= 1 << tau);
    if tau / 3 == 0 {
        return 2;
    }
    let word = rows ^ ((1 << tau) - 1);
    let bit = |k: usize| word >> k & 1;
    let top = bit(tau);
    let (n1, n2, n3) = (1 ^ bit(tau - 1), 1 ^ bit(tau - 2), 1 ^ bit(tau - 3));
    let whole = top ^ (n1 & n2);
    let half = n1 & (1 ^ n2) & n3;
    // whole + (1 + whole) (half g + (1 + half) g^2)
    if whole == 1 {
        0
    } else if half == 1 {
        1
    } else {
        2
    }
}

/// Item 1 and item 6: every (rows, height) the verifier reaches, exhaustively to height 22 and at the edges above.
/// The pieces hold every announced row, the second is no larger than the first, and the guest's formula names the
/// same second piece at every bit pattern.
#[test]
fn pieces_hold_the_rows_and_the_guest_formula_agrees() {
    let check = |rows: u64| {
        let height = height_of(rows);
        let [first, second] = blake3_pieces(rows, height);
        assert_eq!(first, height - 1);
        assert!(second <= first && first - second <= BLAKE3_PIECE_STEPS, "{rows}");
        let held = (1u64 << first) + (1u64 << second);
        assert!(rows <= held && held <= 1 << height, "{rows} rows, {held} held");
        // The rows past the first piece fit the second.
        assert!(rows.saturating_sub(1 << first) <= 1 << second);
        assert_eq!(first - second, guest_steps(rows, height), "guest steps at {rows} rows, height {height}");
    };
    for rows in 0..=1u64 << 22 {
        check(rows);
    }
    for height in 23..=30usize {
        let top = 1u64 << height;
        let half = top >> 1;
        for delta in [0u64, 1, 2, 3, 5, 1000] {
            for base in [half, half + (half >> 1), half + (half >> 2), half + (half >> 3), top] {
                if base + delta <= top && base + delta > half {
                    check(base + delta);
                }
                if base > delta && base - delta > half {
                    check(base - delta);
                }
            }
        }
    }
}

/// Item 1: in the verifier's own layout, at many row counts, no two blocks of the stack overlap, every block is
/// aligned and inside the stack, a value limb's pieces are slots inside q_flock's pieces, and the pieces of a BLAKE3
/// column are disjoint row ranges that hold every announced row.
#[test]
fn layout_blocks_do_not_overlap() {
    let (p, _) = chain_program(1);
    let bytecode = p.bytecode();
    let base = GLOBAL_COLUMN_BASES[OP_BLAKE3];
    let mut counts: Vec<u64> = (0..=70).collect();
    counts.extend([127, 128, 129, 160, 161, 192, 193, 255, 256, 257, 300, 1000, 4097, 38277, 65536, 100_000]);
    for other in [0u64, 1, 700] {
        for &n in &counts {
            let mut rows = [other; N_TABLES];
            rows[OP_BLAKE3] = n;
            let layout = build_layout(bytecode, 12, &rows).expect("a layout");
            let tau = layout.table_log_heights[OP_BLAKE3];
            let size = 1u64 << layout.stack_log;
            let mut spans: Vec<(u64, u64, usize)> = Vec::new();
            for (column, pieces) in layout.pieces.iter().enumerate() {
                let two = column == QFLOCK || (base..base + BLAKE3_COLUMNS.len()).contains(&column);
                assert_eq!(pieces.len() == 2, two && !pieces.is_empty(), "column {column}");
                let mut row_spans = Vec::new();
                for piece in pieces {
                    let len = 1u64 << piece.placement.variables;
                    assert_eq!(piece.placement.index % len, 0, "aligned");
                    assert!(piece.placement.index + len <= size, "inside the stack");
                    let own = piece.placement.variables - if column == QFLOCK { QFLOCK_SLOT_BITS } else { 0 };
                    row_spans.push((piece.base, piece.base + (1u64 << own)));
                    // A slot of a carrier is inside the carrier's block, which is counted once.
                    let carried = qflock_slot(column).is_some()
                        || (pieces.len() == 1 && layout.pieces.iter().enumerate().any(|(other, others)| {
                            other != column
                                && others.iter().any(|o| {
                                    o.placement.variables > piece.placement.variables
                                        && o.placement.index <= piece.placement.index
                                        && piece.placement.index + len
                                            <= o.placement.index + (1u64 << o.placement.variables)
                                })
                        }));
                    if !carried {
                        spans.push((piece.placement.index, piece.placement.index + len, column));
                    }
                }
                if two {
                    assert_eq!(row_spans[0], (0, 1 << (tau - 1)));
                    assert_eq!(row_spans[1].0, 1 << (tau - 1));
                    assert!(row_spans[1].1 <= 1 << tau);
                    assert!(n <= row_spans[1].1, "{n} rows inside the pieces");
                }
                if let Some(slot) = qflock_slot(column) {
                    for (piece, carrier) in pieces.iter().zip(&layout.pieces[QFLOCK]) {
                        assert_eq!(piece.placement.variables + QFLOCK_SLOT_BITS, carrier.placement.variables);
                        assert_eq!(
                            piece.placement.index,
                            carrier.placement.index + ((slot as u64) << piece.placement.variables)
                        );
                        assert_eq!(piece.base, carrier.base);
                    }
                }
            }
            spans.sort();
            for pair in spans.windows(2) {
                assert!(pair[0].1 <= pair[1].0, "{n} rows: columns {} and {} overlap", pair[0].2, pair[1].2);
            }
        }
    }
}

/// Item 2: the two-term weight `ColumnClaim::on_stack` builds from `Piece::above` and `Placement::stack_point` is
/// the extension of (first piece, second piece, zeros) at the claim's point, against a dense reference built from
/// the stack by index. And the ring-switched claim's two-term weight (the closure in `verifier::walk`, transcribed)
/// is, on the stack's cube, a multilinear weight over q_flock's words read at the same indices the limbs' are.
#[test]
fn two_term_weights_are_the_virtual_columns() {
    let (p, _) = chain_program(1);
    let bytecode = p.bytecode();
    let base = GLOBAL_COLUMN_BASES[OP_BLAKE3];
    let mut next = rng();
    // Every second-piece size at the floor and above it, a full table, an empty one.
    for n in [0u64, 1, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 16, 17, 20, 21, 24, 25, 31, 32, 33, 41, 49] {
        let mut rows = [1u64; N_TABLES];
        rows[OP_BLAKE3] = n;
        let layout = build_layout(bytecode, 10, &rows).expect("a layout");
        let tau = layout.table_log_heights[OP_BLAKE3];
        let stack: Vec<E> = (0..1usize << layout.stack_log).map(|_| next()).collect();
        let point: Vec<E> = (0..tau).map(|_| next()).collect();

        // The virtual column of every BLAKE3 column, by index: a piece's rows from its base, zero elsewhere.
        let virtual_column = |column: usize| {
            let mut v = vec![ZERO; 1 << tau];
            for piece in &layout.pieces[column] {
                for i in 0..1usize << piece.placement.variables {
                    let row = piece.base as usize + i;
                    assert_eq!(v[row], ZERO, "pieces overlap in rows");
                    v[row] = stack[piece.placement.index as usize + i];
                }
            }
            v
        };
        for local in 0..BLAKE3_COLUMNS.len() {
            let column = base + local;
            let v = virtual_column(column);
            // `on_stack`, line for line.
            let mut weight = vec![ZERO; stack.len()];
            for piece in &layout.pieces[column] {
                let low = &point[..piece.placement.variables];
                let above = piece.above(&point);
                let at = piece.placement.stack_point(low, layout.stack_log);
                for (w, e) in weight.iter_mut().zip(eq_table(&at)) {
                    *w += above * e;
                }
            }
            let opened = weight.iter().zip(&stack).fold(ZERO, |acc, (&w, &s)| acc + w * s);
            assert_eq!(opened, mle(&v, &point), "{n} rows, column {local}");
        }

        // q_flock's words by index: word `slot` of instance `t`, at `t + slot * 2^tau`.
        let slots = 1usize << QFLOCK_SLOT_BITS;
        let mut words = vec![ZERO; slots << tau];
        for piece in &layout.pieces[QFLOCK] {
            let low = piece.placement.variables - QFLOCK_SLOT_BITS;
            for slot in 0..slots {
                for i in 0..1usize << low {
                    words[(slot << tau) + piece.base as usize + i] =
                        stack[piece.placement.index as usize + (slot << low) + i];
                }
            }
        }
        // A value limb is its slot's word of every instance.
        for local in 0..BLAKE3_COLUMNS.len() {
            if let Some(slot) = qflock_slot(base + local) {
                assert_eq!(virtual_column(base + local), words[slot << tau..(slot + 1) << tau], "{n} rows, limb {local}");
            }
        }
        // The closure in `walk`, transcribed, with a multilinear weight over (instance, slot): eq at a random point.
        let r: Vec<E> = (0..tau + QFLOCK_SLOT_BITS).map(|_| next()).collect();
        let pieces = layout.pieces[QFLOCK].clone();
        let slot_bits = QFLOCK_SLOT_BITS;
        let instance_bits = pieces[0].placement.variables - slot_bits + pieces.len() - 1;
        assert_eq!(instance_bits, tau);
        let closure = |x: &[E]| {
            pieces.iter().fold(ZERO, |acc, piece| {
                let low = piece.placement.variables - slot_bits;
                let above = (low..instance_bits).map(|bit| E::new(piece.base >> bit & 1, 0));
                let at: Vec<E> = (x[..low].iter().copied()).chain(above).chain(x[low..low + slot_bits].iter().copied()).collect();
                acc + piece.placement.eq_above(x) * eq_eval(&r, &at)
            })
        };
        let bits = |i: usize| -> Vec<E> { (0..layout.stack_log).map(|b| E::new((i >> b & 1) as u64, 0)).collect() };
        let dense: Vec<E> = (0..stack.len()).map(|i| closure(&bits(i))).collect();
        let claimed = dense.iter().zip(&stack).fold(ZERO, |acc, (&w, &s)| acc + w * s);
        assert_eq!(claimed, mle(&words, &r), "{n} rows: the ring claim's weight");
        // It is the multilinear extension of its values on the cube: what WHIR's terminal evaluates.
        let x: Vec<E> = (0..layout.stack_log).map(|_| next()).collect();
        assert_eq!(closure(&x), mle(&dense, &x), "{n} rows: the ring weight is multilinear");
    }
}

/// Honest runs at every row count to 72: each proves and verifies, so each second-piece size and each edge of one.
#[test]
fn every_row_count_to_72_proves() {
    for n in 1..=72usize {
        let (p, public) = chain_program(n);
        let (proof, stats) = prove(&p, &[], public, 1).expect("honest run proves");
        assert_eq!(stats.table_heights[OP_BLAKE3], n);
        let summary = verify(&p, &public, &proof).expect("honest proof verifies");
        assert_eq!(summary.table_rows[OP_BLAKE3], n as u64);
    }
}

/// The tree's one malicious prover (`prove_padding_compressions`): which check refuses it, at each row count. A
/// refusal by the bus or the table sumcheck is not the constant wire's pin doing the work.
#[test]
fn which_check_refuses_a_compression_in_a_padding_instance() {
    let mut seen: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for n in [1usize, 2, 3, 4, 5, 6, 7, 8, 9, 12, 13, 15, 16, 17, 20, 23, 24, 31, 32, 33, 40, 47, 48, 63, 64, 100, 129, 300] {
        let (p, public) = chain_program(n);
        let (proof, _) = prove_padding_compressions(&p, &[], public, 1).expect("the malicious prover proves");
        let verdict = match verify(&p, &public, &proof) {
            Ok(_) => "accepted".to_string(),
            Err(error) => format!("{error:?}"),
        };
        let full = n.is_power_of_two() && n >= 8;
        assert_eq!(verdict == "accepted", full, "{n} rows: {verdict}");
        seen.entry(verdict).or_default().push(n);
    }
    eprintln!("REVIEW refusals by check: {seen:?}");
}

/// Item 1, the largest sizes: the layout of every table at its cap is built without overflow, its stack past the
/// PCS window (which `verifier::walk` then refuses), and a row count past the cap is refused before any layout.
#[test]
fn the_largest_sizes_do_not_overflow() {
    let (p, _) = chain_program(1);
    let bytecode = p.bytecode();
    for blake3_rows in [1u64 << 30, (1 << 30) - 1, (1 << 29) + 1, (1 << 29) + (1 << 27), (1 << 23) + 1, 1 << 22] {
        for other in [0u64, 1 << 30] {
            let mut rows = [other; N_TABLES];
            rows[OP_BLAKE3] = blake3_rows;
            let layout = build_layout(bytecode, 30, &rows).expect("a layout");
            let tau = layout.table_log_heights[OP_BLAKE3];
            assert!(layout.stack_log >= tau - 1 + QFLOCK_SLOT_BITS);
            for pieces in &layout.pieces {
                for piece in pieces {
                    let end = piece.placement.index.checked_add(1u64 << piece.placement.variables).expect("no overflow");
                    assert!(end <= 1u64 << layout.stack_log);
                }
            }
            if blake3_rows > 1 << 22 {
                assert!(layout.stack_log > verifier::MAX_STACKED_LOG, "refused by the committed-size check");
            }
        }
    }
    let mut rows = [1u64; N_TABLES];
    rows[OP_BLAKE3] = (1 << 30) + 1;
    assert!(build_layout(bytecode, 10, &rows).is_err());
}
