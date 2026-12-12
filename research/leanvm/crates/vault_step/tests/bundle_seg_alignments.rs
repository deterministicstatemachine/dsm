//! The bundle segment program's signature realignments at every byte alignment. A segment realigns a signature
//! from wherever it sits in the bundle, so its cost and its answer must hold at each of the 16 offsets a signature can
//! start at in a cell, not only at the offsets one vector's bundle happens to put them. Over random bytes, at each
//! offset (and one cell further on, so the source starts past cell 0):
//! - the grouped take (bs_take_sig) gives the signature's cells, as Rust reads them, and the same cells as the plain
//!   take (bs_take);
//! - the grouped certificate split (bs_take2: bs_rk2g) gives the same two alignments as the plain one (bs_rk2s);
//! - the program's cycles and table rows, each alignment's, are printed (`--nocapture`), with the worst.
use lean_vm_core::cpu::execute;
use primitives::field::F128;
use std::sync::OnceLock;

use vault_step::bundle_seg_program::{program_with, Streams};

/// Cells of the buffer the signature is read from: past a signature (3,116 cells) and the cell either side of it.
const CELLS: usize = 3136;

const MAIN: &str = r#"
def main():
    x = hint_witness("t_x")
    mode = hint_witness("t_mode")
    buf = HeapBuf(GEN ** 3136)
    for cg in mul_range(1, GEN ** 196):
        g2 = cg * cg
        g4 = g2 * g2
        g8 = g4 * g4
        g16 = g8 * g8
        hint_witness(buf[g16 : g16 + 16], "t_src")
    want = HeapBuf(GEN ** 3136)
    for cg in mul_range(1, GEN ** 196):
        g2 = cg * cg
        g4 = g2 * g2
        g8 = g4 * g4
        g16 = g8 * g8
        hint_witness(want[g16 : g16 + 16], "t_want")
    tab = bs_tables5()
    if mode == 0:
        o = bs_take_sig(tab, buf, x)
        for jg in mul_range(1, GEN ** 3116):
            assert o[jg] == want[jg]
    if mode == 1:
        p, pn, pe = bs_take(tab, buf, x, GEN ** 49856, 1)
        for jg in mul_range(1, GEN ** 3116):
            assert p[jg] == want[jg]
    if mode == 2:
        a, a2 = bs_take2(tab, buf, x)
        b, b2 = t_take2_plain(tab, buf, x)
        for jg in mul_range(1, GEN ** 3116):
            assert a[jg] == want[jg]
            assert b[jg] == want[jg]
            assert a2[jg] == b2[jg]
        assert a2[GEN ** 3116] == b2[GEN ** 3116]
    if mode == 3:
        b, b2 = t_take2_plain(tab, buf, x)
        for jg in mul_range(1, GEN ** 3116):
            assert b[jg] == want[jg]
    return


def t_take2_plain(tab, src, x):
    # bs_take2 as it was before the grouped split: bs_rk2s, one cell an iteration.
    ds = StackBuf(1)
    hint_decompose_digits_exponent(ds, x, 20, 1, 4, 0)
    sg = ds[0]
    dc = StackBuf(1)
    hint_decompose_digits_exponent(dc, x, 20, 1, 16, 4)
    cg = dc[0]
    assert log(sg) < 16
    assert log(cg) < 65536
    assert bs_p16(cg) * sg == x
    jn = GEN ** 3116
    o = HeapBuf(jn)
    o2 = HeapBuf(jn * GEN)
    done = match(log(sg), range(0, 16), lambda s: bs_rk2s(tab, src * cg, o, o2, jn, s))
    return o, o2
"#;

fn program() -> &'static isa::Program {
    static P: OnceLock<isa::Program> = OnceLock::new();
    P.get_or_init(|| program_with(MAIN))
}

fn gp(e: u64) -> F128 {
    vault_step::program::gp(e)
}

fn cell(b: &[u8]) -> F128 {
    vault_step::program::cell(b)
}

/// Bytes from a fixed xorshift, so a failure reruns.
fn bytes(n: usize, seed: u64) -> Vec<u8> {
    let mut s = seed;
    (0..n)
        .map(|_| {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s as u8
        })
        .collect()
}

/// The program run in `mode` over `buf` with the signature at byte `x`: its cycles and table rows, or its refusal.
fn run(buf: &[u8], x: usize, mode: u64, want: &[u8]) -> Result<(usize, Vec<usize>), String> {
    let mut w = Streams::default();
    w.push("t_x", vec![gp(x as u64)]);
    w.push("t_mode", vec![F128::new(mode, 0)]);
    for ch in buf.chunks(256) {
        w.push("t_src", ch.chunks(16).map(cell).collect());
    }
    for ch in want.chunks(256) {
        w.push("t_want", ch.chunks(16).map(cell).collect());
    }
    let e = execute(program(), &w.witness(), [F128::new(0, 0); 2]).map_err(|e| format!("{e:?}"))?;
    Ok((e.cycles, e.rows().to_vec()))
}

/// The signature's 49,856 bytes from byte `x` of `buf`, padded with zeros to the buffer's cells.
fn signature_at(buf: &[u8], x: usize) -> Vec<u8> {
    let mut want = buf[x..x + 49856].to_vec();
    want.resize(CELLS * 16, 0);
    want
}

#[test]
fn every_alignment_realigns_the_same_signature() {
    let mut worst = (0, 0);
    for x in 0..32 {
        let buf = bytes(CELLS * 16, 0x9e37_79b9_7f4a_7c15 ^ x as u64);
        let want = signature_at(&buf, x);
        let (grouped, rows) = run(&buf, x, 0, &want).unwrap_or_else(|e| panic!("offset {x}, grouped take: {e}"));
        let (plain, _) = run(&buf, x, 1, &want).unwrap_or_else(|e| panic!("offset {x}, plain take: {e}"));
        let (cert, crows) = run(&buf, x, 2, &want).unwrap_or_else(|e| panic!("offset {x}, certificate split: {e}"));
        let (cert_plain, prows) = run(&buf, x, 3, &want).unwrap_or_else(|e| panic!("offset {x}, plain split: {e}"));
        // The grouped split's own share: both splits run, less the plain one alone.
        let split: Vec<usize> = crows.iter().zip(&prows).map(|(a, b)| a - b).collect();
        println!(
            "offset {x:2} (s = {:2}): take {grouped} cycles (plain {plain}), rows {rows:?}; grouped split {} cycles, rows {split:?} (plain split run {cert_plain})",
            x % 16,
            cert - cert_plain
        );
        worst = worst.max((grouped, x));
        assert!(grouped < plain, "offset {x}: the grouped take is no dearer than the plain one");
    }
    println!("dearest grouped take: offset {} at {} cycles", worst.1, worst.0);
}

#[test]
fn a_changed_byte_gives_other_cells() {
    // The realigned cells are the bytes' own: one changed byte of the signature, and the program refuses the cells
    // Rust read from the unchanged bytes, at every alignment.
    for x in [16, 17, 23, 24, 25, 31] {
        let mut buf = bytes(CELLS * 16, 7 + x as u64);
        let want = signature_at(&buf, x);
        buf[x + 30_000] ^= 1;
        for mode in [0, 1, 3] {
            assert!(run(&buf, x, mode, &want).is_err(), "offset {x}, mode {mode}: a changed byte is caught");
        }
    }
}
