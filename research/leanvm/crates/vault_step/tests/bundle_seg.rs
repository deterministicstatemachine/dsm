//! The bundle segment program's streams (`guests/bundle_seg.py`) against the reference's (`bundle_stream::Stream`):
//! a stream absorbing byte ranges of any alignment and length, in any sequence, reaches the reference's state cell for
//! cell after each, and the reference's digest.
use lean_vm_core::cpu::execute;
use primitives::field::F128;
use std::sync::OnceLock;
use vault_step::bundle_seg_program::{byte_cells, program_with, stream_cells, Streams};
use vault_step::bundle_stream::Stream;
use vault_step::program::{cells, gp};

const SRC_CELLS: usize = 4100;

const ABSORB_MAIN: &str = r#"
def main():
    tab = bs_table()
    src = HeapBuf(4100)
    hint_witness(src[0:4100], "t_src")
    nr = hint_witness("t_n")
    assert log(nr) < 64
    sts = HeapBuf(65)
    st0 = HeapBuf(BS_SW)
    hint_witness(st0[0:BS_SW], "t_st")
    sts[1] = st0
    for ig in mul_range(1, nr):
        xl = StackBuf(2)
        hint_witness(xl, "t_xl")
        ns = bs_absorb(tab, sts[ig], src, xl[0], xl[1])
        want = StackBuf(BS_SW)
        hint_witness(want, "t_want")
        for i in unroll(0, BS_SW):
            assert ns[GEN ** i] == want[i]
        sts[ig * GEN] = ns
    d = bs_final(tab, sts[nr])
    dg = StackBuf(2)
    hint_witness(dg, "t_dig")
    assert d[0] == dg[0]
    assert d[1] == dg[1]
    return
"#;

fn absorb_program() -> &'static isa::Program {
    static P: OnceLock<isa::Program> = OnceLock::new();
    P.get_or_init(|| program_with(ABSORB_MAIN))
}

fn src_bytes() -> Vec<u8> {
    (0..SRC_CELLS * 16).map(|i| (i as u32).wrapping_mul(2_654_435_761).rotate_left(7) as u8 ^ (i >> 9) as u8).collect()
}

/// A stream begun with `tag ‖ 0`, absorbing the ranges `(x, len)` of the source bytes: the program's run, with the
/// states and digest the reference reaches (`lie` changes one of them).
fn absorb(tag: &[u8], ranges: &[(usize, usize)], lie: Option<(usize, usize)>) -> Result<u64, String> {
    let b = src_bytes();
    let mut s = Stream::tagged(tag);
    let mut w = Streams::default();
    w.push("t_src", byte_cells(&b));
    w.push("t_n", vec![gp(ranges.len() as u64)]);
    w.push("t_st", stream_cells(&s));
    for (i, &(x, len)) in ranges.iter().enumerate() {
        s.absorb(&b[x..x + len]);
        w.push("t_xl", vec![gp(x as u64), gp(len as u64)]);
        let mut want = stream_cells(&s);
        if let Some((at, cell)) = lie {
            if at == i {
                want[cell] = want[cell] + F128::new(1, 0);
            }
        }
        w.push("t_want", want);
    }
    let mut d = cells(&s.finalize()).to_vec();
    if lie.is_some_and(|(at, _)| at == ranges.len()) {
        d[0] = d[0] + F128::new(1, 0);
    }
    w.push("t_dig", d);
    let e = execute(absorb_program(), &w.witness(), [F128::new(0, 0); 2]).map_err(|e| format!("{e:?}"))?;
    Ok(e.cycles as u64)
}

#[test]
fn a_range_of_every_alignment_and_length_is_absorbed_as_the_reference_absorbs_it() {
    for tag_len in [18usize, 19, 31] {
        let tag = vec![b'T'; tag_len];
        for x in [16usize, 17, 21, 24, 29, 31, 40, 47] {
            for len in [1usize, 7, 15, 16, 17, 31, 48, 63, 64, 65, 129, 1023, 1024, 1025, 2100] {
                absorb(&tag, &[(x, len)], None).unwrap_or_else(|e| panic!("tag {tag_len}, x {x}, len {len}: {e}"));
            }
        }
    }
}

#[test]
fn ranges_in_sequence_carry_the_state() {
    let tag = b"DSM/receipt-commit";
    let seqs: [&[(usize, usize)]; 4] = [
        &[(100, 34), (134, 34), (300, 9), (1000, 75)],
        &[(16, 1), (17, 1), (18, 62), (90, 3)],
        &[(33, 1100), (2000, 1024), (5000, 17), (6000, 49_856 / 4)],
        &[(64, 64), (128, 64), (192, 64), (256, 1024 * 16 - 64)],
    ];
    for (i, seq) in seqs.iter().enumerate() {
        let cycles = absorb(tag, seq, None).unwrap_or_else(|e| panic!("sequence {i}: {e}"));
        eprintln!("sequence {i}: {cycles} cycles");
    }
}

#[test]
fn another_state_or_digest_is_refused() {
    let seq = [(100usize, 34usize), (134, 1500)];
    for (at, cell) in [(0, 0), (0, 4), (1, 6), (1, 8), (1, 9), (1, 19), (2, 0)] {
        let e = absorb(b"DSM/receipt-commit", &seq, Some((at, cell))).expect_err("a lie ran");
        eprintln!("lie at {at}/{cell}: {}", &e[..e.len().min(140)]);
    }
}
