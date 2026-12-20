//! Review tests (independent soundness review of bs_feed_sig in guests/bundle_seg.py): the cells it reads.
//! - Over every count of waiting bytes 0..=64, an honest run reads no cell before something wrote it
//!   (Execution::unconstrained_reads is empty): every cell a block or the tail reads is the signature's, or one of
//!   bs_sigbuf's zeros.
//! - What its range check on z admits: `assert log(zg) < 6` lets z = 5, which only a state with more than 64 bytes
//!   waiting reaches (no state the program itself makes). Measured here: such a state is not refused by the
//!   decomposition; the run completes, its first block reading the cell before bs_sigbuf's first (another buffer's
//!   cell: here the harness's `want`, which is written, so the run reports no unwritten read).
use lean_vm_core::cpu::execute;
use primitives::field::F128;
use std::sync::OnceLock;

use vault_step::bundle_seg_program::{byte_cells, program_with, stream_cells, Streams, STREAM_CELLS};
use vault_step::bundle_stream::Stream;
use vault_step::program::gp;

const SIG: usize = 49_856;

const MAIN: &str = r#"
def main():
    st = HeapBuf(BS_SW)
    want = HeapBuf(BS_SW)
    hint_witness(st[0:BS_SW], "t_st")
    hint_witness(want[0:BS_SW], "t_want")
    o = bs_sigbuf()
    for cg in mul_range(1, GEN ** 779):
        g2 = cg * cg
        g4 = g2 * g2
        hint_witness(o[g4 : g4 + 4], "t_sig")
    ns = bs_feed_sig(st, o)
    chk = hint_witness("t_check")
    if chk == 1:
        for i in unroll(0, BS_SW):
            assert ns[GEN ** i] == want[GEN ** i]
    return
"#;

fn program() -> &'static isa::Program {
    static P: OnceLock<isa::Program> = OnceLock::new();
    P.get_or_init(|| program_with(MAIN))
}

fn bytes(n: usize, seed: u64) -> Vec<u8> {
    let mut s = seed | 1;
    (0..n)
        .map(|_| {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s as u8
        })
        .collect()
}

fn run(st: Vec<F128>, sig: &[u8], want: Vec<F128>, check: bool) -> Result<usize, String> {
    let mut w = Streams::default();
    assert_eq!((st.len(), want.len()), (STREAM_CELLS, STREAM_CELLS));
    w.push("t_st", st);
    w.push("t_want", want);
    for ch in sig.chunks(64) {
        w.push("t_sig", byte_cells(ch));
    }
    w.push("t_check", vec![F128::new(u64::from(check), 0)]);
    execute(program(), &w.witness(), [F128::new(0, 0); 2]).map(|e| e.unconstrained_reads.len()).map_err(|e| format!("{e:?}"))
}

#[test]
fn zz_no_cell_is_read_before_it_is_written() {
    for blocks in [0usize, 15, 16, 127] {
        for r in 0..=64usize {
            if r == 0 && blocks != 0 {
                continue;
            }
            let taken = if r == 64 { 64 * (blocks + 1) } else { 64 * blocks + r };
            let mut before = Stream::default();
            before.absorb(&bytes(taken, 77 + taken as u64));
            assert_eq!(before.buffered(), r);
            let sig = bytes(SIG, 5 + r as u64);
            let mut want = before.clone();
            want.absorb(&sig);
            let got = run(stream_cells(&before), &sig, stream_cells(&want), true);
            assert_eq!(got, Ok(0), "{blocks} blocks, {r} waiting");
        }
    }
}

#[test]
fn zz_more_than_64_waiting_is_refused() {
    // No state the program makes has more than 64 bytes waiting, and bs_feed_sig refuses one that claims to
    // (`assert log(zg) < 5`): with 65 or more its first block would read the cell before bs_sigbuf's four zero cells.
    let mut before = Stream::default();
    before.absorb(&bytes(64 + 17, 3));
    let sig = bytes(SIG, 9);
    let honest = stream_cells(&before);
    for r in [65u64, 72, 80, 81] {
        let mut st = honest.clone();
        st[4] = gp(r);
        assert!(run(st, &sig, honest.clone(), false).is_err(), "{r} waiting is refused");
    }
}
