//! The bundle segment program's signature feed at every alignment (bs_feed_sig). A stream takes a signature's bytes
//! from the cells the signature's check wrote, which start at the signature's first byte, whatever the stream's own
//! alignment: no byte is realigned, each block is the instruction's shifted read of those cells. A signature sits
//! wherever the bundle puts it, so the state after it must be the reference's (bundle_stream::Stream) for every
//! count of bytes the stream has waiting, 0 to 64 (every shift, 0 to 15, and every count of zero cells before the
//! signature, 0 to 4), at every place in a chunk and with chunks completed before it, not only where one vector's
//! bundle happens to put its five. Over random bytes:
//! - the state after the signature is the reference's, at each of those;
//! - a changed byte anywhere in the signature gives another state: the reference's is refused;
//! - the program's cycles and table rows are printed (`--nocapture`), with the dearest.
use lean_vm_core::cpu::execute;
use primitives::field::F128;
use std::sync::OnceLock;

use vault_step::bundle_seg_program::{byte_cells, program_with, stream_cells, Streams, STREAM_CELLS};
use vault_step::bundle_stream::Stream;

/// A signature's bytes.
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
    for i in unroll(0, BS_SW):
        assert ns[GEN ** i] == want[GEN ** i]
    return
"#;

fn program() -> &'static isa::Program {
    static P: OnceLock<isa::Program> = OnceLock::new();
    P.get_or_init(|| program_with(MAIN))
}

/// Bytes from a fixed xorshift, so a failure reruns.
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

/// The program run from the stream `before` over the signature `sig`, asserting the state `want`: its cycles and
/// table rows, or its refusal.
fn run(before: &Stream, sig: &[u8], want: &Stream) -> Result<(usize, Vec<usize>), String> {
    let mut w = Streams::default();
    let (st, wt) = (stream_cells(before), stream_cells(want));
    assert_eq!((st.len(), wt.len()), (STREAM_CELLS, STREAM_CELLS));
    w.push("t_st", st);
    w.push("t_want", wt);
    for ch in sig.chunks(64) {
        w.push("t_sig", byte_cells(ch));
    }
    let e = execute(program(), &w.witness(), [F128::new(0, 0); 2]).map_err(|e| format!("{e:?}"))?;
    Ok((e.cycles, e.rows().to_vec()))
}

/// A stream that has taken `n` bytes.
fn stream_after(n: usize, seed: u64) -> Stream {
    let mut s = Stream::default();
    s.absorb(&bytes(n, seed));
    s
}

#[test]
fn every_alignment_feeds_the_same_signature() {
    let mut worst = (0, 0, 0);
    // Blocks compressed before the signature: none; one; a chunk's last block waiting or just compressed (15, 16);
    // chunks completed and the stack's slots in use (16 a chunk: 3 and 7 chunks set several bits).
    for blocks in [0usize, 1, 14, 15, 16, 17, 48, 63, 112, 127] {
        for r in 0..=64usize {
            // r bytes wait: 64 means a whole block waits for a byte after it, and 0 only a stream that took none.
            if r == 0 && blocks != 0 {
                continue;
            }
            let taken = if r == 64 { 64 * (blocks + 1) } else { 64 * blocks + r };
            let seed = 0x9e37_79b9_7f4a_7c15 ^ (taken as u64) << 8;
            let before = stream_after(taken, seed);
            assert_eq!(before.buffered(), r, "the stream has {r} bytes waiting");
            let sig = bytes(SIG, seed ^ 0x5151);
            let mut want = before.clone();
            want.absorb(&sig);
            let (cycles, rows) =
                run(&before, &sig, &want).unwrap_or_else(|e| panic!("{blocks} blocks, {r} waiting: {}", &e[..e.len().min(400)]));
            if blocks == 0 || r % 16 == 1 {
                println!("{blocks:3} blocks, {r:2} waiting (shift {:2}): {cycles} cycles, rows {rows:?}", (16 - r % 16) % 16);
            }
            worst = worst.max((cycles, blocks, r));
        }
    }
    println!("dearest: {} blocks, {} waiting, {} cycles", worst.1, worst.2, worst.0);
}

#[test]
fn a_changed_byte_gives_another_state() {
    // The state is the signature's own bytes': one changed byte, in its first block, its middle or its last bytes
    // (the ones left waiting), and the program refuses the state of the unchanged bytes, at every shift.
    for r in [0usize, 1, 7, 8, 9, 15, 16, 17, 31, 32, 33, 47, 48, 63, 64] {
        let before = if r == 0 { Stream::default() } else { stream_after(if r == 64 { 128 } else { 64 + r }, 7 + r as u64) };
        let sig = bytes(SIG, 99 + r as u64);
        let mut want = before.clone();
        want.absorb(&sig);
        run(&before, &sig, &want).unwrap_or_else(|e| panic!("{r} waiting: {}", &e[..e.len().min(400)]));
        for at in [0, 1, 15, 16, 63, 64, 30_000, SIG - 65, SIG - 64, SIG - 17, SIG - 16, SIG - 1] {
            let mut changed = sig.clone();
            changed[at] ^= 0x10;
            assert!(run(&before, &changed, &want).is_err(), "{r} waiting: byte {at} changed and the same state");
        }
        // And the unchanged bytes are no run of another stream's state.
        let mut other = before.clone();
        other.absorb(&bytes(SIG, 1234));
        assert!(run(&before, &sig, &other).is_err(), "{r} waiting: another state taken");
    }
}
