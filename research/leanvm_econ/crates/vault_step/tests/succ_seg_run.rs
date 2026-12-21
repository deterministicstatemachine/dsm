//! The successor segment program's run feed (`guests/succ_seg.py`, ss_run) and its digest (ss_final), run by the
//! interpreter. A stream takes a range of bytes of an array of cells where they lie: no byte of a whole block is
//! realigned, each is the BLAKE3 instruction's shifted read of the array's own cells, and a whole chunk is one
//! iteration. Over random bytes:
//! - the state after the range is the reference's (`successor_stream::Stream`), and the digest of that state is
//!   the `blake3` crate's of the bytes, at every one of the 16 offsets of the range in its cell, for every phase
//!   of the stream (bytes waiting, blocks compressed in its chunk, chunks completed) and for lengths around block
//!   and chunk boundaries;
//! - the same up to the longest message a successor stream hashes, 1,025 chunks, in one run and in several;
//! - no cell is read before something wrote it;
//! - a changed byte anywhere in the range gives another state, and the reference's is refused;
//! - a stream of ten slots (the bundle's) does the same, and refuses the chunk that needs an eleventh;
//! - the program's cycles and table rows are measured for a block, a chunk and a run's fixed part (`--nocapture`).
use lean_vm_core::cpu::execute;
use primitives::field::F128;
use std::sync::OnceLock;

use vault_step::program::gp;
use vault_step::successor_seg_program::{Streams, byte_cells, program_with, stream_cells};
use vault_step::successor_stream::Stream;

const MAIN: &str = r#"
def main():
    st = HeapBuf(SS_SW)
    want = HeapBuf(SS_SW)
    hint_witness(st[0:SS_SW], "t_st")
    hint_witness(want[0:SS_SW], "t_want")
    q = StackBuf(3)
    hint_witness(q, "t_q")
    nq = q[0]
    assert log(nq) < 32768
    src = HeapBuf(bs_p4(nq))
    for cg in mul_range(1, nq):
        g2 = cg * cg
        g4 = g2 * g2
        hint_witness(src[g4 : g4 + 4], "t_src")
    ns = ss_run(st, src, q[1], q[2])
    for i in unroll(0, SS_SW):
        assert ns[GEN ** i] == want[GEN ** i]
    d = ss_final(ns)
    dw = StackBuf(2)
    hint_witness(dw, "t_digest")
    assert d[0] == dw[0]
    assert d[1] == dw[1]
    return
"#;

/// The same with the range taken in two runs, cut at a place of the test's.
const MAIN_TWO: &str = r#"
def main():
    st = HeapBuf(SS_SW)
    want = HeapBuf(SS_SW)
    hint_witness(st[0:SS_SW], "t_st")
    hint_witness(want[0:SS_SW], "t_want")
    q = StackBuf(4)
    hint_witness(q, "t_q")
    nq = q[0]
    assert log(nq) < 32768
    src = HeapBuf(bs_p4(nq))
    for cg in mul_range(1, nq):
        g2 = cg * cg
        g4 = g2 * g2
        hint_witness(src[g4 : g4 + 4], "t_src")
    mid = ss_run(st, src, q[1], q[2])
    ns = ss_run(mid, src, q[1] * q[2], q[3])
    for i in unroll(0, SS_SW):
        assert ns[GEN ** i] == want[GEN ** i]
    return
"#;

/// The first main without its run: what a measured run costs beside the feed (the tables, the hints, the digest).
fn main_without_the_run() -> String {
    let main = MAIN.replace("ns = ss_run(st, src, q[1], q[2])", "ns = st");
    assert_ne!(main, MAIN);
    main
}

fn program_without_the_run() -> &'static isa::Program {
    static P: OnceLock<isa::Program> = OnceLock::new();
    P.get_or_init(|| program_with(&main_without_the_run(), 11))
}

fn program<const S: usize>() -> &'static isa::Program {
    static P10: OnceLock<isa::Program> = OnceLock::new();
    static P11: OnceLock<isa::Program> = OnceLock::new();
    match S {
        10 => P10.get_or_init(|| program_with(MAIN, 10)),
        11 => P11.get_or_init(|| program_with(MAIN, 11)),
        _ => panic!("a program of {S} slots"),
    }
}

fn program_two() -> &'static isa::Program {
    static P: OnceLock<isa::Program> = OnceLock::new();
    P.get_or_init(|| program_with(MAIN_TWO, 11))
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

/// What a run cost: its cycles and its rows per table (XOR, MUL, SET, DEREF, JUMP, KECCAK, BLAKE3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Cost {
    cycles: usize,
    rows: [usize; 7],
}

impl Cost {
    fn less(&self, other: &Cost) -> (isize, isize) {
        (
            self.cycles as isize - other.cycles as isize,
            self.rows[6] as isize - other.rows[6] as isize,
        )
    }
}

/// The array's cells for `src`, in fours, with a cell after the last byte's (a realigned range reads the cell
/// after its last) and the count of fours.
fn source(w: &mut Streams, src: &[u8]) -> u64 {
    let mut cells = byte_cells(src);
    cells.resize((cells.len() + 2).next_multiple_of(4), F128::new(0, 0));
    for four in cells.chunks(4) {
        w.push("t_src", four.to_vec());
    }
    (cells.len() / 4) as u64
}

/// The program run from the stream `before` over the bytes `[x, x + len)` of `src`, asserting the state `want`
/// and the digest `digest`: its cost, or its refusal.
fn run_with<const S: usize>(
    before: &Stream<S>,
    src: &[u8],
    x: usize,
    len: usize,
    want: &Stream<S>,
    digest: &[u8; 32],
) -> Result<Cost, String> {
    run_of(program::<S>(), before, src, x, len, want, digest)
}

/// The same of any program that takes the first main's hints.
fn run_of<const S: usize>(
    program: &isa::Program,
    before: &Stream<S>,
    src: &[u8],
    x: usize,
    len: usize,
    want: &Stream<S>,
    digest: &[u8; 32],
) -> Result<Cost, String> {
    let mut w = Streams::default();
    w.push("t_st", stream_cells(before));
    w.push("t_want", stream_cells(want));
    let fours = source(&mut w, src);
    w.push("t_q", vec![gp(fours), gp(x as u64), gp(len as u64)]);
    w.push("t_digest", vault_step::program::cells(digest).to_vec());
    let e = execute(program, &w.witness(), [F128::new(0, 0); 2]).map_err(|e| format!("{e:?}"))?;
    if !e.unconstrained_reads.is_empty() {
        return Err(format!(
            "{} cells read before anything wrote them",
            e.unconstrained_reads.len()
        ));
    }
    Ok(Cost {
        cycles: e.cycles,
        rows: e.rows(),
    })
}

/// The honest run: the reference's state after the range, and the `blake3` crate's digest of everything the
/// stream took.
fn run<const S: usize>(taken: &[u8], src: &[u8], x: usize, len: usize) -> Result<Cost, String> {
    let mut before = Stream::<S>::default();
    before.absorb(taken);
    let mut want = before.clone();
    want.absorb(&src[x..x + len]);
    let digest = *blake3::hash(&[taken, &src[x..x + len]].concat()).as_bytes();
    assert_eq!(want.finalize(), digest, "the reference's digest is BLAKE3's");
    run_with(&before, src, x, len, &want, &digest)
}

/// Bytes a stream took before the run, so that `r` wait, `blocks` are compressed in its chunk and `chunks` are
/// completed.
fn taken(r: usize, blocks: usize, chunks: usize, seed: u64) -> Vec<u8> {
    assert!(r <= 64 && (r > 0 || blocks + chunks == 0));
    bytes(1024 * chunks + 64 * blocks + r, seed)
}

fn must(what: &str, got: Result<Cost, String>) -> Cost {
    match got {
        Ok(cost) => cost,
        Err(e) => panic!("{what}: {}", &e[..e.len().min(600)]),
    }
}

/// Every offset of the range in its cell, every phase of the stream, lengths around block and chunk boundaries.
#[test]
fn every_offset_and_phase_gives_the_references_state() {
    let src = bytes(6_000, 0x51ed_270b_9d3c_11a7);
    let mut runs = 0;
    for r in [0usize, 1, 15, 16, 17, 39, 48, 63, 64] {
        for blocks in [0usize, 1, 14, 15] {
            for chunks in [0usize, 1, 3] {
                if r == 0 && blocks + chunks != 0 {
                    continue;
                }
                let before = taken(r, blocks, chunks, 77 + (r + 100 * blocks + 10_000 * chunks) as u64);
                // Bytes to the waiting block's end, and to the chunk's end.
                let to_block = 64 - r;
                let to_chunk = 64 * (16 - blocks) - r;
                let mut lengths = vec![1, 2, 15, 16, 17, 64, 65, 129];
                for l in [to_block, to_block + 1, to_block + 64, to_block + 65] {
                    lengths.push(l);
                }
                for l in [to_chunk, to_chunk + 1, to_chunk + 2, to_chunk + 64, to_chunk + 65] {
                    lengths.push(l);
                }
                for l in [
                    to_chunk + 1023,
                    to_chunk + 1024,
                    to_chunk + 1025,
                    to_chunk + 2049,
                    to_chunk + 3 * 1024 + 700,
                ] {
                    lengths.push(l);
                }
                lengths.retain(|&l| l >= 1);
                lengths.sort_unstable();
                lengths.dedup();
                for (i, &len) in lengths.iter().enumerate() {
                    // All 16 offsets (so all 16 shifts of the blocks read where they lie) for every length but
                    // the longest, which walks through them.
                    let offsets: Vec<usize> = if len <= to_chunk + 2049 {
                        (0..16).collect()
                    } else {
                        vec![(i * 7 + r) % 16, (i * 11 + 5 + blocks) % 16]
                    };
                    for off in offsets {
                        let x = 48 + off;
                        must(
                            &format!("{r} waiting, {blocks} blocks, {chunks} chunks, offset {off}, {len} bytes"),
                            run::<11>(&before, &src, x, len),
                        );
                        runs += 1;
                    }
                }
            }
        }
    }
    println!("{runs} runs, each the reference's state and BLAKE3's digest");
    assert!(runs > 25_000);
}

/// The longest message a successor stream hashes: the address's 39-byte prefix and 1,048,576 bytes, 1,025 chunks.
/// In one run from the prefix, at each shift a 39-byte prefix can leave and at others; and the same range in two
/// runs cut inside it.
#[test]
fn the_1025_chunk_message_is_hashed_in_one_run_and_in_two() {
    const LEN: usize = 1 << 20;
    let src = bytes(LEN + 64, 0x1f83_d9ab_5be0_cd19);
    for (prefix, x) in [(39usize, 39usize), (39, 16), (39, 23), (1, 31), (64, 25), (30, 41)] {
        let before = bytes(prefix, 5 + prefix as u64);
        let cost = must(
            &format!("{prefix} bytes before, the range at {x}"),
            run::<11>(&before, &src, x, LEN),
        );
        // The same program without the run, on the same source: what is left is the run's own.
        let mut st = Stream::<11>::default();
        st.absorb(&before);
        let base = must(
            "no run",
            run_of(program_without_the_run(), &st, &src, x, LEN, &st, &st.finalize()),
        );
        let (cycles, b3) = cost.less(&base);
        println!(
            "1,048,576 bytes after {prefix}, at {x}: {cycles} cycles and {b3} BLAKE3 rows for the run ({:.2} cycles a block of \
             16,384); the whole program {} cycles, rows {:?}",
            cycles as f64 / 16_384.0,
            cost.cycles,
            cost.rows
        );
        let mut want = Stream::<11>::default();
        want.absorb(&before);
        want.absorb(&src[x..x + LEN]);
        assert_eq!(
            want.chunks, 1024,
            "1,024 chunks pushed, the 1,025th waiting or in progress"
        );
    }
    // Two runs: cut at a byte, at a block's end, in a chunk's middle, at a chunk's end and a byte past it.
    let before = bytes(39, 44);
    let mut start = Stream::<11>::default();
    start.absorb(&before);
    let mut want = start.clone();
    want.absorb(&src[39..39 + LEN]);
    for first in [
        1usize,
        25,
        26,
        64,
        1000,
        1024 - 39,
        1024 - 38,
        500_000,
        524_288 - 39,
        LEN - 1024,
        LEN - 65,
        LEN - 1,
    ] {
        let mut w = Streams::default();
        w.push("t_st", stream_cells(&start));
        w.push("t_want", stream_cells(&want));
        let fours = source(&mut w, &src);
        w.push(
            "t_q",
            vec![gp(fours), gp(39), gp(first as u64), gp((LEN - first) as u64)],
        );
        match execute(program_two(), &w.witness(), [F128::new(0, 0); 2]) {
            Ok(e) => assert!(e.unconstrained_reads.is_empty(), "cut after {first}"),
            Err(e) => panic!("cut after {first}: {}", &format!("{e:?}")[..400]),
        }
    }
}

/// A changed byte anywhere in the range gives another state: the program refuses the state of the unchanged
/// bytes, whether the byte is in the block the range fills, in a block read where it lies, in a whole chunk or
/// among the bytes left waiting. And the bytes before and after the range are no part of it.
#[test]
fn a_changed_byte_gives_another_state() {
    let src = bytes(9_000, 0x243f_6a88_85a3_08d3);
    for (r, blocks, x, len) in [
        (39usize, 0usize, 55usize, 5_000usize),
        (64, 15, 48, 4_200),
        (17, 3, 61, 3_333),
        (1, 0, 50, 40),
    ] {
        let before = taken(r, blocks, 1, 9 + r as u64);
        let mut start = Stream::<11>::default();
        start.absorb(&before);
        let mut want = start.clone();
        want.absorb(&src[x..x + len]);
        let digest = want.finalize();
        must("the unchanged bytes", run_with(&start, &src, x, len, &want, &digest));
        let mut inside = vec![0, 1, len / 2, len - 2, len - 1];
        inside.extend(
            [64 - r % 64, 65, 200, 1030, 2100, len.saturating_sub(70)]
                .into_iter()
                .filter(|&at| at < len),
        );
        for at in inside {
            let mut changed = src.clone();
            changed[x + at] ^= 0x04;
            assert!(
                run_with(&start, &changed, x, len, &want, &digest).is_err(),
                "{r} waiting: byte {at} of the range changed and the same state"
            );
        }
        for at in [x - 1, x - 16, x + len, x + len + 15] {
            let mut changed = src.clone();
            changed[at] ^= 0x04;
            must(
                &format!("byte {at}, outside the range"),
                run_with(&start, &changed, x, len, &want, &digest),
            );
        }
        // A run takes a byte at least: the state it started from is not the state after no bytes.
        assert!(
            run_with(&start, &src, x, 0, &start, &start.finalize()).is_err(),
            "a run of no bytes"
        );
        // Another range's state is not this one's.
        let mut other = start.clone();
        other.absorb(&src[x + 1..x + 1 + len]);
        assert!(
            run_with(&start, &src, x, len, &other, &other.finalize()).is_err(),
            "another range's state taken"
        );
        // Nor is the state of a byte more or a byte less.
        for l in [len - 1, len + 1] {
            let mut other = start.clone();
            other.absorb(&src[x..x + l]);
            assert!(
                run_with(&start, &src, x, len, &other, &other.finalize()).is_err(),
                "{l} bytes' state taken"
            );
        }
    }
}

/// The slot count is the program's parameter: with ten slots (the bundle's) the stream is the reference's of ten,
/// and the 1,024th chunk, which needs an eleventh, is refused.
#[test]
fn ten_slots_hold_1023_chunks_and_no_more() {
    let src = bytes((1 << 20) + 200, 0x3c6e_f372_fe94_f82b);
    let before = bytes(39, 3);
    for len in [5_000usize, 70_001, (1 << 20) - 39] {
        must(&format!("{len} bytes"), run::<10>(&before, &src, 39, len));
    }
    // 39 + (2^20 - 38) bytes: 1,024 whole chunks and a byte, so the 1,024th is pushed.
    let len = (1 << 20) - 38;
    let mut start = Stream::<10>::default();
    start.absorb(&before);
    let mut eleven = Stream::<11>::default();
    eleven.absorb(&before);
    eleven.absorb(&src[39..39 + len]);
    assert_eq!(eleven.chunks, 1024);
    must("eleven slots", run::<11>(&before, &src, 39, len));
    // Whatever ten-slot state is claimed for it.
    let mut claimed = start.clone();
    claimed.absorb(&src[39..39 + len - 1]);
    assert!(
        run_with(&start, &src, 39, len, &claimed, &claimed.finalize()).is_err(),
        "ten slots took 1,024 chunks"
    );
}

/// The feed's cost, measured: one more block read where it lies, one more whole chunk, and a run's fixed part.
#[test]
fn the_cost_of_a_block_and_of_a_chunk() {
    let src = bytes(70_000, 0xa54f_f53a_5f1d_36f1);
    // A stream at a block's end and a chunk's start, with a whole block waiting (r = 64, b = 15): its next
    // chunks begin with the range's first byte.
    let aligned = taken(64, 15, 2, 21);
    for off in [0usize, 5] {
        let x = 64 + off;
        let cost = |len: usize| must(&format!("{len} bytes"), run::<11>(&aligned, &src, x, len));
        // 1 byte: the waiting block is compressed, the byte waits. 64 q + 1: q blocks read where they lie.
        let one = cost(1);
        let b1 = cost(65);
        let b2 = cost(129);
        let b15 = cost(15 * 64 + 1);
        let c1 = cost(1024 + 1);
        let c2 = cost(2 * 1024 + 1);
        let c3 = cost(3 * 1024 + 1);
        let c4 = cost(4 * 1024 + 1);
        let c8 = cost(8 * 1024 + 1);
        let c48 = cost(48 * 1024 + 1);
        println!("offset {off}:");
        println!(
            "  the waiting block and one byte left waiting: {} cycles, rows {:?}",
            one.cycles, one.rows
        );
        println!(
            "  1 block read where it lies: +{:?} (cycles, BLAKE3 rows)",
            b1.less(&one)
        );
        println!("  2 blocks: +{:?}; a block more: +{:?}", b2.less(&one), b2.less(&b1));
        println!(
            "  15 blocks: +{:?}, {:.1} cycles a block",
            b15.less(&one),
            b15.less(&one).0 as f64 / 15.0
        );
        println!("  1 whole chunk: +{:?}", c1.less(&one));
        println!(
            "  chunks 2, 3, 4: +{:?}, +{:?}, +{:?}",
            c2.less(&c1),
            c3.less(&c2),
            c4.less(&c3)
        );
        println!(
            "  8 chunks: +{:?}, {:.1} cycles a chunk",
            c8.less(&one),
            c8.less(&one).0 as f64 / 8.0
        );
        let (cy, b3) = c48.less(&one);
        println!(
            "  48 chunks: +({cy}, {b3}): {:.1} cycles a chunk, {:.2} a block, {:.3} BLAKE3 rows a block",
            cy as f64 / 48.0,
            cy as f64 / 768.0,
            b3 as f64 / 768.0
        );
        println!("  48 chunks, rows {:?}", c48.rows);
    }
    // A run's fixed part: the same program without the run, on the same source, costs what is not the feed's.
    let without = |before: &[u8]| {
        let mut st = Stream::<11>::default();
        st.absorb(before);
        must(
            "no run",
            run_of(program_without_the_run(), &st, &src, 64, 1, &st, &st.finalize()),
        )
    };
    let base = without(&aligned);
    let one = must("1 byte", run::<11>(&aligned, &src, 64, 1));
    println!(
        "a run that compresses the waiting block and leaves 1 byte, the range at a cell's start: +{:?}",
        one.less(&base)
    );
    let one = must("1 byte", run::<11>(&aligned, &src, 69, 1));
    println!("the same, the range at byte 5 of its cell: +{:?}", one.less(&base));
    for (r, x, len) in [
        (16usize, 64usize, 1usize),
        (16, 64, 32),
        (16, 69, 32),
        (21, 69, 32),
        (21, 70, 32),
        (39, 71, 2),
        (39, 71, 25),
    ] {
        let before = taken(r, 3, 1, 4);
        let cost = must("a short range", run::<11>(&before, &src, x, len));
        println!(
            "{len:2} bytes joining {r:2} waiting, the range at byte {:2} of its cell (no block compressed): +{:?}",
            x % 16,
            cost.less(&without(&before))
        );
    }
    for (r, x, len) in [
        (16usize, 64usize, 100usize),
        (21, 70, 100),
        (39, 71, 4_000),
        (63, 79, 49_856),
        (64, 64, 49_856),
    ] {
        let before = taken(r, 3, 1, 4);
        let cost = must("a range", run::<11>(&before, &src, x, len));
        let blocks = (r + len - 1) / 64;
        println!(
            "{len:5} bytes after {r:2} waiting, the range at byte {:2} of its cell, {blocks} blocks compressed: +{:?}",
            x % 16,
            cost.less(&without(&before))
        );
    }
    // The feed of an ordinary transfer's longest runs: a 49,856-byte field into a stream in mid-block and
    // mid-chunk, at an offset that is not the stream's.
    let mid = taken(23, 9, 1, 8);
    let nothing = must("1 byte", run::<11>(&mid, &src, 107, 1));
    let field = must("49,856 bytes", run::<11>(&mid, &src, 107, 49_856));
    let (cy, b3) = field.less(&nothing);
    println!(
        "49,856 bytes into a stream with 23 waiting, 9 blocks: {} cycles, rows {:?}; over a 1-byte run: +({cy}, {b3}), \
         {:.2} cycles a block of 779",
        field.cycles,
        field.rows,
        cy as f64 / 779.0
    );
}

// ── a run no step reads (ss_skip) ─────────────────────────────────────────────────────────────────────────────

type Entries = std::collections::BTreeMap<String, Vec<Vec<F128>>>;

/// The first main with the run taken by `ss_skip`: the range's whole chunks (after its first chunk boundary, before
/// its last byte) enter as the hinted chaining values of aligned subtrees.
fn main_skip() -> String {
    let main = MAIN.replace("ns = ss_run(st, src, q[1], q[2])", "ns = ss_skip(st, src, q[1], q[2])");
    assert_ne!(main, MAIN);
    main
}

fn program_skip() -> &'static isa::Program {
    static P: OnceLock<isa::Program> = OnceLock::new();
    P.get_or_init(|| program_with(&main_skip(), 11))
}

/// The honest prover's skip hints (`successor_seg_program::skip_hints`) for the stream after `taken` over `run`.
fn skip_entries(taken: &[u8], run: &[u8]) -> Entries {
    let mut before = Stream::<11>::default();
    before.absorb(taken);
    let mut w = Streams::default();
    vault_step::successor_seg_program::skip_hints(&before, run, &mut w);
    w.into_entries()
}

/// The skip from the stream after `taken` over `[x, x + len)` of `src`, its hints the honest prover's changed by
/// `forge`, asserting the reference's state and BLAKE3's digest of the unchanged bytes `want_src`.
fn skip_of(taken: &[u8], src: &[u8], want_src: &[u8], x: usize, len: usize, forge: &dyn Fn(&mut Entries)) -> Result<Cost, String> {
    let mut before = Stream::<11>::default();
    before.absorb(taken);
    let mut want = before.clone();
    want.absorb(&want_src[x..x + len]);
    let digest = *blake3::hash(&[taken, &want_src[x..x + len]].concat()).as_bytes();
    assert_eq!(want.finalize(), digest, "the reference's digest is BLAKE3's");
    let mut w = Streams::default();
    w.push("t_st", stream_cells(&before));
    w.push("t_want", stream_cells(&want));
    let fours = source(&mut w, src);
    w.push("t_q", vec![gp(fours), gp(x as u64), gp(len as u64)]);
    w.push("t_digest", vault_step::program::cells(&digest).to_vec());
    let mut entries = w.into_entries();
    entries.extend(skip_entries(taken, &want_src[x..x + len]));
    forge(&mut entries);
    let witness: Vec<(String, Vec<Vec<F128>>)> = entries.into_iter().collect();
    let e = execute(program_skip(), &witness, [F128::new(0, 0); 2]).map_err(|e| format!("{e:?}"))?;
    if !e.unconstrained_reads.is_empty() {
        return Err(format!("{} cells read before anything wrote them", e.unconstrained_reads.len()));
    }
    Ok(Cost { cycles: e.cycles, rows: e.rows() })
}

fn skip_with(taken: &[u8], src: &[u8], x: usize, len: usize, forge: &dyn Fn(&mut Entries)) -> Result<Cost, String> {
    skip_of(taken, src, src, x, len, forge)
}

/// The skip gives ss_run's state and BLAKE3's digest at every phase of the stream and offset of the range, for
/// lengths around the chunk boundaries where it begins and stops skipping, and over the longest message a successor
/// stream hashes (1,048,576 bytes after the address's 39-byte prefix), where it compresses a few blocks of what the
/// run compresses.
#[test]
fn a_skip_gives_the_runs_state() {
    let src = bytes(14_000, 0x6a09_e667_bb67_ae85);
    let mut runs = 0;
    for r in [1usize, 16, 39, 63, 64] {
        for blocks in [0usize, 7, 15] {
            for chunks in [0usize, 1, 2, 3, 5] {
                let before = taken(r, blocks, chunks, 131 + (r + 100 * blocks + 10_000 * chunks) as u64);
                let to_chunk = 64 * (16 - blocks) - r;
                let mut lengths = vec![1, 64, to_chunk, to_chunk + 1, to_chunk + 1024, to_chunk + 1025, to_chunk + 1026];
                for k in [2usize, 3, 4, 7, 8, 9] {
                    lengths.extend([to_chunk + 1024 * k, to_chunk + 1024 * k + 1, to_chunk + 1024 * k + 700]);
                }
                lengths.retain(|&l| l >= 1 && 48 + 16 + l <= src.len());
                lengths.sort_unstable();
                lengths.dedup();
                for &len in &lengths {
                    for off in [0usize, 7, 15] {
                        let x = 48 + off;
                        must(
                            &format!("skip: {r} waiting, {blocks} blocks, {chunks} chunks, offset {off}, {len} bytes"),
                            skip_with(&before, &src, x, len, &|_| {}),
                        );
                        runs += 1;
                    }
                }
            }
        }
    }
    println!("{runs} skips, each ss_run's state and BLAKE3's digest");
    assert!(runs > 2_000, "{runs}");
    const LEN: usize = 1 << 20;
    let long = bytes(LEN + 64, 0x1f83_d9ab_5be0_cd19);
    for (prefix, x) in [(39usize, 39usize), (39, 16), (1, 31), (64, 25)] {
        let before = bytes(prefix, 5 + prefix as u64);
        let skip = must(&format!("the long skip after {prefix}"), skip_with(&before, &long, x, LEN, &|_| {}));
        let run = must(&format!("the long run after {prefix}"), run::<11>(&before, &long, x, LEN));
        println!(
            "1,048,576 bytes after {prefix}: skipped {} cycles, {} BLAKE3 rows; run {} cycles, {} BLAKE3 rows",
            skip.cycles, skip.rows[6], run.cycles, run.rows[6]
        );
        assert!(skip.rows[6] * 100 < run.rows[6], "the skip compresses the chunks at the range's ends only");
    }
}

/// A forged skip is refused: a hinted chaining value changed, q one more or one less, a subtree moved to a level
/// its counter is not aligned to, a flag that is not a bit. Each gives another state than the run's, or fails a
/// check. A byte changed under a skipped chunk is read by nothing, but the honest hints are of the real bytes, so a
/// prover holding other bytes there states the real bytes' state or none.
#[test]
fn a_forged_skip_is_refused() {
    let src = bytes(14_000, 0x510e_527f_9b05_688c);
    let before = taken(39, 0, 1, 7);
    let (x, len) = (53usize, 11_000usize);
    must("the honest skip", skip_with(&before, &src, x, len, &|_| {}));
    let one = F128::new(1, 0);
    let honest = skip_entries(&before, &src[x..x + len]);
    let flags = honest["ss_skf"][0].clone();
    let mut st = Stream::<11>::default();
    st.absorb(&before);
    let q = vault_step::successor_stream::skipped(st.n, len as u64).1;
    assert!(q >= 8, "a skip of several subtrees: {q} chunks");
    // Each hinted value changed: the state's slots, or the chunks after them, are another stream's.
    for (j, f) in flags.iter().enumerate() {
        if *f == one {
            let changed = move |w: &mut Entries| {
                let c = &mut w.get_mut("ss_skh").expect("the values")[0][2 * j];
                *c = *c + one;
            };
            assert!(skip_with(&before, &src, x, len, &changed).is_err(), "subtree {j}'s value changed");
        }
    }
    // q one more (the last byte would be in no compressed chunk), one less or two more (the chunks do not add up).
    for q2 in [q + 1, q - 1, q + 2] {
        let set = move |w: &mut Entries| w.insert("ss_skq".to_string(), vec![vec![gp(q2)]]).map_or((), drop);
        assert!(skip_with(&before, &src, x, len, &set).is_err(), "q = {q2}, not {q}");
    }
    // A flag moved to a neighbouring level, or a flag of 2 rather than a bit.
    for j in 0..flags.len() {
        if flags[j] != one {
            continue;
        }
        for k in [j + 1, j.wrapping_sub(1)] {
            if k < flags.len() && flags[k] != one {
                let mut moved = flags.clone();
                moved[j] = F128::new(0, 0);
                moved[k] = one;
                let set = move |w: &mut Entries| w.insert("ss_skf".to_string(), vec![moved.clone()]).map_or((), drop);
                assert!(skip_with(&before, &src, x, len, &set).is_err(), "flag {j} moved to {k}");
            }
        }
    }
    let two = |w: &mut Entries| w.get_mut("ss_skf").expect("the flags")[0][0] = F128::new(2, 0);
    assert!(skip_with(&before, &src, x, len, &two).is_err(), "a flag of 2");
    // No chunk skipped is ss_run, and the same state: q = 0 and no further hints.
    let plain = |w: &mut Entries| {
        w.insert("ss_skq".to_string(), vec![vec![gp(0)]]);
        w.remove("ss_skf");
        w.remove("ss_skh");
    };
    must("no chunk skipped", skip_with(&before, &src, x, len, &plain));
    // Other bytes under a skipped chunk, with the hints of the real ones: the real bytes' state (nothing reads them).
    let mut under = src.clone();
    under[x + len / 2] ^= 1;
    must("other bytes under a skipped chunk, the real bytes' hints", skip_of(&before, &under, &src, x, len, &|_| {}));
    // A changed byte in the last chunk, which is compressed: not the real bytes' state.
    let mut end = src.clone();
    end[x + len - 1] ^= 1;
    assert!(skip_of(&before, &end, &src, x, len, &|_| {}).is_err(), "a changed byte in the last chunk");
}
