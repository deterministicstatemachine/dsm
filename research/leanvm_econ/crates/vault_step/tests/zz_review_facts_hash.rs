//! Review tests (independent soundness review of fx_hash1 / fx_hash2 / fx_edge / fx_inner / fx_chunk16s and their
//! three callers in guests/econ_final.py), and the same for fx_hash3 and the release leaf (fx_release), which reads
//! one copy of the release at four alignments.
//!
//! Part A, the helpers alone, at each caller's constants, on random bytes. A message is modelled here from BLAKE3's
//! definition, not from the guest: chunk c is "inner" when it lies wholly in one source, else "edge"; the edge
//! chunks' cells are the small buffer's, one chunk after another; an edge chunk's byte p is the buffer's byte XOR
//! the source's byte p - a where a source lies; an inner chunk's byte p is the source's byte p - a. Every chunk's
//! chaining value the guest makes is compared with the blake3 crate's for that message. The small buffer is exactly
//! as long as the model says is read, a buffer of random cells follows it, and the run must read no unwritten cell.
//!
//! Part B, the callers themselves (fx_authority, ef_carry, fx_release) on Core's vectors, and the successor leaf the
//! facts node now calls in place of fx_successor (guests/succ_seg.py, ss_segment as one segment that is the first
//! and the last) on the same two evidences fx_successor was reviewed on, with no authority policy (t = 0) and with
//! an OnlineChecked one (t = 74): the honest run, the run on changed evidence, and hints changed one cell or byte
//! at a time. The successor leaf hints one copy of the evidence's cells, so what was a region byte or a unit there
//! is a byte or a cell of that copy here.
mod common;

use lean_vm_core::cpu::execute;
use primitives::field::F128;
use std::sync::OnceLock;

use blake3::hazmat::HasherExt;
use vault_step::econ::{debit_step, vector_fields, vector_steps, Claim, StepInputs};
use vault_step::econ_final_program as efp;
use vault_step::program::{cell, cells, gp, Witness};
use vault_step::reference::{h, D32};
use vault_step::successor_seg_program as sp;

const STEPS: &[u8] =
    include_bytes!("../../../../../dsm_client/deterministic_state_machine/dsm/tests/vectors/economic_debit_step.bin");
const ONLINE: &[u8] = include_bytes!(
    "../../../../../dsm_client/deterministic_state_machine/dsm/tests/vectors/economic_debit_online_checked.bin"
);

struct Rng(u64);
impl Rng {
    fn byte(&mut self) -> u8 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 24) as u8
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.byte()).collect()
    }
}

/// The program's functions with another main.
fn program_with(main: &str) -> isa::Program {
    let all = efp::source();
    let at = all.rfind("\ndef main():").expect("the finality program's main");
    let source = format!("{}\n{main}", &all[..at]);
    let ast = zkdsl_compiler::parse_with_replacements(&source, &efp::placeholders()).expect("the review program parses");
    isa::Program::from(zkdsl_compiler::compile(&ast))
}

// ============================================================================================ part A

/// A message of `ln` bytes with sources `(a, n)`: n cells from byte a.
#[derive(Clone)]
struct Cfg {
    name: String,
    ln: usize,
    srcs: Vec<(usize, usize)>,
    /// A block two sources lie in reads the first of them, and the second's bytes in it are the small buffer's
    /// (fx_hash3, the release's address). Without it a byte is its source's wherever a source holds it.
    first_in_block: bool,
}

fn cfgs() -> Vec<Cfg> {
    let sig = vault_step::spx::SIG_BYTES / 16;
    assert_eq!(sig, 3116);
    let au = vault_step::econ::TAG_AUTHORITY_EVIDENCE.len() + 1;
    let su = vault_step::econ::TAG_SUCCESSOR_EVIDENCE.len() + 1;
    let od = vault_step::econ::TAG_OPERATION_DIGEST.len() + 1;
    let tip = vault_step::econ::TAG_CHAIN_TIP.len() + 1 + 96 + 4;
    assert_eq!((au, su, od, tip), (35, 39, 37, 130));
    let mut out = vec![
        // The merge's claim id: the entry tag (25 bytes and a zero byte), the claim; its signature to the end.
        Cfg { name: "merge".into(), ln: 26 + efp::CLAIM_BYTES, srcs: vec![(26 + efp::CLAIM_SIG_AT, sig)], first_in_block: false },
        Cfg {
            name: "authority".into(),
            ln: au + efp::AUTHORITY_BYTES,
            srcs: vec![(au + efp::AUTHORITY_SIG_AT[0], sig), (au + efp::AUTHORITY_SIG_AT[1], sig)],
            first_in_block: false,
        },
    ];
    for t in efp::SUCCESSOR_TAILS {
        // The constants fx_successor called the helpers with, before the facts node read successor evidence with
        // guests/succ_seg.py: no caller has them now, and the helpers are still held to them here.
        // The operation's signature starts at the operation's byte 213; the units are its bytes 6 .. 49,846.
        out.push(Cfg { name: format!("digest t={t}"), ln: od + 50_069 + t, srcs: vec![(od + 219, 3115)], first_in_block: false });
        out.push(Cfg { name: format!("tip t={t}"), ln: tip + 50_069 + t + 4 + 32 + 1, srcs: vec![(tip + 219, 3115)], first_in_block: false });
        out.push(Cfg {
            name: format!("evidence t={t}"),
            ln: su + efp::SUCCESSOR_BYTES + t,
            srcs: vec![(su + 106 + 219, 3115), (su + efp::SUCCESSOR_SIG_AT + t, sig)],
            first_in_block: false,
        });
    }
    // What the guest's call sites state, as read there (the last six as fx_successor's stated them).
    let stated: Vec<(usize, Vec<(usize, usize)>)> = vec![
        (50_195, vec![(339, 3116)]),
        (100_329, vec![(355, 3116), (50_362, 3116)]),
        (50_106, vec![(256, 3115)]),
        (50_236, vec![(349, 3115)]),
        (100_142, vec![(364, 3115), (50_286, 3116)]),
        (50_180, vec![(256, 3115)]),
        (50_310, vec![(349, 3115)]),
        (100_216, vec![(364, 3115), (50_360, 3116)]),
    ];
    for (c, s) in out.iter().zip(&stated) {
        assert_eq!((c.ln, &c.srcs), (s.0, &s.1), "{}", c.name);
    }
    out
}

impl Cfg {
    fn chunks(&self) -> usize {
        self.ln.div_ceil(1024)
    }
    fn inner(&self, c: usize) -> bool {
        self.srcs.iter().any(|&(a, n)| a <= 1024 * c && 1024 * (c + 1) <= a + 16 * n)
    }
    /// The blocks of chunk c.
    fn blocks(&self, c: usize) -> usize {
        (self.ln.min(1024 * (c + 1)) - 1024 * c).div_ceil(64)
    }
    /// The small buffer's cells: four a block of every edge chunk.
    fn own_cells(&self) -> usize {
        (0..self.chunks()).filter(|&c| !self.inner(c)).map(|c| 4 * self.blocks(c)).sum()
    }
}

struct Case {
    own: Vec<u8>,
    srcs: Vec<Vec<u8>>,
    msg: Vec<u8>,
}

/// What the padding past the message's end holds in the small buffer.
#[derive(Clone, Copy, PartialEq)]
enum Pad {
    Zero,
    /// One non-zero byte, the first past the end.
    First,
    /// One non-zero byte, the last of the last block.
    Last,
}

fn case(cfg: &Cfg, seed: u64, pad: Pad, zero_under: bool) -> Case {
    let mut rng = Rng(seed | 1);
    let srcs: Vec<Vec<u8>> = cfg.srcs.iter().map(|&(_, n)| rng.bytes(16 * n)).collect();
    let src_at = |p: usize| -> Option<u8> {
        if cfg.first_in_block {
            let block = 64 * (p / 64);
            let ((a, n), b) = cfg.srcs.iter().zip(&srcs).find(|((a, n), _)| *a < block + 64 && block < a + 16 * n)?;
            return (*a <= p && p < a + 16 * n).then(|| b[p - a]);
        }
        cfg.srcs.iter().zip(&srcs).find(|((a, n), _)| *a <= p && p < a + 16 * n).map(|((a, _), b)| b[p - a])
    };
    let mut msg = vec![0u8; cfg.ln];
    let mut own = Vec::new();
    for c in 0..cfg.chunks() {
        if cfg.inner(c) {
            for (p, m) in msg.iter_mut().enumerate().take(1024 * (c + 1)).skip(1024 * c) {
                *m = src_at(p).expect("an inner chunk is the source's");
            }
            continue;
        }
        let end = 1024 * c + 64 * cfg.blocks(c);
        for p in 1024 * c..end {
            let o = if p < cfg.ln {
                let r = rng.byte();
                if zero_under && src_at(p).is_some() { 0 } else { r }
            } else if (pad == Pad::First && p == cfg.ln) || (pad == Pad::Last && p == end - 1) {
                1
            } else {
                0
            };
            own.push(o);
            if p < cfg.ln {
                msg[p] = o ^ src_at(p).map_or(0, |b| b);
            }
        }
    }
    assert_eq!(own.len(), 16 * cfg.own_cells());
    Case { own, srcs, msg }
}

/// Chunk c's chaining value in the message, from the blake3 crate.
fn chunk_cv(msg: &[u8], c: usize) -> D32 {
    let mut hasher = blake3::Hasher::new();
    hasher.set_input_offset(1024 * c as u64);
    hasher.update(&msg[1024 * c..msg.len().min(1024 * (c + 1))]);
    hasher.finalize_non_root()
}

fn harness_main(list: &[Cfg]) -> String {
    let mut s = String::from(
        r#"
def t_h1(ln: Const, a1: Const, n1: Const, pcn: Const):
    pc = HeapBuf(GEN ** pcn)
    gd = HeapBuf(GEN ** 8)
    ch = HeapBuf(GEN ** (2 * ((ln + 1023) // 1024)))
    ct = HeapBuf(GEN ** ((ln + 1023) // 1024))
    wt = HeapBuf(GEN ** (2 * ((ln + 1023) // 1024)))
    mk = HeapBuf(GEN ** ((ln + 1023) // 1024))
    hint_witness(pc[0:pcn], "t_own")
    hint_witness(gd[0:8], "t_guard")
    hint_witness(wt[0:2 * ((ln + 1023) // 1024)], "t_want")
    hint_witness(mk[0:(ln + 1023) // 1024], "t_mask")
    for c in unroll(0, (ln + 1023) // 1024):
        ct[GEN ** c] = c
    s1 = fx_srcbuf(n1)
    hint_witness(s1[4:4 + n1], "t_src")
    fx_hash1(pc, ch, ct, ln, s1, a1, n1)
    for c in unroll(0, (ln + 1023) // 1024):
        d0 = (ch[GEN ** (2 * c)] + wt[GEN ** (2 * c)]) * mk[GEN ** c]
        d1 = (ch[GEN ** (2 * c + 1)] + wt[GEN ** (2 * c + 1)]) * mk[GEN ** c]
        assert d0 == 0
        assert d1 == 0
    return


def t_h2(ln: Const, a1: Const, n1: Const, a2: Const, n2: Const, pcn: Const):
    pc = HeapBuf(GEN ** pcn)
    gd = HeapBuf(GEN ** 8)
    ch = HeapBuf(GEN ** (2 * ((ln + 1023) // 1024)))
    ct = HeapBuf(GEN ** ((ln + 1023) // 1024))
    wt = HeapBuf(GEN ** (2 * ((ln + 1023) // 1024)))
    mk = HeapBuf(GEN ** ((ln + 1023) // 1024))
    hint_witness(pc[0:pcn], "t_own")
    hint_witness(gd[0:8], "t_guard")
    hint_witness(wt[0:2 * ((ln + 1023) // 1024)], "t_want")
    hint_witness(mk[0:(ln + 1023) // 1024], "t_mask")
    for c in unroll(0, (ln + 1023) // 1024):
        ct[GEN ** c] = c
    s1 = fx_srcbuf(n1)
    hint_witness(s1[4:4 + n1], "t_src")
    s2 = fx_srcbuf(n2)
    hint_witness(s2[4:4 + n2], "t_src")
    fx_hash2(pc, ch, ct, ln, s1, a1, n1, s2, a2, n2)
    for c in unroll(0, (ln + 1023) // 1024):
        d0 = (ch[GEN ** (2 * c)] + wt[GEN ** (2 * c)]) * mk[GEN ** c]
        d1 = (ch[GEN ** (2 * c + 1)] + wt[GEN ** (2 * c + 1)]) * mk[GEN ** c]
        assert d0 == 0
        assert d1 == 0
    return


def t_h3(ln: Const, a1: Const, n1: Const, a2: Const, n2: Const, a3: Const, n3: Const, pcn: Const):
    pc = HeapBuf(GEN ** pcn)
    gd = HeapBuf(GEN ** 8)
    ch = HeapBuf(GEN ** (2 * ((ln + 1023) // 1024)))
    ct = HeapBuf(GEN ** ((ln + 1023) // 1024))
    wt = HeapBuf(GEN ** (2 * ((ln + 1023) // 1024)))
    mk = HeapBuf(GEN ** ((ln + 1023) // 1024))
    hint_witness(pc[0:pcn], "t_own")
    hint_witness(gd[0:8], "t_guard")
    hint_witness(wt[0:2 * ((ln + 1023) // 1024)], "t_want")
    hint_witness(mk[0:(ln + 1023) // 1024], "t_mask")
    for c in unroll(0, (ln + 1023) // 1024):
        ct[GEN ** c] = c
    s1 = fx_srcbuf(n1)
    hint_witness(s1[4:4 + n1], "t_src")
    s2 = fx_srcbuf(n2)
    hint_witness(s2[4:4 + n2], "t_src")
    s3 = fx_srcbuf(n3)
    hint_witness(s3[4:4 + n3], "t_src")
    fx_hash3(pc, ch, ct, ln, s1, a1, n1, s2, a2, n2, s3, a3, n3)
    for c in unroll(0, (ln + 1023) // 1024):
        d0 = (ch[GEN ** (2 * c)] + wt[GEN ** (2 * c)]) * mk[GEN ** c]
        d1 = (ch[GEN ** (2 * c + 1)] + wt[GEN ** (2 * c + 1)]) * mk[GEN ** c]
        assert d0 == 0
        assert d1 == 0
    return


def main():
"#,
    );
    for c in list {
        match c.srcs.as_slice() {
            [(a1, n1)] => s.push_str(&format!("    t_h1({}, {a1}, {n1}, {})\n", c.ln, c.own_cells())),
            [(a1, n1), (a2, n2)] => {
                s.push_str(&format!("    t_h2({}, {a1}, {n1}, {a2}, {n2}, {})\n", c.ln, c.own_cells()))
            }
            [(a1, n1), (a2, n2), (a3, n3)] => {
                s.push_str(&format!("    t_h3({}, {a1}, {n1}, {a2}, {n2}, {a3}, {n3}, {})\n", c.ln, c.own_cells()))
            }
            _ => panic!("one, two or three sources"),
        }
    }
    s.push_str("    return\n");
    s
}

fn harness() -> &'static isa::Program {
    static P: OnceLock<isa::Program> = OnceLock::new();
    P.get_or_init(|| program_with(&harness_main(&cfgs())))
}

#[derive(Default)]
struct Streams(Vec<(String, Vec<Vec<F128>>)>);
impl Streams {
    fn push(&mut self, name: &str, entry: Vec<F128>) {
        match self.0.iter_mut().find(|(n, _)| n == name) {
            Some((_, e)) => e.push(entry),
            None => self.0.push((name.to_string(), vec![entry])),
        }
    }
}

fn byte_cells(b: &[u8]) -> Vec<F128> {
    assert_eq!(b.len() % 16, 0);
    b.chunks(16).map(cell).collect()
}

/// Run the harness over every configuration: `cases[i]` the bytes, `want[i]` the chaining values stated, `mask[i]`
/// which chunks are compared. Ok(the unwritten cells read), or the failure.
fn run_harness(cases: &[Case], want: &[Vec<D32>], mask: &[Vec<bool>]) -> Result<usize, String> {
    run_harness_of(harness(), cases, want, mask)
}

fn run_harness_of(p: &isa::Program, cases: &[Case], want: &[Vec<D32>], mask: &[Vec<bool>]) -> Result<usize, String> {
    let mut w = Streams::default();
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    for ((case, want), mask) in cases.iter().zip(want).zip(mask) {
        w.push("t_own", byte_cells(&case.own));
        w.push("t_guard", byte_cells(&rng.bytes(128)));
        w.push("t_want", want.iter().flat_map(cells).collect());
        w.push("t_mask", mask.iter().map(|&m| F128::new(u64::from(m), 0)).collect());
        for s in &case.srcs {
            w.push("t_src", byte_cells(s));
        }
    }
    execute(p, &w.0, [F128::new(0, 0); 2]).map(|e| e.unconstrained_reads.len()).map_err(|e| format!("{e:?}"))
}

fn all_cvs(cfg: &Cfg, case: &Case) -> Vec<D32> {
    (0..cfg.chunks()).map(|c| chunk_cv(&case.msg, c)).collect()
}

/// Which chunks of each configuration the guest's value differs from the model's in: found one configuration and one
/// chunk at a time, only when the whole run fails.
fn mismatches(cfgs: &[Cfg], cases: &[Case], want: &[Vec<D32>]) -> Vec<(String, usize)> {
    mismatches_of(harness(), cfgs, cases, want)
}

fn mismatches_of(p: &isa::Program, cfgs: &[Cfg], cases: &[Case], want: &[Vec<D32>]) -> Vec<(String, usize)> {
    let mut bad = Vec::new();
    for (i, cfg) in cfgs.iter().enumerate() {
        let only = |pick: &dyn Fn(usize) -> bool| -> Vec<Vec<bool>> {
            cfgs.iter().enumerate().map(|(j, c)| (0..c.chunks()).map(|k| j == i && pick(k)).collect()).collect()
        };
        if run_harness_of(p, cases, want, &only(&|_| true)).is_ok() {
            continue;
        }
        for k in 0..cfg.chunks() {
            if run_harness_of(p, cases, want, &only(&|x| x == k)).is_err() {
                bad.push((cfg.name.clone(), k));
            }
        }
    }
    bad
}

/// Q1, Q2, Q4, at each caller's constants: every chunk's chaining value is BLAKE3's for the modelled message, with
/// the small buffer random everywhere inside the message (under the sources too, so the XOR of the two reads is
/// exercised), and no unwritten cell is read.
#[test]
fn zz_every_chunk_is_blake3s_for_the_modelled_message() {
    let cfgs = cfgs();
    eprintln!("small buffers (cells): {:?}", cfgs.iter().map(|c| (c.name.as_str(), c.own_cells())).collect::<Vec<_>>());
    for seed in [1u64, 2] {
        for zero_under in [false, true] {
            let cases: Vec<Case> = cfgs.iter().enumerate().map(|(i, c)| case(c, 1000 * seed + i as u64, Pad::Zero, zero_under)).collect();
            let want: Vec<Vec<D32>> = cfgs.iter().zip(&cases).map(|(c, k)| all_cvs(c, k)).collect();
            let mask: Vec<Vec<bool>> = cfgs.iter().map(|c| vec![true; c.chunks()]).collect();
            match run_harness(&cases, &want, &mask) {
                Ok(unwritten) => assert_eq!(unwritten, 0, "unwritten cells read (seed {seed}, zero_under {zero_under})"),
                Err(e) => panic!(
                    "seed {seed}, zero_under {zero_under}: {e}\nchunks that differ: {:?}",
                    mismatches(&cfgs, &cases, &want)
                ),
            }
            // The whole message's hash, from the chunk values by the tree the callers build, is not rebuilt here:
            // the callers' trees are unchanged by the diff and are exercised in part B.
        }
    }
}

/// The comparison has teeth: one changed bit of one stated chaining value, anywhere, fails the run; and the chunk
/// found is the one changed.
#[test]
fn zz_a_wrong_chaining_value_is_found() {
    let cfgs = cfgs();
    let cases: Vec<Case> = cfgs.iter().enumerate().map(|(i, c)| case(c, 77 + i as u64, Pad::Zero, false)).collect();
    let honest: Vec<Vec<D32>> = cfgs.iter().zip(&cases).map(|(c, k)| all_cvs(c, k)).collect();
    let mask: Vec<Vec<bool>> = cfgs.iter().map(|c| vec![true; c.chunks()]).collect();
    for (i, k) in [(0usize, 0usize), (0, 48), (1, 49), (4, 97), (7, 50)] {
        let mut want = honest.clone();
        want[i][k][31] ^= 0x80;
        assert!(run_harness(&cases, &want, &mask).is_err(), "configuration {i} chunk {k}");
        assert_eq!(mismatches(&cfgs, &cases, &want), vec![(cfgs[i].name.clone(), k)]);
    }
}

/// Q2, the cells past the message's end: a non-zero byte there in the small buffer changes the last chunk's value
/// (the instruction hashes the 64 bytes it is given), so those cells are live and each caller must write them zero.
/// A configuration whose message ends with a block of 64 bytes has no such byte and is skipped.
#[test]
fn zz_the_bytes_past_the_end_are_hashed() {
    let cfgs = cfgs();
    for pad in [Pad::First, Pad::Last] {
        let cases: Vec<Case> = cfgs.iter().enumerate().map(|(i, c)| case(c, 500 + i as u64, pad, false)).collect();
        let want: Vec<Vec<D32>> = cfgs.iter().zip(&cases).map(|(c, k)| all_cvs(c, k)).collect();
        let bad = mismatches(&cfgs, &cases, &want);
        let expect: Vec<(String, usize)> =
            cfgs.iter().filter(|c| c.ln % 64 != 0 && !c.inner(c.chunks() - 1)).map(|c| (c.name.clone(), c.chunks() - 1)).collect();
        assert_eq!(bad, expect);
        assert_eq!(expect.len(), cfgs.len(), "every configuration ends inside a block of an edge chunk");
    }
}

/// Q5: the blocks each source's bytes lie in are disjoint, at every caller's constants (fx_edge reads one source a
/// block); and by how many bytes.
#[test]
fn zz_no_block_holds_two_sources() {
    for c in cfgs() {
        if let [(a1, n1), (a2, _)] = c.srcs.as_slice() {
            let last1 = (a1 + 16 * n1 - 1) / 64;
            let first2 = a2 / 64;
            eprintln!("{}: source 1 ends in block {last1}, source 2 starts in block {first2}, {} bytes between", c.name, a2 - (a1 + 16 * n1));
            assert!(last1 < first2, "{}", c.name);
        }
    }
}

/// Q5, two sources in one block (no caller has this): a message whose second source starts 12 bytes after the first
/// ends, both in block 33. fx_edge reads one source a block, so fx_hash2 refuses the layout: no run completes,
/// whatever chunk values are stated.
#[test]
fn zz_two_sources_in_one_block_are_refused() {
    let cfg = Cfg { name: "two in a block".into(), ln: 4300, srcs: vec![(100, 128), (2160, 128)], first_in_block: false };
    assert_eq!(((100 + 2048 - 1) / 64, 2160 / 64), (33, 33));
    let p = program_with(&harness_main(std::slice::from_ref(&cfg)));
    let k = case(&cfg, 4242, Pad::Zero, false);
    let honest = vec![all_cvs(&cfg, &k)];
    for only in 0..5 {
        let m = vec![(0..5).map(|c| c == only).collect::<Vec<bool>>()];
        assert!(run_harness_of(&p, std::slice::from_ref(&k), &honest, &m).is_err(), "chunk {only}");
    }
    let mut dropped = k.msg.clone();
    for (p, b) in dropped.iter_mut().enumerate().take(2176).skip(2160) {
        *b ^= k.srcs[1][p - 2160];
    }
    let other = Case { own: k.own.clone(), srcs: k.srcs.clone(), msg: dropped };
    let want = vec![all_cvs(&cfg, &other)];
    assert!(run_harness_of(&p, std::slice::from_ref(&other), &want, &[vec![true; 5]]).is_err(), "the second source left out");
}

// ------------------------------------------------------------------------------------ part A, the release's four

/// The release's four messages, as fx_release's call sites state them: the entry's evidence's address, the entry's
/// signing message, the body's signing message, the release's address. One run of 6,265 cells in all four, at four
/// alignments; the entry's signature in the last two; the release's in the last.
fn release_cfgs() -> Vec<Cfg> {
    use vault_step::econ::{TAG_AUTHORITY_EVIDENCE, TAG_DIRECTORY_ENTRY, TAG_RELEASE, TAG_RELEASE_SIGN};
    let sig = vault_step::spx::SIG_BYTES / 16;
    let (cells, n) = efp::ReleaseLayout::NARROWEST.cells();
    // The address's message: the tag and a zero byte, then the envelope. The body from the envelope's byte 4, the
    // entry's body from 327, its evidence from 1,722 (crate::econ_final_program::release_fact_unchecked's ranges).
    let ad = TAG_RELEASE.len() + 1;
    let at = |tag: &[u8], from: usize, a: usize| a + tag.len() + 1 - (ad + from);
    let (es, rs) = (ad + efp::RELEASE_ENTRY_SIG_AT, ad + efp::RELEASE_SIG_AT);
    let out = vec![
        Cfg {
            name: "release evidence".into(),
            ln: TAG_AUTHORITY_EVIDENCE.len() + 1 + efp::AUTHORITY_EVIDENCE_BYTES,
            srcs: vec![(at(TAG_AUTHORITY_EVIDENCE, 1722, cells), n)],
            first_in_block: false,
        },
        Cfg {
            name: "release entry".into(),
            ln: TAG_DIRECTORY_ENTRY.len() + 1 + (102_148 - 327),
            srcs: vec![(at(TAG_DIRECTORY_ENTRY, 327, cells), n)],
            first_in_block: false,
        },
        Cfg {
            name: "release body".into(),
            ln: TAG_RELEASE_SIGN.len() + 1 + (152_008 - 4),
            srcs: vec![(at(TAG_RELEASE_SIGN, 4, cells), n), (at(TAG_RELEASE_SIGN, 4, es), sig)],
            first_in_block: false,
        },
        Cfg {
            name: "release address".into(),
            ln: ad + efp::ReleaseLayout::NARROWEST.bytes(),
            srcs: vec![(cells, n), (es, sig), (rs, sig)],
            first_in_block: true,
        },
    ];
    // What the guest's call sites state, as read there.
    let stated: Vec<(usize, Vec<(usize, usize)>)> = vec![
        (100_329, vec![(59, 6265)]),
        (101_851, vec![(1449, 6265)]),
        (152_039, vec![(1777, 6265), (102_183, 3116)]),
        (201_898, vec![(1776, 6265), (102_182, 3116), (152_042, 3116)]),
    ];
    for (c, s) in out.iter().zip(&stated) {
        assert_eq!((c.ln, &c.srcs), (s.0, &s.1), "{}", c.name);
    }
    out
}

fn release_harness() -> &'static isa::Program {
    static P: OnceLock<isa::Program> = OnceLock::new();
    P.get_or_init(|| program_with(&harness_main(&release_cfgs())))
}

/// The release's four messages on random bytes, at fx_release's constants: every chunk's chaining value is BLAKE3's
/// for the modelled message, the small buffer random everywhere inside the message or zero under what a block reads
/// in place, and no unwritten cell is read. The shifts are four: the cells at 5, 7, 15 and 0 bytes into a cell.
#[test]
fn zz_release_every_chunk_is_blake3s_for_the_modelled_message() {
    let cfgs = release_cfgs();
    assert_eq!(cfgs.iter().map(|c| (16 - c.srcs[0].0 % 16) % 16).collect::<Vec<_>>(), [5, 7, 15, 0]);
    assert_eq!(cfgs.iter().map(Cfg::own_cells).collect::<Vec<_>>(), [128, 160, 224, 268], "the small buffers fx_release allocates");
    for seed in [1u64, 2] {
        for zero_under in [false, true] {
            let cases: Vec<Case> = cfgs.iter().enumerate().map(|(i, c)| case(c, 9000 * seed + i as u64, Pad::Zero, zero_under)).collect();
            let want: Vec<Vec<D32>> = cfgs.iter().zip(&cases).map(|(c, k)| all_cvs(c, k)).collect();
            let mask: Vec<Vec<bool>> = cfgs.iter().map(|c| vec![true; c.chunks()]).collect();
            match run_harness_of(release_harness(), &cases, &want, &mask) {
                Ok(unwritten) => assert_eq!(unwritten, 0, "unwritten cells read (seed {seed}, zero_under {zero_under})"),
                Err(e) => panic!(
                    "seed {seed}, zero_under {zero_under}: {e}\nchunks that differ: {:?}",
                    mismatches_of(release_harness(), &cfgs, &cases, &want)
                ),
            }
        }
    }
}

/// The comparison has teeth there too: one changed bit of one stated chaining value fails the run, and the chunk
/// found is the one changed. And the bytes past each message's end are hashed: a non-zero byte there in the small
/// buffer changes the last chunk's value, so fx_release must write those cells zero.
#[test]
fn zz_release_a_wrong_chaining_value_is_found() {
    let cfgs = release_cfgs();
    let p = release_harness();
    let cases: Vec<Case> = cfgs.iter().enumerate().map(|(i, c)| case(c, 311 + i as u64, Pad::Zero, false)).collect();
    let honest: Vec<Vec<D32>> = cfgs.iter().zip(&cases).map(|(c, k)| all_cvs(c, k)).collect();
    let mask: Vec<Vec<bool>> = cfgs.iter().map(|c| vec![true; c.chunks()]).collect();
    for (i, k) in [(0usize, 97usize), (1, 99), (2, 148), (3, 99), (3, 148), (3, 197)] {
        let mut want = honest.clone();
        want[i][k][0] ^= 1;
        assert!(run_harness_of(p, &cases, &want, &mask).is_err(), "configuration {i} chunk {k}");
        assert_eq!(mismatches_of(p, &cfgs, &cases, &want), vec![(cfgs[i].name.clone(), k)]);
    }
    for pad in [Pad::First, Pad::Last] {
        let cases: Vec<Case> = cfgs.iter().enumerate().map(|(i, c)| case(c, 640 + i as u64, pad, false)).collect();
        let want: Vec<Vec<D32>> = cfgs.iter().zip(&cases).map(|(c, k)| all_cvs(c, k)).collect();
        let expect: Vec<(String, usize)> = cfgs.iter().map(|c| (c.name.clone(), c.chunks() - 1)).collect();
        assert_eq!(mismatches_of(p, &cfgs, &cases, &want), expect);
    }
}

/// The release's address is the one message with two sources in a block: the entry's signature ends, and the
/// release's begins four bytes later, in block 2,375 (chunk 148). That block reads the entry's signature in place;
/// the release signature's 22 bytes in it are the small buffer's, and its cells are read in place from the next
/// block on. So, in the model and in the guest alike: a byte of the small buffer under those 22 changes chunk 148;
/// a byte of the release signature's source among its first 22 changes nothing; its byte 22 changes chunk 148.
/// The body's message, and the address's first two sources, have no such block.
#[test]
fn zz_release_address_reads_its_shared_block_from_the_entrys_signature() {
    let cfgs = release_cfgs();
    for c in &cfgs {
        for w in c.srcs.windows(2) {
            let (last, first) = ((w[0].0 + 16 * w[0].1 - 1) / 64, w[1].0 / 64);
            eprintln!("{}: a source ends in block {last}, the next starts in block {first}, {} bytes between", c.name, w[1].0 - (w[0].0 + 16 * w[0].1));
            assert_eq!(last == first, c.name == "release address" && w[1].0 == 152_042, "{}", c.name);
        }
    }
    let a = &cfgs[3];
    assert_eq!(((a.srcs[1].0 + 16 * a.srcs[1].1 - 1) / 64, a.srcs[2].0 / 64, a.srcs[2].0 - (a.srcs[1].0 + 16 * a.srcs[1].1)), (2375, 2375, 4));
    let p = release_harness();
    let honest: Vec<Case> = cfgs.iter().enumerate().map(|(i, c)| case(c, 7100 + i as u64, Pad::Zero, false)).collect();
    let want: Vec<Vec<D32>> = cfgs.iter().zip(&honest).map(|(c, k)| all_cvs(c, k)).collect();
    let mask: Vec<Vec<bool>> = cfgs.iter().map(|c| vec![true; c.chunks()]).collect();
    assert_eq!(run_harness_of(p, &honest, &want, &mask), Ok(0));
    let changed = |own_at: Option<usize>, src_at: Option<usize>| -> Result<usize, String> {
        let mut cases: Vec<Case> = cfgs.iter().enumerate().map(|(i, c)| case(c, 7100 + i as u64, Pad::Zero, false)).collect();
        if let Some(at) = own_at {
            cases[3].own[at] ^= 1;
        }
        if let Some(at) = src_at {
            cases[3].srcs[2][at] ^= 1;
        }
        run_harness_of(p, &cases, &want, &mask)
    };
    // The small buffer holds chunks 0, 1, 99, 148 and 197: chunk 148's block 7 is its bytes 64 (3 * 16 + 7 * 4) on.
    let block = 16 * 64 * 3 + 64 * 7;
    for at in 42..64 {
        assert!(changed(Some(block + at), None).is_err(), "small buffer byte {at} of the shared block");
    }
    for at in 0..22 {
        assert_eq!(changed(None, Some(at)), Ok(0), "the release signature's byte {at} is not read in place");
    }
    for at in [22usize, 23, 31, 32, 85, 86] {
        assert!(changed(None, Some(at)).is_err(), "the release signature's byte {at} is read in place");
    }
}

// ============================================================================================ part B

fn tabs() -> &'static str {
    "    tabs = StackBuf(TAB_CELLS)\n    assert addr(tabs) == TAB\n    sx_tab_fill0(tabs)\n    sx_tab_fill123(tabs)\n"
}

fn publish() -> &'static str {
    "    pub = GEN ** 0\n    pub[1] = f[0]\n    pub[GEN] = f[1]\n    return\n"
}

fn authority_program() -> &'static isa::Program {
    static P: OnceLock<isa::Program> = OnceLock::new();
    P.get_or_init(|| program_with(&format!("def main():\n{}    f = fx_authority()\n{}", tabs(), publish())))
}

/// The successor leaf as the facts node calls it: one segment that is the first and the last, its fact published.
/// One program for every layout (fx_successor was one program a tail).
fn successor_program() -> &'static isa::Program {
    static P: OnceLock<isa::Program> = OnceLock::new();
    P.get_or_init(|| {
        program_with(&format!(
            "def main():\n{}    zf, zl, zi0, zi1, zo0, zo1 = ss_segment()\n    assert zf == 1\n    assert zl == 1\n    \
             pub = GEN ** 0\n    pub[1] = zo0\n    pub[GEN] = zo1\n    return\n",
            tabs()
        ))
    })
}

fn with(witness: &Witness, stream: &str, entry: usize, change: impl Fn(&mut Vec<F128>)) -> Witness {
    let mut w = witness.clone();
    let s = w.iter_mut().find(|(name, _)| name == stream).expect("the stream");
    change(&mut s.1[entry]);
    w
}

/// Ok(unwritten cells read) or the failure, cut short.
fn run(p: &isa::Program, w: &Witness, public: [F128; 2]) -> Result<usize, String> {
    execute(p, w, public).map(|e| e.unconstrained_reads.len()).map_err(|e| {
        let e = format!("{e:?}");
        e[..e.len().min(200)].to_string()
    })
}

/// A byte hinted in the exponent (g^b), changed in its lowest bit.
fn flip_exp(e: &mut [F128], at: usize) {
    let b = (0..256u64).find(|&b| gp(b) == e[at]).expect("a byte in the exponent");
    e[at] = gp(b ^ 1);
}

// ------------------------------------------------------------------------------------ the authority

fn authority_evidence() -> Vec<u8> {
    vector_fields(STEPS).expect("the vector")["authority"].to_vec()
}

/// Core's authority evidence: the leaf states Core's fact and reads no unwritten cell.
#[test]
fn zz_authority_states_cores_fact() {
    let e = authority_evidence();
    let fact = efp::authority_fact_of(&e).expect("Core accepts its evidence");
    assert_eq!(fact, efp::authority_fact_unchecked(&e));
    assert_eq!(run(authority_program(), &efp::authority_hints(&e), cells(&fact)), Ok(0));
    // Another fact stated.
    let mut other = fact;
    other[0] ^= 1;
    assert!(run(authority_program(), &efp::authority_hints(&e), cells(&other)).is_err());
}

/// The region bytes that lie under a signature (the old code hashed them and bound them to the signature) are read
/// by nothing now: changed, the run still states Core's fact. The region bytes next to them are read: changed, the
/// run fails.
#[test]
fn zz_authority_region_bytes_under_and_beside_the_signatures() {
    let e = authority_evidence();
    let fact = cells(&efp::authority_fact_unchecked(&e));
    let w = efp::authority_hints(&e);
    let p = authority_program();
    // Message bytes: signature 1 at 355 .. 50,211, signature 2 at 50,362 .. 100,218; regions a 0.., b 50,208..,
    // c 100,208...
    let under: [(&str, Vec<usize>); 3] = [("au_a", (355..368).collect()), ("au_b", (0..3).chain(154..160).collect()), ("au_c", (0..10).collect())];
    for (stream, ats) in &under {
        for &at in ats {
            assert_eq!(run(p, &with(&w, stream, 0, |x| flip_exp(x, at)), fact), Ok(0), "{stream} byte {at} (under a signature)");
        }
    }
    let beside: [(&str, Vec<usize>); 3] = [("au_a", vec![352, 353, 354]), ("au_b", vec![3, 4, 15, 16, 143, 144, 152, 153]), ("au_c", vec![10, 11, 15, 16, 111, 112, 120])];
    for (stream, ats) in &beside {
        for &at in ats {
            assert!(run(p, &with(&w, stream, 0, |x| flip_exp(x, at)), fact).is_err(), "{stream} byte {at} (beside a signature)");
        }
    }
    // The padding after the message's end (region c's bytes 121 .. 128): a byte there is refused.
    for at in 121..128 {
        assert!(run(p, &with(&w, "au_c", 0, |x| x[at] = gp(1)), fact).is_err(), "au_c pad byte {at}");
    }
}

// ------------------------------------------------------------------------------------ the successor

struct Succ {
    evidence: Vec<u8>,
    key: [u8; vault_step::spx::PK_BYTES],
    signed: D32,
}

fn successor(t: usize) -> Succ {
    match t {
        0 => {
            let fields = vector_fields(STEPS).expect("the vector");
            let [a, _] = vector_steps(&fields).expect("two steps");
            let debit = debit_step(&a).expect("Core's step at 2");
            Succ { evidence: fields["successor"].to_vec(), key: debit.owed[3].key, signed: debit.owed[3].message }
        }
        74 => {
            let f = vector_fields(ONLINE).expect("the vector");
            let d32 = |name: &str| -> D32 { f[name].try_into().expect("32 bytes") };
            let inputs = StepInputs {
                network: f["network"],
                storage_set_id: d32("storage_set_id"),
                genesis: d32("genesis"),
                device: d32("device"),
                position_prev: u64::from_be_bytes(f["position_prev"].try_into().expect("8 bytes")),
                root_prev: d32("root_prev"),
                claim: f["claim"],
                manifest: f["manifest"],
                witness: f["witness"],
                successor: f["successor"],
                authority: f["authority"],
            };
            let debit = debit_step(&inputs).expect("Core's step at 2");
            Succ { evidence: f["successor"].to_vec(), key: debit.owed[3].key, signed: debit.owed[3].message }
        }
        _ => panic!("a tail the program is written for"),
    }
}

/// The chain tip over the evidence's fields, as Core's successor() makes it; the evidence carries it at 50,211 + t.
fn chain_tip(evidence: &[u8], t: usize) -> D32 {
    let op = &evidence[106..106 + 50_069 + t];
    let le = |n: usize| (n as u32).to_le_bytes();
    h(
        vault_step::econ::TAG_CHAIN_TIP,
        &[&evidence[2..34], &evidence[36..68], &evidence[70..102], &le(op.len()), op, &le(32), &evidence[50_177 + t..50_209 + t], &[0]],
    )
}

/// The leaf's hints for the evidence as one segment: the one copy of its cells (ss_src), the steps' arms, the
/// signer, the form of the fact, the check's streams.
fn succ_witness(s: &Succ, credit: bool) -> Witness {
    let plan = sp::Plan::new(&s.evidence, &[]);
    assert_eq!(plan.segments.len(), 1);
    let signer = sp::Signer { key: &s.key, signed: &s.signed, credit };
    let mut w = sp::Streams::default();
    plan.hints(&s.evidence, 0, &signer, &mut w);
    w.witness()
}

/// The hinted copy's first cell is cell 1 of the address's message M (tag, a zero byte, the evidence): M's byte b is
/// byte b % 16 of the copy's cell b / 16 - 1, sixteen cells an entry.
const SRC_C0: usize = 1;

/// The witness with M's byte `b` changed in the hinted copy by `bit`.
fn with_m_byte(w: &Witness, b: usize, bit: u8) -> Witness {
    let c = b / 16 - SRC_C0;
    let k = b % 16;
    let x = u64::from(bit);
    let d = if k < 8 { F128::new(x << (8 * k), 0) } else { F128::new(0, x << (8 * (k - 8))) };
    with(w, "ss_src", c / 16, |e| e[c % 16] = e[c % 16] + d)
}

/// How many of M's bytes the hinted copy holds from M's byte 16 * SRC_C0.
fn src_bytes(w: &Witness) -> usize {
    256 * w.iter().find(|(name, _)| name == "ss_src").expect("the copy").1.len()
}

/// Where the device's signature begins in M: its field's key and length are the four bytes before.
fn sig_at(t: usize) -> usize {
    39 + efp::SUCCESSOR_SIG_AT + t
}

/// Core's successor evidence, t = 0 and t = 74, each as a transfer's fact and as a credit's: the leaf states the
/// reference's fact and reads no unwritten cell.
#[test]
fn zz_successor_states_cores_fact() {
    for t in [0usize, 74] {
        let s = successor(t);
        assert_eq!(s.evidence.len(), efp::SUCCESSOR_BYTES + t);
        assert_eq!(chain_tip(&s.evidence, t), s.evidence[50_211 + t..50_243 + t], "the C the evidence carries");
        let fact = efp::successor_fact_unchecked(&s.evidence, &s.key, &s.signed);
        assert_eq!(run(successor_program(), &succ_witness(&s, false), cells(&fact)), Ok(0), "t = {t}");
        let credit = efp::credit_successor_fact_unchecked(&s.evidence, &s.key, &s.signed);
        assert_ne!(credit, fact);
        assert_eq!(run(successor_program(), &succ_witness(&s, true), cells(&credit)), Ok(0), "t = {t}: a credit's");
        assert!(run(successor_program(), &succ_witness(&s, true), cells(&fact)).is_err(), "t = {t}");
        assert!(run(successor_program(), &succ_witness(&s, false), cells(&credit)).is_err(), "t = {t}");
    }
}

/// What a credit's fact says of the operation, t = 0 and t = 74: the recipient device, the policy commit and the
/// amount's value, as the operation's bytes hold them, and nothing else of it. `owed` is the fact a carry would owe
/// of this evidence were everything but the operation's own fields the carry's: this evidence's address, chain tip,
/// operation digest, parent, key and signed digest, with the device, asset and amount of Core's operation (the
/// vector's, before any change).
///
/// - The operation naming another device or another amount (the chain tip recomputed): the leaf states the fact of
///   those bytes, naming that device or amount, and `owed` stated of them is refused.
/// - The operation naming another asset: the carried policy no longer hashes to the commit (ss_polend), and the leaf
///   takes the native token's commit alone (ss_native_only); nothing proves.
/// - The fields Core does not hold a payee's own operation to (the recipient genesis, the locked half of the
///   amount, the terms commitment, the policy's two ids) changed: the leaf states `owed`.
#[test]
fn zz_a_credits_fact_names_the_operations_device_asset_and_amount() {
    use vault_step::facts::credit_successor;
    const OP: usize = 106;
    for t in [0usize, 74] {
        let s = successor(t);
        let op = &s.evidence[OP..OP + 50_069 + t];
        let device: D32 = op[5..37].try_into().expect("32 bytes");
        let commit: D32 = op[97..129].try_into().expect("32 bytes");
        let amount = u64::from_le_bytes(op[77..85].try_into().expect("8 bytes"));
        assert_eq!(commit, efp::native_policy_commit());
        let p = successor_program();
        let retip = |e: &mut Vec<u8>| {
            let tip = chain_tip(e, t);
            e[50_211 + t..50_243 + t].copy_from_slice(&tip);
        };
        // The fact a carry owes of evidence `e`, its own fields the carry's, for `device`, `commit` and `amount`.
        let owed = |e: &[u8]| -> D32 {
            let od = h(vault_step::econ::TAG_OPERATION_DIGEST, &[&e[OP..OP + 50_069 + t]]);
            let parent: D32 = e[36..68].try_into().expect("32 bytes");
            credit_successor(
                &h(vault_step::econ::TAG_SUCCESSOR_EVIDENCE, &[e]),
                &chain_tip(e, t),
                &od,
                &parent,
                &s.key,
                &s.signed,
                &device,
                &commit,
                amount,
            )
        };
        let credit_of = |e: &[u8]| Succ { evidence: e.to_vec(), key: s.key, signed: s.signed };
        assert_eq!(owed(&s.evidence), efp::credit_successor_fact_unchecked(&s.evidence, &s.key, &s.signed));
        assert_eq!(run(p, &succ_witness(&s, true), cells(&owed(&s.evidence))), Ok(0), "t = {t}: Core's operation");

        // Another device, another amount: every byte of each field, one at a time.
        for (what, at) in (5..37).map(|at| ("device", at)).chain((77..85).map(|at| ("amount", at))) {
            let mut e = s.evidence.clone();
            e[OP + at] ^= 1;
            retip(&mut e);
            let stated = efp::credit_successor_fact_unchecked(&e, &s.key, &s.signed);
            assert_ne!(stated, owed(&e), "t = {t}: another {what}, operation byte {at}");
            let other = credit_of(&e);
            assert_eq!(run(p, &succ_witness(&other, true), cells(&stated)), Ok(0), "t = {t}: {what} byte {at}, its own fact");
            assert!(run(p, &succ_witness(&other, true), cells(&owed(&e))).is_err(), "t = {t}: {what} byte {at}, the owed fact");
        }
        // Core's control (economic_acceptance_shapes.rs): the operation names one more than the source funds.
        let mut e = s.evidence.clone();
        e[OP + 77..OP + 85].copy_from_slice(&(amount + 1).to_le_bytes());
        retip(&mut e);
        let other = credit_of(&e);
        let more = {
            let od = h(vault_step::econ::TAG_OPERATION_DIGEST, &[&e[OP..OP + 50_069 + t]]);
            let parent: D32 = e[36..68].try_into().expect("32 bytes");
            credit_successor(&h(vault_step::econ::TAG_SUCCESSOR_EVIDENCE, &[&e]), &chain_tip(&e, t), &od, &parent, &s.key, &s.signed, &device, &commit, amount + 1)
        };
        assert_eq!(run(p, &succ_witness(&other, true), cells(&more)), Ok(0), "t = {t}: one more, its own fact");
        assert!(run(p, &succ_witness(&other, true), cells(&owed(&e))).is_err(), "t = {t}: one more, the owed fact");

        // Another asset: refused, whatever is stated.
        for at in [97usize, 112, 128] {
            let mut e = s.evidence.clone();
            e[OP + at] ^= 1;
            retip(&mut e);
            let other = credit_of(&e);
            let stated = efp::credit_successor_fact_unchecked(&e, &s.key, &s.signed);
            assert!(run(p, &succ_witness(&other, true), cells(&stated)).is_err(), "t = {t}: commit byte {at}, its own fact");
            assert!(run(p, &succ_witness(&other, true), cells(&owed(&e))).is_err(), "t = {t}: commit byte {at}, the owed fact");
        }

        // What Core does not hold the payee's own operation to: the recipient genesis (41..73), the locked half of
        // the amount (85..93), the terms commitment (133..165), and with a policy its two ids (after the signature:
        // the tag and mode, then each id after its four length bytes).
        let tail = 50_069;
        let mut free: Vec<usize> = vec![41, 72, 85, 92, 133, 164];
        if t != 0 {
            free.extend([tail + 6, tail + 37, tail + 42, tail + 73]);
        }
        for at in free {
            let mut e = s.evidence.clone();
            e[OP + at] ^= 1;
            retip(&mut e);
            let other = credit_of(&e);
            assert_ne!(owed(&e), owed(&s.evidence));
            assert_eq!(run(p, &succ_witness(&other, true), cells(&owed(&e))), Ok(0), "t = {t}: operation byte {at} is free");
        }
    }
}

/// Q1 and Q3 for the units, on other bytes than Core's: the operation's signature (all 49,856 bytes, so every unit
/// and the 6 bytes before and 10 after them) replaced by random bytes, the chain tip the evidence carries recomputed
/// over them. Nothing in the leaf checks the operation's signature (Core does not on this path), so the reference's
/// fact of the changed evidence must be the leaf's: the three hashes read the field's bytes as the reference's three
/// messages hold them. Also with single bytes changed at the units' ends and at the chunk boundaries of each of the
/// three messages.
#[test]
fn zz_successor_hashes_other_units_as_the_reference_does() {
    for t in [0usize, 74] {
        let s = successor(t);
        let honest = efp::successor_fact_unchecked(&s.evidence, &s.key, &s.signed);
        let op_sig = 106 + 213;
        let retip = |e: &mut Vec<u8>| {
            let tip = chain_tip(e, t);
            e[50_211 + t..50_243 + t].copy_from_slice(&tip);
        };
        let check = |what: &str, e: Vec<u8>| {
            let other = Succ { evidence: e, key: s.key, signed: s.signed };
            let fact = efp::successor_fact_unchecked(&other.evidence, &other.key, &other.signed);
            assert_ne!(fact, honest, "{what}");
            assert_eq!(run(successor_program(), &succ_witness(&other, false), cells(&fact)), Ok(0), "t = {t}: {what}");
            // The honest fact stated of the changed bytes is refused.
            assert!(run(successor_program(), &succ_witness(&other, false), cells(&honest)).is_err(), "t = {t}: {what}");
        };
        let mut e = s.evidence.clone();
        let r = Rng(0xfeed_0000 + t as u64).bytes(49_856);
        e[op_sig..op_sig + 49_856].copy_from_slice(&r);
        retip(&mut e);
        check("a random operation signature", e);
        // Unit u's byte b is the operation signature's byte 6 + 16 u + b, the digest message's 256 + 16 u + b, the
        // tip's 349 + 16 u + b, the evidence's 364 + 16 u + b. Chunk boundaries of each message, as unit bytes.
        let mut ats = vec![0usize, 1, 15, 16, 49_839, 49_838, 49_824];
        for a in [256usize, 349, 364] {
            for c in [1usize, 2, 48, 49] {
                let p = 1024 * c;
                if p > a && p - a < 49_840 {
                    ats.push(p - a - 1);
                    ats.push(p - a);
                }
            }
        }
        for at in ats {
            let mut e = s.evidence.clone();
            e[op_sig + 6 + at] ^= 0x40;
            retip(&mut e);
            check(&format!("unit byte {at}"), e);
        }
    }
}

/// The operation's signature as hinted cells of the one copy: one changed cell, the statement Core's, is refused
/// (the first and the last cell wholly inside the field, and the cells at the chunk boundaries of the three
/// messages). Unit u of fx_successor was M's bytes 364 + 16 u on: cell 22 + u from its byte 12.
#[test]
fn zz_successor_refuses_a_changed_unit() {
    for t in [0usize, 74] {
        let s = successor(t);
        let fact = cells(&efp::successor_fact_unchecked(&s.evidence, &s.key, &s.signed));
        let w = succ_witness(&s, false);
        assert_eq!(run(successor_program(), &w, fact), Ok(0), "t = {t}");
        for u in [0usize, 1, 47, 48, 2000, 3065, 3066, 3067, 3113, 3114] {
            for b in [364 + 16 * u, 364 + 16 * u + 15] {
                for bit in [1u8, 0x80] {
                    assert!(run(successor_program(), &with_m_byte(&w, b, bit), fact).is_err(), "t = {t}: unit {u}, M byte {b}");
                }
            }
        }
    }
}

/// The bytes of the hinted copy that another source holds are read by nothing constrained: M's bytes before the
/// evidence (the address's tag, which the address's stream starts after) and M's bytes from the device's signature
/// on (the address reads those from the cells the signature's check wrote). Changed, the run still states Core's
/// fact. The bytes next to them are read: changed, the run fails. fx_successor's regions had the same two kinds of
/// byte around its units and its signature; the bytes around the operation's signature field are plain evidence
/// bytes here, each read (zz_every_region_byte_is_read_unless_a_source_holds_it).
///
/// The bytes after the evidence's end. fx_successor hashed whole cells of its tails, so it refused a non-zero byte
/// there. This leaf hashes bytes, and the address ends with the device's signature, read from the check's cells:
/// nothing reads the copy after the signature's first bytes, so nothing there can enter a digest. What Core refuses
/// there is evidence with bytes after the signature (it does not decode): that evidence has no fact at its address,
/// whatever the hints.
#[test]
fn zz_successor_region_bytes_under_and_beside_the_sources() {
    for t in [0usize, 74] {
        let s = successor(t);
        let fact = cells(&efp::successor_fact_unchecked(&s.evidence, &s.key, &s.signed));
        let w = succ_witness(&s, false);
        let p = successor_program();
        let sig = sig_at(t);
        let end = 16 * SRC_C0 + src_bytes(&w);
        assert!(end > sig + 64 && end < sig + 4096 + 320, "the copy ends soon after the signature begins");
        let under: Vec<usize> = (16..39).chain(sig..sig + 40).chain(end - 16..end).collect();
        for b in under {
            assert_eq!(run(p, &with_m_byte(&w, b, 1), fact), Ok(0), "t = {t}: M byte {b} (another source holds it)");
        }
        // Beside them: the evidence's first bytes; field 7's last bytes and field 8's key and length.
        let beside: Vec<usize> = (39..44).chain(sig - 8..sig).collect();
        for b in beside {
            assert!(run(p, &with_m_byte(&w, b, 1), fact).is_err(), "t = {t}: M byte {b} (beside)");
        }
        // Evidence with a byte after its signature, or with one byte less: no fact at its address.
        for longer in [true, false] {
            let mut e = s.evidence.clone();
            if longer {
                e.push(0);
            } else {
                e.pop();
            }
            let stated = fact;
            let addr = h(vault_step::econ::TAG_SUCCESSOR_EVIDENCE, &[&e]);
            let op = &s.evidence[106..106 + 50_069 + t];
            let d32 = |b: &[u8]| -> D32 { b.try_into().expect("32 bytes") };
            let debit = vault_step::facts::Debit {
                to_device: d32(&op[5..37]),
                to_genesis: d32(&op[41..73]),
                policy_commit: d32(&op[97..129]),
                amount: u64::from_le_bytes(op[77..85].try_into().expect("8 bytes")),
                kind: if t == 0 { vault_step::facts::KIND_TRANSFER } else { vault_step::facts::KIND_ONLINE_CHECKED },
            };
            let at_addr = vault_step::facts::successor(
                &addr,
                &chain_tip(&s.evidence, t),
                &h(vault_step::econ::TAG_OPERATION_DIGEST, &[op]),
                &s.key,
                &s.signed,
                &debit,
            );
            assert_ne!(cells(&at_addr), stated);
            let other = Succ { evidence: e, key: s.key, signed: s.signed };
            assert!(run(p, &succ_witness(&other, false), cells(&at_addr)).is_err(), "t = {t}: longer {longer}, its hints");
            assert!(run(p, &w, cells(&at_addr)).is_err(), "t = {t}: longer {longer}, Core's hints");
        }
    }
}

/// The device's signature: the address reads the cells its check wrote. The only signature bytes the prover gives
/// are the check's own streams (no stream holds the message's copy of them any more), so what can be tried is the
/// statement: evidence whose device signature differs in one byte (first, last, at the cells the address's chunk
/// boundaries cut), its fact stated, proven with the check's streams of Core's signature.
#[test]
fn zz_successor_address_is_of_the_checked_signature() {
    for t in [0usize, 74] {
        let s = successor(t);
        let w = succ_witness(&s, false);
        let a2 = 39 + efp::SUCCESSOR_SIG_AT + t;
        let mut ats = vec![0usize, 1, 15, 16, 49_855, 49_840, 49_839];
        for c in [50usize, 51, 97] {
            ats.push(1024 * c - a2 - 1);
            ats.push(1024 * c - a2);
        }
        for at in ats {
            let mut e = s.evidence.clone();
            e[efp::SUCCESSOR_SIG_AT + t + at] ^= 1;
            let stated = efp::successor_fact_unchecked(&e, &s.key, &s.signed);
            assert!(run(successor_program(), &w, cells(&stated)).is_err(), "t = {t}: signature byte {at}");
        }
    }
}

// ------------------------------------------------------------------------------------ the merge

fn claim_at(q: &str) -> (Vec<u8>, Claim) {
    let fields = vector_fields(STEPS).expect("the step vector's fields");
    let steps = vector_steps(&fields).expect("the vector's two steps");
    let i = steps.iter().position(|s| format!("q{}", s.position_prev + 1) == q).expect("a step at q");
    let bytes = steps[i].claim.to_vec();
    let (claim, _) = vault_step::econ::claim(&bytes).expect("a single-root claim");
    (bytes, claim)
}

fn history_at(q: &str) -> vault_step::history::Fixed {
    let (_, fin) = claim_at(q);
    let mut t = vault_step::history::Fixed::default();
    for p in 1..fin.position {
        let d = |what: &str| h(b"test/history", &[what.as_bytes(), &p.to_le_bytes()]);
        t.append(&vault_step::history::Entry {
            network: fin.storage_set_id,
            genesis: fin.genesis,
            device: fin.device,
            position: p,
            claim: d("claim"),
            root: d("root"),
        });
    }
    t
}

fn merged(q: &str) -> (Vec<u8>, efp::Slot, efp::Owed, Vec<D32>, D32) {
    let fields = vector_fields(STEPS).expect("the step vector's fields");
    let steps = vector_steps(&fields).expect("the vector's two steps");
    let i = steps.iter().position(|s| format!("q{}", s.position_prev + 1) == q).expect("a step at q");
    let step = debit_step(&steps[i]).expect("Core's step");
    let (prev, root_prev) = (steps[i].position_prev, steps[i].root_prev);
    let parent = |what: &str| h(b"test/parent-carry", &[what.as_bytes(), q.as_bytes()]);
    let digests: [D32; 18] = [
        step.claim.storage_set_id,
        step.claim.genesis,
        step.claim.device,
        root_prev,
        step.witness.root,
        claim_at(q).1.parent_claim_ref,
        parent("proof"),
        step.successor.operation_digest,
        step.manifest.witness_addr,
        parent("anchors"),
        step.manifest.addr,
        step.manifest.authority_position,
        parent("digest"),
        [0; 32],
        [0; 32],
        vault_step::econ_program::debit_statement(&step, prev, &root_prev),
        history_at(q).root(),
        parent("keys"),
    ];
    let (claim, fin) = claim_at(q);
    let sib = history_at(q).siblings(fin.position);
    (claim, efp::slot(2, prev + 1, &digests), efp::Owed::of(&step), sib, h(b"test/step-digest", &[q.as_bytes()]))
}

fn merge_program() -> &'static isa::Program {
    static P: OnceLock<isa::Program> = OnceLock::new();
    P.get_or_init(efp::program)
}

/// The merge on Core's claims: the carry stated, no unwritten cell read; the claim's id is Core's entry digest (the
/// carry's cells 30-31), so the id's bytes are the claim's.
#[test]
fn zz_merge_states_the_carry() {
    for q in ["q2", "q3"] {
        let (claim, step, owed, sib, digest) = merged(q);
        let (w, public) = efp::hints(&claim, &step, &digest, &owed, &sib);
        assert_eq!(run(merge_program(), &w, public), Ok(0), "{q}");
    }
}

/// The claim's bytes the merge still takes byte by byte (its first 326): the 13 under the signature (313 .. 326)
/// are read by nothing now, and the byte before them is.
#[test]
fn zz_merge_prefix_bytes_under_and_beside_the_signature() {
    let (claim, step, owed, sib, digest) = merged("q2");
    let (w, public) = efp::hints(&claim, &step, &digest, &owed, &sib);
    let bit = |byte: usize| if byte < 8 { F128::new(1 << (8 * byte), 0) } else { F128::new(0, 1 << (8 * (byte - 8))) };
    for at in 313..326usize {
        let x = with(&w, "ef_bytes", at / 16, |e| e[0] = e[0] + bit(at % 16));
        assert_eq!(run(merge_program(), &x, public), Ok(0), "claim byte {at} (under the signature)");
    }
    for at in [272usize, 276, 277, 300, 308, 309, 310, 311, 312] {
        let x = with(&w, "ef_bytes", at / 16, |e| e[0] = e[0] + bit(at % 16));
        assert!(run(merge_program(), &x, public).is_err(), "claim byte {at} (before the signature)");
    }
    // The carry of a claim whose signature differs in one byte, proven with Core's signature's streams: the id is
    // of the signature checked. First and last bytes, and the bytes at the id's chunk boundaries.
    let (fin_at, a1) = (efp::CLAIM_SIG_AT, 26 + efp::CLAIM_SIG_AT);
    for at in [0usize, 1, 12, 13, 15, 16, 1024 - a1 - 1, 1024 - a1, 48 * 1024 - a1 - 1, 48 * 1024 - a1, 49 * 1024 - a1 - 1, 49 * 1024 - a1, 49_855] {
        let mut other = claim.clone();
        other[fin_at + at] ^= 1;
        let (decoded, _) = vault_step::econ::claim(&other).expect("Core decodes it");
        let stated = efp::statement(&efp::carry(&step, &digest, &owed, &decoded, &sib));
        assert_ne!(stated, public);
        assert!(run(merge_program(), &w, stated).is_err(), "signature byte {at}");
    }
}

/// Q7: every entry the Rust side pushes is popped. A stream's entries are popped in order and a run with a stream
/// one entry short fails, so with the honest run passing, each stream holds exactly what its program pops. (An
/// entry left unpopped is not itself an error to the interpreter, hence this.)
#[test]
fn zz_every_pushed_entry_is_popped() {
    let short = |p: &isa::Program, w: &Witness, public: [F128; 2], what: &str| {
        assert_eq!(run(p, w, public), Ok(0), "{what}");
        for i in 0..w.len() {
            let mut x = w.clone();
            assert!(x[i].1.pop().is_some(), "{what}: stream {} is empty", w[i].0);
            let r = run(p, &x, public);
            assert!(r.is_err(), "{what}: stream {} has an entry nothing pops", w[i].0);
        }
        eprintln!("{what}: streams {:?}", w.iter().map(|(n, e)| (n.as_str(), e.len())).collect::<Vec<_>>());
    };
    let e = authority_evidence();
    short(authority_program(), &efp::authority_hints(&e), cells(&efp::authority_fact_unchecked(&e)), "authority");
    for t in [0usize, 74] {
        let s = successor(t);
        let fact = cells(&efp::successor_fact_unchecked(&s.evidence, &s.key, &s.signed));
        short(successor_program(), &succ_witness(&s, false), fact, &format!("successor t={t}"));
    }
    let (claim, step, owed, sib, digest) = merged("q2");
    let (w, public) = efp::hints(&claim, &step, &digest, &owed, &sib);
    short(merge_program(), &w, public, "merge");
}

/// The bytes of a stream hinted in the exponent whose change (lowest bit) leaves the run passing with the same
/// statement: bytes nothing constrained reads.
fn dead_exp_bytes(p: &isa::Program, w: &Witness, public: [F128; 2], stream: &str) -> Vec<usize> {
    let n = w.iter().find(|(name, _)| name == stream).expect("the stream").1[0].len();
    (0..n).filter(|&at| run(p, &with(w, stream, 0, |x| flip_exp(x, at)), public).is_ok()).collect()
}

/// Q2, Q4, Q6 at the callers, every region byte: each byte the three callers take byte by byte is changed alone,
/// the statement Core's. A byte whose change still proves the same statement is read by nothing constrained. Those
/// must be exactly the bytes that lie under a source (now read from the source's own cells instead): any other
/// would be a byte of the message left out of its hash.
#[test]
fn zz_every_region_byte_is_read_unless_a_source_holds_it() {
    let e = authority_evidence();
    let fact = cells(&efp::authority_fact_unchecked(&e));
    let w = efp::authority_hints(&e);
    let p = authority_program();
    assert_eq!(dead_exp_bytes(p, &w, fact, "au_a"), (355..368).collect::<Vec<_>>());
    assert_eq!(dead_exp_bytes(p, &w, fact, "au_b"), (0..3).chain(154..160).collect::<Vec<_>>());
    assert_eq!(dead_exp_bytes(p, &w, fact, "au_c"), (0..10).collect::<Vec<_>>());
    // The successor leaf takes no byte by byte: it hints one copy of M's cells. Every byte of the copy outside the
    // whole cells of the operation's signature field (those, every one, are zz_every_unit_is_read's) is changed
    // alone: M's bytes from the copy's first to 368, where fx_successor's head regions ended, and from 50,192,
    // where its tail regions began, to the copy's end. Read by nothing constrained are exactly the bytes another
    // source holds: the tag's (before byte 39) and the device's signature's (to the copy's end).
    for t in [0usize, 74] {
        let s = successor(t);
        let fact = cells(&efp::successor_fact_unchecked(&s.evidence, &s.key, &s.signed));
        let w = succ_witness(&s, false);
        let p = successor_program();
        let end = 16 * SRC_C0 + src_bytes(&w);
        let dead: Vec<usize> = (16 * SRC_C0..368)
            .chain(50_192..end)
            .filter(|&b| run(p, &with_m_byte(&w, b, 1), fact).is_ok())
            .collect();
        assert_eq!(dead, (16 * SRC_C0..39).chain(sig_at(t)..end).collect::<Vec<_>>(), "t = {t}");
    }
    let (claim, step, owed, sib, digest) = merged("q2");
    let (w, public) = efp::hints(&claim, &step, &digest, &owed, &sib);
    let bit = |byte: usize| if byte < 8 { F128::new(1 << (8 * byte), 0) } else { F128::new(0, 1 << (8 * (byte - 8))) };
    let dead: Vec<usize> = (0..326usize)
        .filter(|&at| run(merge_program(), &with(&w, "ef_bytes", at / 16, |e| e[0] = e[0] + bit(at % 16)), public).is_ok())
        .collect();
    assert_eq!(dead, (313..326).collect::<Vec<_>>());
}

/// Every cell of the copy that holds a byte of the operation's signature field is read (M's cells 22 to 3,138:
/// fx_successor's 3,115 units and the cells at their two ends), and every cell of the signer: one changed cell,
/// the statement Core's, never proves. A cell is changed in its first byte and, apart, in its last, so that both
/// halves of each cell are tried.
#[test]
fn zz_every_unit_is_read() {
    for t in [0usize, 74] {
        let s = successor(t);
        let fact = cells(&efp::successor_fact_unchecked(&s.evidence, &s.key, &s.signed));
        let w = succ_witness(&s, false);
        let p = successor_program();
        // The field: M's bytes 39 + 106 + 213 = 358 to 358 + 49,856.
        assert_eq!((358 / 16, (358 + 49_856 - 1) / 16), (22, 3138));
        for c in 22..=3138usize {
            let b = if c % 2 == 0 { 16 * c } else { 16 * c + 15 };
            assert!(run(p, &with_m_byte(&w, b, 0x10), fact).is_err(), "t = {t}: M cell {c}");
        }
        for u in 0..6 {
            let x = with(&w, "ss_signer", 0, |e| e[u] = e[u] + F128::new(0, 1 << 40));
            assert!(run(p, &x, fact).is_err(), "t = {t}: ss_signer cell {u}");
        }
    }
}

/// The same lies through the prover and the verifier, not the interpreter alone (tests/common: the honest prover
/// refuses, and a prover that runs past each failed check has its proof refused): a changed unit; the fact of
/// evidence with another device signature byte, proven with the checked signature's streams; the same for the
/// authority's two signatures. And the honest runs of these review programs prove and verify.
#[test]
fn zz_the_verifier_refuses_them_too() {
    for t in [0usize, 74] {
        let s = successor(t);
        let fact = cells(&efp::successor_fact_unchecked(&s.evidence, &s.key, &s.signed));
        let w = succ_witness(&s, false);
        assert_eq!(common::run(successor_program(), &w, fact), Ok(()), "t = {t}");
        let x = with_m_byte(&w, 364 + 16 * 3114 + 15, 0x80);
        common::refused(successor_program(), &format!("t = {t}: a changed unit"), &x, fact);
        let mut e = s.evidence.clone();
        e[efp::SUCCESSOR_SIG_AT + t + 49_855] ^= 1;
        let stated = cells(&efp::successor_fact_unchecked(&e, &s.key, &s.signed));
        common::refused(successor_program(), &format!("t = {t}: the fact of another device signature"), &w, stated);
    }
    let e = authority_evidence();
    let w = efp::authority_hints(&e);
    assert_eq!(common::run(authority_program(), &w, cells(&efp::authority_fact_unchecked(&e))), Ok(()));
    for at in [efp::AUTHORITY_SIG_AT[0], efp::AUTHORITY_SIG_AT[0] + 49_855, efp::AUTHORITY_SIG_AT[1], efp::AUTHORITY_SIG_AT[1] + 49_855] {
        let mut other = e.clone();
        other[at] ^= 1;
        let stated = cells(&efp::authority_fact_unchecked(&other));
        common::refused(authority_program(), &format!("the fact of another signature byte at {at}"), &w, stated);
    }
}

// ------------------------------------------------------------------------------------ the release

fn release_program() -> &'static isa::Program {
    static P: OnceLock<isa::Program> = OnceLock::new();
    P.get_or_init(|| program_with(&format!("def main():\n{}    f = fx_release()\n{}", tabs(), publish())))
}

/// Core's reserve release of position 1 and the storage set its reserve is under.
fn release_envelope() -> (Vec<u8>, D32) {
    let f = vector_fields(STEPS).expect("the vector");
    (
        f["first_release"].to_vec(),
        f["storage_set_id"].try_into().expect("the set"),
    )
}

/// Core's release: the leaf states Core's fact, the same value as before the leaf read its bytes in place (the
/// reference's functions are unchanged), and reads no unwritten cell. Another fact stated is refused.
#[test]
fn zz_release_states_cores_fact() {
    let (e, _) = release_envelope();
    let fact = efp::release_fact_of(&e).expect("Core accepts its release");
    assert_eq!(fact, efp::release_fact_unchecked(&e));
    assert_eq!(run(release_program(), &efp::release_hints(&e), cells(&fact)), Ok(0));
    for byte in [0usize, 15, 16, 31] {
        let mut other = fact;
        other[byte] ^= 1;
        assert!(
            run(release_program(), &efp::release_hints(&e), cells(&other)).is_err(),
            "fact byte {byte}"
        );
    }
}

/// A release of the vector's layout under a test key: the claimant's key and the entry's AK replaced by it, the
/// recipient device recomputed, the two signatures made again with dsm-sphincs. `change` edits the bytes before
/// they are signed.
fn release_signed_by(seed: u8, change: impl Fn(&mut Vec<u8>)) -> Vec<u8> {
    use dsm_sphincs::{SphincsVariant, generate_keypair_from_seed, sphincs_sign};
    use vault_step::econ::{TAG_DEVID, TAG_DIRECTORY_ENTRY, TAG_RELEASE_SIGN};
    let (mut e, _) = release_envelope();
    let kp = generate_keypair_from_seed(SphincsVariant::SPX256f, &[seed; 32]).expect("a key pair");
    let pk: [u8; vault_step::spx::PK_BYTES] = kp.public_key.clone().try_into().expect("64 bytes");
    change(&mut e);
    // The claimant's key at 221 and the entry's AK at 397; the recipient device at 113 and the entry's at 363, the
    // device id of the key and the AttA at 287.
    e[221..285].copy_from_slice(&pk);
    e[397..461].copy_from_slice(&pk);
    let device = h(TAG_DEVID, &[&pk, &e[287..319]]);
    e[113..145].copy_from_slice(&device);
    e[363..395].copy_from_slice(&device);
    let sig = vault_step::spx::SIG_BYTES;
    let entry_digest = h(TAG_DIRECTORY_ENTRY, &[&e[327..102_148]]);
    let entry_sig = sphincs_sign(&kp.secret_key, &entry_digest).expect("a signature");
    e[efp::RELEASE_ENTRY_SIG_AT..efp::RELEASE_ENTRY_SIG_AT + sig].copy_from_slice(&entry_sig);
    let digest = h(TAG_RELEASE_SIGN, &[&e[4..152_008]]);
    let release_sig = sphincs_sign(&kp.secret_key, &digest).expect("a signature");
    e[efp::RELEASE_SIG_AT..efp::RELEASE_SIG_AT + sig].copy_from_slice(&release_sig);
    e
}

/// The four hashes on other bytes than Core's, through fx_release itself. Nothing in the leaf checks the entry's
/// authority evidence (it is owed as its own fact), so its 100,294 bytes are replaced by random ones, and with them
/// the entry's Kyber key and its two lock keys; the release is signed again under a test key, so both signatures
/// are other bytes too. The leaf states the reference's fact of those bytes, which Core's checks accept, and refuses
/// Core's fact of the vector. Then single bytes changed where each message's chunks and the cells' ends cut the
/// evidence, each signed again.
#[test]
fn zz_release_hashes_other_bytes_as_the_reference_does() {
    let (vector, _) = release_envelope();
    let honest = efp::release_fact_unchecked(&vector);
    let check = |what: &str, e: Vec<u8>| {
        let fact = efp::release_fact_unchecked(&e);
        assert_ne!(fact, honest, "{what}");
        assert_eq!(
            efp::release_fact_of(&e),
            Some(fact),
            "{what}: Core's checks of it"
        );
        assert_eq!(
            run(release_program(), &efp::release_hints(&e), cells(&fact)),
            Ok(0),
            "{what}"
        );
        assert!(
            run(release_program(), &efp::release_hints(&e), cells(&honest)).is_err(),
            "{what}: the vector's fact"
        );
    };
    check("the vector's bytes under a test key", release_signed_by(3, |_| ()));
    check(
        "random evidence, Kyber key and lock keys",
        release_signed_by(5, |e| {
            let mut rng = Rng(0x00c0_ffee);
            for range in [
                1722..1722 + efp::AUTHORITY_EVIDENCE_BYTES,
                498..498 + 1184,
                102_018..102_082,
                102_084..102_148,
            ] {
                let r = rng.bytes(range.len());
                e[range].copy_from_slice(&r);
            }
        }),
    );
    // The cells are the envelope's bytes 1,746 .. 101,986 (the address message's 1,776 .. 102,016). Their ends, the
    // bytes beside them in the windows, and the chunk boundaries of each of the four messages inside them, as
    // envelope bytes: the message's byte p is the envelope's p - 30 (address), p - 31 (body), p + 297 (entry),
    // p + 1,687 (evidence).
    let mut ats = vec![1745usize, 1746, 1747, 1761, 1762, 101_984, 101_985, 101_986, 101_987];
    for (off, sign) in [(30usize, false), (31, false), (297, true), (1687, true)] {
        for c in [2usize, 3, 50, 97, 98, 99] {
            let p = if sign { 1024 * c + off } else { 1024 * c - off };
            if (1746..101_986).contains(&p) {
                ats.push(p - 1);
                ats.push(p);
            }
        }
    }
    for (i, at) in ats.into_iter().enumerate() {
        check(
            &format!("envelope byte {at}"),
            release_signed_by(7 + (i % 5) as u8, |e| e[at] ^= 0x20),
        );
    }
}

/// The cells as hinted: one changed cell, the statement Core's, is refused. Every cell is read: all 6,265 are tried,
/// in the low limb or the high one.
#[test]
fn zz_release_refuses_a_changed_cell() {
    let (e, _) = release_envelope();
    let fact = cells(&efp::release_fact_unchecked(&e));
    let w = efp::release_hints(&e);
    for u in 0..efp::RELEASE_CELLS {
        let bit = if u % 2 == 0 {
            F128::new(1 << (u % 64), 0)
        } else {
            F128::new(0, 1 << (u % 64))
        };
        let x = with(&w, "rl_cells", 0, |c| c[u] = c[u] + bit);
        assert!(run(release_program(), &x, fact).is_err(), "cell {u}");
    }
}

/// Every byte of the two windows is read: each changed alone, the statement Core's, is refused. No window byte lies
/// under a source: the windows end where the cells and the entry's signature begin.
#[test]
fn zz_release_every_window_byte_is_read() {
    let (e, _) = release_envelope();
    let fact = cells(&efp::release_fact_unchecked(&e));
    let w = efp::release_hints(&e);
    let none: Vec<usize> = Vec::new();
    for (_, n, stream) in efp::ReleaseLayout::NARROWEST.windows() {
        assert_eq!(
            w.iter().find(|(name, _)| name == stream).expect("the stream").1[0].len(),
            n
        );
        assert_eq!(dead_exp_bytes(release_program(), &w, fact, stream), none, "{stream}");
    }
}

/// The two signatures: the hashes read the cells each check wrote. The only signature bytes the prover gives are
/// the checks' own streams, so what can be tried is the statement: a release whose signature differs in one byte,
/// its fact stated, proven with the checks' streams of Core's signatures. The entry's signature is in the body's
/// digest and the address; the release's in the address, its first 22 bytes there as the bytes of its first two
/// cells (fx_cell_bytes). First and last bytes, the bytes at those 22's end and at the two cells' ends, and the
/// bytes at the chunk boundaries of the address and of the body's message.
#[test]
fn zz_release_hashes_are_of_the_checked_signatures() {
    let (e, _) = release_envelope();
    let honest = efp::release_fact_unchecked(&e);
    let w = efp::release_hints(&e);
    assert_eq!(run(release_program(), &w, cells(&honest)), Ok(0));
    let ends = [
        0usize, 1, 15, 16, 20, 21, 22, 23, 31, 32, 33, 49_839, 49_840, 49_854, 49_855,
    ];
    // The entry's signature from the address's byte 102,182 and the body message's 102,183; the release's from the
    // address's 152,042.
    let entry: Vec<usize> = [100usize, 101, 148]
        .into_iter()
        .flat_map(|c| {
            [
                1024 * c - 102_182 - 1,
                1024 * c - 102_182,
                1024 * c - 102_183 - 1,
                1024 * c - 102_183,
            ]
        })
        .collect();
    let release: Vec<usize> = [149usize, 150, 197]
        .into_iter()
        .flat_map(|c| [1024 * c - 152_042 - 1, 1024 * c - 152_042])
        .collect();
    for (what, sig_at, ats) in [
        ("the entry's", efp::RELEASE_ENTRY_SIG_AT, entry),
        ("the release's", efp::RELEASE_SIG_AT, release),
    ] {
        for at in ends.into_iter().chain(ats) {
            let mut other = e.clone();
            other[sig_at + at] ^= 1;
            let stated = efp::release_fact_unchecked(&other);
            assert_ne!(stated, honest, "{what} signature byte {at}");
            assert!(
                run(release_program(), &w, cells(&stated)).is_err(),
                "{what} signature byte {at}"
            );
        }
    }
    // The release signature's four header bytes are the program's constants: a release with another header has no
    // run, whatever is stated.
    for at in 152_008..152_012 {
        let mut other = e.clone();
        other[at] ^= 1;
        assert!(
            run(
                release_program(),
                &efp::release_hints(&other),
                cells(&efp::release_fact_unchecked(&other))
            )
            .is_err(),
            "header byte {at}"
        );
        assert!(
            run(release_program(), &w, cells(&efp::release_fact_unchecked(&other))).is_err(),
            "header byte {at}, Core's streams"
        );
    }
}

/// A changed byte of the envelope, the hints made of the changed bytes and their own fact stated: refused wherever
/// the byte is, because it is under a signature or is one. One byte in each region the leaf reads: the fields each
/// digest covers, the entry's evidence (its fields, inside its delegation and its transition signatures), the lock
/// keys, both signatures.
#[test]
fn zz_release_refuses_a_changed_envelope() {
    let (e, _) = release_envelope();
    let regions: [(&str, usize); 22] = [
        ("the reserve id", 6),
        ("the parent root", 40),
        ("the recipient genesis", 79),
        ("the recipient device", 113),
        ("the operation digest", 149),
        ("the storage set", 183),
        ("the claimant's key", 221),
        ("the claimant's AttA", 287),
        ("the entry's genesis", 329),
        ("the entry's AK", 397),
        ("the entry's Kyber key", 498 + 600),
        ("the entry's authority position", 1686),
        ("the entry's evidence, its first bytes (the first window)", 1722 + 3),
        ("the entry's evidence, its fields (the cells)", 1722 + 200),
        ("the entry's evidence, its delegation signature", 2042 + 25_000),
        ("the entry's evidence, between its signatures", 51_898 + 70),
        ("the entry's evidence, its transition signature", 52_049 + 49_855),
        (
            "the entry's evidence, its last bytes (the second window)",
            1722 + efp::AUTHORITY_EVIDENCE_BYTES - 1,
        ),
        ("the first-inbox lock key", 102_018 + 9),
        ("the cell lock key", 102_084 + 63),
        ("the entry's signature", efp::RELEASE_ENTRY_SIG_AT + 31_000),
        ("the release's signature", efp::RELEASE_SIG_AT + 49_855),
    ];
    for (what, at) in regions {
        let mut other = e.clone();
        other[at] ^= 1;
        let stated = cells(&efp::release_fact_unchecked(&other));
        assert!(
            run(release_program(), &efp::release_hints(&other), stated).is_err(),
            "{what} (envelope byte {at})"
        );
    }
}

/// Every entry the Rust side pushes for a release is popped (as zz_every_pushed_entry_is_popped).
#[test]
fn zz_release_every_pushed_entry_is_popped() {
    let (e, _) = release_envelope();
    let w = efp::release_hints(&e);
    let fact = cells(&efp::release_fact_unchecked(&e));
    assert_eq!(run(release_program(), &w, fact), Ok(0));
    for i in 0..w.len() {
        let mut x = w.clone();
        assert!(x[i].1.pop().is_some(), "stream {} is empty", w[i].0);
        assert!(
            run(release_program(), &x, fact).is_err(),
            "stream {} has an entry nothing pops",
            w[i].0
        );
    }
    eprintln!(
        "release: streams {:?}",
        w.iter().map(|(n, e)| (n.as_str(), e.len())).collect::<Vec<_>>()
    );
}

/// The same through the prover and the verifier, not the interpreter alone: the honest run of the release leaf's
/// review program proves and verifies; a changed cell, and the fact of a release with another byte of each
/// signature proven with the checked signatures' streams, are refused by both.
#[test]
fn zz_release_the_verifier_refuses_them_too() {
    let (e, _) = release_envelope();
    let w = efp::release_hints(&e);
    let fact = cells(&efp::release_fact_unchecked(&e));
    assert_eq!(common::run(release_program(), &w, fact), Ok(()));
    let x = with(&w, "rl_cells", 0, |c| c[6264] = c[6264] + F128::new(0, 1 << 63));
    common::refused(release_program(), "a changed cell", &x, fact);
    for (what, at) in [
        ("the entry's signature", efp::RELEASE_ENTRY_SIG_AT + 49_855),
        ("the release's signature", efp::RELEASE_SIG_AT + 5),
    ] {
        let mut other = e.clone();
        other[at] ^= 1;
        let stated = cells(&efp::release_fact_unchecked(&other));
        common::refused(
            release_program(),
            &format!("the fact of another byte of {what}"),
            &w,
            stated,
        );
    }
}
