//! Proving cost of one program on the machine this runs on: `measure <spx|step|fact|hpn> [runs] [bytes]`.
//!
//! `spx` is one SPX256f signature check (`guests/spx256f.py`) over a real `dsm-sphincs` signature; `step` is the bare
//! vault step (`guests/vault_step.py`), the figure earlier measurements are in; `fact` is one storage fact opened
//! under a ByteCommit (`guests/fact_open.py`), Core's pinned vector; `hpn` is the hash of a proof's bytes
//! (`guests/hpn.py`) over `bytes` bytes, 266,240 unless given. One program a process, so the peak resident memory
//! printed at the end is that program's.
use dsm_sphincs::{SphincsVariant, generate_keypair_from_seed, sphincs_sign};
use isa::Program;
use lean_vm_core::cpu::{prove, verify};
use primitives::field::F128;
use std::time::Instant;
use vault_step::program::Witness;

/// `struct rusage` up to `ru_maxrss`, the same on 64-bit Linux, Android and macOS.
#[repr(C)]
struct RUsage {
    times: [i64; 4],
    max_rss: i64,
    rest: [i64; 13],
}

unsafe extern "C" {
    fn getrusage(who: i32, usage: *mut RUsage) -> i32;
}

/// The process's peak resident memory, in bytes (the kernel reports bytes on macOS, kilobytes elsewhere).
fn peak_rss() -> u64 {
    let mut usage = RUsage {
        times: [0; 4],
        max_rss: 0,
        rest: [0; 13],
    };
    // SAFETY: `usage` is a writable `struct rusage`; RUSAGE_SELF is 0.
    let failed = unsafe { getrusage(0, &mut usage) } != 0;
    assert!(!failed, "getrusage");
    let unit = if cfg!(target_os = "macos") { 1 } else { 1024 };
    usage.max_rss as u64 * unit
}

fn spx() -> (Program, Witness, [F128; 2]) {
    let kp = generate_keypair_from_seed(SphincsVariant::SPX256f, &[1u8; 32]).expect("a key pair");
    let m: [u8; 32] = std::array::from_fn(|i| 31u8.wrapping_add(7 * i as u8));
    let sig = sphincs_sign(&kp.secret_key, &m).expect("a signature");
    let pk: [u8; 64] = kp.public_key.clone().try_into().expect("64 bytes");
    assert!(vault_step::spx::verifies(&pk, &m, &sig));
    let (witness, public) = vault_step::spx::hints(&pk, &m, &sig);
    (vault_step::spx::program(), witness, public)
}

fn step() -> (Program, Witness, [F128; 2]) {
    let f = vault_step::fixture::fixture(1, true, 3, 0);
    let (witness, public) = vault_step::program::hints(&f.witness, &f.r_prev, &f.public);
    (vault_step::program::program(), witness, public)
}

fn fact() -> (Program, Witness, [F128; 2]) {
    let f = vault_step::fact::vector();
    assert!(f.holds());
    let (witness, public) = vault_step::fact::hints(&f);
    (
        vault_step::fact::program(&f.namespace, f.commit.member_id.len()),
        witness,
        public,
    )
}

/// The hash of `len` bytes: the cost does not depend on what they are.
fn hpn(len: usize) -> (Program, Witness, [F128; 2]) {
    let bytes: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_mul(31).wrapping_add(7)).collect();
    let (witness, public) = vault_step::hpn::hints(&bytes);
    (vault_step::hpn::program(len), witness, public)
}

/// One history append at position `q` (`history-mmr` / `history-fixed`). The history before is synthetic: peaks or
/// siblings of arbitrary digests and the root they give, which is all the program sees; so a position past what a
/// desktop could build (2^31 − 1, the most set digits) costs what a real one would.
fn history(kind: vault_step::history::Kind, q: u64) -> (Program, Witness, [F128; 2]) {
    use vault_step::history::*;
    let d = |k: u64| -> [u8; 32] { *blake3::hash(&k.to_le_bytes()).as_bytes() };
    let e = Entry { network: d(1), genesis: d(2), device: d(3), position: q, claim: d(4), root: d(5) };
    let (old, new, w) = match kind {
        Kind::Mmr => {
            let n = q - 1;
            let peaks: Vec<[u8; 32]> = (0..32).filter(|l| n >> l & 1 == 1).map(|l| d(100 + l)).collect();
            let merges = n.trailing_ones() as usize;
            let mut carry = leaf(&e);
            for p in &peaks[..merges] {
                carry = node(p, &carry);
            }
            let mut after = vec![carry];
            after.extend_from_slice(&peaks[merges..]);
            (mmr_root(&peaks, n), mmr_root(&after, q), AppendWitness::Mmr(peaks))
        }
        Kind::Fixed => {
            let sib: Vec<[u8; 32]> = (0..DEPTH as u64).map(|l| d(200 + l)).collect();
            (fold([0; 32], q, &sib), fold(leaf(&e), q, &sib), AppendWitness::Fixed(sib))
        }
    };
    let (witness, public) = hints(&e, &old, &new, &w);
    (program(kind), witness, public)
}

/// What a receiver checks to accept a kept head as an ancestor: witness bytes and check time under each accumulator,
/// for heads at 2, 489 and 2^20 positions, each against kept positions 1, the middle and the one before the head.
fn witnesses() {
    use vault_step::history::*;
    let d = |k: u64| -> [u8; 32] { *blake3::hash(&k.to_le_bytes()).as_bytes() };
    let e = |q: u64| Entry { network: d(1), genesis: d(2), device: d(3), position: q, claim: d(q << 1), root: d(q << 1 | 1) };
    let (mut m, mut f) = (Mmr::default(), Fixed::default());
    let mut q = 0u64;
    for head in [2u64, 489, 1 << 20] {
        let t = Instant::now();
        while q < head {
            q += 1;
            m.append(&e(q));
            f.append(&e(q));
        }
        println!("history to {head}: built both in {:.0} ms", t.elapsed().as_secs_f64() * 1e3);
        let (mr, fr) = (m.root(), f.root());
        for kept in [1, head / 2, head - 1] {
            let (mw, fw) = (m.witness(kept), f.witness(kept));
            let reps = 2000;
            let t = Instant::now();
            for _ in 0..reps {
                assert!(mmr_holds(&mr, &e(kept), &mw));
            }
            let mt = t.elapsed().as_secs_f64() * 1e6 / reps as f64;
            let t = Instant::now();
            for _ in 0..reps {
                assert!(fixed_holds(&fr, &e(kept), &fw));
            }
            let ft = t.elapsed().as_secs_f64() * 1e6 / reps as f64;
            println!(
                "  head {head} kept {kept}: mmr {} digests = {} bytes, {mt:.1} us; fixed {} digests = {} bytes, {ft:.1} us",
                mw.path.len() + mw.peaks.len(),
                8 + 32 * (mw.path.len() + mw.peaks.len()),
                fw.len(),
                32 * fw.len()
            );
        }
    }
}

fn main() {
    if std::env::args().nth(1).as_deref() == Some("history-witness") {
        return witnesses();
    }
    let mut args = std::env::args().skip(1);
    let which = args.next().unwrap_or_else(|| "spx".to_string());
    let runs: usize = args.next().map_or(3, |n| n.parse().expect("a run count"));
    let bytes: usize = args.next().map_or(266_240, |n| n.parse().expect("a byte count"));
    let t = Instant::now();
    let (program, witness, public) = match which.as_str() {
        "spx" => spx(),
        "step" => step(),
        "fact" => fact(),
        "hpn" => hpn(bytes),
        "history-mmr" => history(vault_step::history::Kind::Mmr, bytes as u64),
        "history-fixed" => history(vault_step::history::Kind::Fixed, bytes as u64),
        other => panic!("measure <spx|step|fact|hpn|history-mmr|history-fixed> [runs] [bytes or position], got `{other}`"),
    };
    println!(
        "{which}: threads={} code={} setup_ms={:.0}",
        std::thread::available_parallelism().map_or(0, usize::from),
        program.prog.len(),
        t.elapsed().as_secs_f64() * 1e3
    );
    for run in 0..runs {
        let t = Instant::now();
        let (proof, stats) = prove(&program, &witness, public, 1).expect("proves");
        let prove_ms = t.elapsed().as_secs_f64() * 1e3;
        let t = Instant::now();
        verify(&program, &public, &proof).expect("verifies");
        let verify_ms = t.elapsed().as_secs_f64() * 1e3;
        println!(
            "{which} run {run}: prove_ms={prove_ms:.0} verify_ms={verify_ms:.1} proof_bytes={} cycles={} rows={:?} \
             memory_cells={} committed={}",
            proof.to_bytes().len(),
            stats.cycles,
            stats.table_heights,
            stats.memory_used,
            stats.total_committed,
        );
    }
    println!("{which}: peak_rss_mb={:.0}", peak_rss() as f64 / (1024.0 * 1024.0));
}
