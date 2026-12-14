//! Research build: repeated payments both ways, every proof of every position made, from DSM Core's own vector
//! (`economic_credit_repeated.bin`: A pays B 10, B pays A 4, A pays B 3, B pays A 2 through the production route;
//! every object in it passed Core's checks), measured on the machine this runs on.
//!
//! - `chain <vector> <dir> [threads]`: proves both registers from activation in payment order (A's faucet claim at 1,
//!   A's debit at 2, B's credit at 1, B's debit at 2, A's credit at 3, ...) and writes into `dir` what each device
//!   holds and nothing else: every carry `k{a|b}{q}.node` and each register's history witness for its next merge
//!   `h{a|b}{q}.in`.
//! - `credit <vector> <dir> <k> <stage|all> [threads]`: payment k's credit (1-4), from the payee's parent carry, the
//!   payer's carry and the payee's history witness, as `chain` wrote them, and no other position's bytes: one stage
//!   in a process of its own (its peak memory its own), or `all` in one process. Stages: `step`, `merge`, `auth` (a
//!   register's first step: its authority leaf), `csucc` (the credit successor's evidence, a leaf), `facts`
//!   (csucc's list and the payer's carry as the source), `fold` (a first step: auth's list then facts'), `discharge`, then `receive`:
//!   verifying the carry the credit made, as its receiver does. The narrowed carry checks no acceptance bundle: no
//!   segment, join or key sync is proven.
//! - `succ <mutations vector> <variant | synth:<policy|opsig|entropy>:<bytes>> <dir> <stage> [threads]`: successor
//!   evidence of `shape_successor_mutations.bin` read in segments (`guests/succ_seg.py`), one proof a process.
//!   Stages: `plan` (no proof: the cuts, what each segment hashes, the signature's chain steps and the pad that
//!   brings them to the bound), `seg<k>` (segment k in a node of its own, extending the run `seg<k-1>` saved in
//!   `dir`), `facts` (the facts node: the whole evidence when it is one segment; else its last segment with the run
//!   before it as its child or, with `SUCC_FACTS=run`, no segment of its own and the whole run as its child). The
//!   cuts are the planner's (`successor_seg_program::planned_cuts`), or `SUCC_CUTS=a,b,..`. A `synth` evidence is
//!   the vector's plain one with one run made `bytes` long, for sizing segments that are not the last: its device
//!   signature is not of it, so its last segment does not prove.
//!
//! - `reserve <lineage vector> <dir> <stage|all|sigs> [threads]`: the faucet reserve's lineage carry, from
//!   `research/reserve_vectors/vectors/reserve_lineage.bin` (three releases in a row through Core: A's at generation 1,
//!   B's at 2, C's at 3), one proof a process (its peak its own) or `all` in one: per generation g of 1, 2, 3 the
//!   release's head `rh{g}` (the entry's signature), the release leaf `rel{g}` over it (the release's signature), the
//!   reserve step `rs{g}` (from `rc{g-1}`), the entry's authority leaf `au{g}`, the reserve
//!   discharge `rc{g}`; then the claim at g (A's at 1, B's at 2, C's at 3, each its register's position 1): `cstep{g}`,
//!   `cmerge{g}` (owing F_res), `cauth{g}`, `csucc{g}`, `cfas{g}`, `cres{g}` (the facts node over RC_g: F_res after
//!   `cfas{g}`'s list) and `cdis{g}`. `sigs`: each signature's chain steps and the pad bringing it to the bound, and
//!   the `DBG_PAD` that sizes each signature proof at the bound (build with `--features bound-pad`).
//!
//! Each proof's time excludes the program's compile, done once per process before any timer.
use aggregation::{
    AggregateError, AggregateProof, EconomicClaims, EconomicDischarge, EconomicFacts, EconomicKind, EconomicMerge,
    EconomicStep, EconomicStepKind, EconomicSuccessorSegment, EconomicWork,
    GuestVersion, OutputClaims, SuccessorRun, aggregate_economic, aggregate_economic_work,
};
use isa::Prover;
use lean_vm_core::StableProver;
use std::collections::BTreeMap;
use std::time::Instant;
use vault_step::econ::{StepInputs, debit_step, vector_fields};
use vault_step::econ_final_program::{Owed, owed_facts, slot_of};
use vault_step::econ_program::{
    CreditInputs, Payment, REPEATED_PAYMENTS, Side, credit_sign_digest, vector_credit, vector_debit, vector_faucet,
};

type Node = (EconomicClaims, AggregateProof);
type Made = Result<(EconomicClaims, AggregateProof, isa::Stats), AggregateError>;
type D32 = [u8; 32];

#[repr(C)]
struct RUsage {
    times: [i64; 4],
    max_rss: i64,
    rest: [i64; 13],
}

unsafe extern "C" {
    fn getrusage(who: i32, usage: *mut RUsage) -> i32;
}

/// The heap this process holds, and its high-water mark since `mark` last lowered it: what each allocation adds,
/// counted on the system allocator.
mod heap {
    use std::alloc::{GlobalAlloc, Layout, System as Inner};
    use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

    pub static LIVE: AtomicUsize = AtomicUsize::new(0);
    pub static PEAK: AtomicUsize = AtomicUsize::new(0);
    /// The process's high-water mark, never lowered.
    pub static MAX: AtomicUsize = AtomicUsize::new(0);

    fn grew(by: usize) {
        let now = LIVE.fetch_add(by, Relaxed) + by;
        PEAK.fetch_max(now, Relaxed);
        MAX.fetch_max(now, Relaxed);
    }

    pub struct Counting;

    // SAFETY: every call is the inner allocator's, with its own arguments; the counters only observe.
    unsafe impl GlobalAlloc for Counting {
        unsafe fn alloc(&self, l: Layout) -> *mut u8 {
            let p = unsafe { Inner.alloc(l) };
            if !p.is_null() {
                grew(l.size());
            }
            p
        }
        unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
            let p = unsafe { Inner.alloc_zeroed(l) };
            if !p.is_null() {
                grew(l.size());
            }
            p
        }
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
            unsafe { Inner.dealloc(p, l) };
            LIVE.fetch_sub(l.size(), Relaxed);
        }
        unsafe fn realloc(&self, p: *mut u8, l: Layout, new: usize) -> *mut u8 {
            let q = unsafe { Inner.realloc(p, l, new) };
            if !q.is_null() {
                if new > l.size() {
                    grew(new - l.size());
                } else {
                    LIVE.fetch_sub(l.size() - new, Relaxed);
                }
            }
            q
        }
    }

    /// macOS: the process's resident and footprint bytes now, as `, rss R, footprint F MiB` (`proc_pid_rusage`).
    #[cfg(target_os = "macos")]
    fn resident() -> String {
        let (rss, footprint) = super::rss::now();
        format!(", rss {:.0}, footprint {:.0} MiB", mib(rss), mib(footprint))
    }

    #[cfg(not(target_os = "macos"))]
    fn resident() -> String {
        String::new()
    }

    pub fn mib(b: usize) -> f64 {
        b as f64 / (1024.0 * 1024.0)
    }

    /// The prover's spans. Always: the time in its proof-of-work searches (`Grind`), which is luck of the transcript
    /// and not work, summed apart ([`grinds`]). With `MEMPROF=1` (`print`): each other stage's heap at entry, its
    /// peak and at exit, nested as the spans are.
    pub struct Stages {
        stack: std::sync::Mutex<Vec<(usize, usize, std::time::Instant)>>,
        print: bool,
    }

    static GRIND_NANOS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    static GRINDS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

    /// The searches since the last call, and their seconds.
    pub fn grinds() -> (u64, f64) {
        (GRINDS.swap(0, Relaxed), GRIND_NANOS.swap(0, Relaxed) as f64 / 1e9)
    }

    impl Stages {
        pub fn install(print: bool) {
            use tracing_subscriber::layer::SubscriberExt;
            let s = tracing_subscriber::registry().with(Stages { stack: std::sync::Mutex::new(Vec::new()), print });
            tracing::subscriber::set_global_default(s).expect("one subscriber");
        }
    }

    impl<S: tracing::Subscriber + for<'a> tracing_subscriber::registry::LookupSpan<'a>> tracing_subscriber::Layer<S> for Stages {
        fn on_enter(&self, _: &tracing::span::Id, _: tracing_subscriber::layer::Context<'_, S>) {
            let mut st = self.stack.lock().expect("stack");
            st.push((PEAK.load(Relaxed), LIVE.load(Relaxed), std::time::Instant::now()));
            PEAK.store(LIVE.load(Relaxed), Relaxed);
        }
        fn on_exit(&self, id: &tracing::span::Id, cx: tracing_subscriber::layer::Context<'_, S>) {
            let mut st = self.stack.lock().expect("stack");
            let (outer, entry, t) = st.pop().expect("entered");
            let peak = PEAK.load(Relaxed);
            let name = cx.span(id).map(|s| s.name()).expect("a span");
            if name == "Grind" {
                GRIND_NANOS.fetch_add(t.elapsed().as_nanos() as u64, Relaxed);
                GRINDS.fetch_add(1, Relaxed);
                PEAK.store(outer.max(peak), Relaxed);
                return;
            }
            if !self.print {
                PEAK.store(outer.max(peak), Relaxed);
                return;
            }
            eprintln!(
                "MEM {:depth$}{name}: at entry {:.0}, peak {:.0}, at exit {:.0} MiB, {:.0} ms{}",
                "",
                mib(entry),
                mib(peak),
                mib(LIVE.load(Relaxed)),
                t.elapsed().as_secs_f64() * 1e3,
                resident(),
                depth = 2 * st.len()
            );
            PEAK.store(outer.max(peak), Relaxed);
        }
    }
}

#[global_allocator]
static ALLOC: heap::Counting = heap::Counting;

/// The resident set sampled during each proof (`RSS_SAMPLE=1`), and the allocator's freed memory returned to the
/// system before and after each proof (`PURGE=1`, as the SDK's bionic `M_PURGE`; macOS's
/// `malloc_zone_pressure_relief`).
mod rss {
    use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

    /// The highest resident set the sampler has seen since [`reset`].
    static MAX: AtomicUsize = AtomicUsize::new(0);

    /// The process's resident bytes and its footprint now.
    #[cfg(target_os = "macos")]
    pub fn now() -> (usize, usize) {
        unsafe extern "C" {
            fn proc_pid_rusage(pid: i32, flavor: i32, buffer: *mut u64) -> i32;
            fn getpid() -> i32;
        }
        // `struct rusage_info_v2`: a 16-byte uuid, then u64s; ri_resident_size and ri_phys_footprint are words 8, 9.
        let mut info = [0u64; 32];
        // SAFETY: `info` is larger than `struct rusage_info_v2`; flavor 2 is RUSAGE_INFO_V2.
        let failed = unsafe { proc_pid_rusage(getpid(), 2, info.as_mut_ptr()) } != 0;
        assert!(!failed, "proc_pid_rusage");
        (info[8] as usize, info[9] as usize)
    }

    #[cfg(not(target_os = "macos"))]
    pub fn now() -> (usize, usize) {
        let statm = std::fs::read_to_string("/proc/self/statm").expect("statm");
        let pages: usize = statm.split_whitespace().nth(1).expect("resident").parse().expect("pages");
        (pages * 4096, pages * 4096)
    }

    pub fn start_sampler() {
        std::thread::spawn(|| loop {
            MAX.fetch_max(now().0, Relaxed);
            std::thread::sleep(std::time::Duration::from_micros(500));
        });
    }

    pub fn reset() -> usize {
        let r = now().0;
        MAX.store(r, Relaxed);
        r
    }

    pub fn max() -> usize {
        MAX.load(Relaxed).max(now().0)
    }

    pub fn purge() {
        #[cfg(target_os = "macos")]
        {
            unsafe extern "C" {
                fn malloc_zone_pressure_relief(zone: *mut u8, goal: usize) -> usize;
            }
            // SAFETY: a null zone is every zone; a goal of 0 releases all it can.
            unsafe { malloc_zone_pressure_relief(std::ptr::null_mut(), 0) };
        }
    }
}

fn peak_mb() -> f64 {
    let mut usage = RUsage { times: [0; 4], max_rss: 0, rest: [0; 13] };
    // SAFETY: `usage` is a writable `struct rusage`; RUSAGE_SELF is 0.
    let failed = unsafe { getrusage(0, &mut usage) } != 0;
    assert!(!failed, "getrusage");
    let unit = if cfg!(target_os = "macos") { 1 } else { 1024 };
    (usage.max_rss as u64 * unit) as f64 / (1024.0 * 1024.0)
}

/// Every proof made, in order: (what, prove seconds, cycles).
static LOG: std::sync::Mutex<Vec<(String, f64, u64)>> = std::sync::Mutex::new(Vec::new());

fn timed(what: &str, make: impl FnOnce() -> Made) -> Node {
    let purge = std::env::var_os("PURGE").is_some();
    if purge {
        rss::purge();
    }
    let rss_start = rss::reset();
    heap::grinds();
    let t = Instant::now();
    let (claims, proof, stats) = make().unwrap_or_else(|e| panic!("{what}: {e:?}"));
    let prove = t.elapsed().as_secs_f64();
    if std::env::var_os("RSS_SAMPLE").is_some() {
        let m = |b: usize| b as f64 / (1024.0 * 1024.0);
        println!("{what}: rss_start_mb={:.0} rss_peak_mb={:.0} own_mb={:.0}", m(rss_start), m(rss::max()), m(rss::max() - rss_start));
    }
    if purge {
        rss::purge();
    }
    let (grinds, ground) = heap::grinds();
    let t = Instant::now();
    assert!(proof.verify_economic(&claims), "{what} verifies");
    println!(
        "{what}: cycles={} prove_ms={:.0} grind_ms={:.0} grinds={grinds} work_ms={:.0} verify_ms={:.1} proof_bytes={} peak_mb={:.0} rows={:?} committed={} memory={}",
        stats.cycles,
        prove * 1e3,
        ground * 1e3,
        (prove - ground) * 1e3,
        t.elapsed().as_secs_f64() * 1e3,
        proof.to_bytes().len(),
        peak_mb(),
        stats.table_heights,
        stats.total_committed,
        stats.memory_used
    );
    if std::env::var("DBG_COMMIT").is_ok() {
        commit_split(&stats);
    }
    // `PROOF_DUMP=<dir>`: every proof's bytes, numbered in the order made, for comparing two builds' proofs.
    if let Some(dir) = std::env::var_os("PROOF_DUMP") {
        let n = LOG.lock().expect("the log").len();
        let path = std::path::Path::new(&dir).join(format!("{n:03}.proof"));
        std::fs::write(&path, proof.to_bytes()).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    }
    LOG.lock().expect("the log").push((what.to_string(), prove, stats.cycles as u64));
    (claims, proof)
}

/// `DBG_COMMIT`: the committed words by what sizes them (the constant columns, memory, each table), at the
/// smallest powers of two holding the run's rows and memory (an estimate of the announced sizes).
fn commit_split(stats: &lean_vm_core::cpu::Stats) {
    let lg = |n: usize| n.max(1).next_power_of_two().trailing_zeros() as usize;
    let mut words = vec![0usize; 4 + stats.table_heights.len()];
    let mut cols = vec![0usize; words.len()];
    let mut values = vec![0usize, lg(stats.memory_used)];
    values.extend(stats.table_heights.iter().map(|&h| lg(h)));
    // The BLAKE3 table's two committed pieces, sized as the verifier sizes them.
    let blake3 = verifier::layout::OP_BLAKE3;
    let height = lg(stats.table_heights[blake3]).max(verifier::layout::TABLE_LOG_FLOORS[blake3]);
    values.extend(verifier::layout::blake3_pieces(stats.table_heights[blake3] as u64, height));
    for (src, adj) in lean_vm_core::cpu::col_kappa_sources(20).into_iter().flatten() {
        words[src] += 1 << (values[src] + adj);
        cols[src] += 1;
    }
    let names = ["const", "memory"].into_iter().chain(lean_vm_core::cpu::Stats::TABLES).chain(["blake3-first", "blake3-second"]);
    let parts: Vec<String> =
        names.zip(words.iter().zip(&cols)).map(|(n, (w, c))| format!("{n}:{c}x2^{}={w}", w.max(&1).ilog2() - c.max(&1).ilog2())).collect();
    println!("  commit est {} = {}", words.iter().sum::<usize>(), parts.join(" "));
}

fn work(kids: &[Node], w: EconomicWork<'_>) -> Made {
    aggregate_economic_work::<StableProver>(kids, 1, w)
}

/// Authority evidence's run of segments as the SDK proves it (`aggregation::authority::prove`, `guests/auth_seg.py`),
/// each segment timed with its own peak, then the facts node over the run (`authority: Some(0)`).
fn authority_leaf(what: &str, evidence: &[u8], position: &D32) -> Node {
    let run = authority_run(what, evidence, position);
    timed(what, || work(&[run], EconomicWork::Facts(&EconomicFacts { authority: Some(0), ..facts(vec![]) })))
}

/// The run of authority evidence's segments alone (`aggregation::authority::prove`), for a facts node that lists
/// other facts beside it: each proof's words and time printed, the stage's peak the whole run's.
fn authority_run(what: &str, evidence: &[u8], position: &D32) -> Node {
    let (g, d) = vault_step::authority_seg_program::register_of(evidence).expect("authority evidence that decodes");
    timed(&format!("{what} run"), || {
        let p = aggregation::authority::prove::<StableProver>(evidence, &g, &d, position)?;
        for (part, (s, ms)) in p.parts.iter().zip(&p.stats) {
            println!("{what} {part:?}: committed={} prove_ms={ms}", s.total_committed);
        }
        let (claims, proof) = p.run().clone();
        let (s, _) = p.stats.last().cloned().expect("a proof");
        Ok((claims, proof, s))
    })
}

/// The run of a reserve release's segments (`aggregation::release::prove`, `guests/rel_seg.py`), for the release
/// leaf over it: each proof's words and time printed, the stage's peak the whole run's.
fn release_run(what: &str, envelope: &[u8]) -> Node {
    timed(&format!("{what} run"), || {
        let p = aggregation::release::prove::<StableProver>(envelope)?;
        for (part, (s, ms)) in p.parts.iter().zip(&p.stats) {
            println!("{what} {part:?}: committed={} prove_ms={ms}", s.total_committed);
        }
        let (claims, proof) = p.run().clone();
        let (s, _) = p.stats.last().cloned().expect("a proof");
        Ok((claims, proof, s))
    })
}

/// The fact of successor evidence as the SDK proves it (`aggregation::successor::prove`): one facts leaf within one
/// proof's budget, else the planner's segments and the facts node over them (the stats are the facts node's).
fn successor_proofs(evidence: &[u8], key: [u8; vault_step::spx::PK_BYTES], signed: D32, of: aggregation::successor::Of) -> Made {
    let p = aggregation::successor::prove::<StableProver>(evidence, key, signed, of)?;
    let (stats, _) = p.stats.last().cloned().expect("the facts node");
    Ok((p.facts.0, p.facts.1, stats))
}

fn read(path: &str) -> Vec<u8> {
    std::fs::read(path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn put(out: &mut Vec<u8>, name: &str, bytes: &[u8]) {
    out.push(u8::try_from(name.len()).expect("a short name"));
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(&u32::try_from(bytes.len()).expect("under 4 GiB").to_be_bytes());
    out.extend_from_slice(bytes);
}

fn save_node(path: &str, (claims, proof): &Node) {
    let mut out = Vec::new();
    put(&mut out, "claims", &claims.to_bytes());
    put(&mut out, "proof", &proof.to_bytes());
    std::fs::write(path, out).unwrap_or_else(|e| panic!("{path}: {e}"));
}

fn load_node(path: &str) -> Node {
    let bytes = read(path);
    let f = vector_fields(&bytes).expect("a node file");
    let claims = EconomicClaims::from_bytes(f["claims"]).expect("claims decode");
    let proof = AggregateProof::from_bytes_of(GuestVersion::V2, f["proof"]).expect("a proof decodes");
    (claims, proof)
}

fn save_history(path: &str, siblings: &[D32]) {
    std::fs::write(path, siblings.concat()).unwrap_or_else(|e| panic!("{path}: {e}"));
}

fn load_history(path: &str) -> Vec<D32> {
    let bytes = read(path);
    assert_eq!(bytes.len(), 32 * vault_step::history::DEPTH, "{path}: 32 siblings");
    bytes.chunks(32).map(|c| c.try_into().expect("32 bytes")).collect()
}

fn name(side: Side) -> &'static str {
    if side == Side::A { "a" } else { "b" }
}

/// The history entry a carry's statement names.
fn entry_of(head: &Node) -> vault_step::history::Entry {
    let s = head.0.economic.expect("a carry");
    vault_step::history::Entry { network: s.network, genesis: s.genesis, device: s.device, position: s.position, claim: s.claim, root: s.root }
}

fn facts(kids: Vec<(usize, Vec<D32>)>) -> EconomicFacts {
    EconomicFacts { kids, authority: None, successor: None, credit_successor: None, faucet_successor: None, release_run: None, source: None, successor_run: None, reserve: None }
}

/// The facts a merge leaves owed after the list its step started (the authority's unless inherited, then the
/// successor's, and a credit's source), for the step `step` and the claim `claim`.
fn rest_owed(step: &Node, owed: &Owed, claim: &[u8]) -> Vec<D32> {
    let s = step.0.economic.expect("a step");
    let slot = slot_of(EconomicKind::Step.mark(), s.position, s.digests());
    let (fin, _) = vault_step::econ::claim(claim).expect("the claim");
    owed_facts(&slot, owed, &fin)
}

// ── Position 1, the faucet claim ─────────────────────────────────────────────

fn faucet(f: &BTreeMap<&str, &[u8]>, side: Side) -> Node {
    let (first, release) = vector_faucet(f, side).expect("the faucet claim");
    let faucet = vault_step::econ::faucet_step(&first, release).expect("Core's faucet claim");
    let step = EconomicStep { step: EconomicStepKind::Faucet(faucet.clone()), position_prev: 0, root_prev: first.root_prev };
    let s = name(side);
    let step1 = timed(&format!("{s}1 faucet step"), || aggregate_economic::<StableProver>(&[], vec![], vec![], None, OutputClaims::All, 1, &[], Some(&step)));
    let owed = Owed::of_faucet(&faucet);
    let history = vault_step::history::Fixed::default().siblings(1);
    let carry = timed(&format!("{s}1 faucet merge"), || work(&[step1], EconomicWork::Merge(&EconomicMerge { claim: first.claim.to_vec(), owed, history })));
    let o = &faucet.owed;
    let fa = vault_step::econ_final_program::authority_fact_of(first.authority).expect("Core's authority");
    let succ = vault_step::econ_final_program::faucet_successor_fact_unchecked(first.successor, &o[3].key, &o[3].message);
    let leaf_a = authority_leaf(&format!("{s}1 authority leaf"), first.authority, &aggregation::authority::position_of(first.manifest).expect("the manifest"));
    let leaf_s = timed(&format!("{s}1 faucet successor leaf"), || {
        successor_proofs(first.successor, o[3].key, o[3].message, aggregation::successor::Of::Faucet)
    });
    // The reserve-lineage carry RC_1 the release makes: the release leaf, the reserve step, the entry's authority
    // leaf, the reserve discharge. F_res is its fact.
    let rc = reserve_carry(&format!("{s}1"), None, release, &vault_step::history::Fixed::default().siblings(1));
    let n2 = timed(&format!("{s}1 facts 1-2"), || work(&[leaf_a, leaf_s], EconomicWork::Facts(&facts(vec![(0, vec![fa]), (1, vec![succ])]))));
    let all = timed(&format!("{s}1 facts 1-3"), || work(&[n2, rc], EconomicWork::Facts(&EconomicFacts { reserve: Some(1), ..facts(vec![(0, vec![fa, succ])]) })));
    timed(&format!("{s}1 discharge"), || work(&[carry, all], EconomicWork::Discharge(&EconomicDischarge { carry: 0, facts: 1 })))
}

/// The reserve-lineage carry the release `envelope` makes, extending `parent` (R_0 when none), each of its proofs
/// timed: the release's segments, the release leaf over their run, the reserve step, the entry's authority leaf, the
/// reserve discharge.
fn reserve_carry(s: &str, parent: Option<&Node>, envelope: &[u8], siblings: &[D32]) -> Node {
    let read = vault_step::reserve::release_read(envelope).expect("Core's release");
    let (r, parts) = vault_step::econ::release(envelope).expect("the release decodes");
    let (a, _) = vault_step::econ::authority(parts.entry_evidence, &r.entry.genesis, &r.entry.device, &r.entry.authority_position)
        .expect("the entry's evidence");
    let authority = vault_step::reserve::EntryAuthority::of(&a);
    let head = release_run(&format!("{s} release"), envelope);
    let rel = timed(&format!("{s} release leaf"), || {
        work(&[head], EconomicWork::Facts(&EconomicFacts { release_run: Some(0), ..facts(vec![]) }))
    });
    let (kids, rs) = match parent {
        None => (vec![rel], aggregation::EconomicReserveStep { parent: None, facts: 0, release: read, authority, history: siblings.to_vec() }),
        Some(p) => (vec![p.clone(), rel], aggregation::EconomicReserveStep { parent: Some(0), facts: 1, release: read, authority, history: siblings.to_vec() }),
    };
    let step = timed(&format!("{s} reserve step"), || work(&kids, EconomicWork::ReserveStep(&rs)));
    let au = authority_leaf(&format!("{s} entry authority leaf"), parts.entry_evidence, &r.entry.authority_position);
    timed(&format!("{s} reserve discharge"), || work(&[step, au], EconomicWork::Discharge(&EconomicDischarge { carry: 0, facts: 1 })))
}

// ── A debit ──────────────────────────────────────────────────────────────────

fn debit(i: &StepInputs<'_>, side: Side, parent: &Node, history: &[D32]) -> Node {
    let s = format!("{}{}", name(side), i.position_prev + 1);
    let d = debit_step(i).expect("Core's debit");
    let step = EconomicStep { step: EconomicStepKind::Debit(d.clone()), position_prev: i.position_prev, root_prev: i.root_prev };
    let step_node = timed(&format!("{s} debit step"), || {
        aggregate_economic::<StableProver>(std::slice::from_ref(parent), vec![], vec![], None, OutputClaims::All, 1, &[], Some(&step))
    });
    let owed = Owed::of(&d);
    let rest = rest_owed(&step_node, &owed, i.claim);
    let carry = timed(&format!("{s} debit merge"), || {
        work(std::slice::from_ref(&step_node), EconomicWork::Merge(&EconomicMerge { claim: i.claim.to_vec(), owed, history: history.to_vec() }))
    });
    let s2 = &d.owed[3];
    let fs = vault_step::econ_final_program::successor_fact_unchecked(i.successor, &s2.key, &s2.message);
    let succ = timed(&format!("{s} successor leaf"), || successor_proofs(i.successor, s2.key, s2.message, aggregation::successor::Of::Debit));
    let all = if rest.len() == 2 {
        let fa = vault_step::econ_final_program::authority_fact_of(i.authority).expect("Core's authority");
        assert_eq!(rest, vec![fa, fs], "{s}: the facts the merge owes");
        let auth = authority_leaf(&format!("{s} authority leaf"), i.authority, &aggregation::authority::position_of(i.manifest).expect("the manifest"));
        timed(&format!("{s} facts"), || work(&[auth, succ], EconomicWork::Facts(&facts(vec![(0, vec![fa]), (1, vec![fs])]))))
    } else {
        assert_eq!(rest, vec![fs], "{s}: the facts the merge owes");
        succ
    };
    timed(&format!("{s} discharge"), || work(&[carry, all], EconomicWork::Discharge(&EconomicDischarge { carry: 0, facts: 1 })))
}

// ── A credit, stage by stage ─────────────────────────────────────────────────

/// Everything payment `pay`'s credit is proven from: the payer's debit, the credit's inputs, the payee's own
/// successor and authority evidence.
struct Credit<'a> {
    pay: Payment,
    c: CreditInputs<'a>,
    successor: Vec<u8>,
    authority: Vec<u8>,
}

fn credit_inputs<'a>(f: &BTreeMap<&str, &'a [u8]>, pay: &Payment, payer: &'a vault_step::econ::DebitStep<'a>) -> Credit<'a> {
    let c = vector_credit(f, pay, payer).expect("the credit's inputs");
    let object = |ns: &str, addr: &D32| vault_step::econ_program::credit_vector_object(f, ns, addr).expect("an object Core read").to_vec();
    let successor = object("DSM/economic-dsm-successor-evidence/v1", &c.manifest.successor_addr);
    let authority = object("DSM/economic-authority-evidence/v1", &c.manifest.authority_addr);
    Credit { pay: *pay, c, successor, authority }
}

/// Where a credit's stages read and write their proofs.
struct Files<'d> {
    dir: &'d str,
    k: usize,
}

impl Files<'_> {
    fn stage(&self, what: &str) -> String {
        format!("{}/p{}_{what}.node", self.dir, self.k)
    }
}

/// The credit's stages in order: the step and merge; the owed list [authority (a register's first step), credit
/// successor, source]: the credit successor's leaf `csucc` (its evidence read and its device's signature verified,
/// no child), `facts` (csucc's list, then the payer's carry as the source: two children, no evidence), and for a
/// first credit the authority leaf `auth` and `fold` joining auth's list and facts', authority first; the
/// discharge. No node reads evidence beside a child: at Core's signature bound a node that did was over 2^24
/// committed words.
fn stages(cr: &Credit<'_>) -> Vec<String> {
    let mut out = vec!["step".to_string(), "merge".to_string()];
    if auth_needed(cr) {
        out.push("auth".into());
    }
    out.push("csucc".into());
    out.push("facts".into());
    if auth_needed(cr) {
        out.push("fold".into());
    }
    out.push("discharge".into());
    out
}

/// The register's authority fact, which a first credit owes first.
fn fa_of(cr: &Credit<'_>) -> D32 {
    vault_step::econ_final_program::authority_fact_of(&cr.authority).expect("Core's authority")
}

/// Runs stage `what` of the credit, its children loaded from `files` (or `held`, in one process) and its proof
/// saved.
fn run_stage(cr: &Credit<'_>, what: &str, files: &Files<'_>, parent: Option<&Node>, payer_carry: &Node, history: &[D32], held: &mut BTreeMap<String, Node>) -> Node {
    let get = |held: &BTreeMap<String, Node>, k: &str| held.get(k).cloned().unwrap_or_else(|| load_node(&files.stage(k)));
    let c = &cr.c;
    let tag = format!("p{} {}{} {what}", files.k, name(cr.pay.payer.other()), cr.pay.credit_at);
    let node = match what {
        "step" => {
            let step = EconomicStep { step: EconomicStepKind::Credit(c.clone()), position_prev: c.position_prev, root_prev: c.root_prev };
            let kids: Vec<Node> = parent.into_iter().cloned().collect();
            timed(&tag, || aggregate_economic::<StableProver>(&kids, vec![], vec![], None, OutputClaims::All, 1, &[], Some(&step)))
        }
        "merge" => {
            let owed = Owed::of_credit(c).expect("the credit's owed values");
            let merge = EconomicMerge { claim: c_claim_bytes(c).to_vec(), owed, history: history.to_vec() };
            timed(&tag, || work(&[get(held, "step")], EconomicWork::Merge(&merge)))
        }
        "auth" => authority_leaf(&tag, &cr.authority, &cr.c.manifest.authority_position),
        "csucc" => {
            let succ = Some((cr.successor.clone(), c.authority.key, credit_sign_digest(c)));
            timed(&tag, || work(&[], EconomicWork::Facts(&EconomicFacts { credit_successor: succ, ..facts(vec![]) })))
        }
        "facts" => {
            let fc = vault_step::econ_final_program::credit_successor_fact_unchecked(&cr.successor, &c.authority.key, &credit_sign_digest(c));
            let kids = [get(held, "csucc"), payer_carry.clone()];
            timed(&tag, || work(&kids, EconomicWork::Facts(&EconomicFacts { source: Some(1), ..facts(vec![(0, vec![fc])]) })))
        }
        "fold" => {
            let p = payer_carry.0.economic.expect("a carry");
            let src = vault_step::credit_facts::source(&p.network, &p.genesis, &p.device, p.position, &p.anchors);
            let fc = vault_step::econ_final_program::credit_successor_fact_unchecked(&cr.successor, &c.authority.key, &credit_sign_digest(c));
            let kids = [get(held, "auth"), get(held, "facts")];
            timed(&tag, || work(&kids, EconomicWork::Facts(&facts(vec![(0, vec![fa_of(cr)]), (1, vec![fc, src])]))))
        }
        "discharge" => {
            let last = if auth_needed(cr) { "fold" } else { "facts" };
            timed(&tag, || work(&[get(held, "merge"), get(held, last)], EconomicWork::Discharge(&EconomicDischarge { carry: 0, facts: 1 })))
        }
        other => panic!("stage {other}"),
    };
    held.insert(what.to_string(), node.clone());
    node
}

/// Whether the credit's merge owes its register's authority fact (a register's first step proves its authority;
/// a later one inherits it from its parent carry).
fn auth_needed(cr: &Credit<'_>) -> bool {
    cr.c.position_prev == 0
}

fn c_claim_bytes<'a>(c: &CreditInputs<'a>) -> &'a [u8] {
    CLAIMS.with(|m| *m.borrow().get(&(c.genesis, c.position_prev + 1)).expect("the credit's claim"))
}

thread_local! {
    /// Each register's claims by (genesis, position), as the vector holds them.
    static CLAIMS: std::cell::RefCell<BTreeMap<(D32, u64), &'static [u8]>> = const { std::cell::RefCell::new(BTreeMap::new()) };
}

fn credit_all(cr: &Credit<'_>, files: &Files<'_>, parent: Option<&Node>, payer_carry: &Node, history: &[D32]) -> Node {
    let mut held = BTreeMap::new();
    let t = Instant::now();
    let all = stages(cr);
    for what in &all {
        run_stage(cr, what, files, parent, payer_carry, history, &mut held);
    }
    let k = held.remove("discharge").expect("the credit's carry");
    println!(
        "payment {} credit ({}{}): {} proofs in {:.2} s, peak {:.0} MB",
        files.k,
        name(cr.pay.payer.other()),
        cr.pay.credit_at,
        all.len(),
        t.elapsed().as_secs_f64(),
        peak_mb()
    );
    k
}

fn register_claims(f: &BTreeMap<&str, &'static [u8]>) {
    CLAIMS.with(|m| {
        let mut m = m.borrow_mut();
        for side in [Side::A, Side::B] {
            let g: D32 = f[format!("{}_genesis", name(side)).as_str()].try_into().expect("32 bytes");
            for q in 1..=64u64 {
                if let Some(bytes) = f.get(format!("{}_claim_{q}", name(side)).as_str()) {
                    m.insert((g, q), *bytes);
                }
            }
        }
    });
}

/// The vector cut to what credit `pay` may read and nothing else: the payee's claim at the credit, the payer's at
/// the debit, the two roots before them (which the payee's parent carry and the debit's own witness state), and the
/// objects reachable from those claims by address (a manifest names its witness, successor, authority and
/// provenance). Every other position's claim, root and object is absent, so a
/// read of history fails the run. Returns the cut and how many objects it kept.
fn only_for(f: &BTreeMap<&str, &'static [u8]>, pay: &Payment) -> (BTreeMap<&'static str, &'static [u8]>, usize) {
    let leak = |s: String| -> &'static str { Box::leak(s.into_boxed_str()) };
    let (ps, qs) = (name(pay.payer), name(pay.payer.other()));
    let mut out: BTreeMap<&'static str, &'static [u8]> = BTreeMap::new();
    for k in ["network", "a_genesis", "a_device", "b_genesis", "b_device"] {
        out.insert(k, f[k]);
    }
    let claims = [format!("{qs}_claim_{}", pay.credit_at), format!("{ps}_claim_{}", pay.debit_at)];
    for k in claims.iter() {
        out.insert(leak(k.clone()), f[k.as_str()]);
    }
    for k in [format!("{qs}_root_{}", pay.credit_at - 1), format!("{ps}_root_{}", pay.debit_at - 1)] {
        if let Some(v) = f.get(k.as_str()) {
            out.insert(leak(k), v);
        }
    }
    let n = u64::from_be_bytes(<[u8; 8]>::try_from(f["objects"]).expect("a count"));
    let objs: Vec<(&[u8], &[u8], &[u8])> = (0..n)
        .map(|i| (f[format!("obj{i}_ns").as_str()], f[format!("obj{i}_addr").as_str()], f[format!("obj{i}_bytes").as_str()]))
        .collect();
    // Reachable by address from the two claims.
    let mut held: Vec<&[u8]> = claims.iter().map(|k| f[k.as_str()]).collect();
    let mut kept = vec![false; objs.len()];
    loop {
        let before = kept.iter().filter(|k| **k).count();
        for (i, (_, addr, bytes)) in objs.iter().enumerate() {
            if !kept[i] && held.iter().any(|h| h.windows(32).any(|w| w == *addr)) {
                kept[i] = true;
                held.push(bytes);
            }
        }
        if kept.iter().filter(|k| **k).count() == before {
            break;
        }
    }
    let mut j = 0u64;
    for (i, (ns, addr, bytes)) in objs.iter().enumerate() {
        if kept[i] {
            out.insert(leak(format!("obj{j}_ns")), ns);
            out.insert(leak(format!("obj{j}_addr")), addr);
            out.insert(leak(format!("obj{j}_bytes")), bytes);
            j += 1;
        }
    }
    out.insert("objects", Box::leak(Box::new(j.to_be_bytes())));
    (out, j as usize)
}

fn threads(arg: Option<&String>) {
    if let Some(t) = arg {
        StableProver::set_num_threads(t.parse().expect("threads"));
    }
    StableProver::init();
    let t = Instant::now();
    let code = aggregation::guest_of(GuestVersion::V2).prog.len();
    println!("setup: program of {code} instructions compiled in {:.0} ms", t.elapsed().as_secs_f64() * 1e3);
}

fn leak(path: &str) -> &'static [u8] {
    Box::leak(read(path).into_boxed_slice())
}

// ── Successor evidence in segments ──────────────────────────────────────────

/// The length-delimited fields of successor evidence as `prost` writes it: each field's number and value.
fn evidence_fields(mut bytes: &[u8]) -> Vec<(u8, Vec<u8>)> {
    let mut out = Vec::new();
    while let Some((&tag, mut rest)) = bytes.split_first() {
        assert_eq!(tag & 7, 2, "a length-delimited field");
        let (mut len, mut shift) = (0usize, 0);
        loop {
            let (&byte, after) = rest.split_first().expect("a length");
            rest = after;
            len |= usize::from(byte & 0x7F) << shift;
            shift += 7;
            if byte & 0x80 == 0 {
                break;
            }
        }
        let (value, after) = rest.split_at(len);
        out.push((tag >> 3, value.to_vec()));
        bytes = after;
    }
    out
}

fn evidence_of(fields: &[(u8, Vec<u8>)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (number, value) in fields {
        out.push(number << 3 | 2);
        let mut n = value.len();
        loop {
            let byte = (n & 0x7F) as u8;
            n >>= 7;
            out.push(if n == 0 { byte } else { byte | 0x80 });
            if n == 0 {
                break;
            }
        }
        out.extend_from_slice(value);
    }
    out
}

/// The vector's plain evidence with one run made `bytes` long (`policy`: the carried token policy; `opsig`: the
/// operation's own signature field; `entropy`), its commitment the chain tip of the changed fields. Its device
/// signature is the plain evidence's, so not of it. For sizing segments that are not the last.
fn synthetic(plain: &[u8], what: &str, bytes: usize) -> Vec<u8> {
    let mut fields = evidence_fields(plain);
    let filler: Vec<u8> = (0..bytes).map(|i| (i % 251) as u8).collect();
    if what == "entropy" {
        fields.iter_mut().find(|(n, _)| *n == 5).expect("the entropy").1 = filler;
    } else {
        let op = &mut fields.iter_mut().find(|(n, _)| *n == 4).expect("the operation").1;
        // A transfer: its tag, then length-prefixed fields: the recipient device, its genesis, the amount, the
        // policy commit, the terms, the policy, the signature.
        let mut at = 1;
        let mut parts = Vec::new();
        for _ in 0..7 {
            let len = u32::from_le_bytes(op[at..at + 4].try_into().expect("a length")) as usize;
            parts.push(op[at + 4..at + 4 + len].to_vec());
            at += 4 + len;
        }
        let tail = op[at..].to_vec();
        parts[if what == "policy" { 5 } else { 6 }] = filler;
        let mut rebuilt = vec![op[0]];
        for part in &parts {
            rebuilt.extend((part.len() as u32).to_le_bytes());
            rebuilt.extend_from_slice(part);
        }
        rebuilt.extend(tail);
        *op = rebuilt;
    }
    // The chain tip of the changed fields, as the read computes it up to the commitment's field.
    let e = evidence_of(&fields);
    let plan = vault_step::successor_seg_program::Plan::new(&e, &[]);
    let tip = plan.segments.last().expect("a segment").to.tip.finalize();
    fields.iter_mut().find(|(n, _)| *n == 7).expect("the commitment").1 = tip.to_vec();
    evidence_of(&fields)
}

/// The WOTS+ chain steps a verification of the signature walks: what the bound (16,830) is of.
fn chain_steps(key: &[u8; vault_step::spx::PK_BYTES], signed: &D32, signature: &[u8]) -> u32 {
    let walk = vault_step::spx::walk(key, signed, signature);
    let mut message = walk.fors_pk;
    let mut steps = 0;
    for root in &walk.roots {
        steps += vault_step::spx::wots_digits(&message).iter().map(|d| 15 - d).sum::<u32>();
        message = *root;
    }
    steps
}

/// The committed words the prover's own layout gives for a run's table rows and memory (`layout_of`, the 2^19-cell
/// bytecode of the second program).
fn committed_of(memory: usize, rows: [usize; 7]) -> usize {
    let l = lean_vm_core::cpu::layout_of(19, memory.next_power_of_two().trailing_zeros() as usize, rows);
    l.placements.iter().filter(|p| p.n_vars != usize::MAX).map(|p| 1usize << p.n_vars).sum()
}

/// `words <memory> <r0,..,r6>`: the committed words at those rows, then for each table (and memory) the rows more
/// that first raise the total and the rows more that first bring it to 2^24 or past, that table alone growing.
fn words(memory: usize, rows: [usize; 7]) {
    let at = committed_of(memory, rows);
    println!("words: committed={at} margin={}", (1usize << 24) as i64 - at as i64);
    let names = ["XOR", "MUL", "SET", "DEREF", "JUMP", "KECCAK", "BLAKE3", "memory"];
    for (t, name) in names.iter().enumerate() {
        let f = |extra: usize| {
            if t == 7 {
                committed_of(memory + extra, rows)
            } else {
                let mut r = rows;
                r[t] += extra;
                committed_of(memory, r)
            }
        };
        // The first `extra` at which `f` reaches `goal` (f is non-decreasing in each table's rows).
        let first = |goal: usize| -> Option<usize> {
            let mut hi = 1usize;
            while f(hi) < goal {
                hi *= 2;
                if hi > 1 << 26 {
                    return None;
                }
            }
            let mut lo = 0usize;
            while hi - lo > 1 {
                let mid = (lo + hi) / 2;
                if f(mid) >= goal { hi = mid } else { lo = mid }
            }
            Some(hi)
        };
        let up = first(at + 1).expect("a larger table");
        let over = first(1 << 24);
        println!(
            "  {name}: +{up} rows raise it to {} (+{}); +{} rows reach 2^24",
            f(up),
            f(up) - at,
            over.map_or("none below 2^26".to_string(), |o| o.to_string())
        );
    }
}

/// `profile <DBG_PROF_DUMP file>`: a run's rows of each table and the cells its static allocations take, by
/// function of the second program and by part (the SPX check `sx_`, the successor read `ss_`/`bs_`, the facts and
/// merge `fx_`/`ef_`/`fo_`, the rest: the node and its verifier of children). A loop's frames count once per
/// reservation (`AllocFrames`), so the cells are a lower bound where loops reserve many.
fn profile(path: &str) {
    let program = aggregation::guest_of(aggregation::GuestVersion::V2);
    let text = std::fs::read_to_string(path).expect("the dump");
    let mut fns: Vec<(String, u32, u32)> = Vec::new();
    let mut counts: Vec<(u32, u64)> = Vec::new();
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("F ") {
            let v: Vec<&str> = rest.split(' ').collect();
            fns.push((v[0].to_string(), v[1].parse().expect("an entry"), v[2].parse().expect("a length")));
        } else if !line.starts_with('#') {
            let (pc, c) = line.split_once(' ').expect("pc count");
            counts.push((pc.parse().expect("a pc"), c.parse().expect("a count")));
        }
    }
    let kinds = ["Xor", "Mul", "Set", "Deref", "Jump", "Keccak", "Blake3"];
    let owner = |pc: u32| fns.iter().find(|(_, e, l)| pc >= *e && pc < e + l).map_or("?".to_string(), |f| f.0.clone());
    let part = |name: &str| {
        let base = name.trim_start_matches("__loop0_").trim_start_matches("__loop1_").trim_start_matches("__loop2_");
        if base.starts_with("sx_") {
            "spx"
        } else if base.starts_with("ss_") || base.starts_with("bs_") {
            "successor read"
        } else if base.starts_with("fx_") || base.starts_with("ef_") || base.starts_with("fo_") || base.starts_with("es_") {
            "facts/merge/step"
        } else {
            "node + child verifier"
        }
    };
    let mut by_fn: BTreeMap<String, [u64; 8]> = BTreeMap::new();
    for &(pc, c) in &counts {
        let op = format!("{:?}", program.prog[pc as usize]);
        let k = kinds.iter().position(|k| op.starts_with(k));
        let e = by_fn.entry(owner(pc)).or_insert([0; 8]);
        if let Some(k) = k {
            e[k] += c;
        }
        for h in program.hints.get(&pc).map(Vec::as_slice).unwrap_or(&[]) {
            e[7] += c * match h {
                isa::RHint::Alloc { size, .. } | isa::RHint::AllocFrames { size, .. } => u64::from(*size),
                isa::RHint::AllocArm { sizes, .. } => u64::from(*sizes.iter().max().unwrap_or(&0)),
                _ => 0,
            };
        }
    }
    let mut parts: BTreeMap<&str, [u64; 8]> = BTreeMap::new();
    for (name, v) in &by_fn {
        let p = parts.entry(part(name)).or_insert([0; 8]);
        for k in 0..8 {
            p[k] += v[k];
        }
    }
    println!("profile parts [XOR, MUL, SET, DEREF, JUMP, KECCAK, BLAKE3, static cells]:");
    for (p, v) in &parts {
        println!("  {p}: {v:?}");
    }
    for (col, what) in [(1, "MUL"), (7, "static cells")] {
        let mut v: Vec<_> = by_fn.iter().collect();
        v.sort_by_key(|(_, r)| std::cmp::Reverse(r[col]));
        println!("profile top by {what}:");
        for (name, r) in v.iter().take(25) {
            println!("  {:>8} {name} ({})", r[col], part(name));
        }
    }
}

/// `sigs`: one signature's WOTS+ chain steps (what the bound, 16,830 = 17 layers of 990, is of), the BLAKE3 rows
/// that bring it to the bound, and how many of its 1,139 digits are 15 (a chain with no step) and 0.
fn sig_line(what: &str, key: &[u8; vault_step::spx::PK_BYTES], signed: &D32, sig: &[u8]) -> u32 {
    let walk = vault_step::spx::walk(key, signed, sig);
    assert_eq!(walk.roots.last().expect("17 roots")[..], key[32..], "{what}: the signature ends at the key's root");
    let mut message = walk.fors_pk;
    let (mut steps, mut fifteens, mut zeros) = (0u32, 0u32, 0u32);
    for root in &walk.roots {
        for d in vault_step::spx::wots_digits(&message) {
            steps += 15 - d;
            fifteens += u32::from(d == 15);
            zeros += u32::from(d == 0);
        }
        message = *root;
    }
    println!("sig {what}: steps={steps} pad={} digits15={fifteens} digits0={zeros}", 16_830 - steps);
    16_830 - steps
}

/// `sigs <repeated vector>`: every signature a proof of the repeated payments checks, by the proof that checks it.
fn sigs(f: &BTreeMap<&str, &'static [u8]>) {
    use vault_step::econ_final_program as fp;
    use vault_step::spx::SIG_BYTES;
    let key = |b: &[u8]| -> [u8; vault_step::spx::PK_BYTES] { b.try_into().expect("a key") };
    let at = |b: &'static [u8], a: usize| -> &'static [u8] { &b[a..a + SIG_BYTES] };
    let last = |b: &'static [u8]| -> &'static [u8] { &b[b.len() - SIG_BYTES..] };
    let claim = |what: &str, bytes: &[u8]| {
        let (c, sig) = vault_step::econ::claim(bytes).expect("the claim");
        sig_line(&format!("{what} merge (claim S1)"), &c.key, &c.sign_digest, sig);
    };
    let authority = |what: &str, ev: &'static [u8]| {
        use vault_step::econ::{TAG_DELEGATION_SIGN, TAG_TRANSITION_SIGN};
        use vault_step::reference::h;
        let a = sig_line(&format!("{what} authority (delegation)"), &key(&ev[63..127]), &h(TAG_DELEGATION_SIGN, &[&ev[134..316]]), at(ev, fp::AUTHORITY_SIG_AT[0]));
        let b = sig_line(&format!("{what} authority (transition)"), &key(&ev[180..244]), &h(TAG_TRANSITION_SIGN, &[&ev[50_183..50_323]]), at(ev, fp::AUTHORITY_SIG_AT[1]));
        println!("sig {what} authority leaf: pad={}", a + b);
    };
    let (first, release) = vector_faucet(f, Side::A).expect("the faucet claim");
    let faucet = vault_step::econ::faucet_step(&first, release).expect("Core's faucet claim");
    claim("a1", first.claim);
    authority("a1", first.authority);
    let o = &faucet.owed[3];
    sig_line("a1 faucet successor leaf", &o.key, &o.message, at(first.successor, fp::FAUCET_SUCCESSOR_SIG_AT));
    {
        use vault_step::econ::{TAG_DIRECTORY_ENTRY, TAG_RELEASE_SIGN};
        use vault_step::reference::h;
        let k = key(&release[221..285]);
        let e = sig_line("a1 release head (entry)", &k, &h(TAG_DIRECTORY_ENTRY, &[&release[327..102_148]]), at(release, fp::RELEASE_ENTRY_SIG_AT));
        let r = sig_line("a1 release leaf (release)", &k, &h(TAG_RELEASE_SIGN, &[&release[4..152_008]]), at(release, fp::RELEASE_SIG_AT));
        println!("sig a1 release head: pad={e}");
        println!("sig a1 release leaf: pad={r}");
    }
    let debits: Vec<_> = REPEATED_PAYMENTS.iter().map(|p| vector_debit(f, p.payer, p.debit_at).expect("the debit's inputs")).collect();
    let steps: Vec<_> = debits.iter().map(|i| debit_step(i).expect("Core's debit")).collect();
    for (k, (pay, i)) in REPEATED_PAYMENTS.iter().zip(&debits).enumerate() {
        let d = format!("{}{}", name(pay.payer), pay.debit_at);
        claim(&format!("{d} debit"), i.claim);
        let s = &steps[k].owed[3];
        sig_line(&format!("{d} successor leaf"), &s.key, &s.message, last(i.successor));
        let cr = credit_inputs(f, pay, &steps[k]);
        let c = format!("p{} {}{}", k + 1, name(pay.payer.other()), pay.credit_at);
        claim(&c, c_claim_bytes(&cr.c));
        sig_line(&format!("{c} csucc (credit successor leaf)"), &cr.c.authority.key, &credit_sign_digest(&cr.c), last(Box::leak(cr.successor.clone().into_boxed_slice())));
        if auth_needed(&cr) {
            authority(&c, Box::leak(cr.authority.clone().into_boxed_slice()));
        }
    }
}

fn succ(args: &[String]) {
    use vault_step::successor_seg_program as sp;
    let (vector, which, dir, stage) = (leak(&args[1]), args[2].as_str(), args[3].as_str(), args[4].as_str());
    let f = vector_fields(vector).expect("the vector");
    let d32 = |name: &str| -> D32 { f[name].try_into().expect("32 bytes") };
    let key: [u8; vault_step::spx::PK_BYTES] = f["ak"].try_into().expect("a key");
    let n = u64::from_be_bytes(f["variants"].try_into().expect("a count"));
    let named = |name: &str| -> &[u8] {
        let Some(i) = (0..n).find(|i| f[format!("v{i}_name").as_str()] == name.as_bytes()) else { panic!("no variant {name}") };
        f[format!("v{i}_successor").as_str()]
    };
    let evidence: Vec<u8> = match which.strip_prefix("synth:") {
        Some(spec) => {
            let (what, bytes) = spec.split_once(':').expect("synth:<what>:<bytes>");
            synthetic(named("plain"), what, bytes.parse().expect("a byte count"))
        }
        None => named(which).to_vec(),
    };
    let cuts: Vec<u64> = match std::env::var("SUCC_CUTS") {
        Ok(list) => list.split(',').filter(|c| !c.is_empty()).map(|c| c.parse().expect("a cut")).collect(),
        Err(_) => sp::planned_cuts(&evidence, &sp::BUDGET),
    };
    let plan = sp::Plan::new(&evidence, &cuts);
    let count = plan.segments.len();
    let to = &plan.segments[count - 1].to;
    let signed = vault_step::econ::substrate_sign_digest(&d32("genesis"), &d32("device"), &to.c_dsm_plus, &to.operation_digest);
    let hashed = sp::hashed(&evidence, &plan);
    let run_file = |k: usize| format!("{dir}/succ_{}_run{k}.node", which.replace(':', "_"));
    std::fs::create_dir_all(dir).expect("the directory");
    if stage == "plan" {
        println!("succ {which}: {} bytes, {count} segments, cuts {cuts:?}", evidence.len());
        for (k, (seg, h)) in plan.segments.iter().zip(&hashed).enumerate() {
            println!("succ {which} seg{k}: bytes {}..{} ({} steps), {h} bytes hashed", seg.from.p, seg.to.p, seg.steps.len());
        }
        let at = to.p as usize + 4;
        if evidence.len() == at + vault_step::spx::SIG_BYTES && which.strip_prefix("synth:").is_none() {
            let steps = chain_steps(&key, &signed, &evidence[at..]);
            println!("succ {which}: the device's signature walks {steps} chain steps: {} pad blocks to the bound", (16_830 - steps).div_ceil(64));
        }
        return;
    }
    threads(args.get(5));
    let segment = |k: usize, child: Option<usize>| EconomicSuccessorSegment { evidence: &evidence, plan: &plan, index: k, key, signed, credit: false, child };
    let node = match stage {
        s if s.starts_with("seg") => {
            let k: usize = s[3..].parse().expect("a segment index");
            let kids: Vec<Node> = (k > 0).then(|| load_node(&run_file(k - 1))).into_iter().collect();
            let node = timed(&format!("succ {which} seg{k} of {count} ({} hashed)", hashed[k]), || {
                work(&kids, EconomicWork::SuccessorSegment(&segment(k, (k > 0).then_some(0))))
            });
            save_node(&run_file(k), &node);
            node
        }
        "facts" => {
            let whole_run = std::env::var("SUCC_FACTS").is_ok_and(|v| v == "run");
            let here = Some((evidence.clone(), key, signed));
            if whole_run {
                let kids = [load_node(&run_file(count - 1))];
                timed(&format!("succ {which} facts over the run of {count}"), || {
                    work(&kids, EconomicWork::Facts(&EconomicFacts { successor_run: Some(SuccessorRun { child: 0, cuts: vec![] }), ..facts(vec![]) }))
                })
            } else if count == 1 {
                timed(&format!("succ {which} facts, one segment ({} hashed)", hashed[0]), || {
                    work(&[], EconomicWork::Facts(&EconomicFacts { successor: here, ..facts(vec![]) }))
                })
            } else {
                let kids = [load_node(&run_file(count - 2))];
                timed(&format!("succ {which} facts with the last of {count} ({} hashed)", hashed[count - 1]), || {
                    work(&kids, EconomicWork::Facts(&EconomicFacts { successor: here, successor_run: Some(SuccessorRun { child: 0, cuts: cuts.clone() }), ..facts(vec![]) }))
                })
            }
        }
        other => panic!("succ stage {other}"),
    };
    let st = node.0.economic.expect("a statement");
    println!("succ {which} {stage}: kind {:?}, first {}, last {}; peak {:.0} MB", st.kind, st.device[0], st.device[16], peak_mb());
}

fn main() {
    // `MEMPROF=1`: each prover stage's time and heap (entry, peak, exit), nested as the prover's spans are.
    heap::Stages::install(std::env::var_os("MEMPROF").is_some());
    if std::env::var_os("RSS_SAMPLE").is_some() {
        rss::start_sampler();
    }
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("chain") => {
            let (vector, dir) = (leak(&args[1]), args[2].as_str());
            threads(args.get(3));
            let f = vector_fields(vector).expect("the vector");
            register_claims(&f);
            std::fs::create_dir_all(dir).expect("the directory");
            let t = Instant::now();
            let mut carries: BTreeMap<(&str, u64), Node> = BTreeMap::new();
            let mut hist: BTreeMap<&str, vault_step::history::Fixed> = BTreeMap::new();
            let keep = |carries: &mut BTreeMap<(&str, u64), Node>, hist: &mut BTreeMap<&str, vault_step::history::Fixed>, side: Side, q: u64, k: Node| {
                let s = name(side);
                save_node(&format!("{dir}/k{s}{q}.node"), &k);
                let h = hist.entry(s).or_default();
                h.append(&entry_of(&k));
                save_history(&format!("{dir}/h{s}{}.in", q + 1), &h.siblings(q + 1));
                carries.insert((s, q), k);
            };
            let k = faucet(&f, Side::A);
            keep(&mut carries, &mut hist, Side::A, 1, k);
            save_history(&format!("{dir}/hb1.in"), &vault_step::history::Fixed::default().siblings(1));
            let debits: Vec<_> = REPEATED_PAYMENTS.iter().map(|p| vector_debit(&f, p.payer, p.debit_at).expect("the debit's inputs")).collect();
            let steps: Vec<_> = debits.iter().map(|i| debit_step(i).expect("Core's debit")).collect();
            for (k, (pay, i)) in REPEATED_PAYMENTS.iter().zip(&debits).enumerate() {
                let (ps, qs) = (name(pay.payer), name(pay.payer.other()));
                let parent = carries[&(ps, pay.debit_at - 1)].clone();
                let h = hist[ps].siblings(pay.debit_at);
                let kd = debit(i, pay.payer, &parent, &h);
                keep(&mut carries, &mut hist, pay.payer, pay.debit_at, kd);
                let cr = credit_inputs(&f, pay, &steps[k]);
                let files = Files { dir, k: k + 1 };
                let parent = (pay.credit_at > 1).then(|| carries[&(qs, pay.credit_at - 1)].clone());
                let h = hist.get(qs).map_or_else(|| vault_step::history::Fixed::default().siblings(1), |h| h.siblings(pay.credit_at));
                let kc = credit_all(&cr, &files, parent.as_ref(), &carries[&(ps, pay.debit_at)], &h);
                keep(&mut carries, &mut hist, pay.payer.other(), pay.credit_at, kc);
            }
            println!("chain: both registers, 9 positions, in {:.1} s", t.elapsed().as_secs_f64());
            let log = LOG.lock().expect("the log");
            let worst = log.iter().map(|(_, s, _)| *s).fold(0.0, f64::max);
            println!("chain: {} proofs, longest {:.2} s, peak {:.0} MB", log.len(), worst, peak_mb());
        }
        Some("credit") => {
            let (vector, dir) = (leak(&args[1]), args[2].as_str());
            let k: usize = args[3].parse().expect("a payment, 1-4");
            let stage = args[4].as_str();
            threads(args.get(5));
            let whole = vector_fields(vector).expect("the vector");
            let pay = REPEATED_PAYMENTS[k - 1];
            let (f, kept) = only_for(&whole, &pay);
            let total = u64::from_be_bytes(<[u8; 8]>::try_from(whole["objects"]).expect("a count"));
            println!("reads: {kept} of the vector's {total} objects, reachable from the two claims of this payment");
            register_claims(&f);
            let (ps, qs) = (name(pay.payer), name(pay.payer.other()));
            let files = Files { dir, k };
            if stage == "receive" {
                let path = format!("{dir}/k{qs}{}.node", pay.credit_at);
                let (claims, proof) = load_node(&path);
                let s = claims.economic.expect("a statement");
                assert_eq!((s.kind, s.position, s.owed), (EconomicKind::Carry, pay.credit_at, [0u8; 32]), "a carry owing nothing");
                // `RECEIVE_RUNS`: how many times (default 5), for a profile of the receiver's check.
                let runs: usize = std::env::var("RECEIVE_RUNS").map_or(5, |r| r.parse().expect("a count"));
                for run in 0..runs {
                    let t = Instant::now();
                    assert!(proof.verify_economic(&claims), "the carry verifies");
                    println!("receive {qs}{} run {run}: verify_ms={:.1}", pay.credit_at, t.elapsed().as_secs_f64() * 1e3);
                }
                println!("receive: peak {:.0} MB", peak_mb());
                return;
            }
            // What the payee holds: its parent carry and its history witness; and the payer's carry.
            let i = vector_debit(&f, pay.payer, pay.debit_at).expect("the payer's debit inputs");
            let payer_step = debit_step(&i).expect("Core's debit");
            let cr = credit_inputs(&f, &pay, &payer_step);
            let parent = (pay.credit_at > 1).then(|| load_node(&format!("{dir}/k{qs}{}.node", pay.credit_at - 1)));
            let payer_carry = load_node(&format!("{dir}/k{ps}{}.node", pay.debit_at));
            let h = load_history(&format!("{dir}/h{qs}{}.in", pay.credit_at));
            if let Some(parent) = &parent {
                assert_eq!(parent.0.economic.expect("a carry").root, cr.c.root_prev, "the root before the credit is the kept carry's");
            }
            if stage == "all" {
                credit_all(&cr, &files, parent.as_ref(), &payer_carry, &h);
            } else {
                let node = run_stage(&cr, stage, &files, parent.as_ref(), &payer_carry, &h, &mut BTreeMap::new());
                save_node(&files.stage(stage), &node);
                println!("{stage}: peak {:.0} MB", peak_mb());
            }
        }
        // `leaf <vector> <kind> [threads]`: one childless facts proof opening one kind of Core's evidence, in a
        // process of its own: `authority`, `faucet` (the faucet claim's successor) and `release` from A's position 1,
        // `debit` from A's debit at 2 and `first` (all of the repeated-payments vector), and `online`, the successor of a transfer
        // declaring `OnlineChecked`, from `economic_debit_online_checked.bin`.
        Some("leaf") => {
            let (vector, kind) = (leak(&args[1]), args[2].as_str());
            threads(args.get(3));
            let f = vector_fields(vector).expect("the vector");
            let leaf = |what: &str, kids: Vec<Node>, facts_of: EconomicFacts| {
                timed(&format!("leaf {what}"), || work(&kids, EconomicWork::Facts(&facts_of)))
            };
            match kind {
                // `rhead`: the release's segments alone, the process's peak their own.
                "rhead" => {
                    let (_, release) = vector_faucet(&f, Side::A).expect("the faucet claim");
                    release_run("leaf release", release);
                }
                "authority" | "faucet" | "release" => {
                    let (first, release) = vector_faucet(&f, Side::A).expect("the faucet claim");
                    let faucet = vault_step::econ::faucet_step(&first, release).expect("Core's faucet claim");
                    let o = &faucet.owed[3];
                    if kind == "authority" {
                        let position = aggregation::authority::position_of(first.manifest).expect("the manifest");
                        authority_leaf("leaf authority", first.authority, &position);
                        return;
                    }
                    match kind {
                        "faucet" => leaf(
                            kind,
                            vec![],
                            EconomicFacts { faucet_successor: Some((first.successor.to_vec(), o.key, o.message)), ..facts(vec![]) },
                        ),
                        _ => leaf(kind, vec![release_run("leaf release", release)], EconomicFacts { release_run: Some(0), ..facts(vec![]) }),
                    };
                }
                // `first`: the authority and a successor in one proof, three signatures, as a register's first step
                // owes them (the authority of A's position 1 beside the successor of its debit at 2: the proof's work
                // is that of a first step's two facts, and its statement lists both).
                "debit" | "first" => {
                    let i = vector_debit(&f, Side::A, 2).expect("the debit's inputs");
                    let d = debit_step(&i).expect("Core's debit");
                    let successor = Some((i.successor.to_vec(), d.owed[3].key, d.owed[3].message));
                    if kind == "first" {
                        // The authority's signatures are verified in its segments; the leaf lists its fact from the run.
                        let first = vector_faucet(&f, Side::A).expect("the faucet claim").0;
                        let position = aggregation::authority::position_of(first.manifest).expect("the manifest");
                        let run = authority_run("leaf first authority", first.authority, &position);
                        timed("leaf first", || work(&[run], EconomicWork::Facts(&EconomicFacts { authority: Some(0), successor, ..facts(vec![]) })));
                    } else {
                        leaf(kind, vec![], EconomicFacts { successor, ..facts(vec![]) });
                    }
                }
                "online" => {
                    let d32 = |name: &str| -> D32 { f[name].try_into().expect("32 bytes") };
                    let i = StepInputs {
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
                    let d = debit_step(&i).expect("Core's debit");
                    assert_eq!(i.successor.len(), vault_step::econ_final_program::SUCCESSOR_BYTES + 74, "the OnlineChecked tail");
                    if std::env::var("SIGS_ONLY").is_ok() {
                        let at = i.successor.len() - vault_step::spx::SIG_BYTES;
                        sig_line("online successor leaf", &d.owed[3].key, &d.owed[3].message, &i.successor[at..]);
                        return;
                    }
                    leaf(kind, vec![], EconomicFacts { successor: Some((i.successor.to_vec(), d.owed[3].key, d.owed[3].message)), ..facts(vec![]) });
                }
                other => panic!("leaf {other}"),
            }
            println!("leaf {kind}: peak {:.0} MB", peak_mb());
        }
        Some("reserve") => {
            let (vector, dir, stage) = (leak(&args[1]), args[2].as_str(), args[3].as_str());
            let f = vector_fields(vector).expect("the vector");
            if stage == "sigs" {
                reserve::sigs(&f);
                return;
            }
            threads(args.get(4));
            std::fs::create_dir_all(dir).expect("the directory");
            if stage == "all" {
                for g in 1..=3 {
                    for st in reserve::STAGES {
                        reserve::stage(&f, dir, &format!("{st}{g}"));
                    }
                }
                let log = LOG.lock().expect("the log");
                let worst = log.iter().map(|(_, s, _)| *s).fold(0.0, f64::max);
                println!("reserve: {} proofs, longest {:.2} s, peak {:.0} MB", log.len(), worst, peak_mb());
            } else {
                reserve::stage(&f, dir, stage);
                println!("{stage}: peak {:.0} MB", peak_mb());
            }
        }
        Some("succ") => succ(&args),
        Some("profile") => profile(&args[1]),
        Some("words") => {
            let rows: Vec<usize> = args[2].split(',').map(|r| r.parse().expect("a row count")).collect();
            words(args[1].parse().expect("the memory used"), rows.try_into().expect("seven tables"));
        }
        Some("sigs") => {
            let f = vector_fields(leak(&args[1])).expect("the vector");
            register_claims(&f);
            sigs(&f);
        }
        _ => panic!("chain <vector> <dir> [threads] | credit <vector> <dir> <k> <stage|all> [threads] | leaf <vector> <kind> [threads] | succ <vector> <variant> <dir> <stage> [threads]"),
    }
}

// ── The faucet reserve's lineage carry ──────────────────────────────────────

mod reserve {
    use super::*;
    use aggregation::EconomicReserveStep;
    use vault_step::reserve as rv;

    /// The stages of one generation, in order.
    pub const STAGES: [&str; 12] = ["rh", "rel", "rs", "au", "rc", "cstep", "cmerge", "cauth", "csucc", "cfas", "cres", "cdis"];

    /// The vector's row of generation g: A's release and claim at 1, B's at 2, C's at 3.
    fn row(g: u64) -> &'static str {
        ["g1", "g2", "g3c"][g as usize - 1]
    }

    fn field(f: &BTreeMap<&str, &'static [u8]>, g: u64, name: &str) -> &'static [u8] {
        f[format!("{}_{name}", row(g)).as_str()]
    }

    fn d32(b: &[u8]) -> D32 {
        b.try_into().expect("32 bytes")
    }

    fn inputs(f: &BTreeMap<&str, &'static [u8]>, g: u64) -> StepInputs<'static> {
        StepInputs {
            network: f["network"],
            storage_set_id: d32(f["storage_set_id"]),
            genesis: d32(field(f, g, "genesis")),
            device: d32(field(f, g, "device")),
            position_prev: u64::from_be_bytes(field(f, g, "position_prev").try_into().expect("8 bytes")),
            root_prev: d32(field(f, g, "root_prev")),
            claim: field(f, g, "claim"),
            manifest: field(f, g, "manifest"),
            witness: field(f, g, "witness"),
            successor: field(f, g, "successor"),
            authority: field(f, g, "authority"),
        }
    }

    /// The release's values, its entry's authority and the entry's evidence.
    fn release_of(envelope: &'static [u8]) -> (vault_step::facts::Release, rv::EntryAuthority, &'static [u8]) {
        let read = rv::release_read(envelope).expect("Core's release");
        let (r, parts) = vault_step::econ::release(envelope).expect("the release decodes");
        let (a, _) = vault_step::econ::authority(parts.entry_evidence, &r.entry.genesis, &r.entry.device, &r.entry.authority_position)
            .expect("the entry's evidence");
        (read, rv::EntryAuthority::of(&a), parts.entry_evidence)
    }

    /// The reserve lineage's history before generation g: RC_1 .. RC_{g-1}'s entries, from their saved carries.
    fn history_before(dir: &str, g: u64) -> vault_step::history::Fixed {
        let mut h = vault_step::history::Fixed::default();
        for k in 1..g {
            let (claims, proof) = load_node(&format!("{dir}/rc{k}.node"));
            h.append(&aggregation::reserve::verify(&claims, &proof).expect("a carry owing nothing").entry());
        }
        h
    }

    fn at(dir: &str, name: &str) -> Node {
        load_node(&format!("{dir}/{name}.node"))
    }

    pub fn stage(f: &BTreeMap<&str, &'static [u8]>, dir: &str, stage: &str) {
        let (st, g) = stage.split_at(stage.find(|c: char| c.is_ascii_digit()).expect("a stage and a generation"));
        let g: u64 = g.parse().expect("a generation");
        assert!((1..=3).contains(&g), "generations 1, 2 and 3");
        let envelope = field(f, g, "release");
        let i = inputs(f, g);
        let faucet = || vault_step::econ::faucet_step(&i, envelope).expect("Core's faucet claim");
        let what = format!("reserve {stage}");
        let node = match st {
            "rh" => super::release_run(&what, envelope),
            "rel" => {
                let head = at(dir, &format!("rh{g}"));
                timed(&what, || work(&[head], EconomicWork::Facts(&EconomicFacts { release_run: Some(0), ..facts(vec![]) })))
            }
            "rs" => {
                let (read, authority, _) = release_of(envelope);
                let history = history_before(dir, g).siblings(g);
                let rel = at(dir, &format!("rel{g}"));
                let (kids, rs) = if g == 1 {
                    (vec![rel], EconomicReserveStep { parent: None, facts: 0, release: read, authority, history })
                } else {
                    (vec![at(dir, &format!("rc{}", g - 1)), rel], EconomicReserveStep { parent: Some(0), facts: 1, release: read, authority, history })
                };
                timed(&what, || work(&kids, EconomicWork::ReserveStep(&rs)))
            }
            "au" => {
                let (r, parts) = vault_step::econ::release(envelope).expect("the release decodes");
                authority_leaf(&what, parts.entry_evidence, &r.entry.authority_position)
            }
            "rc" => {
                let kids = [at(dir, &format!("rs{g}")), at(dir, &format!("au{g}"))];
                let k = timed(&what, || work(&kids, EconomicWork::Discharge(&EconomicDischarge { carry: 0, facts: 1 })));
                let c = aggregation::reserve::verify(&k.0, &k.1).expect("RC_g verifies, owing nothing");
                println!("reserve RC_{g}: X={} d={}", hex8(&c.root), hex8(&c.digest));
                k
            }
            "cstep" => {
                let step = EconomicStep { step: EconomicStepKind::Faucet(faucet()), position_prev: 0, root_prev: i.root_prev };
                timed(&what, || aggregate_economic::<StableProver>(&[], vec![], vec![], None, OutputClaims::All, 1, &[], Some(&step)))
            }
            "cmerge" => {
                let owed = Owed::of_faucet(&faucet());
                let history = vault_step::history::Fixed::default().siblings(1);
                let kids = [at(dir, &format!("cstep{g}"))];
                timed(&what, || work(&kids, EconomicWork::Merge(&EconomicMerge { claim: i.claim.to_vec(), owed, history })))
            }
            "cauth" => authority_leaf(&what, i.authority, &aggregation::authority::position_of(i.manifest).expect("the manifest")),
            "csucc" => {
                let o = faucet().owed[3];
                timed(&what, || work(&[], EconomicWork::Facts(&EconomicFacts { faucet_successor: Some((i.successor.to_vec(), o.key, o.message)), ..facts(vec![]) })))
            }
            "cfas" => {
                let o = faucet().owed[3];
                let fa = vault_step::econ_final_program::authority_fact_of(i.authority).expect("Core's authority");
                let succ = vault_step::econ_final_program::faucet_successor_fact_unchecked(i.successor, &o.key, &o.message);
                let kids = [at(dir, &format!("cauth{g}")), at(dir, &format!("csucc{g}"))];
                timed(&what, || work(&kids, EconomicWork::Facts(&facts(vec![(0, vec![fa]), (1, vec![succ])]))))
            }
            "cres" => {
                let kid = at(dir, &format!("cfas{g}"));
                let o = faucet().owed[3];
                let fa = vault_step::econ_final_program::authority_fact_of(i.authority).expect("Core's authority");
                let succ = vault_step::econ_final_program::faucet_successor_fact_unchecked(i.successor, &o.key, &o.message);
                let kids = [kid, at(dir, &format!("rc{g}"))];
                timed(&what, || work(&kids, EconomicWork::Facts(&EconomicFacts { reserve: Some(1), ..facts(vec![(0, vec![fa, succ])]) })))
            }
            "cdis" => {
                let kids = [at(dir, &format!("cmerge{g}")), at(dir, &format!("cres{g}"))];
                let k = timed(&what, || work(&kids, EconomicWork::Discharge(&EconomicDischarge { carry: 0, facts: 1 })));
                let s = k.0.economic.expect("the carry");
                assert_eq!((s.kind, s.position, s.owed), (EconomicKind::Carry, 1, [0; 32]), "the claim's carry owes nothing");
                k
            }
            other => panic!("reserve stage {other}"),
        };
        save_node(&format!("{dir}/{stage}.node"), &node);
    }

    fn hex8(d: &D32) -> String {
        d[..8].iter().map(|b| format!("{b:02x}")).collect()
    }

    /// The `DBG_PAD` bringing `pad` single BLAKE3s: blocks of 64, then the rest.
    fn dbg_pad(pad: u32) -> String {
        format!("{},0,0,0,{}", pad / 64, pad % 64)
    }

    /// Every signature a proof of the reserve lineage checks, by the proof that checks it, and each signature proof's
    /// pad to the bound.
    pub fn sigs(f: &BTreeMap<&str, &'static [u8]>) {
        use vault_step::econ::{TAG_DELEGATION_SIGN, TAG_DIRECTORY_ENTRY, TAG_RELEASE_SIGN, TAG_TRANSITION_SIGN};
        use vault_step::econ_final_program as fp;
        use vault_step::reference::h;
        use vault_step::spx::SIG_BYTES;
        let key = |b: &[u8]| -> [u8; vault_step::spx::PK_BYTES] { b.try_into().expect("a key") };
        let at = |b: &'static [u8], a: usize| -> &'static [u8] { &b[a..a + SIG_BYTES] };
        for g in 1..=3u64 {
            let release = field(f, g, "release");
            let k = key(&release[221..285]);
            let e = sig_line(&format!("rel{g} (entry)"), &k, &h(TAG_DIRECTORY_ENTRY, &[&release[327..102_148]]), at(release, fp::RELEASE_ENTRY_SIG_AT));
            let r = sig_line(&format!("rel{g} (release)"), &k, &h(TAG_RELEASE_SIGN, &[&release[4..152_008]]), at(release, fp::RELEASE_SIG_AT));
            println!("pad rh{g}: {e} DBG_PAD={}", dbg_pad(e));
            println!("pad rel{g}: {r} DBG_PAD={}", dbg_pad(r));
            let (_, _, ev) = release_of(release);
            let a = sig_line(&format!("au{g} (delegation)"), &key(&ev[63..127]), &h(TAG_DELEGATION_SIGN, &[&ev[134..316]]), at(ev, fp::AUTHORITY_SIG_AT[0]));
            let b = sig_line(&format!("au{g} (transition)"), &key(&ev[180..244]), &h(TAG_TRANSITION_SIGN, &[&ev[50_183..50_323]]), at(ev, fp::AUTHORITY_SIG_AT[1]));
            println!("pad au{g}: {} DBG_PAD={}", a + b, dbg_pad(a + b));
            let i = inputs(f, g);
            let (c, sig) = vault_step::econ::claim(i.claim).expect("the claim");
            let m = sig_line(&format!("cmerge{g} (claim S1)"), &c.key, &c.sign_digest, sig);
            println!("pad cmerge{g}: {m} DBG_PAD={}", dbg_pad(m));
        }
    }
}
