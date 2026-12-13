//! Research build: repeated payments both ways, every proof of every position made, from DSM Core's own vector
//! (`economic_credit_repeated.bin`: A pays B 10, B pays A 4, A pays B 3, B pays A 2 through the production route;
//! every object in it passed Core's checks), measured on the machine this runs on.
//!
//! - `chain <vector> <dir> [threads]`: proves both registers from activation in payment order (A's faucet claim at 1,
//!   A's debit at 2, B's credit at 1, B's debit at 2, A's credit at 3, ...) and writes into `dir` what each device
//!   holds and nothing else: every carry `k{a|b}{q}.node`, each register's history witness for its next merge
//!   `h{a|b}{q}.in`, and its EK keys after each position `e{a|b}{q}.in`.
//! - `credit <vector> <dir> <k> <stage|all> [threads]`: payment k's credit (1-4), from the payee's parent carry, the
//!   payer's carry, the payee's history witness and its keys, as `chain` wrote them, and no other position's bytes:
//!   one stage in a process of its own (its peak memory its own), or `all` in one process. Stages: `step`,
//!   `merge`, `sync0` `sync1` (the first credit only), `seg0`.. (the acceptance bundle, one signature or certificate
//!   a segment), `join1`.., `facc`, `auth` (a register's first step), `csucc`, `src` (the payer's carry as the
//!   source), `fold1`.. (the facts lists joined two at a time), `discharge`, then `receive`: verifying the carry the credit made, as its receiver does.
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
//! Each proof's time excludes the program's compile, done once per process before any timer.
use aggregation::{
    AggregateError, AggregateProof, EconomicClaims, EconomicDischarge, EconomicFacts, EconomicJoin, EconomicKind,
    EconomicMerge, EconomicSegment, EconomicStep, EconomicStepKind, EconomicSuccessorSegment, EconomicWork, GivenFacts,
    GuestVersion, OutputClaims, SuccessorRun, aggregate_economic, aggregate_economic_work,
};
use isa::Prover;
use lean_vm_core::StableProver;
use std::collections::BTreeMap;
use std::time::Instant;
use vault_step::econ::{StepInputs, debit_step, vector_fields};
use vault_step::econ_final_program::{Owed, owed_facts, slot_of};
use vault_step::econ_program::{
    CreditInputs, KeyBook, Payment, REPEATED_PAYMENTS, Side, SyncInputs, credit_sign_digest, credit_syncs,
    vector_credit, vector_debit, vector_faucet,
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
                "MEM {:depth$}{name}: at entry {:.0}, peak {:.0}, at exit {:.0} MiB, {:.0} ms",
                "",
                mib(entry),
                mib(peak),
                mib(LIVE.load(Relaxed)),
                t.elapsed().as_secs_f64() * 1e3,
                depth = 2 * st.len()
            );
            PEAK.store(outer.max(peak), Relaxed);
        }
    }
}

#[global_allocator]
static ALLOC: heap::Counting = heap::Counting;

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
    heap::grinds();
    let t = Instant::now();
    let (claims, proof, stats) = make().unwrap_or_else(|e| panic!("{what}: {e:?}"));
    let prove = t.elapsed().as_secs_f64();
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

fn save_keys(path: &str, tree: &vault_step::ek::KeyTree) {
    let out: Vec<u8> = tree.entries().iter().flat_map(|(s, r, a, k)| [&s[..], &r[..], &a[..], &k[..]].concat()).collect();
    std::fs::write(path, out).unwrap_or_else(|e| panic!("{path}: {e}"));
}

fn load_keys(path: &str) -> vault_step::ek::KeyTree {
    let bytes = read(path);
    let n = 96 + vault_step::spx::PK_BYTES;
    assert_eq!(bytes.len() % n, 0, "{path}: whole entries");
    let entries: Vec<_> = bytes
        .chunks(n)
        .map(|e| {
            let d = |i: usize| -> D32 { e[32 * i..32 * i + 32].try_into().expect("32 bytes") };
            (d(0), d(1), d(2), e[96..].try_into().expect("a key"))
        })
        .collect();
    vault_step::ek::KeyTree::of_entries(&entries)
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
    EconomicFacts { kids, authority: None, successor: None, credit_successor: None, faucet_successor: None, release: None, source: None, acceptance: None, successor_run: None, given: None }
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
    let rel = vault_step::econ_final_program::release_fact_unchecked(release);
    let leaf_a = timed(&format!("{s}1 authority leaf"), || work(&[], EconomicWork::Facts(&EconomicFacts { authority: Some(first.authority.to_vec()), ..facts(vec![]) })));
    let leaf_s = timed(&format!("{s}1 faucet successor leaf"), || {
        work(&[], EconomicWork::Facts(&EconomicFacts { faucet_successor: Some((first.successor.to_vec(), o[3].key, o[3].message)), ..facts(vec![]) }))
    });
    let leaf_r = timed(&format!("{s}1 release leaf"), || work(&[], EconomicWork::Facts(&EconomicFacts { release: Some(release.to_vec()), ..facts(vec![]) })));
    let n2 = timed(&format!("{s}1 facts 1-2"), || work(&[leaf_a, leaf_s], EconomicWork::Facts(&facts(vec![(0, vec![fa]), (1, vec![succ])]))));
    let all = timed(&format!("{s}1 facts 1-3"), || work(&[n2, leaf_r], EconomicWork::Facts(&facts(vec![(0, vec![fa, succ]), (1, vec![rel])]))));
    timed(&format!("{s}1 discharge"), || work(&[carry, all], EconomicWork::Discharge(&EconomicDischarge { carry: 0, facts: 1 })))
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
    let succ = timed(&format!("{s} successor leaf"), || work(&[], EconomicWork::Facts(&EconomicFacts { successor: Some((i.successor.to_vec(), s2.key, s2.message)), ..facts(vec![]) })));
    let all = if rest.len() == 2 {
        let fa = vault_step::econ_final_program::authority_fact_of(i.authority).expect("Core's authority");
        assert_eq!(rest, vec![fa, fs], "{s}: the facts the merge owes");
        let auth = timed(&format!("{s} authority leaf"), || work(&[], EconomicWork::Facts(&EconomicFacts { authority: Some(i.authority.to_vec()), ..facts(vec![]) })));
        timed(&format!("{s} facts"), || work(&[auth, succ], EconomicWork::Facts(&facts(vec![(0, vec![fa]), (1, vec![fs])]))))
    } else {
        assert_eq!(rest, vec![fs], "{s}: the facts the merge owes");
        succ
    };
    timed(&format!("{s} discharge"), || work(&[carry, all], EconomicWork::Discharge(&EconomicDischarge { carry: 0, facts: 1 })))
}

// ── A credit, stage by stage ─────────────────────────────────────────────────

/// Everything payment `pay`'s credit is proven from: the payer's debit, the credit's inputs, the key-sync inputs,
/// the bundle and its segments, the facts each proof states.
struct Credit<'a> {
    pay: Payment,
    c: CreditInputs<'a>,
    syncs: Vec<SyncInputs>,
    bundle: Vec<u8>,
    plan: vault_step::bundle_seg_program::Plan,
    successor: Vec<u8>,
    authority: Vec<u8>,
}

fn credit_inputs<'a>(f: &BTreeMap<&str, &'a [u8]>, pay: &Payment, payer: &'a vault_step::econ::DebitStep<'a>, book: &mut KeyBook) -> Credit<'a> {
    let side = pay.payer.other();
    let own = book.of(side).clone();
    let c = vector_credit(f, pay, payer, book).expect("the credit's inputs");
    let syncs = credit_syncs(f, &c, &own).expect("the credit's key syncs");
    let object = |ns: &str, addr: &D32| vault_step::econ_program::credit_vector_object(f, ns, addr).expect("an object Core read").to_vec();
    let bundle = object("DSM/peer-transfer-acceptance/v1", &c.acceptance_addr);
    let bundle = match std::env::var("DBG_LOAD") {
        Ok(spec) => loaded(&bundle, &spec),
        Err(_) => bundle,
    };
    let signers = c.keys.fact.signers();
    let n = bundle.len() as u64;
    // One signature or certificate a segment, the request's signature with its operation, the bundle's tail with the
    // last certificate.
    let cuts: Vec<u64> = {
        use vault_step::bundle_stream::{Op, RunKind, trace_until};
        let (trace, _, _) = trace_until(&bundle, &signers, &|_| None);
        trace
            .iter()
            .filter_map(|(st, op)| match op {
                Op::Run { take, end: true } if !matches!(st.kind, RunKind::Plain | RunKind::RequestSig) => Some(st.p + take),
                _ => None,
            })
            .filter(|&c| c + 4096 < n)
            .collect()
    };
    // `LAYOUT=2,1,2`: how many of those units each segment holds (default one each).
    let cuts: Vec<u64> = match std::env::var("LAYOUT") {
        Ok(groups) => {
            let sizes: Vec<usize> = groups.split(',').map(|g| g.parse().expect("a group size")).collect();
            assert_eq!(sizes.iter().sum::<usize>(), cuts.len() + 1, "LAYOUT covers the bundle's units");
            let mut at = 0;
            sizes[..sizes.len() - 1].iter().map(|g| { at += g; cuts[at - 1] }).collect()
        }
        Err(_) => cuts,
    };
    let plan = vault_step::bundle_seg_program::Plan::new(&bundle, &signers, &cuts).expect("the reference accepts the bundle");
    let successor = object("DSM/economic-dsm-successor-evidence/v1", &c.manifest.successor_addr);
    let authority = object("DSM/economic-authority-evidence/v1", &c.manifest.authority_addr);
    Credit { pay: *pay, c, syncs, bundle, plan, successor, authority }
}

/// `DBG_LOAD=q0:N,g0:N,q1:N,f13:N,f15:N,f17:N`: the bundle with bytes Core's credit check admits and reads nowhere,
/// for measuring a segment (`seg0`..) under a larger workload. No signature covers them, so every check in a segment
/// still passes; the bundle's address changes, so the stages after the segments do not run with it.
///
/// - `q0`: a request field 15 of N bytes before the kept signature (opaque bytes, one run);
/// - `g0`: N bytes of empty groups before the kept signature (a decode step for each byte);
/// - `q1`: a request field 15 of N bytes after the kept operation;
/// - `f13`, `f15`, `f17`: the receipt's unread fields of those numbers, N bytes each.
fn loaded(bundle: &[u8], spec: &str) -> Vec<u8> {
    fn varint(b: &[u8], at: &mut usize) -> u64 {
        let (mut v, mut shift) = (0u64, 0);
        loop {
            let byte = b[*at];
            *at += 1;
            v |= u64::from(byte & 0x7f) << shift;
            shift += 7;
            if byte < 0x80 {
                return v;
            }
        }
    }
    fn put_varint(out: &mut Vec<u8>, mut v: u64) {
        while v >= 0x80 {
            out.push(v as u8 | 0x80);
            v >>= 7;
        }
        out.push(v as u8);
    }
    fn field(out: &mut Vec<u8>, number: u64, value: &[u8]) {
        put_varint(out, number << 3 | 2);
        put_varint(out, value.len() as u64);
        out.extend_from_slice(value);
    }
    /// A message's length-delimited fields in order: `(number, value)`.
    fn fields(b: &[u8]) -> Vec<(u64, &[u8])> {
        let (mut at, mut out) = (0, Vec::new());
        while at < b.len() {
            let key = varint(b, &mut at);
            assert_eq!(key & 7, 2, "a length-delimited field");
            let len = varint(b, &mut at) as usize;
            out.push((key >> 3, &b[at..at + len]));
            at += len;
        }
        out
    }
    let filler = |n: usize| (0..n).map(|i| (i * 131 + 7) as u8).collect::<Vec<u8>>();
    let mut load: BTreeMap<&str, usize> = BTreeMap::new();
    for item in spec.split(',') {
        let (name, n) = item.split_once(':').expect("DBG_LOAD items are name:bytes");
        load.insert(name, n.parse().expect("a byte count"));
    }
    let of = |name: &str| load.get(name).copied().filter(|&n| n > 0);
    let mut out = Vec::new();
    for (number, value) in fields(bundle) {
        let mut part = Vec::new();
        match number {
            1 => {
                if let Some(n) = of("q0") {
                    field(&mut part, 15, &filler(n));
                }
                if let Some(n) = of("g0") {
                    // Field 1's start and end group keys, a pair every two bytes.
                    part.extend((0..n).map(|i| if i % 2 == 0 { 0x0b } else { 0x0c }));
                }
                part.extend_from_slice(value);
                if let Some(n) = of("q1") {
                    field(&mut part, 15, &filler(n));
                }
            }
            2 => {
                let mut pending = vec![(13, of("f13")), (15, of("f15")), (17, of("f17"))];
                for (f, v) in fields(value) {
                    while let Some(&(at, n)) = pending.first() {
                        if at > f {
                            break;
                        }
                        pending.remove(0);
                        if let Some(n) = n {
                            field(&mut part, at, &filler(n));
                        }
                    }
                    field(&mut part, f, v);
                }
            }
            _ => part.extend_from_slice(value),
        }
        field(&mut out, number, &part);
    }
    println!("DBG_LOAD: bundle {} -> {} bytes", bundle.len(), out.len());
    out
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

/// The credit's stages in order: the step and merge; the bundle's segments and their joins; then the owed list,
/// [syncs.., acceptance, authority (a register's first step), credit successor, source], in as few nodes as it takes:
/// a steady credit's in one (`facts`: the acceptance fact of the bundle run, the successor leaf's work and the
/// payer's carry as the source); a first credit's key syncs joined (`sy`), then the acceptance fact with the
/// authority (`fa`), then `facts` over that list; the discharge.
fn stages(cr: &Credit<'_>) -> Vec<String> {
    let mut out = vec!["step".to_string(), "merge".to_string()];
    out.extend((0..cr.plan.segments.len()).map(|i| format!("seg{i}")));
    out.extend((1..cr.plan.segments.len()).map(|i| format!("join{i}")));
    out.extend((0..cr.syncs.len()).map(|i| format!("sync{i}")));
    if !cr.syncs.is_empty() {
        out.push("sy".to_string());
    }
    if first(cr) {
        out.push("fa".to_string());
    }
    out.extend(["facts", "discharge"].map(String::from));
    out
}

/// Whether the owed list starts with more than the acceptance fact: key syncs, or the register's authority.
fn first(cr: &Credit<'_>) -> bool {
    !cr.syncs.is_empty() || auth_needed(cr)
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
        s if s.starts_with("sync") => {
            let i: usize = s[4..].parse().expect("a sync index");
            timed(&tag, || work(&[], EconomicWork::Sync(&cr.syncs[i])))
        }
        s if s.starts_with("seg") => {
            let i: usize = s[3..].parse().expect("a segment index");
            let seg = EconomicSegment { bundle: &cr.bundle, plan: &cr.plan, index: i };
            // `DBG_PLAN`: where this segment's whole signatures and certificates start (their byte offset in a cell
            // decides the realignment's cost).
            // `DBG_PLAN=all`: every step, with the byte it is at.
            if std::env::var("DBG_PLAN").is_ok_and(|v| v == "all") {
                let seg = &cr.plan.segments[i];
                println!("seg{i}: bytes {}..{} ({} steps)", seg.from.p, seg.x1, seg.steps.len());
                for (st, op) in &seg.steps {
                    println!("seg{i} @{} {:?} run_left={} {:?}", st.p, st.kind, st.run, op);
                }
            }
            if std::env::var("DBG_PLAN").is_ok() {
                for (st, op) in &cr.plan.segments[i].steps {
                    if st.run == 49_856 && matches!(op, vault_step::bundle_stream::Op::Run { .. }) {
                        println!("seg{i}: a {:?} run of 49,856 bytes at byte {} (offset {} in its cell)", st.kind, st.p, st.p % 16);
                    }
                }
            }
            timed(&tag, || work(&[], EconomicWork::Segment(&seg)))
        }
        s if s.starts_with("join") => {
            let i: usize = s[4..].parse().expect("a join index");
            let run = if i == 1 { get(held, "seg0") } else { get(held, &format!("join{}", i - 1)) };
            timed(&tag, || work(&[run, get(held, &format!("seg{i}"))], EconomicWork::Join(&EconomicJoin { first: 0, second: 1 })))
        }
        "sy" => {
            let kids: Vec<Node> = (0..cr.syncs.len()).map(|i| get(held, &format!("sync{i}"))).collect();
            let lists = cr.syncs.iter().enumerate().map(|(i, s)| (i, vec![s.fact().expect("the sync fact")])).collect();
            timed(&tag, || work(&kids, EconomicWork::Facts(&facts(lists))))
        }
        "fa" => {
            // [syncs.., acceptance, authority]: the syncs' list, the bundle run, the authority evidence.
            let n = cr.plan.segments.len();
            let run = if n == 1 { get(held, "seg0") } else { get(held, &format!("join{}", n - 1)) };
            let sy: Vec<D32> = cr.syncs.iter().map(|s| s.fact().expect("the sync fact")).collect();
            let (kids, lists, acc) = if sy.is_empty() { (vec![run], vec![], 0) } else { (vec![get(held, "sy"), run], vec![(0, sy)], 1) };
            let authority = auth_needed(cr).then(|| cr.authority.clone());
            timed(&tag, || work(&kids, EconomicWork::Facts(&EconomicFacts { acceptance: Some(acc), authority, ..facts(lists) })))
        }
        "facts" => {
            let succ = Some((cr.successor.clone(), c.authority.key, credit_sign_digest(c)));
            if first(cr) {
                let mut before: Vec<D32> = cr.syncs.iter().map(|s| s.fact().expect("the sync fact")).collect();
                before.push(c.keys.fact.digest());
                if auth_needed(cr) {
                    before.push(vault_step::econ_final_program::authority_fact_of(&cr.authority).expect("Core's authority"));
                }
                let kids = [get(held, "fa"), payer_carry.clone()];
                timed(&tag, || work(&kids, EconomicWork::Facts(&EconomicFacts { credit_successor: succ, source: Some(1), ..facts(vec![(0, before)]) })))
            } else {
                let n = cr.plan.segments.len();
                let run = if n == 1 { get(held, "seg0") } else { get(held, &format!("join{}", n - 1)) };
                let kids = [run, payer_carry.clone()];
                timed(&tag, || work(&kids, EconomicWork::Facts(&EconomicFacts { acceptance: Some(0), credit_successor: succ, source: Some(1), ..facts(vec![]) })))
            }
        }
        "discharge" => timed(&tag, || work(&[get(held, "merge"), get(held, "facts")], EconomicWork::Discharge(&EconomicDischarge { carry: 0, facts: 1 }))),
        // Research build (an experiment): facts with no children, its acceptance and source facts given (the run's and
        // the payer carry's, as the closed node reads them), for measuring the node's own work alone.
        "ofacts" => {
            let succ = Some((cr.successor.clone(), c.authority.key, credit_sign_digest(c)));
            let n = cr.plan.segments.len();
            let run = if first(cr) { get(held, "fa") } else if n == 1 { get(held, "seg0") } else { get(held, &format!("join{}", n - 1)) };
            let r = run.0.economic.expect("a statement");
            let p = payer_carry.0.economic.expect("a carry");
            let source = vault_step::credit_facts::source(&p.network, &p.genesis, &p.device, p.position, &p.anchors, &p.authority, &p.keys);
            let given = if first(cr) {
                // A first credit's facts take fa's list as their prefix; measured on the steady credit only.
                panic!("ofacts measures the steady credit")
            } else {
                GivenFacts { acceptance: Some(r.genesis), source: Some(source) }
            };
            timed(&tag, || work(&[], EconomicWork::Facts(&EconomicFacts { credit_successor: succ, given: Some(given), ..facts(vec![]) })))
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
/// provenance; a bundle names the steps it opens). Every other position's claim, root and object is absent, so a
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
            let mut book = KeyBook::default();
            let keep = |carries: &mut BTreeMap<(&str, u64), Node>, hist: &mut BTreeMap<&str, vault_step::history::Fixed>, side: Side, q: u64, k: Node, book: &KeyBook| {
                let s = name(side);
                save_node(&format!("{dir}/k{s}{q}.node"), &k);
                let h = hist.entry(s).or_default();
                h.append(&entry_of(&k));
                save_history(&format!("{dir}/h{s}{}.in", q + 1), &h.siblings(q + 1));
                save_keys(&format!("{dir}/e{s}{q}.in"), book.of(side));
                carries.insert((s, q), k);
            };
            let k = faucet(&f, Side::A);
            keep(&mut carries, &mut hist, Side::A, 1, k, &book);
            save_history(&format!("{dir}/hb1.in"), &vault_step::history::Fixed::default().siblings(1));
            save_keys(&format!("{dir}/eb0.in"), book.of(Side::B));
            let debits: Vec<_> = REPEATED_PAYMENTS.iter().map(|p| vector_debit(&f, p.payer, p.debit_at).expect("the debit's inputs")).collect();
            let steps: Vec<_> = debits.iter().map(|i| debit_step(i).expect("Core's debit")).collect();
            for (k, (pay, i)) in REPEATED_PAYMENTS.iter().zip(&debits).enumerate() {
                let (ps, qs) = (name(pay.payer), name(pay.payer.other()));
                let parent = carries[&(ps, pay.debit_at - 1)].clone();
                let h = hist[ps].siblings(pay.debit_at);
                let kd = debit(i, pay.payer, &parent, &h);
                keep(&mut carries, &mut hist, pay.payer, pay.debit_at, kd, &book);
                let cr = credit_inputs(&f, pay, &steps[k], &mut book);
                let files = Files { dir, k: k + 1 };
                let parent = (pay.credit_at > 1).then(|| carries[&(qs, pay.credit_at - 1)].clone());
                let h = hist.get(qs).map_or_else(|| vault_step::history::Fixed::default().siblings(1), |h| h.siblings(pay.credit_at));
                let kc = credit_all(&cr, &files, parent.as_ref(), &carries[&(ps, pay.debit_at)], &h);
                keep(&mut carries, &mut hist, pay.payer.other(), pay.credit_at, kc, &book);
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
            // What the payee holds: its parent carry, its history witness and its keys; and the payer's carry.
            let mut book = KeyBook::default();
            let own = load_keys(&format!("{dir}/e{qs}{}.in", pay.credit_at - 1));
            let payer_keys = load_keys(&format!("{dir}/e{ps}{}.in", pay.debit_at));
            if pay.payer == Side::A {
                book.a = payer_keys;
                book.b = own;
            } else {
                book.b = payer_keys;
                book.a = own;
            }
            let i = vector_debit(&f, pay.payer, pay.debit_at).expect("the payer's debit inputs");
            let payer_step = debit_step(&i).expect("Core's debit");
            let cr = credit_inputs(&f, &pay, &payer_step, &mut book);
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
            let leaf = |what: &str, facts_of: EconomicFacts| timed(&format!("leaf {what}"), || work(&[], EconomicWork::Facts(&facts_of)));
            match kind {
                "authority" | "faucet" | "release" => {
                    let (first, release) = vector_faucet(&f, Side::A).expect("the faucet claim");
                    let faucet = vault_step::econ::faucet_step(&first, release).expect("Core's faucet claim");
                    let o = &faucet.owed[3];
                    leaf(kind, match kind {
                        "authority" => EconomicFacts { authority: Some(first.authority.to_vec()), ..facts(vec![]) },
                        "faucet" => EconomicFacts { faucet_successor: Some((first.successor.to_vec(), o.key, o.message)), ..facts(vec![]) },
                        _ => EconomicFacts { release: Some(release.to_vec()), ..facts(vec![]) },
                    });
                }
                // `first`: the authority and a successor in one proof, three signatures, as a register's first step
                // owes them (the authority of A's position 1 beside the successor of its debit at 2: the proof's work
                // is that of a first step's two facts, and its statement lists both).
                "debit" | "first" => {
                    let i = vector_debit(&f, Side::A, 2).expect("the debit's inputs");
                    let d = debit_step(&i).expect("Core's debit");
                    let authority = (kind == "first").then(|| vector_faucet(&f, Side::A).expect("the faucet claim").0.authority.to_vec());
                    leaf(kind, EconomicFacts { authority, successor: Some((i.successor.to_vec(), d.owed[3].key, d.owed[3].message)), ..facts(vec![]) });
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
                    leaf(kind, EconomicFacts { successor: Some((i.successor.to_vec(), d.owed[3].key, d.owed[3].message)), ..facts(vec![]) });
                }
                other => panic!("leaf {other}"),
            }
            println!("leaf {kind}: peak {:.0} MB", peak_mb());
        }
        Some("succ") => succ(&args),
        _ => panic!("chain <vector> <dir> [threads] | credit <vector> <dir> <k> <stage|all> [threads] | leaf <vector> <kind> [threads] | succ <vector> <variant> <dir> <stage> [threads]"),
    }
}
