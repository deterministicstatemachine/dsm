//! Research build: an economic register's head made and accepted at any position, measured on the machine this runs
//! on. The register is DSM Core's own: `economic_register_{n}.bin` and `economic_register_{n}_cells.bin`, which
//! Core's tests write with `DSM_REGISTER_POSITIONS=n` (`a_longer_register_extends_the_pinned_vector`,
//! `a_cell_is_written_alone_as_beside_others`). Every step in it passed Core's `advance_validated`.
//!
//! - `chain <register> <cells> <last> <dir>`: proves K_1 (the faucet claim, reported apart) and the transfers
//!   K_2 … K_last, and writes into `dir` what a payer and a receiver hold and nothing else: `k1.node` and
//!   `k{last}.node` (a parent carry), `step{q}.in` (only position q's own step) and `cells{q}.in` (only position
//!   q's cell) for q = 2 and last + 1.
//! - `faucet <register> [threads]`: position 1, the faucet claim, every proof of it timed.
//! - `extend <dir> <q> <stage> [threads]`: the payer's work at position q from the parent carry `k{q−1}.node`:
//!   stage `step`, `merge`, `facts` or `discharge`, each in a process of its own so its peak memory is its own.
//!   Writes `k{q}.node`.
//! - `accept <dir> <q> [runs]`: the receiver's check of the head `k{q}.node`: `endpoint::accept_head` against the
//!   reads of position q's cell, nothing else.
use aggregation::endpoint::accept_head;
use aggregation::{
    AggregateProof, EconomicClaims, EconomicDischarge, EconomicFacts, EconomicKind, EconomicMerge, EconomicStep,
    EconomicStepKind, EconomicWork, GuestVersion, OutputClaims, aggregate_economic, aggregate_economic_work,
};
use isa::Prover;
use lean_vm_core::StableProver;
use std::collections::BTreeMap;
use std::time::Instant;
use vault_step::econ::{StepInputs, debit_step, vector_fields, vector_first, vector_step_at};
use vault_step::econ_final_program::Owed;

#[repr(C)]
struct RUsage {
    times: [i64; 4],
    max_rss: i64,
    rest: [i64; 13],
}

unsafe extern "C" {
    fn getrusage(who: i32, usage: *mut RUsage) -> i32;
}

fn peak_mb() -> f64 {
    let mut usage = RUsage {
        times: [0; 4],
        max_rss: 0,
        rest: [0; 13],
    };
    // SAFETY: `usage` is a writable `struct rusage`; RUSAGE_SELF is 0.
    let failed = unsafe { getrusage(0, &mut usage) } != 0;
    assert!(!failed, "getrusage");
    let unit = if cfg!(target_os = "macos") { 1 } else { 1024 };
    (usage.max_rss as u64 * unit) as f64 / (1024.0 * 1024.0)
}

/// The kernel's own account of this process's resident memory (`/proc/self/status`, Linux and Android): its peak
/// (VmHWM) and now (VmRSS), with the resident anonymous, file and shared parts.
fn kernel_rss() -> String {
    match std::fs::read_to_string("/proc/self/status") {
        Ok(status) => status
            .lines()
            .filter(|l| ["VmHWM", "VmRSS", "RssAnon", "RssFile", "RssShmem"].iter().any(|k| l.starts_with(k)))
            .map(|l| l.split_whitespace().collect::<Vec<_>>().join(" "))
            .collect::<Vec<_>>()
            .join(", "),
        Err(_) => "no /proc/self/status here".to_string(),
    }
}

/// The heap this process holds, and its high-water mark since `mark` last lowered it: what each allocation adds,
/// counted on the system allocator.
mod heap {
    use std::alloc::{GlobalAlloc, Layout, System};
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

    // SAFETY: every call is the system allocator's, with its own arguments; the counters only observe.
    unsafe impl GlobalAlloc for Counting {
        unsafe fn alloc(&self, l: Layout) -> *mut u8 {
            let p = unsafe { System.alloc(l) };
            if !p.is_null() {
                grew(l.size());
            }
            p
        }
        unsafe fn alloc_zeroed(&self, l: Layout) -> *mut u8 {
            let p = unsafe { System.alloc_zeroed(l) };
            if !p.is_null() {
                grew(l.size());
            }
            p
        }
        unsafe fn dealloc(&self, p: *mut u8, l: Layout) {
            unsafe { System.dealloc(p, l) };
            LIVE.fetch_sub(l.size(), Relaxed);
        }
        unsafe fn realloc(&self, p: *mut u8, l: Layout, new: usize) -> *mut u8 {
            let q = unsafe { System.realloc(p, l, new) };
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

    /// With `MEMPROF=1`: each prover stage's heap at entry, its peak and at exit, nested as the spans are.
    pub struct Stages {
        stack: std::sync::Mutex<Vec<(usize, usize, std::time::Instant)>>,
    }

    impl Stages {
        pub fn install() {
            use tracing_subscriber::layer::SubscriberExt;
            let s = tracing_subscriber::registry().with(Stages { stack: std::sync::Mutex::new(Vec::new()) });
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

type Node = (EconomicClaims, AggregateProof);
type D32 = [u8; 32];

fn read(path: &str) -> Vec<u8> {
    std::fs::read(path).unwrap_or_else(|e| panic!("{path}: {e}"))
}

fn put(out: &mut Vec<u8>, name: &str, bytes: &[u8]) {
    out.push(u8::try_from(name.len()).expect("a short name"));
    out.extend(name.as_bytes());
    out.extend(u32::try_from(bytes.len()).expect("a field's length").to_be_bytes());
    out.extend(bytes);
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

/// One step's inputs alone, as the payer holds them.
fn save_step(path: &str, i: &StepInputs<'_>) {
    let mut out = Vec::new();
    put(&mut out, "network", i.network);
    put(&mut out, "storage_set_id", &i.storage_set_id);
    put(&mut out, "genesis", &i.genesis);
    put(&mut out, "device", &i.device);
    put(&mut out, "position_prev", &i.position_prev.to_be_bytes());
    put(&mut out, "root_prev", &i.root_prev);
    put(&mut out, "claim", i.claim);
    put(&mut out, "manifest", i.manifest);
    put(&mut out, "witness", i.witness);
    put(&mut out, "successor", i.successor);
    put(&mut out, "authority", i.authority);
    std::fs::write(path, out).unwrap_or_else(|e| panic!("{path}: {e}"));
}

fn load_step<'a>(f: &BTreeMap<&str, &'a [u8]>) -> StepInputs<'a> {
    let d = |name: &str| -> D32 { f[name].try_into().expect("32 bytes") };
    StepInputs {
        network: f["network"],
        storage_set_id: d("storage_set_id"),
        genesis: d("genesis"),
        device: d("device"),
        position_prev: u64::from_be_bytes(f["position_prev"].try_into().expect("8 bytes")),
        root_prev: d("root_prev"),
        claim: f["claim"],
        manifest: f["manifest"],
        witness: f["witness"],
        successor: f["successor"],
        authority: f["authority"],
    }
}

/// Position q's cell alone, as a receiver reads it: the pinned set and the cell's `q{q}_` fields.
fn save_cells(path: &str, cells: &BTreeMap<&str, &[u8]>, q: u64) {
    let own = format!("q{q}_");
    let mut out = Vec::new();
    for (name, bytes) in cells.iter().filter(|(n, _)| !n.starts_with('q') || n.starts_with(&own)) {
        put(&mut out, name, bytes);
    }
    std::fs::write(path, out).unwrap_or_else(|e| panic!("{path}: {e}"));
}

type Made = Result<(EconomicClaims, AggregateProof, isa::Stats), aggregation::AggregateError>;

fn timed(what: &str, make: impl FnOnce() -> Made) -> Node {
    use std::sync::atomic::Ordering::Relaxed;
    let before = heap::LIVE.load(Relaxed);
    heap::PEAK.store(before, Relaxed);
    let t = Instant::now();
    let (claims, proof, stats) = make().unwrap_or_else(|e| panic!("{what}: {e:?}"));
    let prove = t.elapsed();
    println!("{what}: heap before {:.0} MiB, peak while proving {:.0} MiB", heap::mib(before), heap::mib(heap::PEAK.load(Relaxed)));
    let t = Instant::now();
    assert!(proof.verify_economic(&claims), "{what} verifies");
    println!(
        "{what}: cycles={} prove_ms={:.0} verify_ms={:.1} proof_bytes={} rows={:?}",
        stats.cycles,
        prove.as_secs_f64() * 1e3,
        t.elapsed().as_secs_f64() * 1e3,
        proof.to_bytes().len(),
        stats.table_heights
    );
    (claims, proof)
}

fn step_node(parent: &Node, i: &StepInputs<'_>) -> Result<(EconomicClaims, AggregateProof, isa::Stats), aggregation::AggregateError> {
    let step = EconomicStep {
        step: EconomicStepKind::Debit(debit_step(i).expect("Core's step")),
        position_prev: i.position_prev,
        root_prev: i.root_prev,
    };
    aggregate_economic::<StableProver>(std::slice::from_ref(parent), vec![], vec![], None, OutputClaims::All, 1, &[], Some(&step))
}

fn merge_node(step: &Node, i: &StepInputs<'_>, history: &[[u8; 32]]) -> Result<(EconomicClaims, AggregateProof, isa::Stats), aggregation::AggregateError> {
    let owed = Owed::of(&debit_step(i).expect("Core's step"));
    let merge = EconomicMerge { claim: i.claim.to_vec(), owed, history: history.to_vec() };
    aggregate_economic_work::<StableProver>(std::slice::from_ref(step), 1, EconomicWork::Merge(&merge))
}

/// The history entry a carry's statement names: its register, position, claim and root after.
fn entry_of(head: &Node) -> vault_step::history::Entry {
    let s = head.0.economic.expect("a carry");
    vault_step::history::Entry { network: s.network, genesis: s.genesis, device: s.device, position: s.position, claim: s.claim, root: s.root }
}

/// The merge's history witness at q, as the chain saved it: the 32 siblings of leaf q in the history to q - 1.
fn save_history(path: &str, siblings: &[[u8; 32]]) {
    std::fs::write(path, siblings.concat()).unwrap_or_else(|e| panic!("{path}: {e}"));
}

fn load_history(path: &str) -> Vec<[u8; 32]> {
    let bytes = read(path);
    assert_eq!(bytes.len(), 32 * vault_step::history::DEPTH, "{path}: 32 siblings");
    bytes.chunks(32).map(|c| c.try_into().expect("32 bytes")).collect()
}

/// A transfer's facts, one obligation a proof: [F_succ], then that list and S2, then that list and S1.
fn facts_node(i: &StepInputs<'_>) -> Result<(EconomicClaims, AggregateProof, isa::Stats), aggregation::AggregateError> {
    let debit = debit_step(i).expect("Core's step");
    let d = &debit.owed;
    let fx = |s: &vault_step::econ::Signed<'_>| vault_step::credit_facts::spx_signed(&s.key, &s.message, &vault_step::credit_facts::signature_digest(s.signature));
    let succ = vault_step::econ_final_program::successor_fact_unchecked(i.successor);
    let sig = |s: &vault_step::econ::Signed<'_>| vec![(s.key, s.message, s.signature.to_vec())];
    let none = || EconomicFacts { kids: vec![], signatures: vec![], authority: None, successor: None, faucet_successor: None, release: None, source: None, acceptance: None, whole: vec![] };
    let work = |kids: &[Node], f: &EconomicFacts| aggregate_economic_work::<StableProver>(kids, 1, EconomicWork::Facts(f));
    let (c, p, _) = work(&[], &EconomicFacts { successor: Some(i.successor.to_vec()), ..none() })?;
    let (c, p, _) = work(&[(c, p)], &EconomicFacts { kids: vec![(0, vec![succ])], signatures: sig(&d[3]), ..none() })?;
    work(&[(c, p)], &EconomicFacts { kids: vec![(0, vec![succ, fx(&d[3])])], signatures: sig(&d[0]), ..none() })
}

fn discharge_node(carry: &Node, facts: &Node) -> Result<(EconomicClaims, AggregateProof, isa::Stats), aggregation::AggregateError> {
    aggregate_economic_work::<StableProver>(&[carry.clone(), facts.clone()], 1, EconomicWork::Discharge(&EconomicDischarge { carry: 0, facts: 1 }))
}

/// K_1: the faucet claim, with its nine owed facts, as the progression test proves it.
fn faucet(fields: &BTreeMap<&str, &[u8]>) -> Node {
    let (first, release) = vector_first(fields).expect("position 1");
    let faucet = vault_step::econ::faucet_step(&first, release).expect("Core's faucet claim");
    let t = Instant::now();
    let work = |kids: &[Node], w: EconomicWork<'_>| aggregate_economic_work::<StableProver>(kids, 1, w);
    let facts = |kids, signatures: Vec<&vault_step::econ::Signed<'_>>| EconomicFacts {
        kids,
        signatures: signatures.into_iter().map(|s| (s.key, s.message, s.signature.to_vec())).collect(),
        authority: None,
        successor: None,
        faucet_successor: None,
        release: None,
        source: None,
        acceptance: None,
        whole: vec![],
    };
    let step = EconomicStep { step: EconomicStepKind::Faucet(faucet.clone()), position_prev: 0, root_prev: first.root_prev };
    let step1 = timed(
        "faucet step",
        || aggregate_economic::<StableProver>(&[], vec![], vec![], None, OutputClaims::All, 1, &[], Some(&step)),
    );
    let owed = Owed::of_faucet(&faucet);
    let history = vault_step::history::Fixed::default().siblings(1);
    let carry1 = timed("faucet merge", || work(&[step1], EconomicWork::Merge(&EconomicMerge { claim: first.claim.to_vec(), owed, history })));
    let o = &faucet.owed;
    let fx = |s: &vault_step::econ::Signed<'_>| vault_step::credit_facts::spx_signed(&s.key, &s.message, &vault_step::credit_facts::signature_digest(s.signature));
    let leaf_a = timed("faucet authority leaf", || work(&[], EconomicWork::Facts(&EconomicFacts { authority: Some(first.authority.to_vec()), ..facts(vec![], vec![]) })));
    let fa = vault_step::econ_final_program::authority_fact_of(first.authority).expect("Core's authority");
    let n1 = timed("faucet authority signatures", || work(&[leaf_a], EconomicWork::Facts(&facts(vec![(0, vec![fa])], vec![&o[1], &o[2]]))));
    let l1 = vec![fa, fx(&o[1]), fx(&o[2])];
    let succ = vault_step::econ_final_program::faucet_successor_fact_unchecked(first.successor);
    let b = timed(
        "faucet device signatures and successor",
        || work(&[], EconomicWork::Facts(&EconomicFacts { faucet_successor: Some(first.successor.to_vec()), ..facts(vec![], vec![&o[3], &o[0]]) })),
    );
    let l2 = vec![fx(&o[3]), fx(&o[0]), succ];
    let rel = vault_step::econ_final_program::release_fact_unchecked(release);
    let r = timed("faucet release leaf", || work(&[], EconomicWork::Facts(&EconomicFacts { release: Some(release.to_vec()), ..facts(vec![], vec![]) })));
    let c = timed("faucet release signatures", || work(&[r], EconomicWork::Facts(&facts(vec![(0, vec![rel])], vec![&o[4], &o[5]]))));
    let l3 = vec![rel, fx(&o[4]), fx(&o[5])];
    let n2 = timed("faucet facts 1-6", || work(&[n1, b], EconomicWork::Facts(&facts(vec![(0, l1.clone()), (1, l2.clone())], vec![]))));
    let all = timed("faucet facts 1-9", || work(&[n2, c], EconomicWork::Facts(&facts(vec![(0, [l1, l2].concat()), (1, l3)], vec![]))));
    let k1 = timed("faucet discharge", || work(&[carry1, all], EconomicWork::Discharge(&EconomicDischarge { carry: 0, facts: 1 })));
    println!("faucet (position 1) in {:.2} s, peak {:.0} MB", t.elapsed().as_secs_f64(), peak_mb());
    k1
}

fn threads(arg: Option<&String>) {
    if std::env::var_os("MEMPROF").is_some() {
        heap::Stages::install();
    }
    if let Some(t) = arg {
        StableProver::set_num_threads(t.parse().expect("threads"));
    }
    StableProver::init();
    // The program is compiled once per process, on first use: here, so that no proof's time includes it.
    let t = Instant::now();
    let code = aggregation::guest_of(GuestVersion::V2).prog.len();
    println!(
        "setup: program of {code} instructions compiled in {:.0} ms; heap {:.0} MiB, its peak {:.0} MiB",
        t.elapsed().as_secs_f64() * 1e3,
        heap::mib(heap::LIVE.load(std::sync::atomic::Ordering::Relaxed)),
        heap::mib(heap::PEAK.load(std::sync::atomic::Ordering::Relaxed))
    );
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let usage = "measure_register chain <register> <cells> <last> <dir> | faucet <register> [threads] | \
                 extend <dir> <q> <step|merge|facts|discharge> [threads] | accept <dir> <q> [runs]";
    match args.first().map(String::as_str) {
        Some("chain") => {
            let [_, register, cells, last, dir] = &args[..] else { panic!("{usage}") };
            StableProver::init();
            let last: u64 = last.parse().expect("last");
            let bytes = read(register);
            let fields = vector_fields(&bytes).expect("the register");
            let cell_bytes = read(cells);
            let cells = vector_fields(&cell_bytes).expect("the cells");
            let mut head = faucet(&fields);
            save_node(&format!("{dir}/k1.node"), &head);
            // The register's history, as its prover keeps it: each carry's entry appended once the carry is made.
            let mut hist = vault_step::history::Fixed::default();
            hist.append(&entry_of(&head));
            for q in [2, last + 1] {
                save_step(&format!("{dir}/step{q}.in"), &vector_step_at(&fields, q).expect("the step"));
                save_cells(&format!("{dir}/cells{q}.in"), &cells, q);
            }
            save_history(&format!("{dir}/hist2.in"), &hist.siblings(2));
            let t = Instant::now();
            for q in 2..=last {
                let i = vector_step_at(&fields, q).expect("the step");
                let step = step_node(&head, &i).unwrap_or_else(|e| panic!("step {q}: {e:?}"));
                let step = (step.0, step.1);
                let carry = merge_node(&step, &i, &hist.siblings(q)).unwrap_or_else(|e| panic!("merge {q}: {e:?}"));
                let facts = facts_node(&i).unwrap_or_else(|e| panic!("facts {q}: {e:?}"));
                let k = discharge_node(&(carry.0, carry.1), &(facts.0, facts.1)).unwrap_or_else(|e| panic!("discharge {q}: {e:?}"));
                head = (k.0, k.1);
                let s = head.0.economic.expect("K_q");
                assert_eq!((s.kind, s.position, s.owed), (EconomicKind::Carry, q, [0; 32]), "K_{q}");
                hist.append(&entry_of(&head));
                assert_eq!(s.history, hist.root(), "K_{q}'s history");
                if q % 25 == 0 || q == last {
                    eprintln!("K_{q} after {:.0} s", t.elapsed().as_secs_f64());
                }
            }
            assert!(head.1.verify_economic(&head.0), "K_last verifies");
            save_node(&format!("{dir}/k{last}.node"), &head);
            save_history(&format!("{dir}/hist{}.in", last + 1), &hist.siblings(last + 1));
            // The ancestry witnesses a receiver that kept K_1 or K_2 checks against K_last's history.
            for kept in [1, 2] {
                save_history(&format!("{dir}/anc{kept}-{last}.in"), &hist.witness(kept));
            }
            println!("chain: K_2..K_{last} in {:.0} s", t.elapsed().as_secs_f64());
        }
        Some("faucet") => {
            let register = args.get(1).expect(usage);
            threads(args.get(2));
            let bytes = read(register);
            faucet(&vector_fields(&bytes).expect("the register"));
        }
        Some("extend") => {
            let [_, dir, q, stage, rest @ ..] = &args[..] else { panic!("{usage}") };
            threads(rest.first());
            let q: u64 = q.parse().expect("q");
            let step_bytes = read(&format!("{dir}/step{q}.in"));
            let step_fields = vector_fields(&step_bytes).expect("the step");
            let i = load_step(&step_fields);
            assert_eq!(i.position_prev, q - 1, "the step file is position q's");
            let node = |name: String| load_node(&format!("{dir}/{name}.node"));
            let made = match stage.as_str() {
                "step" => {
                    let parent = node(format!("k{}", q - 1));
                    timed(&format!("step {q}"), || step_node(&parent, &i))
                }
                "merge" => {
                    let step = node(format!("s{q}"));
                    let history = load_history(&format!("{dir}/hist{q}.in"));
                    timed(&format!("merge {q}"), || merge_node(&step, &i, &history))
                }
                "discharge" => {
                    let (carry, facts) = (node(format!("c{q}")), node(format!("f{q}")));
                    timed(&format!("discharge {q}"), || discharge_node(&carry, &facts))
                }
                _ => panic!("{usage}"),
            };
            println!("{stage} {q}: peak_mb={:.0}", peak_mb());
            let name = match stage.as_str() {
                "step" => format!("s{q}"),
                "merge" => format!("c{q}"),
                _ => format!("k{q}"),
            };
            save_node(&format!("{dir}/{name}.node"), &made);
        }
        Some("profile") => {
            // Each obligation of a transfer's facts node alone, then together: `profile <dir> <q> <which> [threads]`,
            // which = successor | sig1 | sig2 | all | none.
            let [_, dir, q, which, rest @ ..] = &args[..] else { panic!("{usage}") };
            threads(rest.first());
            let q: u64 = q.parse().expect("q");
            let step_bytes = read(&format!("{dir}/step{q}.in"));
            let step_fields = vector_fields(&step_bytes).expect("the step");
            let i = load_step(&step_fields);
            let debit = debit_step(&i).expect("Core's step");
            let d = &debit.owed;
            let sigs: Vec<&vault_step::econ::Signed<'_>> = match which.as_str() {
                "sig1" | "sig1_successor" => vec![&d[3]],
                "sig2" | "all" => vec![&d[3], &d[0]],
                _ => vec![],
            };
            let facts = EconomicFacts {
                kids: vec![],
                signatures: sigs.into_iter().map(|s| (s.key, s.message, s.signature.to_vec())).collect(),
                authority: None,
                successor: matches!(which.as_str(), "successor" | "all" | "sig1_successor").then(|| i.successor.to_vec()),
                faucet_successor: None,
                release: None,
                source: None,
                acceptance: None,
                whole: vec![],
            };
            let t = Instant::now();
            let (claims, proof, stats) = aggregate_economic_work::<StableProver>(&[], 1, EconomicWork::Facts(&facts)).expect("proves");
            let prove = t.elapsed();
            assert!(proof.verify_economic(&claims), "verifies");
            println!(
                "profile {which}: cycles={} prove_ms={:.0} rows={:?} committed={} memory_used={} proof_bytes={} peak_mb={:.0}",
                stats.cycles,
                prove.as_secs_f64() * 1e3,
                stats.table_heights,
                stats.total_committed,
                stats.memory_used,
                proof.to_bytes().len(),
                peak_mb()
            );
        }
        Some("split") => {
            // The facts a transfer owes, [F_succ, S2 (d3), S1 (d0)], one obligation a proof, each taking the list
            // before it: `split <dir> <q> <part> [threads]`. Parts: `s` = [F_succ]; `n2` = S's list and S2; `n3` =
            // N2's list and S1 (to f{q}, which the discharge takes).
            let [_, dir, q, part, rest @ ..] = &args[..] else { panic!("{usage}") };
            threads(rest.first());
            let q: u64 = q.parse().expect("q");
            let step_bytes = read(&format!("{dir}/step{q}.in"));
            let step_fields = vector_fields(&step_bytes).expect("the step");
            let i = load_step(&step_fields);
            let debit = debit_step(&i).expect("Core's step");
            let d = &debit.owed;
            let fx = |s: &vault_step::econ::Signed<'_>| vault_step::credit_facts::spx_signed(&s.key, &s.message, &vault_step::credit_facts::signature_digest(s.signature));
            let succ = vault_step::econ_final_program::successor_fact_unchecked(i.successor);
            let node = |name: &str| load_node(&format!("{dir}/{name}.node"));
            let sig = |s: &vault_step::econ::Signed<'_>| (s.key, s.message, s.signature.to_vec());
            let none = EconomicFacts { kids: vec![], signatures: vec![], authority: None, successor: None, faucet_successor: None, release: None, source: None, acceptance: None, whole: vec![] };
            let (kids, facts, out): (Vec<Node>, EconomicFacts, String) = match part.as_str() {
                "s" => (vec![], EconomicFacts { successor: Some(i.successor.to_vec()), ..none }, format!("fs{q}")),
                "n2" => (vec![node(&format!("fs{q}"))], EconomicFacts { kids: vec![(0, vec![succ])], signatures: vec![sig(&d[3])], ..none }, format!("fn{q}")),
                "n3" => (
                    vec![node(&format!("fn{q}"))],
                    EconomicFacts { kids: vec![(0, vec![succ, fx(&d[3])])], signatures: vec![sig(&d[0])], ..none },
                    format!("f{q}"),
                ),
                _ => panic!("{usage}"),
            };
            let made = timed(&format!("split {part} {q}"), || aggregate_economic_work::<StableProver>(&kids, 1, EconomicWork::Facts(&facts)));
            println!("split {part} {q}: peak_mb={:.0}", peak_mb());
            if part == "n3" {
                let stated = made.0.economic.expect("a facts statement");
                assert_eq!(stated.network, vault_step::facts::list(&[succ, fx(&d[3]), fx(&d[0])]), "the list the carry owes");
            }
            save_node(&format!("{dir}/{out}.node"), &made);
        }
        Some("payment") => {
            // A payer's whole work at position q in one process, the program compiled once before it: `payment <dir>
            // <q> [threads]`. None of it waits for the claim to be Final, only for its bytes: the step and the facts
            // need the payer's own evidence, the merge the claim it registers, the discharge the two before it. So the
            // payer can run all of it while the claim is being registered.
            let [_, dir, q, rest @ ..] = &args[..] else { panic!("{usage}") };
            threads(rest.first());
            let q: u64 = q.parse().expect("q");
            let step_bytes = read(&format!("{dir}/step{q}.in"));
            let step_fields = vector_fields(&step_bytes).expect("the step");
            let i = load_step(&step_fields);
            let parent = load_node(&format!("{dir}/k{}.node", q - 1));
            let debit = debit_step(&i).expect("Core's step");
            let d = &debit.owed;
            let fx = |s: &vault_step::econ::Signed<'_>| vault_step::credit_facts::spx_signed(&s.key, &s.message, &vault_step::credit_facts::signature_digest(s.signature));
            let succ = vault_step::econ_final_program::successor_fact_unchecked(i.successor);
            let sig = |s: &vault_step::econ::Signed<'_>| vec![(s.key, s.message, s.signature.to_vec())];
            let none = || EconomicFacts { kids: vec![], signatures: vec![], authority: None, successor: None, faucet_successor: None, release: None, source: None, acceptance: None, whole: vec![] };
            let facts = |kids: &[Node], f: &EconomicFacts| aggregate_economic_work::<StableProver>(kids, 1, EconomicWork::Facts(f));
            let t = Instant::now();
            let step = timed(&format!("payment {q} step"), || step_node(&parent, &i));
            let fs = timed(&format!("payment {q} facts S"), || facts(&[], &EconomicFacts { successor: Some(i.successor.to_vec()), ..none() }));
            let fn2 = timed(&format!("payment {q} facts N2"), || facts(&[fs], &EconomicFacts { kids: vec![(0, vec![succ])], signatures: sig(&d[3]), ..none() }));
            let fn3 = timed(&format!("payment {q} facts N3"), || {
                facts(&[fn2], &EconomicFacts { kids: vec![(0, vec![succ, fx(&d[3])])], signatures: sig(&d[0]), ..none() })
            });
            let history = load_history(&format!("{dir}/hist{q}.in"));
            let carry = timed(&format!("payment {q} merge"), || merge_node(&step, &i, &history));
            let head = timed(&format!("payment {q} discharge"), || discharge_node(&carry, &fn3));
            let s = head.0.economic.expect("K_q");
            assert_eq!((s.kind, s.position, s.owed), (EconomicKind::Carry, q, [0; 32]), "K_q owes nothing");
            println!("payment {q}: six proofs in {:.0} ms, peak_mb={:.0}", t.elapsed().as_secs_f64() * 1e3, peak_mb());
            println!(
                "payment {q}: kernel {}; heap peak {:.0} MiB",
                kernel_rss(),
                heap::mib(heap::MAX.load(std::sync::atomic::Ordering::Relaxed))
            );
            save_node(&format!("{dir}/k{q}.node"), &head);
        }
        Some("progmem") => {
            threads(None);
            let p = aggregation::guest_of(GuestVersion::V2);
            let mib = |b: usize| b as f64 / (1024.0 * 1024.0);
            let hint_vecs: usize = p.hints.values().map(|v| v.capacity() * std::mem::size_of::<isa::RHint>()).sum();
            let names: usize = p.hints.values().flatten().map(|h| match h {
                isa::RHint::WitnessStack { name, .. } | isa::RHint::WitnessHeap { name, .. } => name.capacity(),
                _ => 0,
            }).sum();
            println!("ops {} x {} B = {:.1} MiB", p.prog.len(), std::mem::size_of::<isa::Op>(), mib(p.prog.capacity() * std::mem::size_of::<isa::Op>()));
            println!("hints: {} pcs, map {:.1} MiB, vecs {:.1} MiB, names {:.1} MiB", p.hints.len(), mib(p.hints.capacity() * (4 + 24)), mib(hint_vecs), mib(names));
            println!("src_lines {:.1} MiB, fn_ranges {}", mib(p.src_lines.capacity() * 4), p.fn_ranges.len());
            println!("stacked bytecode {:.1} MiB", mib(p.stacked_bytecode().len() * 8));
            let zero_cols: Vec<usize> = p.stacked_bytecode().chunks(p.prog.len()).enumerate().filter(|(_, c)| c.iter().all(|&w| w == 0)).map(|(i, _)| i).collect();
            println!("all-zero bytecode columns: {zero_cols:?}");
        }
        Some("ancestry") => {
            // The payer's witness for a kept position once the head moves on by one: `ancestry <dir> <kept> <from>`
            // reads anc{kept}-{from}.in, hist{from+1}.in and k{from+1}.node and writes anc{kept}-{from+1}.in. From
            // `<from>` = `<kept>` the witness before is all empty subtrees.
            let [_, dir, kept, from] = &args[..] else { panic!("{usage}") };
            let (kept, from): (u64, u64) = (kept.parse().expect("kept"), from.parse().expect("from"));
            let before = if from == kept {
                (0..vault_step::history::DEPTH).map(vault_step::history::empty).collect()
            } else {
                load_history(&format!("{dir}/anc{kept}-{from}.in"))
            };
            let n = from + 1;
            let head = load_node(&format!("{dir}/k{n}.node"));
            let siblings = load_history(&format!("{dir}/hist{n}.in"));
            let leaf = vault_step::history::leaf(&entry_of(&head));
            let after = vault_step::history::advance_witness(&before, kept, n, &leaf, &siblings);
            assert!(
                vault_step::history::fixed_holds(&head.0.economic.expect("a carry").history, &entry_of(&load_node(&format!("{dir}/k{kept}.node"))), &after),
                "the kept position under K_{n}"
            );
            save_history(&format!("{dir}/anc{kept}-{n}.in"), &after);
            println!("ancestry: K_{kept} under K_{n} written");
        }
        Some("accept-from") => {
            // A receiver that kept K_kept, given K_q and the payer's witness: `accept-from <dir> <kept> <q> [runs]`.
            let [_, dir, kept, q, rest @ ..] = &args[..] else { panic!("{usage}") };
            let runs: usize = rest.first().map_or(Ok(5), |r| r.parse()).expect("runs");
            threads(None);
            let (kept, q): (u64, u64) = (kept.parse().expect("kept"), q.parse().expect("q"));
            let k = load_node(&format!("{dir}/k{kept}.node")).0.economic.expect("the kept carry");
            let head = load_node(&format!("{dir}/k{q}.node"));
            let witness = load_history(&format!("{dir}/anc{kept}-{q}.in"));
            let cell_bytes = read(&format!("{dir}/cells{q}.in"));
            let cells = vector_fields(&cell_bytes).expect("the cells");
            println!("accept-from {kept} to {q}: head proof {} B, witness {} B", head.1.to_bytes().len(), 32 * witness.len());
            for run in 0..runs {
                let t = Instant::now();
                let reads = vault_step::econ_final::vector_reading(&cells, &format!("q{q}"), [1, 2]).expect("the cell's reads");
                aggregation::endpoint::accept_head_from(&k, &head.0, &head.1, &reads, Some(&witness)).expect("the head from the kept state");
                let all = t.elapsed();
                let t = Instant::now();
                let held = vault_step::history::fixed_holds(&head.0.economic.expect("a carry").history, &aggregation::endpoint::kept_entry(&k), &witness);
                println!(
                    "accept-from {kept} to {q} run {run}: all_ms={:.1} ancestry_us={:.1} held={held}",
                    all.as_secs_f64() * 1e3,
                    t.elapsed().as_secs_f64() * 1e6
                );
            }
        }
        Some("accept") => {
            let [_, dir, q, rest @ ..] = &args[..] else { panic!("{usage}") };
            let runs: usize = rest.first().map_or(Ok(5), |r| r.parse()).expect("runs");
            threads(None);
            let q: u64 = q.parse().expect("q");
            let head = load_node(&format!("{dir}/k{q}.node"));
            let cell_bytes = read(&format!("{dir}/cells{q}.in"));
            let cells = vector_fields(&cell_bytes).expect("the cells");
            let positions: std::collections::BTreeSet<&str> =
                cells.keys().filter(|n| n.starts_with('q')).filter_map(|n| n.split('_').next()).collect();
            let seats = cells.keys().filter(|n| n.starts_with(&format!("q{q}_seat")) && n.ends_with("_proof_smt")).count();
            println!(
                "accept {q}: head proof {} B; cell file {} B holds positions {positions:?}, {seats} seat openings",
                head.1.to_bytes().len(),
                cell_bytes.len()
            );
            for run in 0..runs {
                let t = Instant::now();
                let reads = vault_step::econ_final::vector_reading(&cells, &format!("q{q}"), [1, 2]).expect("the cell's reads");
                let fin = accept_head(&head.0, &head.1, &reads).expect("the endpoint accepts the head");
                println!("accept {q} run {run}: verify_and_read_ms={:.1} claim_held={}", t.elapsed().as_secs_f64() * 1e3, fin.claim_id == head.0.economic.expect("a carry").claim);
            }
            println!("accept {q}: peak_mb={:.0}", peak_mb());
        }
        _ => panic!("{usage}"),
    }
}
