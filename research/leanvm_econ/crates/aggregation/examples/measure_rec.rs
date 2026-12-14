//! Proving cost of a recursion node on the machine this runs on:
//! `measure_rec <six|fold|...> [runs] [threads] [children-file]`.
//!
//! Every node here is one run of the one aggregation program (`guests/lean_ethereum.py`, the vault step spliced in),
//! proven through `aggregation::aggregate_with_vault` on the stable prover at rate 1/2, as a wallet or a node would:
//!
//! - `six`: a vault step that extends its parent's proof and verifies five more child proofs, six in the run. The
//!   parent is itself such a step with six children, the other five are first steps of five other vaults.
//! - `one` to `five`: the same with that many children (`one` is the step with its parent's proof alone, today's
//!   per-trade node); `leaf`: a first step, which verifies no proof. What a child costs, in cycles and in memory, is
//!   the difference between these.
//! - `route`: a two-hop trade's one node: a step in each of two vaults, each extending its own vault's proof (two
//!   children, each a step that extended a first step).
//! - `fold`: a node that verifies one child of its own kind and does nothing else: it passes on the one value its
//!   statement carries (a data root; this program has no smaller state to pass). The child is itself such a node
//!   over such a node. The fixed cost a chain fold pays before its own work.
//!
//! `prove_ms` is the whole call: reading the children's proofs, building the witness, batching the deferred claims
//! and proving. `prep_ms` is the part before the prover starts. The children are proven in a process of their own
//! (`measure_rec children <which>`, their bytes on its standard output), so the peak resident memory printed at the
//! end is the measured node's alone. `threads` fixes the measured process's thread pool (the default is the
//! machine's), for the memory a smaller machine would need.
//! With `children-file`, the children are read from that file instead: the bytes `measure_rec children <which>`
//! wrote, on this machine or another, for a machine that can prove the node but not, in reasonable time or memory,
//! every proof below it.
//!
//! `measure_rec check` runs the refusals: for `six` and for `fold`, a child offered with a statement that is not the
//! one its proof was made for, and a child whose proof was altered, must both make no proof.
use aggregation::{AggregateClaims, AggregateError, AggregateProof, OutputClaims, VaultStep, aggregate_with_vault};
use isa::{Prover, Stats};
use lean_vm_core::StableProver;
use std::collections::BTreeMap;
use std::io::Write;
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::time::Instant;
use vault_step::fixture::{Fixture, chain};

type Node = (AggregateClaims, AggregateProof);

/// The measured vault, and the five others whose first steps are the further children.
const VAULT: u64 = 11;
const OTHERS: [u64; 5] = [12, 13, 14, 15, 16];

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

/// The time spent in the three spans `aggregate_with_vault` opens before it calls the prover.
struct Prep {
    names: Mutex<Vec<&'static str>>,
    open: Mutex<BTreeMap<u64, Instant>>,
    spent: Mutex<f64>,
}

static PREP: Prep = Prep {
    names: Mutex::new(Vec::new()),
    open: Mutex::new(BTreeMap::new()),
    spent: Mutex::new(0.0),
};

const PREP_SPANS: [&str; 3] = ["Replay children", "Build witness", "Batch deferred claims"];

impl tracing::Subscriber for &'static Prep {
    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        metadata.is_span() && PREP_SPANS.contains(&metadata.name())
    }
    fn new_span(&self, span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        let mut names = self.names.lock().unwrap();
        names.push(span.metadata().name());
        tracing::span::Id::from_u64(names.len() as u64)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, _: &tracing::Event<'_>) {}
    fn enter(&self, span: &tracing::span::Id) {
        self.open.lock().unwrap().insert(span.into_u64(), Instant::now());
    }
    fn exit(&self, span: &tracing::span::Id) {
        if let Some(t) = self.open.lock().unwrap().remove(&span.into_u64()) {
            *self.spent.lock().unwrap() += t.elapsed().as_secs_f64() * 1e3;
        }
    }
}

/// The milliseconds spent in the prepare spans since the last call.
fn prep_ms() -> f64 {
    std::mem::take(&mut *PREP.spent.lock().unwrap())
}

fn step_of(f: &Fixture) -> VaultStep {
    VaultStep {
        witness: f.witness.clone(),
        r_prev: f.r_prev,
    }
}

/// One node: `children` verified in the run, and `steps` proven in it.
fn node(children: &[Node], steps: &[VaultStep]) -> Result<(AggregateClaims, AggregateProof, Stats), AggregateError> {
    aggregate_with_vault::<StableProver>(children, vec![], vec![], None, OutputClaims::All, 1, steps)
}

/// A node made for a child: it must prove and verify. Its size goes to standard error.
fn child(what: &str, children: &[Node], steps: &[VaultStep]) -> Node {
    let (claims, proof, stats) = node(children, steps).unwrap_or_else(|e| panic!("{what}: {e}"));
    assert!(proof.verify(&claims), "{what} does not verify");
    eprintln!(
        "child {what}: children={} cycles={} rows={:?} committed={} proof_bytes={}",
        children.len(),
        stats.cycles,
        stats.table_heights,
        stats.total_committed,
        proof.to_bytes().len()
    );
    (claims, proof)
}

/// The first steps of `n` other vaults: nodes that verify no proof.
fn other_vaults(n: usize) -> Vec<Node> {
    OTHERS[..n]
        .iter()
        .map(|&seed| {
            child(
                &format!("first step of vault {seed}"),
                &[],
                &[step_of(&chain(seed, 1)[0])],
            )
        })
        .collect()
}

/// A leaf that publishes a data root: the value the folds pass on.
fn data_leaf() -> Node {
    let blob: lean_da::Blob =
        std::array::from_fn(|i| (i as u128 + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15_f39c_c060_5ced_c835));
    let matrix = lean_da::BlobMatrix::build(&[blob]).expect("one blob");
    let (claims, proof, stats) =
        aggregate_with_vault::<StableProver>(&[], vec![], vec![], Some(&matrix), OutputClaims::All, 1, &[])
            .expect("the data leaf");
    assert!(proof.verify(&claims), "the data leaf does not verify");
    eprintln!(
        "child data leaf: children=0 cycles={} rows={:?} committed={} proof_bytes={}",
        stats.cycles,
        stats.table_heights,
        stats.total_committed,
        proof.to_bytes().len()
    );
    (claims, proof)
}

/// How many children the step of `which` verifies, `None` when `which` names no step.
fn count_of(which: &str) -> Option<usize> {
    ["leaf", "one", "two", "three", "four", "five", "six"]
        .iter()
        .position(|&name| name == which)
}

/// The children the measured node of `which` verifies, in its order.
fn children_of(which: &str) -> Vec<Node> {
    let steps = chain(VAULT, 3);
    match (which, count_of(which)) {
        (_, Some(0)) => vec![],
        (_, Some(n)) => {
            let others: Vec<Node> = other_vaults(n - 1);
            let first = child("step 0", &[], &[step_of(&steps[0])]);
            let mut below = vec![first];
            below.extend(others.iter().cloned());
            // The parent: a step with as many children of its own, the kind of node the measured one is.
            let parent = child(&format!("step 1 with {n} children"), &below, &[step_of(&steps[1])]);
            let mut all = vec![parent];
            all.extend(others);
            all
        }
        ("fold", _) => {
            let leaf = data_leaf();
            let first = child("fold over the data leaf", &[leaf], &[]);
            vec![child("fold over a fold", &[first], &[])]
        }
        ("route", _) => [VAULT, OTHERS[0]]
            .into_iter()
            .map(|vault| {
                let steps = chain(vault, 3);
                let first = child(&format!("vault {vault} step 0"), &[], &[step_of(&steps[0])]);
                child(&format!("vault {vault} step 1"), &[first], &[step_of(&steps[1])])
            })
            .collect(),
        (other, _) => panic!("no children for `{other}`"),
    }
}

/// The steps the measured node of `which` proves, if it proves any.
fn steps_for(which: &str) -> Vec<VaultStep> {
    let steps = chain(VAULT, 3);
    match (which, count_of(which)) {
        (_, Some(0)) => vec![step_of(&steps[0])],
        (_, Some(_)) => vec![step_of(&steps[2])],
        ("route", None) => vec![step_of(&steps[2]), step_of(&chain(OTHERS[0], 3)[2])],
        (_, None) => vec![],
    }
}

fn put(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend((bytes.len() as u64).to_le_bytes());
    out.extend(bytes);
}

fn take<'a>(bytes: &mut &'a [u8]) -> &'a [u8] {
    let (len, rest) = bytes.split_first_chunk::<8>().expect("a length");
    let (part, rest) = rest.split_at(u64::from_le_bytes(*len) as usize);
    *bytes = rest;
    part
}

/// The children of `which`: read from `file`, or proven by another process of this binary.
fn children_for(which: &str, file: Option<&str>) -> Vec<Node> {
    let made = match file {
        Some(path) => std::fs::read(path).unwrap_or_else(|e| panic!("{path}: {e}")),
        None => {
            let me = std::env::current_exe().expect("this binary's path");
            let made = Command::new(me)
                .args(["children", which])
                .stderr(Stdio::inherit())
                .output()
                .expect("the children's process starts");
            assert!(made.status.success(), "the children's process failed");
            made.stdout
        }
    };
    let mut bytes = &made[..];
    let mut children = Vec::new();
    while !bytes.is_empty() {
        let claims = AggregateClaims::from_bytes(take(&mut bytes)).expect("claims decode");
        let proof = AggregateProof::from_bytes(take(&mut bytes)).expect("a proof decodes");
        children.push((claims, proof));
    }
    children
}

fn measure(which: &str, runs: usize, threads: usize, file: Option<&str>) {
    StableProver::set_num_threads(threads);
    let t = Instant::now();
    let children = children_for(which, file);
    assert_eq!(
        Some(children.len()),
        count_of(which).or(Some(if which == "route" { 2 } else { 1 })),
        "the children are not those of `{which}`"
    );
    let children_ms = t.elapsed().as_secs_f64() * 1e3;
    let steps = steps_for(which);
    let t = Instant::now();
    StableProver::init();
    let code = aggregation::unified_guest().prog.len();
    println!(
        "{which}: threads={} code={code} children={} children_ms={children_ms:.0} setup_ms={:.0}",
        if threads == 0 {
            std::thread::available_parallelism().map_or(0, usize::from)
        } else {
            threads
        },
        children.len(),
        t.elapsed().as_secs_f64() * 1e3
    );
    for run in 0..runs {
        prep_ms();
        let t = Instant::now();
        let (claims, proof, stats) = node(&children, &steps).expect("proves");
        let prove_ms = t.elapsed().as_secs_f64() * 1e3;
        let prep = prep_ms();
        let t = Instant::now();
        assert!(proof.verify(&claims), "the node does not verify");
        let verify_ms = t.elapsed().as_secs_f64() * 1e3;
        println!(
            "{which} run {run}: prove_ms={prove_ms:.0} verify_ms={verify_ms:.1} proof_bytes={} cycles={} rows={:?} \
             memory_cells={} committed={} prep_ms={prep:.0}",
            proof.to_bytes().len(),
            stats.cycles,
            stats.table_heights,
            stats.memory_used,
            stats.total_committed,
        );
    }
    println!("{which}: peak_rss_mb={:.0}", peak_rss() as f64 / (1024.0 * 1024.0));
}

/// A node that must not prove: what refused it.
fn refused(what: &str, children: &[Node], steps: &[VaultStep]) {
    match node(children, steps) {
        Ok(_) => panic!("{what}: a node proved"),
        Err(e) => println!("REFUSED {what}: {e}"),
    }
}

/// `proof` with one byte of its second half changed, if those bytes still decode as a proof.
fn altered(proof: &AggregateProof) -> Option<AggregateProof> {
    let mut bytes = proof.to_bytes();
    let at = bytes.len() / 2 + 7;
    bytes[at] ^= 0x10;
    AggregateProof::from_bytes(&bytes)
}

fn check() {
    StableProver::init();
    for which in ["six", "fold"] {
        let children = children_of(which);
        let steps = steps_for(which);
        let (claims, proof, _) = node(&children, &steps).expect("the honest node proves");
        assert!(proof.verify(&claims), "the honest node does not verify");
        println!("PROVED {which}: {} children, verifies", children.len());
        // A child offered with a statement its proof was not made for.
        let at = children.len() - 1;
        let mut unbound = children.clone();
        match which {
            "six" => unbound[at].0.vaults[0].op_digest[0] ^= 1,
            _ => unbound[at].0.da_commitment.as_mut().expect("a root")[0] ^= 1,
        }
        refused(
            &format!("{which}: child {at} with a statement that is not its proof's"),
            &unbound,
            &steps,
        );
        // A child whose proof was altered.
        match altered(&children[at].1) {
            None => println!("REFUSED {which}: child {at} with an altered proof: the bytes are no proof"),
            Some(bad) => {
                let mut forged = children.clone();
                forged[at].1 = bad;
                refused(&format!("{which}: child {at} with an altered proof"), &forged, &steps);
            }
        }
    }
}

fn main() {
    tracing::subscriber::set_global_default(&PREP).expect("the first subscriber");
    let mut args = std::env::args().skip(1);
    let which = args.next().unwrap_or_else(|| "six".to_string());
    match which.as_str() {
        "children" => {
            StableProver::init();
            let of = args.next().expect("measure_rec children <leaf|one|..|six|fold>");
            let mut out = Vec::new();
            for (claims, proof) in children_of(&of) {
                put(&mut out, &claims.to_bytes());
                put(&mut out, &proof.to_bytes());
            }
            std::io::stdout().write_all(&out).expect("standard output");
        }
        "check" => check(),
        which if which == "fold" || which == "route" || count_of(which).is_some() => {
            let runs: usize = args.next().map_or(3, |n| n.parse().expect("a run count"));
            let threads: usize = args.next().map_or(0, |n| n.parse().expect("a thread count"));
            let file = args.next();
            measure(which, runs, threads, file.as_deref());
        }
        other => panic!("measure_rec <leaf|one|..|six|fold|check> [runs] [threads] [children-file], got `{other}`"),
    }
}
