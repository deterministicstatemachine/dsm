//! Proving cost of the economic register's recursive step on the machine this runs on, measured as `measure_rec`
//! measures a vault step: `measure_econ <leaf|step> [runs] [threads] [children-file]`.
//!
//! The steps are DSM Core's own: the transfers at positions 2 and 3 in `dsm/tests/vectors/economic_debit_step.bin`.
//!
//! - `leaf`: the step at 2, which starts a chain and verifies no proof.
//! - `step`: the step at 3 with the step-2 proof as its child: the node verifies the parent proof, extends its chain
//!   and proves the new step. What every payment after the first costs.
//!
//! Since the step extends only a carry (DSM Amendment A46, research build), neither mode proves until the finality
//! merge makes carries; this measures again once it does.
//!
//! The child is proven in a process of its own (`measure_econ children`, its bytes on standard output), or read from
//! `children-file`, so the peak resident memory printed at the end is the measured node's alone.
use aggregation::{AggregateProof, EconomicClaims, EconomicStep, EconomicStepKind, GuestVersion, OutputClaims, aggregate_economic};
use isa::Prover;
use lean_vm_core::StableProver;
use std::io::Write;
use std::process::{Command, Stdio};
use std::time::Instant;
use vault_step::econ::{StepInputs, debit_step, vector_fields, vector_steps};

const VECTOR: &[u8] =
    include_bytes!("../../../../../dsm_client/deterministic_state_machine/dsm/tests/vectors/economic_debit_step.bin");

#[repr(C)]
struct RUsage {
    times: [i64; 4],
    max_rss: i64,
    rest: [i64; 13],
}

unsafe extern "C" {
    fn getrusage(who: i32, usage: *mut RUsage) -> i32;
}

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

fn steps() -> [StepInputs<'static>; 2] {
    let fields = vector_fields(VECTOR).expect("the vector");
    vector_steps(&fields).expect("two steps")
}

fn economic(i: &StepInputs<'static>) -> EconomicStep<'static> {
    EconomicStep {
        step: EconomicStepKind::Debit(debit_step(i).expect("Core's step")),
        position_prev: i.position_prev,
        root_prev: i.root_prev,
    }
}

type Node = (EconomicClaims, AggregateProof);

fn node(children: &[Node], step: &EconomicStep<'_>) -> (Node, isa::Stats) {
    let (claims, proof, stats) =
        aggregate_economic::<StableProver>(children, vec![], vec![], None, OutputClaims::All, 1, &[], Some(step))
            .expect("proves");
    ((claims, proof), stats)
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

fn children_for(file: Option<&str>) -> Vec<Node> {
    let made = match file {
        Some(path) => std::fs::read(path).unwrap_or_else(|e| panic!("{path}: {e}")),
        None => {
            let me = std::env::current_exe().expect("this binary's path");
            let made = Command::new(me)
                .arg("children")
                .stderr(Stdio::inherit())
                .output()
                .expect("the child's process starts");
            assert!(made.status.success(), "the child's process failed");
            made.stdout
        }
    };
    let mut bytes = &made[..];
    let claims = EconomicClaims::from_bytes(take(&mut bytes)).expect("claims decode");
    let proof = AggregateProof::from_bytes_of(GuestVersion::V2, take(&mut bytes)).expect("a proof decodes");
    vec![(claims, proof)]
}

fn measure(which: &str, runs: usize, threads: usize, file: Option<&str>) {
    StableProver::set_num_threads(threads);
    let [a, b] = steps();
    let children = if which == "step" { children_for(file) } else { vec![] };
    let step = economic(if which == "step" { &b } else { &a });
    let t = Instant::now();
    StableProver::init();
    let code = aggregation::guest_of(GuestVersion::V2).prog.len();
    println!(
        "{which}: threads={} code={code} children={} setup_ms={:.0}",
        if threads == 0 {
            std::thread::available_parallelism().map_or(0, usize::from)
        } else {
            threads
        },
        children.len(),
        t.elapsed().as_secs_f64() * 1e3
    );
    for run in 0..runs {
        let t = Instant::now();
        let ((claims, proof), stats) = node(&children, &step);
        let prove_ms = t.elapsed().as_secs_f64() * 1e3;
        let t = Instant::now();
        assert!(proof.verify_economic(&claims), "the node does not verify");
        let verify_ms = t.elapsed().as_secs_f64() * 1e3;
        let chain = claims.economic.expect("a chain");
        println!(
            "{which} run {run}: prove_ms={prove_ms:.0} verify_ms={verify_ms:.1} proof_bytes={} cycles={} rows={:?} \
             committed={} position={}",
            proof.to_bytes().len(),
            stats.cycles,
            stats.table_heights,
            stats.total_committed,
            chain.position,
        );
    }
    println!("{which}: peak_rss_mb={:.0}", peak_rss() as f64 / (1024.0 * 1024.0));
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let which = args.first().map_or("step", String::as_str);
    if which == "children" {
        StableProver::init();
        let [a, _] = steps();
        let ((claims, proof), stats) = node(&[], &economic(&a));
        assert!(proof.verify_economic(&claims), "the child does not verify");
        eprintln!("child: cycles={} proof_bytes={}", stats.cycles, proof.to_bytes().len());
        let mut out = Vec::new();
        put(&mut out, &claims.to_bytes());
        put(&mut out, &proof.to_bytes());
        std::io::stdout().write_all(&out).expect("stdout");
        return;
    }
    assert!(which == "leaf" || which == "step", "measure_econ <leaf|step|children> [runs] [threads] [children-file]");
    let runs = args.get(1).map_or(3, |r| r.parse().expect("runs"));
    let threads = args.get(2).map_or(0, |t| t.parse().expect("threads"));
    measure(which, runs, threads, args.get(3).map(String::as_str));
}
