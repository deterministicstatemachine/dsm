//! Research build: the credit's proofs measured on the machine this runs on, from DSM Core's own credit vector
//! (`economic_credit.bin`, which Core's tests write; every object in it passed Core's checks).
//!
//! - `bundle <layout> [segment] [threads]`: the acceptance bundle proven in segments, each verifying the signatures
//!   whose bytes it holds, the segments of `layout` (`whole`, `halves`, `fifths`, `signatures`: one signature or
//!   certificate a segment, the request's signature with its operation) cut where the decode may end. With `segment`, only that segment, in a process of
//!   its own so that its peak memory is its own; without, every segment, the joins and the acceptance fact.
use aggregation::{
    AggregateProof, EconomicClaims, EconomicFacts, EconomicJoin, EconomicSegment, EconomicWork, aggregate_economic_work,
};
use isa::Prover;
use lean_vm_core::StableProver;
use std::time::Instant;

const CREDIT: &[u8] =
    include_bytes!("../../../../../dsm_client/deterministic_state_machine/dsm/tests/vectors/economic_credit.bin");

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
    let mut usage = RUsage { times: [0; 4], max_rss: 0, rest: [0; 13] };
    // SAFETY: `usage` is a writable `struct rusage`; RUSAGE_SELF is 0.
    let failed = unsafe { getrusage(0, &mut usage) } != 0;
    assert!(!failed, "getrusage");
    let unit = if cfg!(target_os = "macos") { 1 } else { 1024 };
    (usage.max_rss as u64 * unit) as f64 / (1024.0 * 1024.0)
}

type Node = (EconomicClaims, AggregateProof);

/// One proof made and verified, its cycles, padded trace, proving and verifying times and the process's peak so far.
fn timed(what: &str, work: impl FnOnce() -> Result<(EconomicClaims, AggregateProof, isa::Stats), aggregation::AggregateError>) -> Node {
    let t = Instant::now();
    let (claims, proof, stats) = work().unwrap_or_else(|e| panic!("{what}: {e:?}"));
    let prove_ms = t.elapsed().as_secs_f64() * 1e3;
    let t = Instant::now();
    assert!(proof.verify_economic(&claims), "{what} verifies");
    let verify_ms = t.elapsed().as_secs_f64() * 1e3;
    println!(
        "{what}: cycles={} (under 2^{}) prove_ms={prove_ms:.0} verify_ms={verify_ms:.1} proof={} B peak={:.0} MB",
        stats.cycles,
        (stats.cycles as f64).log2().ceil() as u32,
        proof.to_bytes().len(),
        peak_mb()
    );
    (claims, proof)
}

fn threads(arg: Option<&String>) {
    if let Some(t) = arg {
        StableProver::set_num_threads(t.parse().expect("threads"));
    }
    StableProver::init();
    let t = Instant::now();
    let code = aggregation::guest_of(aggregation::GuestVersion::V2).prog.len();
    println!("setup: program of {code} instructions compiled in {:.0} ms", t.elapsed().as_secs_f64() * 1e3);
}

fn bundle(layout: &str, only: Option<usize>) {
    let f = vault_step::econ::vector_fields(CREDIT).expect("the credit vector");
    let a = vault_step::econ_program::credit_vector_payer(&f).expect("A's debit");
    let payer = vault_step::econ::debit_step_unsigned(&a).expect("A's debit");
    let c = vault_step::econ_program::credit_vector_inputs(&f, &payer).expect("B's credit");
    let bytes = vault_step::econ_program::credit_vector_object(&f, "DSM/peer-transfer-acceptance/v1", &c.acceptance_addr)
        .expect("the bundle")
        .to_vec();
    let signers = c.keys.fact.signers();
    let n = bytes.len() as u64;
    let cuts: Vec<u64> = match layout {
        "whole" => vec![],
        "halves" => vec![n / 2],
        "fifths" => (1..5).map(|i| i * n / 5).collect(),
        // After each signature, certificate and the operation (not between the request's signature and its
        // operation, where no segment may end).
        "signatures" => {
            use vault_step::bundle_stream::{trace_until, Op, RunKind};
            let (trace, _, _) = trace_until(&bytes, &signers, &|_| None);
            trace
                .iter()
                .filter_map(|(st, op)| match op {
                    Op::Run { take, end: true } if !matches!(st.kind, RunKind::Plain | RunKind::RequestSig) => Some(st.p + take),
                    _ => None,
                })
                .filter(|&c| c + 4096 < n)
                .collect()
        }
        other => panic!("layout {other}: whole, halves, fifths or signatures"),
    };
    let plan = vault_step::bundle_seg_program::Plan::new(&bytes, &signers, &cuts).expect("the reference accepts");
    let segs = plan.segments.len();
    let work = |kids: &[Node], w: EconomicWork<'_>| aggregate_economic_work::<StableProver>(kids, 1, w);
    let segment = |k: usize| {
        let s = EconomicSegment { bundle: &bytes, plan: &plan, index: k };
        let g = &plan.segments[k];
        timed(&format!("segment {k} of {segs} [{}, {})", g.from.p, g.x1), || work(&[], EconomicWork::Segment(&s)))
    };
    if let Some(k) = only {
        segment(k);
        return;
    }
    let t = Instant::now();
    let mut run = segment(0);
    for k in 1..segs {
        let next = segment(k);
        run = timed(&format!("join 0..{k}"), || work(&[run, next], EconomicWork::Join(&EconomicJoin { first: 0, second: 1 })));
    }
    let none = EconomicFacts { kids: vec![], authority: None, successor: None, credit_successor: None, faucet_successor: None, release: None, source: None, acceptance: Some(0), successor_run: None, given: None };
    let fact = timed("the acceptance fact", || work(std::slice::from_ref(&run), EconomicWork::Facts(&none)));
    assert_eq!(fact.0.economic.expect("a list").network, vault_step::facts::list(&[plan.fact.digest()]));
    println!("bundle ({layout}, {segs} segments) in {:.2} s, peak {:.0} MB", t.elapsed().as_secs_f64(), peak_mb());
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let usage = "measure_credit bundle <whole|halves|fifths|signatures> [segment|all] [threads]";
    match args.first().map(String::as_str) {
        Some("bundle") => {
            let layout = args.get(1).expect(usage);
            let only = args.get(2).filter(|s| s.as_str() != "all").map(|s| s.parse().expect("a segment"));
            threads(args.get(3));
            bundle(layout, only);
        }
        _ => panic!("{usage}"),
    }
}
