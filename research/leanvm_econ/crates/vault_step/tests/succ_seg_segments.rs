//! The successor segment program's decode (`guests/succ_seg.py`, ss_segment), run by the interpreter on Core's own
//! vectors: every successor evidence of every kept vector, and `shape_successor_mutations.bin`, which
//! `dsm/tests/economic_successor_mutations.rs` writes with Core's verdict beside each variant's bytes.
//!
//! - Every evidence the reference (`successor_stream`) reads and states a fact of is run as one segment, in
//!   segments cut after every step, and with cuts inside each run (around the block and chunk boundaries of every
//!   stream that takes the run): each segment starts from the digest of the reference's own state at the cut and
//!   ends at the next one's, and the last states the reference's fact. A transfer to another device (a debit's
//!   evidence) is read so as a credit's own (its fact `credit_successor`): no read but a payment's one proof states a
//!   debit's fact (`ss_end`, ns 1). The payment's read (`ss_segment_of(1)`, one segment, its carried policy hashed and
//!   not parsed, the device's signature hinted) states the debit's fact of each that one segment holds.
//! - Every evidence Core refused fails, whole and cut; in the payment's read, every one but those whose only fault is
//!   Core's own check there (the carried policy's).
//! - A state from another evidence, a changed state cell, a changed digest, a segment marked last that does not
//!   end the evidence and a segment not marked last that reaches the device's signature are refused.
use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use lean_vm_core::cpu::{execute, prove, verify};
use primitives::field::F128;
use vault_step::econ::{self, vector_fields};
use vault_step::econ_final_program::{
    credit_successor_fact_of, faucet_successor_fact_of, native_policy_commit, successor_fact_of,
};
use vault_step::program::gp;
use vault_step::reference::D32;
use vault_step::spx::PK_BYTES;
use vault_step::successor_seg_program::{
    BUDGET, Budget, compressed, hashed, planned_cuts,
    Image, Plan, Segment, Signer, Step, Streams, arm, program_with, segment_hints, start_digest, statement,
};
use vault_step::successor_stream::{self as stream, Operation, Run, SLOTS, State, cuts, read};

macro_rules! vector {
    ($name:literal) => {
        (
            $name,
            include_bytes!(concat!(
                "../../../../../dsm_client/deterministic_state_machine/dsm/tests/vectors/",
                $name
            )) as &[u8],
        )
    };
}

/// Every kept vector that holds successor evidence.
const VECTORS: &[(&str, &[u8])] = &[
    vector!("economic_debit_step.bin"),
    vector!("economic_debit_online_checked.bin"),
    vector!("economic_credit.bin"),
    vector!("economic_credit_repeated.bin"),
    vector!("shape_0_plain_debit.bin"),
    vector!("shape_1_9_token.bin"),
    vector!("shape_2_operation_signature.bin"),
    vector!("shape_3_entropy.bin"),
    vector!("shape_4_encapsulated.bin"),
    vector!("shape_5_credit_online_checked.bin"),
    vector!("shape_8_release.bin"),
    vector!("shape_credit_other_operation.bin"),
    vector!("shape_credit_same_operation.bin"),
];

const MUTATIONS: &[u8] = vector!("shape_successor_mutations.bin").1;

const SUCCESSOR_NS: &[u8] = b"DSM/economic-dsm-successor-evidence/v1";

const MAIN: &str = r#"
def main():
    w = HeapBuf(8)
    o = HeapBuf(8)
    hint_witness(w[0:8], "t_io")
    ss_statement(o)
    for i in unroll(0, 8):
        assert o[GEN ** i] == w[GEN ** i]
    return
"#;

fn program() -> &'static isa::Program {
    static P: OnceLock<isa::Program> = OnceLock::new();
    P.get_or_init(|| program_with(MAIN, SLOTS))
}

/// The same program asserting everything of its statement but what it ends at (cells 4 and 5): what runs evidence
/// a test has no fact for, so that a refusal is the program's own and not a fact's mismatch.
fn program_any_end() -> &'static isa::Program {
    static P: OnceLock<isa::Program> = OnceLock::new();
    P.get_or_init(|| {
        let main = MAIN.replace(
            "    for i in unroll(0, 8):\n        assert o[GEN ** i] == w[GEN ** i]\n",
            concat!(
                "    for i in unroll(0, 4):\n        assert o[GEN ** i] == w[GEN ** i]\n",
                "    assert o[GEN ** 6] == w[GEN ** 6]\n    assert o[GEN ** 7] == w[GEN ** 7]\n",
            ),
        );
        assert_ne!(main, MAIN);
        program_with(&main, SLOTS)
    })
}

/// The payment's read (`guests/succ_seg.py`, `ss_segment_of(1)`, as `ec_payment` calls it): its statement asserted
/// as the segment program's is.
fn program_payment() -> &'static isa::Program {
    static P: OnceLock<isa::Program> = OnceLock::new();
    P.get_or_init(|| {
        let main = MAIN.replace("    ss_statement(o)\n", PAYMENT_STATEMENT);
        assert_ne!(main, MAIN);
        program_with(&main, SLOTS)
    })
}

/// [`program_payment`] asserting everything of its statement but what it ends at, as [`program_any_end`].
fn program_payment_any_end() -> &'static isa::Program {
    static P: OnceLock<isa::Program> = OnceLock::new();
    P.get_or_init(|| {
        let main = MAIN.replace("    ss_statement(o)\n", PAYMENT_STATEMENT).replace(
            "    for i in unroll(0, 8):\n        assert o[GEN ** i] == w[GEN ** i]\n",
            concat!(
                "    for i in unroll(0, 4):\n        assert o[GEN ** i] == w[GEN ** i]\n",
                "    assert o[GEN ** 6] == w[GEN ** 6]\n    assert o[GEN ** 7] == w[GEN ** 7]\n",
            ),
        );
        program_with(&main, SLOTS)
    })
}

/// `ss_statement`'s cells, of the payment's read.
const PAYMENT_STATEMENT: &str = "    fi, la, i0, i1, o0, o1 = ss_segment_of(1)\n    o[1] = 7\n    o[GEN] = 0\n    o[GEN ** 2] = i0\n    \
    o[GEN ** 3] = i1\n    o[GEN ** 4] = o0\n    o[GEN ** 5] = o1\n    o[GEN ** 6] = fi\n    o[GEN ** 7] = la\n";

/// The payment's read of `e` as `aggregation`'s node hints it: the one segment of `Plan::transition`, the signature
/// check's streams left out, the device's signature hinted as its cells (`ss_sig`). `None` when the node refuses the
/// evidence before proving: it is shorter than a signature. Every length the store holds is one segment: the runs no
/// step reads enter the digests as their chunks' chaining values (`ss_skip`).
fn payment_entries(e: &[u8], signer: &Signer) -> Option<Entries> {
    let plan = Plan::transition(e);
    if e.len() < stream::SIG_BYTES as usize {
        return None;
    }
    let mut w = Streams::default();
    plan.hints(e, 0, signer, &mut w);
    let mut entries: Entries = w.into_entries().into_iter().filter(|(name, _)| !name.starts_with("sx_")).collect();
    let sig = &e[e.len().saturating_sub(stream::SIG_BYTES as usize)..];
    entries.insert("ss_sig".to_string(), vec![sig.chunks(16).map(vault_step::program::cell).collect()]);
    Some(entries)
}

/// The payment's read of a debit's evidence `a`, the debit's fact asserted: its cost, or `None` when one segment
/// does not hold it.
fn run_payment(a: &Accepted) -> Option<Result<Cost, String>> {
    let paid = a.paid.expect("a debit's evidence");
    let signer = Signer { key: &a.e.key, signed: &a.signed, credit: false };
    let w = payment_entries(a.e.bytes, &signer)?;
    Some(run_entries(program_payment(), w, statement(true, true, &start_digest(SLOTS), &paid)))
}

/// Which of the three facts an evidence's last segment states.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Form {
    Debit,
    Credit,
    Faucet,
}

/// Successor evidence with the register it is read for.
#[derive(Clone)]
struct Evidence {
    name: String,
    bytes: &'static [u8],
    genesis: D32,
    device: D32,
    key: [u8; PK_BYTES],
}

/// Evidence the reference reads and states a fact of: the digest its register signed, its form, the fact the
/// segment program states of it (of a debit's evidence, read as a credit's own, `credit_successor`), and of a debit's
/// evidence the fact the payment's read states (`facts::successor`).
struct Accepted {
    e: Evidence,
    signed: D32,
    form: Form,
    fact: D32,
    paid: Option<D32>,
}

fn d32(fields: &BTreeMap<&str, &[u8]>, name: &str) -> D32 {
    fields[name].try_into().expect("a 32-byte field")
}

fn key(fields: &BTreeMap<&str, &[u8]>, name: &str) -> [u8; PK_BYTES] {
    fields[name].try_into().expect("a 64-byte key")
}

/// Every successor evidence of every vector, with the register (or, in a credit vector, each of its two registers)
/// it is read for: `tests/successor_stream.rs`'s collection.
fn cases() -> Vec<Evidence> {
    let mut out = Vec::new();
    for &(file, bytes) in VECTORS {
        let fields: BTreeMap<&'static str, &'static [u8]> = vector_fields(bytes).expect("the vector's fields");
        if fields.contains_key("objects") {
            let registers: Vec<(&str, D32, D32, [u8; PK_BYTES])> = ["a", "b"]
                .into_iter()
                .map(|r| {
                    let (claim, _) =
                        econ::claim(fields[format!("{r}_claim_1").as_str()]).expect("the register's claim");
                    (r, claim.genesis, claim.device, claim.key)
                })
                .collect();
            let mut i = 0;
            while let Some(ns) = fields.get(format!("obj{i}_ns").as_str()) {
                if *ns == SUCCESSOR_NS {
                    for &(r, genesis, device, key) in &registers {
                        out.push(Evidence {
                            name: format!("{file} obj{i} for {r}"),
                            bytes: fields[format!("obj{i}_bytes").as_str()],
                            genesis,
                            device,
                            key,
                        });
                    }
                }
                i += 1;
            }
            assert!(i > 0);
            continue;
        }
        for (&name, &evidence) in &fields {
            let Some(variant) = name.strip_suffix("successor") else {
                continue;
            };
            let (genesis, device, ak) = if fields.contains_key("genesis") {
                ("genesis".to_string(), "device".to_string(), "ak".to_string())
            } else {
                (
                    format!("{variant}genesis"),
                    format!("{variant}device"),
                    format!("{variant}ak"),
                )
            };
            out.push(Evidence {
                name: format!("{file} {name}"),
                bytes: evidence,
                genesis: d32(&fields, &genesis),
                device: d32(&fields, &device),
                key: key(&fields, &ak),
            });
        }
    }
    out
}

/// The mutated evidences, each with Core's verdict (`accepted`, or `refused: ` and Core's words).
fn mutations() -> Vec<(Evidence, String)> {
    let fields: BTreeMap<&'static str, &'static [u8]> = vector_fields(MUTATIONS).expect("the vector's fields");
    let n = u64::from_be_bytes(fields["variants"].try_into().expect("a count"));
    let text = |name: String| String::from_utf8(fields[name.as_str()].to_vec()).expect("text");
    (0..n)
        .map(|i| {
            let e = Evidence {
                name: text(format!("v{i}_name")),
                bytes: fields[format!("v{i}_successor").as_str()],
                genesis: d32(&fields, "genesis"),
                device: d32(&fields, "device"),
                key: key(&fields, "ak"),
            };
            (e, text(format!("v{i}_verdict")))
        })
        .collect()
}

/// The reference's fact of the evidence for its register, when it reads the evidence and the register's key
/// verifies its signature: one of the three, and where today's fact functions state one, the same.
fn accepted(e: &Evidence) -> Option<Accepted> {
    let summary = read(e.bytes).ok()?;
    let facts = [
        (
            Form::Debit,
            stream::successor_fact(e.bytes, &e.genesis, &e.device, &e.key),
        ),
        (
            Form::Credit,
            stream::credit_successor_fact(e.bytes, &e.genesis, &e.device, &e.key),
        ),
        (
            Form::Faucet,
            stream::faucet_successor_fact(e.bytes, &e.genesis, &e.device, &e.key),
        ),
    ];
    let today = [
        successor_fact_of(e.bytes, &e.genesis, &e.device, &e.key),
        credit_successor_fact_of(e.bytes, &e.genesis, &e.device, &e.key),
        faucet_successor_fact_of(e.bytes, &e.genesis, &e.device, &e.key),
    ];
    for ((_, new), old) in facts.iter().zip(today) {
        if let Some(old) = old {
            assert_eq!(*new, Some(old), "{}: today's fact", e.name);
        }
    }
    let mut stated = facts.into_iter().filter_map(|(form, fact)| fact.map(|f| (form, f)));
    let (form, fact) = stated.next()?;
    assert!(stated.next().is_none(), "{}: one fact", e.name);
    let signed = stream::signed(&summary, &e.genesis, &e.device);
    let (fact, paid) = match (form, &summary.operation) {
        (Form::Debit, Operation::Transfer { to_device, amount, policy_commit, .. }) => (
            vault_step::facts::credit_successor(
                &summary.addr,
                &summary.c_dsm_plus,
                &summary.operation_digest,
                &summary.embedded_parent,
                &e.key,
                &signed,
                to_device,
                policy_commit,
                *amount,
            ),
            Some(fact),
        ),
        (Form::Debit, _) => panic!("{}: a debit's evidence that is not a transfer", e.name),
        _ => (fact, None),
    };
    Some(Accepted {
        e: e.clone(),
        signed,
        form,
        fact,
        paid,
    })
}

/// Whether the evidence carries a transfer of a token other than the native one (the program parses its carried
/// policy as it parses the native one's).
fn of_another_token(e: &[u8]) -> bool {
    match read(e).map(|s| s.operation) {
        Ok(Operation::Transfer { policy_commit, .. }) => policy_commit != native_policy_commit(),
        _ => false,
    }
}

/// Every evidence the reference states a fact of, each once: the vectors' and the mutations Core accepted (the
/// program states the fact of each); and of those, the ones of a token other than the native one.
fn all_accepted() -> (Vec<Accepted>, Vec<Accepted>) {
    let mut seen = BTreeSet::new();
    let mut native = Vec::new();
    let mut other = Vec::new();
    let muts = mutations();
    for e in cases()
        .iter()
        .chain(muts.iter().filter(|(_, v)| v == "accepted").map(|(e, _)| e))
    {
        if seen.contains(e.bytes) {
            continue;
        }
        if let Some(a) = accepted(e) {
            seen.insert(e.bytes);
            if of_another_token(e.bytes) {
                other.push(accepted(e).expect("read once already"));
            }
            native.push(a);
        }
    }
    (native, other)
}

/// What a run cost.
#[derive(Clone, Copy, Debug)]
struct Cost {
    cycles: usize,
    rows: [usize; 7],
    memory: usize,
}

type Entries = BTreeMap<String, Vec<Vec<F128>>>;

/// One segment run with the hint streams `w`, asserting the statement cells `io`: its cost, or the program's
/// refusal.
fn run_entries(program: &isa::Program, mut w: Entries, io: [F128; 8]) -> Result<Cost, String> {
    w.insert("t_io".to_string(), vec![io.to_vec()]);
    let witness: Vec<(String, Vec<Vec<F128>>)> = w.into_iter().collect();
    let run = execute(program, &witness, [F128::new(0, 0); 2]).map_err(|e| format!("{e:?}"))?;
    if !run.unconstrained_reads.is_empty() {
        return Err(format!(
            "{} cells read before anything wrote them",
            run.unconstrained_reads.len()
        ));
    }
    Ok(Cost {
        cycles: run.cycles,
        rows: run.rows(),
        memory: run.mem.len(),
    })
}

/// The hints of segment `k` of a plan.
fn entries(e: &[u8], plan: &Plan, k: usize, signer: &Signer) -> Entries {
    let mut w = Streams::default();
    segment_hints(
        e,
        &plan.segments[k],
        k == 0,
        k + 1 == plan.segments.len(),
        signer,
        &mut w,
    );
    w.into_entries()
}

/// Segment `k` of a plan run, asserting it starts from `from` and ends at `to` (a state's digest, or the fact).
fn run_segment(e: &[u8], plan: &Plan, k: usize, signer: &Signer, from: &D32, to: &D32) -> Result<Cost, String> {
    let (first, last) = (k == 0, k + 1 == plan.segments.len());
    run_entries(program(), entries(e, plan, k, signer), statement(first, last, from, to))
}

/// The reference's state of evidence it reads, at the cut `at` (a place its read stops at).
fn reference_at(e: &[u8], at: u64) -> State {
    let mut s = State::start();
    s.run_to(e, Some(at)).expect("the reference reads to the cut");
    assert_eq!(s.p, at);
    s
}

/// [`run_plan`] of evidence the program is to take: the costs, or a failed test naming the evidence.
fn ran(a: &Accepted, plan: &Plan, what: &str) -> Vec<Cost> {
    match run_plan(a, plan) {
        Ok(costs) => costs,
        Err(why) => panic!("{} {what}: {why}", a.e.name),
    }
}

/// The whole plan run, each segment from the digest of the reference's state at its cut to the next one's, the last
/// to the fact: the segments' costs.
fn run_plan(a: &Accepted, plan: &Plan) -> Result<Vec<Cost>, String> {
    let signer = signer_of(a);
    let n = plan.segments.len();
    let mut costs = Vec::new();
    for k in 0..n {
        let seg = &plan.segments[k];
        // The plan's states are the reference's at every cut, so the digests asserted are the reference's.
        let from = Image::of(&reference_at(a.e.bytes, seg.from.p));
        assert_eq!(seg.from, from, "{}: the state at {}", a.e.name, seg.from.p);
        let to = if k + 1 == n {
            a.fact
        } else {
            Image::of(&reference_at(a.e.bytes, seg.to.p)).digest()
        };
        let din = if k == 0 { start_digest(SLOTS) } else { from.digest() };
        costs.push(
            run_segment(a.e.bytes, plan, k, &signer, &din, &to)
                .map_err(|e| format!("segment {k} [{}, {}): {}", seg.from.p, seg.to.p, &e[..e.len().min(400)]))?,
        );
    }
    Ok(costs)
}

fn plain() -> Accepted {
    let (e, verdict) = mutations()
        .into_iter()
        .find(|(e, _)| e.name == "plain")
        .expect("the ordinary transfer");
    assert_eq!(verdict, "accepted");
    accepted(&e).expect("the reference's fact")
}

/// The program's constant for the start state is the digest of the reference's start state.
#[test]
fn the_start_digest_is_the_start_states() {
    assert_eq!(start_digest(SLOTS), Image::start().digest());
    assert_eq!(Image::start(), Image::of(&State::start()));
}

/// The ordinary transfer as one segment, read as a credit's own: no state is hashed, and the fact is the
/// reference's. In the payment's read it states the debit's fact, the reference's and today's.
#[test]
fn the_ordinary_transfer_as_one_segment() {
    let a = plain();
    assert_eq!(a.form, Form::Debit);
    assert_eq!(
        a.paid,
        successor_fact_of(a.e.bytes, &a.e.genesis, &a.e.device, &a.e.key)
    );
    let plan = Plan::new(a.e.bytes, &[]);
    assert_eq!(plan.segments.len(), 1);
    let costs = run_plan(&a, &plan).expect("the ordinary transfer runs");
    println!(
        "ordinary transfer, one segment: {} bytes, {} steps, cycles={} rows={:?} memory={}",
        a.e.bytes.len(),
        plan.segments[0].steps.len(),
        costs[0].cycles,
        costs[0].rows,
        costs[0].memory
    );
    let paid = run_payment(&a).expect("one segment holds it").expect("the payment's read");
    println!("ordinary transfer, the payment's read: cycles={} rows={:?} memory={}", paid.cycles, paid.rows, paid.memory);
}

/// The signer of the segment program's read: a transfer's (a credit's own, or a debit's read as a credit's own)
/// states the credit's fact.
fn signer_of(a: &Accepted) -> Signer<'_> {
    Signer {
        key: &a.e.key,
        signed: &a.signed,
        credit: a.form != Form::Faucet,
    }
}

/// The steps' ends and the runs of evidence the reference reads.
fn reference_cuts(e: &[u8]) -> stream::Cuts {
    cuts(e).expect("the reference reads the evidence")
}

/// Every accepted evidence of the native token, whole and cut after every step: the last segment's fact is the
/// reference's (and today's, where today's functions state one), and each segment starts from and ends at the
/// digest of the reference's own state at its cut.
#[test]
fn every_accepted_evidence_whole_and_cut_after_every_step() {
    let (native, _) = all_accepted();
    let (mut forms, mut segments) = ([0usize; 3], 0usize);
    for a in &native {
        forms[a.form as usize] += 1;
        let whole = Plan::new(a.e.bytes, &[]);
        assert_eq!(whole.segments.len(), 1);
        let cost = ran(a, &whole, "whole");
        let steps = reference_cuts(a.e.bytes).steps;
        let cut = Plan::new(a.e.bytes, &steps);
        // A cut after every step: the reference's steps that take no byte (a transfer's end without an authority
        // policy) share a cut with the step before, so there is one segment more than there are cuts.
        assert_eq!(cut.segments.len(), steps.len() + 1, "{}", a.e.name);
        let costs = ran(a, &cut, "cut after every step");
        segments += costs.len();
        println!(
            "{:60} {:7} bytes {:?}: whole {} cycles, {} BLAKE3 rows; {} segments {} cycles",
            a.e.name,
            a.e.bytes.len(),
            a.form,
            cost[0].cycles,
            cost[0].rows[6],
            costs.len(),
            costs.iter().map(|c| c.cycles).sum::<usize>()
        );
    }
    println!(
        "{} evidences ({} debits' read as a credit's own, {} credits, {} faucet claims), {segments} segments cut after every step",
        native.len(),
        forms[0],
        forms[1],
        forms[2]
    );
    // Three faucet claims since shape 8 keeps only its claim of generation two: its variants of another directory
    // entry, which exercised authority evidence and the release's own segments, are no longer kept.
    assert!(forms[0] >= 25 && forms[1] >= 8 && forms[2] >= 3, "{forms:?}");
}

/// Where a cut is tried inside a run `[first, end)`: beside its ends, in its middle, and at and beside the first two
/// block boundaries and the first two chunk boundaries of every stream that takes the run (a stream's boundaries
/// depend on the bytes it took before the run, so they differ from stream to stream).
fn run_cuts(at_start: &State, kind: Run, first: u64, end: u64) -> Vec<u64> {
    let mut streams = vec![&at_start.addr, &at_start.tip];
    if kind.in_policy() {
        streams.extend([&at_start.od, &at_start.policy]);
    } else if matches!(kind, Run::OpSig | Run::TokenId | Run::Message) {
        streams.push(&at_start.od);
    }
    let mut at = vec![first + 1, first + 2, (first + end) / 2, end - 2, end - 1];
    for s in streams {
        let in_block = s.buffered() as u64;
        let in_chunk = 64 * u64::from(s.blocks) + in_block;
        for boundary in [64 - in_block, 128 - in_block, 1024 - in_chunk, 2048 - in_chunk] {
            at.extend([first + boundary - 1, first + boundary, first + boundary + 1]);
        }
    }
    at.retain(|&c| first < c && c < end);
    // A signer key is cut only between its 16-byte chunks (`ss_key`); a cut elsewhere is refused (below).
    if kind == Run::Key {
        at.retain(|&c| (c - first) % 16 == 0);
    }
    at.sort_unstable();
    at.dedup();
    at
}

/// Cuts inside every run of every accepted evidence: the segment that ends inside the run and the segment that
/// starts there each start from and end at the digests of the reference's states, so a run taken in two pieces
/// leaves every stream as the run taken whole does.
#[test]
fn every_run_cut_inside() {
    let (native, _) = all_accepted();
    let (mut runs, mut tried) = ([0usize; 13], 0usize);
    for a in &native {
        let signer = signer_of(a);
        let e = a.e.bytes;
        for (kind, first, end) in reference_cuts(e).runs {
            runs[kind as usize] += 1;
            let at_start = reference_at(e, first);
            for c in run_cuts(&at_start, kind, first, end) {
                let plan = Plan::new(e, &[first, c, end]);
                let k = plan
                    .segments
                    .iter()
                    .position(|s| s.from.p == first)
                    .expect("a segment from the run's start");
                for k in [k, k + 1] {
                    let seg = &plan.segments[k];
                    assert_eq!(
                        (seg.from.p, seg.to.p),
                        if seg.from.p == first { (first, c) } else { (c, end) }
                    );
                    let from = Image::of(&reference_at(e, seg.from.p));
                    assert_eq!(seg.from, from, "{}: the state at {}", a.e.name, seg.from.p);
                    let to = Image::of(&reference_at(e, seg.to.p)).digest();
                    let din = if k == 0 { start_digest(SLOTS) } else { from.digest() };
                    if let Err(why) = run_segment(e, &plan, k, &signer, &din, &to) {
                        panic!(
                            "{}: {kind:?} run [{first}, {end}) cut at {c}, segment {k}: {}",
                            a.e.name,
                            &why[..why.len().min(400)]
                        );
                    }
                }
                tried += 1;
            }
        }
    }
    let names = [
        "none", "policy", "operation signature", "entropy", "encapsulated", "token id", "message", "signer key",
        "ticker", "alias", "description", "icon", "allowlist id",
    ];
    let counts: Vec<String> = names.iter().zip(runs).filter(|(_, n)| *n != 0).map(|(k, n)| format!("{n} {k}")).collect();
    println!("{tried} cuts inside runs: {}", counts.join(", "));
    let at_least = |k: Run| runs[k as usize] >= 3;
    assert!(
        [Run::OpSig, Run::Entropy, Run::Encapsulated, Run::Ticker, Run::Alias].into_iter().all(at_least) && tried > 1_000,
        "{runs:?} {tried}"
    );
}

/// A last segment that starts inside a run, and a chain of three with both cuts inside runs: the fact is the
/// reference's.
#[test]
fn a_last_segment_from_inside_a_run() {
    let (native, _) = all_accepted();
    let mut tried = 0;
    for a in &native {
        let e = a.e.bytes;
        // Signer keys are cut only between their 16-byte chunks: the runs any cut may fall in.
        let runs: Vec<_> = reference_cuts(e).runs.into_iter().filter(|(kind, ..)| *kind != Run::Key).collect();
        let Some(&(_, first, end)) = runs.iter().max_by_key(|(_, first, end)| end - first) else {
            continue;
        };
        if end - first < 2 {
            continue;
        }
        let plan = Plan::new(e, &[(first + end) / 2]);
        assert_eq!(plan.segments.len(), 2);
        ran(a, &plan, "cut inside its longest run");
        // Two cuts, each inside a run (the first run's and the last's, the same run when there is one).
        let (_, f0, e0) = runs[0];
        let (_, f1, e1) = runs[runs.len() - 1];
        if e0 - f0 >= 3 && e1 - f1 >= 3 {
            let plan = Plan::new(e, &[f0 + 1, e1 - 1]);
            assert_eq!(plan.segments.len(), 3);
            ran(a, &plan, "cut inside its first run and its last");
        }
        tried += 1;
    }
    println!("{tried} evidences with a last segment from inside a run");
    assert!(tried >= 36);
}

/// The evidences the tests run are all there are: every successor evidence of every vector is one the program
/// states the reference's fact of (the created token's transfer among them), or the token creation, whose creation
/// fact the program states (`token_create_segments`, and through the node `core_shapes` SHAPE 9).
#[test]
fn every_vector_evidence_is_accounted_for() {
    let (native, other) = all_accepted();
    let ran: BTreeSet<&[u8]> = native.iter().map(|a| a.e.bytes).collect();
    let cases = cases();
    let mut unread = Vec::new();
    for c in &cases {
        if !ran.contains(c.bytes) {
            let created = matches!(read(c.bytes).map(|s| s.operation), Ok(Operation::CreateToken { .. }));
            assert!(created, "{}: read, and no register's fact", c.name);
            unread.push(c.name.clone());
        }
    }
    let distinct: BTreeSet<&[u8]> = cases.iter().map(|c| c.bytes).collect();
    println!(
        "{} evidences in the vectors, {} distinct; {} read, {} of them of another token; creations: {unread:?}",
        cases.len(),
        distinct.len(),
        native.len(),
        other.len()
    );
    assert_eq!(unread, ["shape_1_9_token.bin create_successor"]);
    assert_eq!(
        other.iter().map(|a| a.e.name.as_str()).collect::<Vec<_>>(),
        ["shape_1_9_token.bin send_successor"]
    );
}

// ── evidence Core refuses ───────────────────────────────────────────────────────────────────────────────────────

fn arm_name(a: u64) -> &'static str {
    match a {
        0..=6 => [
            "field 1", "field 2", "field 3", "field 4", "field 5", "field 6", "field 7",
        ][a as usize],
        arm::TRANSFER => "the operation's tag (transfer)",
        arm::FAUCET_CLAIM => "the operation's tag (faucet claim)",
        arm::BURN => "the operation's tag (burn)",
        arm::TOKEN_ID_LEN => "the token id's length",
        arm::MESSAGE_LEN => "the message's length",
        arm::TEXT => "a text's piece",
        arm::KEY => "a signer key's piece",
        arm::POLICY_HEAD => "the policy's head",
        arm::POLICY_RULE => "the policy's rule",
        arm::POLICY_KEY => "a signer key's length",
        arm::POLICY_TICKER => "the ticker's length",
        arm::POLICY_ALIAS => "the alias's length",
        arm::POLICY_DECIMALS => "decimals, supply, the description's length",
        arm::POLICY_ICON => "the icon's length",
        arm::POLICY_ALLOW => "the allowlist",
        arm::TO_DEVICE => "to_device",
        arm::TO_GENESIS => "to_genesis",
        arm::POLICY_COMMIT => "policy_commit",
        arm::TERMS => "terms",
        arm::RESERVE => "reserve_id",
        arm::POLICY_LEN => "the policy's length",
        arm::SIG_LEN => "the operation signature's length",
        arm::NO_TAIL => "the operation's end",
        arm::TAIL => "the authority policy",
        arm::AMOUNT => "amount",
        arm::GENERATION => "generation",
        arm::RUN => "a run's piece",
        _ => "no arm",
    }
}

/// The program's steps of any evidence, taken without a check: where each ends, and the runs.
fn program_cuts(e: &[u8]) -> (Vec<u64>, Vec<(u64, u64)>) {
    let mut s = Image::start();
    let (mut steps, mut runs) = (Vec::new(), Vec::new());
    loop {
        let from = s.p;
        let Some(step) = s.step(e, None) else {
            return (steps, runs);
        };
        if arm::is_piece(step.arm) {
            runs.push((from, s.p));
        }
        if steps.last() != Some(&s.p) {
            steps.push(s.p);
        }
    }
}

/// How the program takes evidence there is no fact for.
#[derive(Debug)]
enum Outcome {
    /// A segment refused: which, of how many, what its steps were, and the interpreter's words.
    Refused {
        segment: usize,
        of: usize,
        at: String,
        why: String,
    },
    /// Every segment ran, and the last stated a fact of the bytes up to `end`.
    Stated { end: u64 },
}

/// The evidence run in the plan's segments, each from the digest of the plan's own state (so a refusal is of the
/// segment's bytes, not of a state the test made up), the last free to state any fact. The register's signing digest
/// is of the commitment and the operation digest the bytes carry, as the mutations' signatures are made.
fn outcome(e: &Evidence, plan: &Plan) -> Outcome {
    let n = plan.segments.len();
    let end = &plan.segments[n - 1].to;
    let signed = econ::substrate_sign_digest(&e.genesis, &e.device, &end.c_dsm_plus, &end.operation_digest);
    // A transfer read as a credit's own: no read but a payment's states a debit's fact.
    let signer = Signer {
        key: &e.key,
        signed: &signed,
        credit: true,
    };
    for k in 0..n {
        let seg = &plan.segments[k];
        let (first, last) = (k == 0, k + 1 == n);
        let din = if first { start_digest(SLOTS) } else { seg.from.digest() };
        let dout = if last {
            [0u8; 32]
        } else {
            plan.segments[k + 1].from.digest()
        };
        let program = if last { program_any_end() } else { program() };
        if let Err(why) = run_entries(
            program,
            entries(e.bytes, plan, k, &signer),
            statement(first, last, &din, &dout),
        ) {
            let mut at: Vec<&str> = seg.steps.iter().map(|s| arm_name(s.arm)).collect();
            if last {
                at.push("the device's signature");
            }
            return Outcome::Refused {
                segment: k,
                of: n,
                at: at.join(", "),
                why: why.chars().take(90).collect(),
            };
        }
    }
    Outcome::Stated {
        end: end.p + 4 + stream::SIG_BYTES,
    }
}

/// Every evidence Core refused, at three segmentations: as one segment, cut after every step of the program's, and
/// cut inside every run. Each fails in the program. (The token creation, here until the read had a CreateToken arm,
/// is now read and its creation fact stated: `token_create_segments`.) The
/// exception is evidence whose only fault is bytes after the device's signature: the program reads the evidence to
/// the signature's end and no further, so it states the fact of the evidence without those bytes, whose address is
/// not the refused evidence's (the address is the digest of exactly the bytes read).
#[test]
fn every_evidence_core_refuses_fails() {
    let controls: Vec<(Evidence, String)> = mutations()
        .into_iter()
        .filter(|(_, verdict)| verdict != "accepted")
        .collect();
    assert!(controls.iter().all(|(_, v)| v.starts_with("refused: ")));
    assert_eq!(controls.len(), 31);
    let mut past_the_signature = Vec::new();
    for (e, verdict) in &controls {
        let reference = match read(e.bytes) {
            Ok(_) => "reads it".to_string(),
            Err(r) => format!("refuses: {}", r.0),
        };
        let (steps, runs) = program_cuts(e.bytes);
        let inside: Vec<u64> = runs
            .iter()
            .filter(|(a, b)| b - a >= 2)
            .map(|(a, b)| (a + b) / 2)
            .collect();
        let plans = [
            Plan::new(e.bytes, &[]),
            Plan::new(e.bytes, &steps),
            Plan::new(e.bytes, &inside),
        ];
        let outcomes: Vec<Outcome> = plans.iter().map(|plan| outcome(e, plan)).collect();
        println!("{:34} Core: {verdict}\n{:34} reference {reference}", e.name, "");
        for (what, o) in ["whole", "cut after every step", "cut inside every run"]
            .iter()
            .zip(&outcomes)
        {
            match o {
                Outcome::Refused { segment, of, at, why } => {
                    println!("{:34} {what}: refused in segment {segment} of {of} ({at}): {why}", "")
                }
                Outcome::Stated { end } => println!("{:34} {what}: states a fact of the first {end} bytes", ""),
            }
        }
        let stated: Vec<u64> = outcomes
            .iter()
            .filter_map(|o| match o {
                Outcome::Stated { end } => Some(*end),
                Outcome::Refused { .. } => None,
            })
            .collect();
        if stated.is_empty() {
            continue;
        }
        // Not refused: then at every segmentation alike, and only because the program read less than the evidence.
        assert_eq!(stated.len(), outcomes.len(), "{}", e.name);
        let end = stated[0] as usize;
        assert!(
            stated.iter().all(|&s| s as usize == end) && end < e.bytes.len(),
            "{}",
            e.name
        );
        // What it read is evidence the reference accepts, another evidence at another address, and the fact it
        // states is that evidence's.
        let read_part = Evidence {
            bytes: &e.bytes[..end],
            ..e.clone()
        };
        let a = accepted(&read_part).expect("the bytes read are evidence the reference states a fact of");
        let (whole, part) = (stream_addr(e.bytes), stream_addr(&e.bytes[..end]));
        assert_ne!(whole, part);
        run_plan(&a, &Plan::new(a.e.bytes, &[])).expect("the fact of the bytes read");
        past_the_signature.push(e.name.clone());
    }
    println!("bytes after the device's signature, which the program does not read: {past_the_signature:?}");
    assert_eq!(past_the_signature, ["trailing_byte", "unknown_field_after"]);
}

/// `successor_evidence_addr`.
fn stream_addr(e: &[u8]) -> D32 {
    vault_step::reference::h(econ::TAG_SUCCESSOR_EVIDENCE, &[e])
}

/// The three policy controls fail inside the carried policy's parse: the one whose bytes do not hash to the
/// operation's commit and the one that is not transferable at the policy's end (the hash and the flag are checked
/// there, `ss_polfin`), the one that does not parse at the step that reads what does not parse.
#[test]
fn the_policy_controls_fail_at_the_policy() {
    let policy_arm = |a: u64| (arm::POLICY_HEAD..=arm::POLICY_ALLOW).contains(&a) || arm::is_piece(a);
    for (name, hashes_to_commit) in [
        ("policy_not_its_commit", false),
        ("policy_does_not_parse", true),
        ("policy_not_transferable", true),
    ] {
        let (e, _) = mutations()
            .into_iter()
            .find(|(e, _)| e.name == name)
            .expect("the control");
        let (steps, _) = program_cuts(e.bytes);
        let plan = Plan::new(e.bytes, &steps);
        let Outcome::Refused { segment, .. } = outcome(&e, &plan) else {
            panic!("{name}: not refused");
        };
        // The carried policy: from the end of the step that reads its length to its end (the parse's).
        let start = plan
            .segments
            .iter()
            .find(|g| g.steps.iter().any(|t| t.arm == arm::POLICY_LEN))
            .expect("the policy's length")
            .to
            .p;
        let seg: &Segment = &plan.segments[segment];
        let end = seg.from.parse.end;
        assert!(seg.steps.iter().all(|t| policy_arm(t.arm)), "{name}: {:?}", seg.steps);
        assert!(start <= seg.from.p && seg.to.p <= end, "{name}: [{}, {}) in [{start}, {end})", seg.from.p, seg.to.p);
        if name != "policy_does_not_parse" {
            assert_eq!(seg.to.p, end, "{name}: refused at the policy's end");
        }
        let policy = &e.bytes[start as usize..end as usize];
        let commit = vault_step::reference::h(econ::TAG_POLICY, &[policy]);
        assert_eq!(commit == seg.to.policy_commit, hashes_to_commit, "{name}");
        assert_ne!(commit, native_policy_commit(), "{name}");
        if !hashes_to_commit {
            // The operation names the native token; the bytes carried are not its policy.
            assert_eq!(seg.to.policy_commit, native_policy_commit());
        }
    }
}

// ── what a segment is held to ───────────────────────────────────────────────────────────────────────────────────

/// The ordinary transfer in three segments: a cut after field 3 and one inside the operation's signature field.
fn three() -> (Accepted, Plan) {
    let a = plain();
    let cuts = reference_cuts(a.e.bytes);
    let (_, first, end) = *cuts
        .runs
        .iter()
        .find(|(kind, ..)| *kind == Run::OpSig)
        .expect("the signature field's run");
    let plan = Plan::new(a.e.bytes, &[102, (first + end) / 2]);
    assert_eq!(plan.segments.len(), 3);
    assert_eq!(plan.segments[1].from.p, 102);
    (a, plan)
}

/// What segment `k` of the plan honestly states.
fn honest(a: &Accepted, plan: &Plan, k: usize) -> [F128; 8] {
    let n = plan.segments.len();
    let from = if k == 0 {
        start_digest(SLOTS)
    } else {
        plan.segments[k].from.digest()
    };
    let to = if k + 1 == n {
        a.fact
    } else {
        plan.segments[k + 1].from.digest()
    };
    statement(k == 0, k + 1 == n, &from, &to)
}

#[test]
fn a_changed_statement_cell_is_refused() {
    let (a, plan) = three();
    let signer = signer_of(&a);
    for k in 0..3 {
        let io = honest(&a, &plan, k);
        run_entries(program(), entries(a.e.bytes, &plan, k, &signer), io).expect("the honest segment");
        for at in 0..8 {
            let mut lie = io;
            lie[at] = lie[at] + F128::new(1, 0);
            assert!(
                run_entries(program(), entries(a.e.bytes, &plan, k, &signer), lie).is_err(),
                "segment {k}: a lie at statement cell {at} taken"
            );
        }
    }
}

#[test]
fn a_changed_state_is_refused() {
    let (a, plan) = three();
    let signer = signer_of(&a);
    let one = F128::new(1, 0);
    let mut tried = 0;
    for k in [1, 2] {
        let io = honest(&a, &plan, k);
        let w = entries(a.e.bytes, &plan, k, &signer);
        // Any cell of the state or of one of its four streams, changed: the digest the segment starts from is no
        // longer the one the segment before ended at. (Cells 9 to 11 of the state's hint are the streams' places,
        // which the program fills itself and does not read from the hint.)
        for (stream, cells) in [
            ("ss_s0", vault_step::successor_seg_program::STATE_CELLS),
            ("ss_sa", 42),
            ("ss_s1", 42),
            ("ss_s2", 42),
            ("ss_s3", 42),
        ] {
            assert_eq!(w[stream][0].len(), cells);
            for c in 0..cells {
                if stream == "ss_s0" && (9..12).contains(&c) {
                    continue;
                }
                let mut lie = w.clone();
                let cell = &mut lie.get_mut(stream).expect("the stream")[0][c];
                *cell = *cell + one;
                assert!(
                    run_entries(program(), lie, io).is_err(),
                    "segment {k}: {stream} cell {c} changed and taken"
                );
                tried += 1;
            }
        }
        // The same with states that are well formed, each differing from the honest one in one value.
        let from = &plan.segments[k].from;
        let mut others: Vec<Image> = Vec::new();
        let mut with = |change: &dyn Fn(&mut Image)| {
            let mut s = from.clone();
            change(&mut s);
            assert!(&s != from, "a change that changes nothing");
            others.push(s);
        };
        with(&|s| s.p += 1);
        with(&|s| s.last += 1);
        with(&|s| s.op_end += 1);
        with(&|s| s.run += 1);
        with(&|s| s.at = (s.at + 1) % 24);
        with(&|s| s.kind = if s.kind == 39 { 31 } else { 39 });
        with(&|s| s.amount += 1);
        with(&|s| s.online_checked = !s.online_checked);
        with(&|s| s.generation += 1);
        with(&|s| s.embedded_parent[0] ^= 1);
        with(&|s| s.to_device[31] ^= 0x80);
        with(&|s| s.policy_commit[5] ^= 4);
        with(&|s| s.to_genesis[0] ^= 1);
        with(&|s| s.parse.flags ^= 1);
        with(&|s| s.parse.keys_left += 1);
        with(&|s| s.parse.end += 1);
        with(&|s| s.parse.chars += 1);
        with(&|s| s.parse.acc = s.parse.acc + F128::new(1, 0));
        with(&|s| s.parse.prints[15] = s.parse.prints[15] + F128::new(1, 0));
        with(&|s| s.policy.absorb(&[0]));
        with(&|s| s.tip.absorb(&[0]));
        with(&|s| s.addr.absorb(&[0]));
        for other in &others {
            let mut lie = w.clone();
            lie.insert("ss_s0".to_string(), vec![other.cells()]);
            for (name, cells) in ["ss_sa", "ss_s1", "ss_s2", "ss_s3"]
                .iter()
                .zip(other.streams())
            {
                lie.insert(name.to_string(), vec![cells]);
            }
            assert_ne!(other.digest(), from.digest());
            assert!(
                run_entries(program(), lie, io).is_err(),
                "segment {k}: another state taken"
            );
            tried += 1;
        }
    }
    println!("{tried} changed states refused");
}

/// A segment given the state of another evidence does not start from the digest this evidence's segment before it
/// ended at. (Core's vectors fill fields 1 to 3 alike, so the states of two evidences differ only later: the state
/// taken is the other's inside its operation's signature field, as this one's is.)
#[test]
fn a_state_from_another_evidence_is_refused() {
    let (a, plan) = three();
    let signer = signer_of(&a);
    let (native, _) = all_accepted();
    let mut tried = 0;
    for b in native
        .iter()
        .filter(|b| b.e.bytes != a.e.bytes && b.e.bytes.len() == a.e.bytes.len())
        .take(6)
    {
        let other = Plan::new(b.e.bytes, &[102, plan.segments[2].from.p]);
        let theirs = &other.segments[2].from;
        assert_eq!(
            (theirs.p, theirs.at, theirs.run),
            (
                plan.segments[2].from.p,
                plan.segments[2].from.at,
                plan.segments[2].from.run
            )
        );
        assert!(
            theirs.digest() != plan.segments[2].from.digest(),
            "{}: the same state",
            b.e.name
        );
        let mut w = entries(a.e.bytes, &plan, 2, &signer);
        w.insert("ss_s0".to_string(), vec![theirs.cells()]);
        for (name, cells) in ["ss_sa", "ss_s1", "ss_s2", "ss_s3"]
            .iter()
            .zip(theirs.streams())
        {
            w.insert(name.to_string(), vec![cells]);
        }
        assert!(
            run_entries(program(), w, honest(&a, &plan, 2)).is_err(),
            "{}: its state taken",
            b.e.name
        );
        // Nor does the segment run from it under any digest and for any fact: the tip it ends with is not field 7.
        let mut w = entries(a.e.bytes, &plan, 2, &signer);
        w.insert("ss_s0".to_string(), vec![theirs.cells()]);
        for (name, cells) in ["ss_sa", "ss_s1", "ss_s2", "ss_s3"]
            .iter()
            .zip(theirs.streams())
        {
            w.insert(name.to_string(), vec![cells]);
        }
        let io = statement(false, true, &theirs.digest(), &[0; 32]);
        assert!(
            run_entries(program_any_end(), w, io).is_err(),
            "{}: this evidence's end read from its state",
            b.e.name
        );
        tried += 1;
    }
    assert!(tried >= 5);
}

/// A segment marked last ends the evidence: one that stops anywhere before the device's signature field is refused,
/// whatever fact it would state.
#[test]
fn a_last_segment_that_does_not_end_the_evidence_is_refused() {
    let (a, plan) = three();
    let signer = signer_of(&a);
    let steps = reference_cuts(a.e.bytes).steps;
    // Every cut after a step but the one before the signature field, and the cut inside the run.
    let mut cuts: Vec<u64> = steps[..steps.len() - 1].to_vec();
    cuts.push(plan.segments[2].from.p);
    let mut tried = 0;
    for cut in cuts {
        let short = Plan::new(a.e.bytes, &[cut]);
        assert_eq!(short.segments.len(), 2);
        let seg = &short.segments[0];
        let mut w = Streams::default();
        segment_hints(a.e.bytes, seg, true, true, &signer, &mut w);
        let io = statement(true, true, &start_digest(SLOTS), &[0; 32]);
        assert!(
            run_entries(program_any_end(), w.into_entries(), io).is_err(),
            "a last segment ending at {cut} taken"
        );
        // The same range not marked last is a segment.
        run_segment(
            a.e.bytes,
            &short,
            0,
            &signer,
            &start_digest(SLOTS),
            &short.segments[1].from.digest(),
        )
        .expect("the segment, not the last");
        tried += 1;
    }
    println!("{tried} segments marked last before the evidence's end refused");
    assert!(tried >= 15);
}

/// A segment that is not the last cannot go past field 7: it may end before the device's signature field, and no
/// step reads that field.
#[test]
fn a_segment_that_is_not_the_last_cannot_read_the_signature_field() {
    let a = plain();
    let signer = signer_of(&a);
    let whole = Plan::new(a.e.bytes, &[]);
    let seg = whole.segments[0].clone();
    let field_8 = seg.to.p;
    assert_eq!(a.e.bytes[field_8 as usize], 0x42);
    // The segment up to the field's key, not marked last: a segment, ending in the state before the field.
    let hints = |steps: Vec<Step>| {
        let seg = Segment { steps, ..seg.clone() };
        let mut w = Streams::default();
        segment_hints(a.e.bytes, &seg, true, false, &signer, &mut w);
        w.into_entries()
    };
    let io = statement(true, false, &start_digest(SLOTS), &seg.to.digest());
    run_entries(program(), hints(seg.steps.clone()), io).expect("a segment ending before the signature field");
    // One step more, of any arm, at the field's key.
    for arm in 0..arm::COUNT {
        let mut steps = seg.steps.clone();
        steps.push(Step { arm, take: 1 });
        let io = statement(true, false, &start_digest(SLOTS), &[0; 32]);
        assert!(
            run_entries(program_any_end(), hints(steps), io).is_err(),
            "arm {arm} read the signature field in a segment that is not the last"
        );
    }
}

/// A piece of a run is one byte at least and no more than the run has left.
#[test]
fn a_piece_of_a_run_is_within_the_run() {
    let (a, plan) = three();
    let signer = signer_of(&a);
    // Segment 1 ends inside the operation's signature field: its last step is a piece of that run.
    let seg = &plan.segments[1];
    let piece = seg.steps[seg.steps.len() - 1];
    assert_eq!(piece.arm, arm::RUN);
    let left = seg.to.run;
    assert!(left > 0);
    let io = honest(&a, &plan, 1);
    for take in [0, piece.take + left + 1, piece.take + left + 70_000] {
        let mut w = entries(a.e.bytes, &plan, 1, &signer);
        let takes = w.get_mut("ss_take").expect("the pieces");
        let n = takes.len();
        takes[n - 1] = vec![gp(take)];
        let mut any = io;
        any[4] = F128::new(0, 0);
        any[5] = F128::new(0, 0);
        assert!(
            run_entries(program_any_end(), w, any).is_err(),
            "a piece of {take} bytes taken"
        );
    }
}

/// A signer key cut off its 16-byte chunks is refused, by the reference and by the program in the segment that ends
/// there (`ss_key`: a piece of a key that does not end it is whole chunks, so the key's Horner sum is the same however
/// it is cut); cut between chunks, both read on.
#[test]
fn a_key_cut_off_its_chunks_is_refused() {
    const TOKENS: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/token_range.bin");
    let f = econ::vector_fields(TOKENS).expect("the token vector");
    let e: &[u8] = f["c3_successor"];
    let (_, first, end) = reference_cuts(e).runs.into_iter().find(|(k, ..)| *k == Run::Key).expect("a signer key");
    assert!(end - first > 16);
    let key = [0u8; PK_BYTES];
    let signer = Signer { key: &key, signed: &[0; 32], credit: true };
    for (c, whole_chunks) in [(first + 8, false), (first + 16, true), (first + 31, false), (first + 32, true)] {
        let mut s = State::start();
        assert_eq!(s.run_to(e, Some(c)).is_ok(), whole_chunks, "the reference cut at key byte {}", c - first);
        let plan = Plan::new(e, &[c]);
        let io = statement(true, false, &start_digest(SLOTS), &[0; 32]);
        let ran = run_entries(program_any_end(), entries(e, &plan, 0, &signer), io);
        assert_eq!(ran.is_ok(), whole_chunks, "the program cut at key byte {}: {ran:?}", c - first);
    }
}

/// The signature is checked under the key and over the digest the fact names: another register's, or a changed
/// digest, fails; and a faucet claim has one form of fact.
#[test]
fn the_signer_is_the_facts() {
    let a = plain();
    let plan = Plan::new(a.e.bytes, &[]);
    let (native, _) = all_accepted();
    let other = native.iter().find(|b| b.e.key != a.e.key).expect("another register");
    let io = statement(true, true, &start_digest(SLOTS), &[0; 32]);
    let run = |signer: &Signer, e: &[u8], plan: &Plan| run_entries(program_any_end(), entries(e, plan, 0, signer), io);
    run(&signer_of(&a), a.e.bytes, &plan).expect("the register's key and digest");
    let wrong_key = Signer {
        key: &other.e.key,
        ..signer_of(&a)
    };
    assert!(run(&wrong_key, a.e.bytes, &plan).is_err(), "another key taken");
    let mut digest = a.signed;
    digest[7] ^= 1;
    let wrong_digest = Signer {
        signed: &digest,
        ..signer_of(&a)
    };
    assert!(run(&wrong_digest, a.e.bytes, &plan).is_err(), "another digest taken");
    let claim = native.iter().find(|b| b.form == Form::Faucet).expect("a faucet claim");
    let claim_plan = Plan::new(claim.e.bytes, &[]);
    run(&signer_of(claim), claim.e.bytes, &claim_plan).expect("the claim");
    let as_credit = Signer {
        credit: true,
        ..signer_of(claim)
    };
    assert!(
        run(&as_credit, claim.e.bytes, &claim_plan).is_err(),
        "a claim stated as a credit"
    );
}

/// The form of a transfer's fact is the prover's to name, and the fact says which it is: the ordinary transfer (a
/// debit, to another device) named a credit states `facts::credit_successor` of the transfer's own recipient, amount
/// and token, which no register but that recipient's is owed. Named a debit, the segment program refuses it,
/// whatever it states and however it is cut: no read but a payment's one proof states a debit's fact (`ss_end`'s
/// debit arm, ns 1). The payment's read states the debit's fact.
#[test]
fn a_transfers_form_is_named_in_its_fact() {
    let a = plain();
    let plan = Plan::new(a.e.bytes, &[]);
    let s = read(a.e.bytes).expect("the reference reads it");
    let Operation::Transfer {
        to_device,
        amount,
        policy_commit,
        ..
    } = s.operation
    else {
        panic!("a transfer");
    };
    assert_ne!(to_device, a.e.device);
    let credit = vault_step::facts::credit_successor(
        &s.addr,
        &s.c_dsm_plus,
        &s.operation_digest,
        &s.embedded_parent,
        &a.e.key,
        &a.signed,
        &to_device,
        &policy_commit,
        amount,
    );
    assert_eq!(credit, a.fact);
    let paid = a.paid.expect("a debit's fact");
    assert_ne!(credit, paid);
    run_segment(a.e.bytes, &plan, 0, &signer_of(&a), &start_digest(SLOTS), &credit).expect("the credit's fact");
    assert!(run_segment(a.e.bytes, &plan, 0, &signer_of(&a), &start_digest(SLOTS), &paid).is_err());
    let as_debit = Signer {
        credit: false,
        ..signer_of(&a)
    };
    for fact in [paid, credit] {
        assert!(run_segment(a.e.bytes, &plan, 0, &as_debit, &start_digest(SLOTS), &fact).is_err(), "named a debit");
    }
    let io = statement(true, true, &start_digest(SLOTS), &[0; 32]);
    assert!(run_entries(program_any_end(), entries(a.e.bytes, &plan, 0, &as_debit), io).is_err(), "named a debit, any fact");
    let (_, three) = three();
    let last = three.segments.len() - 1;
    let from = three.segments[last].from.digest();
    let io = statement(false, true, &from, &[0; 32]);
    assert!(
        run_entries(program_any_end(), entries(a.e.bytes, &three, last, &as_debit), io).is_err(),
        "named a debit in its last segment of three, any fact"
    );
    run_payment(&a).expect("one segment holds it").expect("the payment's read, the debit's fact");
}

// ── the payment's read ──────────────────────────────────────────────────────────────────────────────────────────

/// Every accepted evidence of a debit, in the payment's read: it states the debit's fact, the reference's (and
/// today's, where today's functions state one). Every one is read in the one segment, `signature_200000` (an
/// operation's own signature field of 200,000 bytes) too: no step reads that field, so its whole chunks enter the
/// digests as their chaining values (`ss_skip`).
#[test]
fn every_debits_evidence_in_the_payments_read() {
    let (native, _) = all_accepted();
    let (mut read_paid, mut before) = (0usize, Vec::new());
    for a in native.iter().filter(|a| a.form == Form::Debit) {
        match run_payment(a) {
            Some(Ok(cost)) => {
                read_paid += 1;
                let plan = Plan::transition(a.e.bytes);
                println!(
                    "{:60} {:7} bytes: the payment's read {} cycles, {} bytes hashed, {} compressed",
                    a.e.name,
                    a.e.bytes.len(),
                    cost.cycles,
                    hashed(a.e.bytes, &plan)[0],
                    compressed(a.e.bytes, &plan)[0]
                );
            }
            Some(Err(why)) => panic!("{}: the payment's read: {}", a.e.name, &why[..why.len().min(400)]),
            None => before.push(a.e.name.clone()),
        }
    }
    println!("{read_paid} debits' evidence in the payment's read; refused before proving: {before:?}");
    assert!(read_paid >= 26, "{read_paid}");
    assert!(before.is_empty(), "refused before proving: {before:?}");
}

/// The steps of a transition's one segment (`Plan::transition`) for every evidence Core accepted: each under the read's
/// cap of 63 (`ss_segment_of`, `assert log(n) < 64`). (Evidence Core refuses may take more, `commitment_33_bytes`
/// 79: the read refuses it, `every_evidence_core_refuses_fails_in_the_payments_read`.) In one proof every run is one
/// step (a run no step reads is skipped whole, `ss_skip`, and a text is such a run), so the steps are the fields the
/// operation has: a fixed list per kind, with a loop only over escrow branches (at most 16, Core's
/// `ESCROW_MAX_BRANCHES`) and funding policies (at most two, `Image::funding`).
#[test]
fn every_transitions_segment_is_under_the_step_cap() {
    let (native, other) = all_accepted();
    let mut most = (0usize, String::new());
    let all: Vec<(String, &[u8])> = native
        .iter()
        .chain(other.iter())
        .map(|a| (a.e.name.clone(), a.e.bytes))
        .collect();
    for (name, e) in &all {
        let plan = Plan::transition(e);
        assert_eq!(plan.segments.len(), 1, "{name}: one segment");
        let steps = plan.segments[0].steps.len();
        assert!(steps < 64, "{name}: {steps} steps");
        if steps > most.0 {
            most = (steps, name.clone());
        }
    }
    println!("{} evidences, the most steps {} ({})", all.len(), most.0, most.1);
}

/// Evidence at the store's cap (1,048,576 bytes, `long_successor.bin`, Core's producers, Core's verdict accepted): the
/// debit whose own signature field fills it, the faucet claim whose entropy fills it, and the credit's own transfer
/// whose signature field fills it. Each is read in the payment's one segment, the debit's fact asserted, the others'
/// statements but the fact (a credit's own evidence read as the credit reads it, `credit` set).
#[test]
fn evidence_at_the_store_cap_in_the_payments_read() {
    const LONG: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/long_successor.bin");
    let f: BTreeMap<&'static str, &'static [u8]> = vector_fields(LONG).expect("the vector's fields");
    for row in ["debit", "faucet", "credit"] {
        assert_eq!(f[format!("{row}_verdict").as_str()], b"accepted", "{row}: Core's verdict");
        let e = Evidence {
            name: format!("long_successor.bin {row}"),
            bytes: f[format!("{row}_successor").as_str()],
            genesis: d32(&f, &format!("{row}_genesis")),
            device: d32(&f, &format!("{row}_device")),
            key: key(&f, &format!("{row}_ak")),
        };
        assert_eq!(e.bytes.len(), 1 << 20, "{}: at the store's cap", e.name);
        let a = accepted(&e).unwrap_or_else(|| panic!("{}: the reference states no fact", e.name));
        let plan = Plan::transition(e.bytes);
        assert_eq!(plan.segments.len(), 1, "{}: one segment", e.name);
        let credit = row == "credit";
        let signer = Signer { key: &a.e.key, signed: &a.signed, credit };
        let w = payment_entries(e.bytes, &signer).expect("not shorter than a signature");
        let got = match (row, a.paid) {
            ("debit", Some(paid)) => run_entries(program_payment(), w, statement(true, true, &start_digest(SLOTS), &paid)),
            _ => run_entries(program_payment_any_end(), w, statement(true, true, &start_digest(SLOTS), &[0; 32])),
        };
        let cost = got.unwrap_or_else(|why| panic!("{}: the payment's read: {}", e.name, &why[..why.len().min(400)]));
        println!(
            "{:34} {:?}: {} bytes, {} hashed, {} compressed, {} cycles, rows {:?}",
            e.name,
            a.form,
            e.bytes.len(),
            hashed(e.bytes, &plan)[0],
            compressed(e.bytes, &plan)[0],
            cost.cycles,
            cost.rows
        );
    }
}

/// Every evidence Core refused, in the payment's read (whole, one segment), or refused before proving (evidence
/// shorter than a signature). Each fails but three kinds, each Core's own check in a payment: the carried policy's
/// faults (`moved_token_policy`: the policy is hashed with the evidence and not parsed, `ss_len` SR_PAID), the device's
/// signature (hinted, not verified: the receiver verifies it natively in Core), and bytes after the device's signature,
/// which no read takes (the fact is of the evidence without them, at another address).
#[test]
fn every_evidence_core_refuses_fails_in_the_payments_read() {
    let controls: Vec<(Evidence, String)> = mutations().into_iter().filter(|(_, verdict)| verdict != "accepted").collect();
    assert_eq!(controls.len(), 31);
    let (mut stated, mut refused, mut before) = (Vec::new(), 0usize, Vec::new());
    for (e, verdict) in &controls {
        let plan = Plan::transition(e.bytes);
        let end = &plan.segments[0].to;
        let signed = econ::substrate_sign_digest(&e.genesis, &e.device, &end.c_dsm_plus, &end.operation_digest);
        let signer = Signer { key: &e.key, signed: &signed, credit: false };
        let Some(w) = payment_entries(e.bytes, &signer) else {
            println!("{:34} Core: {verdict}\n{:34} refused before proving", e.name, "");
            before.push(e.name.clone());
            continue;
        };
        match run_entries(program_payment_any_end(), w, statement(true, true, &start_digest(SLOTS), &[0; 32])) {
            Ok(_) => {
                println!("{:34} Core: {verdict}\n{:34} the payment's read states a fact", e.name, "");
                stated.push(e.name.clone());
            }
            Err(why) => {
                println!("{:34} Core: {verdict}\n{:34} the payment's read refuses: {}", e.name, "", &why[..why.len().min(90)]);
                refused += 1;
            }
        }
    }
    println!("refused before proving: {before:?}");
    assert_eq!(refused + stated.len() + before.len(), 31);
    stated.sort();
    assert_eq!(
        stated,
        [
            "device_signature_changed",
            "policy_does_not_parse",
            "policy_not_its_commit",
            "policy_not_transferable",
            "trailing_byte",
            "unknown_field_after"
        ]
    );
}

// ── the proof ───────────────────────────────────────────────────────────────────────────────────────────────────

/// The ordinary transfer as one segment through the prover: it proves and verifies, and what it costs.
#[test]
fn the_ordinary_transfer_proves_as_one_segment() {
    let a = plain();
    let plan = Plan::new(a.e.bytes, &[]);
    let mut w = entries(a.e.bytes, &plan, 0, &signer_of(&a));
    w.insert("t_io".to_string(), vec![honest(&a, &plan, 0).to_vec()]);
    let witness: Vec<(String, Vec<Vec<F128>>)> = w.into_iter().collect();
    let public = [F128::new(0, 0); 2];
    let t = std::time::Instant::now();
    let (proof, stats) = prove(program(), &witness, public, 1).expect("the segment proves");
    let prove_ms = t.elapsed().as_secs_f64() * 1e3;
    verify(program(), &public, &proof).expect("the proof verifies");
    println!(
        "ordinary transfer, one segment, proved: cycles={} rows={:?} committed={} memory_used={} proof_bytes={} \
         prove_ms={prove_ms:.0}",
        stats.cycles,
        stats.table_heights,
        stats.total_committed,
        stats.memory_used,
        proof.to_bytes().len()
    );
}

/// The planner's rule (`planned_cuts`): from the evidence's bytes alone, the same cuts every time; no cut for
/// evidence within the single budget; otherwise a first segment within the first budget, middles within the middle
/// budget, and a last within the last budget that holds the whole signature field. Under the planner's own budgets
/// and under small ones that cut every evidence into many segments, and those plans run: each segment from the
/// reference's state at its cut to the next one's, the last to the reference's fact.
#[test]
fn the_planner_cuts_every_accepted_evidence_within_its_budgets() {
    let small = Budget { single: 51_000, first: 24_000, middle: 36_000, last: 51_000 };
    let (native, _) = all_accepted();
    let (mut cut, mut cut_small) = (0, 0);
    for a in &native {
        let e = a.e.bytes;
        let field = read(e).expect("the reference reads it").signature_at as u64 - 4;
        for (what, budget) in [("the planner's budgets", BUDGET), ("small budgets", small)] {
            let cuts = planned_cuts(e, &budget);
            assert_eq!(cuts, planned_cuts(e, &budget), "{} under {what}: the same cuts", a.e.name);
            assert!(cuts.windows(2).all(|w| w[0] < w[1]), "{} under {what}: cuts in order: {cuts:?}", a.e.name);
            assert!(cuts.iter().all(|&c| 0 < c && c < field), "{} under {what}: no cut in the signature field", a.e.name);
            let plan = Plan::new(e, &cuts);
            assert_eq!(plan.segments.len(), cuts.len() + 1, "{} under {what}: a segment a cut and one", a.e.name);
            let sizes = hashed(e, &plan);
            let whole: u64 = hashed(e, &Plan::new(e, &[])).iter().sum();
            assert_eq!(sizes.iter().sum::<u64>(), whole, "{} under {what}: every byte hashed in one segment", a.e.name);
            let last = sizes.len() - 1;
            if last == 0 {
                assert!(whole <= budget.single, "{} under {what}: one segment of {whole}", a.e.name);
            } else {
                assert!(whole > budget.single, "{} under {what}: cut though it fits one proof", a.e.name);
                assert!(sizes[0] <= budget.first, "{} under {what}: the first hashes {}", a.e.name, sizes[0]);
                for (k, size) in sizes.iter().enumerate().take(last).skip(1) {
                    assert!(*size <= budget.middle, "{} under {what}: segment {k} hashes {size}", a.e.name);
                    // No segment is spent on less than it could hold: only the one before the last may be short.
                    assert!(k + 1 == last || *size + 5 * 64 > budget.middle, "{} under {what}: segment {k} hashes only {size}", a.e.name);
                }
                assert!(sizes[last] <= budget.last, "{} under {what}: the last hashes {}", a.e.name, sizes[last]);
                if budget == small {
                    cut_small += 1;
                    ran(a, &plan, "as the planner cuts it under small budgets");
                } else {
                    cut += 1;
                }
            }
        }
        // The planner's own plan.
        let starts = |plan: &Plan| plan.segments.iter().map(|seg| seg.from.p).collect::<Vec<_>>();
        assert_eq!(starts(&Plan::planned(e)), starts(&Plan::new(e, &planned_cuts(e, &BUDGET))), "{}", a.e.name);
    }
    assert!(cut >= 1 && cut_small >= 10, "the planner's budgets cut some evidence ({cut}) and the small ones most ({cut_small})");
    // The ordinary transfer is one proof; the evidence with a 200,000-byte signature field of its own is two.
    let muts = mutations();
    let named = |name: &str| match muts.iter().find(|(e, _)| e.name == name) {
        Some((e, _)) => e.bytes,
        None => panic!("no evidence {name}"),
    };
    assert_eq!(planned_cuts(named("plain"), &BUDGET), Vec::<u64>::new());
    assert_eq!(planned_cuts(named("entropy_70000"), &BUDGET), Vec::<u64>::new());
    assert_eq!(planned_cuts(named("signature_200000"), &BUDGET).len(), 1);
}
