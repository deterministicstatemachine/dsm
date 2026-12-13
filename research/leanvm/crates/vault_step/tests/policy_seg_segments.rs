//! The policy segment program (`guests/policy_seg.py`) at interpreter level, against the stream reference
//! (`policy_stream`) and against DSM Core's own verdicts.
//!
//! The policies are Core's: `shape_token_policies.bin`, which `dsm/tests/economic_successor_mutations.rs` writes
//! with Core's verdict beside each policy's bytes. Every policy Core parses (and a storage object holds) runs
//! whole, cut after every step and cut inside every run, each segment from the digest of the reference's state at
//! its cut, the last to the reference's fact. Every policy Core refuses fails in the program at every segmentation
//! tried. Then what a prover might hand a segment that is not its own: a changed state, another policy's state,
//! changed statement cells, a last segment that does not end the policy, one that is not the last and does.

use std::collections::BTreeMap;
use std::sync::OnceLock;

use lean_vm_core::cpu::{execute, prove, verify};
use primitives::field::F128;
use vault_step::econ::{TAG_POLICY, vector_fields};
use vault_step::facts;
use vault_step::policy_seg_program::{
    AT_END, Image, M_OFF, MARK, Plan, ROWS, STATE_CELLS, Segment, Step, Streams, arm, program_with, row, segment_hints,
    start_digest, stated_fact, statement, tables,
};
use vault_step::policy_stream::{self as stream, MAX_POLICY_BYTES, Run, State, cuts, read, utf8};
use vault_step::program::gp;
use vault_step::reference::h;

const POLICIES: &[u8] =
    include_bytes!("../../../../../dsm_client/deterministic_state_machine/dsm/tests/vectors/shape_token_policies.bin");

const MAIN: &str = r#"
def main():
    w = HeapBuf(8)
    o = HeapBuf(8)
    hint_witness(w[0:8], "t_io")
    ps_statement(o)
    for i in unroll(0, 8):
        assert o[GEN ** i] == w[GEN ** i]
    return
"#;

fn program() -> &'static isa::Program {
    static P: OnceLock<isa::Program> = OnceLock::new();
    P.get_or_init(|| program_with(MAIN))
}

/// The same program asserting everything of its statement but what it ends at (cells 4 and 5): what runs a policy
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
        program_with(&main)
    })
}

/// A policy of Core's vector: its bytes and Core's words of it.
#[derive(Clone)]
struct Policy {
    name: &'static str,
    bytes: &'static [u8],
    verdict: &'static str,
}

impl Policy {
    /// Core's `parse_token_policy` accepts it.
    fn parses(&self) -> bool {
        self.verdict.starts_with("parses: ")
    }
}

fn policies() -> Vec<Policy> {
    let fields: BTreeMap<&'static str, &'static [u8]> = vector_fields(POLICIES).expect("the vector's fields");
    let n = u64::from_be_bytes(fields["policies"].try_into().expect("a count"));
    let text = |name: String| std::str::from_utf8(fields[name.as_str()]).expect("text");
    (0..n)
        .map(|i| Policy {
            name: text(format!("p{i}_name")),
            bytes: fields[format!("p{i}_bytes").as_str()],
            verdict: text(format!("p{i}_verdict")),
        })
        .collect()
}

fn named(name: &str) -> Policy {
    policies().into_iter().find(|p| p.name == name).expect("the policy")
}

/// The policies the program is to take: Core parses them, and a storage object holds them.
fn accepted() -> Vec<Policy> {
    policies()
        .into_iter()
        .filter(|p| p.parses() && p.bytes.len() as u64 <= MAX_POLICY_BYTES)
        .collect()
}

/// The interpreter's words of a refusal as the program's own: the function and the line of `guests/policy_seg.py`
/// (or of the file the function is from) that refused.
fn site(why: &str) -> String {
    static LINES: OnceLock<Vec<String>> = OnceLock::new();
    let lines = LINES.get_or_init(|| {
        let (source, _) = vault_step::policy_seg_program::source_with(MAIN);
        source.lines().map(|l| l.trim().to_string()).collect()
    });
    let Some((_, rest)) = why.split_once("site: \"") else {
        return why.chars().take(110).collect();
    };
    let (name, rest) = rest.split_once(" (line ").expect("a site's line");
    let (number, _) = rest.split_once(')').expect("a site's line");
    let number: usize = number.parse().expect("a line number");
    // The two programs differ in main alone, below every function: a function's line is the same in both.
    format!("{name}: `{}`", lines[number - 1])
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
fn entries(b: &[u8], plan: &Plan, k: usize) -> Entries {
    let mut w = Streams::default();
    plan.hints(b, k, &mut w);
    w.into_entries()
}

/// The reference's state of a policy it reads, at the cut `at` (a place its read stops at).
fn reference_at(b: &[u8], at: u64) -> State {
    let mut s = State::start();
    s.run_to(b, Some(at)).expect("the reference reads to the cut");
    assert_eq!(s.p, at);
    s
}

/// The whole plan of a policy the reference accepts run, each segment from the digest of the reference's state at
/// its cut to the next one's, the last to the reference's fact: the segments' costs.
fn run_plan(p: &Policy, plan: &Plan) -> Result<Vec<Cost>, String> {
    let fact = stream::fact(p.bytes).expect("the reference states the policy's fact");
    let n = plan.segments.len();
    let mut costs = Vec::new();
    for k in 0..n {
        let seg = &plan.segments[k];
        // The plan's states are the reference's at every cut, so the digests asserted are the reference's.
        let from = Image::of(&reference_at(p.bytes, seg.from.p));
        assert_eq!(seg.from, from, "{}: the state at {}", p.name, seg.from.p);
        let to = if k + 1 == n {
            fact
        } else {
            Image::of(&reference_at(p.bytes, seg.to.p)).digest()
        };
        let din = if k == 0 { start_digest() } else { from.digest() };
        costs.push(
            run_entries(
                program(),
                entries(p.bytes, plan, k),
                statement(k == 0, k + 1 == n, &din, &to),
            )
            .map_err(|e| {
                format!(
                    "segment {k} [{}, {}): {}; {}",
                    seg.from.p,
                    seg.to.p,
                    site(&e),
                    &e[..e.len().min(300)]
                )
            })?,
        );
    }
    Ok(costs)
}

/// [`run_plan`] of a policy the program is to take: the costs, or a failed test naming the policy.
fn ran(p: &Policy, plan: &Plan, what: &str) -> Vec<Cost> {
    match run_plan(p, plan) {
        Ok(costs) => costs,
        Err(why) => panic!("{} {what}: {why}", p.name),
    }
}

// ── the program's constants ─────────────────────────────────────────────────────────────────────────────────────

#[test]
fn the_start_digest_is_the_start_states() {
    let s = Image::start();
    assert_eq!(s, Image::of(&State::start()));
    assert_eq!(start_digest(), s.digest());
    assert_eq!(s.cells().len(), STATE_CELLS);
    assert_eq!(M_OFF, 11);
    assert_eq!(MARK, 8);
    let t = tables();
    println!("the text automaton: 17 states, {} classes of bytes", t.classes);
    assert_eq!(t.next.len(), 34 * t.classes);
    assert_eq!(t.ends.len(), 17 * t.classes);
}

/// The tables the program is given are the reference's automaton: for every row and every byte the next row, and
/// for every state and every byte whether the byte ends a character.
#[test]
fn the_tables_are_the_automaton() {
    let t = tables();
    assert_eq!(ROWS, 34);
    for not_blank in [false, true] {
        for state in 0..utf8::STATES as u8 {
            for b in 0..=255u8 {
                let next = utf8::next(state, b);
                let at = t.classes * usize::from(row(state, not_blank)) + usize::from(t.class_of[usize::from(b)]);
                assert_eq!(
                    t.next[at],
                    row(next.state, not_blank || next.not_white_space),
                    "{state} {b:02x}"
                );
                let at = t.classes * usize::from(state) + usize::from(t.class_of[usize::from(b)]);
                assert_eq!(t.ends[at], next.ends, "{state} {b:02x}");
            }
        }
    }
    // Text that ends well ends in row 17, and in no other.
    assert_eq!(row(utf8::ACCEPT, true), 17);
}

/// The policy `base` with its ticker or its alias replaced by `text`.
fn with_text(base: &[u8], kind: Run, text: &[u8]) -> Vec<u8> {
    let c = cuts(base).expect("the base policy is read");
    let &(_, first, end) = c.runs.iter().find(|(k, ..)| *k == kind).expect("the field");
    let (first, end) = (first as usize, end as usize);
    let length = match kind {
        Run::Ticker => vec![text.len() as u8],
        Run::Alias => (text.len() as u16).to_be_bytes().to_vec(),
        other => panic!("not a field this replaces: {other:?}"),
    };
    let mut blob = base[2..first - length.len()].to_vec();
    blob.extend_from_slice(&length);
    blob.extend_from_slice(text);
    blob.extend_from_slice(&base[end..]);
    // The wrapper's key and a length of one byte.
    assert!(base[1] < 0x80 && blob.len() < 0x80);
    let mut policy = vec![0x0a, blob.len() as u8];
    policy.extend_from_slice(&blob);
    policy
}

/// Every byte in every row of the automaton, in the program: the alias and the ticker of a policy made to bring
/// the automaton to each state (the alias before and after a character that is not white space), then each of the
/// 256 bytes, and a cut after that byte. The state the program's segment ends in is the reference's there (its
/// digest holds the row and, of the ticker, the count of characters); where the reference refuses the byte, the
/// program's segment is refused.
#[test]
fn every_byte_in_every_state_of_the_automaton() {
    let base = named("created_transferable");
    // The shortest bytes that bring the automaton from between two characters to each state.
    let mut reach: Vec<Option<Vec<u8>>> = vec![None; utf8::STATES];
    reach[usize::from(utf8::ACCEPT)] = Some(Vec::new());
    for _ in 0..3 {
        for state in 0..utf8::STATES {
            let Some(prefix) = reach[state].clone() else { continue };
            for b in 0..=255u8 {
                let next = usize::from(utf8::next(state as u8, b).state);
                if reach[next].is_none() && next != usize::from(utf8::ACCEPT) {
                    let mut longer = prefix.clone();
                    longer.push(b);
                    reach[next] = Some(longer);
                }
            }
        }
    }
    let reach: Vec<Vec<u8>> = reach.into_iter().map(|r| r.expect("every state is reached")).collect();
    let (mut taken, mut refused) = (0usize, 0usize);
    let mut rows_seen = [false; ROWS];
    for (kind, lead) in [
        (Run::Alias, &b""[..]),
        (Run::Alias, &b"a"[..]),
        (Run::Ticker, "\u{e9}".as_bytes()),
    ] {
        for prefix in &reach {
            for b in 0..=255u8 {
                let mut text = lead.to_vec();
                text.extend_from_slice(prefix);
                text.push(b);
                // One byte more, so that the cut after the byte is inside the field.
                text.push(b'x');
                let policy = with_text(base.bytes, kind, &text);
                let mut at = State::start();
                let first = loop {
                    if at.at == stream::At::Run && at.run_kind == kind {
                        break at.p;
                    }
                    at.step(&policy, stream::Hint::default())
                        .expect("the policy is read to the field");
                };
                let cut = first + text.len() as u64 - 1;
                let plan = Plan::new(&policy, &[cut]);
                assert_eq!(plan.segments.len(), 2);
                let w = entries(&policy, &plan, 0);
                let mut reference = State::start();
                match reference.run_to(&policy, Some(cut)) {
                    Ok(_) => {
                        let to = Image::of(&reference);
                        assert_eq!(plan.segments[0].to, to);
                        rows_seen[usize::from(row(to.utf8, kind != Run::Alias || to.count != 0))] = true;
                        let io = statement(true, false, &start_digest(), &to.digest());
                        if let Err(why) = run_entries(program(), w, io) {
                            panic!("{kind:?} {text:02x?}: {}", site(&why));
                        }
                        taken += 1;
                    }
                    Err(_refused) => {
                        let io = statement(true, false, &start_digest(), &[0; 32]);
                        assert!(
                            run_entries(program_any_end(), w, io).is_err(),
                            "{kind:?} {text:02x?} taken"
                        );
                        refused += 1;
                    }
                }
            }
        }
    }
    println!("{taken} bytes taken into the state the reference is in, {refused} refused as the reference refuses");
    assert_eq!(taken + refused, 3 * 17 * 256);
    // Every row but the two no byte leaves is one a segment ended in.
    for (r, seen) in rows_seen.iter().enumerate() {
        assert_eq!(*seen, r != 16 && r != 33, "row {r}");
    }
}

// ── policies Core parses ────────────────────────────────────────────────────────────────────────────────────────

/// The native ERA policy as one segment: the first and the last, no state hashed.
#[test]
fn the_native_policy_as_one_segment() {
    let p = named("era");
    assert_eq!(
        h(TAG_POLICY, &[p.bytes]),
        vault_step::econ_final_program::native_policy_commit()
    );
    let plan = Plan::new(p.bytes, &[]);
    assert_eq!(plan.segments.len(), 1);
    let cost = ran(&p, &plan, "whole")[0];
    println!(
        "era, {} bytes, {} steps: {} cycles, rows {:?}, {} cells",
        p.bytes.len(),
        plan.segments[0].steps.len(),
        cost.cycles,
        cost.rows,
        cost.memory
    );
    // The fact is of the policy's commit and Core's two flags, and no other fact passes.
    let read = read(p.bytes).expect("read");
    println!(
        "era: transferable {}, burn enabled {}",
        read.transferable, read.burn_enabled
    );
    assert!(read.transferable);
    let from = start_digest();
    for (t, b) in [(false, false), (false, true), (true, false), (true, true)] {
        if (t, b) == (read.transferable, read.burn_enabled) {
            continue;
        }
        let other = facts::policy(&read.commit, t, b);
        let io = statement(true, true, &from, &other);
        assert!(run_entries(program(), entries(p.bytes, &plan, 0), io).is_err());
    }
}

/// Every policy Core parses, whole and cut after every step: the program's states are the reference's at every
/// cut and the fact the reference's.
#[test]
fn every_accepted_policy_whole_and_cut_after_every_step() {
    let list = accepted();
    assert!(list.len() >= 79, "{}", list.len());
    let (mut segments, mut cycles) = (0usize, 0usize);
    for p in &list {
        let whole = Plan::new(p.bytes, &[]);
        assert_eq!(whole.segments.len(), 1, "{}", p.name);
        let cost = ran(p, &whole, "whole")[0];
        let c = cuts(p.bytes).expect("the reference reads it");
        let each = Plan::new(p.bytes, &c.steps);
        assert_eq!(each.segments.len(), c.steps.len() + 1, "{}", p.name);
        let costs = ran(p, &each, "cut after every step");
        println!(
            "{:40} {:7} bytes  whole {:8} cycles, {:6} hash rows; {:2} segments after every step",
            p.name,
            p.bytes.len(),
            cost.cycles,
            cost.rows[6],
            costs.len()
        );
        segments += costs.len() + 1;
        cycles += cost.cycles;
    }
    println!(
        "{} policies, {segments} segments run, {cycles} cycles whole",
        list.len()
    );
}

/// Where a cut is tried inside a run `[first, end)`: every byte of a short run; of a long one, beside its ends, in
/// its middle, and at and beside the block and chunk boundaries of the commit's stream and of a signer key's own.
fn run_cuts(at_start: &State, kind: Run, first: u64, end: u64) -> Vec<u64> {
    if end - first <= 140 {
        return (first + 1..end).collect();
    }
    let mid = (first + end) / 2;
    let mut at: Vec<u64> = (1..=4).flat_map(|d| [first + d, end - d, mid - 2 + d]).collect();
    let mut streams = vec![&at_start.commit];
    if kind == Run::Signer {
        streams.push(&at_start.signer);
    }
    for s in streams {
        let in_block = s.buffered() as u64;
        let in_chunk = 64 * u64::from(s.blocks) + in_block;
        for boundary in [64 - in_block, 128 - in_block, 1024 - in_chunk, 2048 - in_chunk] {
            at.extend([first + boundary - 1, first + boundary, first + boundary + 1]);
        }
    }
    // And a spread of others, a stride no cell, block or character length divides.
    at.extend((1..24).map(|i| first + i * (end - first) / 24 + i % 7));
    at.retain(|&c| first < c && c < end);
    at.sort_unstable();
    at.dedup();
    at
}

/// Every run of every policy Core parses, cut inside: a signer's key, the ticker, the alias, the description, the
/// icon and the allowlist, at every byte of a short run and at the places [`run_cuts`] names of a long one. Two
/// kinds of plan: one cut in every run at once (each segment begins inside one run and ends inside the next), and
/// every cut of one run at once (segments that are pieces of that run and nothing else). Among the cuts are those
/// inside a character of two, three and four bytes, where the state carries the automaton's state.
#[test]
fn every_run_cut_inside() {
    let (mut plans, mut segments, mut inside, mut in_character) = (0usize, 0usize, [0usize; 7], [0usize; 17]);
    for p in &accepted() {
        let c = cuts(p.bytes).expect("the reference reads it");
        let per_run: Vec<Vec<u64>> = c
            .runs
            .iter()
            .map(|&(kind, first, end)| run_cuts(&reference_at(p.bytes, first), kind, first, end))
            .collect();
        for (list, &(kind, ..)) in per_run.iter().zip(&c.runs) {
            inside[kind as usize] += list.len();
            for &cut in list {
                let s = reference_at(p.bytes, cut);
                assert_eq!((s.at, s.run_kind), (stream::At::Run, kind), "{} at {cut}", p.name);
                in_character[usize::from(s.utf8)] += 1;
            }
        }
        // One cut in every run at once.
        let most = per_run.iter().map(Vec::len).max().expect("a policy has a run");
        for j in 0..most {
            let at: Vec<u64> = per_run.iter().filter_map(|r| r.get(j).copied()).collect();
            let plan = Plan::new(p.bytes, &at);
            assert_eq!(plan.segments.len(), at.len() + 1, "{}", p.name);
            segments += ran(p, &plan, &format!("cut at {at:?}")).len();
            plans += 1;
        }
        // Every cut of one run at once (a spread of them when they are many).
        for list in per_run.iter().filter(|l| l.len() >= 2) {
            let stride = list.len().div_ceil(40);
            let at: Vec<u64> = list.iter().copied().step_by(stride).collect();
            let plan = Plan::new(p.bytes, &at);
            assert_eq!(plan.segments.len(), at.len() + 1, "{}", p.name);
            segments += ran(p, &plan, &format!("one run cut at {at:?}")).len();
            plans += 1;
        }
    }
    println!(
        "{plans} plans, {segments} segments run; cuts inside a signer's key {}, the ticker {}, the alias {}, the \
         description {}, the icon {}, the allowlist {}",
        inside[1], inside[2], inside[3], inside[4], inside[5], inside[6]
    );
    println!("cuts by the automaton's state there (0 is between two characters): {in_character:?}");
    assert!(inside[1..].iter().all(|&n| n >= 100), "{inside:?}");
    // A cut after the first byte of a character of two, of three and of four bytes, after the second of three and
    // of four, after the third of four; and after each byte of the white space of two and of three bytes.
    for state in 1..16 {
        assert!(in_character[state] >= 1, "no cut in the automaton's state {state}");
    }
}

// ── policies Core refuses ───────────────────────────────────────────────────────────────────────────────────────

fn arm_name(a: u64) -> &'static str {
    match a {
        arm::WRAPPER => "the wrapper",
        arm::HEADER => "the header",
        arm::CREATOR => "the creator and the signer count",
        arm::SIGNER_LEN => "a signer key's length",
        4 => "the ticker's length",
        5 => "the alias's length",
        6 => "the description's length",
        7 => "the icon's length",
        arm::NUMBERS => "the decimals and the supply",
        arm::ALLOWLIST => "the allowlist's kind and count",
        arm::SIGNER_PIECE => "a signer's key",
        11 => "the ticker",
        12 => "the alias",
        13 => "the description",
        14 => "the icon",
        arm::ALLOWLIST_PIECE => "the allowlist's ids",
        _ => "no arm",
    }
}

/// The program's steps of any policy, taken without a check: where each ends, and the runs.
fn program_cuts(b: &[u8]) -> (Vec<u64>, Vec<(u64, u64)>) {
    let mut s = Image::start();
    let (mut steps, mut runs) = (Vec::new(), Vec::new());
    loop {
        let from = s.p;
        let Some(step) = s.step(b, None) else {
            return (steps, runs);
        };
        if arm::piece(step.arm) {
            runs.push((from, s.p));
        }
        if steps.last() != Some(&s.p) {
            steps.push(s.p);
        }
    }
}

/// How the program takes a policy there is no fact for.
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

/// The policy run in the plan's segments, each from the digest of the plan's own state (so a refusal is of the
/// segment's bytes, not of a state the test made up), the last free to state any fact.
fn outcome(b: &[u8], plan: &Plan) -> Outcome {
    let n = plan.segments.len();
    for k in 0..n {
        let seg = &plan.segments[k];
        let (first, last) = (k == 0, k + 1 == n);
        let din = if first { start_digest() } else { seg.from.digest() };
        let dout = if last {
            [0u8; 32]
        } else {
            plan.segments[k + 1].from.digest()
        };
        let program = if last { program_any_end() } else { program() };
        if let Err(why) = run_entries(program, entries(b, plan, k), statement(first, last, &din, &dout)) {
            let at: Vec<&str> = seg.steps.iter().map(|s| arm_name(s.arm)).collect();
            return Outcome::Refused {
                segment: k,
                of: n,
                at: at.join(", "),
                why: site(&why),
            };
        }
    }
    Outcome::Stated {
        end: plan.segments[n - 1].to.p,
    }
}

/// How many steps the reference takes of a policy before it refuses, and its words.
fn reference_refuses_after(b: &[u8]) -> Option<(usize, &'static str)> {
    let mut s = State::start();
    let mut steps = 0;
    while !s.done() {
        match s.step(b, stream::Hint::default()) {
            Ok(_) => steps += 1,
            Err(r) => return Some((steps, r.0)),
        }
    }
    None
}

/// Every policy Core refused, and the one Core parses that is longer than a storage object, at three
/// segmentations: as one segment, cut after every step of the program's, and cut inside every run. Each fails in
/// the program; cut after every step, it fails in the segment of the very step the reference refuses at.
///
/// The exception is a policy whose only fault is where it ends: bytes after its blob (after the wrapper's one
/// field), or a blob shorter than the wrapper says. The program reads from the wrapper's key to the blob's end as
/// the wrapper gives it, no further and no less, so it states the fact of those bytes: the policy without the
/// bytes after its blob, or the policy with the bytes its prover gave after it. Their commit is not the refused
/// policy's (the commit is the digest of exactly the bytes read). Core's `moved_token_policy` hashes all of the
/// carried bytes and no others, so an operation's `policy_commit` that Core accepts is that commit only when the
/// carried policy is exactly those bytes, which Core parses.
#[test]
fn every_policy_core_refuses_fails() {
    let controls: Vec<Policy> = policies()
        .into_iter()
        .filter(|p| !p.parses() || p.bytes.len() as u64 > MAX_POLICY_BYTES)
        .collect();
    assert!(controls.len() >= 118, "{}", controls.len());
    let (mut past_the_blob, mut short_of_the_blob) = (Vec::new(), Vec::new());
    let mut failing_arm: BTreeMap<&'static str, usize> = BTreeMap::new();
    let mut failing_site: BTreeMap<String, usize> = BTreeMap::new();
    for p in &controls {
        let (after, words) = reference_refuses_after(p.bytes).expect("the reference refuses it");
        let (steps, runs) = program_cuts(p.bytes);
        let inside: Vec<u64> = runs
            .iter()
            .filter(|(a, b)| b - a >= 2)
            .map(|(a, b)| (a + b) / 2)
            .collect();
        let plans = [
            Plan::new(p.bytes, &[]),
            Plan::new(p.bytes, &steps),
            Plan::new(p.bytes, &inside),
        ];
        let outcomes: Vec<Outcome> = plans.iter().map(|plan| outcome(p.bytes, plan)).collect();
        println!(
            "{:40} Core: {}\n{:40} reference refuses after {after} steps: {words}",
            p.name, p.verdict, ""
        );
        for (what, o) in ["whole", "cut after every step", "cut inside every run"]
            .iter()
            .zip(&outcomes)
        {
            match o {
                Outcome::Refused { segment, of, at, why } => {
                    let steps = if what == &"cut after every step" {
                        format!(" ({at})")
                    } else {
                        String::new()
                    };
                    println!("{:40} {what}: refused in segment {segment} of {of}{steps} at {why}", "")
                }
                Outcome::Stated { end } => println!("{:40} {what}: states a fact of the first {end} bytes", ""),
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
            // Cut after every step, a segment is one step: the one refused is the step the reference refuses at.
            let Outcome::Refused { segment, at, .. } = &outcomes[1] else {
                unreachable!()
            };
            assert_eq!(
                *segment, after,
                "{}: the program refuses at another step than the reference",
                p.name
            );
            *failing_arm
                .entry(arm_name(plans[1].segments[*segment].steps[0].arm))
                .or_default() += 1;
            assert!(!at.is_empty());
            let Outcome::Refused { why, .. } = &outcomes[0] else {
                unreachable!()
            };
            *failing_site.entry(why.clone()).or_default() += 1;
            continue;
        }
        // Not refused: then at every segmentation alike, and only because the program read other bytes than the
        // policy's: fewer (the policy has bytes after its blob), or more (its blob is shorter than the wrapper
        // says, and the program read what its prover gave it after the policy's last byte, here zeros).
        assert_eq!(stated.len(), outcomes.len(), "{}", p.name);
        let end = stated[0] as usize;
        assert!(
            stated.iter().all(|&s| s as usize == end) && end != p.bytes.len(),
            "{}",
            p.name
        );
        // What it read is a policy the reference accepts, another policy with another commit, and the fact it
        // states is that policy's.
        let mut part = p.bytes.to_vec();
        part.resize(end, 0);
        let fact = stream::fact(&part).expect("the bytes read are a policy the reference states a fact of");
        assert_ne!(h(TAG_POLICY, &[&part]), h(TAG_POLICY, &[p.bytes]));
        for plan in &plans {
            let last = plan.segments.len() - 1;
            assert_eq!(stated_fact(&plan.segments[last].to), fact, "{}", p.name);
            let (from, to) = plan.digests(last);
            assert_eq!(to, fact);
            run_entries(
                program(),
                entries(p.bytes, plan, last),
                statement(last == 0, true, &from, &to),
            )
            .expect("the fact of the bytes read");
        }
        if end < p.bytes.len() {
            past_the_blob.push(p.name);
        } else {
            short_of_the_blob.push(p.name);
        }
    }
    println!("refused, by the step that refuses when a segment is one step: {failing_arm:#?}");
    println!("refused, by the program's line that refuses the policy whole: {failing_site:#?}");
    println!("bytes after the blob, which the program does not read: {past_the_blob:?}");
    println!("a blob shorter than its wrapper says, read with the bytes given after it: {short_of_the_blob:?}");
    assert_eq!(
        past_the_blob,
        [
            "wrapper_unknown_field_after",
            "wrapper_field_twice",
            "wrapper_trailing_byte"
        ]
    );
    assert_eq!(short_of_the_blob, ["wrapper_length_past_the_end"]);
}

// ── what a prover might hand a segment ──────────────────────────────────────────────────────────────────────────

/// A created token's policy with two signers of 200 bytes in three segments: a cut inside the second signer's key
/// (the state holds the first key's digest and the second's stream) and one inside the ticker.
fn three() -> (Policy, Plan) {
    let p = named("signers_differ_in_the_last_byte_of_200");
    let c = cuts(p.bytes).expect("read");
    let signer_runs: Vec<&(Run, u64, u64)> = c.runs.iter().filter(|(kind, ..)| *kind == Run::Signer).collect();
    assert_eq!(signer_runs.len(), 2);
    let (_, first, end) = *signer_runs[1];
    let &(_, ticker, ticker_end) = c.runs.iter().find(|(kind, ..)| *kind == Run::Ticker).expect("a ticker");
    assert!(ticker_end - ticker >= 2);
    let plan = Plan::new(p.bytes, &[(first + end) / 2, ticker + 1]);
    assert_eq!(plan.segments.len(), 3);
    assert_eq!(plan.segments[1].from.signers_read, 1);
    assert_eq!(plan.segments[1].from.signer.n, (end - first) / 2);
    (p, plan)
}

/// What segment `k` of the plan honestly states.
fn honest(p: &Policy, plan: &Plan, k: usize) -> [F128; 8] {
    let n = plan.segments.len();
    let (from, to) = plan.digests(k);
    if k + 1 == n {
        assert_eq!(Some(to), stream::fact(p.bytes));
    }
    statement(k == 0, k + 1 == n, &from, &to)
}

#[test]
fn a_changed_statement_cell_is_refused() {
    let (p, plan) = three();
    for k in 0..3 {
        let io = honest(&p, &plan, k);
        run_entries(program(), entries(p.bytes, &plan, k), io).expect("the honest segment");
        for at in 0..8 {
            let mut lie = io;
            lie[at] = lie[at] + F128::new(1, 0);
            assert!(
                run_entries(program(), entries(p.bytes, &plan, k), lie).is_err(),
                "segment {k}: a lie at statement cell {at} taken"
            );
        }
    }
    // The mark is this program's own: a successor segment's is not taken.
    let mut other = honest(&p, &plan, 0);
    assert_eq!(other[0], F128::new(MARK, 0));
    other[0] = F128::new(7, 0);
    assert!(run_entries(program(), entries(p.bytes, &plan, 0), other).is_err());
}

fn with_state(mut w: Entries, s: &Image) -> Entries {
    let [sa, s1] = s.streams();
    w.insert("ps_s0".to_string(), vec![s.cells()]);
    w.insert("ps_sa".to_string(), vec![sa]);
    w.insert("ps_s1".to_string(), vec![s1]);
    w
}

#[test]
fn a_changed_state_is_refused() {
    let (p, plan) = three();
    let one = F128::new(1, 0);
    let mut tried = 0;
    for k in [1, 2] {
        let io = honest(&p, &plan, k);
        let w = entries(p.bytes, &plan, k);
        // Any cell of the state or of one of its two streams, changed: the digest the segment starts from is no
        // longer the one the segment before ended at. (Cell 11 of the state's hint is the signer key's stream's
        // place, which the program fills itself and does not read from the hint.)
        for (name, cells) in [("ps_s0", STATE_CELLS), ("ps_sa", 42), ("ps_s1", 42)] {
            assert_eq!(w[name][0].len(), cells);
            for c in 0..cells {
                if name == "ps_s0" && c == 11 {
                    continue;
                }
                let mut lie = w.clone();
                let cell = &mut lie.get_mut(name).expect("the stream")[0][c];
                *cell = *cell + one;
                assert!(
                    run_entries(program(), lie, io).is_err(),
                    "segment {k}: {name} cell {c} changed and taken"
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
        with(&|s| s.at = (s.at + 1) % AT_END);
        with(&|s| s.end += 1);
        with(&|s| s.run += 1);
        with(&|s| s.run_kind = s.run_kind % 6 + 1);
        with(&|s| s.flags ^= 1);
        with(&|s| s.flags ^= 2);
        with(&|s| s.flags ^= 4);
        with(&|s| s.signers_left += 1);
        with(&|s| s.signers_read += 1);
        if k == 2 {
            // Inside the ticker: the automaton's state and the count of characters.
            with(&|s| s.utf8 = (s.utf8 + 1) % 16);
            with(&|s| s.count += 1);
        }
        with(&|s| s.signers[0][0] ^= 1);
        with(&|s| s.signers[0][31] ^= 0x80);
        with(&|s| s.signers[1][16] ^= 4);
        with(&|s| s.signers[15][7] ^= 1);
        with(&|s| s.commit.absorb(&[0]));
        with(&|s| s.signer.absorb(&[0]));
        for other in &others {
            assert_ne!(other.digest(), from.digest());
            assert!(
                run_entries(program(), with_state(w.clone(), other), io).is_err(),
                "segment {k}: another state taken"
            );
            tried += 1;
        }
    }
    println!("{tried} changed states refused");
}

/// A segment given the state of another policy does not start from the digest this policy's segment before it
/// ended at, and from that state under its own digest it does not reach this policy's fact. The two policies
/// differ in one byte before the cut (the flags: one transferable, one not), so the other's state at the cut is a
/// state this policy's bytes after the cut are read from without a refusal: what tells the two apart is the flags
/// the state holds and the commit's stream, and the fact reached is the other policy's, flags and commit.
#[test]
fn a_state_from_another_policy_is_refused() {
    let (a, b) = (named("created_transferable"), named("created_burn_only"));
    assert_eq!(a.bytes.len(), b.bytes.len());
    let (ra, rb) = (read(a.bytes).expect("read"), read(b.bytes).expect("read"));
    assert!(ra.transferable && !rb.transferable);
    let steps = cuts(a.bytes).expect("read").steps;
    let mut tried = 0;
    // From every cut after the header, where the flags are read.
    for &cut in &steps[1..] {
        let (mine, other) = (Plan::new(a.bytes, &[cut]), Plan::new(b.bytes, &[cut]));
        let theirs = &other.segments[1].from;
        assert_eq!(
            (theirs.p, theirs.at),
            (mine.segments[1].from.p, mine.segments[1].from.at)
        );
        assert_ne!(theirs.digest(), mine.segments[1].from.digest());
        let w = with_state(entries(a.bytes, &mine, 1), theirs);
        assert!(
            run_entries(program(), w.clone(), honest(&a, &mine, 1)).is_err(),
            "cut {cut}: its state taken"
        );
        // From their state under its own digest this policy's bytes after the cut are read, and the fact stated is
        // of the bytes the two segments read: theirs before the cut and these after it, which is their policy
        // (the two differ before the cut alone). This policy's fact is not reached.
        let io = statement(false, true, &theirs.digest(), &stream::fact(a.bytes).expect("a fact"));
        assert!(
            run_entries(program(), w.clone(), io).is_err(),
            "cut {cut}: this policy's fact from the other's state"
        );
        let mut joined = b.bytes[..cut as usize].to_vec();
        joined.extend_from_slice(&a.bytes[cut as usize..]);
        assert_eq!(joined, b.bytes);
        let io = statement(
            false,
            true,
            &theirs.digest(),
            &stream::fact(&joined).expect("the joined bytes' fact"),
        );
        run_entries(program(), w, io).expect("the fact of the bytes the two segments read");
        tried += 1;
    }
    assert!(tried >= 10);
}

/// A segment marked last ends the policy: one that stops anywhere before the blob's end is refused, whatever fact
/// it would state.
#[test]
fn a_last_segment_that_does_not_end_the_policy_is_refused() {
    let (p, plan) = three();
    let mut cuts: Vec<u64> = cuts(p.bytes).expect("read").steps;
    cuts.extend([plan.segments[1].from.p, plan.segments[2].from.p]);
    let mut tried = 0;
    for cut in cuts {
        let short = Plan::new(p.bytes, &[cut]);
        assert_eq!(short.segments.len(), 2);
        let seg = &short.segments[0];
        let mut w = Streams::default();
        segment_hints(p.bytes, seg, true, true, &mut w);
        let io = statement(true, true, &start_digest(), &[0; 32]);
        assert!(
            run_entries(program_any_end(), w.into_entries(), io).is_err(),
            "a last segment ending at {cut} taken"
        );
        // The same range not marked last is a segment.
        let io = statement(true, false, &start_digest(), &short.segments[1].from.digest());
        run_entries(program(), entries(p.bytes, &short, 0), io).expect("the segment, not the last");
        tried += 1;
    }
    // Nor does a last segment of no steps, from any state before the end.
    for k in [1, 2] {
        let seg = Segment {
            steps: Vec::new(),
            to: plan.segments[k].from.clone(),
            ..plan.segments[k].clone()
        };
        let mut w = Streams::default();
        segment_hints(p.bytes, &seg, false, true, &mut w);
        let io = statement(false, true, &seg.from.digest(), &[0; 32]);
        assert!(
            run_entries(program_any_end(), w.into_entries(), io).is_err(),
            "a last segment of no steps taken"
        );
        tried += 1;
    }
    println!("{tried} segments marked last before the policy's end refused");
    assert!(tried >= 15);
}

/// A segment that is not the last does not end the policy (the end is a last segment's, with the fact), and takes
/// a byte at least.
#[test]
fn a_segment_that_is_not_the_last_does_not_end_the_policy() {
    let (p, plan) = three();
    // The whole policy, and its end from a cut, not marked last.
    let whole = Plan::new(p.bytes, &[]);
    for (plan, k) in [(&whole, 0), (&plan, 2)] {
        let seg = &plan.segments[k];
        assert!(seg.to.done());
        let mut w = Streams::default();
        segment_hints(p.bytes, seg, k == 0, false, &mut w);
        let (from, _) = plan.digests(k);
        // Whatever it would state: the digest of the state at the end among them.
        for to in [[0u8; 32], seg.to.digest()] {
            let io = statement(k == 0, false, &from, &to);
            let mut hints = Streams::default();
            segment_hints(p.bytes, seg, k == 0, false, &mut hints);
            assert!(
                run_entries(program_any_end(), hints.into_entries(), io).is_err(),
                "a segment that is not the last ended the policy"
            );
        }
        // Marked last it is the plan's segment.
        run_entries(program(), entries(p.bytes, plan, k), honest(&p, plan, k)).expect("the last segment");
        drop(w);
    }
    // A segment of no steps, not the last, from the start and from a cut.
    for k in [0, 1] {
        let seg = Segment {
            steps: Vec::new(),
            to: plan.segments[k].from.clone(),
            ..plan.segments[k].clone()
        };
        let mut w = Streams::default();
        segment_hints(p.bytes, &seg, k == 0, false, &mut w);
        let (from, _) = plan.digests(k);
        let io = statement(k == 0, false, &from, &seg.from.digest());
        assert!(
            run_entries(program_any_end(), w.into_entries(), io).is_err(),
            "a segment of no bytes taken"
        );
    }
}

/// A piece of a run is one byte at least and no more than the run has left: of a signer's key, of text, of the
/// allowlist.
#[test]
fn a_piece_of_a_run_is_within_the_run() {
    let (p, plan) = three();
    let listed = named("allowlist_inline_two");
    let &(_, first, end) = cuts(listed.bytes)
        .expect("read")
        .runs
        .iter()
        .find(|(kind, ..)| *kind == Run::Allowlist)
        .expect("an allowlist");
    let list_plan = Plan::new(listed.bytes, &[(first + end) / 2]);
    let mut tried = 0;
    for (p, plan, k, piece_arm) in [
        (&p, &plan, 0, arm::SIGNER_PIECE),
        (&p, &plan, 1, arm::TEXT_PIECE),
        (&listed, &list_plan, 0, arm::ALLOWLIST_PIECE),
    ] {
        // The segment ends inside a run: its last step is a piece of that run.
        let seg = &plan.segments[k];
        let piece = seg.steps[seg.steps.len() - 1];
        assert_eq!(piece.arm, piece_arm);
        let left = seg.to.run;
        assert!(left > 0 && piece.take > 0);
        let mut any = honest(p, plan, k);
        run_entries(program(), entries(p.bytes, plan, k), any).expect("the honest piece");
        any[4] = F128::new(0, 0);
        any[5] = F128::new(0, 0);
        for take in [0, piece.take + left + 1, piece.take + left + 70_000] {
            let mut w = entries(p.bytes, plan, k);
            let takes = w.get_mut("ps_take").expect("the pieces");
            let n = takes.len();
            takes[n - 1] = vec![gp(take)];
            assert!(
                run_entries(program_any_end(), w, any).is_err(),
                "a piece of {take} bytes taken"
            );
            tried += 1;
        }
        // The whole of what is left is a piece: the run's end, in this segment. A signer key's end compares it
        // with the key before it; the allowlist's end is the policy's, and so a last segment's.
        let ends_the_policy = piece_arm == arm::ALLOWLIST_PIECE;
        let mut steps = seg.steps.clone();
        let n = steps.len();
        steps[n - 1] = Step {
            take: piece.take + left,
            compared: u8::from(piece_arm == arm::SIGNER_PIECE),
            ..piece
        };
        let rest = Segment { steps, ..seg.clone() };
        let mut w = Streams::default();
        segment_hints(p.bytes, &rest, k == 0, ends_the_policy, &mut w);
        any[7] = F128::new(u64::from(ends_the_policy), 0);
        if let Err(why) = run_entries(program_any_end(), w.into_entries(), any) {
            panic!("the rest of the run as one piece: {}", site(&why));
        }
    }
    assert_eq!(tried, 9);
}

/// A step is the step of the state it is taken from: no other arm is taken there. Every step of two policies (a
/// device-created one with two signers and an allowlist's), each with every other arm in its place.
#[test]
fn a_step_takes_only_its_own_arm() {
    let mut tried = 0;
    for name in ["signers_two", "allowlist_inline_two", "era"] {
        let p = named(name);
        let (steps, _) = program_cuts(p.bytes);
        // Cut after every step: segment k is step k alone, from the plan's own state.
        let plan = Plan::new(p.bytes, &steps);
        for (k, seg) in plan.segments.iter().enumerate() {
            assert_eq!(seg.steps.len(), 1);
            let honest_arm = seg.steps[0].arm;
            let (first, last) = (k == 0, k + 1 == plan.segments.len());
            let (from, _) = plan.digests(k);
            let io = statement(first, last, &from, &[0; 32]);
            for other in (0..arm::COUNT).filter(|&a| a != honest_arm) {
                // Given what that arm would pop: a count of bytes, and a half for every key it could compare.
                let step = Step {
                    arm: other,
                    take: seg.steps[0].take.max(1),
                    second_half: 0,
                    compared: 15,
                };
                let lie = Segment {
                    steps: vec![step],
                    ..seg.clone()
                };
                let mut w = Streams::default();
                segment_hints(p.bytes, &lie, first, last, &mut w);
                assert!(
                    run_entries(program_any_end(), w.into_entries(), io).is_err(),
                    "{name}: {} taken where the state is at {}",
                    arm_name(other),
                    arm_name(honest_arm)
                );
                tried += 1;
            }
        }
    }
    println!("{tried} steps of another arm refused");
    assert!(tried >= 15 * 30);
}

/// Two signer keys are told apart by either half of their digests, and by nothing else: the prover's choice of a
/// half that is equal is refused, and a policy naming a key twice has no choice that is taken.
#[test]
fn a_signer_key_is_compared_with_every_key_before_it() {
    // Two keys that differ: either half of the digests differs, so either choice is taken.
    let p = named("signers_two");
    let plan = Plan::new(p.bytes, &[]);
    let io = honest(&p, &plan, 0);
    let w = entries(p.bytes, &plan, 0);
    assert_eq!(w["ps_ne"].len(), 1);
    for half in [0, 1] {
        let mut chosen = w.clone();
        chosen.insert("ps_ne".to_string(), vec![vec![F128::new(half, 0)]]);
        run_entries(program(), chosen, io).expect("two keys that differ");
    }
    // What is not a choice of a half is refused.
    let mut chosen = w.clone();
    chosen.insert("ps_ne".to_string(), vec![vec![F128::new(2, 0)]]);
    assert!(run_entries(program(), chosen, io).is_err());
    // A key named twice: neither half differs, wherever the two keys are among the sixteen.
    for name in [
        "signer_twice",
        "signer_twice_apart",
        "signer_twice_first_and_last_of_16",
        "signer_twice_last_two_of_16",
    ] {
        let p = named(name);
        assert!(!p.parses());
        let plan = Plan::new(p.bytes, &[]);
        let honest_hints = entries(p.bytes, &plan, 0);
        let io = statement(true, true, &start_digest(), &[0; 32]);
        let comparisons = honest_hints["ps_ne"].len();
        // Every choice of halves for the last key read before the refusal is beyond trying for sixteen keys; the
        // two uniform choices and the plan's own are tried.
        for choice in [None, Some(0), Some(1)] {
            let mut w = honest_hints.clone();
            if let Some(half) = choice {
                w.insert("ps_ne".to_string(), vec![vec![F128::new(half, 0)]; comparisons]);
            }
            assert!(
                run_entries(program_any_end(), w, io).is_err(),
                "{name}: a key named twice taken"
            );
        }
    }
}

// ── the proof ───────────────────────────────────────────────────────────────────────────────────────────────────

fn proves_as_one_segment(name: &str) {
    let p = named(name);
    assert!(p.parses());
    let plan = Plan::new(p.bytes, &[]);
    assert_eq!(plan.segments.len(), 1);
    let cost = ran(&p, &plan, "whole")[0];
    let mut w = entries(p.bytes, &plan, 0);
    w.insert("t_io".to_string(), vec![honest(&p, &plan, 0).to_vec()]);
    let witness: Vec<(String, Vec<Vec<F128>>)> = w.into_iter().collect();
    let public = [F128::new(0, 0); 2];
    let t = std::time::Instant::now();
    let (proof, stats) = prove(program(), &witness, public, 1).expect("the segment proves");
    let prove_ms = t.elapsed().as_secs_f64() * 1e3;
    verify(program(), &public, &proof).expect("the proof verifies");
    println!(
        "{name}, {} bytes, one segment, proved: cycles={} rows={:?} committed={} memory_used={} proof_bytes={} \
         prove_ms={prove_ms:.0} (interpreter: cycles={} rows={:?})",
        p.bytes.len(),
        stats.cycles,
        stats.table_heights,
        stats.total_committed,
        stats.memory_used,
        proof.to_bytes().len(),
        cost.cycles,
        cost.rows
    );
}

/// The native ERA policy as one segment through the prover: it proves and verifies, and what it costs.
#[test]
fn the_native_policy_proves_as_one_segment() {
    proves_as_one_segment("era");
}

/// A device-created token's policy as one segment through the prover.
#[test]
fn a_created_token_policy_proves_as_one_segment() {
    proves_as_one_segment("created_transferable");
}

/// A policy whose description is the longest a description can be (65,535 bytes of text), as one segment through
/// the prover: what text costs a proof.
#[test]
fn a_policy_of_long_text_proves_as_one_segment() {
    proves_as_one_segment("description_65535_bytes");
}

/// A policy whose allowlist names a thousand ids, as one segment through the prover: what ids cost a proof.
#[test]
fn a_policy_of_a_thousand_ids_proves_as_one_segment() {
    proves_as_one_segment("allowlist_inline_1000");
}

/// The longest policy a storage object holds, as one segment through the prover.
#[test]
fn the_longest_policy_proves_as_one_segment() {
    proves_as_one_segment("policy_of_1048576_bytes");
}

/// What a segment that is nothing but a piece of one run commits, by the bytes it takes: a middle segment (it
/// hashes the state it starts from and the state it ends in) of text, of the allowlist's ids, and of a signer's
/// key, each proved. From these the segments a long policy needs can be counted against a bound on a proof's
/// committed words.
#[test]
fn what_a_piece_of_a_run_commits() {
    let measure = |name: &str, kind: Run, sizes: &[u64]| {
        let p = named(name);
        let c = cuts(p.bytes).expect("read");
        let &(_, first, end) = c
            .runs
            .iter()
            .filter(|(k, ..)| *k == kind)
            .max_by_key(|(_, first, end)| end - first)
            .expect("the run");
        for &n in sizes {
            assert!(first + 7 + n < end, "{name}: a piece of {n} bytes inside the run");
            let plan = Plan::new(p.bytes, &[first + 7, first + 7 + n]);
            assert_eq!(plan.segments.len(), 3);
            assert_eq!(plan.segments[1].steps.len(), 1);
            let mut w = entries(p.bytes, &plan, 1);
            w.insert("t_io".to_string(), vec![honest(&p, &plan, 1).to_vec()]);
            let witness: Vec<(String, Vec<Vec<F128>>)> = w.into_iter().collect();
            let public = [F128::new(0, 0); 2];
            let (proof, stats) = prove(program(), &witness, public, 1).expect("the segment proves");
            verify(program(), &public, &proof).expect("the proof verifies");
            println!(
                "{kind:?}: a middle segment of {n:7} bytes: cycles={:8} rows={:?} committed={}",
                stats.cycles, stats.table_heights, stats.total_committed
            );
        }
    };
    measure(
        "description_65535_bytes",
        Run::Description,
        &[1_000, 8_000, 16_000, 18_000, 32_000, 36_000, 40_000, 65_000],
    );
    measure("alias_65535_bytes_of_3", Run::Alias, &[16_000, 36_000]);
    measure(
        "policy_of_1048576_bytes",
        Run::Allowlist,
        &[32_000, 100_000, 200_000, 400_000, 800_000],
    );
    measure("signer_key_65535_bytes", Run::Signer, &[16_000, 32_000, 65_000]);
}

// ── what a long policy costs ────────────────────────────────────────────────────────────────────────────────────

/// What the program's work costs by the byte, from runs that differ in one field's length: text (a description, an
/// alias), a signer's key, the allowlist's ids; and the longest policy a storage object holds.
#[test]
fn what_a_byte_costs() {
    let cost_of = |name: &str| {
        let p = named(name);
        let cost = ran(&p, &Plan::new(p.bytes, &[]), "whole")[0];
        (p.bytes.len() as f64, cost)
    };
    let per = |long: &str, short: &str, what: &str| {
        let ((n1, c1), (n0, c0)) = (cost_of(long), cost_of(short));
        let bytes = n1 - n0;
        println!(
            "{what}: {long} against {short}, {bytes} bytes more: {:.2} cycles a byte, {:.4} hash rows a byte \
             ({} cycles, {} hash rows more)",
            (c1.cycles - c0.cycles) as f64 / bytes,
            (c1.rows[6] - c0.rows[6]) as f64 / bytes,
            c1.cycles - c0.cycles,
            c1.rows[6] - c0.rows[6]
        );
    };
    per("description_65535_bytes", "description_text", "a description's text");
    per("icon_65535_bytes_of_2_and_1", "icon_text", "an icon's text");
    per("alias_65535_bytes_of_3", "created_transferable", "an alias's text");
    per("signer_key_65535_bytes", "created_transferable", "a signer's key");
    per("allowlist_inline_1000", "allowlist_inline_one", "the allowlist's ids");
    let (n, c) = cost_of("policy_of_1048576_bytes");
    println!(
        "the longest policy, {n} bytes, whole: {} cycles, rows {:?}, {} cells",
        c.cycles, c.rows, c.memory
    );
    let (n, c) = cost_of("era");
    println!(
        "the native policy, {n} bytes, whole: {} cycles, rows {:?}, {} cells",
        c.cycles, c.rows, c.memory
    );
}
