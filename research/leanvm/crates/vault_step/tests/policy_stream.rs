//! The stream read of a token policy (`policy_stream`) against DSM Core's own verdicts, against the whole-bytes
//! port (`successor_stream::parse_token_policy`), and at every cut it supports; and its text automaton against
//! `String::from_utf8`, `str::chars` and `char::is_whitespace` themselves.
//!
//! The policies are Core's: `shape_token_policies.bin`, which `dsm/tests/economic_successor_mutations.rs` writes
//! with Core's verdict (and, of a policy that parses, its `burn_enabled`) beside each policy's bytes.

use std::collections::BTreeMap;

use vault_step::econ::{TAG_POLICY, vector_fields};
use vault_step::facts;
use vault_step::policy_stream::{self as stream, At, Hint, MAX_POLICY_BYTES, Op, Parsed, Run, State, cuts, read, utf8};
use vault_step::reference::h;
use vault_step::successor_stream as port;

const POLICIES: &[u8] =
    include_bytes!("../../../../../dsm_client/deterministic_state_machine/dsm/tests/vectors/shape_token_policies.bin");

/// What Core's `parse_token_policy` said of a policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Core {
    Parses { transferable: bool, burn_enabled: bool },
    Refused,
}

struct Policy {
    name: &'static str,
    bytes: &'static [u8],
    core: Core,
    /// Core's words.
    verdict: &'static str,
}

fn policies() -> Vec<Policy> {
    let fields: BTreeMap<&'static str, &'static [u8]> = vector_fields(POLICIES).expect("the vector's fields");
    let n = u64::from_be_bytes(fields["policies"].try_into().expect("a count"));
    let text = |name: String| std::str::from_utf8(fields[name.as_str()]).expect("text");
    (0..n)
        .map(|i| {
            let verdict = text(format!("p{i}_verdict"));
            let core = match verdict {
                "parses: transferable" | "parses: not transferable" => Core::Parses {
                    transferable: verdict == "parses: transferable",
                    burn_enabled: match text(format!("p{i}_burn")) {
                        "burn enabled" => true,
                        "burn not enabled" => false,
                        other => panic!("not a burn verdict: {other}"),
                    },
                },
                refusal if refusal.starts_with("refused: ") => Core::Refused,
                other => panic!("not a verdict: {other}"),
            };
            Policy {
                name: text(format!("p{i}_name")),
                bytes: fields[format!("p{i}_bytes").as_str()],
                core,
                verdict,
            }
        })
        .collect()
}

// ── the automaton ───────────────────────────────────────────────────────────────────────────────────────────────

/// The automaton over `bytes` from between two characters: the characters ended and those of them that are not
/// white space, when it never refuses a byte and ends between two characters.
fn scan(bytes: &[u8]) -> Option<(usize, usize)> {
    let (mut state, mut ends, mut not_white) = (utf8::ACCEPT, 0, 0);
    for &b in bytes {
        let next = utf8::next(state, b);
        state = next.state;
        ends += usize::from(next.ends);
        not_white += usize::from(next.not_white_space);
    }
    (state == utf8::ACCEPT).then_some((ends, not_white))
}

/// What Rust says of the same bytes: `String::from_utf8`, then `chars().count()` and the characters
/// `char::is_whitespace` does not hold (none is left exactly when `str::trim` leaves nothing).
fn rust(bytes: &[u8]) -> Option<(usize, usize)> {
    match String::from_utf8(bytes.to_vec()) {
        Ok(text) => {
            let not_white = text.chars().filter(|c| !c.is_whitespace()).count();
            assert_eq!(not_white == 0, text.trim().is_empty());
            Some((text.chars().count(), not_white))
        }
        Err(_not_utf8) => None,
    }
}

/// Every byte string of up to three bytes, and every one of four that begins with `F0` or more (no other byte
/// begins a character of four): each state of the automaton is reached, and every byte tried in it.
#[test]
fn the_automaton_is_string_from_utf8_on_every_short_byte_string() {
    let (mut valid, mut tried) = (0u64, 0u64);
    let mut check = |bytes: &[u8]| {
        let ours = scan(bytes);
        assert_eq!(ours, rust(bytes), "{bytes:02x?}");
        tried += 1;
        valid += u64::from(ours.is_some());
    };
    check(&[]);
    for a in 0..=255u8 {
        check(&[a]);
        for b in 0..=255u8 {
            check(&[a, b]);
            for c in 0..=255u8 {
                check(&[a, b, c]);
                if a >= 0xF0 {
                    for d in 0..=255u8 {
                        check(&[a, b, c, d]);
                    }
                }
            }
        }
    }
    println!("{tried} byte strings, {valid} of them UTF-8");
    assert_eq!(tried, 1 + 256 + 65_536 + 16_777_216 + 16 * 16_777_216);
    // Of four bytes beginning F0 or more: the 1,048,576 code points from U+10000 on.
    assert!(valid > 1_048_576);
    // A state the automaton is never in refuses every byte.
    for b in 0..=255u8 {
        assert_eq!(utf8::next(utf8::DEAD, b).state, utf8::DEAD);
        assert_eq!(utf8::next(utf8::STATES as u8, b).state, utf8::DEAD);
    }
}

/// Every character there is: its bytes end one character, which is white space exactly when `char::is_whitespace`
/// says so, and no byte before its last ends one.
#[test]
fn every_character_is_white_space_exactly_when_rust_says_so() {
    let (mut white, mut all) = (Vec::new(), 0u32);
    for c in (0..=0x10FFFFu32).filter_map(char::from_u32) {
        let mut buf = [0u8; 4];
        let bytes = c.encode_utf8(&mut buf).as_bytes();
        let mut state = utf8::ACCEPT;
        for (i, &b) in bytes.iter().enumerate() {
            let next = utf8::next(state, b);
            let last = i + 1 == bytes.len();
            assert_eq!(next.ends, last, "{c:?}");
            assert_eq!(next.not_white_space, last && !c.is_whitespace(), "{c:?}");
            assert_eq!(next.state == utf8::ACCEPT, last, "{c:?}");
            assert!((next.state as usize) < utf8::STATES - 1, "{c:?}");
            state = next.state;
        }
        all += 1;
        if c.is_whitespace() {
            white.push(c as u32);
        }
    }
    println!("{all} characters, {} of them white space: {white:04X?}", white.len());
    assert_eq!(all, 0x110000 - 0x800);
    assert_eq!(white.len(), 25);
}

// ── the read against Core ───────────────────────────────────────────────────────────────────────────────────────

const OVER: &str = "a token policy longer than a storage object (the store's cap, not the parse's)";

/// The read of every kept policy is Core's verdict: its `transferable` and its `burn_enabled` where Core parses,
/// a refusal where Core refuses; the commit is `H(DSM/policy, bytes)` and the fact `facts::policy` of the three.
/// The whole-bytes port says the same of each. The one policy Core parses and the read refuses is the one longer
/// than a storage object, refused for its length.
#[test]
fn the_read_agrees_with_core_and_with_the_port_on_every_policy() {
    let list = policies();
    assert!(list.len() >= 197, "{}", list.len());
    let (mut parsed, mut refused, mut over) = ([0usize; 4], 0, Vec::new());
    for p in &list {
        let ours = read(p.bytes);
        let whole = port::parse_token_policy(p.bytes);
        let fact = stream::fact(p.bytes);
        match p.core {
            Core::Parses {
                transferable,
                burn_enabled,
            } => {
                let ported = match whole {
                    Ok(ported) => ported,
                    Err(e) => panic!("{}: the port refuses: {}", p.name, e.0),
                };
                assert_eq!(
                    (ported.transferable, ported.burn_enabled),
                    (transferable, burn_enabled),
                    "{}",
                    p.name
                );
                if p.bytes.len() as u64 > MAX_POLICY_BYTES {
                    assert_eq!(ours.map_err(|e| e.0), Err(OVER), "{}", p.name);
                    assert_eq!(fact, None, "{}", p.name);
                    over.push(p.name);
                    continue;
                }
                let commit = h(TAG_POLICY, &[p.bytes]);
                assert_eq!(
                    ours.map_err(|e| e.0),
                    Ok(Parsed {
                        commit,
                        transferable,
                        burn_enabled
                    }),
                    "{}",
                    p.name
                );
                assert_eq!(
                    fact,
                    Some(facts::policy(&commit, transferable, burn_enabled)),
                    "{}",
                    p.name
                );
                parsed[usize::from(transferable) * 2 + usize::from(burn_enabled)] += 1;
            }
            Core::Refused => {
                assert_eq!(
                    ours.map_err(|e| e.0),
                    Err("TokenPolicyDoesNotParse"),
                    "{}: Core says {}",
                    p.name,
                    p.verdict
                );
                assert_eq!(whole.map_err(|e| e.0), Err("TokenPolicyDoesNotParse"), "{}", p.name);
                assert_eq!(fact, None, "{}", p.name);
                refused += 1;
            }
        }
    }
    println!(
        "{} policies: {} parse (neither {}, burn only {}, transferable only {}, both {}), {refused} refused, \
         {over:?} longer than a storage object",
        list.len(),
        parsed.iter().sum::<usize>(),
        parsed[0],
        parsed[1],
        parsed[2],
        parsed[3]
    );
    assert!(parsed.iter().all(|&n| n >= 2), "{parsed:?}");
    assert_eq!(over, ["policy_of_1048577_bytes"]);
    // The four facts of one commit differ, and a fact names its commit.
    let commit = h(TAG_POLICY, &[list[0].bytes]);
    let four: Vec<_> = [(false, false), (false, true), (true, false), (true, true)]
        .iter()
        .map(|&(t, b)| facts::policy(&commit, t, b))
        .collect();
    for (i, a) in four.iter().enumerate() {
        assert!(four[..i].iter().all(|b| a != b));
        assert_ne!(*a, facts::policy(&h(TAG_POLICY, &[list[1].bytes]), i >= 2, i % 2 == 1));
    }
}

/// Where a cut is tried inside a run `[first, end)`: every byte of a short run; of a long one, beside its ends, in
/// its middle, and at and beside the block and chunk boundaries of the commit's stream and of a signer key's own.
fn run_cuts(at_start: &State, kind: Run, first: u64, end: u64) -> Vec<u64> {
    if end - first <= 300 {
        return (first + 1..end).collect();
    }
    let mid = (first + end) / 2;
    let mut at: Vec<u64> = (1..=5).flat_map(|d| [first + d, end - d, mid - 2 + d]).collect();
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
    at.extend((1..40).map(|i| first + i * (end - first) / 40 + i % 7));
    at.retain(|&c| first < c && c < end);
    at.sort_unstable();
    at.dedup();
    at
}

/// The cuts tried of a policy the read accepts: after every step, and inside every run.
fn tried_cuts(policy: &[u8]) -> Vec<u64> {
    let c = cuts(policy).expect("the read accepts the policy");
    let mut at = c.steps.clone();
    for &(kind, first, end) in &c.runs {
        let mut s = State::start();
        s.run_to(policy, Some(first)).expect("the run's start is a cut");
        at.extend(run_cuts(&s, kind, first, end));
    }
    at.sort_unstable();
    at.dedup();
    at
}

/// The policy's bytes before `cut` replaced: what a read that continues from a state at `cut` is given when it is
/// to be shown to read nothing before the cut.
fn without_the_bytes_before(policy: &[u8], cut: u64) -> Vec<u8> {
    let mut b = policy.to_vec();
    for x in &mut b[..cut as usize] {
        *x = 0xA5;
    }
    b
}

/// The read stopped at a cut and continued from the state it stopped in, over bytes that hold nothing before the
/// cut, ends as the read of the whole does: the state at a cut carries all the read needs of what came before.
/// Every policy Core parses, cut after every step and inside every run, and cut twice.
#[test]
fn the_read_is_the_same_at_every_cut() {
    let (mut cut_policies, mut tried, mut inside) = (0, 0usize, [0usize; 7]);
    for p in policies()
        .iter()
        .filter(|p| p.core != Core::Refused && p.bytes.len() as u64 <= MAX_POLICY_BYTES)
    {
        let whole = read(p.bytes).expect("Core parses it");
        let at = tried_cuts(p.bytes);
        assert!(at.len() >= 9, "{}", p.name);
        let runs = cuts(p.bytes).expect("read").runs;
        for &c in &at {
            let mut s = State::start();
            if let Err(e) = s.run_to(p.bytes, Some(c)) {
                panic!("{} to {c}: {}", p.name, e.0);
            }
            assert_eq!(s.p, c);
            if let Some((kind, ..)) = runs.iter().find(|(_, first, end)| *first < c && c < *end) {
                assert_eq!((s.at, s.run_kind), (At::Run, *kind), "{} at {c}", p.name);
                inside[*kind as usize] += 1;
            }
            let rest = without_the_bytes_before(p.bytes, c);
            if let Err(e) = s.run_to(&rest, None) {
                panic!("{} from {c}: {}", p.name, e.0);
            }
            assert_eq!(s.finish().map_err(|e| e.0), Ok(whole), "{} cut at {c}", p.name);
            tried += 1;
        }
        // Three segments: every cut with the one a third of the list further on.
        for (i, &c1) in at.iter().enumerate() {
            let c2 = at[(i + at.len() / 3 + 1) % at.len()];
            let (c1, c2) = (c1.min(c2), c1.max(c2));
            if c1 == c2 {
                continue;
            }
            let mut s = State::start();
            s.run_to(p.bytes, Some(c1)).expect("the first cut");
            s.run_to(&without_the_bytes_before(p.bytes, c1), Some(c2))
                .expect("the second cut");
            s.run_to(&without_the_bytes_before(p.bytes, c2), None).expect("the end");
            assert_eq!(
                s.finish().map_err(|e| e.0),
                Ok(whole),
                "{} cut at {c1} and {c2}",
                p.name
            );
            tried += 1;
        }
        cut_policies += 1;
    }
    println!(
        "{cut_policies} policies, {tried} reads in two or three pieces; cuts inside a signer's key {}, the ticker \
         {}, the alias {}, the description {}, the icon {}, the allowlist {}",
        inside[1], inside[2], inside[3], inside[4], inside[5], inside[6]
    );
    assert!(inside[1..].iter().all(|&n| n >= 100), "{inside:?}");
}

/// A policy Core refuses is refused however its read is cut: at every place the read can stop before its refusal,
/// the read continued from there refuses too.
#[test]
fn a_refused_policy_is_refused_at_every_cut() {
    let (mut refused, mut stops) = (0, 0usize);
    for p in policies().iter().filter(|p| p.core == Core::Refused) {
        // The places the read stops at before it refuses: after each step it takes, and inside each run it begins.
        let mut s = State::start();
        let mut at = Vec::new();
        loop {
            let before = s.clone();
            match s.step(p.bytes, Hint::default()) {
                Ok(Op::Run { .. }) => {
                    let (first, end) = (before.p, s.p);
                    at.extend(run_cuts(&before, before.run_kind, first, end));
                    at.push(end);
                }
                Ok(_) => at.push(s.p),
                Err(_) => {
                    // A run the read refuses in: the cuts before the byte it refuses.
                    if before.at == At::Run {
                        let end = (before.p + before.run).min(p.bytes.len() as u64);
                        at.extend(run_cuts(&before, before.run_kind, before.p, end));
                    }
                    break;
                }
            }
            assert!(!s.done(), "{}: the read accepts what Core refuses", p.name);
        }
        at.sort_unstable();
        at.dedup();
        for &c in &at {
            let mut s = State::start();
            let stopped = s.run_to(p.bytes, Some(c));
            let outcome = stopped.and_then(|_| s.run_to(&without_the_bytes_before(p.bytes, c), None));
            assert_eq!(
                outcome.map_err(|e| e.0),
                Err("TokenPolicyDoesNotParse"),
                "{} cut at {c}",
                p.name
            );
            stops += 1;
        }
        refused += 1;
    }
    println!("{refused} refused policies, refused at each of {stops} cuts");
    assert!(refused >= 117 && stops >= 1_000);
}

/// A piece of a run is one of its bytes at least and no more than are left; nothing is read past the end.
#[test]
fn a_piece_of_a_run_is_within_the_run() {
    let list = policies();
    let p = list.iter().find(|p| p.name == "description_text").expect("the policy");
    let c = cuts(p.bytes).expect("read");
    let &(_, first, end) = c
        .runs
        .iter()
        .find(|(kind, ..)| *kind == Run::Description)
        .expect("a description");
    let mut s = State::start();
    s.run_to(p.bytes, Some(first)).expect("the run's start");
    assert_eq!((s.at, s.run, s.run_kind), (At::Run, end - first, Run::Description));
    for take in [0, end - first + 1] {
        let refused = s.clone().step(p.bytes, Hint { take: Some(take) });
        assert_eq!(
            refused.map_err(|e| e.0),
            Err("a piece of a run is one of its bytes at least, and no more than are left")
        );
    }
    assert_eq!(
        s.clone().step(p.bytes, Hint { take: Some(1) }),
        Ok(Op::Run {
            kind: Run::Description,
            take: 1,
            end: false
        })
    );
    let mut done = s.clone();
    done.run_to(p.bytes, None).expect("the end");
    assert_eq!(
        done.step(p.bytes, Hint::default()).map_err(|e| e.0),
        Err("the token policy is read")
    );
    assert_eq!(
        s.finish().map_err(|e| e.0),
        Err("the token policy is not read to its end")
    );
}

/// The longest policy read is a storage object's length; one byte longer is refused for its length, before a byte
/// of it is read, though Core parses it.
#[test]
fn the_only_length_refused_is_a_storage_objects() {
    let list = policies();
    let named = |name: &str| list.iter().find(|p| p.name == name).expect("the policy");
    let (at, past) = (named("policy_of_1048576_bytes"), named("policy_of_1048577_bytes"));
    assert_eq!(at.bytes.len() as u64, MAX_POLICY_BYTES);
    assert_eq!(past.bytes.len() as u64, MAX_POLICY_BYTES + 1);
    assert!(matches!(
        at.core,
        Core::Parses {
            transferable: true,
            burn_enabled: true
        }
    ));
    assert_eq!(past.core, at.core);
    assert!(read(at.bytes).is_ok());
    assert_eq!(
        State::start().step(past.bytes, Hint::default()).map_err(|e| e.0),
        Err(OVER)
    );
}
