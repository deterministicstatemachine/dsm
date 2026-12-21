//! The stream read of successor evidence (`successor_stream`) against today's readers, at every cut it supports, and
//! against DSM Core's own verdicts on mutated evidence.
//!
//! The vectors are Core's: every kept vector that holds successor evidence, and
//! `shape_successor_mutations.bin` / `shape_token_policies.bin`, which
//! `dsm/tests/economic_successor_mutations.rs` writes with Core's verdict beside each variant's bytes.

use std::collections::BTreeMap;

use vault_step::econ::{self, vector_fields};
use vault_step::econ_final_program::{
    credit_successor_fact_of, faucet_successor_fact_of, successor_fact_of, successor_tail,
};
use vault_step::reference::D32;
use vault_step::spx::PK_BYTES;
use vault_step::successor_stream::{
    self as stream, At, Hash, Hint, MAX_EVIDENCE_BYTES, Op, Operation, Run, State, Summary, Tail, cuts, read,
};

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
const POLICIES: &[u8] = vector!("shape_token_policies.bin").1;

const SUCCESSOR_NS: &[u8] = b"DSM/economic-dsm-successor-evidence/v1";

/// Successor evidence of a vector, and a register it is read for.
struct Case {
    name: String,
    evidence: &'static [u8],
    genesis: D32,
    device: D32,
    key: [u8; PK_BYTES],
}

fn d32(fields: &BTreeMap<&str, &[u8]>, name: &str) -> D32 {
    fields[name].try_into().expect("a 32-byte field")
}

fn key(fields: &BTreeMap<&str, &[u8]>, name: &str) -> [u8; PK_BYTES] {
    fields[name].try_into().expect("a 64-byte key")
}

/// Every successor evidence of every vector, with the register (or, in a credit vector, each of its two registers)
/// it is read for.
fn cases() -> Vec<Case> {
    let mut out = Vec::new();
    for &(file, bytes) in VECTORS {
        let fields: BTreeMap<&'static str, &'static [u8]> = vector_fields(bytes).expect("the vector's fields");
        if fields.contains_key("objects") {
            // A credit vector: two registers, each named by its first claim, and the objects their steps published.
            let registers: Vec<(&str, D32, D32, [u8; PK_BYTES])> = ["a", "b"]
                .into_iter()
                .map(|r| {
                    let (claim, _) =
                        econ::claim(fields[format!("{r}_claim_1").as_str()]).expect("the register's claim");
                    assert_eq!(claim.genesis, d32(&fields, &format!("{r}_genesis")));
                    assert_eq!(claim.device, d32(&fields, &format!("{r}_device")));
                    (r, claim.genesis, claim.device, claim.key)
                })
                .collect();
            let mut i = 0;
            while let Some(ns) = fields.get(format!("obj{i}_ns").as_str()) {
                if *ns == SUCCESSOR_NS {
                    for &(r, genesis, device, key) in &registers {
                        out.push(Case {
                            name: format!("{file} obj{i} for {r}"),
                            evidence: fields[format!("obj{i}_bytes").as_str()],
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
            // The debit vectors hold one register for every step; a shape vector names one beside each step.
            let (genesis, device, ak) = if fields.contains_key("genesis") {
                ("genesis".to_string(), "device".to_string(), "ak".to_string())
            } else {
                (
                    format!("{variant}genesis"),
                    format!("{variant}device"),
                    format!("{variant}ak"),
                )
            };
            out.push(Case {
                name: format!("{file} {name}"),
                evidence,
                genesis: d32(&fields, &genesis),
                device: d32(&fields, &device),
                key: key(&fields, &ak),
            });
        }
    }
    out
}

fn facts_new(c: &Case) -> [Option<D32>; 3] {
    [
        stream::successor_fact(c.evidence, &c.genesis, &c.device, &c.key),
        stream::credit_successor_fact(c.evidence, &c.genesis, &c.device, &c.key),
        stream::faucet_successor_fact(c.evidence, &c.genesis, &c.device, &c.key),
    ]
}

fn facts_today(c: &Case) -> [Option<D32>; 3] {
    [
        successor_fact_of(c.evidence, &c.genesis, &c.device, &c.key),
        credit_successor_fact_of(c.evidence, &c.genesis, &c.device, &c.key),
        faucet_successor_fact_of(c.evidence, &c.genesis, &c.device, &c.key),
    ]
}

/// On every existing vector the stream read agrees with today's readers: where one of them reads the evidence, the
/// stream reads the same values; where one of them produces a fact, the stream's is the same fact; and the stream
/// reads every evidence of the vectors (all of which Core accepted), the token creation's as a creation (its own
/// fact, `create_successor_fact`, and none of the other three).
#[test]
fn the_stream_read_agrees_with_todays_readers_on_every_vector() {
    let cases = cases();
    let (mut debit, mut faucet, mut pair) = (0, 0, 0);
    let (mut same_fact, mut new_fact) = (0, 0);
    let mut only_new = Vec::new();
    for c in &cases {
        let new = read(c.evidence);
        if c.name.contains("shape_1_9_token.bin create_successor") {
            // `Operation::CreateToken`: Core accepts it; today's readers do not read it and the stream reads it as a
            // creation, with no debit's, credit's or faucet claim's fact, only the creation's.
            let summary = new.as_ref().unwrap_or_else(|e| panic!("{}: the stream refuses a creation: {}", c.name, e.0));
            assert!(matches!(summary.operation, Operation::CreateToken { .. }), "{}", c.name);
            assert_eq!(facts_today(c), [None; 3]);
            assert_eq!(facts_new(c), [None; 3]);
            assert!(stream::create_successor_fact(c.evidence, &c.genesis, &c.device, &c.key).is_some(), "{}", c.name);
            continue;
        }
        let new = match new {
            Ok(summary) => summary,
            Err(e) => panic!("{}: Core accepted this evidence, the stream refuses: {}", c.name, e.0),
        };

        // `econ::successor` refuses a transfer to the device it is read for (a credit); it reads the device for
        // nothing else but that and the signing digest. Read for the register when the transfer is not to it.
        if let Ok((s, sig)) = econ::successor(c.evidence, &c.genesis, &c.device) {
            debit += 1;
            let Operation::Transfer {
                to_device,
                amount,
                to_genesis,
                policy_commit,
                tail,
                policy_at,
                policy_len,
                ..
            } = new.operation
            else {
                panic!("{}: a transfer", c.name)
            };
            assert_eq!(
                (to_device, to_genesis, amount, policy_commit),
                (s.to_device, s.to_genesis, s.amount, s.policy_commit),
                "{}",
                c.name
            );
            assert_eq!(
                (new.addr, new.c_dsm_plus, new.operation_digest),
                (s.addr, s.c_dsm_plus, s.operation_digest)
            );
            assert_eq!(stream::signed(&new, &c.genesis, &c.device), s.sign_digest);
            assert_eq!(stream::signature(c.evidence, &new), sig);
            // The carried policy: the bytes the operation's commit names (the native one's, or the created token's).
            let carried = &c.evidence[policy_at as usize..(policy_at + policy_len) as usize];
            assert_eq!(vault_step::reference::h(econ::TAG_POLICY, &[carried]), policy_commit, "{}", c.name);
            if policy_commit == vault_step::reference::h(econ::TAG_POLICY, &[&econ::ERA_POLICY]) {
                assert_eq!(carried, econ::ERA_POLICY.as_slice());
            }
            // The tail the evidence's length says it has, where `successor_tail` knows the length.
            match successor_tail(c.evidence) {
                Some(0) => assert_eq!(tail, Tail::Absent, "{}", c.name),
                Some(t) => assert_eq!(
                    (tail, t as u64),
                    (Tail::OnlineChecked, stream::TAIL_BYTES),
                    "{}",
                    c.name
                ),
                None => {}
            }
        }
        if let Ok((s, sig)) = econ::faucet_successor(c.evidence, &c.genesis, &c.device) {
            faucet += 1;
            assert_eq!(
                new.operation,
                Operation::FaucetClaim {
                    reserve_id: s.reserve_id,
                    generation: s.generation
                },
                "{}",
                c.name
            );
            assert_eq!(
                (new.addr, new.c_dsm_plus, new.operation_digest),
                (s.addr, s.c_dsm_plus, s.operation_digest)
            );
            assert_eq!(stream::signed(&new, &c.genesis, &c.device), s.sign_digest);
            assert_eq!(stream::signature(c.evidence, &new), sig);
        }
        if let Ok((parent, c_plus)) = econ::successor_pair(c.evidence) {
            pair += 1;
            assert_eq!((new.embedded_parent, new.c_dsm_plus), (parent, c_plus), "{}", c.name);
        }

        let (today, now) = (facts_today(c), facts_new(c));
        for (kind, (t, n)) in ["successor", "credit_successor", "faucet_successor"]
            .into_iter()
            .zip(today.into_iter().zip(now))
        {
            match (t, n) {
                (Some(t), n) => {
                    assert_eq!(Some(t), n, "{}: the {kind} fact", c.name);
                    same_fact += 1;
                }
                (None, Some(_)) => {
                    new_fact += 1;
                    only_new.push(format!("{} ({kind})", c.name));
                }
                (None, None) => {}
            }
        }
        // At most one role: a debit's, a credit's or a faucet claim's.
        assert!(now.iter().flatten().count() <= 1, "{}", c.name);
    }
    println!(
        "{} evidences read; econ::successor read {debit}, econ::faucet_successor {faucet}, econ::successor_pair {pair}; \
         {same_fact} facts equal to today's; {new_fact} facts where today's readers produce none:",
        cases.len()
    );
    for name in &only_new {
        println!("  {name}");
    }
    // The floors are the kept vectors' counts (55 evidences, 5 faucet claims, 27 facts equal to today's): shapes 6
    // and 7 (authority evidence) and shape 8's variants of another directory entry are no longer kept, since no
    // economic proof reads authority evidence or a release's own segments.
    assert!(debit >= 20 && faucet >= 5 && pair >= 30 && same_fact >= 27);
    // The layouts today's fact functions have no program for, which Core accepted as debits: the operation's own
    // signature field empty and of seven bytes, entropy absent, of 31 and of 64 bytes, an encapsulated part of 32
    // and of 1,088 bytes, and a transfer of a created token.
    for wanted in [
        "shape_2_operation_signature.bin empty_successor (successor)",
        "shape_2_operation_signature.bin seven_successor (successor)",
        "shape_3_entropy.bin none_successor (successor)",
        "shape_3_entropy.bin short_successor (successor)",
        "shape_3_entropy.bin long_successor (successor)",
        "shape_4_encapsulated.bin small_successor (successor)",
        "shape_4_encapsulated.bin kem_successor (successor)",
        "shape_1_9_token.bin send_successor (successor)",
    ] {
        assert!(only_new.iter().any(|n| n == wanted), "no fact for {wanted}");
    }
    assert_eq!(only_new.len(), 8, "{only_new:?}");
}

/// The evidences of the vectors, each once.
fn evidences() -> Vec<(String, &'static [u8])> {
    let mut seen = std::collections::BTreeSet::new();
    cases()
        .into_iter()
        .filter(|c| read(c.evidence).is_ok() && seen.insert(c.evidence))
        .map(|c| (c.name, c.evidence))
        .collect()
}

/// The read to its end from `state`, the runs taken whole.
fn to_the_end(mut state: State, b: &[u8]) -> State {
    state.run_to(b, None).expect("the read continues to the end");
    state
}

/// Positions of a run (`first..end`) a cut is tried at: every one of a short run; of a long one, those around its
/// ends, around each 64-byte and 1,024-byte boundary of the evidence's first 4,300 bytes of it, and one in every 997.
fn run_cuts(first: u64, end: u64) -> Vec<u64> {
    if end - first <= 2_200 {
        return (first + 1..end).collect();
    }
    let mut at: Vec<u64> = (first + 1..first + 200).chain(end - 200..end).collect();
    at.extend((first + 200..first + 4_300).filter(|p| (p - first) % 64 <= 1 || (p - first) % 64 == 63));
    at.extend((first..end).step_by(997).skip(1));
    at.sort_unstable();
    at.dedup();
    at
}

/// The same result at every cut: the state the read reaches at a cut does not depend on how the bytes before it
/// were cut, and from every cut the read ends in the state the uncut read ends in.
#[test]
fn the_read_is_the_same_at_every_cut() {
    let (mut step_cuts, mut run_cut_count, mut walked) = (0u64, 0u64, 0u64);
    for (name, b) in evidences() {
        let whole = to_the_end(State::start(), b);
        let summary = whole.finish().expect("the summary");
        assert_eq!(Ok(&summary), read(b).as_ref(), "{name}");
        let cuts = cuts(b).expect("the cuts");

        // Every run a byte at a time (a signer key 16 bytes at a time: it is cut only between its chunks): each
        // position inside a run is a cut, and the state after the run is the state after the run taken whole.
        let mut s = State::start();
        let mut one = State::start();
        while !s.done() {
            if s.at == At::Run {
                let (kind, n) = (s.run_kind, s.run);
                assert_eq!(s, one, "{name}");
                let piece = if kind == Run::Key { 16 } else { 1 };
                let mut left = n;
                while left != 0 {
                    let t = left.min(piece);
                    let op = one.step(b, Hint { take: Some(t) }).expect("a piece of a run");
                    assert!(matches!(op, Op::Run { kind: k, take, .. } if k == kind && take == t));
                    left -= t;
                    walked += 1;
                }
                s.step(b, Hint::default()).expect("the run whole");
            } else {
                s.step(b, Hint::default()).expect("a step");
                one.step(b, Hint::default()).expect("a step");
            }
            assert_eq!(s, one, "{name} at {}", s.p);
        }
        assert_eq!(s, whole);

        // A cut after every step.
        for &at in &cuts.steps {
            let mut head = State::start();
            assert_eq!(
                head.run_to(b, Some(at)).map(|_| head.p).map_err(|e| e.0),
                Ok(at),
                "{name}: a cut at {at}"
            );
            assert_eq!(to_the_end(head, b), whole, "{name}: cut at {at}");
            step_cuts += 1;
        }
        // Cuts inside each run, and a second cut after the first.
        for &(kind, first, end) in &cuts.runs {
            assert_ne!(kind, Run::None);
            // A signer key is cut only between its 16-byte chunks: a cut elsewhere is refused.
            let key = kind == Run::Key;
            if key && end - first > 1 {
                let mut head = State::start();
                assert!(head.run_to(b, Some(first + 1)).is_err(), "{name}: a key cut off its chunks");
            }
            for at in run_cuts(first, end).into_iter().filter(|at| !key || (at - first) % 16 == 0) {
                let mut head = State::start();
                assert_eq!(
                    head.run_to(b, Some(at)).map(|_| ()).map_err(|e| e.0),
                    Ok(()),
                    "{name}: a cut at {at}"
                );
                assert_eq!((head.p, head.at, head.run), (at, At::Run, end - at));
                let mut second = head.clone();
                assert_eq!(to_the_end(head, b), whole, "{name}: cut at {at}");
                let then = if key { at + (end - at) / 32 * 16 } else { at + (end - at) / 2 };
                second.run_to(b, Some(then)).expect("a second cut in the run");
                assert_eq!(to_the_end(second, b), whole, "{name}: cuts at {at} and {then}");
                run_cut_count += 1;
            }
        }

        // No cut inside a step: within a 32-byte field, a key and its length, or the device's signature field.
        let field_8 = summary.signature_at;
        for at in [
            1,
            2,
            33,
            35,
            field_8 - 1,
            field_8,
            field_8 + 1,
            field_8 + 30_000,
            b.len() as u64 - 1,
        ] {
            assert!(!cuts.steps.contains(&at) && cuts.runs.iter().all(|&(_, f, e)| at <= f || at >= e));
            let mut head = State::start();
            assert_eq!(
                head.run_to(b, Some(at)).map_err(|e| e.0),
                Err("no cut there"),
                "{name}: {at}"
            );
        }
        // And none after the end: the read ends where the evidence does.
        let mut head = State::start();
        assert!(head.run_to(b, Some(b.len() as u64)).is_ok() && head.done());
        assert!(head.step(b, Hint::default()).is_err());
    }
    println!(
        "{step_cuts} cuts between steps, {run_cut_count} cuts inside runs, {walked} run bytes walked one at a time"
    );
    assert!(step_cuts > 400 && run_cut_count > 10_000);
}

/// A piece of a run is one byte at least and no more than the run has left.
#[test]
fn a_piece_of_a_run_is_within_the_run() {
    let (_, b) = evidences().into_iter().next().expect("an evidence");
    let mut s = State::start();
    while s.at != At::Run {
        s.step(b, Hint::default()).expect("a step");
    }
    let left = s.run;
    for take in [0, left + 1, u64::MAX] {
        assert!(s.clone().step(b, Hint { take: Some(take) }).is_err(), "{take}");
    }
    assert!(s.clone().step(b, Hint { take: Some(left) }).is_ok());
}

struct Variant {
    name: String,
    successor: &'static [u8],
    verdict: String,
}

fn mutations() -> (D32, D32, [u8; PK_BYTES], Vec<Variant>) {
    let fields: BTreeMap<&'static str, &'static [u8]> = vector_fields(MUTATIONS).expect("the vector's fields");
    let n = u64::from_be_bytes(fields["variants"].try_into().expect("a count"));
    let text = |name: String| String::from_utf8(fields[name.as_str()].to_vec()).expect("text");
    let variants = (0..n)
        .map(|i| Variant {
            name: text(format!("v{i}_name")),
            successor: fields[format!("v{i}_successor").as_str()],
            verdict: text(format!("v{i}_verdict")),
        })
        .collect();
    (
        d32(&fields, "genesis"),
        d32(&fields, "device"),
        key(&fields, "ak"),
        variants,
    )
}

/// Verdict for verdict with Core: the stream read, with the device's signature verified, produces the debit's
/// successor fact for exactly the mutated evidences Core's `validate_peer_step` accepted, and refuses the others,
/// whole and with every run taken a byte at a time.
#[test]
fn the_stream_read_agrees_with_core_verdict_for_verdict() {
    let (genesis, device, key, variants) = mutations();
    assert!(variants.len() >= 44);
    let (mut accepted, mut refused) = (0, 0);
    for v in &variants {
        let core = match v.verdict.as_str() {
            "accepted" => true,
            refusal if refusal.starts_with("refused: ") => false,
            other => panic!("{}: not a verdict: {other}", v.name),
        };
        let whole = read(v.successor);
        let fact = stream::successor_fact(v.successor, &genesis, &device, &key);
        println!(
            "{:34} {:7} bytes  Core: {:8}  stream: {}",
            v.name,
            v.successor.len(),
            if core { "accepted" } else { "refused" },
            match (&whole, fact) {
                (Ok(_), Some(_)) => "accepted".to_string(),
                (Ok(_), None) => "refused: the device's signature does not verify".to_string(),
                (Err(e), _) => format!("refused: {}", e.0),
            }
        );
        assert_eq!(fact.is_some(), core, "{}: Core says {}", v.name, v.verdict);
        // Neither of the other roles: the transfer is to another device.
        assert_eq!(
            stream::credit_successor_fact(v.successor, &genesis, &device, &key),
            None,
            "{}",
            v.name
        );
        assert_eq!(
            stream::faucet_successor_fact(v.successor, &genesis, &device, &key),
            None,
            "{}",
            v.name
        );

        // The same with every run a byte at a time (a signer key 16 bytes at a time).
        let mut s = State::start();
        let pieces = loop {
            if s.done() {
                break s.finish();
            }
            let take = (s.at == At::Run).then_some(if s.run_kind == Run::Key { s.run.min(16) } else { 1 });
            if let Err(e) = s.step(v.successor, Hint { take }) {
                break Err(e);
            }
        };
        match (&whole, &pieces) {
            (Ok(a), Ok(b)) => assert_eq!(a, b, "{}", v.name),
            // The policy's parse is the whole read's last check, after the stream's.
            (Err(e), Ok(_)) => assert!(
                e.0 == "TokenPolicyDoesNotParse" || e.0 == "TokenNotTransferable",
                "{}",
                v.name
            ),
            (Err(a), Err(b)) => assert_eq!(a.0, b.0, "{}", v.name),
            (Ok(_), Err(e)) => panic!("{}: refused in pieces only: {}", v.name, e.0),
        }
        if core {
            accepted += 1;
        } else {
            refused += 1;
        }
    }
    println!("{accepted} accepted by both, {refused} refused by both");
    assert_eq!((accepted, refused), (14, variants.len() - 14));

    // The variants the task names are among them, with the verdict Core gave.
    let verdict = |name: &str| match variants.iter().find(|v| v.name == name) {
        Some(v) => v.verdict == "accepted",
        None => panic!("no variant {name}"),
    };
    for (name, core) in [
        ("signature_empty", true),
        ("signature_seven", true),
        ("signature_200000", true),
        ("entropy_none", true),
        ("entropy_31", true),
        ("entropy_64", true),
        ("entropy_70000", true),
        ("encapsulated_empty", true),
        ("encapsulated_32", true),
        ("online_checked", true),
        ("offline_bearer_required", false),
        ("entropy_length_not_minimal", false),
        ("fields_1_and_2_swapped", false),
        ("trailing_byte", false),
        ("policy_not_its_commit", false),
        ("recipient_31_bytes", false),
        ("device_signature_49855", false),
    ] {
        assert_eq!(verdict(name), core, "{name}");
    }
}

/// `parse_token_policy` as Core gives it on each kept policy: parses and lets the token move, parses and does not,
/// or does not parse.
#[test]
fn the_policy_parse_agrees_with_core_verdict_for_verdict() {
    let fields: BTreeMap<&'static str, &'static [u8]> = vector_fields(POLICIES).expect("the vector's fields");
    let n = u64::from_be_bytes(fields["policies"].try_into().expect("a count"));
    assert!(n >= 68);
    let (mut moves, mut stays, mut refused) = (0, 0, 0);
    for i in 0..n {
        let name = std::str::from_utf8(fields[format!("p{i}_name").as_str()]).expect("text");
        let bytes = fields[format!("p{i}_bytes").as_str()];
        let core = std::str::from_utf8(fields[format!("p{i}_verdict").as_str()]).expect("text");
        let ours = stream::parse_token_policy(bytes);
        let lets = stream::lets_a_transfer_move(bytes);
        match core {
            "parses: transferable" => {
                assert_eq!(ours.map(|p| p.transferable).map_err(|e| e.0), Ok(true), "{name}");
                assert!(lets.is_ok(), "{name}");
                moves += 1;
            }
            "parses: not transferable" => {
                assert_eq!(ours.map(|p| p.transferable).map_err(|e| e.0), Ok(false), "{name}");
                assert_eq!(lets.map_err(|e| e.0), Err("TokenNotTransferable"), "{name}");
                stays += 1;
            }
            refusal if refusal.starts_with("refused: ") => {
                assert_eq!(
                    ours.map_err(|e| e.0),
                    Err("TokenPolicyDoesNotParse"),
                    "{name}: Core says {refusal}"
                );
                assert_eq!(lets.map_err(|e| e.0), Err("TokenPolicyDoesNotParse"), "{name}");
                refused += 1;
            }
            other => panic!("{name}: not a verdict: {other}"),
        }
    }
    println!("{moves} parse and let the token move, {stays} parse and do not, {refused} do not parse");
    assert_eq!(
        stream::parse_token_policy(&econ::ERA_POLICY)
            .map(|p| p.transferable)
            .map_err(|e| e.0),
        Ok(true)
    );
}

/// The stream's digest is BLAKE3's, however the bytes arrive, up to the longest message a successor stream hashes:
/// the address's 39-byte prefix and 1,048,576 bytes of evidence, 1,025 chunks, which eleven slots hold and ten do
/// not.
#[test]
fn the_stream_is_blake3_up_to_a_storage_objects_length() {
    let bytes: Vec<u8> = (0..MAX_EVIDENCE_BYTES as usize + 39)
        .map(|i| (i * 131 + i / 251) as u8)
        .collect();
    let lengths = [
        0usize, 1, 63, 64, 65, 127, 128, 129, 1023, 1024, 1025, 2047, 2048, 2049, 3072, 4097, 65_536, 65_537,
    ]
    .into_iter()
    .chain([1 << 20, (1 << 20) + 1, (1 << 20) + 38, (1 << 20) + 39]);
    for n in lengths {
        let want = *blake3::hash(&bytes[..n]).as_bytes();
        let mut whole = Hash::default();
        whole.absorb(&bytes[..n]);
        assert_eq!(whole.finalize(), want, "{n} bytes at once");
        let mut pieces = Hash::default();
        for piece in bytes[..n].chunks(61) {
            pieces.absorb(piece);
        }
        assert_eq!(pieces, whole, "{n} bytes in pieces");
    }
    // The 1,024th chunk is pushed once a byte follows it, into the eleventh slot: the first ten hold 1,023 chunks.
    let mut s = Hash::default();
    s.absorb(&bytes[..1 << 20]);
    assert_eq!((s.chunks, s.slots[10]), (1023, [0; 8]));
    assert!(s.slots[..10].iter().all(|slot| *slot != [0; 8]));
    s.absorb(&bytes[1 << 20..(1 << 20) + 1]);
    assert_eq!(s.chunks, 1024);
    assert!(s.slots[10] != [0; 8] && s.slots[..10].iter().all(|slot| *slot == [0; 8]));
}

/// The store's cap, where it is applied: evidence of one byte more than a storage object is refused before it is
/// read, and nothing shorter is refused for its length.
#[test]
fn the_only_length_refused_is_a_storage_objects() {
    let over = vec![0x0au8; MAX_EVIDENCE_BYTES as usize + 1];
    assert_eq!(
        State::start().step(&over, Hint::default()).map_err(|e| e.0),
        Err("successor evidence longer than a storage object (the store's cap, not the predicate's)")
    );
    // At the cap the first step reads: field 1's key and length, and its 32 bytes.
    assert_eq!(
        State::start().step(
            &[&[0x0a, 32][..], &over[..MAX_EVIDENCE_BYTES as usize - 2]].concat(),
            Hint::default()
        ),
        Ok(Op::Field(1))
    );
    // Core's verdicts hold the long shapes: an operation signature field of 200,000 bytes and entropy of 70,000,
    // which today's readers cap or have no layout for.
    let (genesis, device, key, variants) = mutations();
    for name in ["signature_200000", "entropy_70000"] {
        let v = variants.iter().find(|v| v.name == name).expect("the variant");
        assert_eq!(v.verdict, "accepted");
        let summary: Summary = read(v.successor).expect("the stream reads it");
        assert!(stream::successor_fact(v.successor, &genesis, &device, &key).is_some());
        assert!(matches!(
            summary.operation,
            Operation::Transfer { tail: Tail::Absent, .. }
        ));
    }
}
