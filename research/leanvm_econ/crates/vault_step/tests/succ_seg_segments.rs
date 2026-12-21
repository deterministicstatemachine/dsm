//! The successor read (`guests/succ_seg.py`, `ss_read`, as a transition's one proof calls it), run by the interpreter
//! on Core's own vectors: every successor evidence of every kept vector, and `shape_successor_mutations.bin`, which
//! `dsm/tests/economic_successor_mutations.rs` writes with Core's verdict beside each variant's bytes.
//!
//! - Every evidence the reference (`successor_stream`) reads and states a fact of is read in one segment, and the
//!   read states the reference's fact: of a debit's evidence the debit's fact or, named a credit, the credit's.
//! - Every evidence Core refused fails, but those whose only fault is Core's own check in the transition (the
//!   carried policy's, the device's signature) and bytes after the device's signature, which no read takes.
//! - A changed fact, another key or digest, a faucet claim named a credit and a piece longer than its run are
//!   refused.
//!
//! Until 2026-12-21 this file also ran the read cut into segments handed on by a state's digest, the planner's cuts
//! and the carried policy's parse; no proof takes them, and they are gone.
mod common;

use std::collections::{BTreeMap, BTreeSet};

use common::read::{entries, program, run, run_entries};
use lean_vm_core::cpu::{prove, verify};
use primitives::field::F128;
use vault_step::econ::{self, vector_fields};
use vault_step::econ_final_program::{
    credit_successor_fact_of, faucet_successor_fact_of, native_policy_commit, successor_fact_of,
};
use vault_step::program::{cells, gp};
use vault_step::reference::D32;
use vault_step::spx::PK_BYTES;
use vault_step::successor_seg_program::{Plan, Signer, arm, compressed, hashed};
use vault_step::successor_stream::{Operation, read};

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


/// Which of the three facts the read states of an evidence.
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

/// Evidence the reference reads and states a fact of: the digest its register signed, its form, the fact the read
/// states of it named as its form is (of a debit's evidence named a credit, `credit_successor`), and of a debit's
/// evidence the debit's fact (`facts::successor`).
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
            vault_step::successor_stream::successor_fact(e.bytes, &e.genesis, &e.device, &e.key),
        ),
        (
            Form::Credit,
            vault_step::successor_stream::credit_successor_fact(e.bytes, &e.genesis, &e.device, &e.key),
        ),
        (
            Form::Faucet,
            vault_step::successor_stream::faucet_successor_fact(e.bytes, &e.genesis, &e.device, &e.key),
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
    let signed = vault_step::successor_stream::signed(&summary, &e.genesis, &e.device);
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

/// Whether the evidence carries a transfer of a token other than the native one (the read hashes its carried policy
/// as it does the native one's, and Core checks it).
fn of_another_token(e: &[u8]) -> bool {
    match read(e).map(|s| s.operation) {
        Ok(Operation::Transfer { policy_commit, .. }) => policy_commit != native_policy_commit(),
        _ => false,
    }
}

/// Every evidence the reference states a fact of, each once: the vectors' and the mutations Core accepted (the read
/// states the fact of each); and of those, the ones of a token other than the native one.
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

/// The signer of an accepted evidence, named as its form is: a credit's own evidence and a debit's named a credit
/// state the credit's fact.
fn signer_of(a: &Accepted) -> Signer<'_> {
    Signer { key: &a.e.key, signed: &a.signed, credit: a.form != Form::Faucet }
}

fn plain() -> Accepted {
    let (e, verdict) = mutations().into_iter().find(|(e, _)| e.name == "plain").expect("the ordinary transfer");
    assert_eq!(verdict, "accepted");
    accepted(&e).expect("the reference's fact")
}

/// The ordinary transfer: named a debit, the read states the debit's fact (the reference's and today's); named a
/// credit, the credit's.
#[test]
fn the_ordinary_transfer_is_read() {
    let a = plain();
    assert_eq!(a.form, Form::Debit);
    assert_eq!(a.paid, successor_fact_of(a.e.bytes, &a.e.genesis, &a.e.device, &a.e.key));
    let paid = a.paid.expect("a debit's fact");
    let as_debit = Signer { credit: false, ..signer_of(&a) };
    let cost = run(a.e.bytes, &as_debit, Some(&paid)).expect("the debit's fact");
    let plan = Plan::transition(a.e.bytes);
    println!(
        "ordinary transfer: {} bytes, {} steps, cycles={} rows={:?} memory={}",
        a.e.bytes.len(),
        plan.steps.len(),
        cost.cycles,
        cost.rows,
        cost.memory
    );
    run(a.e.bytes, &signer_of(&a), Some(&a.fact)).expect("the credit's fact");
}

/// Every accepted evidence, of the native token and of another: the read states the reference's fact (and today's,
/// where today's functions state one), of a debit's evidence named a debit and named a credit. Every one is read in
/// one segment, `signature_200000` (an operation's own signature field of 200,000 bytes) too: no step reads that
/// field, so its whole chunks enter the digests as their chaining values (`ss_skip`).
#[test]
fn every_accepted_evidence_states_its_fact() {
    let (native, other) = all_accepted();
    let mut n = 0;
    for a in native.iter().chain(other.iter()) {
        let plan = Plan::transition(a.e.bytes);
        let cost = run(a.e.bytes, &signer_of(a), Some(&a.fact))
            .unwrap_or_else(|why| panic!("{}: {}", a.e.name, &why[..why.len().min(400)]));
        if let Some(paid) = a.paid {
            let as_debit = Signer { credit: false, ..signer_of(a) };
            run(a.e.bytes, &as_debit, Some(&paid))
                .unwrap_or_else(|why| panic!("{} named a debit: {}", a.e.name, &why[..why.len().min(400)]));
        }
        println!(
            "{:60} {:7} bytes {:?}: {} cycles, {} bytes hashed, {} compressed",
            a.e.name,
            a.e.bytes.len(),
            a.form,
            cost.cycles,
            hashed(a.e.bytes, &plan),
            compressed(a.e.bytes, &plan)
        );
        n += 1;
    }
    assert!(n >= 30, "{n}");
}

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
    assert_eq!(other.iter().map(|a| a.e.name.as_str()).collect::<Vec<_>>(), ["shape_1_9_token.bin send_successor"]);
}

/// The steps of the read (`Plan::transition`) for every evidence Core accepted: each under the read's cap of 63
/// (`ss_read`, `assert log(n) < 64`). (Evidence Core refuses may take more, `commitment_33_bytes` 79: the read
/// refuses it, `every_evidence_core_refuses_fails`.) Every run is one step (a run no step reads is skipped whole,
/// `ss_skip`, and a text is such a run), so the steps are the fields the operation has: a fixed list per kind, with a
/// loop only over escrow branches (at most 16, Core's `ESCROW_MAX_BRANCHES`) and funding policies (at most two,
/// `Image::funding`).
#[test]
fn every_transitions_read_is_under_the_step_cap() {
    let (native, other) = all_accepted();
    let mut most = (0usize, String::new());
    for a in native.iter().chain(other.iter()) {
        let steps = Plan::transition(a.e.bytes).steps.len();
        assert!(steps < 64, "{}: {steps} steps", a.e.name);
        if steps > most.0 {
            most = (steps, a.e.name.clone());
        }
    }
    println!("{} evidences, the most steps {} ({})", native.len() + other.len(), most.0, most.1);
}

/// Evidence at the store's cap (1,048,576 bytes, `long_successor.bin`, Core's producers, Core's verdict accepted): the
/// debit whose own signature field fills it, the faucet claim whose entropy fills it, and the credit's own transfer
/// whose signature field fills it. Each is read in one segment and states the reference's fact (the debit's named a
/// debit).
#[test]
fn evidence_at_the_store_cap_is_read() {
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
        let (signer, fact) = match a.paid {
            Some(paid) => (Signer { credit: false, ..signer_of(&a) }, paid),
            None => (signer_of(&a), a.fact),
        };
        let cost = run(e.bytes, &signer, Some(&fact))
            .unwrap_or_else(|why| panic!("{}: {}", e.name, &why[..why.len().min(400)]));
        let plan = Plan::transition(e.bytes);
        println!(
            "{:34} {:?}: {} bytes, {} hashed, {} compressed, {} cycles, rows {:?}",
            e.name,
            a.form,
            e.bytes.len(),
            hashed(e.bytes, &plan),
            compressed(e.bytes, &plan),
            cost.cycles,
            cost.rows
        );
    }
}

/// Every evidence Core refused, read whole, or refused before proving (evidence shorter than a signature). Each fails
/// but three kinds, each Core's own check in the transition: the carried policy's faults (`moved_token_policy`: the
/// policy is hashed with the evidence and not parsed, `SR_PAID`), the device's signature (hinted, not verified: the
/// receiver verifies it natively in Core), and bytes after the device's signature, which no read takes (the fact is
/// of the evidence without them, at another address).
#[test]
fn every_evidence_core_refuses_fails() {
    let controls: Vec<(Evidence, String)> = mutations().into_iter().filter(|(_, verdict)| verdict != "accepted").collect();
    assert!(controls.iter().all(|(_, v)| v.starts_with("refused: ")));
    assert_eq!(controls.len(), 31);
    let (mut stated, mut refused, mut before) = (Vec::new(), 0usize, Vec::new());
    for (e, verdict) in &controls {
        let end = Plan::transition(e.bytes).to;
        let signed = econ::substrate_sign_digest(&e.genesis, &e.device, &end.c_dsm_plus, &end.operation_digest);
        let signer = Signer { key: &e.key, signed: &signed, credit: false };
        let Some(w) = entries(e.bytes, &signer) else {
            println!("{:34} Core: {verdict}\n{:34} refused before proving", e.name, "");
            before.push(e.name.clone());
            continue;
        };
        match run_entries(w, None) {
            Ok(_) => {
                println!("{:34} Core: {verdict}\n{:34} the read states a fact", e.name, "");
                stated.push(e.name.clone());
            }
            Err(why) => {
                println!("{:34} Core: {verdict}\n{:34} the read refuses: {}", e.name, "", &why[..why.len().min(90)]);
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

/// A changed cell of the fact is refused.
#[test]
fn a_changed_fact_is_refused() {
    let a = plain();
    for at in [0, 15, 31] {
        let mut lie = a.fact;
        lie[at] ^= 1;
        assert!(run(a.e.bytes, &signer_of(&a), Some(&lie)).is_err(), "a lie at fact byte {at} taken");
    }
}

/// The fact names the key and the digest the signer gives (the receiver verifies the signature under them natively,
/// and the transition's merge compares the fact with the one it owes): another register's key, or a changed digest,
/// states another fact. A faucet claim has one form of fact: named a credit, the read refuses it.
#[test]
fn the_signer_is_the_facts() {
    let a = plain();
    let (native, _) = all_accepted();
    let other = native.iter().find(|b| b.e.key != a.e.key).expect("another register");
    run(a.e.bytes, &signer_of(&a), Some(&a.fact)).expect("the register's key and digest");
    let wrong_key = Signer { key: &other.e.key, ..signer_of(&a) };
    assert!(run(a.e.bytes, &wrong_key, Some(&a.fact)).is_err(), "another key taken");
    let mut digest = a.signed;
    digest[7] ^= 1;
    let wrong_digest = Signer { signed: &digest, ..signer_of(&a) };
    assert!(run(a.e.bytes, &wrong_digest, Some(&a.fact)).is_err(), "another digest taken");
    let claim = native.iter().find(|b| b.form == Form::Faucet).expect("a faucet claim");
    run(claim.e.bytes, &signer_of(claim), Some(&claim.fact)).expect("the claim");
    let as_credit = Signer { credit: true, ..signer_of(claim) };
    assert!(run(claim.e.bytes, &as_credit, None).is_err(), "a claim stated as a credit");
}

/// The form of a transfer's fact is the prover's to name, and the fact says which it is: the ordinary transfer (a
/// debit, to another device) named a credit states `facts::credit_successor` of the transfer's own recipient, amount
/// and token, which no register but that recipient's is owed; named a debit, `facts::successor`. Neither states the
/// other's.
#[test]
fn a_transfers_form_is_named_in_its_fact() {
    let a = plain();
    let s = read(a.e.bytes).expect("the reference reads it");
    let Operation::Transfer { to_device, amount, policy_commit, .. } = s.operation else {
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
    let as_debit = Signer { credit: false, ..signer_of(&a) };
    run(a.e.bytes, &signer_of(&a), Some(&credit)).expect("named a credit, the credit's fact");
    assert!(run(a.e.bytes, &signer_of(&a), Some(&paid)).is_err(), "named a credit, the debit's fact");
    run(a.e.bytes, &as_debit, Some(&paid)).expect("named a debit, the debit's fact");
    assert!(run(a.e.bytes, &as_debit, Some(&credit)).is_err(), "named a debit, the credit's fact");
}

/// A piece of a run is one byte at least and no more than the run has left: the operation's own signature field of
/// the ordinary transfer, its one piece taken as no bytes, or past the run.
#[test]
fn a_piece_of_a_run_is_within_the_run() {
    let a = plain();
    let plan = Plan::transition(a.e.bytes);
    let runs: Vec<_> = plan.steps.iter().filter(|s| s.arm == arm::RUN).collect();
    let piece = *runs.first().expect("a run");
    for take in [0, piece.take + 1, piece.take + 70_000] {
        let mut w = entries(a.e.bytes, &signer_of(&a)).expect("the hints");
        w.get_mut("ss_take").expect("the pieces")[0] = vec![gp(take)];
        assert!(run_entries(w, None).is_err(), "a piece of {take} bytes taken");
    }
}

/// The ordinary transfer's read through the prover: it proves and verifies, and what it costs.
#[test]
fn the_ordinary_transfer_proves() {
    let a = plain();
    let mut w = entries(a.e.bytes, &signer_of(&a)).expect("the hints");
    w.insert("t_fact".to_string(), vec![cells(&a.fact).to_vec()]);
    let witness: Vec<(String, Vec<Vec<F128>>)> = w.into_iter().collect();
    let public = [F128::new(0, 0); 2];
    let t = std::time::Instant::now();
    let (proof, stats) = prove(program(), &witness, public, 1).expect("the read proves");
    let prove_ms = t.elapsed().as_secs_f64() * 1e3;
    verify(program(), &public, &proof).expect("the proof verifies");
    println!(
        "ordinary transfer, proved: cycles={} rows={:?} committed={} memory_used={} proof_bytes={} prove_ms={prove_ms:.0}",
        stats.cycles,
        stats.table_heights,
        stats.total_committed,
        stats.memory_used,
        proof.to_bytes().len()
    );
}
