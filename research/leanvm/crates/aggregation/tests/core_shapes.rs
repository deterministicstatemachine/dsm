//! Research build: shapes DSM Core accepts, run through the reference and the guest prover on Core's own bytes.
//!
//! `dsm/tests/economic_acceptance_shapes.rs` builds each shape with Core's types and signing, asks Core's check of a
//! peer (`validate_peer_step`) for its verdict, and writes what Core accepted to `dsm/tests/vectors/shape_*.bin`.
//! Every object in those vectors passed Core's check end to end. Each test here reads one vector and records, for
//! every variant in it, three outcomes on the same bytes:
//!
//! - the step reference (`vault_step::econ::debit_step`, `faucet_step`, or the credit readers of
//!   `vault_step::econ_program`): `accepts`, or `refuses: ` and its own words;
//! - the fact function of the evidence's kind (`vault_step::econ_final_program::*_fact_of`): `a fact` or `no fact`;
//! - the guest prover on a facts leaf opening that evidence (`aggregate_economic_work` with `EconomicWork::Facts`):
//!   `proves the fact`, `proves another fact`, `not written: ` and the node's words when its witness writer returns
//!   before any proving, or `no proof` when the witness was written and proving failed.
//!
//! A test asserts what happens today, and its name says whether the two sides differ. Where the guest's outcome is
//! `not written`, it is the node's length check that refused, not a constraint of the program: the program has no
//! layout for that length at all.

use aggregation::{
    AggregateError, EconomicFacts, EconomicKind, EconomicMerge, EconomicStep, EconomicStepKind, EconomicWork,
    OutputClaims, aggregate_economic, aggregate_economic_work,
};
use isa::Prover;
use lean_vm_core::StableProver;
use vault_step::econ::{self, StepInputs};
use vault_step::econ_final_program as efp;
use vault_step::econ_program as ep;
use vault_step::spx::PK_BYTES;

type D32 = [u8; 32];
type Fields = std::collections::BTreeMap<&'static str, &'static [u8]>;

macro_rules! vector {
    ($name:literal) => {
        include_bytes!(concat!(
            "../../../../../dsm_client/deterministic_state_machine/dsm/tests/vectors/",
            $name
        ))
    };
}

const PLAIN: &[u8] = vector!("shape_0_plain_debit.bin");
const TOKEN: &[u8] = vector!("shape_1_9_token.bin");
const OPERATION_SIGNATURE: &[u8] = vector!("shape_2_operation_signature.bin");
const ENTROPY: &[u8] = vector!("shape_3_entropy.bin");
const ENCAPSULATED: &[u8] = vector!("shape_4_encapsulated.bin");
const CREDIT_ONLINE_CHECKED: &[u8] = vector!("shape_5_credit_online_checked.bin");
const AUTHORITY: &[u8] = vector!("shape_6_authority.bin");
const AUTHORITY_UNCONSULTED: &[u8] = vector!("shape_7_authority_unconsulted.bin");
const RELEASE: &[u8] = vector!("shape_8_release.bin");
const CREDIT_SAME: &[u8] = vector!("shape_credit_same_operation.bin");
const CREDIT_OTHER: &[u8] = vector!("shape_credit_other_operation.bin");

const NS_MANIFEST: &str = "DSM/economic-admission-manifest/v1";
const NS_SUCCESSOR: &str = "DSM/economic-dsm-successor-evidence/v1";

fn fields(vector: &'static [u8]) -> Fields {
    econ::vector_fields(vector).expect("a vector of named fields")
}

fn d32(bytes: &[u8]) -> D32 {
    bytes.try_into().expect("32 bytes")
}

/// One step of a step vector: what a peer reads of it, the device's key, the position its manifest binds its
/// authority at, and its release when it is a faucet claim.
struct Step {
    inputs: StepInputs<'static>,
    key: [u8; PK_BYTES],
    authority_position: D32,
    release: Option<&'static [u8]>,
}

fn step(f: &Fields, variant: &str) -> Step {
    let named = |name: &str| -> Option<&'static [u8]> { f.get(format!("{variant}_{name}").as_str()).copied() };
    let field = |name: &str| named(name).unwrap_or_else(|| panic!("the vector has no {variant}_{name}"));
    Step {
        inputs: StepInputs {
            network: f["network"],
            storage_set_id: d32(f["storage_set_id"]),
            genesis: d32(field("genesis")),
            device: d32(field("device")),
            position_prev: u64::from_be_bytes(field("position_prev").try_into().expect("a position")),
            root_prev: d32(field("root_prev")),
            claim: field("claim"),
            manifest: field("manifest"),
            witness: field("witness"),
            successor: field("successor"),
            authority: field("authority"),
        },
        key: field("ak").try_into().expect("a key"),
        authority_position: d32(field("authority_position")),
        release: named("release"),
    }
}

/// The length-delimited fields of a message as `prost` writes Core's successor evidence.
fn proto(mut bytes: &[u8]) -> Vec<(u8, &[u8])> {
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
        out.push((tag >> 3, value));
        bytes = after;
    }
    out
}

/// The digest the device signed in successor evidence of any operation (`substrate_sign_digest` of the register, the
/// evidence's C and its operation's digest), checked here: the signature in the evidence verifies under `key`. So
/// whatever the guest does with the evidence, it is not for a signature that fails.
fn signed_in(evidence: &[u8], genesis: &D32, device: &D32, key: &[u8; PK_BYTES]) -> D32 {
    let fields = proto(evidence);
    let one = |number: u8| {
        fields
            .iter()
            .find(|(n, _)| *n == number)
            .map(|(_, v)| *v)
            .expect("the field")
    };
    let operation_digest = vault_step::reference::h(econ::TAG_OPERATION_DIGEST, &[one(4)]);
    let signed = econ::substrate_sign_digest(genesis, device, &d32(one(7)), &operation_digest);
    assert!(
        vault_step::spx::verifies(key, &signed, one(8)),
        "the device signed the evidence"
    );
    signed
}

fn verdict<T>(checked: Result<T, econ::Refused>) -> String {
    match checked {
        Ok(_) => "accepts".into(),
        Err(econ::Refused(why)) => format!("refuses: {why}"),
    }
}

fn fact(fact: Option<D32>) -> &'static str {
    match fact {
        Some(_) => "a fact",
        None => "no fact",
    }
}

fn leaf_of() -> EconomicFacts {
    EconomicFacts {
        kids: vec![],
        authority: None,
        successor: None,
        credit_successor: None,
        faucet_successor: None,
        release: None,
        source: None,
        acceptance: None,
        given: None,
    }
}

/// The guest prover on one facts leaf: the list it states, or `not written: ` and the node's words when its witness
/// writer returns before any proving, or `no proof` when the witness was written and proving failed.
fn leaf_stating(facts: &EconomicFacts) -> Result<D32, String> {
    StableProver::init();
    match aggregate_economic_work::<StableProver>(&[], 1, EconomicWork::Facts(facts)) {
        Ok((claims, proof, stats)) => {
            assert!(proof.verify_economic(&claims), "the leaf's proof verifies");
            eprintln!(
                "a facts leaf proven: cycles={}, proof={} B",
                stats.cycles,
                proof.to_bytes().len()
            );
            Ok(claims.economic.expect("a facts node's statement").network)
        }
        Err(AggregateError::InvalidInput(why)) => Err(format!("not written: {why}")),
        Err(AggregateError::ProvingFailed) => Err("no proof".into()),
        Err(other) => panic!("the leaf: {other:?}"),
    }
}

/// The guest prover on one facts leaf. `expected` is the fact the leaf must state for the evidence to serve the step
/// that owes it.
fn leaf(facts: EconomicFacts, expected: Option<D32>) -> String {
    match leaf_stating(&facts) {
        Ok(stated) if expected.is_some_and(|f| stated == vault_step::facts::list(&[f])) => "proves the fact".into(),
        Ok(_) => "proves another fact".into(),
        Err(why) => why,
    }
}

/// A debit's row: the step reference, the successor fact function, the guest on the successor leaf.
fn debit_row(f: &Fields, variant: &str) -> [String; 4] {
    let s = step(f, variant);
    let i = &s.inputs;
    let signed = signed_in(i.successor, &i.genesis, &i.device, &s.key);
    let expected = efp::successor_fact_of(i.successor, &i.genesis, &i.device, &s.key);
    let facts = EconomicFacts {
        successor: Some((i.successor.to_vec(), s.key, signed)),
        ..leaf_of()
    };
    [
        variant.into(),
        verdict(econ::debit_step(i)),
        fact(expected).into(),
        leaf(facts, expected),
    ]
}

/// An authority's row: the step reference, the authority reference alone, the authority fact function, the guest on
/// the authority leaf.
fn authority_row(f: &Fields, variant: &str) -> [String; 5] {
    let s = step(f, variant);
    let i = &s.inputs;
    let alone = econ::authority(i.authority, &i.genesis, &i.device, &s.authority_position);
    let expected = efp::authority_fact_of(i.authority);
    let facts = EconomicFacts {
        authority: Some(i.authority.to_vec()),
        ..leaf_of()
    };
    [
        variant.into(),
        verdict(econ::debit_step(i)),
        verdict(alone),
        fact(expected).into(),
        leaf(facts, expected),
    ]
}

/// A faucet claim's row: the step reference, the release fact function, the guest on the release leaf, the faucet
/// successor fact function, the guest on the faucet successor leaf.
fn release_row(f: &Fields, variant: &str) -> [String; 6] {
    let s = step(f, variant);
    let i = &s.inputs;
    let envelope = s.release.expect("a faucet claim's release");
    let release = efp::release_fact_of(envelope, &i.storage_set_id);
    let signed = signed_in(i.successor, &i.genesis, &i.device, &s.key);
    let successor = efp::faucet_successor_fact_of(i.successor, &i.genesis, &i.device, &s.key);
    [
        variant.into(),
        verdict(econ::faucet_step(i, envelope)),
        fact(release).into(),
        leaf(
            EconomicFacts {
                release: Some(envelope.to_vec()),
                ..leaf_of()
            },
            release,
        ),
        fact(successor).into(),
        leaf(
            EconomicFacts {
                faucet_successor: Some((i.successor.to_vec(), s.key, signed)),
                ..leaf_of()
            },
            successor,
        ),
    ]
}

fn rows<const N: usize>(rows: &[[&str; N]]) -> Vec<[String; N]> {
    rows.iter().map(|row| row.map(String::from)).collect()
}

const NO_SUCCESSOR_LAYOUT: &str = "not written: successor evidence of another layout than the program's";
const NO_AUTHORITY_LAYOUT: &str = "not written: authority evidence of another layout than the program's";
const NO_RELEASE_LAYOUT: &str = "not written: a release of another layout than the program's";

// ── The control ─────────────────────────────────────────────────────────────

/// The harness's plain debit, which Core accepts: the reference accepts it and the guest proves both its leaves. So
/// a refusal below is of the shape, not of the harness that built the vectors.
#[test]
fn core_accepts_and_the_guest_proves_the_plain_debit() {
    let f = fields(PLAIN);
    assert_eq!(
        vec![debit_row(&f, "plain")],
        rows(&[["plain", "accepts", "a fact", "proves the fact"]])
    );
    assert_eq!(
        vec![authority_row(&f, "plain")],
        rows(&[["plain", "accepts", "accepts", "a fact", "proves the fact"]])
    );
}

// ── Shape 2 ─────────────────────────────────────────────────────────────────

/// SHAPE 2. Core accepts a transfer whose own signature field is empty or seven bytes. The reference refuses it and
/// the guest has no layout for it. A field of 49,856 zero bytes, which Core also accepts, both accept: neither side
/// reads the field as a signature.
#[test]
fn core_accepts_guest_refuses_a_transfer_whose_own_signature_field_is_not_49856_bytes() {
    let f = fields(OPERATION_SIGNATURE);
    const REFUSES: &str = "refuses: an operation signature of another length has no reference here";
    assert_eq!(
        ["empty", "seven", "zeros"].map(|v| debit_row(&f, v)).to_vec(),
        rows(&[
            ["empty", REFUSES, "no fact", NO_SUCCESSOR_LAYOUT],
            ["seven", REFUSES, "no fact", NO_SUCCESSOR_LAYOUT],
            ["zeros", "accepts", "a fact", "proves the fact"],
        ])
    );
}

// ── Shape 3 ─────────────────────────────────────────────────────────────────

/// SHAPE 3. Core accepts successor evidence whose entropy is 0, 31 or 64 bytes. The step reference accepts it too;
/// the fact function and the guest have no layout for it.
#[test]
fn core_accepts_guest_refuses_entropy_of_another_length() {
    let f = fields(ENTROPY);
    assert_eq!(
        ["none", "short", "long"].map(|v| debit_row(&f, v)).to_vec(),
        rows(&[
            ["none", "accepts", "no fact", NO_SUCCESSOR_LAYOUT],
            ["short", "accepts", "no fact", NO_SUCCESSOR_LAYOUT],
            ["long", "accepts", "no fact", NO_SUCCESSOR_LAYOUT],
        ])
    );
}

// ── Shape 4 ─────────────────────────────────────────────────────────────────

/// SHAPE 4. Core accepts successor evidence with an encapsulated part. The step reference accepts it too; the fact
/// function and the guest have no layout for it.
#[test]
fn core_accepts_guest_refuses_an_encapsulated_part() {
    let f = fields(ENCAPSULATED);
    assert_eq!(
        ["small", "kem"].map(|v| debit_row(&f, v)).to_vec(),
        rows(&[
            ["small", "accepts", "no fact", NO_SUCCESSOR_LAYOUT],
            ["kem", "accepts", "no fact", NO_SUCCESSOR_LAYOUT],
        ])
    );
}

// ── Shape 6 ─────────────────────────────────────────────────────────────────

/// SHAPE 6. Core accepts authority evidence of a device not alone in its tree, of two transitions, and of two
/// delegations and two transitions. The guest has no layout for any of them.
#[test]
fn core_accepts_guest_refuses_authority_evidence_of_more_than_one_delegation_transition_or_device() {
    let f = fields(AUTHORITY);
    const TRANSITIONS: &str = "refuses: authority evidence of other than one transition has no reference here";
    const DELEGATIONS: &str = "refuses: authority evidence of other than one delegation has no reference here";
    assert_eq!(
        ["device", "transition", "delegation"]
            .map(|v| authority_row(&f, v))
            .to_vec(),
        rows(&[
            ["device", "accepts", "accepts", "no fact", NO_AUTHORITY_LAYOUT],
            ["transition", TRANSITIONS, TRANSITIONS, "no fact", NO_AUTHORITY_LAYOUT],
            ["delegation", DELEGATIONS, DELEGATIONS, "no fact", NO_AUTHORITY_LAYOUT],
        ])
    );
}

// ── Shape 7 ─────────────────────────────────────────────────────────────────

/// SHAPE 7. Core accepts authority evidence that carries a later transition (signed or not) or a later delegation
/// it never consults. The reference refuses each and the guest has no layout for any of them.
#[test]
fn core_accepts_guest_refuses_authority_evidence_carrying_entries_core_does_not_consult() {
    let f = fields(AUTHORITY_UNCONSULTED);
    const TRANSITIONS: &str = "refuses: authority evidence of other than one transition has no reference here";
    const DELEGATIONS: &str = "refuses: authority evidence of other than one delegation has no reference here";
    assert_eq!(
        ["transition", "unsigned", "delegation"]
            .map(|v| authority_row(&f, v))
            .to_vec(),
        rows(&[
            ["transition", TRANSITIONS, TRANSITIONS, "no fact", NO_AUTHORITY_LAYOUT],
            ["unsigned", TRANSITIONS, TRANSITIONS, "no fact", NO_AUTHORITY_LAYOUT],
            ["delegation", DELEGATIONS, DELEGATIONS, "no fact", NO_AUTHORITY_LAYOUT],
        ])
    );
}

// ── Shape 8 ─────────────────────────────────────────────────────────────────

/// SHAPE 8. Core accepts a faucet claim at generation 2, one whose directory entry's evidence has a sibling in its
/// inclusion proof, and one whose entry is a byte longer. The reference refuses the first; the guest has no release
/// layout for the other two.
#[test]
fn core_accepts_guest_refuses_a_release_of_generation_two_or_with_another_entry() {
    let f = fields(RELEASE);
    assert_eq!(
        ["second", "device", "counter"].map(|v| release_row(&f, v)).to_vec(),
        rows(&[
            [
                "second",
                "refuses: a generation past 1 rests on the reserve's carry, with no reference here",
                "no fact",
                "no proof",
                "a fact",
                "proves the fact",
            ],
            [
                "device",
                "accepts",
                "no fact",
                NO_RELEASE_LAYOUT,
                "a fact",
                "proves the fact"
            ],
            [
                "counter",
                "accepts",
                "no fact",
                NO_RELEASE_LAYOUT,
                "a fact",
                "proves the fact"
            ],
        ])
    );
}

// ── Shapes 9 and 1 ──────────────────────────────────────────────────────────

/// SHAPE 9 and SHAPE 1. Core accepts a token's creation, which credits the whole supply from the token's genesis
/// release, and then a transfer of that token. No facts kind opens a creation, and the successor leaf has no layout
/// for either operation; the reference refuses both.
#[test]
fn core_accepts_guest_refuses_a_token_creation_credit_and_a_transfer_of_that_token() {
    let f = fields(TOKEN);
    assert_eq!(
        ["create", "send"].map(|v| debit_row(&f, v)).to_vec(),
        rows(&[
            [
                "create",
                "refuses: a pure debit is exactly one balance mutation",
                "no fact",
                NO_SUCCESSOR_LAYOUT
            ],
            [
                "send",
                "refuses: a token other than the native one has no reference here",
                "no fact",
                NO_SUCCESSOR_LAYOUT
            ],
        ])
    );
}

// ── Credits ─────────────────────────────────────────────────────────────────

/// A credit's step proven in the node, then its merge: the step's slot, the values its merge opens, the payee's
/// claim, and the carry's owed list as the merge's proof states it (checked here to be the reference's,
/// `carry_owed`). The discharge is not proven here.
struct ProvenCredit {
    slot: efp::Slot,
    owed: efp::Owed,
    claim: econ::Claim,
}

fn proven_credit(f: &Fields, c: &ep::CreditInputs<'_>) -> Result<ProvenCredit, String> {
    StableProver::init();
    let owed = efp::Owed::of_credit(c).expect("the credit's owed values");
    let step = EconomicStep {
        step: EconomicStepKind::Credit(c.clone()),
        position_prev: 0,
        root_prev: econ::empty_root(),
    };
    let (claims, proof, stats) =
        match aggregate_economic::<StableProver>(&[], vec![], vec![], None, OutputClaims::All, 1, &[], Some(&step)) {
            Ok(proven) => proven,
            Err(e) => return Err(format!("the credit's step: {e}")),
        };
    assert!(proof.verify_economic(&claims), "the credit's step verifies");
    eprintln!(
        "a credit's step proven: cycles={}, proof={} B",
        stats.cycles,
        proof.to_bytes().len()
    );
    let s = claims.economic.expect("a step");
    assert_eq!(
        (s.kind, s.position, s.owed),
        (EconomicKind::Step, 1, ep::credit_statement(c))
    );
    let (claim, _) = econ::claim(f["b_claim_1"]).expect("the payee's claim");
    let slot = efp::slot_of(EconomicKind::Step.mark(), s.position, s.digests());
    let merge = EconomicMerge {
        claim: f["b_claim_1"].to_vec(),
        owed: owed.clone(),
        history: vault_step::history::Fixed::default().siblings(1),
    };
    let (carry, carry_proof, stats) =
        match aggregate_economic_work::<StableProver>(&[(claims, proof)], 1, EconomicWork::Merge(&merge)) {
            Ok(proven) => proven,
            Err(e) => return Err(format!("the credit's merge: {e}")),
        };
    assert!(carry_proof.verify_economic(&carry), "the credit's carry verifies");
    eprintln!("a credit's merge proven: cycles={}", stats.cycles);
    let k = carry.economic.expect("a carry");
    assert_eq!(
        (k.kind, k.position, k.owed),
        (EconomicKind::Carry, 1, efp::carry_owed(&slot, &owed, &claim)),
        "the carry owes the reference's list"
    );
    Ok(ProvenCredit { slot, owed, claim })
}

/// Whether the facts the proven credit's carry owes (`owed_facts`, whose list the merge's proof states) include
/// `has`, the fact the payee's own successor evidence has.
fn carry_owes(f: &Fields, c: &ep::CreditInputs<'_>, has: Option<D32>) -> String {
    let p = match proven_credit(f, c) {
        Ok(p) => p,
        Err(why) => return why,
    };
    let facts = efp::owed_facts(&p.slot, &p.owed, &p.claim);
    match has {
        Some(has) if facts.contains(&has) => "step and merge proven; the carry owes the evidence's fact".into(),
        Some(_) => "step and merge proven; the carry owes a fact the evidence does not have".into(),
        None => "step and merge proven; the carry owes a fact and the evidence has none".into(),
    }
}

/// The payee's own successor evidence of a credit vector, with its register and the key its claim names.
struct Payee {
    genesis: D32,
    device: D32,
    key: [u8; PK_BYTES],
    evidence: &'static [u8],
}

fn payee(f: &Fields) -> Payee {
    let (claim, _) = econ::claim(f["b_claim_1"]).expect("the payee's claim");
    let manifest_bytes = ep::credit_vector_object(f, NS_MANIFEST, &claim.manifest_addr).expect("its manifest");
    let (manifest, _) = econ::faucet_manifest(manifest_bytes).expect("its manifest");
    Payee {
        genesis: d32(f["b_genesis"]),
        device: d32(f["b_device"]),
        key: claim.key,
        evidence: ep::credit_vector_object(f, NS_SUCCESSOR, &manifest.successor_addr).expect("its successor"),
    }
}

/// A credit's row: the reference's reading of the payer's debit with its signatures, its reading of the payee's
/// credit, whether the payee's own successor evidence has the fact the credit's carry owes (of its operation: a
/// transfer to the payee's own device, of the native token, of the credit's amount), the guest on the credit
/// successor leaf against that owed fact, and the guest on the credit's step and merge with what the carry owes.
fn credit_row(vector: &'static [u8]) -> [String; 5] {
    let f = fields(vector);
    let a = ep::credit_vector_payer(&f).expect("the payer's debit at 2");
    let paid = verdict(econ::debit_step(&a));
    let payer = econ::debit_step_unsigned(&a).expect("the payer's debit");

    // The payee's successor evidence, by the reference's own readers of the claim and the manifest.
    let b = payee(&f);
    let signed = signed_in(b.evidence, &b.genesis, &b.device, &b.key);

    let credit = ep::credit_vector_inputs(&f, &payer);
    // What the credit's carry owes of that evidence (`owed_facts`): what Core holds of the payee's own operation,
    // not the payer's cleared digest.
    let owed = credit.as_ref().ok().map(|c| {
        assert_eq!(signed, ep::credit_sign_digest(c));
        vault_step::facts::credit_successor(
            &c.manifest.successor_addr,
            &c.c_dsm_plus,
            &c.witness.operation_digest,
            &c.keys.fact.b_parent,
            &b.key,
            &signed,
            &c.device,
            &efp::native_policy_commit(),
            c.amount,
        )
    });
    let has = efp::credit_successor_fact_of(b.evidence, &b.genesis, &b.device, &b.key);
    let owes = match (has, owed) {
        (None, _) => "no fact",
        (Some(has), Some(owed)) if has == owed => "the owed fact",
        (Some(_), _) => "another fact than the owed one",
    };
    let facts = EconomicFacts {
        credit_successor: Some((b.evidence.to_vec(), b.key, signed)),
        ..leaf_of()
    };
    let carry = match &credit {
        Ok(c) => carry_owes(&f, c, has),
        Err(_) => "no credit to prove".into(),
    };
    [paid, verdict(credit), owes.into(), leaf(facts, owed), carry]
}

const CREDIT_PROVEN: [&str; 5] = [
    "accepts",
    "accepts",
    "the owed fact",
    "proves the fact",
    "step and merge proven; the carry owes the evidence's fact",
];

/// The control for the credits: the payee's own successor carries the payer's signed operation. Core accepts; the
/// reference reads the credit and the guest proves the fact the credit owes.
#[test]
fn core_accepts_and_the_guest_proves_a_credit_whose_own_operation_is_the_payers() {
    assert_eq!(credit_row(CREDIT_SAME), CREDIT_PROVEN.map(String::from));
}

/// SHAPE 5. Core accepts a credit whose own successor carries the OnlineChecked tail. The guest proves the credit's
/// step and merge, and on the credit successor leaf the fact the carry owes: the leaf has the tail's layout on its
/// credit branch, and the fact names no cleared digest for the tail to change.
#[test]
fn core_accepts_and_the_guest_proves_a_credit_whose_own_successor_carries_the_online_checked_tail() {
    let f = fields(CREDIT_ONLINE_CHECKED);
    assert_eq!(payee(&f).evidence.len(), efp::SUCCESSOR_BYTES + econ::AUTHORITY_TAIL_BYTES);
    assert_eq!(credit_row(CREDIT_ONLINE_CHECKED), CREDIT_PROVEN.map(String::from));
}

/// SHAPE 10. Core accepts a credit whose own operation is not the payer's: the same recipient device, token and
/// amount, other terms and another recipient genesis, signed by the payee. The guest proves the credit's step and
/// merge, and on the credit successor leaf the fact the carry owes, which names what Core holds of the payee's own
/// operation (its recipient device, its asset, its amount) and not the payer's cleared digest.
#[test]
fn core_accepts_and_the_guest_proves_a_credit_whose_own_operation_is_not_the_payers() {
    // The two operations differ where Core holds the payee's to nothing, and agree where it holds it.
    let f = fields(CREDIT_OTHER);
    let a = ep::credit_vector_payer(&f).expect("the payer's debit at 2");
    let payer = econ::debit_step_unsigned(&a).expect("the payer's debit");
    let b = payee(&f);
    let own = operation_of(b.evidence);
    let cleared = vault_step::reference::h(econ::TAG_OPERATION_DIGEST, &[&own[..OP_SIGNATURE_AT], &[0; 4]]);
    assert_ne!(cleared, payer.successor.cleared_operation_digest, "not the payer's operation");
    assert_eq!(own[OP_DEVICE], payer.successor.to_device);
    assert_eq!(own[OP_DEVICE], b.device);
    assert_eq!(own[OP_VALUE], payer.successor.amount.to_le_bytes());
    assert_eq!(own[OP_COMMIT], payer.successor.policy_commit);
    assert_ne!(own[OP_GENESIS], payer.successor.to_genesis);
    assert_ne!(own[OP_TERMS], payer.successor.terms_commitment);
    assert_eq!(credit_row(CREDIT_OTHER), CREDIT_PROVEN.map(String::from));
}

// ── What Core does hold the payee's own operation to ────────────────────────

/// Where a transfer's operation holds its fields (Core's `Operation::to_bytes`), and where the successor evidence
/// the program opens holds its operation, the C it carries and its device's signature.
const OP_DEVICE: std::ops::Range<usize> = 5..37;
const OP_GENESIS: std::ops::Range<usize> = 41..73;
const OP_VALUE: std::ops::Range<usize> = 77..85;
const OP_COMMIT: std::ops::Range<usize> = 97..129;
const OP_TERMS: std::ops::Range<usize> = 133..165;
const OP_SIGNATURE_AT: usize = 209;
const EVIDENCE_OP_AT: usize = 106;
const EVIDENCE_C_AT: usize = 50_211;

/// The operation successor evidence of the program's layouts carries.
fn operation_of(evidence: &[u8]) -> &[u8] {
    let tail = efp::successor_tail(evidence).expect("a layout the program opens");
    &evidence[EVIDENCE_OP_AT..EVIDENCE_C_AT - 36 + tail]
}

/// The control's payee evidence with `change` made to its operation, as a device holding the key `signer` would have
/// produced it: the chain tip recomputed over the changed operation and carried as C, and the device's signature
/// made over the substrate signing digest of the register, that C and the changed operation's digest. Returned with
/// the signer's public key and that digest. The reference's own reader takes the C as the evidence's.
fn resigned(b: &Payee, signer: &dsm_sphincs::SphincsKeyPair, change: impl FnOnce(&mut [u8])) -> (Vec<u8>, [u8; PK_BYTES], D32) {
    use vault_step::reference::h;
    assert_eq!(b.evidence.len(), efp::SUCCESSOR_BYTES, "the control's layout");
    let mut e = b.evidence.to_vec();
    let op_end = EVIDENCE_C_AT - 36;
    change(&mut e[EVIDENCE_OP_AT..op_end]);
    let op = e[EVIDENCE_OP_AT..op_end].to_vec();
    let length = |n: usize| (n as u32).to_le_bytes();
    let c = h(
        econ::TAG_CHAIN_TIP,
        &[&e[2..34], &e[36..68], &e[70..102], &length(op.len()), &op, &length(32), &e[op_end + 2..op_end + 34], &[0]],
    );
    e[EVIDENCE_C_AT..EVIDENCE_C_AT + 32].copy_from_slice(&c);
    assert_eq!(econ::successor_commitment(&e).ok(), Some(c), "the changed evidence carries its own chain tip");
    let signed = econ::substrate_sign_digest(&b.genesis, &b.device, &c, &h(econ::TAG_OPERATION_DIGEST, &[&op]));
    let signature = dsm_sphincs::sphincs_sign(&signer.secret_key, &signed).expect("a signature");
    e[efp::SUCCESSOR_SIG_AT..efp::SUCCESSOR_SIG_AT + signature.len()].copy_from_slice(&signature);
    assert_eq!(e.len(), efp::SUCCESSOR_BYTES);
    let key: [u8; PK_BYTES] = signer.public_key.clone().try_into().expect("a key");
    assert!(vault_step::spx::verifies(&key, &signed, &signature), "the signer signed the changed evidence");
    (e, key, signed)
}

/// What the guest does with the control's payee evidence once its operation is changed and signed again by a test
/// key: whether the changed evidence has a credit's fact for the payee's register, and the guest on its leaf against
/// the fact the carry would owe of it.
///
/// That owed fact is the reference's (`owed_facts`) for the control's proven step with every value of the step that
/// names the evidence taken from the changed evidence: its address, its C, its operation digest, the digest the
/// device signs, and the signer's key as the claim's. So the only things the changed evidence can differ from the
/// carry in are the three the carry takes from the credit itself: the register's device, the native token, the
/// credit's amount.
fn changed_rows(changes: &[(&'static str, fn(&mut [u8]))]) -> Vec<[String; 3]> {
    let f = fields(CREDIT_SAME);
    let a = ep::credit_vector_payer(&f).expect("the payer's debit at 2");
    let payer = econ::debit_step_unsigned(&a).expect("the payer's debit");
    let credit = ep::credit_vector_inputs(&f, &payer).expect("the control's credit");
    let proven = proven_credit(&f, &credit).expect("the control's step and merge");
    let b = payee(&f);
    let signer = dsm_sphincs::generate_keypair_from_seed(dsm_sphincs::SphincsVariant::SPX256f, &[0x5C; 32])
        .expect("a test key pair");
    changes
        .iter()
        .map(|(what, change)| {
            let (evidence, key, signed) = resigned(&b, &signer, change);
            let mut slot = proven.slot;
            let od = vault_step::reference::h(econ::TAG_OPERATION_DIGEST, &[operation_of(&evidence)]);
            slot[16..18].copy_from_slice(&vault_step::program::cells(&od));
            let owed = efp::Owed {
                c_dsm_plus: d32(&evidence[EVIDENCE_C_AT..EVIDENCE_C_AT + 32]),
                sign_digest: signed,
                successor_addr: vault_step::reference::h(econ::TAG_SUCCESSOR_EVIDENCE, &[&evidence]),
                ..proven.owed.clone()
            };
            let claim = econ::Claim { key, ..proven.claim.clone() };
            let facts = efp::owed_facts(&slot, &owed, &claim);
            let owes = facts[facts.len() - 2];
            let has = efp::credit_successor_fact_of(&evidence, &b.genesis, &b.device, &key);
            let own = efp::credit_successor_fact_unchecked(&evidence, &key, &signed);
            let reference = match has {
                None => "no credit's fact",
                Some(has) if has == owes => "the owed fact",
                Some(has) => {
                    assert_eq!(has, own, "the reference's fact is the fact of the evidence's bytes");
                    "another fact than the owed one"
                }
            };
            let leaf_facts = EconomicFacts {
                credit_successor: Some((evidence, key, signed)),
                ..leaf_of()
            };
            let guest = match leaf_stating(&leaf_facts) {
                Ok(stated) if stated == vault_step::facts::list(&[owes]) => "proves the owed fact".into(),
                Ok(stated) if stated == vault_step::facts::list(&[own]) => "proves its own fact, not the owed one".into(),
                Ok(_) => "proves a third fact".into(),
                Err(why) => why,
            };
            [(*what).into(), reference.into(), guest]
        })
        .collect()
}

/// What Core does hold the payee's own operation to, on evidence that differs from the control's in one field of its
/// operation, signed again by a test key (Core's own verdicts on such credits are in
/// `dsm/tests/economic_acceptance_shapes.rs`: 11 against a source of 10 is refused, "the source funds 10 but the
/// credit adds 11").
///
/// - `unchanged`: the harness's control. The same operation signed again: the leaf proves the fact the carry owes.
/// - `genesis`, `locked`, `terms`: fields Core holds the payee's operation to nothing in. The leaf proves the owed
///   fact.
/// - `device`: a transfer to another device is no credit to this one (`semantic_write_set`). The leaf proves the
///   fact of those bytes, naming that device: not the fact the carry owes.
/// - `amount`: 11 where the credit is of 10 (`verify_credit_source`). The leaf proves the fact of those bytes,
///   naming 11: not the fact the carry owes.
/// - `asset`: another policy commit. The program's one layout fixes the native token's, so no leaf is proven at all
///   (Core refuses it too: the carried policy no longer hashes to the commit).
#[test]
fn the_guest_holds_a_credits_own_operation_to_its_device_asset_and_amount() {
    fn value(op: &mut [u8], v: u64) {
        op[OP_VALUE].copy_from_slice(&v.to_le_bytes());
    }
    let changes: [(&'static str, fn(&mut [u8])); 7] = [
        ("unchanged", |_| {}),
        ("genesis", |op| op[OP_GENESIS.start] ^= 1),
        ("locked", |op| op[OP_VALUE.end] ^= 1),
        ("terms", |op| op[OP_TERMS.start] ^= 1),
        ("device", |op| op[OP_DEVICE.start] ^= 1),
        ("amount", |op| value(op, 11)),
        ("asset", |op| op[OP_COMMIT.start] ^= 1),
    ];
    const OWN: &str = "proves its own fact, not the owed one";
    assert_eq!(
        changed_rows(&changes),
        rows(&[
            ["unchanged", "the owed fact", "proves the owed fact"],
            ["genesis", "the owed fact", "proves the owed fact"],
            ["locked", "the owed fact", "proves the owed fact"],
            ["terms", "the owed fact", "proves the owed fact"],
            ["device", "no credit's fact", OWN],
            ["amount", "another fact than the owed one", OWN],
            ["asset", "no credit's fact", "no proof"],
        ])
    );
}
