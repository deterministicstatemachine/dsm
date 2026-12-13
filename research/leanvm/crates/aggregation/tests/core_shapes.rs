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
    AggregateError, EconomicFacts, EconomicKind, EconomicStep, EconomicStepKind, EconomicWork, OutputClaims,
    aggregate_economic, aggregate_economic_work,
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

/// The guest prover on one facts leaf. `expected` is the fact the leaf must state for the evidence to serve the step
/// that owes it.
fn leaf(facts: EconomicFacts, expected: Option<D32>) -> String {
    StableProver::init();
    match aggregate_economic_work::<StableProver>(&[], 1, EconomicWork::Facts(&facts)) {
        Ok((claims, proof, stats)) => {
            assert!(proof.verify_economic(&claims), "the leaf's proof verifies");
            eprintln!(
                "a facts leaf proven: cycles={}, proof={} B",
                stats.cycles,
                proof.to_bytes().len()
            );
            let stated = claims.economic.map(|e| e.network);
            if expected.is_some() && stated == expected.map(|f| vault_step::facts::list(&[f])) {
                "proves the fact".into()
            } else {
                "proves another fact".into()
            }
        }
        Err(AggregateError::InvalidInput(why)) => format!("not written: {why}"),
        Err(AggregateError::ProvingFailed) => "no proof".into(),
        Err(other) => panic!("the leaf: {other:?}"),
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

/// What a credit's carry would owe: the credit's step proven in the node, and the facts the reference lists for
/// the merge of that step's statement (`owed_facts`). Whether they include `has`, the fact the payee's own successor
/// evidence has. The merge and the discharge are not proven here.
fn carry_would_owe(f: &Fields, c: &ep::CreditInputs<'_>, has: Option<D32>) -> String {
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
            Err(e) => return format!("the credit's step: {e}"),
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
    let facts = efp::owed_facts(&slot, &owed, &claim);
    match has {
        Some(has) if facts.contains(&has) => "step proven; its carry would owe the evidence's fact".into(),
        Some(_) => "step proven; its carry would owe a fact the evidence does not have".into(),
        None => "step proven; its carry would owe a fact and the evidence has none".into(),
    }
}

/// A credit's row: the reference's reading of the payer's debit with its signatures, its reading of the payee's
/// credit, whether the payee's own successor evidence has the fact the credit's carry owes (its operation's cleared
/// digest the payer's), the guest on the credit successor leaf against that owed fact, and the guest on the credit's
/// step with what its carry would owe.
fn credit_row(vector: &'static [u8]) -> [String; 5] {
    let f = fields(vector);
    let a = ep::credit_vector_payer(&f).expect("the payer's debit at 2");
    let paid = verdict(econ::debit_step(&a));
    let payer = econ::debit_step_unsigned(&a).expect("the payer's debit");

    // The payee's successor evidence, by the reference's own readers of the claim and the manifest.
    let (genesis, device) = (d32(f["b_genesis"]), d32(f["b_device"]));
    let (claim, _) = econ::claim(f["b_claim_1"]).expect("the payee's claim");
    let manifest_bytes = ep::credit_vector_object(&f, NS_MANIFEST, &claim.manifest_addr).expect("its manifest");
    let (manifest, _) = econ::faucet_manifest(manifest_bytes).expect("its manifest");
    let evidence = ep::credit_vector_object(&f, NS_SUCCESSOR, &manifest.successor_addr).expect("its successor");
    let signed = signed_in(evidence, &genesis, &device, &claim.key);

    let credit = ep::credit_vector_inputs(&f, &payer);
    // What the credit's carry owes of that evidence (`owed_facts`): the payer's cleared digest, not the payee's.
    let owed = credit.as_ref().ok().map(|c| {
        assert_eq!(signed, ep::credit_sign_digest(c));
        vault_step::facts::credit_successor(
            &c.manifest.successor_addr,
            &c.c_dsm_plus,
            &c.witness.operation_digest,
            &payer.successor.cleared_operation_digest,
            &c.keys.fact.b_parent,
            &claim.key,
            &signed,
        )
    });
    let has = efp::credit_successor_fact_of(evidence, &genesis, &device, &claim.key);
    let owes = match (has, owed) {
        (None, _) => "no fact",
        (Some(has), Some(owed)) if has == owed => "the owed fact",
        (Some(_), _) => "another fact than the owed one",
    };
    let facts = EconomicFacts {
        credit_successor: Some((evidence.to_vec(), claim.key, signed)),
        ..leaf_of()
    };
    let carry = match &credit {
        Ok(c) => carry_would_owe(&f, c, has),
        Err(_) => "no credit to prove".into(),
    };
    [paid, verdict(credit), owes.into(), leaf(facts, owed), carry]
}

/// The control for the credits: the payee's own successor carries the payer's signed operation. Core accepts; the
/// reference reads the credit and the guest proves the fact the credit owes.
#[test]
fn core_accepts_and_the_guest_proves_a_credit_whose_own_operation_is_the_payers() {
    assert_eq!(
        credit_row(CREDIT_SAME),
        [
            "accepts",
            "accepts",
            "the owed fact",
            "proves the fact",
            "step proven; its carry would owe the evidence's fact"
        ]
        .map(String::from)
    );
}

/// SHAPE 5. Core accepts a credit whose own successor carries the OnlineChecked tail. The guest proves the credit's
/// step, and writes no credit successor leaf for the fact its carry would owe.
#[test]
fn core_accepts_guest_refuses_a_credit_whose_own_successor_carries_the_online_checked_tail() {
    assert_eq!(
        credit_row(CREDIT_ONLINE_CHECKED),
        [
            "accepts",
            "accepts",
            "no fact",
            "not written: a credit's successor with an authority policy",
            "step proven; its carry would owe a fact and the evidence has none"
        ]
        .map(String::from)
    );
}

/// THE UNDETERMINED ITEM. Core accepts a credit whose own operation is not the payer's. The guest proves the
/// credit's step, and a fact for the payee's evidence, but that fact is not the one the step's carry would owe, which
/// names the payer's cleared digest. The merge and the discharge that would compare the two lists are not run here.
#[test]
fn core_accepts_guest_refuses_a_credit_whose_own_operation_is_not_the_payers() {
    assert_eq!(
        credit_row(CREDIT_OTHER),
        [
            "accepts",
            "accepts",
            "another fact than the owed one",
            "proves another fact",
            "step proven; its carry would owe a fact the evidence does not have"
        ]
        .map(String::from)
    );
}
