//! Research build: shapes DSM Core accepts, run through the reference and the guest prover on Core's own bytes.
//!
//! `dsm/tests/economic_acceptance_shapes.rs` builds each shape with Core's types and signing, asks Core's check of a
//! peer (`validate_peer_step`) for its verdict, and writes what Core accepted to `dsm/tests/vectors/shape_*.bin`.
//! Every object in those vectors passed Core's check end to end. Each test here reads one vector and records, for
//! every variant in it, three outcomes on the same bytes:
//!
//! - the step reference (`vault_step::econ::debit_step`, `faucet_step`, or the credit readers of
//!   `vault_step::econ_program`): `accepts`, or `refuses: ` and its own words;
//! - the fact function of the evidence's kind: `a fact` or `no fact`. Of successor evidence it is the stream
//!   reference's (`vault_step::successor_stream::*_fact`), which reads the evidence as Core does, with no layout of
//!   its own; of an authority, Core's resolver's walk (`vault_step::authority_seg_program::resolve`), with no layout
//!   of its own either; of a release, the release reader of every layout Core accepts
//!   (`vault_step::release_seg_program::resolve`), with no layout of its own;
//! - the guest prover on a facts leaf opening that evidence (`aggregate_economic_work` with `EconomicWork::Facts`):
//!   `proves the fact`, `proves another fact`, `not written: ` and the node's words when its witness writer returns
//!   before any proving, or `no proof` when the witness was written and proving failed.
//!
//! A test asserts what happens today, and its name says whether the two sides differ. Where the guest's outcome is
//! `not written`, it is the node's length check that refused, not a constraint of the program: the program has no
//! layout for that length at all. Successor evidence is never `not written`: the node writes the read of whatever
//! bytes it is given (`guests/succ_seg.py`, the leaf that decodes the evidence as Core does), and a refusal is the
//! program's. Authority evidence is never `not written` either: it is read in segments (`guests/auth_seg.py`,
//! statement mark 10, `aggregation::authority::prove`) as Core's resolver reads it, and a facts node over the whole
//! run states its fact. A release is read in segments the same way (`guests/rel_seg.py`, statement mark 11,
//! `aggregation::release::prove`).
//!
//! Successor evidence is also read in more than one proof ([`chain`]): each segment of its read in a node of its
//! own over the run of the segments before it (statement mark 7), and the fact stated by a facts node over the
//! whole run or by one that reads the last segment itself. Where the cuts fall for evidence too long for one proof
//! is `vault_step::successor_seg_program::planned_cuts`; the tests also cut short evidence, to prove the chain of
//! every shape.

use aggregation::{
    AggregateError, AggregateProof, EconomicClaims, EconomicDischarge, EconomicFacts, EconomicKind, EconomicMerge,
    EconomicStep, EconomicStepKind, EconomicSuccessorSegment, EconomicWork, OutputClaims, SuccessorRun,
    aggregate_economic, aggregate_economic_work,
};
use isa::Prover;
use lean_vm_core::StableProver;
use vault_step::econ::{self, StepInputs};
use vault_step::econ_final_program as efp;
use vault_step::econ_program as ep;
use vault_step::spx::PK_BYTES;
use vault_step::successor_seg_program as sp;
use vault_step::successor_stream as stream;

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

const REGISTER: &[u8] = vector!("economic_debit_step.bin");
const MUTATIONS: &[u8] = vector!("shape_successor_mutations.bin");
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
        release_run: None,
        source: None,
        reserve: None,
        successor_run: None,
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

/// The guest prover on a release: its segments (`aggregation::release::prove`), each under 2^24 committed words,
/// then the facts leaf over the whole run. `expected` is the fact the leaf must state.
fn release_leaf(envelope: &[u8], expected: Option<D32>) -> String {
    StableProver::init();
    let run = match aggregation::release::prove::<StableProver>(envelope) {
        Ok(run) => run,
        Err(AggregateError::InvalidInput(why)) => return format!("not written: {why}"),
        Err(AggregateError::ProvingFailed) => return "no proof".into(),
        Err(other) => panic!("the release's segments: {other:?}"),
    };
    for (i, ((claims, proof), (stats, _))) in run.proofs.iter().zip(&run.stats).enumerate() {
        assert!(proof.verify_economic(claims), "the release's proof {i} verifies");
        assert!(stats.total_committed < 1 << 24, "the release's proof {i}: {} committed words", stats.total_committed);
    }
    match aggregation::release::leaf_over::<StableProver>(run.run().clone()) {
        Ok((claims, proof)) => {
            assert!(proof.verify_economic(&claims), "the leaf's proof verifies");
            let stated = claims.economic.expect("a facts node's statement").network;
            if expected.is_some_and(|f| stated == vault_step::facts::list(&[f])) { "proves the fact".into() } else { "proves another fact".into() }
        }
        Err(AggregateError::InvalidInput(why)) => format!("not written: {why}"),
        Err(AggregateError::ProvingFailed) => "no proof".into(),
        Err(other) => panic!("the release leaf: {other:?}"),
    }
}

/// A debit's row: the step reference, the successor fact function, the guest on the successor leaf.
fn debit_row(f: &Fields, variant: &str) -> [String; 4] {
    let s = step(f, variant);
    let i = &s.inputs;
    let signed = signed_in(i.successor, &i.genesis, &i.device, &s.key);
    let expected = stream::successor_fact(i.successor, &i.genesis, &i.device, &s.key);
    // Where the reader of the two fixed layouts has a fact, it is this one.
    if let Some(fixed) = efp::successor_fact_of(i.successor, &i.genesis, &i.device, &s.key) {
        assert_eq!(Some(fixed), expected, "{variant}: the two readers' facts");
    }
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

/// An authority's row: the step reference, the authority reference alone, the authority fact (Core's resolver's walk,
/// `vault_step::authority_seg_program::resolve`), the guest on the authority leaf: the run of the evidence's segments
/// (`aggregation::authority::prove`, each proof under 2^24 committed words) and the facts node over it.
fn authority_row(f: &Fields, variant: &str) -> [String; 5] {
    let s = step(f, variant);
    let i = &s.inputs;
    let alone = econ::authority(i.authority, &i.genesis, &i.device, &s.authority_position);
    let expected = vault_step::authority_seg_program::resolve(i.authority, &i.genesis, &i.device, &s.authority_position)
        .ok()
        .filter(|r| r.network == vault_step::facts::NETWORK)
        .map(|r| r.fact());
    if let (Some(fixed), Some(general)) = (efp::authority_fact_of(i.authority), expected) {
        assert_eq!(fixed, general, "{variant}: the two readers' facts");
    }
    [
        variant.into(),
        verdict(econ::debit_step(i)),
        verdict(alone),
        fact(expected).into(),
        authority_leaf(i, &s.authority_position, expected),
    ]
}

/// The guest prover on an authority leaf: the run of the evidence's segments, then the facts node over it.
fn authority_leaf(i: &econ::StepInputs<'_>, position: &D32, expected: Option<D32>) -> String {
    StableProver::init();
    let run = match aggregation::authority::prove::<StableProver>(i.authority, &i.genesis, &i.device, position) {
        Ok(run) => run,
        Err(AggregateError::InvalidInput(why)) => return format!("not written: {why}"),
        Err(AggregateError::ProvingFailed) => return "no proof".into(),
        Err(other) => panic!("the authority run: {other:?}"),
    };
    for (k, ((claims, proof), (stats, ms))) in run.proofs.iter().zip(&run.stats).enumerate() {
        assert!(proof.verify_economic(claims), "proof {k} verifies");
        assert!(stats.total_committed < 1 << 24, "proof {k}: {} committed words", stats.total_committed);
        eprintln!("an authority proof proven: {:?}, committed={} prove_ms={ms}", run.parts[k], stats.total_committed);
    }
    let facts = EconomicFacts { authority: Some(0), ..leaf_of() };
    match aggregate_economic_work::<StableProver>(&[run.run().clone()], 1, EconomicWork::Facts(&facts)) {
        Ok((claims, proof, _)) => {
            assert!(proof.verify_economic(&claims), "the leaf's proof verifies");
            let stated = claims.economic.expect("a facts node's statement").network;
            if expected.is_some_and(|f| stated == vault_step::facts::list(&[f])) {
                "proves the fact".into()
            } else {
                "proves another fact".into()
            }
        }
        Err(AggregateError::InvalidInput(why)) => format!("not written: {why}"),
        Err(AggregateError::ProvingFailed) => "no proof".into(),
        Err(other) => panic!("the authority leaf: {other:?}"),
    }
}

/// A faucet claim's row: the step reference, the release fact function, the guest on the release leaf, the faucet
/// successor fact function, the guest on the faucet successor leaf.
fn release_row(f: &Fields, variant: &str) -> [String; 6] {
    let s = step(f, variant);
    let i = &s.inputs;
    let envelope = s.release.expect("a faucet claim's release");
    // The release reader of every layout Core accepts (`vault_step::release_seg_program`); where the reader of the
    // one fixed layout has a fact, it is this one.
    let release = vault_step::release_seg_program::resolve(envelope).ok().map(|r| r.fact());
    if let Some(fixed) = efp::release_fact_of(envelope) {
        assert_eq!(Some(fixed), release, "{variant}: the two release readers' facts");
    }
    let signed = signed_in(i.successor, &i.genesis, &i.device, &s.key);
    let successor = stream::faucet_successor_fact(i.successor, &i.genesis, &i.device, &s.key);
    if let Some(fixed) = efp::faucet_successor_fact_of(i.successor, &i.genesis, &i.device, &s.key) {
        assert_eq!(Some(fixed), successor, "{variant}: the two readers' facts");
    }
    [
        variant.into(),
        verdict(econ::faucet_step(i, envelope)),
        fact(release).into(),
        release_leaf(envelope, release),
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

const NO_WHOLE_READ: &str =
    "not written: successor evidence past one proof's budget is read in segments (aggregation::successor::prove)";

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

/// SHAPE 2. Core accepts a transfer whose own signature field is empty, seven bytes, or 49,856 zero bytes: it reads
/// the field as bytes and checks no signature in it. The reference accepts each and the guest proves the fact the
/// step owes of each: the leaf reads the field as a run of whatever length it carries.
#[test]
fn core_accepts_and_the_guest_proves_a_transfer_whose_own_signature_field_is_of_any_length() {
    let f = fields(OPERATION_SIGNATURE);
    assert_eq!(
        ["empty", "seven", "zeros"].map(|v| debit_row(&f, v)).to_vec(),
        rows(&[
            ["empty", "accepts", "a fact", "proves the fact"],
            ["seven", "accepts", "a fact", "proves the fact"],
            ["zeros", "accepts", "a fact", "proves the fact"],
        ])
    );
}

// ── Shape 3 ─────────────────────────────────────────────────────────────────

/// SHAPE 3. Core accepts successor evidence whose entropy is 0, 31 or 64 bytes. The step reference accepts each and
/// the guest proves the fact the step owes of each: the leaf reads the entropy as a run, or no field at all.
#[test]
fn core_accepts_and_the_guest_proves_entropy_of_another_length() {
    let f = fields(ENTROPY);
    assert_eq!(
        ["none", "short", "long"].map(|v| debit_row(&f, v)).to_vec(),
        rows(&[
            ["none", "accepts", "a fact", "proves the fact"],
            ["short", "accepts", "a fact", "proves the fact"],
            ["long", "accepts", "a fact", "proves the fact"],
        ])
    );
}

// ── Shape 4 ─────────────────────────────────────────────────────────────────

/// SHAPE 4. Core accepts successor evidence with an encapsulated part (32 bytes, or a KEM ciphertext's 1,088). The
/// step reference accepts each and the guest proves the fact the step owes of each: the leaf reads the part as a
/// run, into the chain tip as Core's commitment takes it.
#[test]
fn core_accepts_and_the_guest_proves_an_encapsulated_part() {
    let f = fields(ENCAPSULATED);
    assert_eq!(
        ["small", "kem"].map(|v| debit_row(&f, v)).to_vec(),
        rows(&[
            ["small", "accepts", "a fact", "proves the fact"],
            ["kem", "accepts", "a fact", "proves the fact"],
        ])
    );
}

// ── Shapes 2, 3 and 4 through the whole route ───────────────────────────────

/// The register the debit shapes are steps of: Core's register of `economic_debit_step.bin`, whose position 1 (its
/// faucet claim) leaves the root every shape's step at 2 extends. Its carry K_1, proven here as
/// `cores_register_extends_from_activation_through_its_faucet_claim_and_a_transfer` proves it (the step, the merge,
/// the three owed facts, the discharge), and its history after position 1.
fn register_at_1() -> ((EconomicClaims, AggregateProof), vault_step::history::Fixed, D32) {
    StableProver::init();
    let f = fields(REGISTER);
    let (first, release) = econ::vector_first(&f).expect("position 1");
    let faucet = econ::faucet_step(&first, release).expect("Core's faucet claim");
    let step = EconomicStep {
        step: EconomicStepKind::Faucet(faucet.clone()),
        position_prev: 0,
        root_prev: first.root_prev,
    };
    let step1 = aggregate_economic::<StableProver>(&[], vec![], vec![], None, OutputClaims::All, 1, &[], Some(&step))
        .map(|(claims, proof, _)| (claims, proof))
        .expect("step 1");
    let mut history = vault_step::history::Fixed::default();
    let merge = EconomicMerge {
        claim: first.claim.to_vec(),
        owed: efp::Owed::of_faucet(&faucet),
        history: history.siblings(1),
    };
    let carry = work(&[step1], EconomicWork::Merge(&merge)).expect("merge 1");
    let c1 = carry.0.economic.expect("the carry");
    history.append(&entry_of(&c1));
    let o = &faucet.owed;
    let authority = aggregation::authority::leaf_of::<StableProver>(&first).expect("the authority leaf");
    let successor = work(
        &[],
        EconomicWork::Facts(&EconomicFacts {
            faucet_successor: Some((first.successor.to_vec(), o[3].key, o[3].message)),
            ..leaf_of()
        }),
    )
    .expect("the faucet successor leaf");
    // F_res from the reserve-lineage carry RC_1 the release makes (its release leaf verifies the release's two
    // signatures).
    let rc1 = aggregation::reserve::extend::<StableProver>(None, release, &vault_step::history::Fixed::default().siblings(1))
        .unwrap_or_else(|e| panic!("RC_1: {e:?}"))
        .carry;
    let fa = efp::authority_fact_of(first.authority).expect("Core's authority");
    let fs = stream::faucet_successor_fact(first.successor, &first.genesis, &first.device, &o[3].key).expect("Core's claim");
    let two = work(
        &[authority, successor],
        EconomicWork::Facts(&EconomicFacts { kids: vec![(0, vec![fa]), (1, vec![fs])], ..leaf_of() }),
    )
    .expect("facts 1-2");
    let all = work(
        &[two, rc1],
        EconomicWork::Facts(&EconomicFacts { kids: vec![(0, vec![fa, fs])], reserve: Some(1), ..leaf_of() }),
    )
    .expect("facts 1-3");
    let k1 = work(&[carry, all], EconomicWork::Discharge(&EconomicDischarge { carry: 0, facts: 1 })).expect("discharge 1");
    let s1 = k1.0.economic.expect("K_1");
    assert_eq!((s1.kind, s1.position, s1.owed), (EconomicKind::Carry, 1, [0; 32]));
    (k1, history, faucet.witness.root)
}

type Proven = (EconomicClaims, AggregateProof);

fn work(children: &[Proven], w: EconomicWork<'_>) -> Result<Proven, AggregateError> {
    let (claims, proof, stats) = aggregate_economic_work::<StableProver>(children, 1, w)?;
    assert!(proof.verify_economic(&claims), "the node's proof verifies");
    eprintln!("a node proven: cycles={}, proof={} B", stats.cycles, proof.to_bytes().len());
    Ok((claims, proof))
}

/// A node that must prove.
fn must_prove(what: &str, node: Result<Proven, AggregateError>) -> Proven {
    match node {
        Ok(node) => node,
        Err(e) => panic!("{what}: {e}"),
    }
}

fn entry_of(c: &aggregation::EconomicStatement) -> vault_step::history::Entry {
    vault_step::history::Entry {
        network: c.network,
        genesis: c.genesis,
        device: c.device,
        position: c.position,
        claim: c.claim,
        root: c.root,
    }
}

/// Successor evidence read in more than one proof, both ways the facts node takes it.
struct Chain {
    /// How many segments the read was cut into.
    segments: usize,
    /// The facts node over the run of all the segments, each proven in a node of its own over the run before it.
    over_run: Result<Proven, String>,
    /// The facts node that reads the last segment itself, over the run of the segments before it.
    with_last: Result<Proven, String>,
}

impl Chain {
    /// The list each facts node states, or why there is none.
    fn lists(&self) -> [Result<D32, String>; 2] {
        [&self.over_run, &self.with_last].map(|node| match node {
            Ok(node) => Ok(node.0.economic.expect("a facts node's statement").network),
            Err(why) => Err(why.clone()),
        })
    }
}

/// One node of a chain: proven, its committed words printed, or `no proof` and which node.
fn link(what: &str, children: &[Proven], w: EconomicWork<'_>) -> Result<Proven, String> {
    link_signed(what, children, w, None)
}

/// [`link`] for a proof that verifies the device's signature `signature` under `key` over `signed`: its words also at
/// Core's signature bound (16,830 chain steps, `long_successor`'s formula through the prover's layout), held under
/// 2^24.
fn link_signed(what: &str, children: &[Proven], w: EconomicWork<'_>, signature: Option<(&[u8; PK_BYTES], &D32, &[u8])>) -> Result<Proven, String> {
    match aggregate_economic_work::<StableProver>(children, 1, w) {
        Ok((claims, proof, stats)) => {
            assert!(proof.verify_economic(&claims), "{what}: the proof verifies");
            assert!(stats.total_committed < 1 << 24, "{what}: {} committed words", stats.total_committed);
            let bound = signature.map(|(key, signed, sig)| at_bound(&stats, key, signed, sig));
            if let Some(bound) = bound {
                assert!(bound < 1 << 24, "{what}: {bound} committed words at the signature bound");
            }
            eprintln!(
                "CHAIN {what}: cycles={} committed={} at_bound={bound:?} proof={} B",
                stats.cycles,
                stats.total_committed,
                proof.to_bytes().len()
            );
            Ok((claims, proof))
        }
        Err(AggregateError::ProvingFailed) => Err(format!("no proof: {what}")),
        Err(other) => panic!("{what}: {other:?}"),
    }
}

/// The committed words of a proof holding one signature at Core's signature bound: the rows its real chain steps
/// leave short added to BLAKE3, its digits equal to 15 added back to JUMP and taken back from MUL
/// (`long_successor::at_bound`).
fn at_bound(s: &isa::Stats, key: &[u8; PK_BYTES], signed: &D32, signature: &[u8]) -> usize {
    let walk = vault_step::spx::walk(key, signed, signature);
    let (mut message, mut steps, mut d15) = (walk.fors_pk, 0u32, 0u32);
    for root in &walk.roots {
        let digits = vault_step::spx::wots_digits(&message);
        steps += digits.iter().map(|d| 15 - d).sum::<u32>();
        d15 += digits.iter().filter(|&&d| d == 15).count() as u32;
        message = *root;
    }
    let committed_of = |memory: usize, rows: [usize; 7]| -> usize {
        let l = lean_vm_core::cpu::layout_of(19, memory.next_power_of_two().trailing_zeros() as usize, rows);
        l.placements.iter().filter(|p| p.n_vars != usize::MAX).map(|p| 1usize << p.n_vars).sum()
    };
    let mut r = s.table_heights;
    r[6] += (16_830 - steps) as usize;
    r[4] += d15 as usize;
    r[1] -= 2 * d15 as usize;
    let jump = committed_of(s.memory_used, r);
    r[1] += 2 * 1088;
    jump.max(committed_of(s.memory_used, r))
}

/// The evidence's read cut at `cuts` (`successor_seg_program::Plan`, which checks nothing) and proven as a chain:
/// each segment in a node of its own, the first with no child and every other over the run before it, the device's
/// signature verified whole in the last; then the two facts nodes. A segment that does not prove ends the chain:
/// nothing after it can be proven, since each takes the run before it from that run's proof.
fn chain(name: &str, evidence: &[u8], cuts: &[u64], key: [u8; PK_BYTES], signed: D32, credit: bool) -> Chain {
    StableProver::init();
    let plan = sp::Plan::new(evidence, cuts);
    let n = plan.segments.len();
    assert!(n >= 2, "{name}: cut into {n}");
    let seg = |index: usize| EconomicSuccessorSegment { evidence, plan: &plan, index, key, signed, credit, child: (index > 0).then_some(0) };
    let mut run: Option<Proven> = None;
    for k in 0..n - 1 {
        let kids: Vec<Proven> = run.take().into_iter().collect();
        match link(&format!("{name} segment {k} of {n}"), &kids, EconomicWork::SuccessorSegment(&seg(k))) {
            Ok(node) => run = Some(node),
            Err(why) => return Chain { segments: n, over_run: Err(why.clone()), with_last: Err(why) },
        }
    }
    let before = [run.expect("the run before the last segment")];
    let sig = stream::read(evidence).ok().map(|summary| stream::signature(evidence, &summary).to_vec());
    let signer = sig.as_deref().map(|s| (&key, &signed, s));
    let over_run = link_signed(&format!("{name} segment {} of {n}", n - 1), &before, EconomicWork::SuccessorSegment(&seg(n - 1)), signer).and_then(|whole| {
        let st = whole.0.economic.expect("a run's statement");
        assert_eq!((st.kind, st.device[0], st.device[16]), (EconomicKind::Successor, 1, 1), "{name}: a run from the first byte to the last");
        link(
            &format!("{name} facts over the run of {n}"),
            &[whole],
            EconomicWork::Facts(&EconomicFacts { successor_run: Some(SuccessorRun { child: 0, cuts: vec![] }), ..leaf_of() }),
        )
    });
    let here = Some((evidence.to_vec(), key, signed));
    let (successor, credit_successor) = if credit { (None, here) } else { (here, None) };
    let with_last = link_signed(
        &format!("{name} facts with segment {} of {n}", n - 1),
        &before,
        EconomicWork::Facts(&EconomicFacts {
            successor,
            credit_successor,
            successor_run: Some(SuccessorRun { child: 0, cuts: cuts.to_vec() }),
            ..leaf_of()
        }),
        signer,
    );
    Chain { segments: n, over_run, with_last }
}

/// `cuts` with the last segment held to the planner's budget for a last segment (`sp::BUDGET.last`): the last segment
/// verifies the device's signature, and past that budget it is over 2^24 at Core's signature bound
/// (`signature_200000` cut at two thirds: 16,711,680 words, margin 65,536; cut once at 100,000: 19,038,208). When what
/// is left after the last cut hashes more, the last cut moves to (or, if it falls before two thirds of what is left,
/// one more cut is put at) the first place from which it does not. What is proven is the same evidence's fact; only
/// where the read is cut changes.
fn held_to_last(evidence: &[u8], cuts: &[u64]) -> Vec<u64> {
    let field = sp::Plan::new(evidence, &[]).segments.last().expect("a segment").to.p;
    let last_of = |cut: u64, before: &[u64]| {
        let mut all = before.to_vec();
        all.push(cut);
        *sp::hashed(evidence, &sp::Plan::new(evidence, &all)).last().expect("a last segment")
    };
    let (&after, before) = cuts.split_last().expect("a cut");
    if last_of(after, before) <= sp::BUDGET.last {
        return cuts.to_vec();
    }
    // The least cut after the last one given whose last segment is within the budget (the budget holds the signature
    // field and more, so the cut just before the field is).
    let (mut lo, mut hi) = (after, field);
    while lo + 1 < hi {
        let mid = lo + (hi - lo) / 2;
        if last_of(mid, cuts) <= sp::BUDGET.last { hi = mid } else { lo = mid }
    }
    let mut held = cuts.to_vec();
    if after >= 2 * field / 3 {
        *held.last_mut().expect("a cut") = hi;
    } else {
        held.push(hi);
    }
    held
}

/// Cuts at a third and at two thirds of the bytes before the device's signature field (inside the longest run where
/// the evidence has a long one), the last segment held to its budget ([`held_to_last`]).
fn thirds(evidence: &[u8]) -> Vec<u64> {
    let field = sp::Plan::new(evidence, &[]).segments.last().expect("a segment").to.p;
    held_to_last(evidence, &[field / 3, 2 * field / 3])
}

/// SHAPES 2, 3 and 4, every variant, through the whole route of a step: Core's step at position 2 proven extending
/// the register's carry K_1; the merge of the claim registered for it; the facts it owes, which with the authority
/// inherited are the successor evidence's fact alone, proven by the leaf that reads the evidence as Core does; and
/// the discharge, whose carry K_2 owes nothing at the root Core's witness names. The carry of each owes exactly the
/// fact of its own evidence: the fact of the plain debit's evidence, another evidence of the same register and
/// position, does not discharge it. Then the same evidence read as a chain of three segments, whose facts node
/// (either kind) discharges the same carry to the same K_2.
#[test]
fn core_accepts_and_the_guest_proves_shapes_2_3_and_4_through_step_merge_facts_and_discharge() {
    let (k1, history, root_1) = register_at_1();
    let plain = fields(PLAIN);
    let p = step(&plain, "plain");
    let other = work(
        &[],
        EconomicWork::Facts(&EconomicFacts {
            successor: Some((
                p.inputs.successor.to_vec(),
                p.key,
                signed_in(p.inputs.successor, &p.inputs.genesis, &p.inputs.device, &p.key),
            )),
            ..leaf_of()
        }),
    )
    .expect("the plain debit's leaf");
    let shapes: [(&'static [u8], &[&str]); 3] = [
        (OPERATION_SIGNATURE, &["empty", "seven", "zeros"]),
        (ENTROPY, &["none", "short", "long"]),
        (ENCAPSULATED, &["small", "kem"]),
    ];
    let mut proven = Vec::new();
    for (vector, variants) in shapes {
        let f = fields(vector);
        for variant in variants {
            let s = step(&f, variant);
            let i = &s.inputs;
            assert_eq!((i.position_prev, i.root_prev), (1, root_1), "{variant}: a step at 2 of the register");
            let debit = match econ::debit_step(i) {
                Ok(debit) => debit,
                Err(e) => panic!("{variant}: the step reference: {}", e.0),
            };
            let step2 = EconomicStep {
                step: EconomicStepKind::Debit(debit.clone()),
                position_prev: 1,
                root_prev: i.root_prev,
            };
            let step2 = aggregate_economic::<StableProver>(
                std::slice::from_ref(&k1),
                vec![],
                vec![],
                None,
                OutputClaims::All,
                1,
                &[],
                Some(&step2),
            )
            .map(|(claims, proof, _)| (claims, proof));
            let step2 = must_prove(&format!("{variant}: the step"), step2);
            assert!(step2.1.verify_economic(&step2.0), "{variant}: the step verifies");
            let merge = EconomicMerge {
                claim: i.claim.to_vec(),
                owed: efp::Owed::of(&debit),
                history: history.siblings(2),
            };
            let carry = must_prove(&format!("{variant}: the merge"), work(&[step2], EconomicWork::Merge(&merge)));
            let c2 = carry.0.economic.expect("the carry");
            let key = debit.owed[3].key;
            let signed = debit.owed[3].message;
            assert_eq!((key, signed), (s.key, signed_in(i.successor, &i.genesis, &i.device, &s.key)));
            let fact = stream::successor_fact(i.successor, &i.genesis, &i.device, &key).expect("Core accepts the evidence");
            assert_eq!(c2.owed, vault_step::facts::list(&[fact]), "{variant}: the carry owes the evidence's fact alone");
            let facts = must_prove(
                &format!("{variant}: the facts"),
                work(&[], EconomicWork::Facts(&EconomicFacts { successor: Some((i.successor.to_vec(), key, signed)), ..leaf_of() })),
            );
            assert_eq!(facts.0.economic.expect("a list").network, c2.owed, "{variant}: the facts proven are the owed list");
            assert_eq!(
                work(&[carry.clone(), other.clone()], EconomicWork::Discharge(&EconomicDischarge { carry: 0, facts: 1 })).err(),
                Some(AggregateError::ProvingFailed),
                "{variant}: another evidence's fact discharged the carry"
            );
            let k2 = must_prove(
                &format!("{variant}: the discharge"),
                work(&[carry.clone(), facts], EconomicWork::Discharge(&EconomicDischarge { carry: 0, facts: 1 })),
            );
            let s2 = k2.0.economic.expect("K_2");
            assert_eq!(
                (s2.kind, s2.position, s2.root, s2.owed),
                (EconomicKind::Carry, 2, debit.witness.root, [0; 32]),
                "{variant}: K_2"
            );
            // The same evidence read in three proofs: the facts node over the run, and the one that reads the last
            // segment itself, each state the owed list and each discharges the carry to the same K_2.
            let chained = chain(variant, i.successor, &thirds(i.successor), key, signed, false);
            assert_eq!(chained.segments, 3, "{variant}");
            assert_eq!(chained.lists(), [Ok(c2.owed), Ok(c2.owed)], "{variant}: the chain's facts are the owed list");
            for facts in [chained.over_run, chained.with_last] {
                let k = must_prove(
                    &format!("{variant}: the discharge by the chain's facts"),
                    work(&[carry.clone(), facts.expect("proven")], EconomicWork::Discharge(&EconomicDischarge { carry: 0, facts: 1 })),
                );
                let s = k.0.economic.expect("K_2");
                assert_eq!((s.kind, s.position, s.root, s.owed, s.claim), (s2.kind, s2.position, s2.root, s2.owed, s2.claim), "{variant}: K_2 by the chain");
            }
            proven.push(*variant);
        }
    }
    assert_eq!(proven, ["empty", "seven", "zeros", "none", "short", "long", "small", "kem"]);
}

// ── Shape 6 ─────────────────────────────────────────────────────────────────

/// SHAPE 6. Core accepts authority evidence of a device not alone in its tree, of two transitions, and of two
/// delegations and two transitions. The step reference accepts each, and the guest proves each one's fact: the
/// evidence read in segments as Core's resolver reads it (`guests/auth_seg.py`).
#[test]
fn core_accepts_and_the_guest_proves_authority_evidence_of_more_than_one_delegation_transition_or_device() {
    let f = fields(AUTHORITY);
    assert_eq!(
        ["device", "transition", "delegation"]
            .map(|v| authority_row(&f, v))
            .to_vec(),
        rows(&[
            ["device", "accepts", "accepts", "a fact", "proves the fact"],
            ["transition", "accepts", "accepts", "a fact", "proves the fact"],
            ["delegation", "accepts", "accepts", "a fact", "proves the fact"],
        ])
    );
}

// ── Shape 7 ─────────────────────────────────────────────────────────────────

/// SHAPE 7. Core accepts authority evidence that carries a later transition (signed or not) or a later delegation
/// it never consults. The step reference accepts each, and the guest proves each one's fact: the entries no walk
/// reads are decoded and stepped over.
#[test]
fn core_accepts_and_the_guest_proves_authority_evidence_carrying_entries_core_does_not_consult() {
    let f = fields(AUTHORITY_UNCONSULTED);
    assert_eq!(
        ["transition", "unsigned", "delegation"]
            .map(|v| authority_row(&f, v))
            .to_vec(),
        rows(&[
            ["transition", "accepts", "accepts", "a fact", "proves the fact"],
            ["unsigned", "accepts", "accepts", "a fact", "proves the fact"],
            ["delegation", "accepts", "accepts", "a fact", "proves the fact"],
        ])
    );
}

// ── Shape 8 ─────────────────────────────────────────────────────────────────

/// SHAPE 8. Core accepts a faucet claim at generation 2, one whose directory entry's evidence has a sibling in its
/// inclusion proof, and one whose entry is a byte longer (its counter 128, two bytes). The first is accepted since the
/// reserve-lineage carry: the claim owes F_res, the release's fact at its generation, which a facts node proves from
/// RC_2 (`vault_step::reserve`, `aggregation::reserve`). The release of each is read in segments
/// (`guests/rel_seg.py`, `aggregation::release`), whatever its entry's layout, and its leaf proves F_rel'.
#[test]
fn core_accepts_guest_proves_a_release_with_another_entry() {
    let f = fields(RELEASE);
    assert_eq!(
        ["second", "device", "counter"].map(|v| release_row(&f, v)).to_vec(),
        rows(&[
            ["second", "accepts", "a fact", "proves the fact", "a fact", "proves the fact"],
            ["device", "accepts", "a fact", "proves the fact", "a fact", "proves the fact"],
            ["counter", "accepts", "a fact", "proves the fact", "a fact", "proves the fact"],
        ])
    );
}

// ── Shapes 9 and 1 ──────────────────────────────────────────────────────────

/// SHAPE 9 and SHAPE 1. Core accepts a token's creation, which credits the whole supply from the token's genesis
/// release, and then a transfer of that token.
///
/// - `create`: the step reference accepts it as a creation (`econ::create_step`: the fee debit, the record inserted,
///   the supply credited from the genesis release, its anchored policy naming the register as creator and its supply
///   the credit's), and as a debit refuses it. Its two owed facts prove: the creation's successor fact (the read's
///   CreateToken arm, the device's signature verified in the proof holding its bytes) as the SDK proves it, and the
///   anchored policy's fact (the policy re-hashed to the token, parsed, releasing all its supply at creation) as the
///   run of its segments. The step program on it is `vault_step`'s `token_create_steps`; its step, merge and
///   discharge through the node on a register with its carry before it are `token_create.rs` (this vector holds no
///   carry K_1 for its register).
/// - `send`: the stream reference reads it and has its fact, as Core accepts it; the step reference accepts it; the
///   leaf parses the carried policy as Core's `parse_token_policy` does, hashes it to the operation's commit, finds
///   the token transferable, and proves the fact, whole, in segments and as the SDK proves it.
#[test]
fn core_accepts_a_token_creation_and_a_transfer_of_it_the_guest_proves_the_transfer() {
    let f = fields(TOKEN);
    // The creation: the step reference accepts it, and its two owed facts prove.
    let s = step(&f, "create");
    let i = &s.inputs;
    let policy = f["policy"];
    let created = econ::create_step(i, policy).unwrap_or_else(|e| panic!("create: the step reference: {}", e.0));
    assert_eq!(created.witness.policy_commit, d32(f["policy_commit"]), "create: the token created");
    assert_eq!(created.witness.root, d32(f["create_root"]), "create: the root Core's witness names");
    let signed = signed_in(i.successor, &i.genesis, &i.device, &s.key);
    let fact_cs = stream::create_successor_fact(i.successor, &i.genesis, &i.device, &s.key).expect("the reference's fact");
    let sdk = aggregation::successor::prove::<StableProver>(i.successor, s.key, signed, aggregation::successor::Of::Debit)
        .unwrap_or_else(|e| panic!("create: as the SDK proves it: {e}"));
    assert_eq!(sdk.facts.0.economic.expect("a list").network, vault_step::facts::list(&[fact_cs]), "create: its successor fact");
    let fact_policy = stream::anchored_policy_fact(policy, &created.witness.policy_commit).expect("the reference's fact");
    let (_, run, _) = aggregation::successor::prove_policy::<StableProver>(policy, created.witness.policy_commit)
        .unwrap_or_else(|e| panic!("create: the anchored policy: {e}"));
    let policy_facts = link(
        "create: the anchored policy's facts",
        &[run],
        EconomicWork::Facts(&EconomicFacts { successor_run: Some(SuccessorRun { child: 0, cuts: vec![] }), ..leaf_of() }),
    )
    .expect("the anchored policy's fact");
    assert_eq!(policy_facts.0.economic.expect("a list").network, vault_step::facts::list(&[fact_policy]), "create: its policy fact");
    // The transfer of the created token: its fact, in segments and as the SDK proves it.
    let s = step(&f, "send");
    let i = &s.inputs;
    let signed = signed_in(i.successor, &i.genesis, &i.device, &s.key);
    let fact_of = stream::successor_fact(i.successor, &i.genesis, &i.device, &s.key).expect("the reference's fact");
    let list = Ok(vault_step::facts::list(&[fact_of]));
    let chained = chain("send", i.successor, &thirds(i.successor), s.key, signed, false);
    assert_eq!(chained.lists(), [list.clone(), list], "send: read in segments");
    let sdk = aggregation::successor::prove::<StableProver>(i.successor, s.key, signed, aggregation::successor::Of::Debit);
    assert!(sdk.is_ok(), "send: as the SDK proves it");
    // As a debit: the step reference refuses the creation, and its evidence has no debit's fact.
    let create = debit_row(&f, "create");
    let [name, reference, fact, guest] = debit_row(&f, "send");
    assert_eq!(
        vec![create, [name, reference, fact, guest]],
        rows(&[
            [
                "create",
                "refuses: a pure debit is exactly one balance mutation",
                "no fact",
                // The leaf reads it as the creation it is and states the creation's fact (`create_successor`, its own
                // tag), which no debit's carry owes: no debit's fact is proven of it.
                "proves another fact",
            ],
            ["send", "accepts", "a fact", "proves the fact"],
        ])
    );
}

// ── Core's verdicts on mutated successor evidence ───────────────────────────

/// One evidence of `shape_successor_mutations.bin`: Core's own bytes for a transfer of the register, changed one way,
/// with the verdict of Core's check of a peer on the step carrying it (`accepted`, or `refused: ` and Core's words).
/// The vector holds the evidences and the register (its genesis, device and authority key), not whole steps: no
/// claim, manifest or witness names these evidences.
struct Mutation {
    name: String,
    evidence: &'static [u8],
    verdict: String,
}

struct Mutations {
    genesis: D32,
    device: D32,
    key: [u8; PK_BYTES],
    all: Vec<Mutation>,
}

fn mutations() -> Mutations {
    let f = fields(MUTATIONS);
    let n = u64::from_be_bytes(f["variants"].try_into().expect("a count"));
    let text = |name: String| String::from_utf8(f[name.as_str()].to_vec()).expect("text");
    Mutations {
        genesis: d32(f["genesis"]),
        device: d32(f["device"]),
        key: f["ak"].try_into().expect("a key"),
        all: (0..n)
            .map(|i| Mutation {
                name: text(format!("v{i}_name")),
                evidence: f[format!("v{i}_successor").as_str()],
                verdict: text(format!("v{i}_verdict")),
            })
            .collect(),
    }
}

/// What the leaf reads of any bytes, as the node's own writer lays it out (`successor_seg_program::Plan`, which
/// checks nothing): where its read ends (the end of the device's signature, 49,856 bytes after the signature
/// field's key and length), and the digest the register's device signs for the commitment and the operation digest
/// read (`substrate_signing_digest`), which is the digest an honest device signed and the one a prover would name.
fn as_read(m: &Mutations, evidence: &[u8]) -> (usize, D32) {
    let plan = sp::Plan::new(evidence, &[]);
    let to = &plan.segments.last().expect("a segment").to;
    let end = to.p as usize + 4 + vault_step::spx::SIG_BYTES;
    (end, econ::substrate_sign_digest(&m.genesis, &m.device, &to.c_dsm_plus, &to.operation_digest))
}

/// `successor_evidence_addr`.
fn evidence_addr(evidence: &[u8]) -> D32 {
    vault_step::reference::h(econ::TAG_SUCCESSOR_EVIDENCE, &[evidence])
}

/// Every mutated evidence Core accepted, proven as the SDK proves it (`aggregation::successor::prove`): on a facts
/// leaf that reads it whole in one proof, or, past one proof's budget (`signature_200000`), in the segments the
/// planner cuts, the facts node reading the last itself. Either way the facts node proves the fact the stream
/// reference states of it for the register. A whole read of `signature_200000` is refused before proving: one proof
/// holds no more than its budget. This is the facts level and no further: the vector holds raw evidences with
/// Core's verdict, not steps, so there is no claim whose carry would owe these facts and nothing for a step, a merge
/// or a discharge to be proven of.
#[test]
fn the_guest_proves_the_fact_of_every_mutated_evidence_core_accepts() {
    let m = mutations();
    let mut proven = Vec::new();
    for v in m.all.iter().filter(|v| v.verdict == "accepted") {
        let fact = stream::successor_fact(v.evidence, &m.genesis, &m.device, &m.key);
        assert!(fact.is_some(), "{}: the reference has no fact of evidence Core accepted", v.name);
        let (end, signed) = as_read(&m, v.evidence);
        assert_eq!(end, v.evidence.len(), "{}", v.name);
        let facts = EconomicFacts {
            successor: Some((v.evidence.to_vec(), m.key, signed)),
            ..leaf_of()
        };
        if sp::planned_cuts(v.evidence, &sp::BUDGET).is_empty() {
            assert_eq!(leaf(facts, fact), "proves the fact", "{}", v.name);
        } else {
            assert_eq!(leaf(facts, fact), NO_WHOLE_READ, "{}: read whole", v.name);
            let p = aggregation::successor::prove::<StableProver>(v.evidence, m.key, signed, aggregation::successor::Of::Debit)
                .unwrap_or_else(|e| panic!("{}: {e}", v.name));
            assert!(p.count() > 1, "{}: in segments", v.name);
            assert!(p.facts.1.verify_economic(&p.facts.0), "{}: the facts node verifies", v.name);
            let stated = p.facts.0.economic.expect("a facts node's statement").network;
            assert_eq!(Some(stated), fact.map(|f| vault_step::facts::list(&[f])), "{}: in segments", v.name);
        }
        proven.push(v.name.as_str());
    }
    assert_eq!(
        proven,
        [
            "plain",
            "signature_empty",
            "signature_seven",
            "signature_200000",
            "entropy_none",
            "entropy_31",
            "entropy_64",
            "entropy_70000",
            "encapsulated_empty",
            "encapsulated_32",
            "entropy_none_encapsulated_32",
            "entropy_none_encapsulated_empty",
            "online_checked",
            "amount_locked_half",
        ]
    );
}

/// Every mutated evidence Core refused, on a facts leaf, offered as a debit's and as a credit's: none yields a proof
/// of a fact at its address. For all but two no proof is made at all. The two are evidence whose only fault is bytes
/// after the device's signature (`trailing_byte`, `unknown_field_after`): the leaf reads to the signature's end and
/// no further, so it proves the fact of the evidence without those bytes, which Core accepts, at that evidence's
/// address, which is not the refused evidence's (an address is the digest of exactly the bytes read). A step whose
/// manifest names the refused evidence's address owes a fact no proof states.
#[test]
fn no_mutated_evidence_core_refuses_has_a_proof_of_a_fact_at_its_address() {
    let m = mutations();
    let refused: Vec<&Mutation> = m.all.iter().filter(|v| v.verdict != "accepted").collect();
    assert!(refused.iter().all(|v| v.verdict.starts_with("refused: ")));
    assert_eq!(refused.len(), 31);
    let mut read_short = Vec::new();
    for v in refused {
        let (end, signed) = as_read(&m, v.evidence);
        let evidence = Some((v.evidence.to_vec(), m.key, signed));
        let debit = leaf_stating(&EconomicFacts { successor: evidence.clone(), ..leaf_of() });
        let credit = leaf_stating(&EconomicFacts { credit_successor: evidence, ..leaf_of() });
        if debit.is_err() && credit.is_err() {
            // No proof made, or none written: evidence whose bytes, read as the program reads them, weigh past one
            // proof's budget is not read whole (it is read in segments, where it has no proof either: the chain
            // tests).
            for r in [&debit, &credit] {
                let why = r.as_ref().expect_err("no proof");
                assert!(why == "no proof" || why == NO_WHOLE_READ, "{}: {why}", v.name);
            }
            continue;
        }
        // A proof was made: of the evidence the leaf read, which ends before the refused evidence does.
        assert!(end < v.evidence.len(), "{}: a proof of evidence Core refused, read whole", v.name);
        let read = &v.evidence[..end];
        assert_ne!(evidence_addr(read), evidence_addr(v.evidence), "{}", v.name);
        let summary = match stream::read(read) {
            Ok(summary) => summary,
            Err(e) => panic!("{}: the bytes read: {}", v.name, e.0),
        };
        assert_eq!(summary.addr, evidence_addr(read), "{}", v.name);
        let of_read = stream::successor_fact(read, &m.genesis, &m.device, &m.key).expect("the fact of the bytes read");
        assert_eq!(debit, Ok(vault_step::facts::list(&[of_read])), "{}: as a debit's", v.name);
        let stream::Operation::Transfer { to_device, amount, policy_commit, .. } = summary.operation else {
            panic!("{}: a transfer", v.name)
        };
        let credit_of_read = vault_step::facts::credit_successor(
            &summary.addr,
            &summary.c_dsm_plus,
            &summary.operation_digest,
            &summary.embedded_parent,
            &m.key,
            &signed,
            &to_device,
            &policy_commit,
            amount,
        );
        assert_eq!(credit, Ok(vault_step::facts::list(&[credit_of_read])), "{}: as a credit's", v.name);
        read_short.push(v.name.as_str());
    }
    assert_eq!(read_short, ["trailing_byte", "unknown_field_after"]);
}

/// Every mutated evidence Core accepted, as a chain: its read cut at a third and at two thirds of the bytes before
/// the device's signature field, each segment proven over the run before it, and the fact stated by the facts node
/// over the whole run and by the facts node that reads the last segment itself. Both state the fact the stream
/// reference states, the one the leaf that reads the evidence whole states. The two long ones (`signature_200000`,
/// whose own signature field is 200,000 bytes, and `entropy_70000`) also as the planner cuts them
/// (`successor_seg_program::planned_cuts`): the first into two proofs; the second needs no cut, being within one
/// proof's budget, and is proven whole by the leaf above, so its chains here are the cut ones.
///
/// This is the chain's level and no further, as for the leaf: the vector holds raw evidences with Core's verdict,
/// not steps, so no claim's carry owes these facts and there is no step, merge or discharge to prove of them. The
/// chain through a step, its merge and its discharge is proven of shapes 2, 3 and 4 above.
#[test]
fn the_guest_proves_the_fact_of_every_mutated_evidence_core_accepts_as_a_chain() {
    let m = mutations();
    let mut proven = 0;
    for v in m.all.iter().filter(|v| v.verdict == "accepted") {
        let fact = stream::successor_fact(v.evidence, &m.genesis, &m.device, &m.key).expect("the reference's fact");
        let list = vault_step::facts::list(&[fact]);
        let (end, signed) = as_read(&m, v.evidence);
        assert_eq!(end, v.evidence.len(), "{}", v.name);
        let chained = chain(&v.name, v.evidence, &thirds(v.evidence), m.key, signed, false);
        assert_eq!(chained.segments, 3, "{}", v.name);
        assert_eq!(chained.lists(), [Ok(list), Ok(list)], "{}: in three segments", v.name);
        proven += 1;
    }
    assert_eq!(proven, 14);
    let named = |name: &str| match m.all.iter().find(|v| v.name == name) {
        Some(v) => v,
        None => panic!("no evidence {name}"),
    };
    // As the planner cuts them.
    let long = named("signature_200000");
    let planned = sp::planned_cuts(long.evidence, &sp::BUDGET);
    assert_eq!(planned.len(), 1, "signature_200000: two proofs");
    let fact = stream::successor_fact(long.evidence, &m.genesis, &m.device, &m.key).expect("the reference's fact");
    let chained = chain("signature_200000 as planned", long.evidence, &planned, m.key, as_read(&m, long.evidence).1, false);
    let list = vault_step::facts::list(&[fact]);
    assert_eq!((chained.segments, chained.lists()), (2, [Ok(list), Ok(list)]));
    assert_eq!(sp::planned_cuts(named("entropy_70000").evidence, &sp::BUDGET), Vec::<u64>::new(), "entropy_70000: one proof");
    // Cut elsewhere: once, in the middle of the long run; and at four places, the last a few bytes before the
    // signature field.
    for (name, cuts) in [
        ("signature_200000", vec![100_000u64]),
        ("signature_200000", vec![1_000, 60_000, 130_000, 200_300]),
        ("entropy_70000", vec![35_000]),
        ("entropy_70000", vec![150, 20_000, 50_000, 70_300]),
    ] {
        let v = named(name);
        let fact = stream::successor_fact(v.evidence, &m.genesis, &m.device, &m.key).expect("the reference's fact");
        let list = vault_step::facts::list(&[fact]);
        let cuts = held_to_last(v.evidence, &cuts);
        let chained = chain(&format!("{name} cut at {cuts:?}"), v.evidence, &cuts, m.key, as_read(&m, v.evidence).1, false);
        assert_eq!((chained.segments, chained.lists()), (cuts.len() + 1, [Ok(list), Ok(list)]), "{name} cut at {cuts:?}");
    }
}

/// Every mutated evidence Core refused, as a chain (cut at a third and at two thirds of the bytes its read takes
/// before the signature field), offered as a debit's and as a credit's: none yields a proof of a fact at its
/// address, from the facts node over the run or from the one that reads the last segment itself. Segments before
/// the one holding the fault do prove (each states only the digest of the read's state so far, which is no fact and
/// which no node takes for one); the chain ends at the segment that does not. The two whose only fault is bytes
/// after the device's signature are read to the signature's end, as by the leaf: the chain proves the fact of the
/// evidence without those bytes, at that evidence's address.
#[test]
fn no_mutated_evidence_core_refuses_has_a_chain_proving_a_fact_at_its_address() {
    let m = mutations();
    let refused: Vec<&Mutation> = m.all.iter().filter(|v| v.verdict != "accepted").collect();
    assert_eq!(refused.len(), 31);
    let mut read_short = Vec::new();
    let mut ended_at = std::collections::BTreeMap::<String, Vec<&str>>::new();
    for v in refused {
        let (end, signed) = as_read(&m, v.evidence);
        let cuts = thirds(v.evidence);
        if sp::Plan::new(v.evidence, &cuts).segments.len() < 2 {
            // The read ends before a cut can fall: the evidence has one segment, the leaf's, which the test above
            // shows has no proof.
            ended_at.entry("one segment: the leaf's".into()).or_default().push(&v.name);
            continue;
        }
        let debit = chain(&v.name, v.evidence, &cuts, m.key, signed, false);
        let credit = chain(&format!("{} as a credit's", v.name), v.evidence, &cuts, m.key, signed, true);
        let lists = [debit.lists(), credit.lists()];
        if lists.iter().flatten().all(|l| l.is_err()) {
            let [Err(why), ..] = debit.lists() else { unreachable!("refused") };
            let at = why.rsplit_once(&v.name).map_or(why.as_str(), |(_, at)| at).trim().to_string();
            ended_at.entry(at).or_default().push(&v.name);
            continue;
        }
        assert!(end < v.evidence.len(), "{}: a chain proving evidence Core refused, read whole", v.name);
        let read = &v.evidence[..end];
        assert_ne!(evidence_addr(read), evidence_addr(v.evidence), "{}", v.name);
        let summary = match stream::read(read) {
            Ok(summary) => summary,
            Err(e) => panic!("{}: the bytes read: {}", v.name, e.0),
        };
        assert_eq!(summary.addr, evidence_addr(read), "{}", v.name);
        let of_read = vault_step::facts::list(&[stream::successor_fact(read, &m.genesis, &m.device, &m.key).expect("the fact of the bytes read")]);
        assert_eq!(lists[0], [Ok(of_read), Ok(of_read)], "{}: as a debit's", v.name);
        let stream::Operation::Transfer { to_device, amount, policy_commit, .. } = summary.operation else {
            panic!("{}: a transfer", v.name)
        };
        let credit_of_read = vault_step::facts::list(&[vault_step::facts::credit_successor(
            &summary.addr,
            &summary.c_dsm_plus,
            &summary.operation_digest,
            &summary.embedded_parent,
            &m.key,
            &signed,
            &to_device,
            &policy_commit,
            amount,
        )]);
        assert_eq!(lists[1], [Ok(credit_of_read), Ok(credit_of_read)], "{}: as a credit's", v.name);
        read_short.push(v.name.as_str());
    }
    assert_eq!(read_short, ["trailing_byte", "unknown_field_after"]);
    for (at, names) in &ended_at {
        eprintln!("CHAIN refused evidence, the chain ends at [{at}]: {names:?}");
    }
    assert_eq!(ended_at.values().map(Vec::len).sum::<usize>(), 29);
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
            &c.embedded_parent,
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
/// operation (its recipient device, its asset, its amount) and not the payer's operation digest.
#[test]
fn core_accepts_and_the_guest_proves_a_credit_whose_own_operation_is_not_the_payers() {
    // The two operations differ where Core holds the payee's to nothing, and agree where it holds it.
    let f = fields(CREDIT_OTHER);
    let a = ep::credit_vector_payer(&f).expect("the payer's debit at 2");
    let payer = econ::debit_step_unsigned(&a).expect("the payer's debit");
    let b = payee(&f);
    let own = operation_of(b.evidence);
    let theirs = operation_of(a.successor);
    assert_ne!(vault_step::reference::h(econ::TAG_OPERATION_DIGEST, &[own]), payer.successor.operation_digest, "not the payer's operation");
    assert_eq!(own[OP_DEVICE], payer.successor.to_device);
    assert_eq!(own[OP_DEVICE], b.device);
    assert_eq!(own[OP_VALUE], payer.successor.amount.to_le_bytes());
    assert_eq!(own[OP_COMMIT], payer.successor.policy_commit);
    assert_ne!(own[OP_GENESIS], payer.successor.to_genesis);
    assert_ne!(own[OP_TERMS], theirs[OP_TERMS]);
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

// ── Narrow: Core's check without the acceptance bundle ──────────────────────

const CREDIT_VECTOR: &[u8] = vector!("economic_credit.bin");

/// Narrow equivalence (research build). Core's check of a credit includes the acceptance bundle's five signatures
/// (the payer's request signature, both EK certificates, both receipt signatures); the narrowed carry checks none of
/// them, and every other check is kept. Its inputs hold the bundle's address only (the manifest's one provenance entry
/// and the witness's source), never its bytes: with the bundle's bytes changed anywhere, the credit's inputs and owed
/// values are the same, so its step and merge prove the same statements. This is the intended difference, and it is
/// economic-safety equivalence, not acceptance equivalence: what the carry still refuses (another recipient, amount or
/// asset, a source consumed, a source that is not the payer's carry owing nothing, a payer transfer carrying an
/// authority policy) is what Core without the bundle refuses
/// (`the_narrowed_credit_proves_end_to_end_and_refuses_each_attack` and
/// `a_credit_of_a_transfer_carrying_an_authority_policy_is_refused` in the node's tests, and the credit rows above).
/// Core's own refusal of a changed bundle signature is Core's (`verify_peer_transfer_acceptance`); its restatement
/// here went with the wide carry on 2026-12-13.
#[test]
fn narrow_the_carry_reads_no_bundle_bytes() {
    let f = fields(CREDIT_VECTOR);
    let a = ep::credit_vector_payer(&f).expect("the payer's debit at 2");
    let payer = econ::debit_step_unsigned(&a).expect("the payer's debit");
    let c = ep::credit_vector_inputs(&f, &payer).expect("the payee's credit");
    let bundle = ep::credit_vector_object(&f, "DSM/peer-transfer-acceptance/v1", &c.acceptance_addr).expect("the bundle");
    let key = f
        .iter()
        .find(|(_, v)| v.as_ptr() == bundle.as_ptr() && v.len() == bundle.len())
        .map(|(k, _)| *k)
        .expect("the bundle's field");
    let honest = proven_credit(&f, &c).expect("the carry's step and merge on Core's credit");
    let honest_owes = efp::owed_facts(&honest.slot, &honest.owed, &honest.claim);
    let owed = format!("{:?}", efp::Owed::of_credit(&c).expect("the credit's owed values"));
    for at in [0, 100, bundle.len() / 2, bundle.len() - 1] {
        let mut changed = bundle.to_vec();
        changed[at] ^= 1;
        let mut g: std::collections::BTreeMap<&str, &[u8]> = f.iter().map(|(k, v)| (*k, *v)).collect();
        g.insert(key, &changed);
        let c2 = ep::credit_vector_inputs(&g, &payer).expect("the payee's credit, its bundle's bytes changed");
        assert_eq!(c2.acceptance_addr, c.acceptance_addr);
        assert_eq!(format!("{:?}", efp::Owed::of_credit(&c2).expect("owed")), owed, "bundle byte {at} changed");
    }
    assert_eq!(honest_owes.len(), 3, "the authority's fact, the credit successor's, the source: no bundle fact");
}
