//! Research build: the faucet reserve's lineage carry proven by the second program, from Core's releases of the
//! reserve's lineage (`research/reserve_vectors/vectors/reserve_lineage.bin`: A's release at generation 1, B's at 2,
//! C's at 3, and A's at 3 in another world; releases Core refuses as the successor of R_2).
//!
//! One test, the proofs made once: RC_1, RC_2 and RC_3 (`aggregation::reserve::extend`, one proof each: the release
//! read in one segment, its two signatures verified there once, the step), each carry Core's X_g and d_g; the reserve
//! step's refusals through the node (a generation that is not the parent's next, another set, another parent root,
//! siblings not under the parent's history, a register carry as the parent); each claim at g in its one proof with
//! RC_g its source child, refused with a carry of another generation, recipient or position; A's second claim (g3:
//! position 2, onto its present balance) in one proof over K_1 with A's RC_3; the kind's cross refusals; the
//! endpoint's outcomes from the head's cells. Two tests that prove nothing: why `reserve::extend` refuses a release
//! before proving, and the cells a wallet reads for a carry (none at generation 0).

use aggregation::endpoint::{self, ReserveCell, ReserveHead, ReserveHeadRefused};
use aggregation::reserve::{self, Proven};
use aggregation::{AggregateError, EconomicKind, EconomicReserveStep, EconomicStepKind, EconomicTransition, EconomicWork, aggregate_economic_work};
use isa::Prover;
use lean_vm_core::StableProver;
use std::collections::BTreeMap;
use vault_step::econ::{self, StepInputs};
use vault_step::econ_final_program as efp;
use vault_step::history::Fixed;
use vault_step::reserve as rv;

type D32 = [u8; 32];
type Fields = BTreeMap<&'static str, &'static [u8]>;

const VECTOR: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/reserve_lineage.bin");

fn fields() -> Fields {
    econ::vector_fields(VECTOR).expect("named fields")
}

fn d32(b: &[u8]) -> D32 {
    b.try_into().expect("32 bytes")
}

fn field(f: &Fields, row: &str, name: &str) -> &'static [u8] {
    f.get(format!("{row}_{name}").as_str()).copied().unwrap_or_else(|| panic!("no {row}_{name}"))
}

fn inputs(f: &Fields, row: &str) -> StepInputs<'static> {
    StepInputs {
        network: f["network"],
        storage_set_id: d32(f["storage_set_id"]),
        genesis: d32(field(f, row, "genesis")),
        device: d32(field(f, row, "device")),
        position_prev: u64::from_be_bytes(field(f, row, "position_prev").try_into().expect("8 bytes")),
        root_prev: d32(field(f, row, "root_prev")),
        claim: field(f, row, "claim"),
        manifest: field(f, row, "manifest"),
        witness: field(f, row, "witness"),
        successor: field(f, row, "successor"),
        authority: field(f, row, "authority"),
    }
}

type Made = Result<(aggregation::EconomicClaims, aggregation::AggregateProof, isa::Stats), AggregateError>;

fn made(what: &str, out: Made) -> Proven {
    let (claims, proof, stats) = out.unwrap_or_else(|e| panic!("{what}: {e:?}"));
    assert!(proof.verify_economic(&claims), "{what} verifies");
    eprintln!("RESERVE {what}: committed={} cycles={}", stats.total_committed, stats.cycles);
    (claims, proof)
}

fn refused(what: &str, out: Made) {
    assert!(matches!(out.as_ref().err(), Some(AggregateError::ProvingFailed | AggregateError::InvalidChild)), "{what}: {:?}", out.err());
    eprintln!("RESERVE refused: {what}");
}

fn work(kids: &[Proven], w: EconomicWork<'_>) -> Made {
    aggregate_economic_work::<StableProver>(kids, 1, w)
}

fn rc(what: &str, parent: Option<&Proven>, envelope: &[u8], siblings: &[D32]) -> Proven {
    let (node, stats) = reserve::extend::<StableProver>(parent, envelope, siblings).unwrap_or_else(|e| panic!("{what}: {e:?}"));
    eprintln!("RESERVE {what}: committed={} cycles={}", stats.total_committed, stats.cycles);
    node
}

fn entry_authority(envelope: &[u8]) -> rv::EntryAuthority {
    let (r, parts) = econ::release(envelope).expect("a release");
    let (a, _) = econ::authority(parts.entry_evidence, &r.entry.genesis, &r.entry.device, &r.entry.authority_position)
        .expect("the entry's evidence");
    rv::EntryAuthority::of(&a)
}

/// The reserve step through the node, over `kids` (the parent carry, if any), stating what the prover is given: the
/// program decides.
fn reserve_step(kids: &[Proven], envelope: &[u8], siblings: Vec<D32>) -> Made {
    let rs = EconomicReserveStep {
        parent: (kids.len() == 1).then_some(0),
        envelope,
        release: rv::release_read(envelope).expect("Core's release decodes"),
        authority: entry_authority(envelope),
        history: siblings,
    };
    work(kids, EconomicWork::ReserveStep(&rs))
}

/// A faucet claim's one proof over `kids` (its parent carry, if any, then RC_g, the last).
fn claim_of(f: &Fields, row: &str, kids: &[Proven], history: Vec<D32>) -> Made {
    let i = inputs(f, row);
    let faucet = econ::faucet_step(&i, field(f, row, "release")).unwrap_or_else(|e| panic!("{row}: {e:?}"));
    let owed = efp::Owed::of_faucet(&faucet);
    let t = EconomicTransition {
        step: EconomicStepKind::Faucet(faucet),
        position_prev: i.position_prev,
        root_prev: i.root_prev,
        claim: i.claim,
        owed,
        history,
        successor: i.successor,
        source: Some(kids.len().saturating_sub(1)),
    };
    work(kids, EconomicWork::Transition(&t))
}

#[test]
fn the_reserve_lineage_carry_proves_cores_lineage() {
    StableProver::init();
    let f = fields();
    let set = d32(f["storage_set_id"]);
    let mut h = Fixed::default();

    // ---- RC_1, RC_2, RC_3: Core's X_g and d_g ----
    let rc1 = rc("RC_1", None, field(&f, "g1", "release"), &h.siblings(1));
    let c1 = reserve::verify(&rc1.0, &rc1.1).expect("RC_1 verifies");
    h.append(&c1.entry());
    let rc2 = rc("RC_2", Some(&rc1), field(&f, "g2", "release"), &h.siblings(2));
    let c2 = reserve::verify(&rc2.0, &rc2.1).expect("RC_2 verifies");
    h.append(&c2.entry());
    let rc3c = rc("C's RC_3", Some(&rc2), field(&f, "g3c", "release"), &h.siblings(3));
    let c3c = reserve::verify(&rc3c.0, &rc3c.1).expect("C's RC_3 verifies");
    let rc3a = rc("A's RC_3", Some(&rc2), field(&f, "g3", "release"), &h.siblings(3));
    let c3a = reserve::verify(&rc3a.0, &rc3a.1).expect("A's RC_3 verifies");
    for (row, c, g) in [("g1", &c1, 1), ("g2", &c2, 2), ("g3c", &c3c, 3), ("g3", &c3a, 3)] {
        assert_eq!(c.generation, g, "{row}");
        assert_eq!(c.root, d32(field(&f, row, "x")), "{row}: Core's X_g");
        assert_eq!(c.digest, d32(field(&f, row, "d")), "{row}: Core's d_g");
        assert_eq!(c.storage_set_id, set, "{row}");
        assert_eq!(c.owed, [0; 32], "{row}: RC_g owes nothing");
    }
    assert_eq!(c2.parent, rc1.1.commitment_economic(&rc1.0), "RC_2 names RC_1's statement");
    assert_eq!(c3c.parent, rc2.1.commitment_economic(&rc2.0), "RC_3 names RC_2's statement");
    let mut h3 = h.clone();
    h3.append(&c3c.entry());
    assert_eq!(c3c.history, h3.root(), "RC_3's history holds RC_1, RC_2, RC_3");
    eprintln!("RESERVE chain RC_1 -> RC_2 -> RC_3 proven");

    // ---- The reserve step refuses through the node ----
    let mut h1 = Fixed::default();
    h1.append(&c1.entry());
    refused("generation 3 extending RC_1 (n is not g + 1)", reserve_step(std::slice::from_ref(&rc1), field(&f, "g3c", "release"), h1.siblings(3)));
    refused("generation 2 from R_0", reserve_step(&[], field(&f, "g2", "release"), Fixed::default().siblings(2)));
    refused("RC_1's siblings under the empty history", reserve_step(std::slice::from_ref(&rc1), field(&f, "g2", "release"), Fixed::default().siblings(2)));
    if vault_step::release_seg_program::resolve(field(&f, "skip", "release")).is_ok() {
        refused("a release skipping a generation from RC_2", reserve_step(std::slice::from_ref(&rc2), field(&f, "skip", "release"), h.siblings(4)));
    }
    refused("a release of another parent root from RC_2", reserve_step(std::slice::from_ref(&rc2), field(&f, "other_parent", "release"), h.siblings(3)));
    if vault_step::release_seg_program::resolve(field(&f, "other_set", "release")).is_ok() {
        refused("a release of another set from RC_2", reserve_step(std::slice::from_ref(&rc2), field(&f, "other_set", "release"), h.siblings(3)));
    }
    // The reference refuses before anything is proven.
    assert!(matches!(reserve::extend::<StableProver>(Some(&rc1), field(&f, "g3c", "release"), &h1.siblings(3)), Err(reserve::ReserveError::Refused(_))));

    // ---- Each claim against its own carry, and against another ----
    let at1 = || Fixed::default().siblings(1);
    let k1 = made("A's claim against RC_1", claim_of(&f, "g1", std::slice::from_ref(&rc1), at1()));
    let s1 = k1.0.economic.expect("K_1");
    assert_eq!((s1.kind, s1.position, s1.owed), (EconomicKind::Carry, 1, [0; 32]));
    let bk = made("B's claim against RC_2", claim_of(&f, "g2", std::slice::from_ref(&rc2), at1()));
    made("C's claim against RC_3", claim_of(&f, "g3c", std::slice::from_ref(&rc3c), at1()));
    refused("B's claim (generation 2) against RC_1", claim_of(&f, "g2", std::slice::from_ref(&rc1), at1()));
    refused("B's claim (generation 2) against RC_3", claim_of(&f, "g2", std::slice::from_ref(&rc3c), at1()));
    refused("C's claim against A's RC_3 (the same generation, another recipient and position)", claim_of(&f, "g3c", std::slice::from_ref(&rc3a), at1()));
    refused("A's claim against RC_2", claim_of(&f, "g1", std::slice::from_ref(&rc2), at1()));

    // ---- A's second claim (Core's g3): at position 2, onto its present balance, over K_1 ----
    let i3 = inputs(&f, "g3");
    let g3 = econ::faucet_step(&i3, field(&f, "g3", "release")).expect("Core's claim at position 2");
    assert_eq!((g3.position_prev, g3.witness.before, g3.witness.after), (1, 10_000, 20_000));
    assert_eq!((i3.root_prev, s1.position), (s1.root, 1), "g3 advances A's position 1");
    let mut ha = Fixed::default();
    ha.append(&vault_step::history::Entry { network: s1.network, genesis: s1.genesis, device: s1.device, position: s1.position, claim: s1.claim, root: s1.root });
    let ka2 = made("A's claim at position 2 over K_1, A's RC_3 the source", claim_of(&f, "g3", &[k1.clone(), rc3a.clone()], ha.siblings(2)));
    let s3k = ka2.0.economic.expect("K_2 of A");
    assert_eq!((s3k.kind, s3k.position, s3k.root, s3k.owed), (EconomicKind::Carry, 2, g3.witness.root, [0; 32]));
    assert_eq!(s3k.parent, k1.1.commitment_economic(&k1.0), "the claim names K_1");
    refused("A's claim at position 2 with C's RC_3", claim_of(&f, "g3", &[k1.clone(), rc3c.clone()], ha.siblings(2)));
    refused("A's claim at position 2 with RC_2", claim_of(&f, "g3", &[k1.clone(), rc2.clone()], ha.siblings(2)));
    assert!(claim_of(&f, "g3", std::slice::from_ref(&rc3a), ha.siblings(2)).is_err(), "A's claim at position 2 with no carry to extend");
    assert!(claim_of(&f, "g3", &[bk.clone(), rc3a.clone()], ha.siblings(2)).is_err(), "A's claim at position 2 over B's K_1");

    // ---- The kind's cross refusals ----
    refused("a register carry as a faucet claim's reserve source", claim_of(&f, "g1", std::slice::from_ref(&k1), at1()));
    refused("a register carry as the reserve step's parent", reserve_step(std::slice::from_ref(&k1), field(&f, "g2", "release"), h1.siblings(2)));
    // The endpoint of a register's head takes a statement of kind Carry alone (`endpoint::accept_head`'s first
    // check): a reserve-lineage carry states kind Reserve.
    assert_eq!(rc2.0.economic.expect("RC_2").kind, EconomicKind::Reserve);

    // ---- The endpoint of the reserve's head ----
    let fin = |c: &rv::Carry| ReserveCell::Final { child_root: c.root, release_addr: c.step };
    let held = |c: &rv::Carry| ReserveCell::LeaderHeld { child_root: c.root, release_addr: c.step };
    let to_read = endpoint::reserve_cells_to_read(&c2).expect("a carry at generation 2 has a parent cell");
    assert_eq!(to_read.parent, (1, c1.step));
    assert_eq!(to_read.head, (2, c2.step));
    assert_eq!(rv::root_at(&set, to_read.parent.0, &to_read.parent.1), Some(c1.root), "the parent cell is R_1's");
    let head = |parent: ReserveCell, head: ReserveCell| endpoint::accept_reserve_head(&rc2.0, &rc2.1, &set, parent, head);
    assert_eq!(head(fin(&c2), ReserveCell::Open), Ok(ReserveHead::Current(c2)));
    assert_eq!(head(fin(&c2), fin(&c3c)), Ok(ReserveHead::Behind(c2)));
    assert_eq!(head(fin(&c2), held(&c3c)), Ok(ReserveHead::Pending));
    assert_eq!(head(fin(&c2), ReserveCell::Unavailable), Ok(ReserveHead::Unavailable));
    assert_eq!(head(held(&c2), ReserveCell::Open), Ok(ReserveHead::Pending));
    assert_eq!(head(ReserveCell::Unavailable, ReserveCell::Open), Ok(ReserveHead::Unavailable));
    assert_eq!(head(ReserveCell::Open, ReserveCell::Open), Err(ReserveHeadRefused::ParentOpen));
    assert_eq!(head(fin(&c3c), ReserveCell::Open), Err(ReserveHeadRefused::ParentHoldsAnother));
    assert_eq!(head(held(&c3c), ReserveCell::Open), Err(ReserveHeadRefused::ParentHoldsAnother));
    assert_eq!(endpoint::accept_reserve_head(&rc2.0, &rc2.1, &[7; 32], fin(&c2), ReserveCell::Open), Err(ReserveHeadRefused::AnotherSet));
    assert_eq!(endpoint::accept_reserve_head(&k1.0, &k1.1, &set, fin(&c2), ReserveCell::Open), Err(ReserveHeadRefused::NotAReserveCarry));
    assert_eq!(endpoint::accept_reserve_head(&rc2.0, &rc1.1, &set, fin(&c2), ReserveCell::Open), Err(ReserveHeadRefused::ProofInvalid));
    // From a kept carry: RC_3 holds RC_1 (by its witness), RC_2 is the kept one, A's RC_3 is not C's.
    let from = |kept: &rv::Carry, n: &Proven, w: Option<&vault_step::history::FixedWitness>| {
        endpoint::accept_reserve_head_from(kept, &n.0, &n.1, &set, fin(&reserve::verify(&n.0, &n.1).expect("a carry")), ReserveCell::Open, w)
    };
    assert_eq!(from(&c1, &rc3c, Some(&h3.witness(1))), Ok(ReserveHead::Current(c3c)));
    assert_eq!(from(&c2, &rc3c, Some(&h3.witness(2))), Ok(ReserveHead::Current(c3c)));
    assert_eq!(from(&c2, &rc2, None), Ok(ReserveHead::Current(c2)));
    assert_eq!(from(&c3a, &rc3c, None), Err(ReserveHeadRefused::NotTheKeptHead));
    assert_eq!(from(&c3c, &rc2, None), Err(ReserveHeadRefused::KeptIsLater));
    assert_eq!(from(&c1, &rc3c, None), Err(ReserveHeadRefused::NoAncestry));
    assert_eq!(from(&c1, &rc3c, Some(&h3.witness(2))), Err(ReserveHeadRefused::NotAnAncestor));
    let mut h3a = h.clone();
    h3a.append(&c3a.entry());
    assert_eq!(from(&c3a, &rc3c, Some(&h3a.witness(3))), Err(ReserveHeadRefused::NotTheKeptHead));
}

/// `reserve::extend` says why a release has no carry before anything is proven: a flipped byte in the release's
/// signature or the entry's is a bad signature, the release at generation 800,000,000 (a five-byte varint, in a
/// layout of the leaf's) is refused by the reference as R_0's successor, and bytes Core does not decode are not a
/// release.
#[test]
fn extend_says_why_a_release_has_no_carry() {
    let f = fields();
    let e = field(&f, "g1", "release");
    let at_1 = Fixed::default().siblings(1);
    for at in [efp::RELEASE_SIG_AT + 100, efp::RELEASE_ENTRY_SIG_AT + 100] {
        let mut x = e.to_vec();
        x[at] ^= 1;
        assert!(matches!(reserve::extend::<StableProver>(None, &x, &at_1), Err(reserve::ReserveError::SignatureInvalid)), "byte {at} flipped");
    }
    assert!(matches!(
        reserve::extend::<StableProver>(None, field(&f, "at_800m", "release"), &at_1),
        Err(reserve::ReserveError::Refused(_))
    ));
    assert!(matches!(reserve::extend::<StableProver>(None, &e[..1000], &at_1), Err(reserve::ReserveError::NotARelease)));
}

/// The cells a wallet reads for a carry at generation g: R_{g-1}'s and R_g's; at generation 0 (R_0 itself, never a
/// carry) none, rather than a parent at generation 2^64 − 1.
#[test]
fn the_cells_to_read_start_at_generation_one() {
    let c = rv::Carry {
        generation: 1,
        storage_set_id: [1; 32],
        root: [2; 32],
        digest: [3; 32],
        step: [4; 32],
        step_prev: [5; 32],
        recipient_genesis: [6; 32],
        recipient_device: [7; 32],
        operation_digest: [8; 32],
        position: 1,
        key: [9; vault_step::spx::PK_BYTES],
        authority: [10; 32],
        parent: [0; 32],
        owed: [0; 32],
        history: [11; 32],
    };
    let at_1 = endpoint::reserve_cells_to_read(&c).expect("generation 1 has R_0's cell to read");
    assert_eq!((at_1.parent, at_1.head), ((0, [5; 32]), (1, [4; 32])));
    assert_eq!(endpoint::reserve_cells_to_read(&rv::Carry { generation: 0, ..c }), None);
    let last = endpoint::reserve_cells_to_read(&rv::Carry { generation: u64::MAX, ..c }).expect("a parent cell");
    assert_eq!(last.parent.0, u64::MAX - 1);
}
