//! Research build: the faucet reserve's lineage carry proven by the second program, from Core's releases of the
//! reserve's lineage (`research/reserve_vectors/vectors/reserve_lineage.bin`: A's release at generation 1, B's at 2,
//! C's at 3, and A's at 3 in another world; releases Core refuses as the successor of R_2).
//!
//! One test, the proofs made once: RC_1, RC_2 and RC_3 (`aggregation::reserve::extend`), each carry Core's X_g and d_g;
//! the reserve step's refusals through the node (a parent owing, a generation that is not the parent's next, another
//! set, another parent root, siblings not under the parent's history, a register carry as the parent); each claim at
//! g discharged against RC_g and refused against a carry of another generation, recipient or position; A's second
//! claim (g3: position 2, onto its present balance) as a step extending K_1, merged and discharged against A's RC_3; the kind's
//! cross refusals; the endpoint's outcomes from the head's cells. Two tests that prove nothing: why `reserve::extend`
//! refuses a release before proving, and the cells a wallet reads for a carry (none at generation 0).

use aggregation::endpoint::{self, ReserveCell, ReserveHead, ReserveHeadRefused};
use aggregation::reserve::{self, Proven};
use aggregation::{
    AggregateError, EconomicDischarge, EconomicFacts, EconomicKind, EconomicMerge, EconomicReserveStep, EconomicStep,
    EconomicStepKind, EconomicWork, OutputClaims, aggregate_economic, aggregate_economic_work,
};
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
    eprintln!("RESERVE {what}: cycles={}", stats.cycles);
    (claims, proof)
}

fn refused(what: &str, out: Made) {
    assert_eq!(out.err(), Some(AggregateError::ProvingFailed), "{what}");
    eprintln!("RESERVE refused: {what}");
}

fn work(kids: &[Proven], w: EconomicWork<'_>) -> Made {
    aggregate_economic_work::<StableProver>(kids, 1, w)
}

fn facts(kids: Vec<(usize, Vec<D32>)>) -> EconomicFacts {
    EconomicFacts {
        kids,
        authority: None,
        successor: None,
        credit_successor: None,
        faucet_successor: None,
        release_run: None,
        source: None,
        successor_run: None,
        reserve: None,
    }
}

/// The release leaf over `envelope`, over the run of its segments (mark 11, `aggregation::release::prove`), proven
/// first.
fn release_leaf(what: &str, envelope: &[u8]) -> Made {
    let _ = what;
    let run = aggregation::release::prove::<StableProver>(envelope)?;
    work(std::slice::from_ref(run.run()), EconomicWork::Facts(&EconomicFacts { release_run: Some(0), ..facts(vec![]) }))
}

fn entry_authority(envelope: &[u8]) -> rv::EntryAuthority {
    let (r, parts) = econ::release(envelope).expect("a release");
    let (a, _) = econ::authority(parts.entry_evidence, &r.entry.genesis, &r.entry.device, &r.entry.authority_position)
        .expect("the entry's evidence");
    rv::EntryAuthority::of(&a)
}

/// The reserve step through the node, from `kids` (the parent carry, if any, then the release leaf), stating what the
/// prover is given: the program decides.
fn reserve_step(kids: &[Proven], envelope: &[u8], siblings: Vec<D32>) -> Made {
    let rs = EconomicReserveStep {
        parent: (kids.len() == 2).then_some(0),
        facts: kids.len() - 1,
        release: rv::release_read(envelope).expect("Core's release decodes"),
        authority: entry_authority(envelope),
        history: siblings,
    };
    work(kids, EconomicWork::ReserveStep(&rs))
}

/// A claim at its register's position 1 proven up to its facts: the step's carry owing [F_auth, F_fsucc, F_res], and
/// the facts node of its first two.
struct Claim {
    merge: Proven,
    f12: Proven,
    list12: Vec<D32>,
    /// The authority position the claim's evidence proves its key at.
    list12_position: D32,
}

fn claim(f: &Fields, row: &str) -> Claim {
    let i = inputs(f, row);
    let faucet = econ::faucet_step(&i, field(f, row, "release")).unwrap_or_else(|e| panic!("{row}: {e:?}"));
    let step = EconomicStep { step: EconomicStepKind::Faucet(faucet.clone()), position_prev: 0, root_prev: i.root_prev };
    let s1 = made(&format!("{row} claim step"), aggregate_economic::<StableProver>(&[], vec![], vec![], None, OutputClaims::All, 1, &[], Some(&step)));
    let owed = efp::Owed::of_faucet(&faucet);
    let merge = made(
        &format!("{row} claim merge"),
        work(&[s1], EconomicWork::Merge(&EconomicMerge { claim: i.claim.to_vec(), owed, history: Fixed::default().siblings(1) })),
    );
    let o = &faucet.owed[3];
    let fa = efp::authority_fact_of(i.authority).expect("Core's authority");
    let succ = efp::faucet_successor_fact_unchecked(i.successor, &o.key, &o.message);
    let la = aggregation::authority::leaf_of::<StableProver>(&i).unwrap_or_else(|e| panic!("{row} authority leaf: {e:?}"));
    let ls = made(
        &format!("{row} faucet successor leaf"),
        work(&[], EconomicWork::Facts(&EconomicFacts { faucet_successor: Some((i.successor.to_vec(), o.key, o.message)), ..facts(vec![]) })),
    );
    let f12 = made(&format!("{row} facts 1-2"), work(&[la, ls], EconomicWork::Facts(&facts(vec![(0, vec![fa]), (1, vec![succ])]))));
    Claim { merge, f12, list12: vec![fa, succ], list12_position: faucet.manifest.authority_position }
}

fn discharge(c: &Claim, carry: &Proven) -> Made {
    let all = reserve::claim_fact::<StableProver>(&c.f12, &c.list12, carry).expect("the facts node over a carry owing nothing");
    work(&[c.merge.clone(), all], EconomicWork::Discharge(&EconomicDischarge { carry: 0, facts: 1 }))
}

#[test]
fn the_reserve_lineage_carry_proves_cores_lineage() {
    StableProver::init();
    let f = fields();
    let set = d32(f["storage_set_id"]);
    let mut h = Fixed::default();

    // ---- RC_1, RC_2, RC_3: Core's X_g and d_g ----
    let x1 = reserve::extend::<StableProver>(None, field(&f, "g1", "release"), &h.siblings(1)).unwrap_or_else(|e| panic!("RC_1: {e:?}"));
    let rc1 = x1.carry.clone();
    let c1 = reserve::verify(&rc1.0, &rc1.1).expect("RC_1 verifies");
    h.append(&c1.entry());
    let x2 = reserve::extend::<StableProver>(Some(&rc1), field(&f, "g2", "release"), &h.siblings(2)).unwrap_or_else(|e| panic!("RC_2: {e:?}"));
    let rc2 = x2.carry.clone();
    let c2 = reserve::verify(&rc2.0, &rc2.1).expect("RC_2 verifies");
    h.append(&c2.entry());
    let x3c = reserve::extend::<StableProver>(Some(&rc2), field(&f, "g3c", "release"), &h.siblings(3)).unwrap_or_else(|e| panic!("C's RC_3: {e:?}"));
    let rc3c = x3c.carry.clone();
    let c3c = reserve::verify(&rc3c.0, &rc3c.1).expect("C's RC_3 verifies");
    let x3a = reserve::extend::<StableProver>(Some(&rc2), field(&f, "g3", "release"), &h.siblings(3)).unwrap_or_else(|e| panic!("A's RC_3: {e:?}"));
    let rc3a = x3a.carry.clone();
    let c3a = reserve::verify(&rc3a.0, &rc3a.1).expect("A's RC_3 verifies");
    for (row, c, g) in [("g1", &c1, 1), ("g2", &c2, 2), ("g3c", &c3c, 3), ("g3", &c3a, 3)] {
        assert_eq!(c.generation, g, "{row}");
        assert_eq!(c.root, d32(field(&f, row, "x")), "{row}: Core's X_g");
        assert_eq!(c.digest, d32(field(&f, row, "d")), "{row}: Core's d_g");
        assert_eq!(c.storage_set_id, set, "{row}");
    }
    assert_eq!(c2.parent, rc1.1.commitment_economic(&rc1.0), "RC_2 names RC_1's statement");
    assert_eq!(c3c.parent, rc2.1.commitment_economic(&rc2.0), "RC_3 names RC_2's statement");
    let mut h3 = h.clone();
    h3.append(&c3c.entry());
    assert_eq!(c3c.history, h3.root(), "RC_3's history holds RC_1, RC_2, RC_3");
    eprintln!("RESERVE chain RC_1 -> RC_2 -> RC_3 proven");

    // ---- The reserve step refuses through the node ----
    let rel = |row: &str| made(&format!("release leaf {row}"), release_leaf(row, field(&f, row, "release")));
    let (rel2, rel3c) = (x2.release_leaf.clone(), x3c.release_leaf.clone());
    refused("a parent still owing its entry's authority fact", reserve_step(&[x1.step.clone(), rel2.clone()], field(&f, "g2", "release"), Fixed::default().siblings(2)));
    let mut h1 = Fixed::default();
    h1.append(&c1.entry());
    refused("generation 3 extending RC_1 (n is not g + 1)", reserve_step(&[rc1.clone(), rel3c.clone()], field(&f, "g3c", "release"), h1.siblings(3)));
    refused("generation 2 from R_0", reserve_step(&[rel2.clone()], field(&f, "g2", "release"), Fixed::default().siblings(2)));
    refused("RC_1's siblings under the empty history", reserve_step(&[rc1.clone(), rel2.clone()], field(&f, "g2", "release"), Fixed::default().siblings(2)));
    let skip = vault_step::release_seg_program::resolve(field(&f, "skip", "release")).ok().map(|r| r.fact());
    let skip_leaf = skip.map(|_| rel("skip"));
    if let Some(leaf) = &skip_leaf {
        refused("a release skipping a generation from RC_2", reserve_step(&[rc2.clone(), leaf.clone()], field(&f, "skip", "release"), h.siblings(4)));
    }
    let other_parent = rel("other_parent");
    refused("a release of another parent root from RC_2", reserve_step(&[rc2.clone(), other_parent], field(&f, "other_parent", "release"), h.siblings(3)));
    match vault_step::release_seg_program::resolve(field(&f, "other_set", "release")).ok().map(|r| r.fact()) {
        Some(_) => {
            let leaf = rel("other_set");
            refused("a release of another set from RC_2", reserve_step(&[rc2.clone(), leaf], field(&f, "other_set", "release"), h.siblings(3)));
        }
        None => refused("a release of another set: the release leaf", release_leaf("other_set", field(&f, "other_set", "release"))),
    }
    // The reference refuses each before anything is proven.
    assert!(matches!(reserve::extend::<StableProver>(Some(&rc1), field(&f, "g3c", "release"), &h1.siblings(3)), Err(reserve::ReserveError::Refused(_))));
    assert!(matches!(reserve::extend::<StableProver>(Some(&x1.step), field(&f, "g2", "release"), &h1.siblings(2)), Err(reserve::ReserveError::Refused(_))));

    // ---- Each claim against its own carry, and against another ----
    let a = claim(&f, "g1");
    let b = claim(&f, "g2");
    let c = claim(&f, "g3c");
    let k1 = made("A's claim against RC_1", discharge(&a, &rc1));
    let s1 = k1.0.economic.expect("K_1");
    assert_eq!((s1.kind, s1.position, s1.owed), (EconomicKind::Carry, 1, [0; 32]));
    made("B's claim against RC_2", discharge(&b, &rc2));
    made("C's claim against RC_3", discharge(&c, &rc3c));
    refused("B's claim (generation 2) against RC_1", discharge(&b, &rc1));
    refused("B's claim (generation 2) against RC_3", discharge(&b, &rc3c));
    refused("C's claim against A's RC_3 (the same generation, another recipient and position)", discharge(&c, &rc3a));
    refused("A's claim against RC_2", discharge(&a, &rc2));

    // ---- A's second claim (Core's g3): at position 2, onto its present balance, extending K_1 ----
    let i3 = inputs(&f, "g3");
    let g3 = econ::faucet_step(&i3, field(&f, "g3", "release")).expect("Core's claim at position 2");
    assert_eq!((g3.position_prev, g3.witness.before, g3.witness.after), (1, 10_000, 20_000));
    let a1 = a.merge.0.economic.expect("A's carry at position 1");
    assert_eq!((i3.root_prev, a1.position), (a1.root, 1), "g3 advances A's position 1");
    let mut ha = Fixed::default();
    ha.append(&vault_step::history::Entry {
        network: a1.network,
        genesis: a1.genesis,
        device: a1.device,
        position: a1.position,
        claim: a1.claim,
        root: a1.root,
    });
    let step3 = EconomicStep { step: EconomicStepKind::Faucet(g3.clone()), position_prev: 1, root_prev: i3.root_prev };
    let economic = |kids: &[Proven], s: &EconomicStep<'_>| {
        aggregate_economic::<StableProver>(kids, vec![], vec![], None, OutputClaims::All, 1, &[], Some(s))
    };
    refused("A's claim at position 2 with no carry to extend", economic(&[], &step3));
    refused("A's claim at position 2 extending B's K_2", economic(&[made("B's K_2", discharge(&b, &rc2))], &step3));
    let s3 = made("A's claim at position 2: step", economic(std::slice::from_ref(&k1), &step3));
    assert_eq!(s3.0.economic.expect("the step").parent, k1.1.commitment_economic(&k1.0), "the step names K_1");
    let m3 = made(
        "A's claim at position 2: merge",
        work(&[s3], EconomicWork::Merge(&EconomicMerge { claim: i3.claim.to_vec(), owed: efp::Owed::of_faucet(&g3), history: ha.siblings(2) })),
    );
    // The same evidence at the same position proved A's key at position 1: the authority is inherited, and the claim
    // owes its successor's fact and F_res.
    let o3 = &g3.owed[3];
    let succ3 = efp::faucet_successor_fact_unchecked(i3.successor, &o3.key, &o3.message);
    let ls3 = made(
        "A's claim at position 2: faucet successor leaf",
        work(&[], EconomicWork::Facts(&EconomicFacts { faucet_successor: Some((i3.successor.to_vec(), o3.key, o3.message)), ..facts(vec![]) })),
    );
    let inherited = i3.authority == inputs(&f, "g1").authority && g3.manifest.authority_position == a.list12_position;
    let (f3, list3) = if inherited {
        (made("A's claim at position 2: facts", work(&[ls3], EconomicWork::Facts(&facts(vec![(0, vec![succ3])])))), vec![succ3])
    } else {
        let fa3 = efp::authority_fact_of(i3.authority).expect("Core's authority");
        let la3 = aggregation::authority::leaf_of::<StableProver>(&i3).unwrap_or_else(|e| panic!("A's claim at position 2: authority leaf: {e:?}"));
        (made("A's claim at position 2: facts", work(&[la3, ls3], EconomicWork::Facts(&facts(vec![(0, vec![fa3]), (1, vec![succ3])])))), vec![fa3, succ3])
    };
    let c3 = Claim { merge: m3, f12: f3, list12: list3, list12_position: g3.manifest.authority_position };
    let k3 = made("A's claim at position 2 against A's RC_3", discharge(&c3, &rc3a));
    let s3k = k3.0.economic.expect("K_2 of A");
    assert_eq!((s3k.kind, s3k.position, s3k.root, s3k.owed), (EconomicKind::Carry, 2, g3.witness.root, [0; 32]));
    refused("A's claim at position 2 against C's RC_3", discharge(&c3, &rc3c));
    refused("A's claim at position 2 against RC_2", discharge(&c3, &rc2));

    // ---- The kind's cross refusals ----
    refused("a carry still owing as the reserve child of a facts node", work(std::slice::from_ref(&x2.step), EconomicWork::Facts(&EconomicFacts { reserve: Some(0), ..facts(vec![]) })));
    refused("a register carry as the reserve child of a facts node", work(std::slice::from_ref(&k1), EconomicWork::Facts(&EconomicFacts { reserve: Some(0), ..facts(vec![]) })));
    refused("RC_1 as a credit's source", work(std::slice::from_ref(&rc1), EconomicWork::Facts(&EconomicFacts { source: Some(0), ..facts(vec![]) })));
    refused("RC_1 as a facts child", work(std::slice::from_ref(&rc1), EconomicWork::Facts(&facts(vec![(0, vec![c1.authority])]))));
    refused("a register carry as the reserve step's parent", reserve_step(&[k1.clone(), rel2.clone()], field(&f, "g2", "release"), h1.siblings(2)));
    refused("a facts node as the reserve step's release", reserve_step(&[rc1.clone(), b.f12.clone()], field(&f, "g2", "release"), h1.siblings(2)));
    refused(
        "RC_1 as the parent of a claim's merge",
        work(std::slice::from_ref(&rc1), EconomicWork::Merge(&EconomicMerge {
            claim: inputs(&f, "g2").claim.to_vec(),
            owed: efp::Owed::of_faucet(&econ::faucet_step(&inputs(&f, "g2"), field(&f, "g2", "release")).expect("B's claim")),
            history: Fixed::default().siblings(1),
        })),
    );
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
    assert_eq!(endpoint::accept_reserve_head(&x2.step.0, &x2.step.1, &set, fin(&c2), ReserveCell::Open), Err(ReserveHeadRefused::Owes));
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
/// release. A release in no layout of the leaf's is `release_widths.rs`'s.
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
