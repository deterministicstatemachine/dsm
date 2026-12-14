//! Research build: the reserve-lineage carry's reference (`vault_step::reserve`) against Core's verdicts on the
//! reserve's lineage (`research/reserve_vectors`, built with Core's public API outside Core: three releases in a row by
//! two registers and a third register's at generation 3, releases Core refuses, the end of the supply).
//!
//! Each row asserts the reference's verdict is Core's, and where Core establishes a state, that X_g and d_g are Core's
//! bytes. Then the carry chain RC_1, RC_2, RC_3 from those releases, the reserve step's refusals, and a faucet claim's
//! F_res: the merge owes for a claim exactly the fact `claim_fact` states of the claim's own carry, and of no other.

mod common;

use std::collections::BTreeMap;
use vault_step::econ::{self, StepInputs};
use vault_step::econ_final_program as efp;
use vault_step::history::Fixed;
use vault_step::reserve::{self as rv, Carry, EntryAuthority};

type D32 = [u8; 32];
type Fields = BTreeMap<&'static str, &'static [u8]>;

const VECTOR: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/reserve_lineage.bin");

fn fields() -> Fields {
    econ::vector_fields(VECTOR).expect("named fields")
}

fn d32(b: &[u8]) -> D32 {
    b.try_into().expect("32 bytes")
}

fn u64_of(b: &[u8]) -> u64 {
    u64::from_be_bytes(b.try_into().expect("8 bytes"))
}

fn set(f: &Fields) -> D32 {
    d32(f["storage_set_id"])
}

fn field(f: &Fields, row: &str, name: &str) -> &'static [u8] {
    f.get(format!("{row}_{name}").as_str()).copied().unwrap_or_else(|| panic!("no {row}_{name}"))
}

/// The reference's verdict in the vector's words: `accepted`, or `refused: ` and the class Core would name.
fn class(r: Result<econ::ReserveState, rv::Refused>) -> String {
    match r {
        Ok(_) => "accepted".into(),
        Err(rv::Refused(why)) => format!(
            "refused: {}",
            match why {
                "release does not succeed this reserve state" => "ParentRootMismatch",
                "release generation is not the parent's successor" => "GenerationIsNotSuccessor",
                "release names a foreign storage set" => "ForeignSet",
                "release exceeds what remains" => "ExceedsReserve",
                other => other,
            }
        ),
    }
}

/// Core's verdict reduced to its class: `accepted`, or `refused: ` and the refusal's innermost variant name.
fn core_class(verdict: &str) -> String {
    if verdict == "accepted" {
        return verdict.into();
    }
    for c in ["ParentRootMismatch", "GenerationIsNotSuccessor", "ForeignSet", "ExceedsReserve"] {
        if verdict.contains(c) {
            return format!("refused: {c}");
        }
    }
    panic!("a refusal the test does not name: {verdict}")
}

fn release_verdict(f: &Fields, row: &str) -> Result<econ::ReserveState, rv::Refused> {
    rv::release_verdict(
        &set(f),
        u64_of(field(f, row, "parent_generation")),
        &d32(field(f, row, "parent_predecessor")),
        field(f, row, "release"),
    )
}

#[test]
fn x0_and_d0_are_cores() {
    let f = fields();
    assert_eq!(rv::genesis(&set(&f)).root(), d32(f["x0"]));
    assert_eq!(rv::genesis_digest(&set(&f)), d32(f["d0"]));
}

/// Every row: the reference's verdict on the release from its parent state is Core's, and where Core establishes the
/// child, its root and generation digest are Core's bytes.
#[test]
fn the_reference_gives_cores_verdict_on_every_release_row() {
    let f = fields();
    let rows = ["g1", "g2", "g3c", "g3", "other_parent", "skip", "other_set", "at_800m", "past_800m"];
    let mut table = Vec::new();
    for row in rows {
        let core = core_class(std::str::from_utf8(field(&f, row, "verdict")).expect("words"));
        let ours = release_verdict(&f, row);
        if let (Ok(state), Some(x)) = (&ours, f.get(format!("{row}_x").as_str())) {
            assert_eq!(state.root(), d32(x), "{row}: X_g");
            if let Some(d) = f.get(format!("{row}_d").as_str()) {
                let digest = rv::generation_digest(state.generation, &d32(field(&f, row, "d_parent")), &state.root(), &state.predecessor);
                assert_eq!(digest, d32(d), "{row}: d_g");
            }
        }
        table.push([row.to_string(), core, class(ours)]);
    }
    for [row, core, ours] in &table {
        eprintln!("RESERVE ROW {row}: Core {core}; reference {ours}");
        assert_eq!(core, ours, "{row}");
    }
}

fn inputs(f: &Fields, row: &str) -> StepInputs<'static> {
    StepInputs {
        network: f["network"],
        storage_set_id: set(f),
        genesis: d32(field(f, row, "genesis")),
        device: d32(field(f, row, "device")),
        position_prev: u64_of(field(f, row, "position_prev")),
        root_prev: d32(field(f, row, "root_prev")),
        claim: field(f, row, "claim"),
        manifest: field(f, row, "manifest"),
        witness: field(f, row, "witness"),
        successor: field(f, row, "successor"),
        authority: field(f, row, "authority"),
    }
}

fn entry_authority(envelope: &[u8]) -> EntryAuthority {
    let (r, parts) = econ::release(envelope).expect("a release");
    let (a, _) = econ::authority(parts.entry_evidence, &r.entry.genesis, &r.entry.device, &r.entry.authority_position)
        .expect("the entry's evidence");
    EntryAuthority::of(&a)
}

/// The step from `parent` by the release of `row`, then discharged.
fn extend(history: &mut Fixed, parent: Option<(&Carry, &D32)>, envelope: &[u8]) -> Result<Carry, rv::Refused> {
    let read = rv::release_read(envelope).expect("Core's release decodes");
    let n = read.generation;
    let step = rv::reserve_step(parent, &read, &entry_authority(envelope), &history.siblings(n))?;
    let rc = rv::discharge(&step, &step.owed)?;
    history.append(&rc.entry());
    Ok(rc)
}

/// A stand-in for a parent proof's statement digest: the reference does not prove, so any 32 bytes do.
fn digest_of(c: &Carry) -> D32 {
    *blake3::hash(&c.digests().concat()).as_bytes()
}

/// RC_1, RC_2 and RC_3 (C's release and A's, each from RC_2): every carry's X_g and d_g are Core's, each history holds
/// every carry before it, and the reserve step refuses what Core refuses.
#[test]
fn the_carry_chain_is_cores_lineage() {
    let f = fields();
    let mut h = Fixed::default();
    let rc1 = extend(&mut h, None, field(&f, "g1", "release")).expect("RC_1");
    let rc2 = extend(&mut h, Some((&rc1, &digest_of(&rc1))), field(&f, "g2", "release")).expect("RC_2");
    for (row, rc) in [("g1", &rc1), ("g2", &rc2)] {
        assert_eq!(rc.root, d32(field(&f, row, "x")), "{row}: X_g");
        assert_eq!(rc.digest, d32(field(&f, row, "d")), "{row}: d_g");
    }
    assert_eq!(rc2.parent, digest_of(&rc1));
    assert_eq!(rc2.step_prev, rc1.step);
    for row in ["g3c", "g3"] {
        let mut hc = h.clone();
        let rc3 = extend(&mut hc, Some((&rc2, &digest_of(&rc2))), field(&f, row, "release")).expect("RC_3");
        assert_eq!(rc3.root, d32(field(&f, row, "x")), "{row}: X_3");
        assert_eq!(rc3.digest, d32(field(&f, row, "d")), "{row}: d_3");
        for kept in [&rc1, &rc2] {
            assert!(vault_step::history::fixed_holds(&rc3.history, &kept.entry(), &hc.witness(kept.generation)), "{row}: holds RC_{}", kept.generation);
        }
    }
    // The releases Core refuses as the successor of R_2, from RC_2, refused for the same reason.
    for (row, why) in [
        ("other_parent", "release does not succeed this reserve state"),
        ("skip", "release generation is not the parent's successor"),
        ("other_set", "release names a foreign storage set"),
    ] {
        let mut hc = h.clone();
        assert_eq!(extend(&mut hc, Some((&rc2, &digest_of(&rc2))), field(&f, row, "release")), Err(rv::Refused(why)), "{row}");
    }
    // A generation-3 release extending RC_1, and RC_2's own release from R_0.
    let mut h1 = Fixed::default();
    h1.append(&rc1.entry());
    assert_eq!(
        extend(&mut h1, Some((&rc1, &digest_of(&rc1))), field(&f, "g3c", "release")),
        Err(rv::Refused("release generation is not the parent's successor"))
    );
    assert_eq!(
        extend(&mut Fixed::default(), None, field(&f, "g2", "release")),
        Err(rv::Refused("a generation past 1 extends the carry of the generation before it"))
    );
    // A parent still owing its entry's authority fact.
    let read = rv::release_read(field(&f, "g2", "release")).expect("a release");
    let owing = Carry { owed: [1; 32], ..rc1 };
    let mut h1 = Fixed::default();
    h1.append(&rc1.entry());
    assert_eq!(
        rv::reserve_step(Some((&owing, &[0; 32])), &read, &entry_authority(field(&f, "g2", "release")), &h1.siblings(2)),
        Err(rv::Refused("the carry it extends still owes facts"))
    );
    // Siblings that do not show leaf n empty under the parent's history.
    assert_eq!(
        rv::reserve_step(Some((&rc1, &[0; 32])), &read, &entry_authority(field(&f, "g2", "release")), &Fixed::default().siblings(2)),
        Err(rv::Refused("the history siblings do not show leaf n empty under the parent's history"))
    );
    // A discharge with another list than the step owes.
    let step = rv::reserve_step(Some((&rc1, &[0; 32])), &read, &entry_authority(field(&f, "g2", "release")), &h1.siblings(2)).expect("the step");
    assert_eq!(rv::discharge(&step, &[0; 32]), Err(rv::Refused("the facts proven are not what the reserve step owes")));
}

/// A carry standing at generation `g` with the state `at_generation(g, predecessor)`: the reference proves nothing,
/// so a carry built from Core's state there is RC_g for the step's purposes.
fn carry_at(set: &D32, g: u64, predecessor: &D32) -> Carry {
    Carry {
        generation: g,
        storage_set_id: *set,
        root: rv::root_at(set, g, predecessor).expect("a generation the reserve has"),
        digest: [0x44; 32],
        step: *predecessor,
        step_prev: [0x45; 32],
        recipient_genesis: [0; 32],
        recipient_device: [0; 32],
        operation_digest: [0; 32],
        position: 1,
        key: [0; 64],
        authority: [0; 32],
        parent: [0; 32],
        owed: [0; 32],
        history: vault_step::history::empty(vault_step::history::DEPTH),
    }
}

/// The end of the supply: the release at generation 800,000,000 extends a carry at 799,999,999 (nothing remains after
/// it), and the one at 800,000,001 is refused, as Core's `release_constructible` decides.
#[test]
fn the_reserve_step_ends_where_cores_supply_does() {
    let f = fields();
    for (row, verdict) in [("at_800m", Ok(800_000_000u64)), ("past_800m", Err(rv::Refused("release exceeds what remains")))] {
        let envelope = field(&f, row, "release");
        let parent = carry_at(&set(&f), u64_of(field(&f, row, "parent_generation")), &d32(field(&f, row, "parent_predecessor")));
        let read = rv::release_read(envelope).expect("a release");
        let got = rv::reserve_step(Some((&parent, &[0; 32])), &read, &entry_authority(envelope), &Fixed::default().siblings(read.generation));
        assert_eq!(got.map(|c| c.generation), verdict, "{row}");
        if let Some(x) = f.get(format!("{row}_x").as_str()) {
            assert_eq!(rv::root_at(&set(&f), read.generation, &read.addr), Some(d32(x)), "{row}: Core's X");
        }
    }
}

/// A faucet claim at generation g owes F_res, which `claim_fact` of the claim's own carry RC_g states, and no other
/// carry's: not RC_{g-1}, nor the carry of another register's release at the same generation. The claim's step
/// reference accepts every claim Core accepts: at position 1 at every generation, and A's second claim at position 2
/// onto its present balance (Core's verdict on `g3`: accepted).
#[test]
fn a_claim_owes_the_fact_of_its_own_carry() {
    let f = fields();
    let mut h = Fixed::default();
    let rc1 = extend(&mut h, None, field(&f, "g1", "release")).expect("RC_1");
    let rc2 = extend(&mut h, Some((&rc1, &digest_of(&rc1))), field(&f, "g2", "release")).expect("RC_2");
    let rc3c = extend(&mut h.clone(), Some((&rc2, &digest_of(&rc2))), field(&f, "g3c", "release")).expect("C's RC_3");
    let rc3a = extend(&mut h.clone(), Some((&rc2, &digest_of(&rc2))), field(&f, "g3", "release")).expect("A's RC_3");
    let carries = [("RC_1", &rc1), ("RC_2", &rc2), ("C's RC_3", &rc3c), ("A's RC_3", &rc3a)];
    for (row, own) in [("g1", "RC_1"), ("g2", "RC_2"), ("g3c", "C's RC_3"), ("g3", "A's RC_3")] {
        let i = inputs(&f, row);
        let step = econ::faucet_step(&i, field(&f, row, "release")).unwrap_or_else(|e| panic!("{row}: {e:?}"));
        let owed = efp::Owed::of_faucet(&step);
        let claim = econ::claim(i.claim).expect("the claim").0;
        let slot = efp::slot(2, step.claim.position, &[
            step.claim.storage_set_id,
            i.genesis,
            i.device,
            i.root_prev,
            step.witness.root,
            [0; 32],
            [0; 32],
            step.successor.operation_digest,
            step.witness.addr,
            [0; 32],
            step.manifest.addr,
            step.manifest.authority_position,
            [0; 32],
            [0; 32],
            [0; 32],
            [0; 32],
            [0; 32],
            [0; 32],
        ]);
        let facts = efp::owed_facts(&slot, &owed, &claim);
        let f_res = *facts.last().expect("a faucet claim owes F_res last");
        for (name, carry) in carries {
            let fact = rv::claim_fact(carry).expect("a carry owing nothing");
            assert_eq!(fact == f_res, name == own, "{row} against {name}");
        }
    }
    let g3 = econ::faucet_step(&inputs(&f, "g3"), field(&f, "g3", "release")).expect("A's claim at position 2");
    assert_eq!((g3.position_prev, g3.witness.before, g3.witness.after), (1, 10_000, 20_000), "onto A's present balance");
    // A carry still owing has no claim fact.
    assert!(rv::claim_fact(&Carry { owed: [1; 32], ..rc2 }).is_err());
}

/// The step program proves every faucet claim Core accepts, as the reference states it: from the activation state
/// (`g1`), and at a later position onto a present balance (`g3`, A's second claim at position 2, 10,000 to 20,000).
/// Changed hints are refused: the activation flag at a later position, the presence flag, the balance before, the
/// position before.
#[test]
fn the_step_program_proves_a_faucet_claim_at_any_position() {
    use lean_vm_core::cpu::{prove, verify};
    use primitives::field::F128;
    use vault_step::econ_program::{econ_program, faucet_hints};
    let f = fields();
    let p = econ_program();
    for row in ["g1", "g3"] {
        let i = inputs(&f, row);
        let step = econ::faucet_step_unsigned(&i, field(&f, row, "release")).unwrap_or_else(|e| panic!("{row}: {e:?}"));
        let (witness, public) = faucet_hints(&step);
        let t = std::time::Instant::now();
        let (proof, stats) = prove(&p, &witness, public, 1).unwrap_or_else(|e| panic!("{row}: proving failed: {e:?}"));
        eprintln!(
            "FAUCET-AT {row} position_prev={} before={} cycles={} prove_ms={:.0}",
            step.position_prev,
            step.witness.before,
            stats.cycles,
            t.elapsed().as_secs_f64() * 1e3
        );
        verify(&p, &public, &proof).expect("verifies");
        // The activation flag is refused at a later position (the activation state is position 0 and the empty root);
        // at position 0 a step with the flag off states no activation, and its node then needs a parent carry at
        // position 0, which no carry is (as for every step kind).
        let flags: &[&str] = if step.position_prev == 0 { &["es_present"] } else { &["es_act", "es_present"] };
        for &name in flags {
            let mut w = witness.clone();
            let v = &mut common::stream(&mut w, name)[0][0];
            *v = *v + F128::from(1u128);
            common::refused(&p, &format!("{row}: {name} flipped"), &w, public);
        }
        // The digits are the position before (0), the generation (1), the balance before (2).
        for (k, what) in [(0, "another position before"), (2, "another balance before")] {
            let mut w = witness.clone();
            let d = &mut common::stream(&mut w, "es_digits")[k][0];
            *d = if *d == F128::from(1u128) { F128::from(2u128) } else { F128::from(1u128) };
            common::refused(&p, &format!("{row}: {what}"), &w, public);
        }
    }
}
