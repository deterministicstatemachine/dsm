//! Research build: position 1, the faucet claim from the activation root, as `econ::faucet_step` ports Core's checks,
//! held to the bytes and digests Core's own test made (`economic_debit_step.bin`, the `first_*` fields).

mod common;

use lean_vm_core::cpu::{prove, verify};
use std::collections::BTreeMap;
use vault_step::econ::*;
use vault_step::reference::D32;

const VECTOR: &[u8] =
    include_bytes!("../../../../../dsm_client/deterministic_state_machine/dsm/tests/vectors/economic_debit_step.bin");

fn fields() -> BTreeMap<&'static str, &'static [u8]> {
    vector_fields(VECTOR).expect("the vector's fields")
}

fn d(f: &BTreeMap<&str, &[u8]>, name: &str) -> D32 {
    f[name].try_into().expect("32 bytes")
}

#[test]
fn cores_faucet_claim_is_accepted_with_cores_digests() {
    let f = fields();
    let (i, release) = vector_first(&f).expect("position 1");
    let step = match faucet_step(&i, release) {
        Ok(step) => step,
        Err(Refused(why)) => panic!("Core's faucet claim refused: {why}"),
    };
    assert_eq!(step.claim.root, d(&f, "first_root"));
    assert_eq!(step.claim.entry_digest, d(&f, "first_claim_entry_digest"));
    assert_eq!(step.claim.sign_digest, d(&f, "first_claim_sign_digest"));
    assert_eq!(step.manifest.addr, d(&f, "first_manifest_addr"));
    assert_eq!(step.witness.addr, d(&f, "first_witness_addr"));
    assert_eq!(step.successor.addr, d(&f, "first_successor_addr"));
    assert_eq!(step.successor.operation_digest, d(&f, "first_operation_digest"));
    assert_eq!(step.successor.c_dsm_plus, d(&f, "first_c_dsm_plus"));
    assert_eq!(step.witness.operation_id, d(&f, "first_operation_id"));
    assert_eq!(step.successor.sign_digest, d(&f, "first_substrate_sign_digest"));
    assert_eq!(step.release.addr, d(&f, "first_release_addr"));
    assert_eq!(step.release.reserve_id, d(&f, "first_reserve_id"));
    assert_eq!(ReserveState::genesis(i.network, &i.storage_set_id).root(), d(&f, "first_reserve_root_prev"));
    assert_eq!(step.reserve.root(), d(&f, "first_reserve_root"));
    assert_eq!(step.witness.amount, u64::from_be_bytes(f["first_amount"].try_into().expect("8 bytes")));
    // The entry's evidence is the manifest's: proven once, no signatures of its own owed.
    assert_eq!(step.entry_authority, None);
    assert_eq!(step.owed.len(), 6);
}

/// Changed where Core reads it, each object is refused by the check Core refuses it by.
#[test]
fn a_changed_faucet_claim_is_refused() {
    let f = fields();
    let (i, release) = vector_first(&f).expect("position 1");
    let refused = |what: &str, i: StepInputs<'_>, release: &[u8]| {
        assert!(faucet_step_unsigned(&i, release).is_err(), "{what} was accepted");
    };
    let flip = |bytes: &[u8], at: usize| {
        let mut b = bytes.to_vec();
        b[at] ^= 1;
        b
    };
    // The release: its parent root, generation, amount, recipient position, operation digest, the claimant's AttA,
    // the entry's genesis, one evidence byte and the entry's Kyber key's length byte.
    for (what, at) in [
        ("another parent root", 40),
        ("another amount", 75),
        ("another recipient position", 146),
        ("another operation digest", 149),
        ("another AttA", 287),
        ("the entry naming another genesis", 329),
        ("one byte of the entry's evidence", 1722 + 50_000),
        ("the release's reserve id", 6),
    ] {
        let r = flip(release, at);
        refused(what, i, &r);
    }
    // Another generation: the step's operation, witness and release agree only on 1.
    let w = flip(i.witness, i.witness.len() - 33);
    refused("a witness naming generation 0", StepInputs { witness: &w, ..i }, release);
    let w = flip(i.witness, 140 + 6 + 4 + 31);
    refused("a credit of another amount", StepInputs { witness: &w, ..i }, release);
    let s = flip(i.successor, 106 + 41);
    refused("a faucet claim of another generation", StepInputs { successor: &s, ..i }, release);
    let s = flip(i.successor, 106);
    refused("an operation that is not a faucet claim", StepInputs { successor: &s, ..i }, release);
    refused("from position 1", StepInputs { position_prev: 1, ..i }, release);
}

/// The signatures owed are the six Core checks, each verifies, and one changed byte of any does not. (A changed byte
/// of the release's own signature is refused before that, by the address the witness names.)
#[test]
fn the_owed_signatures_are_the_ones_core_checks() {
    let f = fields();
    let (i, release) = vector_first(&f).expect("position 1");
    let step = faucet_step_unsigned(&i, release).ok().expect("Core's faucet claim");
    let r = vault_step::econ::release(release).ok().expect("the release decodes").0;
    assert_eq!((step.owed[4].key, step.owed[4].message), (r.claimant_key, r.sign_digest));
    assert_eq!((step.owed[5].key, step.owed[5].message), (r.entry.key, r.entry.sign_digest));
    for (n, owed) in step.owed.iter().enumerate() {
        assert!(vault_step::spx::verifies(&owed.key, &owed.message, owed.signature), "signature {n}");
        let mut sig = owed.signature.to_vec();
        sig[100] ^= 1;
        assert!(!vault_step::spx::verifies(&owed.key, &owed.message, &sig), "signature {n} changed");
    }
    let mut changed = release.to_vec();
    let last = changed.len() - 1;
    changed[last] ^= 1;
    assert!(faucet_step_unsigned(&i, &changed).is_err(), "another release than the witness names");
}

/// The step program proves Core's faucet claim from the activation root and states what the reference states.
#[test]
fn the_step_program_proves_cores_faucet_claim() {
    use vault_step::econ_program::{econ_program, faucet_hints};
    let f = fields();
    let (i, release) = vector_first(&f).expect("position 1");
    let step = faucet_step_unsigned(&i, release).ok().expect("Core's faucet claim");
    let p = econ_program();
    let (witness, public) = faucet_hints(&step);
    let t = std::time::Instant::now();
    let (proof, stats) = match prove(&p, &witness, public, 1) {
        Ok(x) => x,
        Err(e) => panic!("proving failed: {e:?}"),
    };
    eprintln!(
        "FAUCET-STEP cycles={} prove_ms={:.0} rows={:?} code={}",
        stats.cycles,
        t.elapsed().as_secs_f64() * 1e3,
        stats.table_heights,
        p.prog.len()
    );
    verify(&p, &public, &proof).expect("verifies");
    // Changed hints: another generation, another release, another root before; each refused.
    for (what, stream, entry) in [("another release", "es_value", 10), ("another C", "es_value", 3)] {
        let mut w = witness.clone();
        let v = &mut common::stream(&mut w, stream)[entry][0];
        *v = *v + primitives::field::F128::from(1u128);
        common::refused(&p, what, &w, public);
    }
    // The digits are the position before (0) and the generation (1): each given the other's.
    let mut w = witness.clone();
    let digits = common::stream(&mut w, "es_digits");
    digits[1] = digits[0].clone();
    common::refused(&p, "generation 0", &w, public);
    let mut w = witness.clone();
    let digits = common::stream(&mut w, "es_digits");
    digits[0] = digits[1].clone();
    common::refused(&p, "from position 1", &w, public);
}
