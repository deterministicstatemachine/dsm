//! The economic step program proves DSM Core's own transfer step (`dsm/tests/vectors/economic_debit_step.bin`), its
//! statement the reference's, and refuses a statement of a step that is not one. Each lie is given self-consistent
//! hints and its own statement, so the refusal comes from the check under test; the forging prover then runs it past
//! every failed check and the verifier must refuse that proof (`common::refused`).
mod common;
use lean_vm_core::cpu::{prove, verify};
use std::collections::BTreeMap;
use vault_step::econ::*;
use vault_step::econ_program::*;
use vault_step::reference::D32;

const VECTOR: &[u8] =
    include_bytes!("../../../../../dsm_client/deterministic_state_machine/dsm/tests/vectors/economic_debit_step.bin");

fn fields() -> BTreeMap<&'static str, &'static [u8]> {
    let mut rest = VECTOR;
    let mut fields = BTreeMap::new();
    while let Some((&n, after)) = rest.split_first() {
        let (name, after) = after.split_at(n as usize);
        let (len, after) = after.split_at(4);
        let (value, after) = after.split_at(u32::from_be_bytes(len.try_into().unwrap()) as usize);
        fields.insert(std::str::from_utf8(name).unwrap(), value);
        rest = after;
    }
    fields
}

/// Core's step, as the reference checks it, with the state before it.
fn cores_step() -> (DebitStep<'static>, u64, D32) {
    let f = fields();
    let d = |name: &str| -> D32 { f[name].try_into().unwrap() };
    let position_prev = u64::from_be_bytes(f["position_prev"].try_into().unwrap());
    let inputs = StepInputs {
        network: f["network"],
        storage_set_id: d("storage_set_id"),
        genesis: d("genesis"),
        device: d("device"),
        position_prev,
        root_prev: d("root_prev"),
        claim: f["claim"],
        manifest: f["manifest"],
        witness: f["witness"],
        successor: f["successor"],
        authority: f["authority"],
    };
    (debit_step(&inputs).expect("Core's step"), position_prev, d("root_prev"))
}

#[test]
fn cores_transfer_step_proves() {
    let p = econ_program();
    let (step, position_prev, root_prev) = cores_step();
    let (witness, public) = econ_hints(&step, position_prev, &root_prev);
    let t = std::time::Instant::now();
    let (proof, stats) = match prove(&p, &witness, public, 1) {
        Ok(x) => x,
        Err(e) => panic!("proving failed: {e:?}"),
    };
    eprintln!(
        "ECON-STEP cycles={} prove_ms={:.0} rows={:?} code={}",
        stats.cycles,
        t.elapsed().as_secs_f64() * 1e3,
        stats.table_heights,
        p.prog.len()
    );
    verify(&p, &public, &proof).expect("verifies");
}

/// A lie: Core's step with `change` made to it, hinted and stated as the changed step.
fn lie(what: &str, change: impl Fn(&mut DebitStep<'static>, &mut u64, &mut D32)) {
    let p = econ_program();
    let (mut step, mut position_prev, mut root_prev) = cores_step();
    change(&mut step, &mut position_prev, &mut root_prev);
    let (witness, public) = econ_hints(&step, position_prev, &root_prev);
    common::refused(&p, what, &witness, public);
}

#[test]
fn a_different_amount_is_refused() {
    lie("amount one more, balance after the same", |s, _, _| {
        s.successor.amount += 1
    });
    lie("amount one less, balance after the same", |s, _, _| {
        s.successor.amount -= 1
    });
}

#[test]
fn a_different_state_before_is_refused() {
    lie("another root before", |_, _, r| r[0] ^= 1);
    lie("a sibling changed", |s, _, _| s.witness.siblings[200][5] ^= 1);
    lie("the balance after raised by the amount", |s, _, _| {
        s.witness.after += s.successor.amount
    });
}

#[test]
fn a_different_asset_holder_or_recipient_is_refused() {
    lie("another device's balance", |s, _, _| s.claim.device[3] ^= 1);
    lie("a payment to the device itself", |s, _, _| {
        s.successor.to_device = s.claim.device
    });
}

#[test]
fn the_leaf_is_removed_exactly_when_the_balance_reaches_zero() {
    use primitives::field::F128;
    let p = econ_program();
    // Core's step leaves a balance: told the leaf is removed, the program refuses.
    let (step, q, r) = cores_step();
    assert_ne!(step.witness.after, 0);
    let (mut witness, public) = econ_hints(&step, q, &r);
    common::stream(&mut witness, "es_gone")[0] = vec![F128::from(1u128)];
    common::refused(&p, "a balance left and the leaf removed", &witness, public);
    // The whole balance spent: the honest step proves, and told the leaf stays, the program refuses.
    let (mut step, q, r) = cores_step();
    step.successor.amount = step.witness.before;
    step.witness.after = 0;
    let t = &step.successor;
    step.successor.cleared_operation_digest =
        cleared_transfer_digest(&t.to_device, &t.to_genesis, t.amount, t.locked, &t.terms_commitment);
    let t = &step.successor;
    step.successor.operation_digest = transfer_digest(
        &t.to_device,
        &t.to_genesis,
        t.amount,
        t.locked,
        &t.terms_commitment,
        &t.operation_signature,
    );
    // What the device's key signs hashes the operation digest.
    step.successor.sign_digest = substrate_sign_digest(
        &step.claim.genesis,
        &step.claim.device,
        &step.successor.c_dsm_plus,
        &step.successor.operation_digest,
    );
    let key = balance_key(&step.claim.genesis, &step.claim.device, &step.witness.policy_commit);
    step.witness.root = root_from_path(
        &key,
        balance_leaf(&key, &step.witness.policy_commit, 0),
        &step.witness.siblings,
    );
    let (mut witness, public) = econ_hints(&step, q, &r);
    common::run(&p, &witness, public).expect("spending the whole balance proves");
    common::stream(&mut witness, "es_gone")[0] = vec![F128::from(0u128)];
    common::refused(&p, "nothing left and the leaf kept", &witness, public);
}

#[test]
fn no_position_follows_the_last() {
    lie("the position after u64::MAX", |_, q, _| *q = u64::MAX);
}

/// The operation digest is hashed in the program from the operation's bytes: any other signature byte, in the words
/// hinted as cells or in the two edges hinted as digits, is another digest, and the statement Core's step names does
/// not prove. A digit out of range is no byte.
#[test]
fn the_operation_digest_is_the_hash_of_the_operation_carried() {
    use primitives::field::F128;
    let p = econ_program();
    let (step, q, r) = cores_step();
    let (witness, public) = econ_hints(&step, q, &r);
    let mut w = witness.clone();
    let word = &mut common::stream(&mut w, "es_sig")[0][1557];
    *word = *word + F128::from(1u128 << 70);
    common::refused(&p, "a signature word changed", &w, public);
    for (entry, at) in [(0, 0), (0, 11), (1, 19)] {
        let mut w = witness.clone();
        let digit = &mut common::stream(&mut w, "es_edge")[entry][at];
        *digit = if *digit == F128::from(1u128) {
            F128::from(primitives::field::g_pow(1))
        } else {
            F128::from(1u128)
        };
        common::refused(&p, &format!("edge {entry} digit {at} changed"), &w, public);
    }
    let mut w = witness.clone();
    common::stream(&mut w, "es_edge")[1][0] = F128::from(primitives::field::g_pow(16));
    common::refused(&p, "an edge digit of 16", &w, public);
}
