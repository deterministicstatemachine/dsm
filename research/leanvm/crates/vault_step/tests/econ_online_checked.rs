//! A transfer declaring the `OnlineChecked` authority policy (`dsm/tests/vectors/economic_debit_online_checked.bin`,
//! Core's register with such a transfer at position 2): Core takes it as an online transfer with a debit write set,
//! its cleared operation 287 bytes (the 74-byte tail after the emptied signature). The reference takes it as Core
//! does and the step program proves it; an `OfflineBearerRequired` tail is refused, as Core refuses it.
mod common;
use lean_vm_core::cpu::{prove, verify};
use primitives::field::F128;
use vault_step::econ::*;
use vault_step::econ_program::*;
use vault_step::reference::{D32, h};

const ONLINE: &[u8] = include_bytes!(
    "../../../../../dsm_client/deterministic_state_machine/dsm/tests/vectors/economic_debit_online_checked.bin"
);

/// The step at 2, as a peer reads it (the vector holds positions 1 and 2 only).
fn inputs() -> StepInputs<'static> {
    let f = vector_fields(ONLINE).expect("the vector");
    let d = |name: &str| -> D32 { f[name].try_into().expect("32 bytes") };
    StepInputs {
        network: f["network"],
        storage_set_id: d("storage_set_id"),
        genesis: d("genesis"),
        device: d("device"),
        position_prev: u64::from_be_bytes(f["position_prev"].try_into().expect("8 bytes")),
        root_prev: d("root_prev"),
        claim: f["claim"],
        manifest: f["manifest"],
        witness: f["witness"],
        successor: f["successor"],
        authority: f["authority"],
    }
}

fn online_step() -> (DebitStep<'static>, u64, D32) {
    let i = inputs();
    let (q, r) = (i.position_prev, i.root_prev);
    (debit_step(&i).expect("Core's step"), q, r)
}

#[test]
fn the_reference_takes_the_tail_as_core_does() {
    let f = vector_fields(ONLINE).expect("the vector");
    let (step, _, _) = online_step();
    let s = &step.successor;
    assert_eq!(s.authority_policy, Some(([0x51; 32], [0x52; 32])), "the policy Core's test declares");
    assert_eq!(&s.cleared_operation_digest[..], f["cleared_operation_digest"], "Core's cleared digest");
    assert_eq!(&s.operation_digest[..], f["operation_digest"], "Core's operation digest");
    assert_eq!(&s.sign_digest[..], f["substrate_sign_digest"], "what the device signs");
}

#[test]
fn an_online_checked_transfer_step_proves() {
    let p = econ_program();
    let (step, q, r) = online_step();
    let (witness, public) = econ_hints(&step, q, &r);
    let t = std::time::Instant::now();
    let (proof, stats) = match prove(&p, &witness, public, 1) {
        Ok(x) => x,
        Err(e) => panic!("proving failed: {e:?}"),
    };
    eprintln!("ECON-STEP online-checked cycles={} prove_ms={:.0}", stats.cycles, t.elapsed().as_secs_f64() * 1e3);
    verify(&p, &public, &proof).expect("verifies");
}

#[test]
fn the_tail_is_in_the_stated_cleared_digest() {
    let p = econ_program();
    let (step, q, r) = online_step();
    let (honest, public) = econ_hints(&step, q, &r);
    // Told no policy (its two ids not given), the statement Core's: refused.
    let mut absent = honest.clone();
    for (name, entries) in absent.iter_mut() {
        if name == "es_pol" {
            entries[0] = vec![F128::from(0u128)];
        }
        if name == "es_value" {
            entries.truncate(entries.len() - 2);
        }
    }
    common::refused(&p, "the tail told absent", &absent, public);
    // Another policy id: refused.
    let mut other = honest.clone();
    for (name, entries) in other.iter_mut() {
        if name == "es_value" {
            let n = entries.len();
            entries[n - 2][0] = entries[n - 2][0] + F128::from(1u128);
        }
    }
    common::refused(&p, "another policy id", &other, public);
}

#[test]
fn an_offline_bearer_tail_is_refused() {
    // The step's evidence with the tail's mode byte 1 (OfflineBearerRequired) and its chain tip recomputed, so the
    // refusal is the mode's: Core's classifier gives it no economic write set.
    let i = inputs();
    let mut evidence = i.successor.to_vec();
    let op_at = 106;
    let op_len = 50_069 + AUTHORITY_TAIL_BYTES;
    assert_eq!(evidence[op_at + op_len - AUTHORITY_TAIL_BYTES], AUTHORITY_POLICY_TAG_V1, "the tail's tag");
    evidence[op_at + op_len - AUTHORITY_TAIL_BYTES + 1] = 1;
    let op = evidence[op_at..op_at + op_len].to_vec();
    let le = |n: usize| (n as u32).to_le_bytes();
    let entropy = &evidence[op_at + op_len + 2..op_at + op_len + 34];
    let tip = h(
        TAG_CHAIN_TIP,
        &[&evidence[2..34], &evidence[36..68], &evidence[70..102], &le(op.len()), &op, &le(32), entropy, &[0]],
    );
    let tip_at = op_at + op_len + 36;
    evidence[tip_at..tip_at + 32].copy_from_slice(&tip);
    let changed = StepInputs { successor: &evidence, ..i };
    match successor(changed.successor, &changed.genesis, &changed.device) {
        Err(Refused(why)) => assert_eq!(why, "NoEconomicWriteSet"),
        Ok(_) => panic!("an offline-bearer transfer taken as a debit"),
    }
}
