//! The SPX256f program (`guests/spx256f.py`) against DSM's own signature scheme (`crates/dsm-sphincs`).
//!
//! The reference in `src/spx.rs` must agree with `dsm_sphincs::verify` on signatures that verify and on ones that do
//! not; the program must prove a signature that verifies, and refuse one that does not, the verifier with it.
mod common;

use common::{refused, run, stream};
use dsm_sphincs::{SphincsVariant, generate_keypair_from_seed, sphincs_sign, sphincs_verify};
use lean_vm_core::cpu::{Tactic, prove, prove_forging, verify};
use primitives::field::F128;
use vault_step::spx::{self, A, D, HP, K, LEN, N, PK_BYTES, SIG_BYTES, hints, program, verifies};

/// A test key from a fixed seed, a 32-byte message, and the key's signature of it.
fn signed(seed: u8) -> ([u8; PK_BYTES], [u8; 32], Vec<u8>) {
    let kp = generate_keypair_from_seed(SphincsVariant::SPX256f, &[seed; 32]).expect("a key pair");
    let m: [u8; 32] = std::array::from_fn(|i| seed.wrapping_mul(31).wrapping_add(7 * i as u8));
    let sig = sphincs_sign(&kp.secret_key, &m).expect("a signature");
    assert_eq!(sig.len(), SIG_BYTES);
    (kp.public_key.clone().try_into().expect("64 bytes"), m, sig)
}

/// One byte from each part of a signature: R, a FORS secret value, a FORS path, a WOTS+ value of the first and of
/// the last layer, a path of each, and the last byte.
fn places() -> Vec<(&'static str, usize)> {
    let fors = N;
    let ht = N + K * (A + 1) * N;
    let layer = (LEN + HP) * N;
    vec![
        ("R", 3),
        ("a FORS secret value", fors + 5),
        ("a FORS path", fors + 17 * (A + 1) * N + 4 * N + 9),
        ("the last FORS path", fors + K * (A + 1) * N - 1),
        ("a WOTS+ value of layer 0", ht + 12 * N + 1),
        ("the path of layer 0", ht + LEN * N + 2 * N),
        ("a WOTS+ value of layer 16", ht + (D - 1) * layer + 66 * N + 31),
        ("the last byte", SIG_BYTES - 1),
    ]
}

#[test]
fn the_reference_is_dsm_sphincs() {
    for seed in [1u8, 2, 9] {
        let (pk, m, sig) = signed(seed);
        assert!(sphincs_verify(&pk, &m, &sig).expect("verify runs"));
        assert!(
            verifies(&pk, &m, &sig),
            "the reference refuses a signature dsm-sphincs accepts"
        );
        let both_refuse = |what: &str, pk: &[u8; PK_BYTES], m: &[u8; 32], sig: &[u8]| {
            assert!(
                !sphincs_verify(pk, m, sig).expect("verify runs"),
                "{what}: dsm-sphincs accepts"
            );
            assert!(!verifies(pk, m, sig), "{what}: the reference accepts");
        };
        for (what, at) in places() {
            let mut bad = sig.clone();
            bad[at] ^= 0x10;
            both_refuse(what, &pk, &m, &bad);
        }
        let mut other = m;
        other[31] ^= 1;
        both_refuse("another message", &pk, &other, &sig);
        for at in [0, N + 7] {
            let mut key = pk;
            key[at] ^= 0x80;
            both_refuse("another key", &key, &m, &sig);
        }
        both_refuse("a short signature", &pk, &m, &sig[..SIG_BYTES - 1]);
    }
}

#[test]
fn a_signature_proves() {
    let p = program();
    let (pk, m, sig) = signed(1);
    let (witness, public) = hints(&pk, &m, &sig);
    let t = std::time::Instant::now();
    let (proof, stats) = match prove(&p, &witness, public, 1) {
        Ok(x) => x,
        Err(e) => panic!("proving failed: {e:?}"),
    };
    let prove_ms = t.elapsed().as_secs_f64() * 1e3;
    let t = std::time::Instant::now();
    verify(&p, &public, &proof).expect("verifies");
    eprintln!(
        "SPX256F cycles={} prove_ms={prove_ms:.0} verify_ms={:.1} rows={:?} code={} memory={}",
        stats.cycles,
        t.elapsed().as_secs_f64() * 1e3,
        stats.table_heights,
        p.prog.len(),
        stats.memory_used,
    );
    // The same proof says nothing about another key or another message.
    let mut other = m;
    other[0] ^= 1;
    assert!(
        verify(&p, &spx::public(&pk, &other), &proof).is_err(),
        "a proof verified for another message"
    );
    // A working forging prover: on an honest run it goes past no check and its proof verifies.
    let (forged, _, gone_past) =
        prove_forging(&p, &witness, public, 1, Tactic::KeepFirst).expect("the forging prover proves an honest run");
    assert_eq!(gone_past, 0);
    verify(&p, &public, &forged).expect("the forging prover's proof of an honest run verifies");
}

#[test]
fn other_keys_and_messages_prove() {
    let p = program();
    for seed in [2u8, 9] {
        let (pk, m, sig) = signed(seed);
        let (witness, public) = hints(&pk, &m, &sig);
        run(&p, &witness, public).unwrap_or_else(|e| panic!("seed {seed}: {e}"));
    }
}

#[test]
fn what_does_not_verify_is_refused() {
    let p = program();
    let (pk, m, sig) = signed(1);
    // An altered signature, the prover's hints its own consistent walk of it: every hash is right and the walk ends
    // at a root that is not the key's.
    for (what, at) in places() {
        let mut bad = sig.clone();
        bad[at] ^= 0x10;
        assert!(!verifies(&pk, &m, &bad));
        let (witness, public) = hints(&pk, &m, &bad);
        refused(&p, what, &witness, public);
    }
    // The signature offered for another message, and under another key.
    let mut other = m;
    other[31] ^= 1;
    let (witness, public) = hints(&pk, &other, &sig);
    refused(&p, "another message", &witness, public);
    let mut key = pk;
    key[N + 7] ^= 0x80;
    let (witness, public) = hints(&key, &m, &sig);
    refused(&p, "another key", &witness, public);
    // Honest hints, one lie each. A level's children in the wrong order; a sibling that is not the path's; a WOTS+
    // value changed after the walk; the statement of another message over an honest run.
    let (honest, public_ok) = hints(&pk, &m, &sig);
    let mut swapped = honest.clone();
    let level = &mut stream(&mut swapped, "sx_kids")[40];
    level.swap(0, 2);
    level.swap(1, 3);
    refused(&p, "a level's children swapped", &swapped, public_ok);
    let mut sibling = honest.clone();
    let level = &mut stream(&mut sibling, "sx_kids")[K * A + 2];
    level[0] = level[0] + F128::from(1u128);
    level[2] = level[2] + F128::from(1u128);
    refused(&p, "a path level with another pair", &sibling, public_ok);
    let mut value = honest.clone();
    let v = &mut stream(&mut value, "sx_wots")[70];
    v[1] = v[1] + F128::from(1u128 << 9);
    refused(&p, "a WOTS+ value changed", &value, public_ok);
    let mut secret = honest.clone();
    let v = &mut stream(&mut secret, "sx_fors_sk")[11];
    v[0] = v[0] + F128::from(1u128 << 77);
    refused(&p, "a FORS secret value changed", &secret, public_ok);
    let mut rand = honest.clone();
    let v = &mut stream(&mut rand, "sx_r")[0];
    v[0] = v[0] + F128::from(2u128);
    refused(&p, "another R over the honest walk", &rand, public_ok);
    refused(
        &p,
        "the statement of another message",
        &honest,
        spx::public(&pk, &other),
    );
}

/// The check writes out the signature it verified, cell for cell: R, each FORS tree's secret value and path, each
/// layer's WOTS+ values and path, in the signature's own order. Expecting another byte anywhere is refused.
#[test]
fn the_check_writes_out_the_signature_it_verified() {
    let p = spx::written_program();
    let (pk, m, sig) = signed(4);
    let (witness, _) = hints(&pk, &m, &sig);
    let cells: Vec<F128> = spx::message_cells(&sig);
    assert_eq!(cells.len(), 3116);
    let with = |expect: Vec<F128>| {
        let mut w = witness.clone();
        w.push(("sx_expect".to_string(), vec![expect]));
        lean_vm_core::cpu::execute(&p, &w, [F128::new(0, 0); 2]).map(|e| e.cycles)
    };
    match with(cells.clone()) {
        Ok(c) => eprintln!("the signature written out: {c} cycles"),
        Err(e) => panic!("{e:?}"),
    }
    for (what, at) in places() {
        let mut other = sig.clone();
        other[at] ^= 1;
        assert!(with(spx::message_cells(&other)).is_err(), "{what}: another byte expected and taken");
    }
}
