//! SPX256f over a whole message, as Core verifies a transfer request: `sphincs_verify(AK, operation bytes, SIG A)`,
//! H_msg over R ‖ PK ‖ the operation itself, never a digest of it. The program (`sx_verify_x`) on the vector's own
//! SIG A over its 213-byte operation, on dsm-sphincs signatures of other lengths, and refusing what does not verify.
mod common;

use common::{refused, run, stream};
use dsm_sphincs::{SphincsVariant, generate_keypair_from_seed, sphincs_sign, sphincs_verify};
use lean_vm_core::cpu::{prove, verify};
use primitives::field::F128;
use vault_step::acceptance;
use vault_step::econ::{debit_step_unsigned, vector_fields};
use vault_step::econ_program::credit_vector_payer;
use vault_step::spx::{self, PK_BYTES, message_hints, message_program, message_public, verifies};

const CREDIT: &[u8] =
    include_bytes!("../../../../../dsm_client/deterministic_state_machine/dsm/tests/vectors/economic_credit.bin");

/// The vector's SIG A, the exact operation it signs and A's proven key.
fn sig_a() -> ([u8; PK_BYTES], Vec<u8>, Vec<u8>) {
    let f = vector_fields(CREDIT).expect("the vector's fields");
    let payer = credit_vector_payer(&f).expect("A's debit inputs");
    let key = debit_step_unsigned(&payer).expect("A's debit").authority.key;
    let bundle = f
        .iter()
        .find(|(k, v)| k.ends_with("_ns") && **v == b"DSM/peer-transfer-acceptance/v1")
        .map(|(k, _)| f[format!("{}_bytes", k.trim_end_matches("_ns")).as_str()])
        .expect("the bundle");
    let acc = acceptance::acceptance(bundle).expect("the bundle decodes");
    (key, acc.operation.to_vec(), acc.request_sig.to_vec())
}

#[test]
fn sig_a_proves_over_the_whole_operation() {
    let (pk, op, sig) = sig_a();
    assert_eq!(op.len(), 213, "the cleared transfer operation");
    assert!(verifies(&pk, &op, &sig), "SIG A verifies under A's key over the operation");
    let p = message_program(op.len());
    let (witness, public) = message_hints(&pk, &op, &sig);
    let t = std::time::Instant::now();
    let (proof, stats) = prove(&p, &witness, public, 1).unwrap_or_else(|e| panic!("proving failed: {e:?}"));
    let prove_ms = t.elapsed().as_secs_f64() * 1e3;
    verify(&p, &public, &proof).expect("verifies");
    eprintln!("SPX256F over 213 bytes: cycles={} prove_ms={prove_ms:.0} code={}", stats.cycles, p.prog.len());

    // Another operation byte: the walk of it ends at another root.
    for at in [0, 37, 120, 212] {
        let mut other = op.clone();
        other[at] ^= 1;
        assert!(!verifies(&pk, &other, &sig));
        let (w, public) = message_hints(&pk, &other, &sig);
        refused(&p, &format!("operation byte {at} changed"), &w, public);
        refused(&p, &format!("the statement of operation byte {at} changed"), &witness, message_public(&pk, &other));
    }
    // A byte past the operation's end, in its last cell: the message is exactly its bytes.
    let mut padded = witness.clone();
    let last = stream(&mut padded, "sx_msg")[0].last_mut().expect("a last cell");
    *last = *last + F128::from(1u128 << 100);
    refused(&p, "a nonzero byte past the operation", &padded, public);
}

#[test]
fn whole_messages_of_other_lengths_prove() {
    let kp = generate_keypair_from_seed(SphincsVariant::SPX256f, &[4; 32]).expect("a key pair");
    let pk: [u8; PK_BYTES] = kp.public_key.clone().try_into().expect("64 bytes");
    // One block past R and the key, exactly four blocks, the most one chunk holds.
    for len in [1usize, 160, 928] {
        let m: Vec<u8> = (0..len).map(|i| (i * 13 + len) as u8).collect();
        let sig = sphincs_sign(&kp.secret_key, &m).expect("a signature");
        assert!(sphincs_verify(&pk, &m, &sig).expect("verify runs"));
        assert!(verifies(&pk, &m, &sig), "the reference agrees with dsm-sphincs at {len} bytes");
        let p = message_program(len);
        let (w, public) = message_hints(&pk, &m, &sig);
        run(&p, &w, public).unwrap_or_else(|e| panic!("{len} bytes: {e}"));
        let mut other = m.clone();
        other[len - 1] ^= 0x80;
        assert!(!sphincs_verify(&pk, &other, &sig).expect("verify runs"));
        let (w, public) = message_hints(&pk, &other, &sig);
        refused(&p, &format!("{len} bytes, the last changed"), &w, public);
    }
    assert_eq!(spx::message_blocks(928), (16, 64), "928 bytes fill the chunk");
}
