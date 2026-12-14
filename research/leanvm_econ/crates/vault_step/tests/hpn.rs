//! The `H(P)` program (`guests/hpn.py`) against the `blake3` crate: the hash a program derives of a proof's bytes
//! is the one a member and a reader compute with the library, and no other.
mod common;

use common::{out_of_range, refused, run, stream};
use lean_vm_core::cpu::{prove, verify};
use primitives::field::F128;
use vault_step::hpn::{hints, program, public};

fn bytes(len: usize, seed: u8) -> Vec<u8> {
    (0..len)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed) ^ (i >> 8) as u8)
        .collect()
}

#[test]
fn the_hash_is_blake3s() {
    // Two chunks and a tree that is no power of two; a last chunk of one block and of several; a last cell of 4, 8,
    // 12 and 16 bytes; a last block that is whole.
    for len in [1012, 1024, 2036, 2048, 3000, 4100, 5120 - 16, 9000] {
        let b = bytes(len, 3);
        let (witness, statement) = hints(&b);
        run(&program(len), &witness, statement).unwrap_or_else(|e| panic!("{len} bytes: {e}"));
    }
}

#[test]
fn a_proofs_bytes_are_hashed() {
    // The size of a proof: 260 KiB.
    let len = 266_240;
    let b = bytes(len, 9);
    let p = program(len);
    let (witness, statement) = hints(&b);
    let t = std::time::Instant::now();
    let (proof, stats) = prove(&p, &witness, statement, 1).unwrap_or_else(|e| panic!("proving failed: {e:?}"));
    let prove_ms = t.elapsed().as_secs_f64() * 1e3;
    let t = std::time::Instant::now();
    verify(&p, &statement, &proof).expect("verifies");
    eprintln!(
        "HPN bytes={len} cycles={} prove_ms={prove_ms:.0} verify_ms={:.1} rows={:?} code={} memory={}",
        stats.cycles,
        t.elapsed().as_secs_f64() * 1e3,
        stats.table_heights,
        p.prog.len(),
        stats.memory_used,
    );
    // The same proof says nothing about other bytes.
    let mut other = b.clone();
    other[100_000] ^= 1;
    assert!(verify(&p, &public(&other), &proof).is_err());
}

#[test]
fn other_bytes_are_refused() {
    let len = 4100;
    let b = bytes(len, 5);
    let p = program(len);
    let (honest, statement) = hints(&b);
    // The hash of other bytes, in each kind of place: the first chunk, a whole chunk, the last chunk.
    for (what, at) in [
        ("the first chunk", 10),
        ("a whole chunk", 2500),
        ("the last chunk", 4090),
    ] {
        let mut other = b.clone();
        other[at] ^= 0x40;
        refused(&p, &format!("another byte in {what}"), &honest, public(&other));
        let (wrong, _) = hints(&other);
        refused(&p, &format!("other bytes in {what} for this hash"), &wrong, statement);
    }
    // Chunks in another order hash to something else.
    let mut swapped = honest.clone();
    stream(&mut swapped, "hp_bytes").swap(1, 2);
    refused(&p, "two chunks swapped", &swapped, statement);
}

#[test]
fn bytes_past_the_length_are_refused() {
    // A last cell of 4, 8 and 12 bytes, with a byte set just past them and at the cell's end.
    for (len, tail) in [(2996, 4), (3000, 8), (3004, 12)] {
        let b = bytes(len, 7);
        assert_eq!(len % 16, tail);
        let p = program(len);
        let (honest, statement) = hints(&b);
        for (what, bit) in [("just past the length", 8 * tail), ("at the cell's end", 127)] {
            let mut wide = honest.clone();
            let last = stream(&mut wide, "hp_bytes").last_mut().expect("the last chunk");
            let c = last.last_mut().expect("its last cell");
            *c = *c + F128::from(1u128 << bit);
            out_of_range(&p, &format!("a byte {what} of {tail}"), &wide, statement);
        }
    }
}
