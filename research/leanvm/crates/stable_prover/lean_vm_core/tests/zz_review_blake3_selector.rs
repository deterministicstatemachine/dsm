//! Review probes for the shifted placement, through the VM: proved by `cpu::prove`, checked by the `verifier` crate
//! (independent soundness review; not part of the change).

extern crate stable_lean_vm_core as lean_vm_core;

use isa::Program;
use lean_vm_core::cpu::{prove, verify};
use primitives::field::F128;
use std::collections::BTreeMap;
use verifier::blake3::{IV, compress, limb};
use zkdsl_compiler::{compile, f128_literal, parse_with_replacements};

fn cell(w: &[u32]) -> F128 {
    F128::new(limb(w[0], w[1]), limb(w[2], w[3]))
}

fn program(source: &str, constants: &[(String, F128)]) -> Program {
    let replacements: BTreeMap<String, String> =
        constants.iter().map(|(k, v)| (k.clone(), f128_literal(verifier::E::new(v.c0, v.c1)))).collect();
    let ast = parse_with_replacements(source, &replacements).expect("parse zkDSL program");
    Program::from(compile(&ast))
}

fn digest_cells(h: &[u32; 8]) -> [F128; 2] {
    [cell(&h[..4]), cell(&h[4..])]
}

/// A message, a chaining value and all three placed inputs.
const FULL: &str = r#"
from snark_lib import *

def main():
    a = StackBuf(2)
    b = StackBuf(2)
    cv = StackBuf(2)
    out = StackBuf(2)
    x = StackBuf(2)
    y = StackBuf(2)
    w = StackBuf(2)
    a[0] = C00
    a[1] = C01
    b[0] = C02
    b[1] = C03
    cv[0] = C04
    cv[1] = C05
    w[0] = C06
    w[1] = C07
    x[0] = C08
    x[1] = C09
    y[0] = C10
    y[1] = C11
    blake3(a, b, cv, MD, out, x=x, y=y, w=w)
    public = GEN ** 0
    public[1] = out[0]
    public[GEN] = out[1]
    return
"#;

/// A message and a chaining value only.
const PLAIN: &str = r#"
from snark_lib import *

def main():
    a = StackBuf(2)
    b = StackBuf(2)
    cv = StackBuf(2)
    out = StackBuf(2)
    a[0] = C00
    a[1] = C01
    b[0] = C02
    b[1] = C03
    cv[0] = C04
    cv[1] = C05
    blake3(a, b, cv, MD, out)
    public = GEN ** 0
    public[1] = out[0]
    public[GEN] = out[1]
    return
"#;

struct Rng(u64);
impl Rng {
    fn u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
}

/// The digest of the instruction as its documentation states it, built here: cells are little-endian limbs, the
/// block is `a ‖ b` XOR bytes `s .. s + 64` of `w ‖ x ‖ y`, the length the word less bits 8..12.
fn stated(cells: &[F128; 12], counter: u64, len_word: u32, flags: u32) -> [u32; 8] {
    let bytes = |cs: &[F128]| cs.iter().flat_map(|c| [c.c0.to_le_bytes(), c.c1.to_le_bytes()].concat()).collect::<Vec<u8>>();
    let (m, cv, wxy) = (bytes(&cells[0..4]), bytes(&cells[4..6]), bytes(&cells[6..12]));
    let s = (((len_word >> 8) & 15) ^ 7) as usize;
    let block: Vec<u8> = (0..64).map(|p| m[p] ^ wxy[s + p]).collect();
    let words = |b: &[u8]| -> Vec<u32> { b.chunks(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())).collect() };
    compress(
        &words(&cv).try_into().unwrap(),
        &words(&block).try_into().unwrap(),
        counter,
        len_word & !0xF00,
        flags,
    )
}

/// Random message, chaining value, counter, flags and placed inputs; length words with bits 0..8 and 12..32 arbitrary
/// under every tested selector. Each run proves and verifies with the stated digest, and with no other.
#[test]
fn stated_digest_at_arbitrary_length_words() {
    let mut rng = Rng(11);
    for (sel, rest) in [(0u32, 64u32), (9, 0xABCD_1040), (15, 0xFFFF_F0FF), (3, 0), (8, 0x8000_0001)] {
        let cells: [F128; 12] = std::array::from_fn(|_| F128::new(rng.u64(), rng.u64()));
        let (counter, flags) = (rng.u64(), rng.u64() as u32);
        let len_word = rest | sel << 8;
        let mut constants: Vec<(String, F128)> = cells.iter().enumerate().map(|(i, &c)| (format!("C{i:02}"), c)).collect();
        constants.push(("MD".into(), F128::new(counter, limb(len_word, flags))));
        let p = program(FULL, &constants);
        let public = digest_cells(&stated(&cells, counter, len_word, flags));
        let (proof, _) = prove(&p, &[], public, 1).expect("the stated digest proves");
        verify(&p, &public, &proof).expect("and verifies");
        let mut wrong = public;
        wrong[1].c1 ^= 1 << 63;
        assert!(prove(&p, &[], wrong, 1).is_err());
        assert!(verify(&p, &wrong, &proof).is_err());
    }
}

/// What changed for old programs: with no placed input, a length word that differs only in bits 8..12 now gives the
/// same digest. A length of 320 (64 | 1 << 8) is hashed as 64, so the output no longer tells those words apart.
/// The proof is still of ONE program: the metadata is the program's, and a proof under one word is refused for the
/// program with another.
#[test]
fn selector_bits_do_not_reach_the_digest_without_placed_input() {
    let seq: Vec<u8> = (0u8..64).collect();
    let m: Vec<u32> = seq.chunks(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())).collect();
    let flags = 1 | 2 | 8;
    let h = compress(&IV, &m.clone().try_into().unwrap(), 0, 64, flags);
    assert_eq!(h[0], 0x4171ed4e, "blake3(0..64)");
    let public = digest_cells(&h);
    let iv = digest_cells(&IV);
    let make = |len_word: u32| {
        let mut constants: Vec<(String, F128)> = (0..4).map(|i| (format!("C{i:02}"), cell(&m[4 * i..4 * i + 4]))).collect();
        constants.push(("C04".into(), iv[0]));
        constants.push(("C05".into(), iv[1]));
        constants.push(("MD".into(), F128::new(0, limb(len_word, flags))));
        program(PLAIN, &constants)
    };
    let mut proofs = Vec::new();
    for sel in [0u32, 1, 5, 15] {
        let p = make(64 | sel << 8);
        let (proof, _) = prove(&p, &[], public, 1).expect("the same digest under every selector");
        verify(&p, &public, &proof).expect("verifies");
        proofs.push((p, proof));
    }
    // Before the change a length of 320 was hashed as 320: that digest no longer proves.
    let old = digest_cells(&compress(&IV, &m.clone().try_into().unwrap(), 0, 320, flags));
    assert!(prove(&proofs[1].0, &[], old, 1).is_err(), "a length of 320 is still hashed as 320");
    // A proof under one metadata word is not a proof of the program with another.
    assert!(verify(&proofs[0].0, &public, &proofs[1].1).is_err());
    assert!(verify(&proofs[1].0, &public, &proofs[0].1).is_err());
    // Bit 12 and up are length: they change the digest.
    let p = make(64 | 1 << 12);
    assert!(prove(&p, &[], public, 1).is_err(), "bit 12 of the length word is not hashed");
}
