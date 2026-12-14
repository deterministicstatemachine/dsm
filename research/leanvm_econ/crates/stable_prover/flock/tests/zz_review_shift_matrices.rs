//! Review probes for the shifted placement (independent soundness review; not part of the change).
//!
//! The two R1CS matrices `A0`, `B0` are extracted EXACTLY, entry by entry, from the prover's forward walk
//! (`flock::hash::row_values_walk`) and compared with the verifier crate's own walk
//! (`verifier::flock::blake3_row_values`) and with the prover's backward walk (`marginal_walk_pair`). Everything else
//! is then asserted on the extracted matrices, with layout numbers written here by hand rather than read from the
//! crate.

use flock::hash::{
    Compression, K, generate_witness_with_ab_packed, hashed_len, marginal_walk_pair, row_values_walk, shift_of,
};
use primitives::field::F128;
use std::sync::OnceLock;
use verifier::E;

// The layout, by hand (7 rounds of 8 G, 184 rows each).
const CV: usize = 0;
const OUT: usize = 256;
const CONST: usize = 512;
const MSG: usize = 640;
const T_LO: usize = 1152;
const F0: usize = 1216;
const F1: usize = 1248;
const GS: usize = 1280;
const X: usize = GS + 56 * 184; // 11,584
const Y: usize = X + 256;
const W: usize = Y + 256;
const SHIFT: usize = W + 256; // 12,352
const SEL: usize = F0 + 8;
const STAGES: [(usize, usize, usize); 4] = [(3, 8, 71), (2, 4, 67), (1, 2, 65), (0, 1, 64)];
const END: usize = SHIFT + 8 * (71 + 67 + 65 + 64); // 14,488

const WORDS: usize = K / 128;

/// A `K × K` bit matrix, a row `WORDS` words of 128 columns.
struct Mat(Vec<u128>);

impl Mat {
    fn row(&self, k: usize) -> &[u128] {
        &self.0[k * WORDS..(k + 1) * WORDS]
    }
    fn get(&self, k: usize, j: usize) -> bool {
        (self.row(k)[j / 128] >> (j % 128)) & 1 == 1
    }
    fn cols(&self, k: usize) -> Vec<usize> {
        (0..K).filter(|&j| self.get(k, j)).collect()
    }
}

fn basis(t: usize) -> (u64, u64) {
    if t < 64 { (1 << t, 0) } else { (0, 1 << (t - 64)) }
}

/// `(A0, B0)` of the prover's forward walk: pass `b` weights column `128 b + t` with the field's basis element `t`
/// (the walk only adds weights, so a row's value is the mask of its columns in that pass; linearity is checked
/// separately at random field weights in `the_extracted_matrices_are_the_walk`).
fn prover_matrices() -> &'static (Mat, Mat) {
    static M: OnceLock<(Mat, Mat)> = OnceLock::new();
    M.get_or_init(|| {
        let (mut a, mut b) = (Mat(vec![0; K * WORDS]), Mat(vec![0; K * WORDS]));
        for pass in 0..WORDS {
            let mut w = vec![F128::ZERO; K];
            for t in 0..128 {
                let (c0, c1) = basis(t);
                w[128 * pass + t] = F128::new(c0, c1);
            }
            let (va, vb) = row_values_walk(&w);
            for k in 0..K {
                a.0[k * WORDS + pass] = va[k].c0 as u128 | (va[k].c1 as u128) << 64;
                b.0[k * WORDS + pass] = vb[k].c0 as u128 | (vb[k].c1 as u128) << 64;
            }
        }
        (a, b)
    })
}

struct Rng(u64);
impl Rng {
    fn u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn u32(&mut self) -> u32 {
        self.u64() as u32
    }
}

/// The extraction is faithful: at random field weights the walk's row values are the matrices' rows times `w`.
#[test]
fn the_extracted_matrices_are_the_walk() {
    let (a, b) = prover_matrices();
    let mut rng = Rng(1);
    let w: Vec<F128> = (0..K).map(|_| F128::new(rng.u64(), rng.u64())).collect();
    let (va, vb) = row_values_walk(&w);
    for k in 0..K {
        let dot = |m: &Mat| m.cols(k).into_iter().fold(F128::ZERO, |acc, j| acc + w[j]);
        assert_eq!(dot(a), va[k], "A row {k}");
        assert_eq!(dot(b), vb[k], "B row {k}");
    }
}

/// Question 6: the verifier crate's walk defines the same two matrices, entry for entry.
#[test]
fn verifier_walk_is_the_same_matrices() {
    let (a, b) = prover_matrices();
    for pass in 0..WORDS {
        let mut w = vec![E::new(0, 0); K];
        for t in 0..128 {
            let (c0, c1) = basis(t);
            w[128 * pass + t] = E::new(c0, c1);
        }
        let (va, vb) = verifier::flock::blake3_row_values(&w);
        for k in 0..K {
            assert_eq!(va[k].c0 as u128 | (va[k].c1 as u128) << 64, a.0[k * WORDS + pass], "A row {k} pass {pass}");
            assert_eq!(vb[k].c0 as u128 | (vb[k].c1 as u128) << 64, b.0[k * WORDS + pass], "B row {k} pass {pass}");
        }
    }
    // And at random field weights (the verifier's walk only adds, too).
    let mut rng = Rng(2);
    let w: Vec<(u64, u64)> = (0..K).map(|_| (rng.u64(), rng.u64())).collect();
    let we: Vec<E> = w.iter().map(|&(x, y)| E::new(x, y)).collect();
    let wf: Vec<F128> = w.iter().map(|&(x, y)| F128::new(x, y)).collect();
    let (va, vb) = verifier::flock::blake3_row_values(&we);
    let (pa, pb) = row_values_walk(&wf);
    for k in 0..K {
        assert_eq!((va[k].c0, va[k].c1), (pa[k].c0, pa[k].c1), "A row {k}");
        assert_eq!((vb[k].c0, vb[k].c1), (pb[k].c0, pb[k].c1), "B row {k}");
    }
}

/// Question 5: the backward walk is exactly the transpose, every entry of both matrices.
#[test]
fn backward_walk_is_the_exact_transpose() {
    let (a, b) = prover_matrices();
    for pass in 0..WORDS {
        let mut u = vec![F128::ZERO; K];
        for t in 0..128 {
            let (c0, c1) = basis(t);
            u[128 * pass + t] = F128::new(c0, c1);
        }
        let (ma, mb) = marginal_walk_pair(&u);
        for j in 0..K {
            let col = |m: &Mat| (0..128).fold(0u128, |acc, t| acc | (m.get(128 * pass + t, j) as u128) << t);
            assert_eq!(ma[j].c0 as u128 | (ma[j].c1 as u128) << 64, col(a), "A column {j} rows of pass {pass}");
            assert_eq!(mb[j].c0 as u128 | (mb[j].c1 as u128) << 64, col(b), "B column {j} rows of pass {pass}");
        }
    }
}

fn src(q: usize, k: usize) -> usize {
    match q {
        0..32 => W + 8 * q + k,
        32..64 => X + 8 * (q - 32) + k,
        _ => Y + 8 * (q - 64) + k,
    }
}

fn free_rows() -> Vec<usize> {
    [(CV, 256), (MSG, 512), (T_LO, 128), (X, 768)].into_iter().flat_map(|(b, l)| b..b + l).collect()
}

/// Questions 1, 3, 4: every shift row, column by column, against a derivation written here.
/// A = the stage's selector slot (and the constant where 7 has the bit) and nothing else, the same in every row of the
/// stage; B = input bit `i` XOR input bit `i + step`, an input bit being its source bit of `W ‖ X ‖ Y` XOR the earlier
/// stages' row slots on its path. Rows `[END, K)` and `(CONST, MSG)` are empty.
#[test]
fn shift_rows_are_exactly_the_mux() {
    let (a, b) = prover_matrices();
    assert_eq!((X, SHIFT, END), (11_584, 12_352, 14_488));
    assert_eq!(
        (flock::hash::X_BASE, flock::hash::Y_BASE, flock::hash::W_BASE, flock::hash::SHIFT_BASE),
        (X, Y, W, SHIFT)
    );
    assert_eq!((flock::hash::USEFUL_BITS, flock::hash::SHIFT_SEL_BASE), (END, SEL));
    // An input bit as the set of columns whose XOR it is.
    let mut cur: Vec<[Vec<usize>; 8]> = (0..79).map(|q| std::array::from_fn(|k| vec![src(q, k)])).collect();
    let xor = |x: &[usize], y: &[usize]| -> Vec<usize> {
        let mut out: Vec<usize> = x.iter().chain(y).copied().collect();
        out.sort_unstable();
        let mut dedup = Vec::new();
        let mut i = 0;
        while i < out.len() {
            if i + 1 < out.len() && out[i] == out[i + 1] {
                i += 2;
            } else {
                dedup.push(out[i]);
                i += 1;
            }
        }
        dedup
    };
    let mut base = SHIFT;
    for (bit, step, outputs) in STAGES {
        let mut want_a = vec![SEL + bit];
        if (7 >> bit) & 1 == 1 {
            want_a.insert(0, CONST);
        }
        let mut next = Vec::new();
        for i in 0..outputs {
            let byte: [Vec<usize>; 8] = std::array::from_fn(|k| {
                let row = base + 8 * i + k;
                assert_eq!(a.cols(row), want_a, "A of row {row}");
                assert_eq!(b.cols(row), xor(&cur[i][k], &cur[i + step][k]), "B of row {row}");
                xor(&cur[i][k], &[row])
            });
            next.push(byte);
        }
        cur = next;
        base += 8 * outputs;
    }
    assert_eq!(base, END);
    for k in (CONST + 1..MSG).chain(END..K) {
        assert!(a.row(k).iter().chain(b.row(k)).all(|&w| w == 0), "row {k} is not empty");
    }
    // The 64 placed bytes reach the message: block bit n's columns are in the first G rows that read word n / 32, and
    // (checked below, through witnesses) nowhere else in a way that changes the digest.
    assert_eq!(cur.len(), 64);
}

/// Questions 1, 2: the selector's four columns are read by their own free-input row and by their stage's A side only:
/// no G row, no output row, no B side reads them, so they are not in the length hashed; every other bit of the
/// block-length word is read by G rows.
#[test]
fn selector_columns_feed_the_stage_and_nothing_else() {
    let (a, b) = prover_matrices();
    let mut base = SHIFT;
    for (bit, _, outputs) in STAGES {
        let j = SEL + bit;
        for k in 0..K {
            let in_stage = (base..base + 8 * outputs).contains(&k);
            assert_eq!(a.get(k, j), k == j || in_stage, "A[{k}][{j}]");
            assert!(!b.get(k, j), "B[{k}][{j}]");
        }
        base += 8 * outputs;
    }
    for bitpos in (0..32).filter(|p| !(8..12).contains(p)) {
        let j = F0 + bitpos;
        assert!((GS..X).any(|k| a.get(k, j) || b.get(k, j)), "length bit {bitpos} is not hashed");
        assert!((SHIFT..END).all(|k| !a.get(k, j) && !b.get(k, j)), "length bit {bitpos} reaches the shift");
    }
    // Bytes 79..96 of W ‖ X ‖ Y (Y's bytes 15..32) are read by nothing but their own rows.
    for q in 79..96 {
        for bit in 0..8 {
            let j = src(q, bit);
            for k in (0..K).filter(|&k| k != j) {
                assert!(!a.get(k, j) && !b.get(k, j), "S byte {q} is read by row {k}");
            }
        }
    }
}

/// Question 4: the system is a function of its inputs. The free-input rows are `z = z · const`, the constant row
/// `const = const · const`, and every other row reads only rows already resolved, in some order (no row reads
/// itself, no cycle). With the constant pinned to 1, one assignment of the free inputs has exactly one solution.
#[test]
fn every_row_is_determined_by_the_free_inputs() {
    let (a, b) = prover_matrices();
    let mut resolved = vec![0u128; WORDS];
    let mut is = vec![false; K];
    let mark = |k: usize, resolved: &mut Vec<u128>, is: &mut Vec<bool>| {
        resolved[k / 128] |= 1 << (k % 128);
        is[k] = true;
    };
    for s in free_rows() {
        assert_eq!((a.cols(s), b.cols(s)), (vec![s], vec![CONST]), "free row {s}");
        mark(s, &mut resolved, &mut is);
    }
    assert_eq!((a.cols(CONST), b.cols(CONST)), (vec![CONST], vec![CONST]));
    mark(CONST, &mut resolved, &mut is);
    for k in (CONST + 1..MSG).chain(END..K) {
        mark(k, &mut resolved, &mut is);
    }
    let mut sweeps = 0;
    loop {
        let mut progress = false;
        for k in 0..K {
            if !is[k] && (0..WORDS).all(|i| (a.row(k)[i] | b.row(k)[i]) & !resolved[i] == 0) {
                mark(k, &mut resolved, &mut is);
                progress = true;
            }
        }
        sweeps += 1;
        if !progress {
            break;
        }
    }
    let stuck: Vec<usize> = (0..K).filter(|&k| !is[k]).collect();
    assert!(stuck.is_empty(), "{} rows are not determined (after {sweeps} sweeps), first {:?}", stuck.len(), &stuck[..8.min(stuck.len())]);
}

/// BLAKE3's compression, from the verifier crate, on a block built here byte by byte.
fn reference(c: &Compression, shift: usize, len: u32) -> [u32; 8] {
    let (h, m, t, _, f1, xyw) = c;
    let le = |ws: &[u32]| ws.iter().flat_map(|w| w.to_le_bytes()).collect::<Vec<u8>>();
    let s = [le(&xyw[16..24]), le(&xyw[0..8]), le(&xyw[8..16])].concat(); // W ‖ X ‖ Y
    let plain = le(m);
    let block: Vec<u8> = (0..64).map(|p| plain[p] ^ s[p + shift]).collect();
    let words: [u32; 16] = std::array::from_fn(|i| u32::from_le_bytes(block[4 * i..4 * i + 4].try_into().unwrap()));
    verifier::blake3::compress(h, &words, *t, len, *f1)
}

/// The old instruction: `W`'s last 25 bytes at 0..25, `X` at 25..57, `Y`'s first 7 at 57..64, the whole length word
/// hashed.
fn old_instruction(c: &Compression) -> [u32; 8] {
    let (h, m, t, f0, f1, xyw) = c;
    let le = |ws: &[u32]| ws.iter().flat_map(|w| w.to_le_bytes()).collect::<Vec<u8>>();
    let (x, y, w) = (le(&xyw[0..8]), le(&xyw[8..16]), le(&xyw[16..24]));
    let plain = le(m);
    let block: Vec<u8> = (0..64)
        .map(|p| {
            plain[p]
                ^ match p {
                    0..25 => w[p + 7],
                    25..57 => x[p - 25],
                    _ => y[p - 57],
                }
        })
        .collect();
    let words: [u32; 16] = std::array::from_fn(|i| u32::from_le_bytes(block[4 * i..4 * i + 4].try_into().unwrap()));
    verifier::blake3::compress(h, &words, *t, *f0, *f1)
}

fn bitset(words: &[u64]) -> Vec<u128> {
    words.chunks(2).map(|p| p[0] as u128 | (p[1] as u128) << 64).collect()
}

fn parity(row: &[u128], z: &[u128]) -> bool {
    row.iter().zip(z).fold(0, |acc, (r, z)| acc ^ (r & z).count_ones()) & 1 == 1
}

fn bit(z: &[u128], k: usize) -> bool {
    (z[k / 128] >> (k % 128)) & 1 == 1
}

/// The rows a witness fails: `⟨A_k, z⟩ · ⟨B_k, z⟩ ≠ z_k`.
fn failing_rows(z: &[u128]) -> Vec<usize> {
    let (a, b) = prover_matrices();
    (0..K).filter(|&k| (parity(a.row(k), z) && parity(b.row(k), z)) != bit(z, k)).collect()
}

fn random_compression(rng: &mut Rng, f0: u32) -> Compression {
    (
        std::array::from_fn(|_| rng.u32()),
        std::array::from_fn(|_| rng.u32()),
        rng.u64(),
        f0,
        rng.u32(),
        std::array::from_fn(|_| rng.u32()),
    )
}

/// Questions 2, 3, 7: at every selector and arbitrary other length bits (bits 0..8 and 12..32 random), the builder's
/// `(z, a, b)` are `z`, `A0 z`, `B0 z` of the extracted matrices with `a ∘ b = z`; the committed length word is the
/// whole word, selector included; and the output slots hold BLAKE3's compression of `m XOR (W ‖ X ‖ Y)[s .. s + 64]`
/// with the length word less its bits 8..12, as the executor's `compress` also says.
#[test]
fn witness_at_every_selector_and_length() {
    let (a, b) = prover_matrices();
    let mut rng = Rng(3);
    for case in 0..96 {
        let sel = (case % 16) as u32;
        let rest = match case / 16 {
            0 => 64,
            1 => rng.u32() & 0xFF,
            2 => 0xFFFF_F0FF,
            _ => rng.u32() & !0xF00,
        };
        let f0 = rest | sel << 8;
        let shift = (sel ^ 7) as usize;
        assert_eq!((shift_of(f0), hashed_len(f0)), (shift, rest));
        let c = random_compression(&mut rng, f0);
        let want = reference(&c, shift, rest);
        assert_eq!(flock::hash::compress(&c), want, "executor, f0 = {f0:#x}");
        if sel == 0 {
            assert_eq!(want, old_instruction(&c), "a zero selector changed the old instruction, f0 = {f0:#x}");
        }
        let (zp, ap, bp) = generate_witness_with_ab_packed(&[c], 0);
        let (z, av, bv) = (bitset(&zp), bitset(&ap), bitset(&bp));
        for k in 0..K {
            assert_eq!(parity(a.row(k), &z), bit(&av, k), "a[{k}], f0 = {f0:#x}");
            assert_eq!(parity(b.row(k), &z), bit(&bv, k), "b[{k}], f0 = {f0:#x}");
            assert_eq!(bit(&av, k) && bit(&bv, k), bit(&z, k), "row {k}, f0 = {f0:#x}");
        }
        let word = |base: usize| (0..32).fold(0u32, |acc, i| acc | (bit(&z, base + i) as u32) << i);
        assert_eq!(word(F0), f0, "the committed length word");
        assert_eq!(word(F1), c.4);
        for i in 0..8 {
            assert_eq!(word(OUT + 32 * i), want[i], "out[{i}], f0 = {f0:#x}");
        }
        assert!(bit(&z, CONST));
    }
}

/// Question 1: a witness made at one shift, with the committed selector of another, fails; so does one that takes
/// some bytes at one shift and the rest at another under one selector. (Both follow from
/// `every_row_is_determined_by_the_free_inputs`; these are the direct attempts.)
#[test]
fn a_shift_other_than_the_committed_selector_fails() {
    let mut rng = Rng(4);
    for s in 0..16u32 {
        for other in (0..16u32).filter(|&o| o != s) {
            let base = random_compression(&mut rng, 64 | s << 8);
            let mut lie = base;
            lie.3 = 64 | other << 8;
            // The witness of `other`'s shift, its committed selector bits overwritten with `s`'s.
            let mut z = bitset(&generate_witness_with_ab_packed(&[lie], 0).0);
            for b in 0..4 {
                let k = SEL + b;
                z[k / 128] &= !(1 << (k % 128));
                z[k / 128] |= (((s >> b) & 1) as u128) << (k % 128);
            }
            let failing = failing_rows(&z);
            assert!(!failing.is_empty(), "selector {s} accepted the shift of selector {other}");
            assert!(failing.iter().all(|k| (SHIFT..END).contains(k)), "{failing:?}");
        }
    }
    // Mixed: the last stage's rows of bytes 32..64 taken from the neighbouring shift's witness.
    for s in 0..16u32 {
        let c = random_compression(&mut rng, 64 | s << 8);
        let mut lie = c;
        lie.3 = 64 | (s ^ 1) << 8;
        let honest = bitset(&generate_witness_with_ab_packed(&[c], 0).0);
        let zl = bitset(&generate_witness_with_ab_packed(&[lie], 0).0);
        let mut z = honest.clone();
        let last = END - 8 * 64;
        for k in last + 8 * 32..END {
            z[k / 128] &= !(1 << (k % 128));
            z[k / 128] |= (bit(&zl, k) as u128) << (k % 128);
        }
        assert_ne!(z, honest, "selector {s}: the two shifts place the same bits (random data)");
        assert!(!failing_rows(&z).is_empty(), "selector {s}: a mixed shift was accepted");
    }
}

/// Question 2: the length word maps one to one onto (length hashed, shift): no two words share both, over all of
/// bits 0..16 and a sample above.
#[test]
fn length_words_do_not_collide() {
    let mut seen = std::collections::HashMap::new();
    for f0 in (0..1u32 << 16).chain((1..1u32 << 16).map(|x| x << 16 | 0x0F40)) {
        let key = (hashed_len(f0), shift_of(f0));
        assert!(key.1 < 16 && key.0 & 0xF00 == 0);
        if let Some(prev) = seen.insert(key, f0) {
            panic!("{prev:#x} and {f0:#x} hash the same length at the same shift");
        }
    }
}

/// Question 7: with bits 8..12 of the length word zero, the instruction is the old one at every other length bit;
/// with any of them set it is not (the length hashed and the placement both differ).
#[test]
fn zero_selector_is_the_old_instruction() {
    let mut rng = Rng(5);
    for i in 0..2000 {
        let f0 = match i % 4 {
            0 => rng.u32() & 0xFF,
            1 => 64,
            _ => rng.u32() & !0xF00,
        };
        let c = random_compression(&mut rng, f0);
        assert_eq!(flock::hash::compress(&c), old_instruction(&c), "f0 = {f0:#x}");
        let mut set = c;
        set.3 |= (1 + rng.u32() % 15) << 8;
        assert_ne!(flock::hash::compress(&set), old_instruction(&set), "f0 = {:#x}", set.3);
    }
}

/// With no placed input (`W ‖ X ‖ Y` zero) the sixteen length words that differ only in bits 8..12 give one digest:
/// the output does not bind those bits of the metadata.
#[test]
fn selector_is_not_bound_by_the_digest_without_placed_input() {
    let mut rng = Rng(6);
    let mut c = random_compression(&mut rng, 64);
    c.5 = [0; 24];
    let want = flock::hash::compress(&c);
    for sel in 1..16u32 {
        let mut other = c;
        other.3 = 64 | sel << 8;
        assert_eq!(flock::hash::compress(&other), want, "selector {sel}");
    }
    assert_eq!(want, old_instruction(&c));
}

/// The checked-in Lean vectors (`formal/Statement/Blake3Vectors.lean`, generated from the executor before this
/// change and checked there against the Lean transcription of the instruction): every one is the OLD instruction's
/// output; the new executor disagrees on exactly those whose metadata has length bits 8..12 set.
#[test]
fn lean_vectors_are_of_the_old_instruction() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../formal/Statement/Blake3Vectors.lean");
    let text = std::fs::read_to_string(path).expect("the Lean vectors");
    let hex = |name: &str| -> Vec<u8> {
        let line = text.lines().find(|l| l.starts_with(&format!("def {name} "))).expect("the vector");
        let s = line.split('"').nth(1).expect("its hex");
        (0..s.len() / 2).map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap()).collect()
    };
    let words = |b: &[u8]| -> Vec<u32> { b.chunks(4).map(|c| u32::from_le_bytes(c.try_into().unwrap())).collect() };
    let mut differing = Vec::new();
    for n in 0..6 {
        let input = words(&hex(&format!("input{n}")));
        assert_eq!(input.len(), 13 * 4);
        // Cells: message 0..4, chaining value 4..6, metadata 6, X 7..9, Y 9..11, W 11..13; four words a cell.
        let c: Compression = (
            input[16..24].try_into().unwrap(),
            input[0..16].try_into().unwrap(),
            input[24] as u64 | (input[25] as u64) << 32,
            input[26],
            input[27],
            input[28..52].try_into().unwrap(),
        );
        let output: [u32; 8] = words(&hex(&format!("output{n}"))).try_into().unwrap();
        assert_eq!(old_instruction(&c), output, "vector {n} is not the old instruction's");
        if flock::hash::compress(&c) != output {
            assert_ne!(c.3 & 0xF00, 0);
            differing.push(n);
        }
    }
    assert_eq!(differing, vec![2, 3, 5], "the vectors the new executor no longer reproduces");
}
