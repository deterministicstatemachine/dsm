//! DSM's SPX256f signature check (`crates/dsm-sphincs`, construction version 2: the FIPS 205 structure over BLAKE3)
//! as a leanVM program (`guests/spx256f.py`): a reference of the verification that keeps every node the program is
//! hinted, the program's constants, and a signature's hint streams and public input.
//!
//! The reference here is checked against `dsm_sphincs::verify` itself (`tests/spx.rs`), on honest and altered
//! signatures, so the program is measured against the scheme DSM's devices sign with and no other.

use crate::program::{Witness, cell};
use isa::Program;
use primitives::field::F128;
use std::collections::BTreeMap;
use verifier::blake3::{G_LANES, IV, SIGMA, compress};

pub const SOURCE: &str = include_str!("../../../guests/spx256f.py");

pub type D32 = [u8; 32];

/// SPX256f: FIPS 205 Table 2's `(n, h, d, a, k)` = `(32, 68, 17, 9, 35)`, WOTS+ digits base 16.
pub const N: usize = 32;
pub const D: usize = 17;
pub const HP: usize = 4;
pub const A: usize = 9;
pub const K: usize = 35;
pub const LEN1: usize = 64;
pub const LEN: usize = 67;
/// `H_msg`'s output: 40 bytes of FORS digest, 8 of tree index, 1 of leaf index.
pub const M: usize = 49;
pub const PK_BYTES: usize = 2 * N;
pub const SIG_BYTES: usize = N + K * (A + 1) * N + D * (LEN + HP) * N;

const CONTEXT_THASH: &str = "DSM/sphincs/v2/thash";
const CONTEXT_H_MSG: &str = "DSM/sphincs/v2/h-msg";

const WOTS_HASH: u32 = 0;
const WOTS_PK: u32 = 1;
const TREE: u32 = 2;
const FORS_TREE: u32 = 3;
const FORS_ROOTS: u32 = 4;

/// The FIPS 205 address: eight big-endian words (layer; tree, three words; type; key pair; chain or tree height;
/// hash or tree index).
#[derive(Clone, Copy, Default)]
struct Adrs([u32; 8]);

impl Adrs {
    fn at(layer: u32, tree: u64, kind: u32, keypair: u32, w6: u32, w7: u32) -> Self {
        Self([layer, 0, (tree >> 32) as u32, tree as u32, kind, keypair, w6, w7])
    }
    fn bytes(&self) -> D32 {
        let mut out = [0u8; 32];
        for (i, w) in self.0.iter().enumerate() {
            out[4 * i..4 * i + 4].copy_from_slice(&w.to_be_bytes());
        }
        out
    }
}

/// `F`, `H` and `T_l`: BLAKE3 keyed with the key derived from `PK.seed`, over `ADRS ‖ M`.
fn thash(key: &D32, adrs: &Adrs, parts: &[&[u8]]) -> D32 {
    let mut h = blake3::Hasher::new_keyed(key);
    h.update(&adrs.bytes());
    for p in parts {
        h.update(p);
    }
    *h.finalize().as_bytes()
}

/// `H_msg(R, PK.seed, PK.root, M)`: 49 bytes of BLAKE3's extended output.
pub fn h_msg(r: &D32, pk: &[u8; PK_BYTES], m: &[u8]) -> [u8; M] {
    let mut h = blake3::Hasher::new_derive_key(CONTEXT_H_MSG);
    h.update(r);
    h.update(pk);
    h.update(m);
    let mut out = [0u8; M];
    h.finalize_xof().fill(&mut out);
    out
}

/// FIPS 205 Algorithm 4: `out_len` integers of `b` bits, most significant first.
fn base_2b(x: &[u8], b: usize, out_len: usize) -> Vec<u32> {
    let (mut input, mut bits, mut total) = (0usize, 0usize, 0u64);
    let mask = (1u64 << b) - 1;
    (0..out_len)
        .map(|_| {
            while bits < b {
                total = (total << 8) | u64::from(x[input]);
                input += 1;
                bits += 8;
            }
            bits -= b;
            let v = ((total >> bits) & mask) as u32;
            total &= (1u64 << bits) - 1;
            v
        })
        .collect()
}

/// The 67 base-16 digits WOTS+ signs: the value's 64, then the checksum's three.
pub fn wots_digits(m: &D32) -> Vec<u32> {
    let mut digits = base_2b(m, 4, LEN1);
    let csum: u32 = digits.iter().map(|d| 15 - d).sum();
    digits.extend([csum >> 8, (csum >> 4) & 15, csum & 15]);
    digits
}

/// Everything a verification computes that the program is hinted, and what it ends at.
pub struct Walk {
    pub r: D32,
    pub digest: [u8; M],
    pub idx_tree: u64,
    pub idx_leaf: u32,
    /// Each FORS tree's revealed secret value.
    pub fors_sk: Vec<D32>,
    /// Each level's two children, left then right: the 35 FORS trees' nine levels, then the 17 layers' four.
    pub kids: Vec<(D32, D32)>,
    pub fors_pk: D32,
    /// The 17 layers' 67 WOTS+ signature values.
    pub wots: Vec<D32>,
    /// Each layer's tree root; the last is what the signature commits to.
    pub roots: Vec<D32>,
}

fn d32(b: &[u8]) -> D32 {
    b.try_into().expect("32 bytes")
}

/// A level of an authentication path: the node and its sibling in order, and their parent.
fn level(key: &D32, adrs: &Adrs, node: &D32, sibling: &D32, node_is_right: bool) -> ((D32, D32), D32) {
    let kids = if node_is_right {
        (*sibling, *node)
    } else {
        (*node, *sibling)
    };
    (kids, thash(key, adrs, &[&kids.0, &kids.1]))
}

/// FIPS 205 Algorithm 20, keeping its nodes. `sig` is `SIG_BYTES` long. Any message length, as `H_msg` takes it: the
/// program checks 32-byte messages (`sx_verify`) and whole messages up to one chunk (`sx_verify_x`), such as a
/// transfer request's operation bytes.
pub fn walk(pk: &[u8; PK_BYTES], m: &[u8], sig: &[u8]) -> Walk {
    assert_eq!(sig.len(), SIG_BYTES, "an SPX256f signature");
    let key = blake3::derive_key(CONTEXT_THASH, &pk[..N]);
    let r = d32(&sig[..N]);
    let (fors_sig, ht_sig) = sig[N..].split_at(K * (A + 1) * N);
    let digest = h_msg(&r, pk, m);
    let idx_tree = u64::from_be_bytes(digest[40..48].try_into().unwrap());
    let idx_leaf = u32::from(digest[48] & 15);

    let mut kids = Vec::with_capacity(K * A + D * HP);
    let mut fors_sk = Vec::with_capacity(K);
    let mut roots_bytes = Vec::with_capacity(K * N);
    for (i, idx) in base_2b(&digest[..40], A, K).into_iter().enumerate() {
        let part = &fors_sig[i * (A + 1) * N..(i + 1) * (A + 1) * N];
        let sk = d32(&part[..N]);
        let mut index = ((i as u32) << A) + idx;
        let mut node = thash(&key, &Adrs::at(0, idx_tree, FORS_TREE, idx_leaf, 0, index), &[&sk]);
        for j in 0..A {
            let sibling = d32(&part[(j + 1) * N..(j + 2) * N]);
            let right = (idx >> j) & 1 == 1;
            index /= 2;
            let adrs = Adrs::at(0, idx_tree, FORS_TREE, idx_leaf, j as u32 + 1, index);
            let (pair, parent) = level(&key, &adrs, &node, &sibling, right);
            kids.push(pair);
            node = parent;
        }
        fors_sk.push(sk);
        roots_bytes.extend_from_slice(&node);
    }
    let fors_pk = thash(
        &key,
        &Adrs::at(0, idx_tree, FORS_ROOTS, idx_leaf, 0, 0),
        &[&roots_bytes],
    );

    let layer_bytes = (LEN + HP) * N;
    let mut wots = Vec::with_capacity(D * LEN);
    let mut roots = Vec::with_capacity(D);
    let (mut tree, mut leaf, mut signed) = (idx_tree, idx_leaf, fors_pk);
    for j in 0..D {
        if j > 0 {
            leaf = (tree & 15) as u32;
            tree >>= HP;
        }
        let part = &ht_sig[j * layer_bytes..(j + 1) * layer_bytes];
        let mut tops = Vec::with_capacity(LEN * N);
        for (i, digit) in wots_digits(&signed).into_iter().enumerate() {
            let value = d32(&part[i * N..(i + 1) * N]);
            let mut tip = value;
            for s in digit..15 {
                tip = thash(&key, &Adrs::at(j as u32, tree, WOTS_HASH, leaf, i as u32, s), &[&tip]);
            }
            wots.push(value);
            tops.extend_from_slice(&tip);
        }
        let mut node = thash(&key, &Adrs::at(j as u32, tree, WOTS_PK, leaf, 0, 0), &[&tops]);
        let mut index = leaf;
        for k in 0..HP {
            let sibling = d32(&part[(LEN + k) * N..(LEN + k + 1) * N]);
            let right = (leaf >> k) & 1 == 1;
            index /= 2;
            let adrs = Adrs::at(j as u32, tree, TREE, 0, k as u32 + 1, index);
            let (pair, parent) = level(&key, &adrs, &node, &sibling, right);
            kids.push(pair);
            node = parent;
        }
        roots.push(node);
        signed = node;
    }
    Walk {
        r,
        digest,
        idx_tree,
        idx_leaf,
        fors_sk,
        kids,
        fors_pk,
        wots,
        roots,
    }
}

/// Whether `sig` is `pk`'s signature of the 32-byte message `m`. A signature of another length is none.
pub fn verifies(pk: &[u8; PK_BYTES], m: &[u8], sig: &[u8]) -> bool {
    sig.len() == SIG_BYTES && walk(pk, m, sig).roots[D - 1][..] == pk[N..]
}

// ----------------------------------------------------------------------------------------------- the program

fn words(bytes: &[u8]) -> Vec<u32> {
    bytes
        .chunks(4)
        .map(|w| u32::from_le_bytes(w.try_into().unwrap()))
        .collect()
}

/// A derive-key context's key: BLAKE3 of the context string under `DERIVE_KEY_CONTEXT`, one block.
pub fn context_key(context: &str) -> D32 {
    let bytes = context.as_bytes();
    assert!(bytes.len() <= 64, "a one-block context");
    let mut block = [0u8; 64];
    block[..bytes.len()].copy_from_slice(bytes);
    let block: [u32; 16] = words(&block).try_into().unwrap();
    let key = compress(&IV, &block, 0, bytes.len() as u32, 1 | 2 | 8 | 32);
    d32(&key.iter().flat_map(|w| w.to_le_bytes()).collect::<Vec<_>>())
}

fn literal(c: F128) -> String {
    (u128::from(c.c0) | u128::from(c.c1) << 64).to_string()
}

fn list<T: ToString>(v: impl IntoIterator<Item = T>) -> String {
    let v: Vec<String> = v.into_iter().map(|x| x.to_string()).collect();
    format!("[{}]", v.join(", "))
}

/// The hand-written compression's layout. A word's record is five cells, its four bytes in the exponent and its bit
/// pattern; the 16 state words' records are at `5 w`, the 16 message words' at `80 + 5 j`, and `G` number `t` writes
/// its `a`, `b`, `c`, `d` at `160 + 20 t`, five cells each. Returned: each `G`'s six input records, in order, and the
/// records holding the state words 8..12 after the last round.
pub fn g_schedule() -> (Vec<usize>, [usize; 5]) {
    let mut at: [usize; 16] = std::array::from_fn(|w| 5 * w);
    let mut inputs = Vec::with_capacity(6 * 8 * SIGMA.len());
    for (round, sigma) in SIGMA.iter().enumerate() {
        for (gate, &[a, b, c, d]) in G_LANES.iter().enumerate() {
            inputs.extend([
                at[a],
                at[b],
                at[c],
                at[d],
                80 + 5 * sigma[2 * gate],
                80 + 5 * sigma[2 * gate + 1],
            ]);
            let out = 160 + 20 * (8 * round + gate);
            (at[a], at[b], at[c], at[d]) = (out, out + 5, out + 10, out + 15);
        }
    }
    (inputs, [at[8], at[9], at[10], at[11], at[12]])
}

pub fn placeholders() -> BTreeMap<String, String> {
    let iv: Vec<u8> = IV.iter().flat_map(|w| w.to_le_bytes()).collect();
    let (thash_key, hmsg_key) = (context_key(CONTEXT_THASH), context_key(CONTEXT_H_MSG));
    let (g_in, last) = g_schedule();
    [
        ("B3_IV0_PLACEHOLDER", literal(cell(&iv[..16]))),
        ("B3_IV1_PLACEHOLDER", literal(cell(&iv[16..]))),
        ("SX_CTX_THASH0_PLACEHOLDER", literal(cell(&thash_key[..16]))),
        ("SX_CTX_THASH1_PLACEHOLDER", literal(cell(&thash_key[16..]))),
        ("SX_CTX_HMSG0_PLACEHOLDER", literal(cell(&hmsg_key[..16]))),
        ("SX_CTX_HMSG1_PLACEHOLDER", literal(cell(&hmsg_key[16..]))),
        ("SX_IVB_PLACEHOLDER", list(iv[..16].iter())),
        ("SX_G_IN_PLACEHOLDER", list(g_in)),
        ("SX_LAST_PLACEHOLDER", list(last)),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v))
    .collect()
}

pub fn program() -> Program {
    let ast = zkdsl_compiler::parse_with_replacements(SOURCE, &placeholders()).expect("the SPX256f program parses");
    Program::from(zkdsl_compiler::compile(&ast))
}

fn cells(v: &D32) -> [F128; 2] {
    [cell(&v[..16]), cell(&v[16..])]
}

/// The public input: BLAKE3 of `PK.seed ‖ PK.root ‖ M`, the key and the message the program checked a signature for.
pub fn public(pk: &[u8; PK_BYTES], m: &D32) -> [F128; 2] {
    let mut h = blake3::Hasher::new();
    h.update(pk);
    h.update(m);
    cells(h.finalize().as_bytes())
}

/// A signature's hint streams, each in the order the program pops it, and the public input.
pub fn hints(pk: &[u8; PK_BYTES], m: &D32, sig: &[u8]) -> (Witness, [F128; 2]) {
    (streams(pk, vec![cells(m).to_vec()], m, sig), public(pk, m))
}

fn streams(pk: &[u8; PK_BYTES], msg: Vec<Vec<F128>>, m: &[u8], sig: &[u8]) -> Witness {
    let w = walk(pk, m, sig);
    let pair = |v: &D32| cells(v).to_vec();
    let quad = |(l, r): &(D32, D32)| [cells(l), cells(r)].concat();
    vec![
        (
            "sx_pk".to_string(),
            vec![[cells(&d32(&pk[..N])), cells(&d32(&pk[N..]))].concat()],
        ),
        ("sx_msg".to_string(), msg),
        ("sx_r".to_string(), vec![pair(&w.r)]),
        ("sx_fors_sk".to_string(), w.fors_sk.iter().map(pair).collect()),
        ("sx_kids".to_string(), w.kids.iter().map(quad).collect()),
        ("sx_wots".to_string(), w.wots.iter().map(pair).collect()),
    ]
}

// ------------------------------------------------------------------------------------- a whole message

/// H_msg's input X = R ‖ PK.seed ‖ PK.root ‖ M for an M of `len` bytes, as the program hashes it: its 64-byte
/// blocks and the last one's length. One BLAKE3 chunk, so 1 ≤ len ≤ 928.
pub fn message_blocks(len: usize) -> (usize, usize) {
    let x = 2 * N + N + len;
    assert!(len >= 1 && x <= 1024, "a message H_msg hashes in one chunk");
    let n = x.div_ceil(64);
    (n, x - 64 * (n - 1))
}

/// M's cells, its last zero past its bytes.
pub fn message_cells(m: &[u8]) -> Vec<F128> {
    m.chunks(16)
        .map(|c| {
            let mut b = [0u8; 16];
            b[..c.len()].copy_from_slice(c);
            cell(&b)
        })
        .collect()
}

/// One signature over a message of `len` bytes, the message whole: the public input is BLAKE3 of PK.seed, PK.root
/// and M.
pub fn message_program(len: usize) -> Program {
    let functions = "# ======================================================================== spx256f: main";
    let (defs, _) = SOURCE.split_once(functions).expect("the SPX256f program's main");
    let (nblk, last) = message_blocks(len);
    let mcells = len.div_ceil(16);
    let y = PK_BYTES + len;
    let (yblk, ylast) = (y.div_ceil(64), y - 64 * (y.div_ceil(64) - 1));
    let main = format!(
        r#"{defs}
def main():
    tabs = StackBuf(TAB_CELLS)
    assert addr(tabs) == TAB
    sx_tab_fill0(tabs)
    so = HeapBuf(3118)
    pk = StackBuf(4)
    hint_witness(pk, "sx_pk")
    mm = StackBuf({mcells})
    hint_witness(mm, "sx_msg")
    xc = HeapBuf({xcells})
    for k in unroll(0, {mcells}):
        xc[GEN ** (6 + k)] = mm[k]
    for k in unroll({mcells}, {xcells} - 6):
        xc[GEN ** (6 + k)] = 0
    sx_verify_x(pk[0], pk[1], pk[2], pk[3], xc, so, {nblk}, {last})
    y = StackBuf({ycells})
    for k in unroll(0, 4):
        y[k] = pk[k]
    for k in unroll(0, {mcells}):
        y[4 + k] = mm[k]
    for k in unroll({mcells}, {ycells} - 4):
        y[4 + k] = 0
    iv = [B3_IV0, B3_IV1]
    cv = StackBuf({cvcells})
    blake3(y[0:2], y[2:4], iv, SX_MD_PUB0, cv[0:2])
    for b in unroll(1, {yblk} - 1):
        mb = StackBuf(4)
        for k in unroll(0, 4):
            mb[k] = y[4 * b + k]
        ci = StackBuf(2)
        ci[0] = cv[2 * b - 2]
        ci[1] = cv[2 * b - 1]
        co = StackBuf(2)
        blake3(mb[0:2], mb[2:4], ci, const(64 * Y_TOWER), co)
        cv[2 * b] = co[0]
        cv[2 * b + 1] = co[1]
    ml = StackBuf(4)
    for k in unroll(0, 4):
        ml[k] = y[4 * ({yblk} - 1) + k]
    ci = StackBuf(2)
    ci[0] = cv[2 * {yblk} - 4]
    ci[1] = cv[2 * {yblk} - 3]
    o = StackBuf(2)
    blake3(ml[0:2], ml[2:4], ci, const(({ylast} + 10 * TWO_32) * Y_TOWER), o)
    p = GEN ** 0
    p[1] = o[0]
    p[GEN] = o[1]
    return
"#,
        xcells = 4 * nblk,
        ycells = 4 * yblk,
        cvcells = 2 * yblk,
    );
    let ast = zkdsl_compiler::parse_with_replacements(&main, &placeholders()).expect("the message program parses");
    Program::from(zkdsl_compiler::compile(&ast))
}

/// The message program's public input: BLAKE3 of `PK.seed ‖ PK.root ‖ M`.
pub fn message_public(pk: &[u8; PK_BYTES], m: &[u8]) -> [F128; 2] {
    let mut h = blake3::Hasher::new();
    h.update(pk);
    h.update(m);
    cells(h.finalize().as_bytes())
}

/// The message program's hint streams and public input.
pub fn message_hints(pk: &[u8; PK_BYTES], m: &[u8], sig: &[u8]) -> (Witness, [F128; 2]) {
    (streams(pk, vec![message_cells(m)], m, sig), message_public(pk, m))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn block(bytes: &[u8]) -> [u32; 16] {
        let mut b = [0u8; 64];
        b[..bytes.len()].copy_from_slice(bytes);
        words(&b).try_into().unwrap()
    }

    fn out(w: [u32; 8]) -> D32 {
        d32(&w.iter().flat_map(|x| x.to_le_bytes()).collect::<Vec<_>>())
    }

    fn key_words(k: &D32) -> [u32; 8] {
        words(k).try_into().unwrap()
    }

    /// The keyed hash of `n` 64-byte blocks as the program compresses it: chunks of 16 blocks, then the parents.
    fn keyed_blocks(key: &D32, msg: &[u8]) -> D32 {
        assert!(msg.len() % 64 == 0 && msg.len() > 1024 && msg.len() <= 3 * 1024);
        let k = key_words(key);
        let n = msg.len() / 64;
        let mut chunk_cvs = Vec::new();
        let mut cv = k;
        for b in 0..n {
            let first = b % 16 == 0;
            let last = b % 16 == 15 || b == n - 1;
            if first {
                cv = k;
            }
            let flags = 16 | u32::from(first) | 2 * u32::from(last);
            cv = compress(&cv, &block(&msg[64 * b..64 * b + 64]), (b / 16) as u64, 64, flags);
            if last {
                chunk_cvs.push(cv);
            }
        }
        let parent = |l: &[u32; 8], r: &[u32; 8], flags: u32| {
            let m: [u32; 16] = [l.as_slice(), r.as_slice()].concat().try_into().unwrap();
            compress(&k, &m, 0, 64, flags)
        };
        out(match chunk_cvs.as_slice() {
            [a, b] => parent(a, b, 4 | 8 | 16),
            [a, b, c] => parent(&parent(a, b, 4 | 16), c, 4 | 8 | 16),
            _ => unreachable!(),
        })
    }

    /// The flags and lengths the program gives the BLAKE3 instruction are BLAKE3's: every hash shape it computes,
    /// built from single compressions, equals the `blake3` crate's.
    #[test]
    fn the_programs_compressions_are_blake3s() {
        let key: D32 = std::array::from_fn(|i| (7 * i + 3) as u8);
        let msg: Vec<u8> = (0..2176u32).map(|i| (i * 31 + 5) as u8).collect();
        let k = key_words(&key);
        // The tweakable hash's key: derive_key over a 32-byte seed.
        let ctx = key_words(&context_key(CONTEXT_THASH));
        assert_eq!(
            out(compress(&ctx, &block(&key), 0, 32, 1 | 2 | 8 | 64)),
            blake3::derive_key(CONTEXT_THASH, &key)
        );
        // F: one block.
        assert_eq!(
            out(compress(&k, &block(&msg[..64]), 0, 64, 1 | 2 | 8 | 16)),
            *blake3::keyed_hash(&key, &msg[..64]).as_bytes()
        );
        // H: a block, then 32 bytes.
        let cv = compress(&k, &block(&msg[..64]), 0, 64, 1 | 16);
        assert_eq!(
            out(compress(&cv, &block(&msg[64..96]), 0, 32, 2 | 8 | 16)),
            *blake3::keyed_hash(&key, &msg[..96]).as_bytes()
        );
        // T_k over 35 roots and T_len over 67 chain tips: 18 and 34 blocks.
        for n in [1152, 2176] {
            assert_eq!(
                keyed_blocks(&key, &msg[..n]),
                *blake3::keyed_hash(&key, &msg[..n]).as_bytes()
            );
        }
        // H_msg over a 32-byte message: two blocks under the context's key; the digest's first 32 bytes are the
        // second compression's chaining value.
        let hctx = key_words(&context_key(CONTEXT_H_MSG));
        let cv = compress(&hctx, &block(&msg[..64]), 0, 64, 1 | 64);
        let pk: [u8; 64] = msg[32..96].try_into().unwrap();
        let digest = h_msg(&d32(&msg[..32]), &pk, &msg[96..128]);
        assert_eq!(
            out(compress(&cv, &block(&msg[64..128]), 0, 64, 2 | 8 | 64)),
            digest[..32]
        );
        // The public input: the plain hash of 96 bytes.
        let cv = compress(&IV, &block(&msg[..64]), 0, 64, 1);
        assert_eq!(
            out(compress(&cv, &block(&msg[64..96]), 0, 32, 2 | 8)),
            *blake3::hash(&msg[..96]).as_bytes()
        );
    }

    #[test]
    fn the_schedule_follows_the_state() {
        let (g_in, last) = g_schedule();
        assert_eq!(g_in.len(), 6 * 56);
        // The first column step reads the initial state and the first two message words.
        assert_eq!(g_in[..6], [0, 20, 40, 60, 80, 85]);
        // The last diagonal step, G(3, 4, 9, 14), is number 55.
        assert_eq!(last[1], 160 + 20 * 55 + 10);
        assert!(last.iter().all(|&at| at >= 160 + 20 * 52));
    }
}

/// A program that checks one signature over a 32-byte message and that the signature cells the check wrote out are
/// the hinted cells `sx_expect` (3,116 of them): the cells the check verified are the signature's bytes.
pub fn written_program() -> Program {
    let functions = "# ======================================================================== spx256f: main";
    let (defs, _) = SOURCE.split_once(functions).expect("the SPX256f program's main");
    let main = format!(
        r#"{defs}
def main():
    tabs = StackBuf(TAB_CELLS)
    assert addr(tabs) == TAB
    sx_tab_fill0(tabs)
    so = HeapBuf(3118)
    ex = HeapBuf(3116)
    pk = StackBuf(4)
    hint_witness(pk, "sx_pk")
    m = StackBuf(2)
    hint_witness(m, "sx_msg")
    sx_verify(pk[0], pk[1], pk[2], pk[3], m[0], m[1], so)
    hint_witness(ex[0:3116], "sx_expect")
    for xk in mul_range(1, GEN ** 3116):
        assert so[xk * GEN] == ex[xk]
    return
"#
    );
    let ast = zkdsl_compiler::parse_with_replacements(&main, &placeholders()).expect("the program parses");
    Program::from(zkdsl_compiler::compile(&ast))
}
