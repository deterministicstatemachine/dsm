//! `H(P)`, the hash of a proof's bytes, derived inside a program (`guests/hpn.py`): the reference, the program for a
//! length, and its hints.
//!
//! The function is plain BLAKE3 over one tag cell and the bytes, so the reference is the `blake3` crate.
use crate::program::{Witness, cell, cells};
use isa::Program;
use primitives::field::F128;
use std::collections::BTreeMap;
use verifier::blake3::IV;

pub const SOURCE: &str = include_str!("../../../guests/hpn.py");

/// A research tag: with its zero byte it is one cell, which keeps the bytes on cell boundaries. The protocol's own
/// tag is chosen with the specs, under the same rule.
pub const TAG: &[u8; 15] = b"RESEARCH/H(P)/0";

const CELL: usize = 16;
const BLOCK: usize = 64;
const CHUNK: usize = 1024;

/// `BLAKE3(tag ‖ 0x00 ‖ bytes)`.
pub fn reference(bytes: &[u8]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(TAG);
    h.update(&[0]);
    h.update(bytes);
    *h.finalize().as_bytes()
}

/// The tree BLAKE3 builds over `chunks` chunks, as the parents in the order a program can compute them: parent `k`
/// hashes nodes `left[k]` and `right[k]` and is node `chunks + k`; the last is the root. A left subtree holds the
/// largest power of two of chunks that leaves the right one at least one.
pub fn parents(chunks: usize) -> (Vec<usize>, Vec<usize>) {
    fn node(lo: usize, hi: usize, chunks: usize, left: &mut Vec<usize>, right: &mut Vec<usize>) -> usize {
        let n = hi - lo;
        if n == 1 {
            return lo;
        }
        let split = 1 << (usize::BITS - 1 - (n - 1).leading_zeros());
        let a = node(lo, lo + split, chunks, left, right);
        let b = node(lo + split, hi, chunks, left, right);
        left.push(a);
        right.push(b);
        chunks + left.len() - 1
    }
    let (mut left, mut right) = (Vec::new(), Vec::new());
    node(0, chunks, chunks, &mut left, &mut right);
    (left, right)
}

/// What the program fixes for a message of `len` bytes: the chunks, and the last chunk's blocks, last block's bytes,
/// cells and last cell's bytes.
struct Shape {
    chunks: usize,
    last_blocks: usize,
    last_len: usize,
    last_cells: usize,
    tail_bytes: usize,
}

fn shape(len: usize) -> Shape {
    assert!(len % 4 == 0, "a length of whole 32-bit words");
    let total = CELL + len;
    assert!(total > CHUNK, "more than one chunk");
    let chunks = total.div_ceil(CHUNK);
    let rest = total - CHUNK * (chunks - 1);
    let last_blocks = rest.div_ceil(BLOCK);
    Shape {
        chunks,
        last_blocks,
        last_len: rest - BLOCK * (last_blocks - 1),
        last_cells: rest.div_ceil(CELL),
        tail_bytes: rest % CELL,
    }
}

fn literal(c: F128) -> String {
    (u128::from(c.c0) | u128::from(c.c1) << 64).to_string()
}

fn list(v: &[usize]) -> String {
    let v: Vec<String> = v.iter().map(usize::to_string).collect();
    format!("[{}]", v.join(", "))
}

/// Up to 16 bytes as one cell, the rest of it zero.
fn part(bytes: &[u8]) -> F128 {
    let mut padded = [0u8; CELL];
    padded[..bytes.len()].copy_from_slice(bytes);
    cell(&padded)
}

pub fn placeholders(len: usize) -> BTreeMap<String, String> {
    let s = shape(len);
    let (left, right) = parents(s.chunks);
    let iv: Vec<u8> = IV.iter().flat_map(|w| w.to_le_bytes()).collect();
    let tag = [&TAG[..], &[0]].concat();
    [
        ("B3_IV0_PLACEHOLDER", literal(cell(&iv[..16]))),
        ("B3_IV1_PLACEHOLDER", literal(cell(&iv[16..]))),
        ("HP_TAG_PLACEHOLDER", literal(part(&tag))),
        ("HP_CHUNKS_PLACEHOLDER", s.chunks.to_string()),
        ("HP_LAST_BLOCKS_PLACEHOLDER", s.last_blocks.to_string()),
        ("HP_LAST_LEN_PLACEHOLDER", s.last_len.to_string()),
        ("HP_LAST_CELLS_PLACEHOLDER", s.last_cells.to_string()),
        ("HP_TAIL_BYTES_PLACEHOLDER", s.tail_bytes.to_string()),
        ("HP_LEFT_PLACEHOLDER", list(&left)),
        ("HP_RIGHT_PLACEHOLDER", list(&right)),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_string(), v))
    .collect()
}

/// The program for messages of `len` bytes.
pub fn program(len: usize) -> Program {
    let ast = zkdsl_compiler::parse_with_replacements(SOURCE, &placeholders(len)).expect("the H(P) program parses");
    Program::from(zkdsl_compiler::compile(&ast))
}

/// The bytes as the program pops them (the first chunk's 63 cells after the tag, then a chunk an entry), and the
/// statement: their hash.
pub fn hints(bytes: &[u8]) -> (Witness, [F128; 2]) {
    let _ = shape(bytes.len());
    let (first, rest) = bytes.split_at(CHUNK - CELL);
    let entry = |chunk: &[u8]| chunk.chunks(CELL).map(part).collect::<Vec<_>>();
    let entries: Vec<Vec<F128>> = std::iter::once(first).chain(rest.chunks(CHUNK)).map(entry).collect();
    (vec![("hp_bytes".to_string(), entries)], public(bytes))
}

/// The statement a verifier holds for bytes it has: their hash.
pub fn public(bytes: &[u8]) -> [F128; 2] {
    cells(&reference(bytes))
}
