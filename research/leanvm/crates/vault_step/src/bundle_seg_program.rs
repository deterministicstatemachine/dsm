//! The bundle segment program (`guests/bundle_seg.py`, research build): its constants, the cells of a stream state
//! as the program holds them, and programs built from its functions with a main of a test's own.

use crate::bundle_stream::{Stream, cv_bytes, SLOTS};
use crate::program::{cell, cells, gp, literal, Witness};
use isa::Program;
use primitives::field::F128;
use std::collections::BTreeMap;

pub const SOURCE: &str = include_str!("../../../guests/bundle_seg.py");

/// A stream state's cells.
pub const STREAM_CELLS: usize = 39;

const MAIN: &str = "# ================================================================== main\n";

pub fn placeholders() -> BTreeMap<String, String> {
    let iv: Vec<u8> = verifier::blake3::IV.iter().flat_map(|w| w.to_le_bytes()).collect();
    [("B3_IV0_PLACEHOLDER", literal(cell(&iv[..16]))), ("B3_IV1_PLACEHOLDER", literal(cell(&iv[16..])))]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect()
}

/// The program of the file's functions and `main`.
pub fn program_with(main: &str) -> Program {
    let at = SOURCE.find(MAIN).expect("the main marker") + MAIN.len();
    let source = format!("{}\n{main}", &SOURCE[..at]);
    let ast = zkdsl_compiler::parse_with_replacements(&source, &placeholders()).expect("the bundle segment program parses");
    Program::from(zkdsl_compiler::compile(&ast))
}

/// A stream's state as the program holds it: the waiting block, g^r, g^b, the chaining value, g^n, n's bits, the
/// slots.
pub fn stream_cells(s: &Stream) -> Vec<F128> {
    let mut out = Vec::with_capacity(STREAM_CELLS);
    out.extend(s.buf.chunks(16).map(cell));
    out.push(gp(s.buffered() as u64));
    out.push(gp(u64::from(s.blocks)));
    out.extend(cells(&cv_bytes(&s.cv)));
    out.push(gp(s.chunks));
    out.extend((0..SLOTS).map(|l| F128::new(s.chunks >> l & 1, 0)));
    for slot in &s.slots {
        out.extend(cells(&cv_bytes(slot)));
    }
    debug_assert_eq!(out.len(), STREAM_CELLS);
    out
}

/// Bytes as cells, the last one zero-padded.
pub fn byte_cells(b: &[u8]) -> Vec<F128> {
    b.chunks(16)
        .map(|c| {
            let mut p = [0u8; 16];
            p[..c.len()].copy_from_slice(c);
            cell(&p)
        })
        .collect()
}

/// Hint streams by name, in the order they are popped.
#[derive(Default)]
pub struct Streams(BTreeMap<String, Vec<Vec<F128>>>);

impl Streams {
    pub fn push(&mut self, name: &str, entry: Vec<F128>) {
        self.0.entry(name.to_string()).or_default().push(entry);
    }

    pub fn witness(self) -> Witness {
        self.0.into_iter().collect()
    }
}
