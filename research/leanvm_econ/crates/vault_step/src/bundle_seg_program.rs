//! The realignment and cell helpers (`guests/bundle_seg.py`, research build) the successor evidence's read, the
//! release's and the merge take in: their constants and placeholders, bytes as cells, and the hint streams. Until
//! 2026-12-13 the file also held the acceptance bundle's decode, and until 2026-12-21 the bundle's own stream feed;
//! no proof takes either.

use crate::program::{Witness, cell, literal};
use primitives::field::F128;
use std::collections::BTreeMap;

pub const SOURCE: &str = include_str!("../../../guests/bundle_seg.py");

const MAIN: &str = "# ================================================================== main\n";
/// Where the file's functions begin: its constants are what is above.
const FUNCTIONS: &str = "# ======================================================================== bundle segments: functions";

/// The file's placeholders: the BLAKE3 IV's two cells.
pub fn placeholders() -> BTreeMap<String, String> {
    let iv: Vec<u8> = verifier::blake3::IV.iter().flat_map(|w| w.to_le_bytes()).collect();
    [("B3_IV0_PLACEHOLDER", literal(cell(&iv[..16]))), ("B3_IV1_PLACEHOLDER", literal(cell(&iv[16..])))]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect()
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

    /// Each stream's entries, by name.
    pub fn into_entries(self) -> BTreeMap<String, Vec<Vec<F128>>> {
        self.0
    }
}

/// The program's constants and functions for another program to take in: its constants without the ones every
/// program shares (the BLAKE3 IV, `Y_TOWER`, `TWO_32`), and its functions up to its `main`.
pub fn parts() -> (String, String) {
    let at = SOURCE.find(FUNCTIONS).expect("the functions");
    let (consts, rest) = SOURCE.split_at(at);
    let shared = ["from snark_lib", "Y_TOWER =", "TWO_32 =", "B3_IV0 =", "B3_IV1 ="];
    let consts: String = consts.lines().filter(|l| !shared.iter().any(|x| l.starts_with(x))).map(|l| format!("{l}\n")).collect();
    let main = rest.find(MAIN).expect("the main marker");
    (consts, rest[..main].to_string())
}
