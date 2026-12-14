//! The stream functions (`guests/bundle_seg.py`, research build): their constants, the cells of a stream state as
//! the program holds them, and programs built from them with a main of a test's own. The successor segment program
//! and the facts node take them in. Until 2026-12-13 the file also held the acceptance bundle's decode, which no proof
//! of the narrowed carry takes; it is gone, with its reference.

use crate::bundle_stream::{SLOTS, Stream, cv_bytes};
use crate::program::{Witness, cell, cells, gp, literal};
use isa::Program;
use primitives::field::F128;
use std::collections::BTreeMap;

pub const SOURCE: &str = include_str!("../../../guests/bundle_seg.py");

/// A stream state's cells.
pub const STREAM_CELLS: usize = 39;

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

/// The source of the file's functions, the SPX256f check's (which verifies each signature in place), and `main`,
/// with the placeholders it is parsed with.
pub fn source_with(main: &str) -> (String, BTreeMap<String, String>) {
    let at = SOURCE.find(MAIN).expect("the main marker") + MAIN.len();
    let sx_functions = "# ======================================================================== spx256f: functions";
    let sx_main = "# ======================================================================== spx256f: main";
    let (sx_consts, sx_rest) = crate::spx::SOURCE.split_once(sx_functions).expect("the SPX256f program's functions");
    let (sx_defs, _) = sx_rest.split_once(sx_main).expect("the SPX256f program's main");
    let shared = ["from snark_lib", "Y_TOWER =", "TWO_32 =", "B3_IV0 =", "B3_IV1 ="];
    let sx_consts: String =
        sx_consts.lines().filter(|l| !shared.iter().any(|x| l.starts_with(x))).map(|l| format!("{l}\n")).collect();
    let (consts, defs) = SOURCE[..at].split_at(SOURCE.find(FUNCTIONS).expect("the functions"));
    // Main's first cells hold the window tables (TAB), filled before anything reads them.
    let main = main.replacen(
        "def main():\n",
        "def main():\n    tabs = StackBuf(TAB_CELLS)\n    assert addr(tabs) == TAB\n    sx_tab_fill0(tabs)\n    sx_tab_fill123(tabs)\n",
        1,
    );
    assert!(main.contains("tabs = StackBuf"), "a main to put the window tables in");
    let source = format!("{consts}\n{sx_consts}\n{sx_functions}{sx_defs}\n{defs}\n{main}");
    let mut map = placeholders();
    map.extend(crate::spx::placeholders());
    (source, map)
}

/// The program of [`source_with`].
pub fn program_with(main: &str) -> Program {
    let (source, map) = source_with(main);
    let ast = zkdsl_compiler::parse_with_replacements(&source, &map).expect("the stream program parses");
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
