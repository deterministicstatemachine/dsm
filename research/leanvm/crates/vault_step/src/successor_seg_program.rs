//! The successor segment program (`guests/succ_seg.py`, research build): the cells of a stream's state as the
//! program holds them, and programs built from its functions with a main of a test's own.
//!
//! The source is put together from files this module only reads: the constants and the stream functions of
//! `guests/bundle_seg.py` (its realignment, merge and selector functions; not its decode), the SPX256f program's
//! (the window tables every byte range check reads), then this program's own. `guests/bundle_seg.py` and the
//! bundle's program are built without it.

use crate::bundle_stream::cv_bytes;
use crate::program::{cell, cells, gp};
use crate::successor_stream::Stream;
use isa::Program;
use primitives::field::F128;
use std::collections::BTreeMap;

pub use crate::bundle_seg_program::{Streams, byte_cells};

pub const SOURCE: &str = include_str!("../../../guests/succ_seg.py");

/// A stream state's cells when the stream has `slots` subtree slots.
pub const fn stream_cell_count(slots: usize) -> usize {
    9 + 3 * slots
}

/// The program's coordinates: evidence byte j is byte 39 + j of M (the address's tag and its zero byte first).
pub const M_OFF: u64 = crate::econ::TAG_SUCCESSOR_EVIDENCE.len() as u64 + 1;

const CONSTANTS: &str =
    "# ======================================================================== successor segments: constants";
const FUNCTIONS: &str =
    "# ======================================================================== successor segments: functions";

/// A stream's state as the program holds it: the waiting block, g^r, g^b, the chaining value, g^n, n's bits, the
/// slots.
pub fn stream_cells<const S: usize>(s: &Stream<S>) -> Vec<F128> {
    let mut out = Vec::with_capacity(stream_cell_count(S));
    out.extend(s.buf.chunks(16).map(cell));
    out.push(gp(s.buffered() as u64));
    out.push(gp(u64::from(s.blocks)));
    out.extend(cells(&cv_bytes(&s.cv)));
    out.push(gp(s.chunks));
    out.extend((0..S).map(|l| F128::new(s.chunks >> l & 1, 0)));
    for slot in &s.slots {
        out.extend(cells(&cv_bytes(slot)));
    }
    debug_assert_eq!(out.len(), stream_cell_count(S));
    out
}

/// The source of the program whose streams have `slots` subtree slots, with `main`, and the placeholders it is
/// parsed with.
pub fn source_with(main: &str, slots: usize) -> (String, BTreeMap<String, String>) {
    // A chunk's counter is read from the first window table, 4,096 entries (`guests/succ_seg.py`, SS_NMAX).
    assert!(
        (1..=12).contains(&slots),
        "a slot count whose chunk counters the window table holds"
    );
    let bundle = crate::bundle_seg_program::SOURCE;
    let b_functions =
        "# ======================================================================== bundle segments: functions";
    let b_decode = "# ======================================================================== the decode";
    let (b_consts, b_rest) = bundle.split_once(b_functions).expect("the bundle program's functions");
    let (b_defs, _) = b_rest.split_once(b_decode).expect("the bundle program's decode");
    let sx_functions = "# ======================================================================== spx256f: functions";
    let sx_main = "# ======================================================================== spx256f: main";
    let (sx_consts, sx_rest) = crate::spx::SOURCE
        .split_once(sx_functions)
        .expect("the SPX256f program's functions");
    let (sx_defs, _) = sx_rest.split_once(sx_main).expect("the SPX256f program's main");
    let shared = ["from snark_lib", "Y_TOWER =", "TWO_32 =", "B3_IV0 =", "B3_IV1 ="];
    let sx_consts: String = sx_consts
        .lines()
        .filter(|l| !shared.iter().any(|x| l.starts_with(x)))
        .map(|l| format!("{l}\n"))
        .collect();
    let (_, own) = SOURCE.split_once(CONSTANTS).expect("this program's constants");
    let (consts, defs) = own.split_once(FUNCTIONS).expect("this program's functions");
    // Main's first cells hold the window tables (TAB), filled before anything reads them.
    let main = main.replacen(
        "def main():\n",
        "def main():\n    tabs = StackBuf(TAB_CELLS)\n    assert addr(tabs) == TAB\n    sx_tab_fill0(tabs)\n    sx_tab_fill123(tabs)\n",
        1,
    );
    assert!(main.contains("tabs = StackBuf"), "a main to put the window tables in");
    let source = format!("{b_consts}\n{sx_consts}\n{consts}\n{sx_functions}{sx_defs}\n{b_defs}\n{defs}\n{main}");
    let mut map = crate::bundle_seg_program::placeholders();
    map.extend(crate::spx::placeholders());
    map.insert("SS_SLOTS_PLACEHOLDER".to_string(), slots.to_string());
    (source, map)
}

/// The program of [`source_with`].
pub fn program_with(main: &str, slots: usize) -> Program {
    let (source, map) = source_with(main, slots);
    let ast = zkdsl_compiler::parse_with_replacements(&source, &map).expect("the successor segment program parses");
    Program::from(zkdsl_compiler::compile(&ast))
}
