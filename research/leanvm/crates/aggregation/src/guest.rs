//! Compiling the guest to a fixed point on its own size, and what every prover and verifier derives from it once.

use super::placeholders::placeholder_map;
use fiat_shamir_prover::merkle::hash_to_scalars;
use isa::{CompiledProgram, Program};
use primitives::field::F128;
use std::sync::OnceLock;
use zkdsl_compiler::{compile, parse_with_replacements};

/// The aggregation guest's own zkDSL source.
const NODE_SOURCE: &str = include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../guests/lean_ethereum.py"));

/// The aggregation guest's zkDSL source: the node's, with the vault step's (`guests/vault_step.py`, research build)
/// spliced in, its constants after the node's BLAKE3 IV and its functions ahead of the node's `main`. The constants
/// both programs define (`Y_TOWER`, the IV) are the node's.
pub(super) fn guest_source() -> &'static str {
    static SOURCE: OnceLock<String> = OnceLock::new();
    SOURCE.get_or_init(|| {
        let vs = vault_step::program::SOURCE;
        let defs_at = vs
            .find("\n# ======================================================================== tables")
            .expect("tables");
        let main_at = vs
            .find("\n# ================================================================== main")
            .expect("main");
        let shared = ["from snark_lib", "Y_TOWER =", "B3_IV0 =", "B3_IV1 ="];
        let consts: String = vs[..defs_at]
            .lines()
            .filter(|l| !shared.iter().any(|s| l.starts_with(s)))
            .map(|l| format!("{l}\n"))
            .collect();
        let anchor = "B3_IV1 = B3_IV1_PLACEHOLDER\n";
        let at = NODE_SOURCE.find(anchor).expect("the node's IV") + anchor.len();
        let main = NODE_SOURCE.find("\ndef main():").expect("the node's main");
        format!(
            "{}{consts}{}{}\n{}",
            &NODE_SOURCE[..at],
            &NODE_SOURCE[at..main],
            &vs[defs_at..main_at],
            &NODE_SOURCE[main..]
        )
    })
}

/// The aggregation bytecode, compiled to a fixed point on its own size: the one fixed program every node proves, and
/// whose stacked bytecode every node's bytecode claims are about.
///
/// The recursion placeholders are a function of the inner bytecode's log size,
/// and here the inner bytecode is this one, so the size has to agree with
/// itself. The guess converges in one or two rounds because the map's only
/// size-dependent part is a handful of unrolled sumcheck rounds.
pub fn unified_guest() -> &'static Program {
    UNIFIED.get_or_init(compile_unified)
}

static UNIFIED: OnceLock<Program> = OnceLock::new();

/// The aggregation bytecode's Fiat-Shamir IV, for a caller that checks it and keeps nothing: the program already held
/// if a proof compiled it, else compiled here and dropped, the same bytes [`unified_guest`] holds.
pub fn unified_guest_iv() -> [u8; 32] {
    match UNIFIED.get() {
        Some(held) => held.bytecode().fiat_shamir_iv(),
        None => compile_unified().bytecode().fiat_shamir_iv(),
    }
}

fn compile_unified() -> Program {
    // A guess at the guest's own size: right, it compiles once; wrong, one more round.
    let mut guess = 19;
    for _ in 0..8 {
        let guest = compile_guest(guess);
        let actual = guest.prog.len().trailing_zeros() as usize;
        if actual == guess {
            return Program::from(guest);
        }
        guess = actual;
    }
    panic!("the aggregation bytecode's self-referential compile did not converge");
}

/// The guest's Fiat-Shamir IV as the two words a statement carries it in.
pub(super) fn fs_seed() -> [F128; 2] {
    hash_to_scalars(&unified_guest().bytecode().fiat_shamir_iv())
}

pub(super) fn compile_guest(kbc: usize) -> CompiledProgram {
    let replacements = placeholder_map(kbc);
    // `DBG_PLACEHOLDERS=path`: dump the baked guest constants, to read alongside
    // a `DBG_PROF_DUMP` profile (the guest's shape is entirely in these).
    if let Ok(path) = std::env::var("DBG_PLACEHOLDERS") {
        let dump: String = replacements.iter().map(|(k, v)| format!("{k} = {v}\n")).collect();
        std::fs::write(&path, dump).expect("write DBG_PLACEHOLDERS");
    }
    let guest = compile(
        &parse_with_replacements(guest_source(), &replacements).expect("the repository aggregation guest must parse"),
    );
    // `DBG_DISASM=path`: dump the guest's disassembly, to read alongside a
    // `DBG_PROF_DUMP` per-pc profile. Function boundaries lead the dump, so the
    // pc a failed guest check reports can be resolved to a source function
    // without re-deriving the layout by hand.
    if let Ok(path) = std::env::var("DBG_DISASM") {
        let mut ranges: Vec<_> = guest.fn_ranges.iter().collect();
        ranges.sort_by_key(|(_, entry, _)| *entry);
        let mut dump = String::new();
        for (name, entry, len) in ranges {
            dump += &format!("# fn {entry:>7}..{:<7} {name}\n", entry + len);
        }
        dump += &zkdsl_compiler::disassemble(&guest.prog);
        std::fs::write(&path, dump).expect("write DBG_DISASM");
    }
    guest
}
