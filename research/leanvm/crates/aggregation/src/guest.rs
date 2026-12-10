//! Compiling the guest to a fixed point on its own size, and what every prover and verifier derives from it once.

use super::placeholders::placeholder_map;
use super::statement::ECON_CELLS;
use claims::GuestVersion;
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
pub(super) fn guest_source(version: GuestVersion) -> &'static str {
    static FIRST: OnceLock<String> = OnceLock::new();
    static SECOND: OnceLock<String> = OnceLock::new();
    let first = FIRST.get_or_init(first_source);
    match version {
        GuestVersion::V1 => first,
        GuestVersion::V2 => SECOND.get_or_init(|| second_source(first)),
    }
}

/// The second program's source: the first's, with a slot for one economic chain after the vault chains in every
/// statement. The first program's source is not touched, so the first program stays the program its proofs were
/// made with.
///
/// The slot rides the cells a node already carries for its own and each child's vault chains: they are hinted,
/// hashed into the statement and read by one count of cells, `VS_ALL`, which here counts the economic slot too.
/// A node writes its own economic slot, and until a step program fills it the slot is zeros: no node of this program
/// states an economic chain.
fn second_source(first: &str) -> String {
    let patches = [
        (
            "VS_ALL = VS_SLOTS * VS_CELLS\n".to_string(),
            format!("EC_CELLS = {ECON_CELLS}\nEC_OFF = VS_SLOTS * VS_CELLS\nVS_ALL = EC_OFF + EC_CELLS\n"),
        ),
        (
            "    own_0, own_1 = statement_digest(".to_string(),
            concat!(
                "    # ---- the economic slot ----\n",
                "    own_econ = own_vault * GEN ** EC_OFF\n",
                "    for i in unroll(0, EC_CELLS):\n",
                "        own_econ[GEN ** i] = 0\n",
                "    own_0, own_1 = statement_digest(",
            )
            .to_string(),
        ),
    ];
    let mut source = first.to_string();
    for (at, with) in patches {
        assert_eq!(
            source.matches(&at).count(),
            1,
            "the second program's patch point: {at:?}"
        );
        source = source.replace(&at, &with);
    }
    source
}

fn first_source() -> String {
    {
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
    }
}

/// The aggregation bytecode, compiled to a fixed point on its own size: the one fixed program every node proves, and
/// whose stacked bytecode every node's bytecode claims are about.
///
/// The recursion placeholders are a function of the inner bytecode's log size,
/// and here the inner bytecode is this one, so the size has to agree with
/// itself. The guess converges in one or two rounds because the map's only
/// size-dependent part is a handful of unrolled sumcheck rounds.
pub fn unified_guest() -> &'static Program {
    guest_of(GuestVersion::V1)
}

/// The program of `version`, compiled as [`unified_guest`] is: each is its own fixed point, and a proof of one
/// verifies no proof of the other.
pub fn guest_of(version: GuestVersion) -> &'static Program {
    static FIRST: OnceLock<Program> = OnceLock::new();
    static SECOND: OnceLock<Program> = OnceLock::new();
    let guest = match version {
        GuestVersion::V1 => &FIRST,
        GuestVersion::V2 => &SECOND,
    };
    guest.get_or_init(|| {
        // A guess at the guest's own size: right, it compiles once; wrong, one more round.
        let mut guess = 19;
        for _ in 0..8 {
            let guest = compile_guest(version, guess);
            let actual = guest.prog.len().trailing_zeros() as usize;
            if actual == guess {
                return Program::from(guest);
            }
            guess = actual;
        }
        panic!("the aggregation bytecode's self-referential compile did not converge");
    })
}

/// The guest's Fiat-Shamir IV as the two words a statement carries it in.
pub(super) fn fs_seed(version: GuestVersion) -> [F128; 2] {
    hash_to_scalars(&guest_of(version).bytecode().fiat_shamir_iv())
}

pub(super) fn compile_guest(version: GuestVersion, kbc: usize) -> CompiledProgram {
    let replacements = placeholder_map(version, kbc);
    // `DBG_PLACEHOLDERS=path`: dump the baked guest constants, to read alongside
    // a `DBG_PROF_DUMP` profile (the guest's shape is entirely in these).
    if let Ok(path) = std::env::var("DBG_PLACEHOLDERS") {
        let dump: String = replacements.iter().map(|(k, v)| format!("{k} = {v}\n")).collect();
        std::fs::write(&path, dump).expect("write DBG_PLACEHOLDERS");
    }
    let guest = compile(
        &parse_with_replacements(guest_source(version), &replacements)
            .expect("the repository aggregation guest must parse"),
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
