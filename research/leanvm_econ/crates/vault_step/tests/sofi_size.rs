//! Research build: the instruction counts of the SoFi conditional-position guest pieces, measured before any of them
//! goes into the economic node program (V2, 411,316 instructions of 2^19 at 246c8ddad).
//!
//! Each piece is compiled on its own, in the program its source module builds (the release segment program's source,
//! which holds the successor program's streams, the SPX256f check and `as_take`/`as_at`, all already in V2), twice:
//! with a `main` that runs the release segment alone, and with one that runs the release segment and the piece. The
//! difference is what the piece adds to a program that already holds the shared functions; the piece's own functions'
//! sizes (`fn_ranges`, by the names its file defines) are printed beside it.
//!
//! `cargo test --release -p vault_step --test sofi_size -- --nocapture`

use isa::CompiledProgram;
use std::collections::BTreeSet;

fn compiled(source: &str, map: &std::collections::BTreeMap<String, String>) -> CompiledProgram {
    let ast = zkdsl_compiler::parse_with_replacements(source, map).expect("the program parses");
    zkdsl_compiler::compile(&ast.without_unreachable())
}

fn defined(file: &str) -> BTreeSet<String> {
    file.lines()
        .filter_map(|l| l.strip_prefix("def "))
        .filter_map(|l| l.split('(').next())
        .map(str::to_string)
        .collect()
}

fn own(c: &CompiledProgram, names: &BTreeSet<String>) -> (usize, Vec<(String, u32)>) {
    let mut sizes: Vec<(String, u32)> = c
        .fn_ranges
        .iter()
        .filter(|(n, _, _)| names.contains(n.split("__").next().unwrap_or(n)))
        .map(|(n, _, len)| (n.clone(), *len))
        .collect();
    sizes.sort_by(|a, b| b.1.cmp(&a.1));
    (sizes.iter().map(|(_, l)| *l as usize).sum(), sizes)
}

const BASE: &str = r#"
def main():
    w = HeapBuf(8)
    rr_statement(w)
    return
"#;

/// One piece: its name, its file, and its source with a `main` (the release segment then `call`).
fn measure(name: &str, file: &str, call: &str, source_with: fn(&str) -> (String, std::collections::BTreeMap<String, String>)) -> usize {
    let (base_src, base_map) = source_with(BASE);
    let base = compiled(&base_src, &base_map);
    let main = format!("\ndef main():\n    w = HeapBuf(8)\n    rr_statement(w)\n    o = HeapBuf(8)\n    {call}\n    return\n");
    let (src, map) = source_with(&main);
    let full = compiled(&src, &map);
    let (sum, sizes) = own(&full, &defined(file));
    let added = full.code_len() - base.code_len();
    eprintln!("== {name}: adds {added} instructions to a program holding the shared functions; its own functions {sum}");
    for (n, l) in sizes.iter().take(40) {
        eprintln!("   {l:>7} {n}");
    }
    eprintln!("   (base program {} instructions, with the piece {})", base.code_len(), full.code_len());
    added
}

#[test]
fn sofi_piece_sizes() {
    let claim = measure(
        "F_claim (guests/sofi_claim.py)",
        vault_step::sofi_claim_program::SOURCE,
        "sc_statement(o)",
        vault_step::sofi_claim_program::source_with,
    );
    let exercise = measure(
        "exercise reader (guests/sofi_exercise.py)",
        vault_step::sofi_exercise_program::SOURCE,
        "ex_statement(o)",
        vault_step::sofi_exercise_program::source_with,
    );
    eprintln!("SoFi pieces measured: F_claim {claim}, exercise reader {exercise}");
}
