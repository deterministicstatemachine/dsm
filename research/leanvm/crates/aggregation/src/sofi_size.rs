//! Research build: what the SoFi conditional-position pieces add to the economic node program (V2) when they sit
//! beside the rest of it, measured before any of them is wired into the node.
//!
//! The second program's source is taken as it is, each piece's constants and functions are added (the constants
//! after the last of the others, the functions before `main`), and the piece's segment is made reachable in
//! the economic slot's segment arm, beside the authority segment, under a hint of its own. The program is compiled as
//! the node compiles V2 (`without_unreachable`, the same placeholders) and its instruction count compared with V2's.
//! Nothing here changes V2: the node never builds this source.
//!
//! `cargo test --release -p aggregation --lib sofi_size -- --nocapture`

use super::guest::guest_source;
use super::placeholders::placeholder_map;
use claims::GuestVersion;
use std::collections::BTreeMap;

/// One piece: its name, its constants and functions, its placeholders, and the function its segment runs (returning
/// first, last, the start digest's two cells, the end digest's or the fact's two cells).
pub(crate) struct Piece {
    pub name: &'static str,
    pub consts: String,
    pub defs: String,
    pub map: BTreeMap<String, String>,
    pub segment: &'static str,
}

const CONSTS_AT: &str = "DA_REGION = DA_SUM + DA_CELLS + 1            # cells of one blob's tree and running sum\n";
const ARM: &str = "                                    else:
                                        as_f, as_l, as_i0, as_i1, as_o0, as_o1 = as_segment()
                                        ag_o[0] = as_f
                                        ag_o[1] = as_l
                                        ag_o[2] = as_i0
                                        ag_o[3] = as_i1
                                        ag_o[4] = as_o0
                                        ag_o[5] = as_o1
";

/// The second program's source with `pieces` added and reachable.
fn with_pieces(pieces: &[Piece]) -> (String, BTreeMap<String, String>) {
    let mut source = guest_source(GuestVersion::V2).to_string();
    let mut map = BTreeMap::new();
    let mut consts = String::new();
    let mut defs = String::new();
    let mut arm = ARM.replacen("                                    else:\n", "", 1);
    for (k, p) in pieces.iter().enumerate() {
        consts += &format!("{}\n", p.consts);
        defs += &format!("{}\n", p.defs);
        map.extend(p.map.clone());
        let indent = |text: &str| -> String { text.lines().map(|l| format!("    {l}\n")).collect() };
        let call = format!(
            "                                        sz_{k} = hint_witness(\"sofi_piece_{k}\")\n                                        if sz_{k} == 1:\n                                            sp_f, sp_l, sp_i0, sp_i1, sp_o0, sp_o1 = {}()\n                                            ag_o[0] = sp_f\n                                            ag_o[1] = sp_l\n                                            ag_o[2] = sp_i0\n                                            ag_o[3] = sp_i1\n                                            ag_o[4] = sp_o0\n                                            ag_o[5] = sp_o1\n                                        else:\n",
            p.segment
        );
        arm = format!("{call}{}", indent(&arm));
    }
    for (at, with) in [
        (CONSTS_AT.to_string(), format!("{CONSTS_AT}{consts}\n")),
        ("\ndef main():".to_string(), format!("\n{defs}\n\ndef main():")),
        (ARM.to_string(), format!("                                    else:\n{arm}")),
    ] {
        assert_eq!(source.matches(&at).count(), 1, "the patch point {at:?}");
        source = source.replacen(&at, &with, 1);
    }
    (source, map)
}

/// The instruction count of the second program's source with `pieces`, compiled as the node compiles V2 at the
/// recursion placeholders of a 2^`kbc` bytecode, and the compiled program.
fn code_len(pieces: &[Piece], kbc: usize) -> (usize, isa::CompiledProgram) {
    let (source, extra) = with_pieces(pieces);
    let mut map = placeholder_map(GuestVersion::V2, kbc);
    map.extend(extra);
    let ast = zkdsl_compiler::parse_with_replacements(&source, &map).expect("the measured source parses");
    let c = zkdsl_compiler::compile(&ast.without_unreachable());
    (c.code_len(), c)
}

/// The pieces written so far, in the order they build on each other (a later piece may call an earlier one's
/// functions).
pub(crate) fn pieces() -> Vec<Piece> {
    let (c, d) = vault_step::sofi_claim_program::parts();
    let (fc, fd) = vault_step::sofi_fold_program::parts();
    vec![
        Piece {
            name: "F_claim (guests/sofi_claim.py)",
            consts: c,
            defs: d,
            map: vault_step::sofi_claim_program::placeholders(),
            segment: "sc_segment",
        },
        Piece {
            name: "realize-root fold (guests/sofi_fold.py)",
            consts: fc,
            defs: fd,
            map: vault_step::sofi_fold_program::placeholders(),
            segment: "sf_segment",
        },
    ]
}

#[test]
fn sofi_pieces_beside_v2() {
    let kbc = 20;
    if let Ok(path) = std::env::var("SOFI_DUMP") {
        std::fs::write(path, guest_source(GuestVersion::V2)).expect("the dump");
    }
    let (base, _) = code_len(&[], kbc);
    eprintln!("V2 as built (placeholders of a 2^{kbc} bytecode): {base} instructions, {} under 2^19 (the node test compiles it at the same placeholders)", (1i64 << 19) - base as i64);
    let all = pieces();
    let mut before = base;
    for k in 1..=all.len() {
        let (n, c) = code_len(&all[..k], kbc);
        eprintln!("== + {}: V2 with the pieces so far {n}, this piece adds {}, all so far {}, {} under 2^19", all[k - 1].name, n - before, n - base, (1i64 << 19) - n as i64);
        let prefix = if k == 1 { "sc_" } else { "sf_" };
        let mut sizes: Vec<(String, u32)> = c.fn_ranges.iter().filter(|(f, _, _)| f.starts_with(prefix)).map(|(f, _, l)| (f.clone(), *l)).collect();
        sizes.sort_by(|a, b| b.1.cmp(&a.1));
        for (f, l) in sizes.iter().take(25) {
            eprintln!("   {l:>7} {f}");
        }
        before = n;
    }
}
