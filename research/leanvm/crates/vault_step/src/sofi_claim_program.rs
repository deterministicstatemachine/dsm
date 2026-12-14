//! The SoFi claim segment program (`guests/sofi_claim.py`, research build): F_claim, the `0x007A` claim at a
//! conditional position's root cell, `AuthorizedSofiResolutionClaim{F, P}` (SoFi Amendment S40), read in segments,
//! F's signature verified in the proof that holds its bytes.
//!
//! Core reads the claim with `AuthorizedSofiResolutionClaim::decode` and `sofi::signature::authorize`
//! (`recognize_precommit`, `fulfillment_naming`, `verify_fulfillment`), derives `C_q = derive::resolution_claim(P, F)`,
//! and `sofi::lineage::derive_resolved` requires `F.position == P.position + 1`. This module holds the program's
//! source, its placeholders and the digest of its start state; the reference reader and the planner are not written
//! yet (the size of the SoFi pieces is measured first: `tests/sofi_size.rs`).

use crate::econ::{TAG_CELL_ENTRY, TAG_DEVID};
use crate::program::{cells, gp, literal};
use crate::reference::{D32, h};
use crate::successor_seg_program::stream_cells;
use crate::successor_stream::Hash;
use isa::Program;
use primitives::field::F128;
use std::collections::BTreeMap;

pub const SOURCE: &str = include_str!("../../../guests/sofi_claim.py");

/// `DSM/sofi/fulfillment-id/v1`: `FulfillmentId(F) = H(tag || 0 || CCB(F))`.
pub const TAG_FULFILLMENT_ID: &[u8] = b"DSM/sofi/fulfillment-id/v1";
/// `DSM/sofi/fulfillment-sign/v1`: `m_F = H(tag || 0 || CCB(F))`.
pub const TAG_FULFILLMENT_SIGN: &[u8] = b"DSM/sofi/fulfillment-sign/v1";
/// `DSM/sofi/trader-precommit-id/v1`: `PrecommitId(P) = H(tag || 0 || CCB(P))`.
pub const TAG_PRECOMMIT_ID: &[u8] = b"DSM/sofi/trader-precommit-id/v1";
/// The tag of a state's digest.
pub const TAG_STATE: &[u8] = b"DSM/economic-proof/sofi-claim-stream/state/v1";
/// The fact's key: `H(tag || 0)`.
pub const TAG_FACT: &[u8] = b"DSM/economic-proof/sofi-claim/v1";
/// The claim's first byte in M (the cell-entry tag and its zero byte first).
pub const M_OFF: u64 = TAG_CELL_ENTRY.len() as u64 + 1;
/// The state's cells (`guests/sofi_claim.py`, SC_STW).
pub const STATE_CELLS: usize = 66;

const CONSTANTS: &str =
    "# ======================================================================== sofi claim: constants";
const FUNCTIONS: &str =
    "# ======================================================================== sofi claim: functions";

fn cell_list(c: &[F128]) -> String {
    format!("[{}]", c.iter().map(|c| literal(*c)).collect::<Vec<_>>().join(", "))
}

fn cell_bytes(c: &F128) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[..8].copy_from_slice(&c.c0.to_le_bytes());
    b[8..].copy_from_slice(&c.c1.to_le_bytes());
    b
}

/// The five streams of the start state, in the state's order: the claim's cell-entry id (taking bytes from the
/// claim's first), F's identity, m_F, P's identity (each after its tag, not yet taking), a plain BLAKE3 (the lists').
fn start_streams() -> [Hash; 5] {
    [
        Hash::tagged(TAG_CELL_ENTRY),
        Hash::tagged(TAG_FULFILLMENT_ID),
        Hash::tagged(TAG_FULFILLMENT_SIGN),
        Hash::tagged(TAG_PRECOMMIT_ID),
        Hash::default(),
    ]
}

/// The digest of the start state, as `sc_digest` hashes it: the state's cells (the claim's position and its id's
/// `from` at M's byte `M_OFF`, the arm the head, the run and every other `from` g^0, the stream pointers and every
/// value zero), then the five streams' cells.
pub fn start_digest() -> D32 {
    let z = F128::new(0, 0);
    let one = gp(0);
    let mut c = vec![z; STATE_CELLS];
    c[0] = gp(M_OFF);
    c[1] = gp(0);
    c[2] = one;
    c[3] = gp(M_OFF);
    for from in [5, 7, 9, 11] {
        c[from] = one;
    }
    let mut hasher = blake3::Hasher::new();
    hasher.update(&h(TAG_STATE, &[]));
    for x in c.iter() {
        hasher.update(&cell_bytes(x));
    }
    for s in start_streams().iter() {
        for x in stream_cells(s).iter() {
            hasher.update(&cell_bytes(x));
        }
    }
    *hasher.finalize().as_bytes()
}

/// The program's constants and functions for another program to take in.
pub fn parts() -> (String, String) {
    let (_, own) = SOURCE.split_once(CONSTANTS).expect("this program's constants");
    let (consts, defs) = own.split_once(FUNCTIONS).expect("this program's functions");
    (format!("{CONSTANTS}{consts}"), format!("{FUNCTIONS}{defs}"))
}

/// The program's own placeholders.
pub fn placeholders() -> BTreeMap<String, String> {
    let pair = |name: &str, v: &D32| {
        let [a, b] = cells(v);
        [(format!("{name}0_PLACEHOLDER"), literal(a)), (format!("{name}1_PLACEHOLDER"), literal(b))]
    };
    let mut out: BTreeMap<String, String> = BTreeMap::new();
    for (name, tag) in [
        ("SC_ID0", TAG_CELL_ENTRY),
        ("SC_FID0", TAG_FULFILLMENT_ID),
        ("SC_MF0", TAG_FULFILLMENT_SIGN),
        ("SC_PID0", TAG_PRECOMMIT_ID),
        ("SC_DEV0", TAG_DEVID),
    ] {
        out.insert(format!("{name}_PLACEHOLDER"), cell_list(&stream_cells(&Hash::tagged(tag))));
    }
    out.extend(pair("SC_STATE", &h(TAG_STATE, &[])));
    out.extend(pair("SC_START", &start_digest()));
    out.extend(pair("SC_KFACT", &h(TAG_FACT, &[])));
    out
}

/// The source of a program of this file's functions with `main`, and the placeholders it is parsed with: the release
/// segment program's source (the successor program's streams, the SPX256f check, `as_take`, `as_at`) with this file's
/// constants and functions after its own.
pub fn source_with(main: &str) -> (String, BTreeMap<String, String>) {
    let (base, mut map) = crate::release_seg_program::source_with(main);
    let (consts, defs) = parts();
    let main_at = base.find("\ndef main():").expect("the main");
    let fn_at = base.find("# ======================================================================== spx256f: functions").expect("the functions");
    let source = format!("{}\n{consts}\n{}\n{defs}\n{}", &base[..fn_at], &base[fn_at..main_at], &base[main_at..]);
    map.extend(placeholders());
    (source, map)
}

pub fn program_with(main: &str) -> Program {
    let (source, map) = source_with(main);
    let ast = zkdsl_compiler::parse_with_replacements(&source, &map).expect("the SoFi claim program parses");
    Program::from(zkdsl_compiler::compile(&ast))
}
