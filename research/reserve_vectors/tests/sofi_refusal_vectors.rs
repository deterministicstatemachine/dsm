// SPDX-License-Identifier: Apache-2.0

//! What Core's recognizer makes of values at each cell kind the SoFi ladder reads, for the refusal reader
//! (`vault_step::sofi_refusal_program`): every value it states refused must be one Core refuses. Built with DSM Core's
//! public API only, each recognizer called as the cell's reading calls it, from the bytes alone:
//! - 0 fulfillment cell: `sofi::registration::names_fulfillment_key(bytes, DevID, q)`;
//! - 1 root cell: `economic::register::root_claim_naming(bytes, K_root)`;
//! - 2 attempt cell: `sofi::exercise::exercise_names_key(bytes, vault, parent root, attempt)`;
//! - 3 computed start cell: `sofi::computed::start_occupant(bytes, K_start)`;
//! - 4 computed match cell: `sofi::computed::match_occupant(bytes, K_match, the production outcome registry)`;
//! - 5 verdict cell: `sofi::escrow::verdict_occupying(bytes, K_verdict)`.
//! The keys, device and position are all zeros: every value probed here is refused before any of them is read, at
//! the value's class (its first two bytes), which is what the refusal reader states.
//!
//! ## The vector (`vectors/sofi_refusal.bin`)
//!
//! Fields as the other vectors (name length, name, u32be length, bytes). For each kind k:
//! - `k{k}_heads`: 8,192 bytes, bit `h` (byte `h / 8`, bit `h % 8` from the least) set when Core takes the value
//!   `u16be(h) || TAIL`, TAIL = `DSM/cell-vector/refused-value` (the cell vectors' refused copy's value);
//! - `k{k}_short`: 33 bytes, bit 0 for the empty value, bit `1 + b` for the one byte `b`, set when Core takes it;
//! - `k{k}_tail`: Core's verdict on TAIL itself, `taken` or `refused: {why}`.
//! No probe here is taken: Core refuses every one (asserted), the heads a kind's values begin with included (their
//! tails are no object), which the refusal reader still never states refused (a liveness limit, not a refusal).
//!
//! With `DSM_WRITE_RESERVE_VECTORS` set a run writes the vector; without it a run compares with the kept file.

use dsm::economic::register::root_claim_naming;
use dsm::sofi::computed::{match_occupant, start_occupant};
use dsm::sofi::escrow::verdict_occupying;
use dsm::sofi::exercise::exercise_names_key;
use dsm::sofi::registration::names_fulfillment_key;

const TAIL: &[u8] = b"DSM/cell-vector/refused-value";
const Z: [u8; 32] = [0; 32];

fn put(out: &mut Vec<u8>, name: &str, bytes: &[u8]) {
    out.push(u8::try_from(name.len()).expect("a short name"));
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(&u32::try_from(bytes.len()).expect("a field under 4 GiB").to_be_bytes());
    out.extend_from_slice(bytes);
}

fn kept_vector(name: &str, bytes: &[u8]) -> Result<(), String> {
    let path = format!("{}/vectors/{name}", env!("CARGO_MANIFEST_DIR"));
    let found = match std::fs::read(&path) {
        Ok(kept) if kept == bytes => return Ok(()),
        Ok(kept) => format!("holds {} other bytes", kept.len()),
        Err(e) => format!("cannot be read ({e})"),
    };
    if std::env::var_os("DSM_WRITE_RESERVE_VECTORS").is_some() {
        return std::fs::write(&path, bytes).map_err(|e| format!("{path}: {e}"));
    }
    Err(format!("{path} {found}: run with DSM_WRITE_RESERVE_VECTORS=1 to keep this run's {} bytes", bytes.len()))
}

/// Core's recognizer of cell kind `kind` over `bytes`: `Ok` when it takes them, else why not.
fn core(kind: u8, bytes: &[u8]) -> Result<(), String> {
    match kind {
        0 => names_fulfillment_key(bytes, &Z, 0).map(|_| ()).ok_or_else(|| "names no fulfillment key".to_string()),
        1 => root_claim_naming(bytes, &Z).map(|_| ()).ok_or_else(|| "names no root cell".to_string()),
        2 => exercise_names_key(bytes, &Z, &Z, 0).map(|_| ()).ok_or_else(|| "names no attempt key".to_string()),
        3 => start_occupant(bytes, &Z).map(|_| ()).map_err(|e| format!("{e:?}")),
        4 => match_occupant(bytes, &Z, dsm_sdk::sdk::outcome_programs::registry()).map(|_| ()).map_err(|e| format!("{e:?}")),
        5 => verdict_occupying(bytes, &Z).map(|_| ()).map_err(|e| format!("{e:?}")),
        _ => Err("no kind".to_string()),
    }
}

#[test]
fn sofi_refusals_with_cores_recognizers() -> Result<(), String> {
    let mut out = Vec::new();
    for kind in 0u8..6 {
        let mut heads = vec![0u8; 8192];
        for h in 0..=u16::MAX {
            let mut v = h.to_be_bytes().to_vec();
            v.extend_from_slice(TAIL);
            if core(kind, &v).is_ok() {
                heads[usize::from(h / 8)] |= 1 << (h % 8);
            }
        }
        let mut short = vec![0u8; 33];
        let mut probe = |i: usize, v: &[u8]| {
            if core(kind, v).is_ok() {
                short[i / 8] |= 1 << (i % 8);
            }
        };
        probe(0, &[]);
        for b in 0..=u8::MAX {
            probe(1 + usize::from(b), &[b]);
        }
        if heads.iter().chain(&short).any(|b| *b != 0) {
            return Err(format!("kind {kind}: Core takes a probe"));
        }
        let tail = match core(kind, TAIL) {
            Ok(()) => "taken".to_string(),
            Err(why) => format!("refused: {why}"),
        };
        put(&mut out, &format!("k{kind}_heads"), &heads);
        put(&mut out, &format!("k{kind}_short"), &short);
        put(&mut out, &format!("k{kind}_tail"), tail.as_bytes());
    }
    kept_vector("sofi_refusal.bin", &out)
}
