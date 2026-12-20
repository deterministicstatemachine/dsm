// SPDX-License-Identifier: Apache-2.0

//! Escrow verdicts as Core recognizes them at a verdict cell (SoFi §19.9, Amendment S21), each row with Core's
//! verdict: `sofi::escrow::verdict_occupying` over the row's bytes and the cell key the row queries
//! (`EscrowVerdict::decode`, then `verdict_authority`: Y and the table derive the cell, the outcome is a label of the
//! table, the signers are exactly the table's for it, every SPX256f signature verifies over `statement(K, outcome)`).
//! Built with DSM Core's public API only.
//!
//! ## The vector (`vectors/sofi_verdict.bin`)
//!
//! Each field is its name's length (one byte), its name, its length (four bytes, big-endian), its bytes. `rows` (the
//! row names, comma separated) once, then for each row: `{row}_bytes` (the verdict's bytes), `{row}_cell` (the cell
//! key queried), `{row}_core` (Core's: `accepted: {outcome}` or `refused: {VerdictRefusal:?}`).
//!
//! ### Rows
//!
//! - `v_one`: Y [0x5B; 32], `a-win` decided by 0xE1, `b-win` by 0xE2; the verdict on `a-win` by 0xE1. Accepted.
//! - `v_four`: `a-win` decided by four signers (0xF1..0xF4, ESCROW_MAX_SIGNERS), `b-win` by 0xF5; the verdict on
//!   `a-win` by all four. Accepted.
//! - `v_max`: Core's largest table (ESCROW_MAX_BRANCHES branches, each label ESCROW_MAX_OUTCOME_BYTES long and
//!   decided by ESCROW_MAX_SIGNERS signers); the verdict on the last label by its four. Accepted.
//! - `v_wrong_signer`: `v_one`'s table, the verdict on `a-win` by 0xE2 (`b-win`'s signer): NotTheOutcomesSigners.
//! - `v_four_short`: `v_four`'s table, the verdict on `a-win` by three of its four: NotTheOutcomesSigners.
//! - `v_other_bytes`: `v_one`'s table, the verdict on `a-win` by 0xE1 whose signature is over m(`b-win`): Signature.
//! - `v_not_in_table`: `v_one`'s table, the verdict on `c-win` (no label of the table) by 0xE1: OutcomeNotInTable.
//! - `v_not_this_cell`: `v_one`'s bytes queried at the cell of Y [0x5C; 32] under the same table: NotThisCell.
//!
//! With `DSM_WRITE_RESERVE_VECTORS` set a run writes the vector; without it a run compares with the kept file.

use dsm::ccb::sigalg;
use dsm::crypto::sphincs::{generate_keypair_from_seed, sphincs_sign, SphincsVariant};
use dsm::sofi::escrow::{statement, table_digest, verdict_cell_key, verdict_occupying};
use dsm::sofi::wire::{
    EscrowOutcome, EscrowSigner, EscrowVerdict, OutcomeTable, VerdictSignature, ESCROW_MAX_BRANCHES,
    ESCROW_MAX_OUTCOME_BYTES, ESCROW_MAX_SIGNERS,
};

type D32 = [u8; 32];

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

fn why<E: std::fmt::Debug>(what: &'static str) -> impl Fn(E) -> String {
    move |e| format!("{what}: {e:?}")
}

const Y: D32 = [0x5B; 32];

/// A signer with its secret key, SPX256f from the seed.
fn party(seed: u8) -> Result<(EscrowSigner, Vec<u8>), String> {
    let kp = generate_keypair_from_seed(SphincsVariant::SPX256f, &[seed; 32]).map_err(why("a key pair"))?;
    Ok((EscrowSigner::new(sigalg::SPHINCS_PLUS_SPX256F, &kp.public_key).map_err(why("a signer"))?, kp.secret_key.clone()))
}

/// A signer that never signs here: a 64-byte key from the seed.
fn named(seed: u8) -> Result<EscrowSigner, String> {
    let k: Vec<u8> = (0..64u8).map(|i| seed.wrapping_mul(37).wrapping_add(i)).collect();
    EscrowSigner::new(sigalg::SPHINCS_PLUS_SPX256F, &k).map_err(why("a signer"))
}

fn sorted(mut s: Vec<EscrowSigner>) -> Vec<EscrowSigner> {
    s.sort_by_key(|x| x.canonical());
    s
}

/// The signature of `who` over m(`over`) at the cell `k`.
fn sign(who: &(EscrowSigner, Vec<u8>), k: &D32, over: &[u8]) -> Result<VerdictSignature, String> {
    let sig = sphincs_sign(&who.1, &statement(k, over)).map_err(why("a signature"))?;
    VerdictSignature::new(who.0.clone(), &sig).map_err(why("a verdict signature"))
}

/// A verdict's bytes, its signatures ordered by signer as Core's encoding requires.
fn verdict(table: &OutcomeTable, outcome: &[u8], mut sigs: Vec<VerdictSignature>) -> Result<Vec<u8>, String> {
    sigs.sort_by_key(|s| s.signer().canonical());
    Ok(EscrowVerdict::new(Y, table.clone(), outcome, sigs).map_err(why("the verdict"))?.encode())
}

fn core(bytes: &[u8], k: &D32) -> String {
    match verdict_occupying(bytes, k) {
        Ok(v) => format!("accepted: {}", String::from_utf8_lossy(v.outcome())),
        Err(e) => format!("refused: {e:?}"),
    }
}

#[test]
fn sofi_verdicts_with_cores_verdicts() -> Result<(), String> {
    let mut rows: Vec<(&str, Vec<u8>, D32, &str)> = Vec::new();

    // v_one and the refusals over its table.
    let (e1, e2) = (party(0xE1)?, party(0xE2)?);
    let one = OutcomeTable::new(vec![
        EscrowOutcome::new(b"a-win", vec![e1.0.clone()]).map_err(why("an outcome"))?,
        EscrowOutcome::new(b"b-win", vec![e2.0.clone()]).map_err(why("an outcome"))?,
    ])
    .map_err(why("a table"))?;
    let k1 = verdict_cell_key(&Y, &table_digest(&one));
    let v_one = verdict(&one, b"a-win", vec![sign(&e1, &k1, b"a-win")?])?;
    rows.push(("v_one", v_one.clone(), k1, "accepted: a-win"));
    rows.push(("v_wrong_signer", verdict(&one, b"a-win", vec![sign(&e2, &k1, b"a-win")?])?, k1, "refused: NotTheOutcomesSigners"));
    rows.push(("v_other_bytes", verdict(&one, b"a-win", vec![sign(&e1, &k1, b"b-win")?])?, k1, "refused: Signature"));
    rows.push(("v_not_in_table", verdict(&one, b"c-win", vec![sign(&e1, &k1, b"c-win")?])?, k1, "refused: OutcomeNotInTable"));
    rows.push(("v_not_this_cell", v_one, verdict_cell_key(&[0x5C; 32], &table_digest(&one)), "refused: NotThisCell"));

    // Four signers: v_four and v_four_short.
    let four: Vec<(EscrowSigner, Vec<u8>)> = (0xF1..=0xF4).map(party).collect::<Result<_, _>>()?;
    assert_eq!(four.len(), ESCROW_MAX_SIGNERS);
    let t4 = OutcomeTable::new(vec![
        EscrowOutcome::new(b"a-win", sorted(four.iter().map(|p| p.0.clone()).collect())).map_err(why("an outcome"))?,
        EscrowOutcome::new(b"b-win", vec![party(0xF5)?.0]).map_err(why("an outcome"))?,
    ])
    .map_err(why("a table"))?;
    let k4 = verdict_cell_key(&Y, &table_digest(&t4));
    let all: Vec<VerdictSignature> = four.iter().map(|p| sign(p, &k4, b"a-win")).collect::<Result<_, _>>()?;
    rows.push(("v_four", verdict(&t4, b"a-win", all.clone())?, k4, "accepted: a-win"));
    rows.push(("v_four_short", verdict(&t4, b"a-win", all[..3].to_vec())?, k4, "refused: NotTheOutcomesSigners"));

    // Core's largest table.
    let last = ESCROW_MAX_BRANCHES as u8 - 1;
    let deciders: Vec<(EscrowSigner, Vec<u8>)> = (0xC1..0xC1 + ESCROW_MAX_SIGNERS as u8).map(party).collect::<Result<_, _>>()?;
    let mut entries = Vec::new();
    for b in 0..ESCROW_MAX_BRANCHES as u8 {
        let label = vec![b'a' + b; ESCROW_MAX_OUTCOME_BYTES];
        let signers = if b == last {
            sorted(deciders.iter().map(|p| p.0.clone()).collect())
        } else {
            sorted((0..ESCROW_MAX_SIGNERS as u8).map(|s| named(b * 8 + s + 1)).collect::<Result<_, _>>()?)
        };
        entries.push(EscrowOutcome::new(&label, signers).map_err(why("an outcome"))?);
    }
    let tmax = OutcomeTable::new(entries).map_err(why("a table"))?;
    let kmax = verdict_cell_key(&Y, &table_digest(&tmax));
    let lmax = vec![b'a' + last; ESCROW_MAX_OUTCOME_BYTES];
    let sigs: Vec<VerdictSignature> = deciders.iter().map(|p| sign(p, &kmax, &lmax)).collect::<Result<_, _>>()?;
    rows.push(("v_max", verdict(&tmax, &lmax, sigs)?, kmax, "accepted: pppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppppp"));

    let mut out = Vec::new();
    put(&mut out, "rows", rows.iter().map(|r| r.0).collect::<Vec<_>>().join(",").as_bytes());
    for (name, bytes, k, want) in &rows {
        let got = core(bytes, k);
        eprintln!("SV {name}: {got}; {} bytes", bytes.len());
        if !got.starts_with(want) {
            return Err(format!("{name}: Core's verdict {got}, the row names {want}"));
        }
        put(&mut out, &format!("{name}_bytes"), bytes);
        put(&mut out, &format!("{name}_cell"), k);
        put(&mut out, &format!("{name}_core"), got.as_bytes());
    }
    kept_vector("sofi_verdict.bin", &out)
}
