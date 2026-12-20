// SPDX-License-Identifier: Apache-2.0

//! An escrow vault's signed terms as SoFi validation reads them by content address, each row with Core's verdict:
//! `sofi::validation::VaultTerms::resolve` over evidence holding the row's bytes under the address the row's vault
//! state names (all three slots one address; `Evidence::terms_bytes`: bytes not held are `Missing::Policy`, bytes not
//! re-deriving the address `NonVerifyingObject`, both Incomplete; authenticated bytes that `EscrowKind::decode` refuses
//! are `EscrowTermsDoNotDecode`), then, for a release, `escrow()`, `escrow::verdict_cell_of` and
//! `EscrowKind::recipient` of the row's outcome, and for a market operation `market()` (`TermsAreNotAMarket`). Built
//! with DSM Core's public API only.
//!
//! ## The vector (`vectors/sofi_terms.bin`)
//!
//! Each field is its name's length (one byte), its name, its length (four bytes, big-endian), its bytes. `rows` (the
//! row names, comma separated) once, then for each row: `{row}_slot0`, `{row}_slot1`, `{row}_slot2` (the vault
//! state's slots), `{row}_obj` (the bytes the evidence holds under the slots' address; absent when none),
//! `{row}_query` (the outcome a release names), `{row}_op` (`release` or `market`), `{row}_verdict` (Core's:
//! `escrow: {token[..4]} {K_verdict[..4]} {recipient genesis[..4] or none}`, `invalid: {Invalid}` or
//! `refused: {Missing}`).
//!
//! ### Rows
//!
//! - `t_one`: one branch `yes`, one signer; release of `yes`. `t_absent`: the same terms, release of `no` (no branch:
//!   Core's release is `OutcomeHasNoBranch`). `t_market_op`: the same terms, a market operation (`TermsAreNotAMarket`).
//! - `t_max`: 16 branches, each with 4 signers, labels of 1 to 64 bytes (a prefix before its extension); release of
//!   the 64-byte label. `t_prefix`: labels `a` and `a\0`; release of `a\0`.
//! - `f_*`: bytes `EscrowKind::decode` refuses (`EscrowTermsDoNotDecode`): `f_empty`, `f_one`, `f_class`, `f_short`,
//!   `f_schema`, `f_head` (50 bytes), `f_count0`, `f_count17`, `f_count_high`, `f_len_trunc`, `f_label0`,
//!   `f_label65`, `f_label_trunc`, `f_label_equal`, `f_label_desc`, `f_signers_trunc`, `f_signers0`, `f_signers5`,
//!   `f_alg`, `f_keylen`, `f_signer_trunc`, `f_signer_equal`, `f_signer_desc`, `f_recipient_trunc`, `f_trailing`,
//!   `f_long` (valid terms followed by zeros to 1 MiB).
//! - `r_nonverifying` (the slots name `t_one`'s address, the evidence holds `t_max`'s bytes), `r_missing` (nothing
//!   held): refused.
//!
//! With `DSM_WRITE_RESERVE_VECTORS` set a run writes the vector; without it a run compares with the kept file.

use std::collections::BTreeMap;

use dsm::ccb::sigalg;
use dsm::sofi::escrow::{terms_address_of, verdict_cell_of};
use dsm::sofi::validation::{Evidence, Refusal, VaultTerms};
use dsm::sofi::wire::{
    EscrowBranch, EscrowKind, EscrowOutcome, EscrowSigner, EscrowTerms, VaultStateLeaf, VAULT_STATUS_ACTIVE,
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

const ONE_MIB: usize = 1 << 20;
const TOKEN: D32 = [0x3C; 32];
const Y: D32 = [0x59; 32];

/// One branch as raw parts: label, signer keys (64 bytes each, in the order written), recipient genesis and device.
#[derive(Clone)]
struct Raw {
    label: Vec<u8>,
    keys: Vec<Vec<u8>>,
    genesis: D32,
    device: D32,
}

/// The bytes of signed terms as Core's encoder lays them out, whatever the parts.
fn encode(branches: &[Raw]) -> Vec<u8> {
    let mut o = vec![0x00, 0x63, 0x00, 0x01];
    o.extend_from_slice(&TOKEN);
    o.extend_from_slice(&Y);
    o.extend_from_slice(&(branches.len() as u32).to_be_bytes());
    for b in branches {
        o.extend_from_slice(&(b.label.len() as u32).to_be_bytes());
        o.extend_from_slice(&b.label);
        o.extend_from_slice(&(b.keys.len() as u32).to_be_bytes());
        for k in &b.keys {
            o.extend_from_slice(&sigalg::SPHINCS_PLUS_SPX256F.to_be_bytes());
            o.extend_from_slice(&(k.len() as u32).to_be_bytes());
            o.extend_from_slice(k);
        }
        o.extend_from_slice(&b.genesis);
        o.extend_from_slice(&b.device);
    }
    o
}

/// The same terms through Core's constructor and encoder (a check that [`encode`] is Core's layout).
fn core_encode(branches: &[Raw]) -> Result<Vec<u8>, String> {
    let mut out = vec![];
    for b in branches {
        let signers = b
            .keys
            .iter()
            .map(|k| EscrowSigner::new(sigalg::SPHINCS_PLUS_SPX256F, k).map_err(|e| format!("{e:?}")))
            .collect::<Result<Vec<_>, _>>()?;
        let outcome = EscrowOutcome::new(&b.label, signers).map_err(|e| format!("{e:?}"))?;
        out.push(EscrowBranch::new(outcome, b.genesis, b.device));
    }
    Ok(EscrowTerms::new(TOKEN, Y, out).map_err(|e| format!("{e:?}"))?.encode())
}

fn key(seed: u8) -> Vec<u8> {
    (0..64u8).map(|i| seed.wrapping_mul(31).wrapping_add(i)).collect()
}

fn branch(label: &[u8], seeds: &[u8], who: u8) -> Raw {
    let mut keys: Vec<Vec<u8>> = seeds.iter().map(|s| key(*s)).collect();
    keys.sort();
    Raw { label: label.to_vec(), keys, genesis: [who; 32], device: [who ^ 0xFF; 32] }
}

fn hex4(d: &[u8]) -> String {
    d[..4].iter().map(|b| format!("{b:02x}")).collect()
}

/// Core's verdict over a vault whose three slots name `addr` and whose evidence holds `held` under it.
fn verdict(addr: D32, held: Option<&[u8]>, query: &[u8], release: bool) -> String {
    let state = VaultStateLeaf {
        owner_genesis: [0x0A; 32],
        owner_device_id: [0x0B; 32],
        create_position: 7,
        market_policy: addr,
        fee_policy: addr,
        release_policy: addr,
        storage_set_id: [0x5E; 32],
        generation: 0,
        reserve_a: 10_000,
        reserve_b: 0,
        status: VAULT_STATUS_ACTIVE,
    };
    let mut objects = BTreeMap::new();
    if let Some(b) = held {
        objects.insert(addr, b.to_vec());
    }
    let evidence = Evidence::acquired(objects, BTreeMap::new(), BTreeMap::new(), BTreeMap::new(), BTreeMap::new());
    let resolved = VaultTerms::resolve(&evidence, &state);
    let refusal = |r: Refusal| match r {
        Refusal::Invalid(dsm::sofi::validation::Invalid::EscrowTermsDoNotDecode(_)) => "invalid: EscrowTermsDoNotDecode".to_string(),
        Refusal::Invalid(other) => format!("invalid: {other:?}"),
        Refusal::Incomplete(m) => format!("refused: {m:?}"),
    };
    if !release {
        return match resolved.and_then(VaultTerms::market) {
            Ok(_) => "market".to_string(),
            Err(r) => refusal(r),
        };
    }
    match resolved.and_then(VaultTerms::escrow) {
        Ok(EscrowKind::Signed(terms)) => {
            let k = verdict_cell_of(&terms);
            let who = EscrowKind::Signed(terms.clone()).recipient(query).map_or("none".to_string(), |(g, _)| hex4(g));
            format!("escrow: {} {} {who}", hex4(terms.token()), hex4(&k))
        }
        Ok(EscrowKind::Computed(_)) => "computed".to_string(),
        Err(r) => refusal(r),
    }
}

#[test]
fn sofi_signed_terms_with_cores_verdicts() -> Result<(), String> {
    let one = vec![branch(b"yes", &[7], 0xA1)];
    let one_bytes = encode(&one);
    if core_encode(&one)? != one_bytes {
        return Err("the encoder is not Core's layout".into());
    }
    // 16 branches, 4 signers each, labels 1 to 64 bytes, strictly ascending, a prefix before its extension.
    let mut max: Vec<Raw> = vec![];
    for i in 0..16u8 {
        let mut label = vec![b'L', b'a' + i];
        label.resize(if i == 15 { 64 } else { 2 + 4 * usize::from(i) }, b'x');
        if i == 0 {
            label.truncate(1);
        }
        max.push(branch(&label, &[4 * i + 1, 4 * i + 2, 4 * i + 3, 4 * i + 4], 0xB0 + i));
    }
    max.sort_by(|a, b| a.label.cmp(&b.label));
    let max_bytes = encode(&max);
    if core_encode(&max)? != max_bytes {
        return Err("the 16-branch encoding is not Core's".into());
    }
    let long_label = max.iter().find(|b| b.label.len() == 64).expect("a 64-byte label").label.clone();
    let prefix = vec![branch(b"a", &[1], 0xC1), branch(b"a\0", &[2, 3], 0xC2)];
    let prefix_bytes = encode(&prefix);
    if core_encode(&prefix)? != prefix_bytes {
        return Err("the prefix encoding is not Core's".into());
    }

    let with = |f: &dyn Fn(&mut Vec<Raw>)| {
        let mut b = vec![branch(b"no", &[1, 2], 0xD1), branch(b"yes", &[3], 0xD2)];
        f(&mut b);
        encode(&b)
    };
    let two = with(&|_| {});
    // Offsets in `two`: the head 72; branch 0 at 72: label length, "no", count, two signers (140), recipient (64).
    let b1 = 72 + 4 + 2 + 4 + 140 + 64;
    let patched = |at: usize, bytes: &[u8]| {
        let mut o = two.clone();
        o[at..at + bytes.len()].copy_from_slice(bytes);
        o
    };
    let mut rows: Vec<(&str, Option<Vec<u8>>, Option<D32>, Vec<u8>, bool, &str)> = vec![];
    rows.push(("t_one", Some(one_bytes.clone()), None, b"yes".to_vec(), true, "escrow: "));
    rows.push(("t_absent", Some(one_bytes.clone()), None, b"no".to_vec(), true, "escrow: "));
    rows.push(("t_market_op", Some(one_bytes.clone()), None, b"yes".to_vec(), false, "invalid: TermsAreNotAMarket"));
    rows.push(("t_max", Some(max_bytes.clone()), None, long_label, true, "escrow: "));
    rows.push(("t_prefix", Some(prefix_bytes), None, b"a\0".to_vec(), true, "escrow: "));
    rows.push(("t_two", Some(two.clone()), None, b"no".to_vec(), true, "escrow: "));
    let bad = "invalid: EscrowTermsDoNotDecode";
    let mut f = |name: &'static str, o: Vec<u8>| rows.push((name, Some(o), None, b"yes".to_vec(), true, bad));
    f("f_empty", vec![]);
    f("f_one", vec![0x00]);
    f("f_class", patched(1, &[0x64]));
    f("f_short", vec![0x00, 0x63, 0x00]);
    f("f_schema", patched(3, &[0x02]));
    f("f_head", two[..50].to_vec());
    f("f_count0", patched(68, &0u32.to_be_bytes()));
    f("f_count17", patched(68, &17u32.to_be_bytes()));
    f("f_count_high", patched(68, &0x0100_0002u32.to_be_bytes()));
    f("f_len_trunc", two[..74].to_vec());
    f("f_label0", patched(72, &0u32.to_be_bytes()));
    f("f_label65", patched(72, &65u32.to_be_bytes()));
    f("f_label_trunc", two[..77].to_vec());
    f("f_label_equal", with(&|b| b[1].label = b"no".to_vec()));
    f("f_label_desc", with(&|b| b[1].label = b"na".to_vec()));
    f("f_signers_trunc", two[..80].to_vec());
    f("f_signers0", patched(78, &0u32.to_be_bytes()));
    f("f_signers5", patched(78, &5u32.to_be_bytes()));
    f("f_alg", patched(82, &[0x00, 0x03]));
    f("f_keylen", patched(84, &65u32.to_be_bytes()));
    f("f_signer_trunc", two[..180].to_vec());
    f("f_signer_equal", with(&|b| b[0].keys[1] = b[0].keys[0].clone()));
    f("f_signer_desc", with(&|b| b[0].keys.reverse()));
    f("f_recipient_trunc", two[..b1 - 10].to_vec());
    f("f_trailing", {
        let mut o = two.clone();
        o.push(0);
        o
    });
    f("f_long", {
        let mut o = two.clone();
        o.resize(ONE_MIB, 0);
        o
    });
    let addr_one = terms_address_of(&one_bytes);
    rows.push(("r_nonverifying", Some(max_bytes), Some(addr_one), b"yes".to_vec(), true, "refused: NonVerifyingObject"));
    rows.push(("r_missing", None, Some(addr_one), b"yes".to_vec(), true, "refused: Policy"));

    let mut out = Vec::new();
    let mut names = Vec::new();
    for (name, held, addr, query, release, want) in rows {
        let addr = addr.unwrap_or_else(|| terms_address_of(held.as_ref().expect("bytes held")));
        let v = verdict(addr, held.as_deref(), &query, release);
        eprintln!("ST {name}: {v}");
        if !v.starts_with(want) {
            return Err(format!("{name}: Core's verdict {v}, the row names {want}"));
        }
        for k in 0..3 {
            put(&mut out, &format!("{name}_slot{k}"), &addr);
        }
        if let Some(o) = &held {
            put(&mut out, &format!("{name}_obj"), o);
        }
        put(&mut out, &format!("{name}_query"), &query);
        put(&mut out, &format!("{name}_op"), if release { b"release" } else { b"market" });
        put(&mut out, &format!("{name}_verdict"), v.as_bytes());
        names.push(name);
    }
    let mut all_out = Vec::new();
    put(&mut all_out, "rows", names.join(",").as_bytes());
    all_out.extend_from_slice(&out);
    kept_vector("sofi_terms.bin", &all_out)
}
