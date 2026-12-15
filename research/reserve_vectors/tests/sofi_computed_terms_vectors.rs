// SPDX-License-Identifier: Apache-2.0

//! A computed escrow vault's terms (`0x0067 ComputedEscrowTerms`, schema 2) as SoFi validation reads them by content
//! address, each row with Core's verdict: `sofi::validation::VaultTerms::resolve` over evidence holding the row's
//! bytes under the address the row's vault state names (all three slots one address), then, for a release,
//! `escrow()`, `sofi::computed::match_cell_of` and `EscrowKind::recipient` of the row's outcome, and for a market
//! operation `market()` (`TermsAreNotAMarket`). Built with DSM Core's public API only.
//!
//! ## The vector (`vectors/sofi_computed_terms.bin`)
//!
//! The layout of `sofi_terms.bin`: `rows`, then for each row `{row}_slot0..2`, `{row}_obj` (absent when nothing is
//! held), `{row}_query`, `{row}_op` (`release` or `market`), `{row}_verdict` (`escrow: {token[..4]} {K_match[..4]}
//! {recipient genesis[..4] or none}`, `invalid: {Invalid}` or `refused: {Missing}`). Row `c_duel` also has
//! `c_duel_match` (Core's `K_match` of its terms, in full) and `c_duel_row` (the `sofi_duel.bin` row whose `Y` and
//! table its terms carry).
//!
//! ### Rows
//!
//! - `c_a`, `c_b`, `c_void`: one computed vault's terms (Core's constructor and encoder), a release of `a-wins`,
//!   `b-wins` and `void`. `c_none`: a release of `draw` (no branch: `OutcomeHasNoBranch`). `c_market_op`: a market
//!   operation (`TermsAreNotAMarket`).
//! - `c_duel`: terms carrying the `Y` and the table of `sofi_duel.bin`'s row `v00` (a frozen `wildstate-duel` match),
//!   a release of `a-wins`: its `K_match` is that match's cell.
//! - `fc_*`: bytes `EscrowKind::decode` refuses (`EscrowTermsDoNotDecode`), each one rule broken: `fc_class_only`
//!   (`00 67`), `fc_short` (559 bytes), `fc_trailing` (561), `fc_long` (valid terms then zeros to 1 MiB),
//!   `fc_schema1`, `fc_alg_a`, `fc_keylen_b`, `fc_keys_equal`, `fc_count2`, `fc_count4`, `fc_len_a` (a-wins' length
//!   5), `fc_label_a` (`a-winz`), `fc_order` (b-wins before a-wins), `fc_label_void` (`voie`), `fc_len_void` (void's
//!   length 0).
//! - `rc_nonverifying` (the slots name `c_a`'s address, the evidence holds `c_duel`'s bytes), `rc_missing` (nothing
//!   held): refused.
//!
//! With `DSM_WRITE_RESERVE_VECTORS` set a run writes the vector; without it a run compares with the kept file.

use std::collections::BTreeMap;

use dsm::ccb::sigalg;
use dsm::sofi::computed::match_cell_of;
use dsm::sofi::escrow::terms_address_of;
use dsm::sofi::validation::{Evidence, Refusal, VaultTerms};
use dsm::sofi::wire::{
    ComputedBranch, ComputedEscrowTerms, ComputedTable, EscrowKind, EscrowSigner, VaultStateLeaf, VAULT_STATUS_ACTIVE,
};

type D32 = [u8; 32];

const DUEL: &[u8] = include_bytes!("../vectors/sofi_duel.bin");

fn put(out: &mut Vec<u8>, name: &str, bytes: &[u8]) {
    out.push(u8::try_from(name.len()).expect("a short name"));
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(&u32::try_from(bytes.len()).expect("a field under 4 GiB").to_be_bytes());
    out.extend_from_slice(bytes);
}

fn fields(v: &[u8]) -> BTreeMap<String, &[u8]> {
    let (mut out, mut i) = (BTreeMap::new(), 0);
    while i < v.len() {
        let n = usize::from(v[i]);
        let name = String::from_utf8(v[i + 1..i + 1 + n].to_vec()).expect("a name");
        let at = i + 1 + n;
        let len = u32::from_be_bytes(v[at..at + 4].try_into().expect("4")) as usize;
        out.insert(name, &v[at + 4..at + 4 + len]);
        i = at + 4 + len;
    }
    out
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

fn d(tag: u8) -> D32 {
    [tag; 32]
}

fn key(seed: u8) -> Vec<u8> {
    (0..64u8).map(|i| seed.wrapping_mul(29).wrapping_add(i)).collect()
}

fn signer(k: &[u8]) -> EscrowSigner {
    EscrowSigner::new(sigalg::SPHINCS_PLUS_SPX256F, k).expect("an SPX256f signer")
}

/// Computed terms through Core's constructors and encoder: `Y`, the table's six parts, the three recipients.
fn terms(y: D32, table: &[u8]) -> ComputedEscrowTerms {
    let t = ComputedTable::new(
        table[0..32].try_into().expect("32"),
        table[32..64].try_into().expect("32"),
        signer(&table[70..134]),
        signer(&table[140..204]),
        table[204..236].try_into().expect("32"),
        table[236..268].try_into().expect("32"),
    )
    .expect("Core's table");
    assert_eq!(t.canonical(), table, "the table as Core lays it out");
    ComputedEscrowTerms::new(
        TOKEN,
        y,
        t,
        vec![
            ComputedBranch::new(b"a-wins", d(0xA1), d(0xA2)),
            ComputedBranch::new(b"b-wins", d(0xB1), d(0xB2)),
            ComputedBranch::new(b"void", d(0xC1), d(0xC2)),
        ],
    )
    .expect("Core's computed terms")
}

/// A table laid out as `ComputedTable::canonical`.
fn table_of(program: D32, setup: D32, ka: &[u8], kb: &[u8], ca: D32, cb: D32) -> Vec<u8> {
    let mut t = program.to_vec();
    t.extend_from_slice(&setup);
    for k in [ka, kb] {
        t.extend_from_slice(&sigalg::SPHINCS_PLUS_SPX256F.to_be_bytes());
        t.extend_from_slice(&(k.len() as u32).to_be_bytes());
        t.extend_from_slice(k);
    }
    t.extend_from_slice(&ca);
    t.extend_from_slice(&cb);
    t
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
        Ok(EscrowKind::Computed(terms)) => {
            let k = match_cell_of(&terms);
            let who = EscrowKind::Computed(terms.clone()).recipient(query).map_or("none".to_string(), |(g, _)| hex4(g));
            format!("escrow: {} {} {who}", hex4(terms.token()), hex4(&k))
        }
        Ok(EscrowKind::Signed(_)) => "signed".to_string(),
        Err(r) => refusal(r),
    }
}

#[test]
fn sofi_computed_terms_with_cores_verdicts() -> Result<(), String> {
    let table = table_of(d(0x11), d(0x22), &key(1), &key(2), d(0x33), d(0x44));
    let base = terms(d(0x59), &table).encode();
    if base.len() != 560 {
        return Err(format!("computed terms are {} bytes, not 560", base.len()));
    }
    let duel = fields(DUEL);
    let v00 = duel["v00_bytes"];
    let (duel_y, duel_table): (D32, &[u8]) = (v00[4..36].try_into().expect("32"), &v00[36..304]);
    let duel_terms = terms(duel_y, duel_table);
    if match_cell_of(&duel_terms).as_slice() != duel["v00_cell"] {
        return Err("the duel row's terms do not bind its match cell".into());
    }
    let duel_bytes = duel_terms.encode();

    let patched = |at: usize, bytes: &[u8]| {
        let mut o = base.clone();
        o[at..at + bytes.len()].copy_from_slice(bytes);
        o
    };
    let mut rows: Vec<(&str, Option<Vec<u8>>, Option<D32>, Vec<u8>, bool, &str)> = vec![];
    rows.push(("c_a", Some(base.clone()), None, b"a-wins".to_vec(), true, "escrow: "));
    rows.push(("c_b", Some(base.clone()), None, b"b-wins".to_vec(), true, "escrow: "));
    rows.push(("c_void", Some(base.clone()), None, b"void".to_vec(), true, "escrow: "));
    rows.push(("c_none", Some(base.clone()), None, b"draw".to_vec(), true, "escrow: "));
    rows.push(("c_market_op", Some(base.clone()), None, b"a-wins".to_vec(), false, "invalid: TermsAreNotAMarket"));
    rows.push(("c_duel", Some(duel_bytes.clone()), None, b"a-wins".to_vec(), true, "escrow: "));
    let bad = "invalid: EscrowTermsDoNotDecode";
    let mut f = |name: &'static str, o: Vec<u8>| rows.push((name, Some(o), None, b"a-wins".to_vec(), true, bad));
    f("fc_class_only", base[..2].to_vec());
    f("fc_short", base[..559].to_vec());
    f("fc_trailing", {
        let mut o = base.clone();
        o.push(0);
        o
    });
    f("fc_long", {
        let mut o = base.clone();
        o.resize(ONE_MIB, 0);
        o
    });
    f("fc_schema1", patched(3, &[0x01]));
    f("fc_alg_a", patched(132, &[0x00, 0x03]));
    f("fc_keylen_b", patched(204, &65u32.to_be_bytes()));
    f("fc_keys_equal", patched(208, &key(1)));
    f("fc_count2", patched(336, &2u32.to_be_bytes()));
    f("fc_count4", patched(336, &4u32.to_be_bytes()));
    f("fc_len_a", patched(340, &5u32.to_be_bytes()));
    f("fc_label_a", patched(344, b"a-winz"));
    f("fc_order", {
        let mut o = patched(344, b"b-wins");
        o[418..424].copy_from_slice(b"a-wins");
        o
    });
    f("fc_label_void", patched(492, b"voie"));
    f("fc_len_void", patched(488, &0u32.to_be_bytes()));
    let addr_a = terms_address_of(&base);
    rows.push(("rc_nonverifying", Some(duel_bytes), Some(addr_a), b"a-wins".to_vec(), true, "refused: NonVerifyingObject"));
    rows.push(("rc_missing", None, Some(addr_a), b"a-wins".to_vec(), true, "refused: Policy"));

    let mut out = Vec::new();
    let mut names = Vec::new();
    for (name, held, addr, query, release, want) in rows {
        let addr = addr.unwrap_or_else(|| terms_address_of(held.as_ref().expect("bytes held")));
        let v = verdict(addr, held.as_deref(), &query, release);
        eprintln!("SC {name}: {v}");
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
        if name == "c_duel" {
            put(&mut out, "c_duel_match", &match_cell_of(&duel_terms));
            put(&mut out, "c_duel_row", b"v00");
        }
        names.push(name);
    }
    let mut all_out = Vec::new();
    put(&mut all_out, "rows", names.join(",").as_bytes());
    all_out.extend_from_slice(&out);
    kept_vector("sofi_computed_terms.bin", &all_out)
}
