// SPDX-License-Identifier: Apache-2.0

//! A market vault's three policy objects as SoFi validation reads them by content address, each row with Core's
//! verdict: `sofi::validation::VaultTerms::resolve` over evidence holding the row's objects under the addresses the
//! row's vault state names (`Evidence::policy_bytes`: an object not held is `Missing::Policy`, bytes not re-deriving
//! the slot's address `NonVerifyingObject`, both Incomplete; authenticated bytes that do not decode
//! `PolicyDoesNotDecode { class }`). Built with DSM Core's public API only.
//!
//! ## The vector (`vectors/sofi_object.bin`)
//!
//! Each field is its name's length (one byte), its name, its length (four bytes, big-endian), its bytes. `rows` (the
//! row names, comma separated) once, then for each row: `{row}_slot0`, `{row}_slot1`, `{row}_slot2` (the vault
//! state's market, fee and release slots), `{row}_obj0`, `{row}_obj1`, `{row}_obj2` (the bytes the evidence holds
//! under each slot's address; absent when it holds none), `{row}_verdict` (Core's: `market`, `invalid: {class:#06x}`,
//! or `refused: ` and Core's Incomplete).
//!
//! ### Rows
//!
//! - `o_market`: the beta market, fee 30 bps, the release policy; `market`.
//! - `o_fee_max`: the fee at 9,999 bps (below the denominator); `market`.
//! - `o_market_class`, `o_market_schema`, `o_market_family`, `o_market_version`: one head byte of the market changed;
//!   `invalid: 0x0007`.
//! - `o_market_unordered`, `o_market_equal`: the market's tokens swapped, or equal; `invalid: 0x0007`.
//! - `o_market_trailing`, `o_market_short`, `o_market_empty`: a byte after it, its last byte gone, no bytes;
//!   `invalid: 0x0007`.
//! - `o_market_long`: the market's 72 bytes followed by zeros to 1 MiB exactly; `invalid: 0x0007`.
//! - `o_market_first`: the market not decoding and the fee and release objects not held (Core reads no slot after the
//!   first that does not decode); `invalid: 0x0007`.
//! - `o_fee_denominator`: the fee at 10,000 bps; `invalid: 0x000a`.
//! - `o_fee_class`, `o_fee_trailing`: the fee's class byte changed, a byte after it; `invalid: 0x000a`.
//! - `o_release_family`, `o_release_trailing`: the release policy's family 0x0002, a byte after it;
//!   `invalid: 0x0009`.
//! - `r_market_nonverifying`: the market slot names the market's address, the evidence holds the fee's bytes under
//!   it; `refused: NonVerifyingObject`.
//! - `r_fee_missing`: the fee object not held; `refused: Policy`.
//! - `r_market_past_bound`: the market's 72 bytes followed by zeros to 1 MiB + 1; Core `invalid: 0x0007`, past the
//!   program's 1 MiB bound (no proof). This evidence is built here directly: in production Core never holds such an
//!   object (every member answer is read under `MAX_IMMUTABLE_PAYLOAD_BYTES`, and a member refuses a longer put), so
//!   its verdict there is `Missing::Policy`, Incomplete.
//!
//! With `DSM_WRITE_RESERVE_VECTORS` set a run writes the vector; without it a run compares with the kept file.

use std::collections::BTreeMap;

use dsm::ccb::decode::policy_object_address;
use dsm::ccb::{class, FeePolicy, MarketPolicy, ReleasePolicy};
use dsm::sofi::validation::{Evidence, VaultTerms};
use dsm::sofi::wire::{VaultStateLeaf, VAULT_STATUS_ACTIVE};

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

const CLASSES: [u16; 3] = [class::MARKET_POLICY, class::FEE_POLICY, class::RELEASE_POLICY];
const ONE_MIB: usize = 1 << 20;

fn addr(k: usize, bytes: &[u8]) -> D32 {
    policy_object_address(CLASSES[k], bytes).expect("a policy class")
}

/// Core's verdict over a vault whose slots are `slots` and whose evidence holds `held` (by slot) under them.
fn verdict(slots: [D32; 3], held: &[Option<Vec<u8>>; 3]) -> String {
    let state = VaultStateLeaf {
        owner_genesis: [0x0A; 32],
        owner_device_id: [0x0B; 32],
        create_position: 7,
        market_policy: slots[0],
        fee_policy: slots[1],
        release_policy: slots[2],
        storage_set_id: [0x5E; 32],
        generation: 0,
        reserve_a: 10_000,
        reserve_b: 20_000,
        status: VAULT_STATUS_ACTIVE,
    };
    let mut objects = BTreeMap::new();
    for (slot, bytes) in slots.iter().zip(held) {
        if let Some(b) = bytes {
            objects.insert(*slot, b.clone());
        }
    }
    let evidence = Evidence::acquired(objects, BTreeMap::new(), BTreeMap::new(), BTreeMap::new(), BTreeMap::new());
    match VaultTerms::resolve(&evidence, &state) {
        Ok(VaultTerms::Market(p)) => format!("market: {:02x?} {:02x?} {}", &p.market.token_a()[..4], &p.market.token_b()[..4], p.fee.fee_bps()),
        Ok(other) => format!("escrow: {other:?}"),
        Err(dsm::sofi::validation::Refusal::Invalid(dsm::sofi::validation::Invalid::PolicyDoesNotDecode { class })) => {
            format!("invalid: {class:#06x}")
        }
        Err(dsm::sofi::validation::Refusal::Invalid(other)) => format!("invalid other: {other:?}"),
        Err(dsm::sofi::validation::Refusal::Incomplete(m)) => format!("refused: {m:?}"),
    }
}

#[test]
fn sofi_objects_with_cores_verdicts() -> Result<(), String> {
    let (ta, tb) = ([0x31; 32], [0x7C; 32]);
    let market = MarketPolicy::beta_constant_product(ta, tb).map_err(|e| format!("{e:?}"))?.encode();
    let fee = FeePolicy::new(30).map_err(|e| format!("{e:?}"))?.encode();
    let release = ReleasePolicy::beta_owner_local_full_close().encode();
    let honest = [market.clone(), fee.clone(), release.clone()];
    let changed = |k: usize, f: &dyn Fn(&mut Vec<u8>)| {
        let mut o = honest.clone();
        f(&mut o[k]);
        o
    };
    let swapped = {
        let mut m = market.clone();
        m[8..40].copy_from_slice(&tb);
        m[40..72].copy_from_slice(&ta);
        m
    };
    let mut rows: Vec<(&str, [Option<Vec<u8>>; 3], Option<[D32; 3]>, &str)> = Vec::new();
    let all = |o: [Vec<u8>; 3]| [Some(o[0].clone()), Some(o[1].clone()), Some(o[2].clone())];
    rows.push(("o_market", all(honest.clone()), None, "market"));
    rows.push(("o_fee_max", all(changed(1, &|o| o[4..8].copy_from_slice(&9_999u32.to_be_bytes()))), None, "market"));
    rows.push(("o_market_class", all(changed(0, &|o| o[1] = 0x08)), None, "invalid: 0x0007"));
    rows.push(("o_market_schema", all(changed(0, &|o| o[3] = 0x02)), None, "invalid: 0x0007"));
    rows.push(("o_market_family", all(changed(0, &|o| o[5] = 0x02)), None, "invalid: 0x0007"));
    rows.push(("o_market_version", all(changed(0, &|o| o[7] = 0x02)), None, "invalid: 0x0007"));
    rows.push(("o_market_unordered", all(changed(0, &|o| *o = swapped.clone())), None, "invalid: 0x0007"));
    rows.push(("o_market_equal", all(changed(0, &|o| o.copy_within(8..40, 40))), None, "invalid: 0x0007"));
    rows.push(("o_market_trailing", all(changed(0, &|o| o.push(0))), None, "invalid: 0x0007"));
    rows.push(("o_market_short", all(changed(0, &|o| {
        o.pop();
    })), None, "invalid: 0x0007"));
    rows.push(("o_market_empty", all(changed(0, &|o| o.clear())), None, "invalid: 0x0007"));
    rows.push(("o_market_long", all(changed(0, &|o| o.resize(ONE_MIB, 0))), None, "invalid: 0x0007"));
    let bad = changed(0, &|o| o.push(0));
    let first_slots = [addr(0, &bad[0]), addr(1, &fee), addr(2, &release)];
    rows.push(("o_market_first", [Some(bad[0].clone()), None, None], Some(first_slots), "invalid: 0x0007"));
    rows.push(("o_fee_denominator", all(changed(1, &|o| o[4..8].copy_from_slice(&10_000u32.to_be_bytes()))), None, "invalid: 0x000a"));
    rows.push(("o_fee_class", all(changed(1, &|o| o[1] = 0x0B)), None, "invalid: 0x000a"));
    rows.push(("o_fee_trailing", all(changed(1, &|o| o.push(0))), None, "invalid: 0x000a"));
    rows.push(("o_release_family", all(changed(2, &|o| o[5] = 0x02)), None, "invalid: 0x0009"));
    rows.push(("o_release_trailing", all(changed(2, &|o| o.push(0))), None, "invalid: 0x0009"));
    let honest_slots = [addr(0, &market), addr(1, &fee), addr(2, &release)];
    rows.push(("r_market_nonverifying", [Some(fee.clone()), Some(fee.clone()), Some(release.clone())], Some(honest_slots), "refused: NonVerifyingObject"));
    rows.push(("r_fee_missing", [Some(market.clone()), None, Some(release.clone())], Some(honest_slots), "refused: Policy"));
    rows.push(("r_market_past_bound", all(changed(0, &|o| o.resize(ONE_MIB + 1, 0))), None, "invalid: 0x0007"));

    let mut out = Vec::new();
    let mut names = Vec::new();
    for (name, held, slots, want) in rows {
        let slots = slots.unwrap_or_else(|| {
            let mut s = [[0u8; 32]; 3];
            for k in 0..3 {
                s[k] = addr(k, held[k].as_ref().expect("an object for each slot"));
            }
            s
        });
        let v = verdict(slots, &held);
        eprintln!("SO {name}: {v}");
        if !v.starts_with(want) {
            return Err(format!("{name}: Core's verdict {v}, the row names {want}"));
        }
        for (k, s) in slots.iter().enumerate() {
            put(&mut out, &format!("{name}_slot{k}"), s);
        }
        for (k, o) in held.iter().enumerate() {
            if let Some(o) = o {
                put(&mut out, &format!("{name}_obj{k}"), o);
            }
        }
        put(&mut out, &format!("{name}_verdict"), v.as_bytes());
        names.push(name);
    }
    let mut all_out = Vec::new();
    put(&mut all_out, "rows", names.join(",").as_bytes());
    all_out.extend_from_slice(&out);
    kept_vector("sofi_object.bin", &all_out)
}
