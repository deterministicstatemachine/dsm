// SPDX-License-Identifier: Apache-2.0

//! The `0x007A` claim at a SoFi conditional position's root cell (`AuthorizedSofiResolutionClaim{F, P}`, SoFi
//! Amendment S40), built with DSM Core's public API and given Core's verdict.
//!
//! Core recognizes the claim with `sofi::signature::authorized_resolution_claim` (`AuthorizedSofiResolutionClaim::decode`,
//! then `authorize`: P recognized, F's envelope naming P under P's key, the key with F's AttA deriving P's DevID, F's
//! signature over `m_F`), and `sofi::lineage::derive_resolved` then requires F at P's next position
//! (`sofi::wire::next_position`). A row's verdict is `accepted` when both hold, else `refused: ` and Core's words.
//!
//! ## The vector (`vectors/sofi_claim.bin`)
//!
//! Each field is its name's length (one byte), its name, its length (four bytes, big-endian), its bytes: `rows` (the
//! row names, comma separated), then for each row `{row}_claim` (the claim's bytes, what the cell holds) and
//! `{row}_verdict`.
//!
//! ### Accepted rows
//!
//! - `c_min`: one set digest, one attempt, one leg; P's parent a single-root claim; P at 5.
//! - `c_cond`: P's parent a conditional claim; three legs, two set digests, three attempts.
//! - `c_carry1`, `c_carry7`, `c_last`: P at 0xff, at 2^56 - 1 (seven bytes carry into F's position) and at
//!   2^64 - 2 (F at 2^64 - 1).
//! - `c_big`: the most legs, set digests and attempts Core takes (`CANONICAL_MAX_LEGS` = 2,730 each): the claim
//!   508,992 bytes (the others about 50,500).
//!
//! ### Refused rows
//!
//! Each row's verdict is Core's own words for the first rule it fails.
//!
//! - `r_sig`: F's signature over another F's `m_F`. `r_names`: F naming another P. `r_key`: P committing another key
//!   than F's (Core: F names another cell). `r_device`: P naming another DevID (Core: F names another cell). `r_position`: F two positions past P. `r_unsorted`: P's legs not
//!   ascending (laid out by hand: Core's encoder refuses it). `r_trailing`: a byte after P. `r_last`: P at 2^64 - 1
//!   (by hand: Core's constructor refuses it).
//!
//! With `DSM_WRITE_RESERVE_VECTORS` set a run writes the vector; without it a run compares with the kept file.

use dsm::ccb::sigalg;
use dsm::common::domain_tags::TAG_DSM_SOFI_TRADER_PRECOMMIT_ID;
use dsm::crypto::blake3::dsm_domain_hasher;
use dsm::core::identity::genesis_v2::derive_devid;
use dsm::crypto::sphincs::{generate_keypair_from_seed, sphincs_sign, SphincsVariant};
use dsm::sofi::derive;
use dsm::sofi::signature::authorized_resolution_claim;
use dsm::sofi::wire::objects::{
    AttemptEntry, AuthorizedSofiResolutionClaim, ParentClaimRef, PrecommitLeg, SignedSofiObject,
    TraderFulfillmentBody, TraderPrecommitBody,
};
use dsm::sofi::wire::next_position;

type D32 = [u8; 32];

const CLASS_FULFILLMENT_BODY: u16 = 0x0039;

fn d(tag: u8, i: u32) -> D32 {
    let mut out = [tag; 32];
    out[28..].copy_from_slice(&i.to_be_bytes());
    out
}

struct Trader {
    pk: Vec<u8>,
    sk: Vec<u8>,
    att: D32,
    device: D32,
}

fn trader(seed: u8) -> Trader {
    let kp = generate_keypair_from_seed(SphincsVariant::SPX256f, &[seed; 32]).expect("a key pair");
    let att = [seed ^ 0x5a; 32];
    let device = derive_devid(&kp.public_key, &att);
    Trader { pk: kp.public_key.clone(), sk: kp.secret_key.clone(), att, device }
}

struct Shape {
    position: u64,
    parent: ParentClaimRef,
    legs: u32,
    set: u32,
    attempts: u32,
}

fn precommit(t: &Trader, s: &Shape) -> TraderPrecommitBody {
    let legs = (0..s.legs)
        .map(|i| PrecommitLeg { vault_id: d(0x10, i), parent_root: d(0x20, i), setup_ref: d(0x30, i) })
        .collect();
    TraderPrecommitBody::new(
        [0x47; 32],
        t.device,
        s.position,
        s.parent,
        [0x45; 32],
        legs,
        [0x52; 32],
        [0x56; 32],
        [0x53; 32],
        sigalg::SPHINCS_PLUS_SPX256F,
        &t.pk,
    )
    .expect("Core's precommit")
}

fn fulfillment(t: &Trader, pid: D32, s: &Shape, position: u64) -> TraderFulfillmentBody {
    TraderFulfillmentBody::new(
        pid,
        (0..s.set).map(|i| d(0x60, i)).collect(),
        (0..s.attempts).map(|i| AttemptEntry { vault_id: d(0x10, i), attempt: u64::from(i) * 3 }).collect(),
        position,
        sigalg::SPHINCS_PLUS_SPX256F,
        &t.pk,
        t.att,
    )
    .expect("Core's fulfillment")
}

/// F's signed envelope: its body under `signer` over the `m_F` of `signed` (the body itself when honest).
fn envelope(signer: &Trader, body: &TraderFulfillmentBody, signed: &TraderFulfillmentBody) -> Vec<u8> {
    let sig = sphincs_sign(&signer.sk, &derive::fulfillment_signing_digest(signed)).expect("a signature");
    SignedSofiObject::new(CLASS_FULFILLMENT_BODY, &body.encode(), sigalg::SPHINCS_PLUS_SPX256F, &sig)
        .expect("Core's envelope")
        .encode()
}

fn claim(f: Vec<u8>, p: Vec<u8>) -> Vec<u8> {
    AuthorizedSofiResolutionClaim::new(f, p).expect("Core's claim").encode()
}

/// The claim honestly built for `s`, F at P's next position.
fn honest(t: &Trader, s: &Shape) -> Vec<u8> {
    let p = precommit(t, s);
    let f = fulfillment(t, derive::precommit_id(&p), s, s.position + 1);
    claim(envelope(t, &f, &f), p.encode())
}

/// Core's verdict on the claim's bytes.
fn verdict(bytes: &[u8]) -> String {
    match authorized_resolution_claim(bytes) {
        Err(e) => format!("refused: {e}"),
        Ok(a) => match next_position(a.precommit.position()) {
            Ok(q) if q == a.fulfillment.body.position() => "accepted".to_string(),
            Ok(_) => "refused: F is not at P's next position (derive_resolved)".to_string(),
            Err(e) => format!("refused: {e}"),
        },
    }
}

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

/// `PrecommitId` of P's bytes as laid out (Core's `derive::precommit_id` over a body's encoding).
fn precommit_id_of(bytes: &[u8]) -> D32 {
    let mut h = dsm_domain_hasher(TAG_DSM_SOFI_TRADER_PRECOMMIT_ID);
    h.update(bytes);
    *h.finalize().as_bytes()
}

/// P's body laid out by hand from Core's encoding, with its legs as given.
fn precommit_by_hand(t: &Trader, position: u64, legs: &[(D32, D32, D32)]) -> Vec<u8> {
    let mut out = vec![0x00, 0x37, 0x00, 0x01];
    out.extend_from_slice(&[0x47; 32]);
    out.extend_from_slice(&t.device);
    out.extend_from_slice(&position.to_be_bytes());
    out.extend_from_slice(&ParentClaimRef::SingleRoot { claim_ref: [0x50; 32] }.encode());
    out.extend_from_slice(&[0x45; 32]);
    out.extend_from_slice(&(legs.len() as u32).to_be_bytes());
    for (v, r, s) in legs {
        out.extend_from_slice(v);
        out.extend_from_slice(r);
        out.extend_from_slice(s);
    }
    for b in [0x52u8, 0x56, 0x53] {
        out.extend_from_slice(&[b; 32]);
    }
    out.extend_from_slice(&sigalg::SPHINCS_PLUS_SPX256F.to_be_bytes());
    out.extend_from_slice(&(t.pk.len() as u32).to_be_bytes());
    out.extend_from_slice(&t.pk);
    out
}

#[test]
fn sofi_claims_with_cores_verdicts() -> Result<(), String> {
    let a = trader(0xA1);
    let b = trader(0xB2);
    let single = ParentClaimRef::SingleRoot { claim_ref: [0x50; 32] };
    let cond = ParentClaimRef::Conditional { fulfillment_id: [0x51; 32] };
    let shape = |position, parent, legs, set, attempts| Shape { position, parent, legs, set, attempts };
    let mut rows: Vec<(&str, Vec<u8>, bool)> = vec![
        ("c_min", honest(&a, &shape(5, single, 1, 1, 1)), true),
        ("c_cond", honest(&a, &shape(9, cond, 3, 2, 3)), true),
        ("c_carry1", honest(&a, &shape(0xff, single, 1, 1, 1)), true),
        ("c_carry7", honest(&a, &shape((1 << 56) - 1, single, 2, 1, 2)), true),
        ("c_last", honest(&a, &shape(u64::MAX - 1, single, 1, 1, 1)), true),
        ("c_big", honest(&a, &shape(77, cond, 2_730, 2_730, 2_730)), true),
    ];
    // Refusals, each a claim in which only the named rule fails.
    let s = shape(5, single, 2, 2, 2);
    let p = precommit(&a, &s);
    let pid = derive::precommit_id(&p);
    let f = fulfillment(&a, pid, &s, 6);
    let other = fulfillment(&a, pid, &s, 7);
    rows.push(("r_sig", claim(envelope(&a, &f, &other), p.encode()), false));
    let p2 = precommit(&a, &shape(5, cond, 2, 2, 2));
    rows.push(("r_names", claim(envelope(&a, &f, &f), p2.encode()), false));
    let pb = TraderPrecommitBody::new(
        [0x47; 32], a.device, 5, single, [0x45; 32], p.legs().to_vec(), [0x52; 32], [0x56; 32], [0x53; 32],
        sigalg::SPHINCS_PLUS_SPX256F, &b.pk,
    )
    .map_err(|e| format!("{e:?}"))?;
    let fb = fulfillment(&a, derive::precommit_id(&pb), &s, 6);
    rows.push(("r_key", claim(envelope(&a, &fb, &fb), pb.encode()), false));
    let pd = TraderPrecommitBody::new(
        [0x47; 32], b.device, 5, single, [0x45; 32], p.legs().to_vec(), [0x52; 32], [0x56; 32], [0x53; 32],
        sigalg::SPHINCS_PLUS_SPX256F, &a.pk,
    )
    .map_err(|e| format!("{e:?}"))?;
    let fd = fulfillment(&a, derive::precommit_id(&pd), &s, 6);
    rows.push(("r_device", claim(envelope(&a, &fd, &fd), pd.encode()), false));
    rows.push(("r_position", claim(envelope(&a, &other, &other), p.encode()), false));
    let unsorted = precommit_by_hand(&a, 5, &[(d(0x10, 1), d(0x20, 1), d(0x30, 1)), (d(0x10, 0), d(0x20, 0), d(0x30, 0))]);
    let fu = fulfillment(&a, precommit_id_of(&unsorted), &s, 6);
    rows.push(("r_unsorted", claim(envelope(&a, &fu, &fu), unsorted), false));
    let mut trailing = claim(envelope(&a, &f, &f), p.encode());
    trailing.push(0);
    rows.push(("r_trailing", trailing, false));
    let last = precommit_by_hand(&a, u64::MAX, &[(d(0x10, 0), d(0x20, 0), d(0x30, 0))]);
    let one = shape(u64::MAX, single, 1, 1, 1);
    let fl = fulfillment(&a, precommit_id_of(&last), &one, u64::MAX);
    rows.push(("r_last", claim(envelope(&a, &fl, &fl), last), false));

    let mut out = Vec::new();
    let names: Vec<&str> = rows.iter().map(|r| r.0).collect();
    put(&mut out, "rows", names.join(",").as_bytes());
    let mut wrong = Vec::new();
    for (name, bytes, accepted) in &rows {
        let v = verdict(bytes);
        if (v == "accepted") != *accepted {
            wrong.push(format!("{name}: {v}"));
        }
        eprintln!("SOFI-CLAIM {name:10} bytes={:7} {v}", bytes.len());
        put(&mut out, &format!("{name}_claim"), bytes);
        put(&mut out, &format!("{name}_verdict"), v.as_bytes());
    }
    if !wrong.is_empty() {
        return Err(format!("rows whose verdict is not the one built for: {wrong:?}"));
    }
    kept_vector("sofi_claim.bin", &out)
}

// ── The trader fold (`vectors/sofi_fold.bin`) ──────────────────────────────
//
// `CCB(T°)` and E, built with `TraderCore::new` over Core's own `EconomicSmt` (each entry's path its `siblings`
// before any entry is written, as `batch_fold` takes them), and Core's `validation::realize_root(T°, E)`. Fields:
// `rows`, then for each row `{row}_core`, `{row}_e` and `{row}_verdict` (`accepted`, or `refused: ` and Core's
// words), and for an accepted row `{row}_root`, the realize root.
//
// Accepted: `f_one` (one mutation), `f_mixed` (a write, an insert from absent, a delete to absent, a read, a read of
// an absent leaf, a value whose first 16 bytes are zero, two relationships), `f_max` (`MAX_CORE_ENTRIES` = 31
// mutations), `f_rels` (31 relationships, the most work per entry). Refused: `r_pre` (a pre-root the entries do not
// fold to), `r_path` (one sibling changed),
// `r_unsorted` (two keys swapped, laid out by hand: `TraderCore::new` refuses it).

use dsm::economic::tree::EconomicSmt;
use dsm::sofi::validation::realize_root;
use dsm::sofi::wire::objects::{CoreEntry, TraderCore, TraderRelationshipLeaf};

enum Want {
    Write(D32, D32),
    Insert(D32),
    Delete,
    Read,
    ReadAbsent,
    Rel { vault: D32, base: D32 },
}

/// The core over a tree holding `present` (key, value), with one entry per `wants` in key order.
fn core_over(present: &[(D32, D32)], wants: Vec<(D32, Want)>, g: D32, dev: D32) -> (TraderCore, D32) {
    let mut smt = EconomicSmt::new();
    for (k, v) in present {
        smt.insert(*k, *v);
    }
    let mut wants = wants;
    wants.sort_by_key(|w| match &w.1 {
        Want::Rel { vault, .. } => dsm::sofi::derive::relationship_key(&g, &dev, vault),
        _ => w.0,
    });
    let entries = wants
        .into_iter()
        .map(|(key, want)| {
            let at = |k: &D32| smt.siblings(k).to_vec();
            let now = |k: &D32| smt.get(k).copied().unwrap_or([0; 32]);
            match want {
                Want::Write(pre, post) => CoreEntry::Mutation { key, pre, post, path: at(&key) },
                Want::Insert(post) => CoreEntry::Mutation { key, pre: [0; 32], post, path: at(&key) },
                Want::Delete => CoreEntry::Mutation { key, pre: now(&key), post: [0; 32], path: at(&key) },
                Want::Read | Want::ReadAbsent => CoreEntry::Read { key, value: now(&key), path: at(&key) },
                Want::Rel { vault, base } => {
                    let k = dsm::sofi::derive::relationship_key(&g, &dev, &vault);
                    CoreEntry::Relationship { genesis: g, device_id: dev, vault_id: vault, base, path: at(&k) }
                }
            }
        })
        .collect();
    (TraderCore::new(g, dev, 41, smt.root(), entries).expect("Core's core"), smt.root())
}

fn rel_value(vault: D32, leaf: D32) -> D32 {
    dsm::sofi::derive::trader_relationship_leaf_value(&TraderRelationshipLeaf { vault_id: vault, leaf })
}

#[test]
fn trader_folds_with_cores_realize_roots() -> Result<(), String> {
    let (g, dev) = ([0x47; 32], [0x44; 32]);
    let e = [0x45; 32];
    let mut rows: Vec<(&str, Vec<u8>, D32)> = Vec::new();

    let (one, _) = core_over(&[(d(1, 1), d(2, 1))], vec![(d(1, 1), Want::Write(d(2, 1), d(3, 1)))], g, dev);
    rows.push(("f_one", one.encode().map_err(|e| format!("{e:?}"))?, e));

    let (va, vb) = ([0x71; 32], [0x72; 32]);
    let (ba, bb) = ([0x81; 32], [0x82; 32]);
    let mut half = [0u8; 32];
    half[31] = 9;
    let present = [
        (d(1, 1), d(2, 1)),
        (d(1, 3), d(2, 3)),
        (d(1, 4), d(2, 4)),
        (d(1, 6), d(2, 6)),
        (dsm::sofi::derive::relationship_key(&g, &dev, &va), rel_value(va, ba)),
        (dsm::sofi::derive::relationship_key(&g, &dev, &vb), rel_value(vb, bb)),
    ];
    let wants = vec![
        (d(1, 1), Want::Write(d(2, 1), half)),
        (d(1, 2), Want::Insert(d(3, 2))),
        (d(1, 3), Want::Delete),
        (d(1, 4), Want::Read),
        (d(1, 5), Want::ReadAbsent),
        (d(1, 6), Want::Write(d(2, 6), d(3, 6))),
        ([0; 32], Want::Rel { vault: va, base: ba }),
        ([0; 32], Want::Rel { vault: vb, base: bb }),
    ];
    let (mixed, _) = core_over(&present, wants, g, dev);
    rows.push(("f_mixed", mixed.encode().map_err(|e| format!("{e:?}"))?, e));

    let present: Vec<(D32, D32)> = (0..64).map(|i| (d(0x90, i), d(0xA0, i))).collect();
    let wants = (0..31).map(|i| (d(0x90, i * 2), Want::Write(d(0xA0, i * 2), d(0xB0, i)))).collect();
    let (max, _) = core_over(&present, wants, g, dev);
    rows.push(("f_max", max.encode().map_err(|e| format!("{e:?}"))?, e));

    let vaults: Vec<(D32, D32)> = (0..31).map(|i| (d(0x73, i), d(0x83, i))).collect();
    let present: Vec<(D32, D32)> = vaults
        .iter()
        .map(|(v, b)| (dsm::sofi::derive::relationship_key(&g, &dev, v), rel_value(*v, *b)))
        .collect();
    let wants = vaults.iter().map(|(v, b)| ([0; 32], Want::Rel { vault: *v, base: *b })).collect();
    let (rels, _) = core_over(&present, wants, g, dev);
    rows.push(("f_rels", rels.encode().map_err(|e| format!("{e:?}"))?, e));

    let bad_pre = TraderCore::new(g, dev, 41, [0x13; 32], one.entries().to_vec()).map_err(|e| format!("{e:?}"))?;
    rows.push(("r_pre", bad_pre.encode().map_err(|e| format!("{e:?}"))?, e));
    let mut entries = mixed.entries().to_vec();
    if let CoreEntry::Mutation { path, .. } = &mut entries[0] {
        path[200][0] ^= 1;
    }
    let bad_path = TraderCore::new(g, dev, 41, *mixed.pre_root(), entries).map_err(|e| format!("{e:?}"))?;
    rows.push(("r_path", bad_path.encode().map_err(|e| format!("{e:?}"))?, e));

    let mut out = Vec::new();
    let names: Vec<&str> = rows.iter().map(|r| r.0).collect();
    put(&mut out, "rows", [names.join(","), "r_unsorted".into()].join(",").as_bytes());
    let cores = [&one, &mixed, &max, &rels, &bad_pre, &bad_path];
    let mut wrong = Vec::new();
    for ((name, bytes, e), core) in rows.iter().zip(cores) {
        let v = realize_root(core, e);
        let verdict = match &v {
            Ok(_) => "accepted".to_string(),
            Err(r) => format!("refused: {r:?}"),
        };
        if v.is_ok() != name.starts_with("f_") {
            wrong.push(format!("{name}: {verdict}"));
        }
        eprintln!("SOFI-FOLD {name:10} bytes={:7} {verdict}", bytes.len());
        put(&mut out, &format!("{name}_core"), bytes);
        put(&mut out, &format!("{name}_e"), e);
        put(&mut out, &format!("{name}_verdict"), verdict.as_bytes());
        if let Ok(root) = v {
            put(&mut out, &format!("{name}_root"), &root);
        }
    }
    // Two keys swapped: Core's constructor refuses it, so its bytes are laid out from f_mixed's.
    let enc: Vec<Vec<u8>> = mixed.entries().iter().map(|x| x.encode().expect("an entry")).collect();
    let mut unsorted = mixed.encode().map_err(|e| format!("{e:?}"))?;
    unsorted.truncate(4 + 32 + 32 + 8 + 32 + 4);
    for i in [1, 0, 2, 3, 4, 5, 6, 7] {
        unsorted.extend_from_slice(&enc[i]);
    }
    let mut swapped = mixed.entries().to_vec();
    swapped.swap(0, 1);
    let verdict = match TraderCore::new(g, dev, 41, *mixed.pre_root(), swapped) {
        Ok(_) => "accepted".to_string(),
        Err(r) => format!("refused: {r:?}"),
    };
    if verdict == "accepted" {
        wrong.push("r_unsorted: accepted".into());
    }
    eprintln!("SOFI-FOLD r_unsorted bytes={:7} {verdict}", unsorted.len());
    put(&mut out, "r_unsorted_core", &unsorted);
    put(&mut out, "r_unsorted_e", &e);
    put(&mut out, "r_unsorted_verdict", verdict.as_bytes());
    if !wrong.is_empty() {
        return Err(format!("rows whose verdict is not the one built for: {wrong:?}"));
    }
    kept_vector("sofi_fold.bin", &out)
}
