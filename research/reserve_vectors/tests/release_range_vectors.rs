// SPDX-License-Identifier: Apache-2.0

//! Faucet claimants' releases across the range Core accepts, built with DSM Core's public producers and given Core's
//! verdict.
//!
//! Core reads a release with `decode_and_verify_release` (prost, then re-encode equality, the release's signature)
//! and `release_constructible`, whose source rule decodes the claimant's directory entry (`DirectoryEntry::decode`,
//! prost and re-encode equality again) and verifies it (`DirectoryEntry::verify`: the key lengths, the three keys
//! distinct, the device id, the entry's signature, its authority evidence by `verify_authority_evidence`). So the
//! entry's `counter` is any `u64` (proto3: left out at 0, otherwise a varint of one to ten bytes), its authority
//! evidence any evidence Core's resolver accepts, and the entry no longer than `MAX_DIRECTORY_ENTRY_BYTES`
//! (262,144 bytes). The release's generation and recipient position are `u64` varints too; the position may be 0
//! (left out): `release_constructible` does not read it.
//!
//! ## The vector (`vectors/release_range.bin`)
//!
//! Each field is its name's length (one byte), its name, its length (four bytes, big-endian), its bytes. Integers are
//! u64 big-endian. `rows` once (the row names, comma separated), then for each row, every field prefixed `{row}_`:
//! `release` (the envelope), `entry_len` (the claimant's directory entry's length), `parent_generation` and
//! `parent_predecessor` (the state Core's verdict is from), and `verdict`: `accepted`, or `refused: ` and Core's
//! refusal as Rust's `Debug` writes it. A row from R_0 (generation 1) is Core's `ReserveLineage::establish` from the
//! reserve's genesis; a row at a later generation is `decode_and_verify_release` and then `release_constructible`
//! from the state `NativeReserveState::at_generation` gives.
//!
//! Accepted rows (generation 1 from R_0, position 1, unless named):
//! - `c0`, `c1`, `c2`, `c127`, `c128`, `c2p32`, `cmax`: the wallet's authority evidence (one delegation, one
//!   transition, the device alone in its tree), the entry's counter 0 (left out), 1, 2, 127, 128, 2^32, 2^64 − 1.
//!   `c0` is the smallest entry Core accepts.
//! - `two_a`, `two_b`, `rev`: the evidence of each device of a two-device identity, and of a device of five whose
//!   inclusion proof is stored root to leaf (`authority_range`'s rows of the same names).
//! - `ladder2`: two delegations and two transitions, each consulted and signed, T_2 under D_1 (activated at T_1).
//! - `sibs1`, `sibs0`: an inclusion proof of as many siblings as the entry holds, leaf to root and root to leaf; the
//!   entry exactly 262,144 bytes.
//! - `tiny`: as many unsigned entries, never consulted or walked, as the entry holds, exactly 262,144 bytes.
//! - `bigsig`: an entry never walked whose signature fills the entry to 262,144 bytes; `bigsig_cmax` the same at
//!   counter 2^64 − 1.
//! - `pos0`: recipient position 0 (field 7 left out).
//! - `g127`, `g128`, `g16384`, `g800m`: generations 127, 128, 16,384 and 800,000,000 (the supply's last), at
//!   positions 128, 2^63, 2^64 − 1 and 127, from the state before each.
//!
//! Refused rows: `over` (`bigsig` one byte past the entry's cap), `esig` (the entry's signature changed in one byte),
//! `rsig` (the release's signature changed in one byte), `lock` (the entry's first-inbox lock is its AK), `c0written`
//! (the counter written out as zero, a non-canonical entry the release still signs), `evbad` (the entry's evidence
//! with a transition signature that verifies nothing).
//!
//! With `DSM_WRITE_RESERVE_VECTORS` set a run writes the vector; without it a run compares with the kept file.

use prost::Message;

use dsm::ccb::{
    delegation_genesis_sentinel, role, sigalg, transition_genesis_sentinel, DeviceTreeRootTransition,
    GenesisParamsV3, RootProgressionDelegation,
};
use dsm::common::device_tree::{hash_leaf, hash_node, DevTreeProof, DeviceTree};
use dsm::core::identity::directory::{
    DirectoryEntry, DirectoryEntryBody, FIRST_INBOX_LOCK_LEN, KYBER_PUBLIC_KEY_LEN,
};
use dsm::core::identity::genesis_v2::{derive_atta, derive_devid, genesis_authority_policy_hash};
use dsm::core::identity::genesis_v3::derive_genesis_v3_self_attested;
use dsm::crypto::sphincs::{generate_keypair_from_seed, sphincs_sign, SphincsVariant};
use dsm::economic::admission::dsm_operation_digest;
use dsm::economic::native_reserve::{
    decode_and_verify_release, release_constructible, sign_release, NativeReserveReleaseBody,
    NativeReserveState, ReleaseSource, ReserveLineage, ERA_FAUCET_PAYOUT,
};
use dsm::economic::register::resolve_root_register_profile;
use dsm::types::operations::Operation;
use dsm::types::proto;

const NETWORK: &[u8] = b"dsm-testnet";
/// `native_reserve::MAX_DIRECTORY_ENTRY_BYTES`.
const ENTRY_CAP: usize = 262_144;
const SIG_BYTES: usize = 49_856;

fn why<E: std::fmt::Debug>(what: &'static str) -> impl Fn(E) -> String {
    move |e| format!("{what}: {e:?}")
}

// ── Identities and their evidence (authority_range_vectors.rs's builders, copied) ──────────────────────────────────

struct Root {
    g: [u8; 32],
    params: Vec<u8>,
    grk_sk: Vec<u8>,
    ak_pk: Vec<u8>,
    ak_sk: Vec<u8>,
    atta: [u8; 32],
    devid: [u8; 32],
    wallet_seed: [u8; 64],
}

fn root(seed: u8) -> Result<Root, String> {
    let wallet_seed = [seed; 64];
    let genesis =
        derive_genesis_v3_self_attested(&wallet_seed, NETWORK, 0, 0, 3, &genesis_authority_policy_hash())
            .map_err(why("genesis"))?;
    let params = GenesisParamsV3::new(
        genesis.genesis_nonce,
        NETWORK,
        3,
        sigalg::SPHINCS_PLUS_SPX256F,
        &genesis.grk_public,
    )
    .map_err(why("genesis params"))?;
    let atta = derive_atta(&wallet_seed, &genesis.g, 0);
    Ok(Root {
        g: genesis.g,
        params: params.encode().map_err(why("genesis params"))?,
        grk_sk: genesis.grk_secret.clone(),
        ak_pk: genesis.ak_public.clone(),
        ak_sk: genesis.ak_secret.clone(),
        atta,
        devid: genesis.devid,
        wallet_seed,
    })
}

fn keypair(seed: u8) -> Result<(Vec<u8>, Vec<u8>), String> {
    let kp = generate_keypair_from_seed(SphincsVariant::SPX256f, &[seed; 32]).map_err(why("a key pair"))?;
    Ok((kp.public_key.clone(), kp.secret_key.clone()))
}

fn object(ccb: Vec<u8>, signature: Vec<u8>) -> proto::SignedAuthorityObjectV1 {
    proto::SignedAuthorityObjectV1 { ccb, signature }
}

fn delegation(r: &Root, number: u64, pk: &[u8], parent: [u8; 32], activation: [u8; 32]) -> RootProgressionDelegation {
    RootProgressionDelegation {
        genesis_id: r.g,
        role: role::DEVICE_TREE_ROOT_PROGRESSION,
        role_version: role::BETA_ROLE_VERSION,
        delegated_alg_id: sigalg::SPHINCS_PLUS_SPX256F,
        delegated_pk: pk.to_vec(),
        delegation_number: number,
        parent_delegation_digest: parent,
        activation_transition_digest: activation,
    }
}

fn signed_delegation(r: &Root, d: &RootProgressionDelegation) -> Result<proto::SignedAuthorityObjectV1, String> {
    let sig = sphincs_sign(&r.grk_sk, &d.signing_digest().map_err(why("delegation"))?).map_err(why("GRK signs"))?;
    Ok(object(d.encode().map_err(why("delegation"))?, sig))
}

fn transition(r: &Root, pred: [u8; 32], new_root: [u8; 32], version: u64, delegation: [u8; 32]) -> DeviceTreeRootTransition {
    DeviceTreeRootTransition {
        genesis_id: r.g,
        predecessor_transition_digest: pred,
        new_root,
        version_number: version,
        delegation_digest: delegation,
    }
}

fn signed_transition(t: &DeviceTreeRootTransition, sk: &[u8]) -> Result<proto::SignedAuthorityObjectV1, String> {
    Ok(object(t.encode(), sphincs_sign(sk, &t.signing_digest()).map_err(why("a delegate signs"))?))
}

#[derive(Clone)]
struct Parts {
    delegations: Vec<proto::SignedAuthorityObjectV1>,
    transitions: Vec<proto::SignedAuthorityObjectV1>,
    proof: Vec<u8>,
    ak: Vec<u8>,
    atta: [u8; 32],
}

fn evidence(r: &Root, p: &Parts) -> Vec<u8> {
    proto::AuthorityEvidenceV1 {
        genesis_params_ccb: r.params.clone(),
        delegations: p.delegations.clone(),
        transitions: p.transitions.clone(),
        inclusion_proof: p.proof.clone(),
        ak_public_key: p.ak.clone(),
        atta: p.atta.to_vec(),
    }
    .encode_to_vec()
}

fn stray_transition(r: &Root, salt: u64, signature: Vec<u8>) -> proto::SignedAuthorityObjectV1 {
    let mut pred = [0x5Au8; 32];
    pred[..8].copy_from_slice(&salt.to_be_bytes());
    let t = transition(r, pred, [0x11; 32], salt, [0x22; 32]);
    object(t.encode(), signature)
}

fn filler(n: usize, salt: u8) -> Vec<u8> {
    (0..n).map(|i| (i as u8).wrapping_mul(31).wrapping_add(salt)).collect()
}

fn first_pair(
    r: &Root,
    tree_root: [u8; 32],
) -> Result<(RootProgressionDelegation, DeviceTreeRootTransition, Vec<proto::SignedAuthorityObjectV1>, Vec<proto::SignedAuthorityObjectV1>), String> {
    let d0 = delegation(r, 0, &r.ak_pk, delegation_genesis_sentinel(), transition_genesis_sentinel());
    let t1 = transition(r, transition_genesis_sentinel(), tree_root, 0, d0.digest().map_err(why("D_0"))?);
    let dels = vec![signed_delegation(r, &d0)?];
    let trs = vec![signed_transition(&t1, &r.ak_sk)?];
    Ok((d0, t1, dels, trs))
}

fn single_proof(devid: &[u8; 32]) -> Result<Vec<u8>, String> {
    Ok(DeviceTree::single(*devid).proof(devid).ok_or("the device is in its own tree")?.to_bytes())
}

fn long_proof(devid: &[u8; 32], n: usize, leaf_to_root: bool) -> (Vec<u8>, [u8; 32]) {
    let siblings: Vec<[u8; 32]> = (0..n)
        .map(|i| {
            let mut s = [0u8; 32];
            s[..8].copy_from_slice(&(i as u64).to_le_bytes());
            s[8..16].copy_from_slice(&(i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15).to_le_bytes());
            s[31] = 0xA5;
            s
        })
        .collect();
    let bits: Vec<bool> = (0..n).map(|i| (i * 7 + i / 3) % 5 < 2).collect();
    let mut acc = hash_leaf(devid);
    for (sib, &right) in siblings.iter().zip(&bits) {
        acc = if right { hash_node(sib, &acc) } else { hash_node(&acc, sib) };
    }
    let stored = if leaf_to_root { siblings } else { siblings.into_iter().rev().collect() };
    let proof = DevTreeProof { siblings: stored, leaf_to_root, path_bits: bits };
    (proof.to_bytes(), acc)
}

// ── Holders: a device, its keys and its evidence ───────────────────────────────────────────────────────────────

/// A device whose directory entry a release carries: its register, its AK and AttA, its evidence and the position
/// the evidence proves it at.
#[derive(Clone)]
struct Holder {
    genesis: [u8; 32],
    devid: [u8; 32],
    atta: [u8; 32],
    ak_pk: Vec<u8>,
    ak_sk: Vec<u8>,
    evidence: Vec<u8>,
    position: [u8; 32],
}

fn holder(r: &Root, ak: (&[u8], &[u8]), atta: [u8; 32], devid: [u8; 32], evidence: Vec<u8>, position: [u8; 32]) -> Holder {
    Holder { genesis: r.g, devid, atta, ak_pk: ak.0.to_vec(), ak_sk: ak.1.to_vec(), evidence, position }
}

/// The entry's body: the holder's register, AK and evidence, its other keys from `seed`, at `counter`.
fn entry_body(h: &Holder, counter: u64, seed: u8) -> DirectoryEntryBody {
    DirectoryEntryBody {
        genesis: h.genesis,
        device_id: h.devid,
        ak_public_key: h.ak_pk.clone(),
        att_a: h.atta,
        kyber_public_key: vec![seed; KYBER_PUBLIC_KEY_LEN],
        first_inbox_lock_public_key: vec![seed ^ 0xF1; FIRST_INBOX_LOCK_LEN],
        cell_lock_public_key: vec![seed ^ 0xC1; dsm::owned_cell::CELL_LOCK_LEN],
        counter,
        authority_position: h.position,
        authority_evidence: h.evidence.clone(),
    }
}

/// The length of the entry of `body`, its signature SPX256f's (the signature's bytes do not move its length).
fn entry_len(body: &DirectoryEntryBody) -> usize {
    proto::DeviceDirectoryEntryV1 { body: Some(body.to_proto()), signature: vec![0; SIG_BYTES] }.encode_to_vec().len()
}

fn signed_entry(h: &Holder, body: DirectoryEntryBody) -> Result<Vec<u8>, String> {
    Ok(DirectoryEntry::sign(body, &h.ak_sk).map_err(why("the AK signs its entry"))?.encode())
}

/// `parts`, a stray transition appended whose filler signature brings the entry (at `counter`) to `target` bytes.
fn fill_entry_to(r: &Root, h: &Holder, mut parts: Parts, counter: u64, target: usize, salt: u64) -> Result<Holder, String> {
    let len_of = |p: &Parts| -> usize {
        let mut x = h.clone();
        x.evidence = evidence(r, p);
        entry_len(&entry_body(&x, counter, 0))
    };
    let base = len_of(&parts);
    if base >= target {
        return Err(format!("the parts already make an entry of {base} bytes"));
    }
    parts.transitions.push(stray_transition(r, salt, Vec::new()));
    let mut n = target.saturating_sub(len_of(&parts) + 8);
    for _ in 0..64 {
        let at = parts.transitions.len() - 1;
        parts.transitions[at] = stray_transition(r, salt, filler(n, salt as u8));
        let len = len_of(&parts);
        if len == target {
            let mut x = h.clone();
            x.evidence = evidence(r, &parts);
            return Ok(x);
        }
        n = if len < target { n + (target - len) } else { n - (len - target).min(n) };
    }
    Err("no filler length lands on the target".to_string())
}

// ── Releases ───────────────────────────────────────────────────────────────────────────────────────────────────

fn canonical_set_id() -> Result<[u8; 32], String> {
    Ok(resolve_root_register_profile(NETWORK).map_err(why("the beta profile"))?.storage_set_id)
}

fn reserve_genesis() -> Result<NativeReserveState, String> {
    NativeReserveState::genesis(NETWORK, canonical_set_id()?).map_err(why("R_0"))
}

/// A faucet claimant's release of the payout from `parent` at its next generation, to the holder at `position`,
/// carrying `entry`, signed by the holder's AK.
fn release(h: &Holder, entry: Vec<u8>, parent: &NativeReserveState, position: u64) -> Result<Vec<u8>, String> {
    let generation = parent.generation() + 1;
    let operation_digest = dsm_operation_digest(
        &Operation::FaucetClaim { reserve_id: *parent.reserve_id(), generation }.to_bytes(),
    );
    sign_release(
        &NativeReserveReleaseBody {
            reserve_id: *parent.reserve_id(),
            parent_root: parent.root(),
            generation,
            amount: ERA_FAUCET_PAYOUT,
            recipient_genesis: h.genesis,
            recipient_devid: h.devid,
            recipient_economic_position: position,
            recipient_operation_digest: operation_digest,
            storage_set_id: *parent.storage_set_id(),
            source: ReleaseSource::FaucetClaimant {
                claimant_public_key: h.ak_pk.clone(),
                claimant_att_a: h.atta,
                claimant_directory_entry: entry,
            },
        },
        &h.ak_sk,
    )
    .map_err(|e| format!("Core signs no release: {e}"))
}

/// Core's verdict on `envelope` from `parent`: `establish` from the reserve's genesis at generation 1, otherwise the
/// decode and `release_constructible`.
fn verdict(parent: &NativeReserveState, envelope: &[u8]) -> Result<String, String> {
    if parent.generation() == 0 {
        let mut lineage = ReserveLineage::from_genesis(parent).map_err(|e| e.to_string())?;
        return Ok(match lineage.establish(envelope) {
            Ok(_) => "accepted".into(),
            Err(e) => format!("refused: {e:?}"),
        });
    }
    Ok(match decode_and_verify_release(envelope) {
        Err(e) => format!("refused: {e:?}"),
        Ok(r) => match release_constructible(parent, &r) {
            Ok(_) => "accepted".into(),
            Err(e) => format!("refused: {e:?}"),
        },
    })
}

struct Row {
    name: &'static str,
    release: Vec<u8>,
    entry_len: usize,
    parent: NativeReserveState,
}

fn claimant_entry(envelope: &[u8]) -> Result<Vec<u8>, String> {
    let r = decode_and_verify_release(envelope).map_err(why("the release"))?;
    match r.body.source {
        ReleaseSource::FaucetClaimant { claimant_directory_entry, .. } => Ok(claimant_directory_entry),
    }
}

fn rows() -> Result<Vec<Row>, String> {
    let genesis = reserve_genesis()?;
    let mut out = Vec::new();
    let r = root(0x41)?;
    let at0 = |name: &'static str, h: &Holder, counter: u64, position: u64| -> Result<Row, String> {
        let body = entry_body(h, counter, 0x5C);
        let entry_len = entry_len(&body);
        let entry = signed_entry(h, body)?;
        Ok(Row { name, release: release(h, entry, &genesis, position)?, entry_len, parent: genesis })
    };

    // The wallet's evidence, at every counter width.
    let tree = DeviceTree::single(r.devid);
    let (_, t1, dels, trs) = first_pair(&r, tree.root())?;
    let single_parts = Parts { delegations: dels, transitions: trs, proof: single_proof(&r.devid)?, ak: r.ak_pk.clone(), atta: r.atta };
    let single = holder(&r, (&r.ak_pk, &r.ak_sk), r.atta, r.devid, evidence(&r, &single_parts), t1.digest());
    for (name, counter) in [
        ("c0", 0u64),
        ("c1", 1),
        ("c2", 2),
        ("c127", 127),
        ("c128", 128),
        ("c2p32", 1 << 32),
        ("cmax", u64::MAX),
    ] {
        out.push(at0(name, &single, counter, 1)?);
    }

    // two_a, two_b
    {
        let (pk_b, sk_b) = keypair(0x42)?;
        let atta_b = derive_atta(&r.wallet_seed, &r.g, 1);
        let devid_b = derive_devid(&pk_b, &atta_b);
        let tree = DeviceTree::new(vec![r.devid, devid_b]);
        let (_, t1, dels, trs) = first_pair(&r, tree.root())?;
        for (name, pk, sk, atta, devid) in [
            ("two_a", r.ak_pk.clone(), r.ak_sk.clone(), r.atta, r.devid),
            ("two_b", pk_b.clone(), sk_b.clone(), atta_b, devid_b),
        ] {
            let proof = tree.proof(&devid).ok_or("a device of the tree")?.to_bytes();
            let parts = Parts { delegations: dels.clone(), transitions: trs.clone(), proof, ak: pk.clone(), atta };
            let h = holder(&r, (&pk, &sk), atta, devid, evidence(&r, &parts), t1.digest());
            out.push(at0(name, &h, 1, 1)?);
        }
    }

    // rev
    {
        let mut devices = vec![r.devid];
        devices.extend((1..5u8).map(|i| [0x30 + i; 32]));
        let tree = DeviceTree::new(devices);
        let (_, t1, dels, trs) = first_pair(&r, tree.root())?;
        let mut proof = tree.proof(&r.devid).ok_or("the device is in the tree")?;
        proof.siblings.reverse();
        proof.leaf_to_root = false;
        let parts = Parts { delegations: dels, transitions: trs, proof: proof.to_bytes(), ak: r.ak_pk.clone(), atta: r.atta };
        let h = holder(&r, (&r.ak_pk, &r.ak_sk), r.atta, r.devid, evidence(&r, &parts), t1.digest());
        out.push(at0("rev", &h, 1, 1)?);
    }

    // ladder2: D_0, D_1 (activated at T_1), T_1 under D_0, T_2 under D_1, bound at T_2.
    {
        let tree_root = DeviceTree::single(r.devid).root();
        let (pk1, sk1) = keypair(0x51)?;
        let (d0, t1, mut dels, mut trs) = first_pair(&r, tree_root)?;
        let d0d = d0.digest().map_err(why("D_0"))?;
        let d1 = delegation(&r, 1, &pk1, d0d, t1.digest());
        dels.push(signed_delegation(&r, &d1)?);
        let t2 = transition(&r, t1.digest(), tree_root, 1, d1.digest().map_err(why("D_1"))?);
        trs.push(signed_transition(&t2, &sk1)?);
        let parts = Parts { delegations: dels, transitions: trs, proof: single_proof(&r.devid)?, ak: r.ak_pk.clone(), atta: r.atta };
        let h = holder(&r, (&r.ak_pk, &r.ak_sk), r.atta, r.devid, evidence(&r, &parts), t2.digest());
        out.push(at0("ladder2", &h, 1, 1)?);
    }

    // sibs1, sibs0: the siblings the entry holds beside D_0, T_1 and a filler of at least one byte.
    for (name, leaf_to_root) in [("sibs1", true), ("sibs0", false)] {
        let n = ((ENTRY_CAP - 51_389 - 100_700) * 8) / 257;
        let (proof, tree_root) = long_proof(&r.devid, n, leaf_to_root);
        let (_, t1, dels, trs) = first_pair(&r, tree_root)?;
        let parts = Parts { delegations: dels, transitions: trs, proof, ak: r.ak_pk.clone(), atta: r.atta };
        let base = holder(&r, (&r.ak_pk, &r.ak_sk), r.atta, r.devid, Vec::new(), t1.digest());
        let h = fill_entry_to(&r, &base, parts, 1, ENTRY_CAP, if leaf_to_root { 0x511 } else { 0x510 })?;
        out.push(at0(name, &h, 1, 1)?);
    }

    // tiny: entries never consulted or walked, unsigned, to the entry's cap.
    {
        let tree_root = DeviceTree::single(r.devid).root();
        let (_, t1, mut dels, trs) = first_pair(&r, tree_root)?;
        for i in 0..300u64 {
            let number = if i % 3 == 0 { 1 } else { 2 + i };
            let activation = if i % 3 == 0 { [0x61; 32] } else { t1.digest() };
            let mut parent = [0x62u8; 32];
            parent[..8].copy_from_slice(&i.to_be_bytes());
            let d = delegation(&r, number, &r.ak_pk, parent, activation);
            dels.push(object(d.encode().map_err(why("a delegation"))?, Vec::new()));
        }
        let mut parts = Parts { delegations: dels, transitions: trs, proof: single_proof(&r.devid)?, ak: r.ak_pk.clone(), atta: r.atta };
        let base = holder(&r, (&r.ak_pk, &r.ak_sk), r.atta, r.devid, Vec::new(), t1.digest());
        let len_of = |p: &Parts| {
            let mut x = base.clone();
            x.evidence = evidence(&r, p);
            entry_len(&entry_body(&x, 1, 0))
        };
        let mut salt = 0u64;
        while len_of(&parts) + 400 < ENTRY_CAP {
            parts.transitions.push(stray_transition(&r, 0x1000 + salt, Vec::new()));
            salt += 1;
        }
        let h = fill_entry_to(&r, &base, parts, 1, ENTRY_CAP, 0x7177)?;
        out.push(at0("tiny", &h, 1, 1)?);
    }

    // bigsig, bigsig_cmax, and over (one byte past the cap).
    let bigsig_parts = single_parts.clone();
    let base = holder(&r, (&r.ak_pk, &r.ak_sk), r.atta, r.devid, Vec::new(), t1.digest());
    {
        let h = fill_entry_to(&r, &base, bigsig_parts.clone(), 1, ENTRY_CAP, 0xB16)?;
        out.push(at0("bigsig", &h, 1, 1)?);
        let h = fill_entry_to(&r, &base, bigsig_parts.clone(), u64::MAX, ENTRY_CAP, 0xB17)?;
        out.push(at0("bigsig_cmax", &h, u64::MAX, 1)?);
    }

    // pos0
    out.push(at0("pos0", &single, 1, 0)?);

    // Later generations and wide positions, from the state before each.
    for (name, generation, position) in [
        ("g127", 127u64, 128u64),
        ("g128", 128, 1 << 63),
        ("g16384", 16_384, u64::MAX),
        ("g800m", 800_000_000, 127),
    ] {
        let parent = genesis.at_generation(generation - 1, [0x77; 32]).map_err(why("the state"))?;
        let body = entry_body(&single, 1, 0x5C);
        let entry_len = entry_len(&body);
        let entry = signed_entry(&single, body)?;
        out.push(Row { name, release: release(&single, entry, &parent, position)?, entry_len, parent });
    }

    // Refused rows.
    {
        let h = fill_entry_to(&r, &base, bigsig_parts.clone(), 1, ENTRY_CAP + 1, 0xB18)?;
        out.push(at0("over", &h, 1, 1)?);
    }
    {
        let body = entry_body(&single, 1, 0x5C);
        let entry_len = entry_len(&body);
        let mut e = DirectoryEntry::sign(body, &single.ak_sk).map_err(why("the AK signs"))?;
        e.signature[1000] ^= 1;
        out.push(Row { name: "esig", release: release(&single, e.encode(), &genesis, 1)?, entry_len, parent: genesis });
    }
    {
        let mut row = at0("rsig", &single, 1, 1)?;
        let n = row.release.len();
        row.release[n - 1000] ^= 1;
        out.push(row);
    }
    {
        let mut body = entry_body(&single, 1, 0x5C);
        body.first_inbox_lock_public_key = single.ak_pk.clone();
        let entry_len = entry_len(&body);
        let entry = signed_entry(&single, body)?;
        out.push(Row { name: "lock", release: release(&single, entry, &genesis, 1)?, entry_len, parent: genesis });
    }
    {
        // The counter written out as zero: the AK signs the canonical body (its signing digest re-encodes), the
        // entry's bytes carry 30 00 before the authority position.
        let body = entry_body(&single, 0, 0x5C);
        let canonical = signed_entry(&single, body)?;
        let e = proto::DeviceDirectoryEntryV1::decode(canonical.as_slice()).map_err(why("the entry"))?;
        let b = e.body.ok_or("a body")?.encode_to_vec();
        // Field 7's key is 3a: insert 30 00 before it.
        let at = b.windows(2).position(|w| w == [0x3a, 0x20]).ok_or("field 7")?;
        let written = [&b[..at], &[0x30, 0x00][..], &b[at..]].concat();
        let mut entry = Vec::new();
        entry.push(0x0a);
        prost::encoding::encode_varint(written.len() as u64, &mut entry);
        entry.extend_from_slice(&written);
        entry.push(0x12);
        prost::encoding::encode_varint(e.signature.len() as u64, &mut entry);
        entry.extend_from_slice(&e.signature);
        let entry_len = entry.len();
        out.push(Row { name: "c0written", release: release(&single, entry, &genesis, 1)?, entry_len, parent: genesis });
    }
    {
        let mut parts = single_parts.clone();
        parts.transitions[0].signature[7] ^= 0x40;
        let h = holder(&r, (&r.ak_pk, &r.ak_sk), r.atta, r.devid, evidence(&r, &parts), t1.digest());
        out.push(at0("evbad", &h, 1, 1)?);
    }
    Ok(out)
}

fn put(out: &mut Vec<u8>, name: &str, bytes: &[u8]) -> Result<(), String> {
    out.push(u8::try_from(name.len()).map_err(|e| format!("the name {name}: {e}"))?);
    out.extend_from_slice(name.as_bytes());
    let len = u32::try_from(bytes.len()).map_err(|e| format!("the field {name}: {e}"))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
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

#[test]
fn core_verdicts_on_releases_across_their_range() -> Result<(), String> {
    let rows = rows()?;
    let mut out = Vec::new();
    let names: Vec<&str> = rows.iter().map(|r| r.name).collect();
    put(&mut out, "rows", names.join(",").as_bytes())?;
    let refused = ["over", "esig", "rsig", "lock", "c0written", "evbad"];
    for row in &rows {
        let v = verdict(&row.parent, &row.release)?;
        assert_eq!(v.starts_with("refused"), refused.contains(&row.name), "{}: {v}", row.name);
        if v == "accepted" {
            assert_eq!(claimant_entry(&row.release)?.len(), row.entry_len, "{}: the entry's length", row.name);
        }
        println!("{:12} release {:>7} bytes  entry {:>7} bytes  {v}", row.name, row.release.len(), row.entry_len);
        let mut put = |name: &str, bytes: &[u8]| put(&mut out, &format!("{}_{name}", row.name), bytes);
        put("release", &row.release)?;
        put("entry_len", &(row.entry_len as u64).to_be_bytes())?;
        put("parent_generation", &row.parent.generation().to_be_bytes())?;
        put("parent_predecessor", row.parent.predecessor())?;
        put("verdict", v.as_bytes())?;
    }
    kept_vector("release_range.bin", &out)
}
