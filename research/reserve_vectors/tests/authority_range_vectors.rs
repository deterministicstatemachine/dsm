// SPDX-License-Identifier: Apache-2.0

//! Authority evidence across the range Core accepts, built with DSM Core's public producers and given Core's verdict.
//!
//! Core's `verify_authority_evidence` (`economic/authority_evidence.rs`) decodes the evidence strictly (prost, then
//! re-encode equality) and resolves it with `resolve_owner_authority_at_position` (`core/identity/authority_resolver.rs`):
//! the delegations are a bag indexed by number, consulted lazily (a number is examined only when some entry at it
//! claims an activation the chain has resolved); the transitions a bag grouped by predecessor, folded from the
//! sentinel to the bound position, forks and ambiguity refused only on walked edges; the device's inclusion proof any
//! sibling count, either order. Entries no walk reads must still decode. The one bound on the evidence's length is the
//! store's, `storage_object::MAX_IMMUTABLE_PAYLOAD_BYTES` (1,048,576 bytes).
//!
//! ## The vector (`vectors/authority_range.bin`)
//!
//! Each field is its name's length (one byte), its name, its length (four bytes, big-endian), its bytes. `rows` once
//! (the row names, comma separated), then for each row, every field prefixed `{row}_`: `evidence`, `genesis`,
//! `device`, `position`, and `verdict`: Core's `verify_authority_evidence` of the evidence for that genesis, device
//! and position, `accepted` or `refused: ` and Core's words.
//!
//! Accepted rows:
//! - `single`: one delegation, one transition, the device alone in its tree (the wallet's layout).
//! - `two_a`, `two_b`: one identity of two devices, the evidence of each: its own key and attestation, its own
//!   inclusion proof (one sibling) in the tree both are in.
//! - `rev`: a device of a five-device tree, its inclusion proof stored root to leaf (flag 0).
//! - `ladder5`, `ladder3`: delegations D_0, D_1 (activated at T_1), D_2 (at T_3), transitions T_1..T_5, each signed
//!   by the key of the delegation applicable at it; identical duplicates of D_0 and T_2; a D_3 activated at T_5 and
//!   a D_7, never consulted, with no signature and a signature that verifies nothing; a T_6 after T_5, never walked.
//!   Bound at T_5 and at T_3 (where D_2 is never consulted, and T_4..T_6 never walked).
//! - `chain20`: twenty consulted signed objects, five delegations and fifteen transitions, at the cap.
//! - `sibs1`, `sibs0`: an inclusion proof of as many siblings as the cap holds, leaf to root and root to leaf.
//! - `tiny`: as many entries as the cap holds, every one but D_0 and T_1 unsigned and never consulted or walked.
//! - `bigsig`: an entry never walked whose signature fills the evidence to the cap.
//!
//! Refused rows: `fork` (two transitions extend the sentinel), `retro` (D_1 activates at the sentinel), `retired`
//! (T_2 signed by D_0's key and bound to D_0 after D_1 activated at T_1), `dupsig` (a copy of T_1 whose signature
//! differs in one byte), `k1bad` (D_1 activated at T_1 with a signature that verifies nothing), `over` (`chain20`
//! with one byte more than the cap: Core's resolver accepts it; the store holds no such object, see below).
//!
//! `over` is the one row whose verdict is not the store's: `verify_authority_evidence` itself bounds no length. Its
//! verdict is Core's resolver's; its length is past what any member stores or any reader takes.
//!
//! With `DSM_WRITE_RESERVE_VECTORS` set a run writes the vector; without it a run compares with the kept file.

use prost::Message;

use dsm::ccb::{
    delegation_genesis_sentinel, role, sigalg, transition_genesis_sentinel, DeviceTreeRootTransition,
    GenesisParamsV3, RootProgressionDelegation,
};
use dsm::common::device_tree::{hash_leaf, hash_node, DevTreeProof, DeviceTree};
use dsm::core::identity::genesis_v2::{derive_atta, derive_devid, genesis_authority_policy_hash};
use dsm::core::identity::genesis_v3::derive_genesis_v3_self_attested;
use dsm::crypto::sphincs::{generate_keypair_from_seed, sphincs_sign, SphincsVariant};
use dsm::economic::authority_evidence::verify_authority_evidence;
use dsm::types::proto;

const NETWORK: &[u8] = b"dsm-testnet";
const CAP: usize = 1_048_576;

fn why<E: std::fmt::Debug>(what: &'static str) -> impl Fn(E) -> String {
    move |e| format!("{what}: {e:?}")
}

/// An identity's genesis: its parameters, its root key, its first device.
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

/// A key pair of its own, for a delegation or a second device.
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

/// A delegation signed by the root key.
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

/// A transition signed by `sk`.
fn signed_transition(t: &DeviceTreeRootTransition, sk: &[u8]) -> Result<proto::SignedAuthorityObjectV1, String> {
    Ok(object(t.encode(), sphincs_sign(sk, &t.signing_digest()).map_err(why("a delegate signs"))?))
}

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

/// A transition no walk reaches: its predecessor is no transition's digest, its bytes a deterministic filler.
fn stray_transition(r: &Root, salt: u64, signature: Vec<u8>) -> proto::SignedAuthorityObjectV1 {
    let mut pred = [0x5Au8; 32];
    pred[..8].copy_from_slice(&salt.to_be_bytes());
    let t = transition(r, pred, [0x11; 32], salt, [0x22; 32]);
    object(t.encode(), signature)
}

/// A signature of `n` bytes that verifies nothing.
fn filler(n: usize, salt: u8) -> Vec<u8> {
    (0..n).map(|i| (i as u8).wrapping_mul(31).wrapping_add(salt)).collect()
}

/// `parts` with one more never-walked transition whose signature brings the evidence to exactly `CAP` bytes.
fn fill_to_cap(r: &Root, mut parts: Parts, salt: u64) -> Result<Vec<u8>, String> {
    let base = evidence(r, &parts).len();
    if base >= CAP {
        return Err(format!("the parts already hold {base} bytes"));
    }
    parts.transitions.push(stray_transition(r, salt, Vec::new()));
    // The signature's length moves the lengths' varints too: search the length that lands on the cap.
    let mut n = CAP.saturating_sub(evidence(r, &parts).len() + 8);
    for _ in 0..64 {
        let at = parts.transitions.len() - 1;
        parts.transitions[at] = stray_transition(r, salt, filler(n, salt as u8));
        let len = evidence(r, &parts).len();
        if len == CAP {
            return Ok(evidence(r, &parts));
        }
        n = if len < CAP { n + (CAP - len) } else { n - (len - CAP).min(n) };
    }
    Err("no filler length lands on the cap".to_string())
}

fn verdict(ev: &[u8], g: &[u8; 32], devid: &[u8; 32], position: &[u8; 32]) -> String {
    match verify_authority_evidence(ev, g, devid, position) {
        Ok(facts) if facts.network_id == NETWORK => "accepted".to_string(),
        Ok(_) => "refused: another network".to_string(),
        Err(e) => format!("refused: {e}"),
    }
}

struct Row {
    name: &'static str,
    evidence: Vec<u8>,
    genesis: [u8; 32],
    device: [u8; 32],
    position: [u8; 32],
}

/// The plain identity's first delegation and transition over `tree_root`, and their objects.
fn first_pair(r: &Root, tree_root: [u8; 32]) -> Result<(RootProgressionDelegation, DeviceTreeRootTransition, Vec<proto::SignedAuthorityObjectV1>, Vec<proto::SignedAuthorityObjectV1>), String> {
    let d0 = delegation(r, 0, &r.ak_pk, delegation_genesis_sentinel(), transition_genesis_sentinel());
    let t1 = transition(r, transition_genesis_sentinel(), tree_root, 0, d0.digest().map_err(why("D_0"))?);
    let dels = vec![signed_delegation(r, &d0)?];
    let trs = vec![signed_transition(&t1, &r.ak_sk)?];
    Ok((d0, t1, dels, trs))
}

fn single_proof(devid: &[u8; 32]) -> Result<Vec<u8>, String> {
    Ok(DeviceTree::single(*devid).proof(devid).ok_or("the device is in its own tree")?.to_bytes())
}

/// An inclusion proof of `n` siblings for `devid`, either order, and the root it folds to.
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
    // Fold in the order Core verifies: leaf level first, bit i with the i-th sibling of that order.
    let mut acc = hash_leaf(devid);
    for (sib, &right) in siblings.iter().zip(&bits) {
        acc = if right { hash_node(sib, &acc) } else { hash_node(&acc, sib) };
    }
    let stored = if leaf_to_root { siblings } else { siblings.into_iter().rev().collect() };
    let proof = DevTreeProof { siblings: stored, leaf_to_root, path_bits: bits };
    (proof.to_bytes(), acc)
}

fn rows() -> Result<Vec<Row>, String> {
    let mut out = Vec::new();
    let r = root(0x41)?;

    // single
    {
        let tree = DeviceTree::single(r.devid);
        let (_, t1, dels, trs) = first_pair(&r, tree.root())?;
        let parts = Parts { delegations: dels, transitions: trs, proof: single_proof(&r.devid)?, ak: r.ak_pk.clone(), atta: r.atta };
        out.push(Row { name: "single", evidence: evidence(&r, &parts), genesis: r.g, device: r.devid, position: t1.digest() });
    }

    // two_a, two_b
    {
        let (pk_b, _) = keypair(0x42)?;
        let atta_b = derive_atta(&r.wallet_seed, &r.g, 1);
        let devid_b = derive_devid(&pk_b, &atta_b);
        let tree = DeviceTree::new(vec![r.devid, devid_b]);
        let (_, t1, dels, trs) = first_pair(&r, tree.root())?;
        for (name, pk, atta, devid) in [("two_a", r.ak_pk.clone(), r.atta, r.devid), ("two_b", pk_b.clone(), atta_b, devid_b)] {
            let proof = tree.proof(&devid).ok_or("a device of the tree")?.to_bytes();
            let parts = Parts { delegations: dels.clone(), transitions: trs.clone(), proof, ak: pk, atta };
            out.push(Row { name, evidence: evidence(&r, &parts), genesis: r.g, device: devid, position: t1.digest() });
        }
    }

    // rev: five devices, the proof stored root to leaf
    {
        let mut devices = vec![r.devid];
        devices.extend((1..5u8).map(|i| [0x30 + i; 32]));
        let tree = DeviceTree::new(devices);
        let (_, t1, dels, trs) = first_pair(&r, tree.root())?;
        let mut proof = tree.proof(&r.devid).ok_or("the device is in the tree")?;
        assert!(proof.leaf_to_root && proof.siblings.len() == 3, "a three-level proof, leaf to root");
        proof.siblings.reverse();
        proof.leaf_to_root = false;
        let parts = Parts { delegations: dels, transitions: trs, proof: proof.to_bytes(), ak: r.ak_pk.clone(), atta: r.atta };
        out.push(Row { name: "rev", evidence: evidence(&r, &parts), genesis: r.g, device: r.devid, position: t1.digest() });
    }

    // ladder5, ladder3
    {
        let tree_root = DeviceTree::single(r.devid).root();
        let (pk1, sk1) = keypair(0x51)?;
        let (pk2, sk2) = keypair(0x52)?;
        let d0 = delegation(&r, 0, &r.ak_pk, delegation_genesis_sentinel(), transition_genesis_sentinel());
        let d0d = d0.digest().map_err(why("D_0"))?;
        let t1 = transition(&r, transition_genesis_sentinel(), tree_root, 1, d0d);
        let d1 = delegation(&r, 1, &pk1, d0d, t1.digest());
        let d1d = d1.digest().map_err(why("D_1"))?;
        let t2 = transition(&r, t1.digest(), tree_root, 2, d1d);
        let t3 = transition(&r, t2.digest(), tree_root, 5, d1d);
        let d2 = delegation(&r, 2, &pk2, d1d, t3.digest());
        let d2d = d2.digest().map_err(why("D_2"))?;
        let t4 = transition(&r, t3.digest(), tree_root, 6, d2d);
        let t5 = transition(&r, t4.digest(), tree_root, 9, d2d);
        let d3 = delegation(&r, 3, &pk1, d2d, t5.digest());
        let d7 = delegation(&r, 7, &pk2, [0x77; 32], [0x78; 32]);
        let t6 = transition(&r, t5.digest(), tree_root, 10, d2d);
        let o_d0 = signed_delegation(&r, &d0)?;
        let o_t2 = signed_transition(&t2, &sk1)?;
        let dels = vec![
            o_d0.clone(),
            object(d7.encode().map_err(why("D_7"))?, Vec::new()),
            signed_delegation(&r, &d2)?,
            object(d3.encode().map_err(why("D_3"))?, filler(301, 3)),
            signed_delegation(&r, &d1)?,
            o_d0,
        ];
        let trs = vec![
            signed_transition(&t4, &sk2)?,
            signed_transition(&t1, &r.ak_sk)?,
            o_t2.clone(),
            object(t6.encode(), filler(97, 6)),
            signed_transition(&t5, &sk2)?,
            signed_transition(&t3, &sk1)?,
            o_t2,
        ];
        let parts = Parts { delegations: dels, transitions: trs, proof: single_proof(&r.devid)?, ak: r.ak_pk.clone(), atta: r.atta };
        let ev = evidence(&r, &parts);
        out.push(Row { name: "ladder5", evidence: ev.clone(), genesis: r.g, device: r.devid, position: t5.digest() });
        out.push(Row { name: "ladder3", evidence: ev, genesis: r.g, device: r.devid, position: t3.digest() });
    }

    // chain20: five delegations, fifteen transitions, at the cap
    let chain20 = {
        let tree_root = DeviceTree::single(r.devid).root();
        let keys: Vec<(Vec<u8>, Vec<u8>)> = std::iter::once(Ok((r.ak_pk.clone(), r.ak_sk.clone())))
            .chain((1..5u8).map(|i| keypair(0x60 + i)))
            .collect::<Result<_, _>>()?;
        // D_j activates at T_{3j} (j >= 1): T_1..T_3 under D_0, T_4..T_6 under D_1, ..., T_13..T_15 under D_4.
        let mut dels = Vec::new();
        let mut trs = Vec::new();
        let mut parent = delegation_genesis_sentinel();
        let mut pred = transition_genesis_sentinel();
        let mut current: Option<RootProgressionDelegation> = None;
        let mut tdigests = Vec::new();
        for i in 1..=15usize {
            let j = (i - 1) / 3;
            if (i - 1) % 3 == 0 {
                let activation = if j == 0 { transition_genesis_sentinel() } else { tdigests[3 * j - 1] };
                let d = delegation(&r, j as u64, &keys[j].0, parent, activation);
                parent = d.digest().map_err(why("a delegation"))?;
                dels.push(signed_delegation(&r, &d)?);
                current = Some(d);
            }
            let d = current.as_ref().ok_or("a delegation")?;
            let t = transition(&r, pred, tree_root, 100 + 7 * i as u64, d.digest().map_err(why("a delegation"))?);
            trs.push(signed_transition(&t, &keys[j].1)?);
            pred = t.digest();
            tdigests.push(pred);
        }
        let parts = Parts { delegations: dels, transitions: trs, proof: single_proof(&r.devid)?, ak: r.ak_pk.clone(), atta: r.atta };
        let ev = fill_to_cap(&r, parts, 0xC20)?;
        out.push(Row { name: "chain20", evidence: ev.clone(), genesis: r.g, device: r.devid, position: pred });
        (ev, pred)
    };

    // sibs1, sibs0
    for (name, leaf_to_root) in [("sibs1", true), ("sibs0", false)] {
        // The siblings the cap holds beside D_0, T_1 and a filler of at least one byte.
        let n = ((CAP - 100_600) * 8) / 257;
        let (proof, tree_root) = long_proof(&r.devid, n, leaf_to_root);
        let (_, t1, dels, trs) = first_pair(&r, tree_root)?;
        let parts = Parts { delegations: dels, transitions: trs, proof, ak: r.ak_pk.clone(), atta: r.atta };
        let ev = fill_to_cap(&r, parts, if leaf_to_root { 0x511 } else { 0x510 })?;
        out.push(Row { name, evidence: ev, genesis: r.g, device: r.devid, position: t1.digest() });
    }

    // tiny: entries never consulted or walked, unsigned, to the cap
    {
        let tree_root = DeviceTree::single(r.devid).root();
        let (_, t1, mut dels, mut trs) = first_pair(&r, tree_root)?;
        // Delegations numbered 1 (the number after the ladder's top) activating on no walked digest, and numbered
        // past it activating anywhere; transitions off no walked edge.
        for i in 0..1500u64 {
            let number = if i % 3 == 0 { 1 } else { 2 + i };
            let activation = if i % 3 == 0 { [0x61; 32] } else { t1.digest() };
            let mut parent = [0x62u8; 32];
            parent[..8].copy_from_slice(&i.to_be_bytes());
            let d = delegation(&r, number, &r.ak_pk, parent, activation);
            dels.push(object(d.encode().map_err(why("a delegation"))?, Vec::new()));
        }
        let mut parts = Parts { delegations: dels, transitions: Vec::new(), proof: single_proof(&r.devid)?, ak: r.ak_pk.clone(), atta: r.atta };
        parts.transitions.append(&mut trs);
        let mut salt = 0u64;
        while evidence(&r, &parts).len() + 400 < CAP {
            parts.transitions.push(stray_transition(&r, 0x1000 + salt, Vec::new()));
            salt += 1;
        }
        let ev = fill_to_cap(&r, parts, 0x7177)?;
        out.push(Row { name: "tiny", evidence: ev, genesis: r.g, device: r.devid, position: t1.digest() });
    }

    // bigsig
    {
        let tree_root = DeviceTree::single(r.devid).root();
        let (_, t1, dels, trs) = first_pair(&r, tree_root)?;
        let parts = Parts { delegations: dels, transitions: trs, proof: single_proof(&r.devid)?, ak: r.ak_pk.clone(), atta: r.atta };
        let ev = fill_to_cap(&r, parts, 0xB16)?;
        out.push(Row { name: "bigsig", evidence: ev, genesis: r.g, device: r.devid, position: t1.digest() });
    }

    // Refused rows.
    let tree_root = DeviceTree::single(r.devid).root();
    let proof = single_proof(&r.devid)?;
    let plain = |dels, trs| Parts { delegations: dels, transitions: trs, proof: proof.clone(), ak: r.ak_pk.clone(), atta: r.atta };
    {
        // fork: two transitions extend the sentinel
        let (d0, t1, dels, mut trs) = first_pair(&r, tree_root)?;
        let other = transition(&r, transition_genesis_sentinel(), [0x99; 32], 0, d0.digest().map_err(why("D_0"))?);
        trs.push(signed_transition(&other, &r.ak_sk)?);
        out.push(Row { name: "fork", evidence: evidence(&r, &plain(dels, trs)), genesis: r.g, device: r.devid, position: t1.digest() });
    }
    {
        // retro: D_1 activates at the sentinel
        let (pk1, _) = keypair(0x51)?;
        let (d0, t1, mut dels, trs) = first_pair(&r, tree_root)?;
        let d1 = delegation(&r, 1, &pk1, d0.digest().map_err(why("D_0"))?, transition_genesis_sentinel());
        dels.push(signed_delegation(&r, &d1)?);
        out.push(Row { name: "retro", evidence: evidence(&r, &plain(dels, trs)), genesis: r.g, device: r.devid, position: t1.digest() });
    }
    {
        // retired: T_2 under D_0 after D_1 activated at T_1
        let (pk1, _) = keypair(0x51)?;
        let (d0, t1, mut dels, mut trs) = first_pair(&r, tree_root)?;
        let d0d = d0.digest().map_err(why("D_0"))?;
        let d1 = delegation(&r, 1, &pk1, d0d, t1.digest());
        dels.push(signed_delegation(&r, &d1)?);
        let t2 = transition(&r, t1.digest(), tree_root, 1, d0d);
        trs.push(signed_transition(&t2, &r.ak_sk)?);
        out.push(Row { name: "retired", evidence: evidence(&r, &plain(dels, trs)), genesis: r.g, device: r.devid, position: t2.digest() });
    }
    {
        // dupsig: a copy of T_1 whose signature differs in one byte
        let (_, t1, dels, mut trs) = first_pair(&r, tree_root)?;
        let mut copy = trs[0].clone();
        copy.signature[1000] ^= 1;
        trs.push(copy);
        out.push(Row { name: "dupsig", evidence: evidence(&r, &plain(dels, trs)), genesis: r.g, device: r.devid, position: t1.digest() });
    }
    {
        // k1bad: D_1 activated at T_1, consulted before T_2, its signature verifying nothing
        let (pk1, sk1) = keypair(0x51)?;
        let (d0, t1, mut dels, mut trs) = first_pair(&r, tree_root)?;
        let d1 = delegation(&r, 1, &pk1, d0.digest().map_err(why("D_0"))?, t1.digest());
        let mut o = signed_delegation(&r, &d1)?;
        o.signature[7] ^= 0x40;
        dels.push(o);
        let t2 = transition(&r, t1.digest(), tree_root, 1, d1.digest().map_err(why("D_1"))?);
        trs.push(signed_transition(&t2, &sk1)?);
        out.push(Row { name: "k1bad", evidence: evidence(&r, &plain(dels, trs)), genesis: r.g, device: r.devid, position: t2.digest() });
    }
    {
        // over: chain20 one byte past the cap (a longer filler signature)
        let (ev, position) = chain20;
        let decoded = proto::AuthorityEvidenceV1::decode(ev.as_slice()).map_err(why("chain20"))?;
        let mut longer = decoded.clone();
        let last = longer.transitions.len() - 1;
        longer.transitions[last].signature.push(0xEE);
        let bytes = longer.encode_to_vec();
        assert_eq!(bytes.len(), CAP + 1, "one byte past the cap");
        out.push(Row { name: "over", evidence: bytes, genesis: r.g, device: r.devid, position });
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
fn core_verdicts_on_authority_evidence_across_its_range() -> Result<(), String> {
    let rows = rows()?;
    let mut out = Vec::new();
    let names: Vec<&str> = rows.iter().map(|r| r.name).collect();
    put(&mut out, "rows", names.join(",").as_bytes())?;
    for row in &rows {
        let v = verdict(&row.evidence, &row.genesis, &row.device, &row.position);
        let refused = ["fork", "retro", "retired", "dupsig", "k1bad"].contains(&row.name);
        assert_eq!(v.starts_with("refused"), refused, "{}: {v}", row.name);
        if !refused {
            assert!(row.evidence.len() <= CAP || row.name == "over", "{}: {} bytes", row.name, row.evidence.len());
        }
        println!("{:8} {:>9} bytes  {v}", row.name, row.evidence.len());
        let mut put = |name: &str, bytes: &[u8]| put(&mut out, &format!("{}_{name}", row.name), bytes);
        put("evidence", &row.evidence)?;
        put("genesis", &row.genesis)?;
        put("device", &row.device)?;
        put("position", &row.position)?;
        put("verdict", v.as_bytes())?;
    }
    kept_vector("authority_range.bin", &out)
}
