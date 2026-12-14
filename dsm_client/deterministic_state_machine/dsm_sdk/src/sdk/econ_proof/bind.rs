// SPDX-License-Identifier: MIT OR Apache-2.0

//! A carry bound to the exact native transfer (owner's addition 3, 2026-12-13): the payer's bundle (its carry and the
//! exact objects of the debit it proves), checked by the payee against the debit Core has just natively accepted, and
//! each device's own new carry checked against its own native post-state. A valid carry of another payment, a stale
//! earlier carry of the same payer and a carry of another device are each refused here.
//!
//! The native side is what this device holds without the bundle: the payer's genesis, device and debit position from
//! its own admitted credit's witness, and the payer's root and accepted claim at that position from the state Core
//! kept of the payer when it validated the debit. Every object in the bundle is bound to that claim by address before
//! anything reads it.

use super::engine::{self, Node, RawStep, D32};
use econ_aggregation::{EconomicKind, EconomicStatement};
use econ_vault_step as vs;

/// The bundle's leading bytes: what it is and its layout's version.
pub const BUNDLE_MAGIC: &[u8] = b"DSM/economic-proof/carry-bundle/v1";

/// What the payer publishes: its carry, owing nothing, and the exact claim and objects of the debit it proves (the
/// payee's credit proof reads the payer's debit from them).
pub struct Bundle {
    pub carry: Node,
    pub carry_bytes: usize,
    pub claim: Vec<u8>,
    pub manifest: Vec<u8>,
    pub witness: Vec<u8>,
    pub successor: Vec<u8>,
    pub authority: Vec<u8>,
}

pub fn encode_bundle(carry: &Node, debit: &RawStep) -> Result<Vec<u8>, String> {
    let node = engine::encode_node(carry)?;
    let mut out = Vec::with_capacity(BUNDLE_MAGIC.len() + node.len() + debit.claim.len() + 300_000);
    out.extend_from_slice(BUNDLE_MAGIC);
    for field in [&node[..], &debit.claim, &debit.manifest, &debit.witness, &debit.successor, &debit.authority] {
        engine::put(&mut out, field)?;
    }
    Ok(out)
}

pub fn decode_bundle(bytes: &[u8]) -> Result<Bundle, String> {
    let mut rest = bytes.strip_prefix(BUNDLE_MAGIC).ok_or("not a carry bundle")?;
    let mut field = |what: &str| engine::take(&mut rest).map(<[u8]>::to_vec).ok_or(format!("the bundle's {what} is cut short"));
    let node = field("carry")?;
    let claim = field("claim")?;
    let manifest = field("manifest")?;
    let witness = field("witness")?;
    let successor = field("successor evidence")?;
    let authority = field("authority evidence")?;
    if !rest.is_empty() {
        return Err("the bundle has bytes past its last field".into());
    }
    Ok(Bundle { carry: engine::decode_node(&node)?, carry_bytes: node.len(), claim, manifest, witness, successor, authority })
}

/// What this device's native acceptance holds of the payer's debit, independently of the bundle.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativeDebit {
    /// The network as the SDK commits it, and the register set's id this device uses.
    pub network: Vec<u8>,
    pub set_id: D32,
    /// From this device's own admitted credit's witness.
    pub genesis: D32,
    pub device: D32,
    pub position: u64,
    /// From the state Core kept of the payer at `position`.
    pub root: D32,
    pub claim_ref: D32,
}

fn is_zero(d: &D32) -> bool {
    d.iter().all(|b| *b == 0)
}

/// A carry's statement, if it is a carry owing nothing.
fn discharged_carry(node: &Node, whose: &str) -> Result<EconomicStatement, String> {
    if !engine::verify(node) {
        return Err(format!("{whose} carry does not verify"));
    }
    let s = engine::statement(node).ok_or(format!("{whose} proof states nothing"))?;
    if s.kind != EconomicKind::Carry {
        return Err(format!("{whose} proof is a {:?}, not a carry", s.kind));
    }
    if !is_zero(&s.owed) {
        return Err(format!("{whose} carry still owes facts"));
    }
    Ok(s)
}

fn same(what: &str, carry: &D32, native: &D32) -> Result<(), String> {
    if carry == native {
        Ok(())
    } else {
        Err(format!(
            "the carry's {what} is not the native one (carry {}, native {})",
            crate::util::text_id::encode_base32_crockford(carry),
            crate::util::text_id::encode_base32_crockford(native)
        ))
    }
}

/// The payer's bundle checked against the debit Core accepted: the carry verifies, is a carry owing nothing, of the
/// payer's genesis and device, at the debit's position, with the payer's post-debit root and the accepted claim; every
/// object is the accepted claim's by address; the source fact the carry gives is the one recomputed from that debit's
/// terms. Returns the payer's debit as the credit proof reads it.
pub fn check_payer_bundle(b: &Bundle, n: &NativeDebit) -> Result<RawStep, String> {
    let s = discharged_carry(&b.carry, "the payer's")?;
    same("genesis", &s.genesis, &n.genesis).map_err(|e| format!("{e}: a carry of another register"))?;
    same("device", &s.device, &n.device).map_err(|e| format!("{e}: a carry of another device"))?;
    if s.position != n.position {
        return Err(format!(
            "the carry is of position {}, not the debit's {}: a stale carry or another payment's",
            s.position, n.position
        ));
    }
    same("root", &s.root, &n.root)?;
    same("register set", &s.network, &n.set_id)?;
    // The claim: the bundle's envelope is the one Core accepted (its reference), and the carry names it (a carry
    // names its claim by the digest a register member recognizes it by, `storage_cell::entry_digest`).
    if dsm::economic::claim_envelope::economic_root_claim_envelope_digest(&b.claim) != n.claim_ref {
        return Err("the bundle's claim is not the claim Core accepted".into());
    }
    same("claim", &s.claim, &dsm::storage_cell::entry_digest(&b.claim))?;

    // The objects, each the accepted claim's by address.
    let (claim, _) = vs::econ::claim(&b.claim).map_err(|e| format!("the bundle's claim: {e:?}"))?;
    if claim.genesis != n.genesis || claim.device != n.device || claim.position != n.position || claim.root != n.root {
        return Err("the accepted claim names another position".into());
    }
    let inner = dsm::storage_object::immutable_inner;
    use dsm::common::domain_tags as tags;
    if inner(tags::TAG_DSM_ECONOMIC_ADMISSION_MANIFEST, &b.manifest) != claim.manifest_addr {
        return Err("the bundle's manifest is not the accepted claim's".into());
    }
    let manifest = dsm::economic::decode::decode_admission_manifest(&b.manifest)
        .map_err(|e| format!("the bundle's manifest: {e:?}"))?;
    if inner(tags::TAG_DSM_ECONOMIC_TRANSITION_WITNESS_OBJ, &b.witness) != manifest.transition_witness_addr {
        return Err("the bundle's witness is not the manifest's".into());
    }
    if inner(tags::TAG_DSM_ECONOMIC_AUTHORITY_EVIDENCE, &b.authority) != manifest.authority_evidence_addr {
        return Err("the bundle's authority evidence is not the manifest's".into());
    }
    match manifest.substrate {
        dsm::economic::claim::AdmissionSubstrate::DsmSuccessor { evidence_addr } => {
            if dsm::economic::successor_evidence::successor_evidence_addr(&b.successor) != evidence_addr {
                return Err("the bundle's successor evidence is not the manifest's".into());
            }
        }
        dsm::economic::claim::AdmissionSubstrate::OfflineBoundary { .. } => {
            return Err("the accepted debit is not a successor step".into());
        }
    }
    let witness = dsm::economic::decode::decode_transition_witness(&b.witness)
        .map_err(|e| format!("the bundle's witness: {e:?}"))?;
    if witness.post_economic_root != n.root {
        return Err("the accepted witness ends at another root".into());
    }
    let debit = RawStep {
        network: n.network.clone(),
        genesis: n.genesis,
        device: n.device,
        position_prev: n.position.checked_sub(1).ok_or("a debit at position 0")?,
        root_prev: witness.pre_economic_root,
        claim: b.claim.clone(),
        manifest: b.manifest.clone(),
        witness: b.witness.clone(),
        successor: b.successor.clone(),
        authority: b.authority.clone(),
    };
    same("root before", &s.root_prev, &debit.root_prev)?;

    // The source fact, recomputed from the debit's own terms.
    let inputs = debit.inputs()?;
    let step = vs::econ::debit_step(&inputs).map_err(|e| format!("the accepted debit: {e:?}"))?;
    let terms = vs::econ_program::credit_terms(&step, debit.position_prev, &debit.root_prev);
    let given = vs::credit_facts::source(&s.network, &s.genesis, &s.device, s.position, &s.anchors);
    let owed = vs::credit_facts::source(&n.set_id, &n.genesis, &n.device, n.position, &terms);
    if given != owed {
        return Err("the carry's source fact is not the one this debit's terms give".into());
    }
    Ok(debit)
}

/// What this device's native acceptance holds of its own position.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NativeOwn {
    pub set_id: D32,
    pub genesis: D32,
    pub device: D32,
    pub position: u64,
    pub root: D32,
    /// The entry digest (`storage_cell::entry_digest`) of the claim envelope admitted at `position`.
    pub claim_entry: D32,
}

/// This device's own new carry checked against its native post-state.
pub fn check_own_carry(node: &Node, n: &NativeOwn) -> Result<EconomicStatement, String> {
    let s = discharged_carry(node, "this device's")?;
    same("genesis", &s.genesis, &n.genesis)?;
    same("device", &s.device, &n.device)?;
    if s.position != n.position {
        return Err(format!("the carry is of position {}, not the admitted {}", s.position, n.position));
    }
    same("root", &s.root, &n.root)?;
    same("claim", &s.claim, &n.claim_entry)?;
    same("register set", &s.network, &n.set_id)?;
    Ok(s)
}
