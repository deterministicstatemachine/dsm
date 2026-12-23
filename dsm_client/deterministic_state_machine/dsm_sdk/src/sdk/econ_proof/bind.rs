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

/// The carry record's leading bytes: what it is and its layout's version.
pub const CARRY_MAGIC: &[u8] = b"DSM/economic-proof/carry-record/v2";
/// The debit objects record's leading bytes.
pub const OBJECTS_MAGIC: &[u8] = b"DSM/economic-proof/debit-objects/v1";

/// The exact claim and objects of the payer's debit, published as soon as Core admits the debit: the payee reads its
/// credit's inputs from them while the payer is still proving its carry, and proves the credit's one proof once the
/// carry arrives.
#[derive(Clone)]
pub struct DebitObjects {
    pub claim: Vec<u8>,
    pub manifest: Vec<u8>,
    pub witness: Vec<u8>,
    pub successor: Vec<u8>,
    pub authority: Vec<u8>,
}

/// The payer's carry, owing nothing, with the objects of the debit it proves (the payee's credit proof reads the
/// payer's debit from them). The two travel as two records, the objects first.
pub struct Bundle {
    pub carry: Node,
    pub carry_bytes: usize,
    pub objects: DebitObjects,
}

pub fn encode_objects(debit: &RawStep) -> Result<Vec<u8>, String> {
    let mut out = Vec::with_capacity(OBJECTS_MAGIC.len() + debit.claim.len() + 300_000);
    out.extend_from_slice(OBJECTS_MAGIC);
    for field in [
        &debit.claim,
        &debit.manifest,
        &debit.witness,
        &debit.successor,
        &debit.authority,
    ] {
        engine::put(&mut out, field)?;
    }
    Ok(out)
}

pub fn decode_objects(bytes: &[u8]) -> Result<DebitObjects, String> {
    let mut rest = bytes
        .strip_prefix(OBJECTS_MAGIC)
        .ok_or("not a debit objects record")?;
    let mut field = |what: &str| {
        engine::take(&mut rest)
            .map(<[u8]>::to_vec)
            .ok_or(format!("the objects record's {what} is cut short"))
    };
    let claim = field("claim")?;
    let manifest = field("manifest")?;
    let witness = field("witness")?;
    let successor = field("successor evidence")?;
    let authority = field("authority evidence")?;
    if !rest.is_empty() {
        return Err("the objects record has bytes past its last field".into());
    }
    Ok(DebitObjects {
        claim,
        manifest,
        witness,
        successor,
        authority,
    })
}

pub fn encode_carry(carry: &Node) -> Result<Vec<u8>, String> {
    let node = engine::encode_node(carry)?;
    let mut out = Vec::with_capacity(CARRY_MAGIC.len() + 4 + node.len());
    out.extend_from_slice(CARRY_MAGIC);
    engine::put(&mut out, &node)?;
    Ok(out)
}

/// A carry record's carry, with its encoded size. What a published record includes after its carry is Core's to read
/// (`payer_carry::StandsOn`).
pub fn decode_carry(bytes: &[u8]) -> Result<(Node, usize), String> {
    let mut rest = bytes
        .strip_prefix(CARRY_MAGIC)
        .ok_or("not a carry record")?;
    let node = engine::take(&mut rest).ok_or("the carry record is cut short")?;
    if !rest.is_empty() && (engine::take(&mut rest).is_none() || !rest.is_empty()) {
        return Err("the carry record has bytes past its carry and what it includes".into());
    }
    Ok((engine::decode_node(node)?, node.len()))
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
/// terms. Returns the payer's debit as the credit proof reads it. The payee runs the two halves apart, the objects
/// first and the carry once it arrives: [`check_payer_objects`], then [`check_payer_carry`].
pub fn check_payer_bundle(b: &Bundle, n: &NativeDebit) -> Result<RawStep, String> {
    let debit = check_payer_objects(&b.objects, n)?;
    check_payer_carry(&b.carry, n, &debit)?;
    Ok(debit)
}

/// The debit's objects checked against the debit Core accepted, before anything reads them: the claim is the one Core
/// accepted (its reference) at the payer's position and root, and every object is that claim's by address. Returns
/// the payer's debit as the credit proof reads it.
pub fn check_payer_objects(o: &DebitObjects, n: &NativeDebit) -> Result<RawStep, String> {
    if dsm::economic::claim_envelope::economic_root_claim_envelope_digest(&o.claim) != n.claim_ref {
        return Err("the bundle's claim is not the claim Core accepted".into());
    }
    let (claim, _) = vs::econ::claim(&o.claim).map_err(|e| format!("the bundle's claim: {e:?}"))?;
    if claim.genesis != n.genesis
        || claim.device != n.device
        || claim.position != n.position
        || claim.root != n.root
    {
        return Err("the accepted claim names another position".into());
    }
    let inner = dsm::storage_object::immutable_inner;
    use dsm::common::domain_tags as tags;
    if inner(tags::TAG_DSM_ECONOMIC_ADMISSION_MANIFEST, &o.manifest) != claim.manifest_addr {
        return Err("the bundle's manifest is not the accepted claim's".into());
    }
    let manifest = dsm::economic::decode::decode_admission_manifest(&o.manifest)
        .map_err(|e| format!("the bundle's manifest: {e:?}"))?;
    if inner(tags::TAG_DSM_ECONOMIC_TRANSITION_WITNESS_OBJ, &o.witness)
        != manifest.transition_witness_addr
    {
        return Err("the bundle's witness is not the manifest's".into());
    }
    if inner(tags::TAG_DSM_ECONOMIC_AUTHORITY_EVIDENCE, &o.authority)
        != manifest.authority_evidence_addr
    {
        return Err("the bundle's authority evidence is not the manifest's".into());
    }
    match manifest.substrate {
        dsm::economic::claim::AdmissionSubstrate::DsmSuccessor { evidence_addr } => {
            if dsm::economic::successor_evidence::successor_evidence_addr(&o.successor)
                != evidence_addr
            {
                return Err("the bundle's successor evidence is not the manifest's".into());
            }
        }
        dsm::economic::claim::AdmissionSubstrate::OfflineBoundary { .. } => {
            return Err("the accepted debit is not a successor step".into());
        }
    }
    let witness = dsm::economic::decode::decode_transition_witness(&o.witness)
        .map_err(|e| format!("the bundle's witness: {e:?}"))?;
    if witness.post_economic_root != n.root {
        return Err("the accepted witness ends at another root".into());
    }
    Ok(RawStep {
        network: n.network.clone(),
        genesis: n.genesis,
        device: n.device,
        position_prev: n.position.checked_sub(1).ok_or("a debit at position 0")?,
        root_prev: witness.pre_economic_root,
        claim: o.claim.clone(),
        manifest: o.manifest.clone(),
        witness: o.witness.clone(),
        successor: o.successor.clone(),
        authority: o.authority.clone(),
    })
}

/// The payer's carry checked against the debit Core accepted and its objects, already checked
/// ([`check_payer_objects`]): the carry verifies, is a carry owing nothing, of the payer's genesis and device, at the
/// debit's position, from the debit's root before to the payer's post-debit root, names the accepted claim, and gives
/// the source fact recomputed from that debit's terms.
pub fn check_payer_carry(carry: &Node, n: &NativeDebit, debit: &RawStep) -> Result<(), String> {
    let s = discharged_carry(carry, "the payer's")?;
    same("genesis", &s.genesis, &n.genesis)
        .map_err(|e| format!("{e}: a carry of another register"))?;
    same("device", &s.device, &n.device).map_err(|e| format!("{e}: a carry of another device"))?;
    if s.position != n.position {
        return Err(format!(
            "the carry is of position {}, not the debit's {}: a stale carry or another payment's",
            s.position, n.position
        ));
    }
    same("root", &s.root, &n.root)?;
    same("register set", &s.network, &n.set_id)?;
    // The carry names its claim by the digest a register member recognizes it by, `storage_cell::entry_digest`.
    same(
        "claim",
        &s.claim,
        &dsm::storage_cell::entry_digest(&debit.claim),
    )?;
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
    Ok(())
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
        return Err(format!(
            "the carry is of position {}, not the admitted {}",
            s.position, n.position
        ));
    }
    same("root", &s.root, &n.root)?;
    same("claim", &s.claim, &n.claim_entry)?;
    same("register set", &s.network, &n.set_id)?;
    Ok(s)
}
