// SPDX-License-Identifier: Apache-2.0

//! `EconomicRootClaimV1` — the signed carrier a trader writes into one
//! register cell, and the attribution a member checks before storing it.
//!
//! ## The body travels as CCB, not as a proto mirror
//!
//! The envelope carries the body's **exact `0x001B` CCB bytes**. Mirroring the
//! body as a nested proto message would give one object two canonical forms,
//! and the signature covers only one of them — so the two could disagree while
//! both looked well-formed. The envelope is a carrier, not a re-description.
//!
//! ## What a member checks, and what it must not
//!
//! Storage only. A member never runs P0–P6, never validates a transition,
//! never judges economics, and never checks who carries the bytes. It keeps a
//! write at the cell only when the write is a route entry for that cell
//! carrying a claim whose key and AttA derive the trader's device and whose
//! signature verifies under that key (DSM Amendment A41), in arrival order.
//!
//! Recognition protects a trader's cell as well. The cell's coordinate is
//! identity-scoped but derivable by anyone holding a trader's public
//! `(G, DevID, position)`; only
//! an object that proves its own authority for the cell names it, and Core's
//! leader-first read counts nothing else (DSM Amendment A10). A single-root
//! claim carries the trader device's `AttA`: its signature verifies under the
//! key it carries, and `derive_devid(key, AttA)` is the device it names. A
//! conditional claim is the signed `C_q` (SoFi Amendment S20), bound the same
//! way. A claim in the trader's name that the trader never signed, or signed
//! under a key that does not derive the trader's device, is not a rival and
//! not a winner, however early it arrived.

use prost::Message;

use crate::ccb::decode::DecodeError;
use crate::ccb::{class, CcbError, CcbObject};
use crate::economic::claim::EconomicRootClaimBody;
use crate::types::proto as generated;

/// Matches the proto's `dsm_max_len`; prost does not enforce it, so this
/// module does.
const MAX_KEY_OR_SIG_BYTES: usize = 65_535;

/// A claim envelope that decoded strictly and whose signature verified under
/// its own `claimant_public_key`.
///
/// Verifying the signature proves the body was signed by whoever holds that
/// key. It does **not** prove that key is the trader's P0–P6-proven AK —
/// the verifying end establishes that, never a member.
/// **Fields are private, and [`decode_and_verify_economic_root_claim`] is the
/// only thing that builds one.** This type is a CAPABILITY: holding it is the
/// proof that a signature verified, and every consumer takes it on exactly
/// that meaning — `RegisteredEconomicRoot::from_verified_single_root` re-runs
/// no verification, because the argument's existence is the verification.
///
/// Public fields made that meaning unenforced. A caller could write the
/// struct literal from arbitrary bytes and hand the result straight to a
/// consumer that trusts it, which is the anti-flattening invariant defeated
/// one level up: the registered root was made opaque while the capability it
/// consumes stayed forgeable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedEconomicRootClaim {
    body: EconomicRootClaimBody,
    /// The exact bytes the member stores. Retained rather than re-derived: a
    /// byte-different re-encode reads as a different value at a write-once
    /// cell.
    envelope_bytes: Vec<u8>,
}

impl VerifiedEconomicRootClaim {
    /// The body whose signature verified.
    pub fn body(&self) -> &EconomicRootClaimBody {
        &self.body
    }

    /// The exact envelope bytes the signature covered.
    pub fn envelope_bytes(&self) -> &[u8] {
        &self.envelope_bytes
    }
}

/// Why an envelope is not a usable claim.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClaimEnvelopeError {
    /// The envelope did not decode, decoded non-canonically, or a bounded
    /// field was oversized or empty.
    Malformed(&'static str),
    /// The body bytes are not a well-formed `0x001B` object.
    Body(DecodeError),
    /// The signature does not verify over the body under the body's own key.
    SignatureInvalid,
    /// The key and `AttA` the claim carries do not derive the device it
    /// names: `derive_devid(key, AttA) != trader_devid` (DSM Amendment A10).
    KeyIsNotTheNamedDevices,
    /// A bare conditional claim. `C_q` occupies `K_root(q)` only as the `F`
    /// and `P` it derives from (`0x007A`, SoFi Amendment S40).
    UnsignedConditionalClaim,
    /// `C_q` signed on its own (`0x0062`, retired by SoFi Amendment S40): `F`
    /// is the trade's one authorization, and this is nothing anywhere.
    RetiredSignedConditionalClaim,
    /// The `F` and `P` held do not authorize `C_q` for the cell.
    ConditionalClaim(crate::sofi::signature::AuthorizedClaimRefusal),
    /// SPHINCS+ signing failed.
    SignFailed(String),
    /// The body could not be re-encoded to check the signing digest.
    Encode(CcbError),
    /// The envelope's protobuf did not decode.
    Envelope(String),
}

impl core::fmt::Display for ClaimEnvelopeError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Malformed(why) => write!(f, "economic root claim malformed: {why}"),
            Self::Body(e) => write!(f, "economic root claim body: {e}"),
            Self::SignatureInvalid => write!(f, "economic root claim signature invalid"),
            Self::KeyIsNotTheNamedDevices => write!(
                f,
                "economic root claim is signed by a key that, with the AttA it carries, does \
                 not derive the device it names"
            ),
            Self::UnsignedConditionalClaim => write!(
                f,
                "an unsigned conditional claim proves no authority for the cell it names"
            ),
            Self::RetiredSignedConditionalClaim => write!(
                f,
                "a separately signed conditional claim is retired (SoFi Amendment S40)"
            ),
            Self::ConditionalClaim(e) => write!(f, "conditional claim: {e}"),
            Self::SignFailed(e) => write!(f, "economic root claim sign failed: {e}"),
            Self::Encode(e) => write!(f, "economic root claim body not encodable: {e}"),
            Self::Envelope(e) => write!(f, "economic root claim envelope: {e}"),
        }
    }
}

impl std::error::Error for ClaimEnvelopeError {}

/// Decode an `EconomicRootClaimBody` — class `0x001B`, schema 3, strict.
pub fn decode_economic_root_claim_body(bytes: &[u8]) -> Result<EconomicRootClaimBody, DecodeError> {
    use crate::ccb::decode::{invalid, Cursor};
    let mut c = Cursor { b: bytes, i: 0 };
    c.envelope(EconomicRootClaimBody::CLASS, EconomicRootClaimBody::SCHEMA)?;
    let trader_genesis = c.digest32()?;
    let trader_devid = c.digest32()?;
    let economic_position = c.u64()?;
    let post_economic_root = c.digest32()?;
    let admission_manifest_addr = c.digest32()?;
    let root_register_storage_set_id = c.digest32()?;
    let signature_alg = c.u16()?;
    let key_len = c.u32()? as usize;
    let claimant_public_key = c.take(key_len)?.to_vec();
    let claimant_att_a = c.digest32()?;
    let parent_claim_ref = c.digest32()?;
    if c.i != bytes.len() {
        return Err(DecodeError::TrailingBytes {
            extra: bytes.len() - c.i,
        });
    }
    // Through the validating constructor, so a declared algorithm and a
    // mis-sized key are refused on the way in rather than carried.
    EconomicRootClaimBody::new(
        trader_genesis,
        trader_devid,
        economic_position,
        post_economic_root,
        admission_manifest_addr,
        root_register_storage_set_id,
        signature_alg,
        &claimant_public_key,
        claimant_att_a,
        parent_claim_ref,
    )
    .map_err(invalid)
}

/// Build and sign an envelope. The caller retains the returned bytes and
/// replays them verbatim on every retry.
pub fn sign_economic_root_claim(
    body: &EconomicRootClaimBody,
    claimant_secret_key: &[u8],
) -> Result<Vec<u8>, ClaimEnvelopeError> {
    let body_ccb = body.encode().map_err(ClaimEnvelopeError::Encode)?;
    let digest = body.signing_digest().map_err(ClaimEnvelopeError::Encode)?;
    let signature = crate::crypto::sphincs::sphincs_sign(claimant_secret_key, &digest)
        .map_err(|e| ClaimEnvelopeError::SignFailed(e.to_string()))?;
    Ok(generated::EconomicRootClaimV1 {
        body_ccb,
        claimant_signature: signature,
    }
    .encode_to_vec())
}

/// Strictly decode an envelope, require the body's `claimant_public_key`
/// with its `AttA` to derive the device the claim names (DSM Amendment A10),
/// and verify its signature under that key. The derivation, a hash, is
/// checked first, so a claim under any other key costs no verification.
///
/// Refuses anything that does not re-encode to exactly the input bytes:
/// unknown fields, duplicates and non-canonical encodings all fail that
/// comparison. At a write-once cell, a byte-different encoding of "the same"
/// claim is a different value, so tolerating one would mean a member could
/// accept a claim that can never be final at the cell.
pub fn decode_and_verify_economic_root_claim(
    envelope_bytes: &[u8],
) -> Result<VerifiedEconomicRootClaim, ClaimEnvelopeError> {
    if envelope_bytes.is_empty() {
        return Err(ClaimEnvelopeError::Malformed("empty envelope"));
    }
    let env = generated::EconomicRootClaimV1::decode(envelope_bytes)
        .map_err(|_| ClaimEnvelopeError::Malformed("envelope does not decode"))?;
    if env.body_ccb.is_empty() || env.body_ccb.len() > MAX_KEY_OR_SIG_BYTES {
        return Err(ClaimEnvelopeError::Malformed("body_ccb length"));
    }
    if env.claimant_signature.is_empty() || env.claimant_signature.len() > MAX_KEY_OR_SIG_BYTES {
        return Err(ClaimEnvelopeError::Malformed("signature length"));
    }
    let reencoded = generated::EconomicRootClaimV1 {
        body_ccb: env.body_ccb.clone(),
        claimant_signature: env.claimant_signature.clone(),
    }
    .encode_to_vec();
    if reencoded != envelope_bytes {
        return Err(ClaimEnvelopeError::Malformed("envelope is not canonical"));
    }

    let body = decode_economic_root_claim_body(&env.body_ccb).map_err(ClaimEnvelopeError::Body)?;
    // The body must round-trip to the exact carried bytes. Otherwise the
    // signature covers a digest over bytes nobody will recompute the same way.
    let body_reencoded = body.encode().map_err(ClaimEnvelopeError::Encode)?;
    if body_reencoded != env.body_ccb {
        return Err(ClaimEnvelopeError::Malformed("body_ccb is not canonical"));
    }

    // The claim proves its own authority for the cell it names: a key that
    // does not derive the named device signs nothing that names that device's
    // cell, however valid the signature.
    if crate::core::identity::genesis_v2::derive_devid(
        &body.claimant_public_key,
        &body.claimant_att_a,
    ) != body.trader_devid
    {
        return Err(ClaimEnvelopeError::KeyIsNotTheNamedDevices);
    }
    let digest = body.signing_digest().map_err(ClaimEnvelopeError::Encode)?;
    let ok = crate::crypto::sphincs::sphincs_verify(
        &body.claimant_public_key,
        &digest,
        &env.claimant_signature,
    )
    .map_err(|_| ClaimEnvelopeError::SignatureInvalid)?;
    if !ok {
        return Err(ClaimEnvelopeError::SignatureInvalid);
    }
    Ok(VerifiedEconomicRootClaim {
        body,
        envelope_bytes: envelope_bytes.to_vec(),
    })
}

/// `H_dom(DSM/economic-root-claim-envelope/v1, exact envelope bytes)` — the
/// digest a register member stores beside the bytes and returns in a refused
/// response, so a loser can tell "someone else holds this cell" from "someone
/// holds MY exact bytes" without fetching them.
pub fn economic_root_claim_envelope_digest(envelope_bytes: &[u8]) -> [u8; 32] {
    let mut h = crate::crypto::blake3::dsm_domain_hasher(
        crate::common::domain_tags::TAG_DSM_ECONOMIC_ROOT_CLAIM_ENVELOPE,
    );
    h.update(envelope_bytes);
    *h.finalize().as_bytes()
}

/// Whether the class this module decodes is the one the registry names.
/// Kept as a compile-time-adjacent assertion so a class renumbering cannot
/// silently retarget the decoder.
const _: () = assert!(EconomicRootClaimBody::CLASS == class::ECONOMIC_ROOT_CLAIM_BODY);

// ── The register cell holds ONE claim, of ONE kind ──────────────────────────

/// What a register cell at `K_root(p)` holds, decoded by its own class.
///
/// A position is either ordinary or conditional, and the two are not
/// interchangeable:
///
/// - [`Self::SingleRoot`] registers ONE root, signed by its claimant.
/// - [`Self::ConditionalSofi`] is `C_q`: it commits TWO roots and has selected
///   **neither**. It is not "a claim whose root is not handy" — it is a claim
///   that has not chosen, and no amount of fetching changes that. Only the
///   route's resolution does.
///
/// **There is deliberately no accessor that returns "the" root.** A union with
/// an infallible `post_economic_root()` would have to pick a branch for the
/// conditional arm, and picking `realize_root` is exactly the flattening that
/// makes every downstream Merkle proof succeed against a branch the lineage
/// never took. Callers that need a concrete root must match, and the
/// conditional arm gives them a refusal naming the fulfillment it is waiting
/// on — see [`Self::single_root`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegisteredEconomicClaim {
    /// The ordinary claim: one root, one signature, one manifest.
    SingleRoot(VerifiedEconomicRootClaim),
    /// `C_q` — a conditional SoFi position. Carries no `post_economic_root`
    /// FIELD, so there is nothing for a caller to read by mistake. With it,
    /// the storage-cell entry digest of the exact value it was read from,
    /// `F` under its one signature and `P`: what the next claim, or the next
    /// `P`, names as its parent (DSM Amendment A48).
    ConditionalSofi(crate::sofi::wire::SofiResolutionClaim, [u8; 32]),
}

/// Why a claim cannot supply a concrete root.
///
/// Not an error about the claim's validity: the claim is authentic, present,
/// and has not chosen. It names the fulfillment whose resolution decides.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClaimIsConditional {
    pub economic_position: u64,
    pub fulfillment_id: [u8; 32],
}

impl core::fmt::Display for ClaimIsConditional {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "the claim at position {} is conditional on fulfillment {}: it commits \
             two roots and has selected neither",
            self.economic_position,
            crate::utils::text_id::encode_base32_crockford(&self.fulfillment_id)
        )
    }
}

impl std::error::Error for ClaimIsConditional {}

impl RegisteredEconomicClaim {
    /// The trader whose position this is, from whichever arm.
    pub fn trader(&self) -> ([u8; 32], [u8; 32]) {
        match self {
            Self::SingleRoot(c) => (c.body().trader_genesis, c.body().trader_devid),
            Self::ConditionalSofi(c, _) => (c.genesis, c.device_id),
        }
    }

    /// The position this claim occupies. Both kinds share one counter space,
    /// which is why the position can never discriminate between them.
    pub fn economic_position(&self) -> u64 {
        match self {
            Self::SingleRoot(c) => c.body().economic_position,
            Self::ConditionalSofi(c, _) => c.position,
        }
    }

    /// The single-root claim, or a refusal naming what it is conditional on.
    ///
    /// THE ONLY WAY to a concrete registered root. A conditional claim cannot
    /// be coerced through here at any resolution state: resolving `C_q` is the
    /// lineage's job (`sofi::lineage::advance_resolved`), not a decoder's, and
    /// a resolved position's usable root arrives as a `ValidatedEconomicRoot`
    /// rather than as a re-reading of these bytes (P15-10: `C_q` is recomputed
    /// from `(P, F)`, never read from the register).
    pub fn single_root(&self) -> Result<&VerifiedEconomicRootClaim, ClaimIsConditional> {
        match self {
            Self::SingleRoot(c) => Ok(c),
            Self::ConditionalSofi(c, _) => Err(ClaimIsConditional {
                economic_position: c.position,
                fulfillment_id: c.fulfillment_id,
            }),
        }
    }
}

/// The trader and economic position a registered claim names, read from its
/// bytes before any signature is verified: what lets a reader drop a claim
/// naming another cell for the cost of a decode (SA-25). Bytes that decode as
/// neither kind of claim are refused with why. It establishes nothing about
/// the claim.
pub fn registered_claim_coordinates(
    cell_bytes: &[u8],
) -> Result<([u8; 32], [u8; 32], u64), ClaimEnvelopeError> {
    let leading_class =
        (cell_bytes.len() >= 2).then(|| u16::from_be_bytes([cell_bytes[0], cell_bytes[1]]));
    if leading_class == Some(class::SOFI_AUTHORIZED_RESOLUTION_CLAIM) {
        let held = crate::sofi::wire::AuthorizedSofiResolutionClaim::decode(cell_bytes)
            .map_err(ClaimEnvelopeError::Body)?;
        let (_, precommit) = crate::sofi::publication::recognize_precommit(held.precommit())
            .map_err(ClaimEnvelopeError::Body)?;
        let fulfillment = crate::sofi::wire::SignedSofiObject::decode(held.fulfillment())
            .map_err(ClaimEnvelopeError::Body)?;
        let fulfillment = crate::sofi::wire::TraderFulfillmentBody::decode(fulfillment.body_ccb())
            .map_err(ClaimEnvelopeError::Body)?;
        return Ok((
            *precommit.genesis(),
            *precommit.device_id(),
            fulfillment.position(),
        ));
    }
    let env = generated::EconomicRootClaimV1::decode(cell_bytes)
        .map_err(|e| ClaimEnvelopeError::Envelope(e.to_string()))?;
    let body = decode_economic_root_claim_body(&env.body_ccb).map_err(ClaimEnvelopeError::Body)?;
    Ok((
        body.trader_genesis,
        body.trader_devid,
        body.economic_position,
    ))
}

/// Decode a register cell into whichever claim it holds, **by class**.
///
/// The two kinds are distinguishable at the first two bytes: a conditional
/// claim is a CCB object and leads with its class envelope, while a
/// single-root claim is a `EconomicRootClaimV1` protobuf and never does. So
/// this peeks the class and dispatches, exactly as `ParentClaimRef::at` does
/// for the wire union — it does not try one decoder and fall back to the
/// other, because "whichever parses" is not a canonical rule.
///
/// Both arms prove authority from the bytes in hand (DSM Amendment A10). The
/// conditional arm is `F` and the `P` it names (SoFi Amendment S40): `F`'s
/// one signature, its key's derivation of `P`'s device and `P`'s identity
/// are checked, and the body it yields is `C_q = derive(P, F)`, the claim
/// every reader compares. A bare `C_q`, and a `C_q` signed on its own, are
/// refused by name.
pub fn decode_registered_economic_claim(
    cell_bytes: &[u8],
) -> Result<RegisteredEconomicClaim, ClaimEnvelopeError> {
    if cell_bytes.is_empty() {
        return Err(ClaimEnvelopeError::Malformed("empty envelope"));
    }
    let leading_class =
        (cell_bytes.len() >= 2).then(|| u16::from_be_bytes([cell_bytes[0], cell_bytes[1]]));
    if leading_class == Some(class::SOFI_RESOLUTION_CLAIM) {
        return Err(ClaimEnvelopeError::UnsignedConditionalClaim);
    }
    if leading_class == Some(crate::ccb::burned_class::SOFI_SIGNED_RESOLUTION_CLAIM) {
        return Err(ClaimEnvelopeError::RetiredSignedConditionalClaim);
    }
    if leading_class == Some(class::SOFI_AUTHORIZED_RESOLUTION_CLAIM) {
        let authorized = crate::sofi::signature::authorized_resolution_claim(cell_bytes)
            .map_err(ClaimEnvelopeError::ConditionalClaim)?;
        return Ok(RegisteredEconomicClaim::ConditionalSofi(
            authorized.claim,
            crate::storage_cell::entry_digest(cell_bytes),
        ));
    }
    decode_and_verify_economic_root_claim(cell_bytes).map(RegisteredEconomicClaim::SingleRoot)
}

/// A device as a genesis makes one, for tests that build register claims:
/// its id is `derive_devid(AK, AttA)` (DSM Amendment A10), so the claims it
/// signs name its own cells and nothing else.
#[cfg(test)]
pub(crate) mod device_fixture {
    use crate::ccb::genesis::sigalg::SPHINCS_PLUS_SPX256F as ALG;
    use crate::sofi::wire::{
        AttemptEntry, AuthorizedSofiResolutionClaim, ParentClaimRef, PrecommitLeg,
        SofiResolutionClaim, TraderFulfillmentBody, TraderPrecommitBody,
    };
    use crate::types::error::DsmError;

    pub(crate) struct Device {
        pub(crate) pk: Vec<u8>,
        pub(crate) sk: Vec<u8>,
        pub(crate) att_a: [u8; 32],
        pub(crate) devid: [u8; 32],
    }

    pub(crate) fn device(att_a: [u8; 32]) -> Result<Device, DsmError> {
        let (pk, sk) = crate::crypto::sphincs::generate_sphincs_keypair()?;
        let devid = crate::core::identity::genesis_v2::derive_devid(&pk, &att_a);
        Ok(Device {
            pk,
            sk,
            att_a,
            devid,
        })
    }

    /// The trade of `shape`'s trader at `shape.position` under `signer`'s
    /// key and `att_a`: its `P` at the position before, naming `shape`'s
    /// genesis, device and roots, and the `F` naming that `P`. Its
    /// `fulfillment_id` is `F`'s own; the shape's is not read.
    pub(crate) fn trade(
        shape: &SofiResolutionClaim,
        signer: &Device,
        att_a: [u8; 32],
    ) -> Result<(TraderPrecommitBody, TraderFulfillmentBody), DsmError> {
        let wire = |e: crate::sofi::wire::SofiWireError| DsmError::invalid_operation(e.to_string());
        let vault = [0x33; 32];
        let p = TraderPrecommitBody::new(
            shape.genesis,
            shape.device_id,
            shape.position - 1,
            ParentClaimRef::SingleRoot {
                claim_ref: [0x30; 32],
            },
            [0x36; 32],
            vec![PrecommitLeg {
                vault_id: vault,
                parent_root: [0x37; 32],
                setup_ref: [0x38; 32],
            }],
            shape.realize_root,
            shape.void_root,
            [0x39; 32],
            ALG,
            &signer.pk,
        )
        .map_err(wire)?;
        let f = TraderFulfillmentBody::new(
            crate::sofi::derive::precommit_id(&p),
            vec![[0x32; 32]],
            vec![AttemptEntry {
                vault_id: vault,
                attempt: 0,
            }],
            shape.position,
            ALG,
            &signer.pk,
            att_a,
        )
        .map_err(wire)?;
        Ok((p, f))
    }

    /// `F` and `P` as `K_root(q)` holds them, `F` under `signature`.
    pub(crate) fn held_under_signature(
        p: &TraderPrecommitBody,
        f: &TraderFulfillmentBody,
        signature: &[u8],
    ) -> Result<Vec<u8>, DsmError> {
        let wire = |e: crate::sofi::wire::SofiWireError| DsmError::invalid_operation(e.to_string());
        let f_bytes = crate::sofi::publication::Publication::Fulfillment { body: f, signature }
            .object_bytes()
            .map_err(wire)?;
        Ok(AuthorizedSofiResolutionClaim::new(f_bytes, p.encode())
            .map_err(wire)?
            .encode())
    }

    /// `F` and `P` as `K_root(q)` holds them, `F` signed under `sk`, the
    /// trade's one signature (SoFi Amendment S40).
    pub(crate) fn held(
        p: &TraderPrecommitBody,
        f: &TraderFulfillmentBody,
        sk: &[u8],
    ) -> Result<Vec<u8>, DsmError> {
        let signature = crate::crypto::sphincs::sphincs_sign(
            sk,
            &crate::sofi::derive::fulfillment_signing_digest(f),
        )?;
        held_under_signature(p, f, &signature)
    }

    /// What `K_root(q)` holds for `shape`'s trade by the device it names,
    /// and the `C_q` derived from it.
    pub(crate) fn conditional_claim(
        shape: SofiResolutionClaim,
        d: &Device,
    ) -> Result<(Vec<u8>, SofiResolutionClaim), DsmError> {
        let (p, f) = trade(&shape, d, d.att_a)?;
        Ok((
            held(&p, &f, &d.sk)?,
            crate::sofi::derive::resolution_claim(&p, &f),
        ))
    }

    /// What `K_root(q)` holds for `shape`'s trade, signed by the device it
    /// names.
    pub(crate) fn signed_conditional(
        shape: SofiResolutionClaim,
        d: &Device,
    ) -> Result<Vec<u8>, DsmError> {
        Ok(conditional_claim(shape, d)?.0)
    }

    /// A trade naming `shape`'s device, its `P` committing `signer`'s key
    /// and its `F` signed under that key and the given `AttA`: the object a
    /// squatter would try to place.
    pub(crate) fn signed_by(
        shape: SofiResolutionClaim,
        signer: &Device,
        att_a: [u8; 32],
    ) -> Result<Vec<u8>, DsmError> {
        let (p, f) = trade(&shape, signer, att_a)?;
        held(&p, &f, &signer.sk)
    }
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)] // test asserts; a failure here is the signal
mod tests {
    use super::*;
    use crate::ccb::genesis::sigalg::SPHINCS_PLUS_SPX256F as ALG;
    use crate::economic::claim::EconomicRootClaimBody;
    use crate::sofi::wire::SofiResolutionClaim;

    use super::device_fixture::{device, Device};
    use crate::sofi::publication::FulfillmentRefusal;
    use crate::sofi::signature::AuthorizedClaimRefusal;

    fn conditional(device_id: [u8; 32]) -> SofiResolutionClaim {
        SofiResolutionClaim {
            genesis: [0x11; 32],
            device_id,
            position: 7,
            fulfillment_id: [0xF1; 32],
            realize_root: [0xA1; 32],
            void_root: [0xB1; 32],
        }
    }

    /// What `K_root(q)` holds for the trade of the device it names (SoFi
    /// Amendment S40).
    fn signed_conditional(d: &Device) -> Vec<u8> {
        super::device_fixture::signed_conditional(conditional(d.devid), d).unwrap()
    }

    /// The `C_q` derived from what [`signed_conditional`] holds.
    fn derived(d: &Device) -> SofiResolutionClaim {
        super::device_fixture::conditional_claim(conditional(d.devid), d)
            .unwrap()
            .1
    }

    /// The refusal of an `F` whose key does not derive the device `P` names.
    fn not_the_named_device() -> Result<RegisteredEconomicClaim, ClaimEnvelopeError> {
        Err(ClaimEnvelopeError::ConditionalClaim(
            AuthorizedClaimRefusal::Fulfillment(FulfillmentRefusal::NotThisCell),
        ))
    }

    fn conditional_signed_by(
        claim: SofiResolutionClaim,
        signer: &Device,
        att_a: [u8; 32],
    ) -> Vec<u8> {
        super::device_fixture::signed_by(claim, signer, att_a).unwrap()
    }

    fn root_body(
        trader_devid: [u8; 32],
        signer: &Device,
        att_a: [u8; 32],
        position: u64,
    ) -> EconomicRootClaimBody {
        EconomicRootClaimBody::new(
            [0x11; 32],
            trader_devid,
            position,
            [0xC0; 32],
            [0xD0; 32],
            [0x77; 32],
            ALG,
            &signer.pk,
            att_a,
            crate::economic::lineage::activation_parent(),
        )
        .unwrap()
    }

    /// A conditional cell decodes AS a conditional claim — by class, not by
    /// "whichever decoder happens to parse" — and yields the derived `C_q`
    /// derived from its trader's `F` and `P` (SoFi Amendment S40).
    #[test]
    fn a_conditional_cell_decodes_by_class() {
        let d = device([0xA7; 32]).unwrap();
        let cell = signed_conditional(&d);
        let decoded = decode_registered_economic_claim(&cell).unwrap();
        assert_eq!(
            decoded,
            RegisteredEconomicClaim::ConditionalSofi(
                derived(&d),
                crate::storage_cell::entry_digest(&cell)
            ),
            "the cell holds C_q and says so"
        );
        assert_eq!(decoded.economic_position(), 7);
        assert_eq!(decoded.trader(), ([0x11; 32], d.devid));
    }

    /// DSM Amendment A10 / SoFi Amendment S20: an object that can occupy a
    /// root position proves its own authority for it. A bare `C_q` carries
    /// none, so it names no cell, whoever wrote it first.
    #[test]
    fn an_unsigned_conditional_claim_names_no_cell() {
        let d = device([0xA7; 32]).unwrap();
        assert_eq!(
            decode_registered_economic_claim(&conditional(d.devid).encode()),
            Err(ClaimEnvelopeError::UnsignedConditionalClaim)
        );
        let k_root =
            crate::economic::register::economic_root_register_key(&[0x11; 32], &d.devid, 7);
        assert!(crate::economic::register::root_claim_naming(
            &conditional(d.devid).encode(),
            &k_root
        )
        .is_none());
    }

    /// SoFi Amendment S40: a `C_q` signed on its own is a burned class. A
    /// cell holding one names nothing and is refused by name, whatever
    /// follows the class.
    #[test]
    fn a_separately_signed_conditional_claim_is_retired() {
        let d = device([0xA7; 32]).unwrap();
        let mut retired = crate::ccb::burned_class::SOFI_SIGNED_RESOLUTION_CLAIM
            .to_be_bytes()
            .to_vec();
        retired.extend_from_slice(&signed_conditional(&d)[2..]);
        assert_eq!(
            decode_registered_economic_claim(&retired),
            Err(ClaimEnvelopeError::RetiredSignedConditionalClaim)
        );
        let k_root =
            crate::economic::register::economic_root_register_key(&[0x11; 32], &d.devid, 7);
        assert!(crate::economic::register::root_claim_naming(&retired, &k_root).is_none());
    }

    /// A trade naming the victim's device, its `F` signed under another
    /// device's key — with that device's own `AttA`, or with the victim's —
    /// does not derive the victim's device id, so it names no cell.
    #[test]
    fn a_conditional_claim_signed_by_another_device_names_no_cell() {
        let victim = device([0xA7; 32]).unwrap();
        let squatter = device([0x5A; 32]).unwrap();
        let k_root =
            crate::economic::register::economic_root_register_key(&[0x11; 32], &victim.devid, 7);
        for att_a in [squatter.att_a, victim.att_a] {
            let squat = conditional_signed_by(conditional(victim.devid), &squatter, att_a);
            assert_eq!(
                decode_registered_economic_claim(&squat),
                not_the_named_device()
            );
            assert!(crate::economic::register::root_claim_naming(&squat, &k_root).is_none());
        }
        // And the victim's own C_q names the cell.
        assert!(crate::economic::register::root_claim_naming(
            &signed_conditional(&victim),
            &k_root
        )
        .is_some());
    }

    /// A single-root claim naming the victim's device, signed under another
    /// device's key with a valid signature, does not derive the victim's
    /// device id, so it is refused and names no cell.
    #[test]
    fn a_root_claim_under_a_key_that_does_not_derive_the_named_device_names_no_cell() {
        let victim = device([0xA7; 32]).unwrap();
        let squatter = device([0x5A; 32]).unwrap();
        let k_root =
            crate::economic::register::economic_root_register_key(&[0x11; 32], &victim.devid, 4);
        for att_a in [squatter.att_a, victim.att_a] {
            let squat = sign_economic_root_claim(
                &root_body(victim.devid, &squatter, att_a, 4),
                &squatter.sk,
            )
            .unwrap();
            assert_eq!(
                decode_and_verify_economic_root_claim(&squat),
                Err(ClaimEnvelopeError::KeyIsNotTheNamedDevices)
            );
            assert!(crate::economic::register::root_claim_naming(&squat, &k_root).is_none());
        }
        let honest = sign_economic_root_claim(
            &root_body(victim.devid, &victim, victim.att_a, 4),
            &victim.sk,
        )
        .unwrap();
        assert!(crate::economic::register::root_claim_naming(&honest, &k_root).is_some());
    }

    /// `K_root(q)` is derived from the trader's genesis, its device and the
    /// position (SoFi §7.2, §17.4), and a claim names the cell its own
    /// genesis, device and position derive, nothing else. The trader's
    /// honest claim at position 4 names `K_root(G, DevID, 4)`; at the key of
    /// position 5, or of another genesis at position 4, it names nothing.
    ///
    /// MUTATION CONTROL: `economic_root_register_key` without its position,
    /// or without its genesis, turns this red: the claim names the other
    /// position's, or the other genesis's, cell.
    #[test]
    fn a_root_claim_names_only_the_cell_of_its_own_genesis_and_position() {
        use crate::economic::register::{economic_root_register_key, root_claim_naming};
        let trader = device([0xA7; 32]).unwrap();
        let claim = sign_economic_root_claim(
            &root_body(trader.devid, &trader, trader.att_a, 4),
            &trader.sk,
        )
        .unwrap();
        let genesis = [0x11; 32];
        assert!(
            root_claim_naming(
                &claim,
                &economic_root_register_key(&genesis, &trader.devid, 4)
            )
            .is_some(),
            "the claim names its own cell"
        );
        assert!(
            root_claim_naming(
                &claim,
                &economic_root_register_key(&genesis, &trader.devid, 5)
            )
            .is_none(),
            "a claim of position 4 names nothing at position 5's cell"
        );
        assert!(
            root_claim_naming(
                &claim,
                &economic_root_register_key(&[0x22; 32], &trader.devid, 4)
            )
            .is_none(),
            "a claim of one genesis names nothing at another genesis's cell"
        );
    }

    /// Audit SA-25: a register value's key is checked against the device it
    /// names, by hash, before its signature is verified. Each claim below
    /// names the victim under another device's key and would also fail its
    /// signature; the refusal names the derivation, so the SPHINCS+
    /// verification never ran.
    #[test]
    fn a_claim_under_another_devices_key_is_refused_before_its_signature_is_verified() {
        let victim = device([0xA7; 32]).unwrap();
        let squatter = device([0x5A; 32]).unwrap();
        // The signature is the last field of both framings.
        let broken = |mut bytes: Vec<u8>| {
            let last = bytes.len() - 1;
            bytes[last] ^= 0x01;
            bytes
        };
        let squat = broken(
            sign_economic_root_claim(
                &root_body(victim.devid, &squatter, victim.att_a, 4),
                &squatter.sk,
            )
            .unwrap(),
        );
        assert_eq!(
            decode_and_verify_economic_root_claim(&squat),
            Err(ClaimEnvelopeError::KeyIsNotTheNamedDevices)
        );
        // The conditional framing ends with `P`: the broken signature is
        // `F`'s, inside it.
        let (p, f) =
            super::device_fixture::trade(&conditional(victim.devid), &squatter, victim.att_a)
                .unwrap();
        let mut signature = crate::crypto::sphincs::sphincs_sign(
            &squatter.sk,
            &crate::sofi::derive::fulfillment_signing_digest(&f),
        )
        .unwrap();
        let last = signature.len() - 1;
        signature[last] ^= 0x01;
        let squat = super::device_fixture::held_under_signature(&p, &f, &signature).unwrap();
        assert_eq!(
            decode_registered_economic_claim(&squat),
            not_the_named_device()
        );
        // Under the victim's own key the same broken signature is what
        // refuses it.
        let own = broken(
            sign_economic_root_claim(
                &root_body(victim.devid, &victim, victim.att_a, 4),
                &victim.sk,
            )
            .unwrap(),
        );
        assert_eq!(
            decode_and_verify_economic_root_claim(&own),
            Err(ClaimEnvelopeError::SignatureInvalid)
        );
    }

    /// THE ROOT IS NOT AVAILABLE, AND NOT GUESSED. Asking a conditional claim
    /// for a concrete root yields a refusal naming the fulfillment it waits
    /// on — never `realize_root`, which is the flattening that would make
    /// every downstream inclusion proof succeed against an unchosen branch.
    #[test]
    fn a_conditional_claim_refuses_to_supply_a_root() {
        let d = device([0xA7; 32]).unwrap();
        let claim = derived(&d);
        let decoded = decode_registered_economic_claim(&signed_conditional(&d)).unwrap();
        let refusal = decoded.single_root().expect_err("no root is selected");
        assert_eq!(
            refusal,
            ClaimIsConditional {
                economic_position: 7,
                fulfillment_id: claim.fulfillment_id,
            }
        );
        // The message names the fulfillment and NEITHER root.
        let rendered = refusal.to_string();
        assert!(
            rendered.contains(&crate::utils::text_id::encode_base32_crockford(
                &claim.fulfillment_id
            ))
        );
        for root in [claim.realize_root, claim.void_root] {
            assert!(
                !rendered.contains(&crate::utils::text_id::encode_base32_crockford(&root)),
                "a committed root leaked into the refusal: {rendered}"
            );
        }
    }

    /// THE VERIFIED CLAIM IS A CAPABILITY, AND IT CANNOT BE FABRICATED.
    ///
    /// `RegisteredEconomicRoot::from_verified_single_root` re-runs no
    /// signature check — the argument's EXISTENCE is the verification. That
    /// only holds if the argument cannot be conjured, and with public fields
    /// it could: a caller wrote the struct literal from arbitrary bytes and
    /// handed it straight to a consumer that trusts it. Making the registered
    /// root opaque while its input stayed forgeable moved the hole up one
    /// type rather than closing it.
    ///
    /// What this test can assert at runtime is the positive half: the one
    /// construction path runs the signature check and refuses a bad one. The
    /// negative half — that no OTHER path exists — is a visibility property,
    /// and `ci/sofi_validated_root_constructors.sh` is what holds it, because
    /// no runtime test can observe a field becoming public.
    #[test]
    fn the_only_verified_claim_is_one_whose_signature_verified() {
        let d = device([0xA7; 32]).unwrap();
        let body = root_body(d.devid, &d, d.att_a, 4);
        let envelope = sign_economic_root_claim(&body, &d.sk).unwrap();

        // The capability, and it carries exactly what it verified.
        let verified = decode_and_verify_economic_root_claim(&envelope).unwrap();
        assert_eq!(*verified.body(), body);
        assert_eq!(verified.envelope_bytes(), envelope.as_slice());

        // The SAME body under a foreign signature yields no capability. This
        // is the object a fabricator would want, and the only door to it is
        // shut.
        let (_, other_sk) = crate::crypto::sphincs::generate_sphincs_keypair().unwrap();
        let forged = sign_economic_root_claim(&body, &other_sk).unwrap();
        assert_eq!(
            decode_and_verify_economic_root_claim(&forged),
            Err(ClaimEnvelopeError::SignatureInvalid)
        );

        // And a registered root is reachable only through the capability, so
        // the forged envelope produces nothing downstream either.
        let registered =
            crate::economic::register::RegisteredEconomicRoot::from_verified_single_root(
                decode_registered_economic_claim(&envelope)
                    .unwrap()
                    .single_root()
                    .unwrap(),
            );
        assert_eq!(registered.post_economic_root(), [0xC0; 32]);
    }

    /// THE OTHER ARM STILL WORKS, and the two framings cannot be confused.
    ///
    /// A single-root claim is a protobuf envelope; `C_q` is a CCB object
    /// leading with its class. The dispatch is unambiguous for a structural
    /// reason worth stating: the class tag's high byte is `0x00`, and no
    /// canonical protobuf can begin with `0x00` because field number 0 is
    /// illegal. So no valid single-root envelope is ever mistaken for a
    /// conditional claim, and the test asserts that rather than assuming it.
    #[test]
    fn a_single_root_envelope_still_decodes_as_a_single_root() {
        let d = device([0xA7; 32]).unwrap();
        let body = root_body(d.devid, &d, d.att_a, 9);
        let envelope = sign_economic_root_claim(&body, &d.sk).unwrap();

        // It cannot be read as either conditional class, structurally.
        for conditional_class in [
            class::SOFI_RESOLUTION_CLAIM,
            class::SOFI_AUTHORIZED_RESOLUTION_CLAIM,
        ] {
            assert_ne!(
                u16::from_be_bytes([envelope[0], envelope[1]]),
                conditional_class,
                "a protobuf envelope cannot lead with a CCB class tag"
            );
        }
        assert_ne!(envelope[0], 0x00, "protobuf field number 0 is illegal");

        match decode_registered_economic_claim(&envelope).unwrap() {
            RegisteredEconomicClaim::SingleRoot(v) => {
                assert_eq!(*v.body(), body);
                assert_eq!(v.envelope_bytes(), envelope);
                // And this arm DOES supply a root — the union did not make the
                // ordinary path fallible for everyone.
                assert_eq!(
                    decode_registered_economic_claim(&envelope)
                        .unwrap()
                        .single_root()
                        .unwrap()
                        .body
                        .post_economic_root,
                    [0xC0; 32]
                );
            }
            other => panic!("a signed single-root envelope must decode as one, got {other:?}"),
        }

        // A tampered envelope is still refused by signature, through the union.
        let mut tampered = envelope.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(decode_registered_economic_claim(&tampered).is_err());
    }

    /// Bytes that are neither a canonical held `F` and `P` nor a canonical
    /// single-root envelope are refused, and a truncated conditional claim
    /// does not fall through to the proto decoder: class dispatch commits to
    /// one reading.
    #[test]
    fn a_malformed_cell_does_not_fall_through_to_the_other_decoder() {
        assert!(decode_registered_economic_claim(&[]).is_err());
        let d = device([0xA7; 32]).unwrap();
        let mut truncated = signed_conditional(&d);
        truncated.pop();
        match decode_registered_economic_claim(&truncated) {
            Err(ClaimEnvelopeError::ConditionalClaim(AuthorizedClaimRefusal::DoesNotDecode(_))) => {
            }
            other => panic!("a truncated claim must fail AS a conditional claim, got {other:?}"),
        }
        // Trailing bytes are not tolerated either — a write-once cell holds
        // exactly one canonical value.
        let mut trailing = signed_conditional(&d);
        trailing.push(0x00);
        assert!(decode_registered_economic_claim(&trailing).is_err());
    }
}
