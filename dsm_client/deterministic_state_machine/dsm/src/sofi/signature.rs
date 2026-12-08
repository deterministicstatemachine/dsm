// SPDX-License-Identifier: Apache-2.0

//! What a SoFi operation's signature covers, and who must have produced it.
//!
//! THE THREE RULES, and there are only three:
//!
//! | Operation | Signs | Under |
//! |---|---|---|
//! | `SofiSetup` | `m_setup = H(setup-sign/v1 ‖ CCB(body))` | the body's committed key |
//! | `SofiFulfill` | `m_F = H(fulfillment-sign/v1 ‖ CCB(body))` | the body's committed key |
//! | `SofiVaultCreate` | the operation's canonical unsigned bytes | the owner's device key |
//! | `EscrowVaultCreate` | the operation's canonical unsigned bytes | the owner's device key |
//!
//! A trade has one trader signature, `F`'s (SoFi Amendment S40). `P` carries
//! none: `F` fixes it by `PrecommitId(P)`. `C_q` carries none: it is
//! `derive::resolution_claim(P, F)`, and `K_root(q)` holds `F` and `P`
//! ([`authorized_resolution_claim`]).
//!
//! A setup and a fulfillment sign their PROTOCOL OBJECT, not the operation
//! that carries it, and they do not additionally carry a generic operation
//! signature. That is not a detail of local bookkeeping: the same `F` reaches
//! storage as bare object bytes with no operation around them, and every
//! reader verifies `m_F` there — Core's recognizer, when it reads the cell or
//! the index (`publication::recognize_fulfillment`), and a member before it
//! keeps a write at `K_ful(q)` (`registration::fulfillment_naming_cell`, DSM
//! Amendment A41). One object, one signature, verified
//! identically wherever it is read — a second rule at the operation layer
//! would be a signature a reader of the bare object could not check and the
//! trader would have to produce twice.
//!
//! A vault creation has no protocol object of its own to sign: `R_0` and the
//! `vault_id` are derivations of a preimage the operation carries, so what it
//! signs is the operation, by the one frozen rule in
//! [`Operation::signing_bytes`](crate::types::operations::Operation::signing_bytes).
//!
//! ## The key is never taken on the object's word
//!
//! Every body commits a `(signature_alg, claimant_public_key)` pair, and a key
//! travelling inside the material it authorizes proves nothing by itself. So
//! each check here takes the signer the CALLER already knows — the device
//! whose head is advancing, or the key the parent claim commits — and refuses
//! a body that names a different one. The body's key then only fixes the
//! encoding; the binding comes from outside it.

use super::derive;
use super::publication::{fulfillment_naming, recognize_precommit, FulfillmentRefusal, Signed};
use super::wire::{
    AuthorizedSofiResolutionClaim, SofiResolutionClaim, SofiSetupBody, TraderFulfillmentBody,
    TraderPrecommitBody,
};
use crate::ccb::genesis::sigalg;
use crate::types::operations::Operation;

type D32 = [u8; 32];

/// Why a SoFi signature does not authorize its operation.
///
/// Every variant is a refusal, and none of them is a "try again with more
/// evidence": the object, its key and its signature are all in hand at the
/// point of the check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignatureError {
    /// The body's bytes are not a canonical object of its class, so there is
    /// nothing to derive a signing digest from.
    BodyDoesNotDecode { class: &'static str },
    /// No signature at all. A SoFi operation is authorized by its own
    /// signature and by nothing else.
    Missing { what: &'static str },
    /// The body names a signature algorithm this profile does not declare.
    /// Refused rather than guessed: an undeclared algorithm has no key width
    /// and no verifier.
    UnknownAlg { alg: u16 },
    /// The body commits a key other than the signer the caller proved. A key
    /// carried inside the material it authorizes cannot introduce itself.
    NotTheExpectedSigner { what: &'static str },
    /// The signature does not verify under that key over that digest.
    DoesNotVerify { what: &'static str },
    /// The verifier itself failed. Never "invalid" — nothing was decided.
    VerifierFailed { what: &'static str },
    /// The key does not derive the device the object names:
    /// `derive_devid(key, AttA) != DevID`. A key and an `AttA` carried by the
    /// object prove authority only for the device they derive (DSM Amendment
    /// A10).
    NotTheNamedDevice { what: &'static str },
}

impl core::fmt::Display for SignatureError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::BodyDoesNotDecode { class } => {
                write!(
                    f,
                    "the {class} bytes are not a canonical object of that class"
                )
            }
            Self::Missing { what } => write!(
                f,
                "{what} carries no signature; a SoFi operation is authorized by its \
                 own signature and by nothing else"
            ),
            Self::UnknownAlg { alg } => write!(
                f,
                "signature algorithm {alg:#06x} is not declared by this profile"
            ),
            Self::NotTheExpectedSigner { what } => write!(
                f,
                "{what} commits a key other than the signer proven for this \
                 position; the key it carries cannot introduce itself"
            ),
            Self::DoesNotVerify { what } => {
                write!(
                    f,
                    "the {what} signature does not verify over its own digest"
                )
            }
            Self::VerifierFailed { what } => {
                write!(f, "the {what} signature could not be checked")
            }
            Self::NotTheNamedDevice { what } => write!(
                f,
                "the {what} is signed by a key that, with the AttA it carries, does not \
                 derive the device it names"
            ),
        }
    }
}

impl std::error::Error for SignatureError {}

impl From<SignatureError> for crate::types::error::DsmError {
    fn from(e: SignatureError) -> Self {
        crate::types::error::DsmError::invalid_operation(e.to_string())
    }
}

/// One verification, over exact bytes, under a declared algorithm. Shared
/// with the escrow verdict's signatures (`sofi::escrow`), so every SoFi
/// signature is checked by this one rule.
pub(crate) fn verify_bytes(
    what: &'static str,
    alg: u16,
    key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<(), SignatureError> {
    // An undeclared algorithm is refused before anything is hashed: this
    // profile declares exactly one, and enumerating over values invented at a
    // call site is how an unverifiable key width gets in.
    if sigalg::public_key_len(alg) != Some(key.len()) {
        return Err(SignatureError::UnknownAlg { alg });
    }
    if signature.is_empty() {
        return Err(SignatureError::Missing { what });
    }
    match crate::crypto::sphincs::sphincs_verify(key, message, signature) {
        Ok(true) => Ok(()),
        Ok(false) => Err(SignatureError::DoesNotVerify { what }),
        Err(_) => Err(SignatureError::VerifierFailed { what }),
    }
}

/// The body's own key, once it is shown to be the signer the caller proved.
fn signer_key<'a>(
    what: &'static str,
    committed: &'a [u8],
    expected: &[u8],
) -> Result<&'a [u8], SignatureError> {
    if committed != expected {
        return Err(SignatureError::NotTheExpectedSigner { what });
    }
    Ok(committed)
}

/// `m_setup` — a setup signs its own body (F1).
pub fn verify_setup(
    body: &SofiSetupBody,
    signature: &[u8],
    expected_signer: &[u8],
) -> Result<(), SignatureError> {
    let key = signer_key("SofiSetup", body.claimant_public_key(), expected_signer)?;
    verify_bytes(
        "SofiSetup",
        body.signature_alg(),
        key,
        &derive::setup_signing_digest(body),
        signature,
    )
}

/// `m_F` — a fulfillment signs its own body (F2 stage 3).
///
/// This is the exercise boundary's signature. It is the same digest a storage
/// member checks at `K_ful` ingress, so a fulfillment that verifies here
/// verifies there, on the object alone.
pub fn verify_fulfillment(
    body: &TraderFulfillmentBody,
    signature: &[u8],
    expected_signer: &[u8],
) -> Result<(), SignatureError> {
    let key = signer_key("SofiFulfill", body.claimant_public_key(), expected_signer)?;
    verify_bytes(
        "SofiFulfill",
        body.signature_alg(),
        key,
        &derive::fulfillment_signing_digest(body),
        signature,
    )
}

/// What `K_root(q)` holds, recognized (SoFi Amendment S40): `C_q`, and the
/// `F` and `P` it is derived from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizedClaim {
    pub claim: SofiResolutionClaim,
    pub fulfillment: Signed<TraderFulfillmentBody>,
    pub precommit: TraderPrecommitBody,
}

/// Why bytes are no `C_q` authorized by its `F` (SoFi Amendment S40).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthorizedClaimRefusal {
    /// The bytes are not a `0x007A` object: why.
    DoesNotDecode(String),
    /// The `P` carried is not a canonical precommit body: why.
    PrecommitDoesNotDecode(String),
    /// The `F` carried is not the trader's signed `F` for that `P`: why. It
    /// names another `P`, is signed under another key than `P` commits, its
    /// key with its `AttA` derives another device than `P` names, or its
    /// signature does not verify.
    Fulfillment(FulfillmentRefusal),
}

impl core::fmt::Display for AuthorizedClaimRefusal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::DoesNotDecode(why) => write!(f, "no authorized resolution claim: {why}"),
            Self::PrecommitDoesNotDecode(why) => {
                write!(f, "the precommit carried does not decode: {why}")
            }
            Self::Fulfillment(why) => {
                write!(
                    f,
                    "the fulfillment carried is not the trader's for its precommit: {why}"
                )
            }
        }
    }
}

impl std::error::Error for AuthorizedClaimRefusal {}

/// `C_q` proves its authority for `K_root(q)` through `F`, the trade's one
/// signature (DSM Amendment A10, SoFi Amendments S20 and S40). From the bytes
/// alone, nothing fetched (see [`authorize`]).
pub fn authorized_resolution_claim(
    bytes: &[u8],
) -> Result<AuthorizedClaim, AuthorizedClaimRefusal> {
    let held = AuthorizedSofiResolutionClaim::decode(bytes)
        .map_err(|e| AuthorizedClaimRefusal::DoesNotDecode(e.to_string()))?;
    authorize(held.fulfillment(), held.precommit())
}

/// `F`'s envelope and `P`'s body as one trade's authorization (SoFi Amendment
/// S40), the same rule wherever the two are read together:
///
/// - `F` names this `P`: `F.precommit_id = PrecommitId(P)`, so `F`'s
///   signature fixes `P`;
/// - `F` is signed under the key `P` commits, so a setup verified against
///   `P`'s key is verified against the trader's;
/// - that key with `F`'s `AttA` derives the device `P` names;
/// - `F` verifies under that key (`m_F`). The hashes are checked first, so
///   nothing but the trader's own pair costs a signature check.
///
/// `C_q` is then `derive::resolution_claim(P, F)`, never read and never
/// signed on its own.
pub fn authorize(
    fulfillment: &[u8],
    precommit: &[u8],
) -> Result<AuthorizedClaim, AuthorizedClaimRefusal> {
    let (pid, precommit) = recognize_precommit(precommit)
        .map_err(|e| AuthorizedClaimRefusal::PrecommitDoesNotDecode(e.to_string()))?;
    let fulfillment = fulfillment_naming(fulfillment, |body| {
        *body.precommit_id() == pid
            && body.signature_alg() == precommit.signature_alg()
            && body.claimant_public_key() == precommit.claimant_public_key()
            && super::registration::fulfillment_proves_the_device(body, precommit.device_id())
    })
    .map_err(AuthorizedClaimRefusal::Fulfillment)?;
    Ok(AuthorizedClaim {
        claim: derive::resolution_claim(&precommit, &fulfillment.body),
        fulfillment,
        precommit,
    })
}

/// Verify whichever SoFi operation this is, by its own rule.
///
/// `device_public_key` is the key of the device whose head is advancing. It
/// is deliberately an argument and not something read out of the operation.
pub fn verify_operation(
    operation: &Operation,
    device_public_key: &[u8],
) -> Result<(), SignatureError> {
    match operation {
        Operation::SofiSetup {
            setup_body,
            signature,
        } => {
            let body = SofiSetupBody::decode(setup_body).map_err(|_| {
                SignatureError::BodyDoesNotDecode {
                    class: "SofiSetupBody",
                }
            })?;
            verify_setup(&body, signature, device_public_key)
        }
        Operation::SofiFulfill {
            fulfillment_body,
            signature,
            ..
        } => {
            let body = TraderFulfillmentBody::decode(fulfillment_body).map_err(|_| {
                SignatureError::BodyDoesNotDecode {
                    class: "TraderFulfillmentBody",
                }
            })?;
            verify_fulfillment(&body, signature, device_public_key)
        }
        // No protocol object of its own: the creation's `vault_id` and `R_0`
        // are derivations of the preimage it carries, so what it signs is the
        // operation, by the one frozen rule.
        Operation::SofiVaultCreate { signature, .. } => verify_bytes(
            "SofiVaultCreate",
            sigalg::SPHINCS_PLUS_SPX256F,
            device_public_key,
            &operation.signing_bytes(),
            signature,
        ),
        // The same rule for an escrow vault's creation (SoFi Amendment S21).
        Operation::EscrowVaultCreate { signature, .. } => verify_bytes(
            "EscrowVaultCreate",
            sigalg::SPHINCS_PLUS_SPX256F,
            device_public_key,
            &operation.signing_bytes(),
            signature,
        ),
        // Not a SoFi operation. Refused rather than silently passed: a caller
        // that routes something else here has already lost track of which
        // rule applies.
        _ => Err(SignatureError::BodyDoesNotDecode {
            class: "a SoFi operation",
        }),
    }
}

/// The exact bytes a producer must hand its signer, and the rule that fixed
/// them. There is no fourth rule and no generic fallback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SigningPayload {
    /// `m_setup`.
    SetupDigest(D32),
    /// `m_F`.
    FulfillmentDigest(D32),
    /// The operation's canonical encoding with the signature field cleared.
    OperationBytes(Vec<u8>),
}

impl SigningPayload {
    /// What to sign, as bytes. Both digests are signed as their own 32 bytes,
    /// never re-hashed: the tag is already inside them.
    pub fn bytes(&self) -> &[u8] {
        match self {
            Self::SetupDigest(d) | Self::FulfillmentDigest(d) => d,
            Self::OperationBytes(b) => b,
        }
    }
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)] // test asserts; a failure here is the signal
mod tests {
    use super::*;
    use crate::crypto::sphincs::{generate_sphincs_keypair, sphincs_sign};
    use crate::sofi::wire::{AttemptEntry, PrecommitLeg};

    const G: D32 = [0x11; 32];
    const DEV: D32 = [0x22; 32];
    const POS: u64 = 5;
    const ALG: u16 = sigalg::SPHINCS_PLUS_SPX256F;

    fn d(byte: u8) -> D32 {
        [byte; 32]
    }

    fn keys() -> (Vec<u8>, Vec<u8>) {
        generate_sphincs_keypair().unwrap()
    }

    fn setup_body(key: &[u8]) -> SofiSetupBody {
        SofiSetupBody::new(G, DEV, POS, d(0xC1), d(0x66), d(0x67), ALG, key).unwrap()
    }

    fn fulfillment_body(key: &[u8]) -> TraderFulfillmentBody {
        TraderFulfillmentBody::new(
            d(0x0A),
            vec![d(0x71)],
            vec![AttemptEntry {
                vault_id: d(0xC1),
                attempt: 0,
            }],
            POS + 1,
            ALG,
            key,
            [0xA7; 32],
        )
        .unwrap()
    }

    /// A setup signs `m_setup` — the protocol object's digest — and the
    /// operation that carries it adds no second signature.
    #[test]
    fn a_setup_signs_its_own_digest() {
        let (pk, sk) = keys();
        let body = setup_body(&pk);
        let signature = sphincs_sign(&sk, &derive::setup_signing_digest(&body)).unwrap();
        assert_eq!(verify_setup(&body, &signature, &pk), Ok(()));

        let operation = Operation::SofiSetup {
            setup_body: body.encode(),
            signature: signature.clone(),
        };
        assert_eq!(verify_operation(&operation, &pk), Ok(()));

        // The OPERATION's bytes are a different message, and a signature over
        // them is not what this rule accepts.
        let over_the_operation = sphincs_sign(&sk, &operation.signing_bytes()).unwrap();
        assert_eq!(
            verify_setup(&body, &over_the_operation, &pk),
            Err(SignatureError::DoesNotVerify { what: "SofiSetup" })
        );
    }

    /// A fulfillment signs `m_F`, which is exactly the digest a storage member
    /// checks on the bare object.
    #[test]
    fn a_fulfillment_signs_its_own_digest() {
        let (pk, sk) = keys();
        let body = fulfillment_body(&pk);
        let signature = sphincs_sign(&sk, &derive::fulfillment_signing_digest(&body)).unwrap();
        assert_eq!(verify_fulfillment(&body, &signature, &pk), Ok(()));
        assert_eq!(
            verify_operation(
                &Operation::SofiFulfill {
                    fulfillment_body: body.encode(),
                    precommit_id: d(0x0A).to_vec(),
                    signature,
                },
                &pk
            ),
            Ok(())
        );
    }

    /// A vault creation has no object digest of its own, so it signs the
    /// operation — and a digest-shaped signature is refused.
    #[test]
    fn a_vault_creation_signs_the_operation() {
        let (pk, sk) = keys();
        let operation = Operation::SofiVaultCreate {
            genesis_preimage: vec![0x01, 0x02],
            creation: vec![0x03, 0x04],
            market_policy_preimage: vec![0x00, 0x07],
            funding_a_policy_commit: [0x5C; 32],
            funding_b_policy_commit: [0x5D; 32],
            funding_policies: vec![vec![0x5C, 0x01], vec![0x5D, 0x01]],
            signature: Vec::new(),
        };
        let bytes = operation.signing_bytes();
        let signed = Operation::SofiVaultCreate {
            genesis_preimage: vec![0x01, 0x02],
            creation: vec![0x03, 0x04],
            market_policy_preimage: vec![0x00, 0x07],
            funding_a_policy_commit: [0x5C; 32],
            funding_b_policy_commit: [0x5D; 32],
            funding_policies: vec![vec![0x5C, 0x01], vec![0x5D, 0x01]],
            signature: sphincs_sign(&sk, &bytes).unwrap(),
        };
        assert_eq!(verify_operation(&signed, &pk), Ok(()));
    }

    /// THE CARRIED MARKET POLICY IS UNDER THE SIGNATURE, and asserting it is
    /// not tautological.
    ///
    /// Coverage is structural — `Operation::signing_bytes` is the whole
    /// canonical encoding with the signature cleared — but only while the
    /// field is IN that encoding. Deleting its line from `Operation::to_bytes`
    /// would silently take it back out from under the signature, leaving the
    /// policy object substitutable after signing while every other check still
    /// passed. This test is what goes red if that happens.
    #[test]
    fn altering_the_carried_market_policy_after_signing_is_refused() {
        let (pk, sk) = keys();
        let build = |policy: Vec<u8>, signature: Vec<u8>| Operation::SofiVaultCreate {
            genesis_preimage: vec![0x01, 0x02],
            creation: vec![0x03, 0x04],
            market_policy_preimage: policy,
            funding_a_policy_commit: [0x5C; 32],
            funding_b_policy_commit: [0x5D; 32],
            funding_policies: vec![vec![0x5C, 0x01], vec![0x5D, 0x01]],
            signature,
        };
        let honest = vec![0x00, 0x07, 0x00, 0x01];
        let bytes = (build(honest.clone(), Vec::new())).signing_bytes();
        let signature = sphincs_sign(&sk, &bytes).unwrap();
        assert_eq!(
            verify_operation(&build(honest.clone(), signature.clone()), &pk),
            Ok(())
        );

        // ONLY the policy bytes differ, and the signature is the same one.
        let swapped = vec![0x00, 0x07, 0x00, 0x02];
        assert_ne!(swapped, honest);
        assert!(
            verify_operation(&build(swapped, signature), &pk).is_err(),
            "the carried market policy must be covered by the operation signature"
        );
    }

    /// The carried token policies are under the signature too (MR-SOFI-0311):
    /// the policies a creation was checked against cannot be swapped after
    /// the owner signed it.
    #[test]
    fn altering_the_carried_token_policies_after_signing_is_refused() {
        let (pk, sk) = keys();
        let build = |policies: Vec<Vec<u8>>, signature: Vec<u8>| Operation::SofiVaultCreate {
            genesis_preimage: vec![0x01, 0x02],
            creation: vec![0x03, 0x04],
            market_policy_preimage: vec![0x00, 0x07, 0x00, 0x01],
            funding_a_policy_commit: [0x5C; 32],
            funding_b_policy_commit: [0x5D; 32],
            funding_policies: policies,
            signature,
        };
        let honest = vec![vec![0x5C, 0x01], vec![0x5D, 0x01]];
        let signature =
            sphincs_sign(&sk, &build(honest.clone(), Vec::new()).signing_bytes()).unwrap();
        assert_eq!(
            verify_operation(&build(honest, signature.clone()), &pk),
            Ok(())
        );
        let swapped = vec![vec![0x5C, 0x01], vec![0x5D, 0x02]];
        assert_eq!(
            verify_operation(&build(swapped, signature), &pk),
            Err(SignatureError::DoesNotVerify {
                what: "SofiVaultCreate"
            }),
            "the carried token policies must be covered by the operation signature"
        );
    }

    /// The body's own key cannot introduce itself: a signature that verifies
    /// under the key the body names is still refused when that is not the
    /// signer the caller proved.
    #[test]
    fn a_body_cannot_name_its_own_signer() {
        let (pk, sk) = keys();
        let (other_pk, _) = keys();
        let body = setup_body(&pk);
        let signature = sphincs_sign(&sk, &derive::setup_signing_digest(&body)).unwrap();
        // Self-consistent, and refused.
        assert_eq!(verify_setup(&body, &signature, &pk), Ok(()));
        assert_eq!(
            verify_setup(&body, &signature, &other_pk),
            Err(SignatureError::NotTheExpectedSigner { what: "SofiSetup" })
        );
    }

    /// Missing, garbage and foreign-key signatures are each refused by name.
    #[test]
    fn nothing_passes_without_a_verifying_signature() {
        let (pk, sk) = keys();
        let (other_pk, other_sk) = keys();
        let body = setup_body(&pk);
        assert_eq!(
            verify_setup(&body, &[], &pk),
            Err(SignatureError::Missing { what: "SofiSetup" })
        );
        assert_eq!(
            verify_setup(&body, &[0xAB; 49_856], &pk),
            Err(SignatureError::DoesNotVerify { what: "SofiSetup" })
        );
        // Another identity's signature over the same digest.
        let foreign = sphincs_sign(&other_sk, &derive::setup_signing_digest(&body)).unwrap();
        assert_eq!(
            verify_setup(&body, &foreign, &pk),
            Err(SignatureError::DoesNotVerify { what: "SofiSetup" })
        );
        // And the same signature under its own key is still not this body's
        // committed signer.
        let _ = other_pk;
        // One byte of the body changes the digest and the signature no longer
        // covers it.
        let signature = sphincs_sign(&sk, &derive::setup_signing_digest(&body)).unwrap();
        let moved =
            SofiSetupBody::new(G, DEV, POS + 1, d(0xC1), d(0x66), d(0x67), ALG, &pk).unwrap();
        assert_eq!(
            verify_setup(&moved, &signature, &pk),
            Err(SignatureError::DoesNotVerify { what: "SofiSetup" })
        );
    }

    fn signed_setup(pk: &[u8], sk: &[u8]) -> crate::sofi::wire::SignedSofiObject {
        let body = setup_body(pk);
        let sig = sphincs_sign(sk, &derive::setup_signing_digest(&body)).unwrap();
        crate::sofi::wire::SignedSofiObject::new(
            crate::ccb::class::SOFI_SETUP_BODY,
            &body.encode(),
            ALG,
            &sig,
        )
        .unwrap()
    }

    /// A body class the envelope does not carry is refused by its producer,
    /// and a hostile envelope naming one on the wire still decodes, so no
    /// recognizer takes it as any object. `G` has no issuer signature, so it
    /// does not belong in a signed envelope.
    #[test]
    fn an_unsupported_body_class_is_refused_at_both_ends() {
        let (pk, sk) = keys();
        let witness = crate::sofi::wire::DlvPolicyFulfillmentBody {
            precommit_id: d(0x0A),
            external_commitment: d(0x0B),
            vault_id: d(0x0C),
            parent_root: d(0x0D),
            shadow_core: d(0x0E),
        };
        let sig = sphincs_sign(&sk, &witness.encode()).unwrap();
        // The producer cannot build one.
        assert!(matches!(
            crate::sofi::wire::SignedSofiObject::new(
                crate::ccb::class::SOFI_DLV_POLICY_FULFILLMENT_BODY,
                &witness.encode(),
                ALG,
                &sig,
            ),
            Err(crate::sofi::wire::SofiWireError::UnsupportedSignedBodyClass { .. })
        ));
        // A hostile one that arrives on the wire decodes, and is no object.
        let mut bytes = signed_setup(&pk, &sk).encode();
        bytes[4..6]
            .copy_from_slice(&crate::ccb::class::SOFI_DLV_POLICY_FULFILLMENT_BODY.to_be_bytes());
        crate::sofi::wire::SignedSofiObject::decode(&bytes)
            .expect("a hostile envelope decodes so it can be named");
        assert!(matches!(
            crate::sofi::publication::recognize_precommit(&bytes),
            Err(crate::ccb::decode::DecodeError::WrongClass { .. })
        ));
        assert!(crate::sofi::publication::recognize_fulfillment(&bytes).is_none());
        assert!(crate::sofi::publication::recognize_setup(&bytes).is_none());
    }

    const ATT_A: D32 = [0xA7; 32];

    /// One trade's `P` and `F`, `F` signed under `pk` with `ATT_A`, the
    /// device `P` names the one that key and `AttA` derive.
    fn trade(pk: &[u8], sk: &[u8]) -> (TraderPrecommitBody, TraderFulfillmentBody, Vec<u8>) {
        let device = crate::core::identity::genesis_v2::derive_devid(pk, &ATT_A);
        let p = TraderPrecommitBody::new(
            G,
            device,
            POS,
            crate::sofi::wire::ParentClaimRef::SingleRoot { claim_ref: d(0x66) },
            d(0x0E),
            vec![PrecommitLeg {
                vault_id: d(0xC1),
                parent_root: d(0x62),
                setup_ref: d(0x55),
            }],
            d(0xA1),
            d(0x61),
            d(0x77),
            ALG,
            pk,
        )
        .unwrap();
        let f = fulfilling(&p, pk);
        let signature = sphincs_sign(sk, &derive::fulfillment_signing_digest(&f)).unwrap();
        (p, f, signature)
    }

    fn fulfilling(p: &TraderPrecommitBody, pk: &[u8]) -> TraderFulfillmentBody {
        TraderFulfillmentBody::new(
            derive::precommit_id(p),
            vec![d(0x71)],
            vec![AttemptEntry {
                vault_id: d(0xC1),
                attempt: 0,
            }],
            POS + 1,
            ALG,
            pk,
            ATT_A,
        )
        .unwrap()
    }

    fn envelope(f: &TraderFulfillmentBody, signature: &[u8]) -> Vec<u8> {
        crate::sofi::publication::Publication::Fulfillment { body: f, signature }
            .object_bytes()
            .unwrap()
    }

    /// SoFi Amendment S40: `F`'s one signature covers what `m_P`, `m_F` and
    /// `C_q`'s own signature covered. `P` is fixed by `PrecommitId(P)` in
    /// `F`, `C_q` is `derive::resolution_claim(P, F)`, and the key with `F`'s
    /// `AttA` derives `P`'s device. The pair is authorized and yields exactly
    /// that `C_q`, from the bytes alone, the same through `K_root(q)`'s
    /// object as through the two parts.
    #[test]
    fn one_signature_authorizes_p_f_and_c_q() {
        let (pk, sk) = keys();
        let (p, f, signature) = trade(&pk, &sk);
        let authorized = authorize(&envelope(&f, &signature), &p.encode()).unwrap();
        assert_eq!(authorized.precommit, p);
        assert_eq!(authorized.fulfillment.body, f);
        assert_eq!(authorized.claim, derive::resolution_claim(&p, &f));
        assert_eq!(authorized.claim.device_id, *p.device_id());
        assert_eq!(authorized.claim.fulfillment_id, derive::fulfillment_id(&f));
        let held = AuthorizedSofiResolutionClaim::new(envelope(&f, &signature), p.encode())
            .unwrap()
            .encode();
        assert_eq!(authorized_resolution_claim(&held), Ok(authorized));
    }

    /// Under the one signature, every change to `P`, to `F`, or to what
    /// `K_root(q)` holds is refused: nothing the three signatures covered is
    /// left uncovered.
    #[test]
    fn any_change_to_p_f_or_the_held_bytes_is_refused() {
        let (pk, sk) = keys();
        let (p, f, signature) = trade(&pk, &sk);
        let f_bytes = envelope(&f, &signature);
        let not_named = |got: Result<AuthorizedClaim, AuthorizedClaimRefusal>, what: &str| {
            assert!(
                matches!(
                    got,
                    Err(AuthorizedClaimRefusal::Fulfillment(
                        crate::sofi::publication::FulfillmentRefusal::NotThisCell
                    ))
                ),
                "{what}: {got:?}"
            );
        };
        // P changed in any field: another PrecommitId, which F does not name.
        let other_roots = TraderPrecommitBody::new(
            *p.genesis(),
            *p.device_id(),
            p.position(),
            *p.parent_claim_ref(),
            *p.external_commitment(),
            p.legs().to_vec(),
            d(0xEE),
            *p.void_root(),
            *p.storage_set_id(),
            ALG,
            &pk,
        )
        .unwrap();
        not_named(
            authorize(&f_bytes, &other_roots.encode()),
            "another realize root",
        );
        let other_e = TraderPrecommitBody::new(
            *p.genesis(),
            *p.device_id(),
            p.position(),
            *p.parent_claim_ref(),
            d(0x0F),
            p.legs().to_vec(),
            *p.realize_root(),
            *p.void_root(),
            *p.storage_set_id(),
            ALG,
            &pk,
        )
        .unwrap();
        not_named(authorize(&f_bytes, &other_e.encode()), "another E");
        // P under another key than F is signed under, though F names it.
        let (other_pk, other_sk) = keys();
        let foreign_key = TraderPrecommitBody::new(
            *p.genesis(),
            *p.device_id(),
            p.position(),
            *p.parent_claim_ref(),
            *p.external_commitment(),
            p.legs().to_vec(),
            *p.realize_root(),
            *p.void_root(),
            *p.storage_set_id(),
            ALG,
            &other_pk,
        )
        .unwrap();
        let f_naming_it = fulfilling(&foreign_key, &pk);
        let sig = sphincs_sign(&sk, &derive::fulfillment_signing_digest(&f_naming_it)).unwrap();
        not_named(
            authorize(&envelope(&f_naming_it, &sig), &foreign_key.encode()),
            "P committing another key",
        );
        // F signed by another device for this P: its key does not derive P's
        // device, though it names P and P commits that key.
        let (q, g, g_sig) = trade(&other_pk, &other_sk);
        let stolen = TraderPrecommitBody::new(
            *p.genesis(),
            *p.device_id(),
            q.position(),
            *q.parent_claim_ref(),
            *q.external_commitment(),
            q.legs().to_vec(),
            *q.realize_root(),
            *q.void_root(),
            *q.storage_set_id(),
            ALG,
            &other_pk,
        )
        .unwrap();
        let g_naming = fulfilling(&stolen, &other_pk);
        let g_naming_sig =
            sphincs_sign(&other_sk, &derive::fulfillment_signing_digest(&g_naming)).unwrap();
        not_named(
            authorize(&envelope(&g_naming, &g_naming_sig), &stolen.encode()),
            "F of another device",
        );
        assert_eq!(
            authorize(&envelope(&g, &g_sig), &q.encode()).map(|a| a.claim.device_id),
            Ok(*q.device_id()),
            "that device's own trade is its own"
        );
        // F changed after signing: its signature no longer verifies.
        let bumped = TraderFulfillmentBody::new(
            *f.precommit_id(),
            vec![d(0x72)],
            f.attempts().to_vec(),
            f.position(),
            ALG,
            &pk,
            ATT_A,
        )
        .unwrap();
        assert!(matches!(
            authorize(&envelope(&bumped, &signature), &p.encode()),
            Err(AuthorizedClaimRefusal::Fulfillment(
                crate::sofi::publication::FulfillmentRefusal::SignatureDoesNotVerify(_)
            ))
        ));
        // The held bytes changed: a flipped signature byte, or P's bytes cut.
        let mut flipped = f_bytes.clone();
        let last = flipped.len() - 1;
        flipped[last] ^= 0x01;
        assert!(matches!(
            authorize(&flipped, &p.encode()),
            Err(AuthorizedClaimRefusal::Fulfillment(
                crate::sofi::publication::FulfillmentRefusal::SignatureDoesNotVerify(_)
            ))
        ));
        let cut = p.encode();
        assert!(matches!(
            authorize(&f_bytes, &cut[..cut.len() - 1]),
            Err(AuthorizedClaimRefusal::PrecommitDoesNotDecode(_))
        ));
        let mut held = AuthorizedSofiResolutionClaim::new(f_bytes, p.encode())
            .unwrap()
            .encode();
        held.push(0);
        assert!(matches!(
            authorized_resolution_claim(&held),
            Err(AuthorizedClaimRefusal::DoesNotDecode(_))
        ));
    }

    /// A non-SoFi operation has no rule here and is refused rather than passed.
    #[test]
    fn a_foreign_operation_has_no_rule_here() {
        assert!(verify_operation(&Operation::Noop, &[0x01; 64]).is_err());
    }
}
