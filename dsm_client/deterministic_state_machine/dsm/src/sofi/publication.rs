// SPDX-License-Identifier: Apache-2.0

//! Part II §10 and §11, rebuild step R8: what a producer publishes, under
//! which namespace and locators, and how a reader recognizes it.
//!
//! Five kinds of protocol object are published as their exact canonical
//! bytes: the setup, `P`, `P(E)`, every `G_j`, and `F`. The two that carry a
//! trader signature, the setup and `F`, travel in a [`SignedSofiObject`]
//! envelope, because the signature is what a verifier checks and the body
//! alone does not carry it; `P`, `P(E)` and `G_j` have no signature of their
//! own and are published bare. `P` is fixed by `F`, whose signature covers
//! `PrecommitId(P)` (SoFi Amendment S40). Each
//! kind has its own immutable-store namespace, so the address binds the kind,
//! and is indexed under the locator Part II §11 assigns to it: `ρ` (and the
//! relationship index key) for a setup, `PrecommitId`, `L(E)`,
//! `PolicyFulfillmentId_j`, `FulfillmentId`.
//!
//! A reader never trusts a locator: it fetches every candidate, recomputes
//! the identity FROM THE BYTES with the recognizer of that kind, and keeps
//! the one whose identity is the locator. A signed envelope is recognized
//! only when its signature verifies over the body's own signing digest under
//! the key the body commits: that is decidable from the bytes (SoFi §9, every
//! object carries its own authority; storage spec §9 rule 3), so an envelope
//! whose signature does not verify is not an object of its kind anywhere —
//! not a candidate, not a rival at a cell. Binding the committed key to the
//! trader's identity is a second question, answered where that identity's
//! key is in hand.

use crate::ccb::class;
use crate::ccb::state::MarketPolicy;
use crate::common::domain_tags::{
    TAG_DSM_FEE_POLICY_OBJECT, TAG_DSM_MARKET_POLICY_OBJECT, TAG_DSM_RELEASE_POLICY_OBJECT,
    TAG_DSM_SOFI_DLV_POLICY_FULFILLMENT, TAG_DSM_SOFI_FULFILLMENT_ID,
    TAG_DSM_SOFI_FULFILLMENT_OBJECT, TAG_DSM_SOFI_POLICY_FULFILLMENT_OBJECT,
    TAG_DSM_SOFI_PRECOMMIT_OBJECT, TAG_DSM_SOFI_PREIMAGE_LOCATOR, TAG_DSM_SOFI_PREIMAGE_OBJECT,
    TAG_DSM_SOFI_REL_INDEX, TAG_DSM_SOFI_SETUP_OBJECT, TAG_DSM_SOFI_SETUP_REF,
    TAG_DSM_SOFI_TRADER_PRECOMMIT_ID, TAG_DSM_SOFI_TRADER_PRE_BALANCE_OBJECT,
    TAG_DSM_SOFI_VAULT_GENESIS_LOCATOR, TAG_DSM_SOFI_VAULT_GENESIS_OBJECT,
    TAG_DSM_SOFI_VAULT_TOKEN_LOCATOR,
};
use crate::common::domain_tags::{
    TAG_DSM_ESCROW_CELL_LOCATOR, TAG_DSM_ESCROW_STATEMENT_LOCATOR, TAG_DSM_ESCROW_TERMS_OBJECT,
    TAG_DSM_ESCROW_VERDICT_OBJECT,
};
use crate::crypto::domain::TaggedHashDomain;
use crate::storage_object::immutable_addr;

use super::derive;
use super::escrow;
use super::signature::{verify_fulfillment, verify_setup};
use super::wire::{
    ComputedEscrowTerms, DlvPolicyFulfillmentBody, EscrowTerms, EscrowVerdict, SettlementPreimage,
    SignedSofiObject, SofiSetupBody, SofiWireError, TraderFulfillmentBody, TraderPreBalance,
    TraderPrecommitBody, VaultGenesisPreimage,
};

type D32 = [u8; 32];

/// A signed body as it is published and fetched: the body and the signature
/// its envelope carries. The identity is over the body alone.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signed<T> {
    pub body: T,
    pub signature: Vec<u8>,
}

/// One locator an object is indexed under: the index namespace and the key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Locator {
    pub index_namespace: &'static [u8],
    pub locator: D32,
}

/// Which of the three policy objects a vault state commits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VaultPolicyClass {
    Market,
    Fee,
    Release,
}

impl VaultPolicyClass {
    /// The CCB class of the policy object.
    pub fn class(&self) -> u16 {
        match self {
            Self::Market => class::MARKET_POLICY,
            Self::Fee => class::FEE_POLICY,
            Self::Release => class::RELEASE_POLICY,
        }
    }
}

/// An object to publish, borrowed from the producer that built it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Publication<'a> {
    /// The setup, in its envelope with the signature over `m_setup`.
    Setup {
        body: &'a SofiSetupBody,
        signature: &'a [u8],
    },
    /// `P`, bare: `F`'s signature fixes it (SoFi Amendment S40).
    Precommit(&'a TraderPrecommitBody),
    /// `P(E)`, bare.
    Preimage(&'a SettlementPreimage),
    /// `G_j`, bare: it has no issuer signature.
    PolicyFulfillment(&'a DlvPolicyFulfillmentBody),
    /// `F`, in its envelope with the signature over `m_F`.
    Fulfillment {
        body: &'a TraderFulfillmentBody,
        signature: &'a [u8],
    },
    /// A vault's genesis preimage, bare, indexed under
    /// `vault_genesis_locator(v)` (§28 step 4) and under
    /// `vault_token_locator(t)` for each token `t` of `market`, the market
    /// policy its state commits (Amendment S16). Its acceptance binds it to
    /// the owner's validated creation, so publishing it asserts nothing.
    VaultGenesis {
        preimage: &'a VaultGenesisPreimage,
        market: &'a MarketPolicy,
    },
    /// One of the three policy objects a vault state commits, bare, found by
    /// the address the state names.
    VaultPolicy {
        class: VaultPolicyClass,
        bytes: &'a [u8],
    },
    /// A trader's balance of one token before a trade (Amendment S12), bare,
    /// found by the address `𝒞_E^pre` names. The exercise carries it too;
    /// publishing it lets a reader that holds only the closure fetch it.
    TraderPreBalance(&'a TraderPreBalance),
    /// An escrow vault's terms, bare, found by the address all three of its
    /// state's slots name (SoFi Amendment S21).
    EscrowTerms(&'a EscrowTerms),
    /// An escrow vault's genesis preimage, bare, indexed under
    /// `vault_genesis_locator(v)` and under the cell locator of the verdict
    /// cell its terms bind it to, so a counterparty finds exactly the vaults
    /// linked to its own (SoFi Amendment S21). Its acceptance binds it to the
    /// owner's validated creation, so publishing it asserts nothing.
    EscrowVaultGenesis {
        preimage: &'a VaultGenesisPreimage,
        terms: &'a EscrowTerms,
    },
    /// A verdict holding the signatures gathered so far, bare, indexed under
    /// the statement locator of its cell and outcome (SoFi Amendment S21). It
    /// carries no authority: only a verdict recognized at the cell decides.
    EscrowVerdict(&'a EscrowVerdict),
    /// A computed escrow vault's terms, bare, found by the address all three
    /// of its state's slots name (SoFi Amendment S22). They share the escrow
    /// terms namespace: the class of the bytes is the kind.
    ComputedEscrowTerms(&'a ComputedEscrowTerms),
    /// A computed escrow vault's genesis preimage, bare, indexed under
    /// `vault_genesis_locator(v)` and under the cell locator of the match
    /// cell its terms bind it to (SoFi Amendment S22). Publishing it asserts
    /// nothing: its acceptance binds it to the owner's validated creation.
    ComputedEscrowVaultGenesis {
        preimage: &'a VaultGenesisPreimage,
        terms: &'a ComputedEscrowTerms,
    },
}

fn envelope(
    body_class: u16,
    body_ccb: &[u8],
    alg: u16,
    sig: &[u8],
) -> Result<Vec<u8>, SofiWireError> {
    Ok(SignedSofiObject::new(body_class, body_ccb, alg, sig)?.encode())
}

impl Publication<'_> {
    /// The exact bytes a member stores: the envelope for a signed kind, the
    /// canonical body otherwise.
    pub fn object_bytes(&self) -> Result<Vec<u8>, SofiWireError> {
        match self {
            Self::Setup { body, signature } => envelope(
                class::SOFI_SETUP_BODY,
                &body.encode(),
                body.signature_alg(),
                signature,
            ),
            Self::Precommit(body) => Ok(body.encode()),
            Self::Preimage(preimage) => preimage.encode(),
            Self::PolicyFulfillment(body) => Ok(body.encode()),
            Self::Fulfillment { body, signature } => envelope(
                class::SOFI_TRADER_FULFILLMENT_BODY,
                &body.encode(),
                body.signature_alg(),
                signature,
            ),
            Self::VaultGenesis { preimage, .. } => preimage.encode(),
            Self::VaultPolicy { bytes, .. } => Ok(bytes.to_vec()),
            Self::TraderPreBalance(balance) => Ok(balance.encode()),
            Self::EscrowTerms(terms) => Ok(terms.encode()),
            Self::EscrowVaultGenesis { preimage, .. } => preimage.encode(),
            Self::EscrowVerdict(verdict) => Ok(verdict.encode()),
            Self::ComputedEscrowTerms(terms) => Ok(terms.encode()),
            Self::ComputedEscrowVaultGenesis { preimage, .. } => preimage.encode(),
        }
    }

    /// The immutable-store namespace of this kind.
    pub fn namespace(&self) -> TaggedHashDomain<'static> {
        match self {
            Self::Setup { .. } => TAG_DSM_SOFI_SETUP_OBJECT,
            Self::Precommit(_) => TAG_DSM_SOFI_PRECOMMIT_OBJECT,
            Self::Preimage(_) => TAG_DSM_SOFI_PREIMAGE_OBJECT,
            Self::PolicyFulfillment(_) => TAG_DSM_SOFI_POLICY_FULFILLMENT_OBJECT,
            Self::Fulfillment { .. } => TAG_DSM_SOFI_FULFILLMENT_OBJECT,
            Self::VaultGenesis { .. } => TAG_DSM_SOFI_VAULT_GENESIS_OBJECT,
            Self::VaultPolicy { class, .. } => match class {
                VaultPolicyClass::Market => TAG_DSM_MARKET_POLICY_OBJECT,
                VaultPolicyClass::Fee => TAG_DSM_FEE_POLICY_OBJECT,
                VaultPolicyClass::Release => TAG_DSM_RELEASE_POLICY_OBJECT,
            },
            Self::TraderPreBalance(_) => TAG_DSM_SOFI_TRADER_PRE_BALANCE_OBJECT,
            Self::EscrowTerms(_) => TAG_DSM_ESCROW_TERMS_OBJECT,
            // An escrow vault's genesis is a vault genesis preimage like any
            // other, found under the same namespace.
            Self::EscrowVaultGenesis { .. } => TAG_DSM_SOFI_VAULT_GENESIS_OBJECT,
            Self::EscrowVerdict(_) => TAG_DSM_ESCROW_VERDICT_OBJECT,
            Self::ComputedEscrowTerms(_) => TAG_DSM_ESCROW_TERMS_OBJECT,
            Self::ComputedEscrowVaultGenesis { .. } => TAG_DSM_SOFI_VAULT_GENESIS_OBJECT,
        }
    }

    /// The content address the member computes from `(namespace, bytes)`,
    /// and the reader recomputes.
    pub fn address(&self) -> Result<D32, SofiWireError> {
        Ok(immutable_addr(self.namespace(), &self.object_bytes()?))
    }

    /// Where this object is indexed (Part II §11). A setup is indexed twice:
    /// under `ρ`, its identity, and under the relationship index key of
    /// `(G, DevID, v)`, which is how a trader's one setup for a vault is
    /// found without knowing `ρ`.
    pub fn locators(&self) -> Result<Vec<Locator>, SofiWireError> {
        Ok(match self {
            Self::Setup { body, .. } => vec![
                Locator {
                    index_namespace: TAG_DSM_SOFI_SETUP_REF.source_bytes(),
                    locator: derive::setup_ref(body),
                },
                Locator {
                    index_namespace: TAG_DSM_SOFI_REL_INDEX.source_bytes(),
                    locator: derive::relationship_index_key(
                        body.genesis(),
                        body.device_id(),
                        body.vault_id(),
                    ),
                },
            ],
            Self::Precommit(body) => vec![Locator {
                index_namespace: TAG_DSM_SOFI_TRADER_PRECOMMIT_ID.source_bytes(),
                locator: derive::precommit_id(body),
            }],
            Self::Preimage(preimage) => vec![Locator {
                index_namespace: TAG_DSM_SOFI_PREIMAGE_LOCATOR.source_bytes(),
                locator: derive::preimage_locator(&derive::recompute_e(preimage)?),
            }],
            Self::PolicyFulfillment(body) => vec![Locator {
                index_namespace: TAG_DSM_SOFI_DLV_POLICY_FULFILLMENT.source_bytes(),
                locator: derive::policy_fulfillment_id(body),
            }],
            Self::Fulfillment { body, .. } => vec![Locator {
                index_namespace: TAG_DSM_SOFI_FULFILLMENT_ID.source_bytes(),
                locator: derive::fulfillment_id(body),
            }],
            Self::VaultGenesis { preimage, market } => {
                // The tokens a vault is found by are the ones its state
                // commits: a market that is not the committed one would
                // index the vault under tokens it does not trade.
                let committed = immutable_addr(TAG_DSM_MARKET_POLICY_OBJECT, &market.encode());
                if committed != preimage.state.market_policy {
                    return Err(SofiWireError::MarketNotCommitted);
                }
                let token = |t: &D32| Locator {
                    index_namespace: TAG_DSM_SOFI_VAULT_TOKEN_LOCATOR.source_bytes(),
                    locator: derive::vault_token_locator(t),
                };
                vec![
                    Locator {
                        index_namespace: TAG_DSM_SOFI_VAULT_GENESIS_LOCATOR.source_bytes(),
                        locator: derive::vault_genesis_locator(&preimage.vault_id()),
                    },
                    token(market.token_a()),
                    token(market.token_b()),
                ]
            }
            Self::EscrowVaultGenesis { preimage, terms } => {
                // The cell a vault is found by is the one its slots commit it
                // to: other terms would index it under a cell it is not
                // bound to.
                let addr = escrow::terms_address(terms);
                let state = &preimage.state;
                if state.market_policy != addr
                    || state.fee_policy != addr
                    || state.release_policy != addr
                {
                    return Err(SofiWireError::EscrowTermsNotCommitted);
                }
                vec![
                    Locator {
                        index_namespace: TAG_DSM_SOFI_VAULT_GENESIS_LOCATOR.source_bytes(),
                        locator: derive::vault_genesis_locator(&preimage.vault_id()),
                    },
                    Locator {
                        index_namespace: TAG_DSM_ESCROW_CELL_LOCATOR.source_bytes(),
                        locator: escrow::cell_locator(&escrow::verdict_cell_of(terms)),
                    },
                ]
            }
            Self::EscrowVerdict(verdict) => {
                let cell = escrow::verdict_cell_key(
                    verdict.external_commitment(),
                    &escrow::table_digest(verdict.table()),
                );
                vec![Locator {
                    index_namespace: TAG_DSM_ESCROW_STATEMENT_LOCATOR.source_bytes(),
                    locator: escrow::statement_locator(&cell, verdict.outcome()),
                }]
            }
            Self::ComputedEscrowVaultGenesis { preimage, terms } => {
                // The cell a vault is found by is the one its slots commit it
                // to, as for a signed escrow vault.
                let addr = escrow::terms_address_of(&terms.encode());
                let state = &preimage.state;
                if state.market_policy != addr
                    || state.fee_policy != addr
                    || state.release_policy != addr
                {
                    return Err(SofiWireError::EscrowTermsNotCommitted);
                }
                vec![
                    Locator {
                        index_namespace: TAG_DSM_SOFI_VAULT_GENESIS_LOCATOR.source_bytes(),
                        locator: derive::vault_genesis_locator(&preimage.vault_id()),
                    },
                    Locator {
                        index_namespace: TAG_DSM_ESCROW_CELL_LOCATOR.source_bytes(),
                        locator: escrow::cell_locator(&super::computed::match_cell_of(terms)),
                    },
                ]
            }
            Self::VaultPolicy { .. }
            | Self::TraderPreBalance(_)
            | Self::EscrowTerms(_)
            | Self::ComputedEscrowTerms(_) => Vec::new(),
        })
    }
}

// ── Recognition: bytes → (identity recomputed from the bytes, object) ───────

/// The body of a signed envelope of `body_class`, with the signature it
/// carries, once that signature verifies under the key the body commits. The
/// decoders are strict — every field fixed or length-checked, and nothing may
/// follow the last one — so bytes that decode are the canonical encoding;
/// there is no second reading to compare against. The envelope's algorithm
/// must be the one the body commits.
fn signed_body<T>(
    bytes: &[u8],
    body_class: u16,
    decode: impl Fn(&[u8]) -> Option<T>,
    alg: impl Fn(&T) -> u16,
    verifies: impl Fn(&T, &[u8]) -> bool,
) -> Option<Signed<T>> {
    let env = SignedSofiObject::decode(bytes).ok()?;
    if env.body_class() != body_class {
        return None;
    }
    let body = decode(env.body_ccb())?;
    if alg(&body) != env.signature_alg() {
        return None;
    }
    if !verifies(&body, env.signature()) {
        return None;
    }
    Some(Signed {
        body,
        signature: env.signature().to_vec(),
    })
}

/// A setup envelope; the identity is `ρ` over the body.
pub fn recognize_setup(bytes: &[u8]) -> Option<(D32, Signed<SofiSetupBody>)> {
    let signed = signed_body(
        bytes,
        class::SOFI_SETUP_BODY,
        |b| SofiSetupBody::decode(b).ok(),
        SofiSetupBody::signature_alg,
        |body, sig| verify_setup(body, sig, body.claimant_public_key()).is_ok(),
    )?;
    Some((derive::setup_ref(&signed.body), signed))
}

/// A setup envelope, identified by the relationship index key of the trader
/// and vault it names — the identity a reader scanning that index recomputes.
pub fn recognize_setup_by_relationship(bytes: &[u8]) -> Option<(D32, Signed<SofiSetupBody>)> {
    let (_, signed) = recognize_setup(bytes)?;
    let key = derive::relationship_index_key(
        signed.body.genesis(),
        signed.body.device_id(),
        signed.body.vault_id(),
    );
    Some((key, signed))
}

/// `P`, bare; the identity is `PrecommitId` over the body. It carries no
/// signature (SoFi Amendment S40): what authorizes it is an `F` naming that
/// identity, checked wherever `P` meets `F`.
pub fn recognize_precommit(
    bytes: &[u8],
) -> Result<(D32, TraderPrecommitBody), crate::ccb::decode::DecodeError> {
    let body = TraderPrecommitBody::decode(bytes)?;
    Ok((derive::precommit_id(&body), body))
}

/// `P(E)`; the identity is `L(E)` over the `E` the bytes recompute.
pub fn recognize_preimage(bytes: &[u8]) -> Option<(D32, SettlementPreimage)> {
    let preimage = SettlementPreimage::decode(bytes).ok()?;
    let e = derive::recompute_e(&preimage).ok()?;
    Some((derive::preimage_locator(&e), preimage))
}

/// `G_j`; the identity is `PolicyFulfillmentId_j` over the body.
pub fn recognize_policy_fulfillment(bytes: &[u8]) -> Option<(D32, DlvPolicyFulfillmentBody)> {
    let body = DlvPolicyFulfillmentBody::decode(bytes).ok()?;
    Some((derive::policy_fulfillment_id(&body), body))
}

/// A fulfillment envelope; the identity is `FulfillmentId` over the body.
pub fn recognize_fulfillment(bytes: &[u8]) -> Option<(D32, Signed<TraderFulfillmentBody>)> {
    let signed = signed_body(
        bytes,
        class::SOFI_TRADER_FULFILLMENT_BODY,
        |b| TraderFulfillmentBody::decode(b).ok(),
        TraderFulfillmentBody::signature_alg,
        |body, sig| verify_fulfillment(body, sig, body.claimant_public_key()).is_ok(),
    )?;
    Some((derive::fulfillment_id(&signed.body), signed))
}

/// Why bytes are no fulfillment naming a cell (see [`fulfillment_naming`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FulfillmentRefusal {
    /// The bytes are not a signed SoFi object: why.
    NotAnEnvelope(String),
    /// The envelope signs another class of body.
    NotAFulfillment(u16),
    /// The body is not a canonical fulfillment: why.
    BodyDoesNotDecode(String),
    /// The envelope names another algorithm than its body.
    AlgorithmMismatch,
    /// The body names another cell.
    NotThisCell,
    /// The signature does not verify under the body's own key: why.
    SignatureDoesNotVerify(String),
}

impl core::fmt::Display for FulfillmentRefusal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NotAnEnvelope(why) => write!(f, "not a signed SoFi object: {why}"),
            Self::NotAFulfillment(class) => write!(f, "the envelope signs class {class:#06x}"),
            Self::BodyDoesNotDecode(why) => write!(f, "the fulfillment does not decode: {why}"),
            Self::AlgorithmMismatch => write!(f, "the envelope's algorithm is not its body's"),
            Self::NotThisCell => write!(f, "the fulfillment names another cell"),
            Self::SignatureDoesNotVerify(why) => {
                write!(f, "the fulfillment's signature does not verify: {why}")
            }
        }
    }
}

/// The fulfillment envelope `bytes` is, when its body `names` holds and it
/// verifies under its own key, or why it is not. Which cell the body names
/// is tested before the signature, so bytes for another cell cost no
/// verification.
pub fn fulfillment_naming(
    bytes: &[u8],
    names: impl Fn(&TraderFulfillmentBody) -> bool,
) -> Result<Signed<TraderFulfillmentBody>, FulfillmentRefusal> {
    let env = SignedSofiObject::decode(bytes)
        .map_err(|e| FulfillmentRefusal::NotAnEnvelope(e.to_string()))?;
    if env.body_class() != class::SOFI_TRADER_FULFILLMENT_BODY {
        return Err(FulfillmentRefusal::NotAFulfillment(env.body_class()));
    }
    let body = TraderFulfillmentBody::decode(env.body_ccb())
        .map_err(|e| FulfillmentRefusal::BodyDoesNotDecode(e.to_string()))?;
    if body.signature_alg() != env.signature_alg() {
        return Err(FulfillmentRefusal::AlgorithmMismatch);
    }
    if !names(&body) {
        return Err(FulfillmentRefusal::NotThisCell);
    }
    verify_fulfillment(&body, env.signature(), body.claimant_public_key())
        .map_err(|e| FulfillmentRefusal::SignatureDoesNotVerify(e.to_string()))?;
    Ok(Signed {
        body,
        signature: env.signature().to_vec(),
    })
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)] // test asserts; a failure here is the signal
mod tests {
    use super::*;
    use crate::ccb::sigalg::SPHINCS_PLUS_SPX256F as ALG;
    use crate::sofi::validation::fixtures::{swap_fixture_n, trader_keys, dev, G};
    use crate::sofi::wire::{AttemptEntry, PrecommitLeg};

    fn d(byte: u8) -> D32 {
        [byte; 32]
    }

    /// The trader's key, as every fixture `P` commits it.
    fn key() -> &'static [u8] {
        &trader_keys().0
    }

    /// The trader's signature over `digest`.
    fn signed(digest: D32) -> Vec<u8> {
        crate::crypto::sphincs::sphincs_sign(&trader_keys().1, &digest).unwrap()
    }

    fn setup() -> SofiSetupBody {
        SofiSetupBody::new(G, dev(), 4, d(0x0A), d(0x0B), d(0x0C), ALG, key()).unwrap()
    }

    fn fulfillment(p: &TraderPrecommitBody) -> TraderFulfillmentBody {
        TraderFulfillmentBody::new(
            derive::precommit_id(p),
            vec![d(0x01), d(0x02)],
            p.legs()
                .iter()
                .map(|l| AttemptEntry {
                    vault_id: l.vault_id,
                    attempt: 0,
                })
                .collect(),
            p.position() + 1,
            ALG,
            key(),
            crate::sofi::validation::fixtures::TRADER_ATT_A,
        )
        .unwrap()
    }

    fn witness(p: &TraderPrecommitBody, leg: &PrecommitLeg) -> DlvPolicyFulfillmentBody {
        DlvPolicyFulfillmentBody {
            precommit_id: derive::precommit_id(p),
            external_commitment: *p.external_commitment(),
            vault_id: leg.vault_id,
            parent_root: leg.parent_root,
            shadow_core: d(0x5D),
        }
    }

    /// MR-SOFI-0007, MR-SOFI-0110, MR-SOFI-0134: an object's identity is
    /// computed over its canonical body, never its envelope. Each recognizer
    /// names a setup, a precommit and a fulfillment by the identity its body
    /// derives; an envelope over the same body whose signature differs is
    /// not recognized at all, so no envelope can name another object. `P` is
    /// published bare (SoFi Amendment S40), and `P` in a signed envelope is
    /// no precommit: the envelope carries no `P` at all.
    /// MUTATION CONTROL: deriving a recognized identity over the envelope
    /// bytes turns this red.
    #[test]
    fn an_objects_identity_is_its_body_whatever_envelope_carries_it() {
        let f = swap_fixture_n(2);
        let s = setup();
        let p = f.precommit.clone();
        let fb = fulfillment(&p);
        let setup_sig = signed(derive::setup_signing_digest(&s));
        let f_sig = signed(derive::fulfillment_signing_digest(&fb));
        let bytes = |publication: Publication<'_>| publication.object_bytes().unwrap();
        let flipped = |signature: &[u8]| {
            let mut other = signature.to_vec();
            other[0] ^= 0x01;
            other
        };

        let Some((setup_id, _)) = recognize_setup(&bytes(Publication::Setup {
            body: &s,
            signature: &setup_sig,
        })) else {
            panic!("the setup is recognized");
        };
        assert_eq!(setup_id, derive::setup_ref(&s));
        let (precommit_id, _) = recognize_precommit(&bytes(Publication::Precommit(&p)))
            .expect("the precommit is recognized");
        assert_eq!(precommit_id, derive::precommit_id(&p));
        let Some((fulfillment_id, _)) = recognize_fulfillment(&bytes(Publication::Fulfillment {
            body: &fb,
            signature: &f_sig,
        })) else {
            panic!("the fulfillment is recognized");
        };
        assert_eq!(fulfillment_id, derive::fulfillment_id(&fb));

        assert!(recognize_setup(&bytes(Publication::Setup {
            body: &s,
            signature: &flipped(&setup_sig),
        }))
        .is_none());
        assert_eq!(
            SignedSofiObject::new(
                class::SOFI_TRADER_PRECOMMIT_BODY,
                &p.encode(),
                ALG,
                &signed(derive::fulfillment_signing_digest(&fb)),
            ),
            Err(SofiWireError::UnsupportedSignedBodyClass {
                body_class: class::SOFI_TRADER_PRECOMMIT_BODY
            }),
            "no producer puts P in a signed envelope"
        );
        assert!(recognize_fulfillment(&bytes(Publication::Fulfillment {
            body: &fb,
            signature: &flipped(&f_sig),
        }))
        .is_none());
    }

    /// Every kind round-trips through its own recognizer with the identity
    /// the reader recomputes from the bytes equal to the locator it is
    /// indexed under.
    #[test]
    fn every_kind_is_recognized_under_the_locator_it_is_indexed_under() {
        let f = swap_fixture_n(2);
        let s = setup();
        let p = f.precommit.clone();
        let g = witness(&p, &p.legs()[0]);
        let fb = fulfillment(&p);

        let setup_pub = Publication::Setup {
            body: &s,
            signature: &signed(derive::setup_signing_digest(&s)),
        };
        let (rho, got) = recognize_setup(&setup_pub.object_bytes().unwrap()).unwrap();
        assert_eq!(got.body, s);
        assert_eq!(got.signature, signed(derive::setup_signing_digest(&s)));
        let locs = setup_pub.locators().unwrap();
        assert_eq!(locs[0].locator, rho);
        assert_eq!(rho, derive::setup_ref(&s));
        let (rel, _) = recognize_setup_by_relationship(&setup_pub.object_bytes().unwrap()).unwrap();
        assert_eq!(locs[1].locator, rel);
        assert_eq!(rel, derive::relationship_index_key(&G, &dev(), &d(0x0A)));

        let p_pub = Publication::Precommit(&p);
        assert_eq!(
            p_pub.object_bytes().unwrap(),
            p.encode(),
            "P is published bare"
        );
        let (pid, got) = recognize_precommit(&p_pub.object_bytes().unwrap()).unwrap();
        assert_eq!(got, p);
        assert_eq!(p_pub.locators().unwrap()[0].locator, pid);
        assert_eq!(pid, derive::precommit_id(&p));

        let pe_pub = Publication::Preimage(&f.preimage);
        let (loc, got) = recognize_preimage(&pe_pub.object_bytes().unwrap()).unwrap();
        assert_eq!(got, f.preimage);
        assert_eq!(pe_pub.locators().unwrap()[0].locator, loc);
        assert_eq!(loc, derive::preimage_locator(p.external_commitment()));

        let g_pub = Publication::PolicyFulfillment(&g);
        let (gid, got) = recognize_policy_fulfillment(&g_pub.object_bytes().unwrap()).unwrap();
        assert_eq!(got, g);
        assert_eq!(g_pub.locators().unwrap()[0].locator, gid);
        assert_eq!(gid, derive::policy_fulfillment_id(&g));

        let f_pub = Publication::Fulfillment {
            body: &fb,
            signature: &signed(derive::fulfillment_signing_digest(&fb)),
        };
        let (fid, got) = recognize_fulfillment(&f_pub.object_bytes().unwrap()).unwrap();
        assert_eq!(got.body, fb);
        assert_eq!(f_pub.locators().unwrap()[0].locator, fid);
        assert_eq!(fid, derive::fulfillment_id(&fb));
    }

    /// The namespace is part of the address, one per kind, so the same bytes
    /// under another kind have another address and are never that kind.
    #[test]
    fn each_kind_has_its_own_namespace_and_recognizes_nothing_else() {
        let f = swap_fixture_n(2);
        let s = setup();
        let p = f.precommit.clone();
        let g = witness(&p, &p.legs()[0]);
        let fb = fulfillment(&p);
        let pubs = [
            Publication::Setup {
                body: &s,
                signature: &signed(derive::setup_signing_digest(&s)),
            },
            Publication::Precommit(&p),
            Publication::Preimage(&f.preimage),
            Publication::PolicyFulfillment(&g),
            Publication::Fulfillment {
                body: &fb,
                signature: &signed(derive::fulfillment_signing_digest(&fb)),
            },
        ];
        let mut namespaces: Vec<&[u8]> =
            pubs.iter().map(|p| p.namespace().source_bytes()).collect();
        namespaces.sort();
        namespaces.dedup();
        assert_eq!(namespaces.len(), pubs.len(), "one namespace per kind");
        for (i, a) in pubs.iter().enumerate() {
            let bytes = a.object_bytes().unwrap();
            // The address changes with the namespace alone.
            for (j, b) in pubs.iter().enumerate() {
                if i != j {
                    assert_ne!(immutable_addr(b.namespace(), &bytes), a.address().unwrap());
                }
            }
            // Every other recognizer refuses these bytes.
            let recognized = [
                recognize_setup(&bytes).is_some(),
                recognize_precommit(&bytes).map(|(id, _)| id) == Ok(derive::precommit_id(&p)),
                recognize_preimage(&bytes).is_some(),
                recognize_policy_fulfillment(&bytes).is_some(),
                recognize_fulfillment(&bytes).is_some(),
            ];
            let expected: Vec<bool> = (0..5).map(|k| k == i).collect();
            assert_eq!(recognized.to_vec(), expected, "kind {i}");
        }
    }

    /// An envelope is recognized only when its signature verifies over its
    /// body under the key the body commits (SoFi §9: every object carries its
    /// own authority). A junk signature, or a real signature under another
    /// key, is not this object; neither is an envelope over non-canonical
    /// body bytes, or one whose algorithm disagrees with the body. Binding the
    /// committed key to the trader is the verifier's question, against the
    /// key the parent claim commits (`conformance::fulfillment_conformance`).
    #[test]
    fn an_envelope_is_recognized_only_when_its_signature_verifies_under_its_bodys_key() {
        let s = setup();
        let sig = signed(derive::setup_signing_digest(&s));
        let bytes = Publication::Setup {
            body: &s,
            signature: &sig,
        }
        .object_bytes()
        .unwrap();
        assert!(recognize_setup(&bytes).is_some());

        let junk = Publication::Setup {
            body: &s,
            signature: &[0x77; 8],
        }
        .object_bytes()
        .unwrap();
        assert!(
            recognize_setup(&junk).is_none(),
            "a signature that does not verify"
        );
        let (_, other_sk) = crate::crypto::sphincs::generate_sphincs_keypair().unwrap();
        let foreign = Publication::Setup {
            body: &s,
            signature: &crate::crypto::sphincs::sphincs_sign(
                &other_sk,
                &derive::setup_signing_digest(&s),
            )
            .unwrap(),
        }
        .object_bytes()
        .unwrap();
        assert!(
            recognize_setup(&foreign).is_none(),
            "a real signature under a key the body does not commit"
        );

        // A body padded with a trailing byte does not decode: the decoders
        // are strict, which is what makes decoded bytes canonical.
        let mut padded = s.encode();
        padded.push(0);
        let env = SignedSofiObject::new(class::SOFI_SETUP_BODY, &padded, ALG, &sig).unwrap();
        assert!(recognize_setup(&env.encode()).is_none());
        // An envelope whose algorithm is not the one the body commits. The
        // constructor refuses an undeclared algorithm, so this arrives only
        // as hostile bytes: the field sits after the 4-byte class envelope,
        // the 2-byte body class, the 4-byte length and the body.
        let mut hostile = bytes.clone();
        let alg_at = 4 + 2 + 4 + s.encode().len();
        assert_eq!(&hostile[alg_at..alg_at + 2], &ALG.to_be_bytes());
        hostile[alg_at..alg_at + 2].copy_from_slice(
            &crate::ccb::genesis::sigalg::RETIRED_SPHINCS_PLUS_SPX256F_V1.to_be_bytes(),
        );
        assert!(
            SignedSofiObject::decode(&hostile).is_ok(),
            "the envelope itself parses"
        );
        assert!(recognize_setup(&hostile).is_none());
    }

    /// A vault policy is published where the verifier fetches it: at the
    /// address a vault state names, which `policy_object_address` derives
    /// from the class and the bytes. The genesis preimage lands under its
    /// own namespace and is indexed under the vault's genesis locator and
    /// under the token locator of each token of its pair (Amendment S16).
    #[test]
    fn vault_objects_land_where_the_verifier_looks() {
        let pair =
            crate::ccb::state::MarketPolicy::beta_constant_product(d(0x40), d(0x41)).unwrap();
        let market = pair.encode();
        let fee = crate::ccb::state::FeePolicy::new(30).unwrap().encode();
        let release = crate::ccb::state::ReleasePolicy::beta_owner_local_full_close().encode();
        for (policy_class, bytes) in [
            (VaultPolicyClass::Market, &market),
            (VaultPolicyClass::Fee, &fee),
            (VaultPolicyClass::Release, &release),
        ] {
            let published = Publication::VaultPolicy {
                class: policy_class,
                bytes,
            };
            assert_eq!(
                Some(published.address().unwrap()),
                crate::ccb::decode::policy_object_address(policy_class.class(), bytes),
                "{policy_class:?} lands at the address a vault state names"
            );
            assert!(published.locators().unwrap().is_empty());
        }
        let state = crate::sofi::wire::VaultStateLeaf {
            owner_genesis: G,
            owner_device_id: dev(),
            create_position: 7,
            market_policy: crate::ccb::decode::policy_object_address(class::MARKET_POLICY, &market)
                .unwrap(),
            fee_policy: crate::ccb::decode::policy_object_address(class::FEE_POLICY, &fee).unwrap(),
            release_policy: crate::ccb::decode::policy_object_address(
                class::RELEASE_POLICY,
                &release,
            )
            .unwrap(),
            storage_set_id: d(0x77),
            generation: 0,
            reserve_a: 10_000,
            reserve_b: 20_000,
            status: crate::sofi::wire::VAULT_STATUS_ACTIVE,
        };
        let preimage = VaultGenesisPreimage {
            owner_genesis: G,
            owner_device_id: dev(),
            create_position: 7,
            state,
        };
        let genesis = Publication::VaultGenesis {
            preimage: &preimage,
            market: &pair,
        };
        assert_eq!(
            genesis.address().unwrap(),
            immutable_addr(
                TAG_DSM_SOFI_VAULT_GENESIS_OBJECT,
                &preimage.encode().unwrap()
            )
        );
        assert_eq!(
            genesis.locators().unwrap(),
            vec![
                Locator {
                    index_namespace: TAG_DSM_SOFI_VAULT_GENESIS_LOCATOR.source_bytes(),
                    locator: derive::vault_genesis_locator(&preimage.vault_id()),
                },
                Locator {
                    index_namespace: TAG_DSM_SOFI_VAULT_TOKEN_LOCATOR.source_bytes(),
                    locator: derive::vault_token_locator(&d(0x40)),
                },
                Locator {
                    index_namespace: TAG_DSM_SOFI_VAULT_TOKEN_LOCATOR.source_bytes(),
                    locator: derive::vault_token_locator(&d(0x41)),
                },
            ]
        );

        // A market the state does not commit would index the vault under
        // tokens it does not trade: nothing is indexed.
        let other =
            crate::ccb::state::MarketPolicy::beta_constant_product(d(0x40), d(0x42)).unwrap();
        assert_eq!(
            Publication::VaultGenesis {
                preimage: &preimage,
                market: &other,
            }
            .locators(),
            Err(SofiWireError::MarketNotCommitted)
        );
    }

    // ── escrow vaults (SoFi Amendment S21) ────────────────────────────────

    fn escrow_terms(token: u8) -> EscrowTerms {
        let referee = crate::sofi::wire::EscrowSigner::new(ALG, &[0x5A; 64]).unwrap();
        EscrowTerms::new(
            d(token),
            escrow::external_commitment(b"a match"),
            vec![crate::sofi::wire::EscrowBranch::new(
                crate::sofi::wire::EscrowOutcome::new(b"void", vec![referee]).unwrap(),
                G,
                dev(),
            )],
        )
        .unwrap()
    }

    fn escrow_genesis(terms: &EscrowTerms) -> VaultGenesisPreimage {
        let addr = escrow::terms_address(terms);
        VaultGenesisPreimage {
            owner_genesis: G,
            owner_device_id: dev(),
            create_position: 7,
            state: crate::sofi::wire::VaultStateLeaf {
                owner_genesis: G,
                owner_device_id: dev(),
                create_position: 7,
                market_policy: addr,
                fee_policy: addr,
                release_policy: addr,
                storage_set_id: d(0x77),
                generation: 0,
                reserve_a: 2_500,
                reserve_b: 0,
                status: crate::sofi::wire::VAULT_STATUS_ACTIVE,
            },
        }
    }

    /// An escrow vault's genesis is found by its vault id and by the verdict
    /// cell its terms bind it to, and its terms by the address its slots name.
    #[test]
    fn an_escrow_vault_is_found_by_its_verdict_cell() {
        let terms = escrow_terms(0x40);
        let genesis = escrow_genesis(&terms);
        let published = Publication::EscrowVaultGenesis {
            preimage: &genesis,
            terms: &terms,
        };
        assert_eq!(
            published.locators().unwrap(),
            vec![
                Locator {
                    index_namespace: TAG_DSM_SOFI_VAULT_GENESIS_LOCATOR.source_bytes(),
                    locator: derive::vault_genesis_locator(&genesis.vault_id()),
                },
                Locator {
                    index_namespace: TAG_DSM_ESCROW_CELL_LOCATOR.source_bytes(),
                    locator: escrow::cell_locator(&escrow::verdict_cell_of(&terms)),
                },
            ]
        );
        assert_eq!(published.object_bytes().unwrap(), genesis.encode().unwrap());
        assert_eq!(
            Publication::EscrowTerms(&terms).address().unwrap(),
            escrow::terms_address(&terms)
        );
        // Terms other than the ones the slots name would index the vault
        // under a cell it is not bound to.
        let other = escrow_terms(0x41);
        assert_eq!(
            Publication::EscrowVaultGenesis {
                preimage: &genesis,
                terms: &other,
            }
            .locators(),
            Err(SofiWireError::EscrowTermsNotCommitted)
        );
    }

    /// A computed escrow vault's genesis is found by its vault id and by the
    /// match cell its terms bind it to (SoFi Amendment S22), and its terms
    /// share the escrow terms namespace.
    #[test]
    fn a_computed_escrow_vault_is_found_by_its_match_cell() {
        use crate::sofi::wire::{ComputedBranch, ComputedEscrowTerms, ComputedTable};
        let key = |b: u8| crate::sofi::wire::EscrowSigner::new(ALG, &[b; 64]).unwrap();
        let computed = |token: u8| {
            ComputedEscrowTerms::new(
                d(token),
                escrow::external_commitment(b"a match"),
                ComputedTable::new(
                    d(0x9A),
                    d(0x5E),
                    key(0x3A),
                    key(0x3B),
                    crate::sofi::computed::start_commitment(&[0x3C; 32]),
                    crate::sofi::computed::start_commitment(&[0x3D; 32]),
                )
                .unwrap(),
                vec![
                    ComputedBranch::new(b"a-wins", G, dev()),
                    ComputedBranch::new(b"b-wins", G, dev()),
                    ComputedBranch::new(b"void", G, dev()),
                ],
            )
            .unwrap()
        };
        let terms = computed(0x40);
        let addr = escrow::terms_address_of(&terms.encode());
        let mut genesis = escrow_genesis(&escrow_terms(0x40));
        genesis.state.market_policy = addr;
        genesis.state.fee_policy = addr;
        genesis.state.release_policy = addr;
        let published = Publication::ComputedEscrowVaultGenesis {
            preimage: &genesis,
            terms: &terms,
        };
        assert_eq!(
            published.locators().unwrap(),
            vec![
                Locator {
                    index_namespace: TAG_DSM_SOFI_VAULT_GENESIS_LOCATOR.source_bytes(),
                    locator: derive::vault_genesis_locator(&genesis.vault_id()),
                },
                Locator {
                    index_namespace: TAG_DSM_ESCROW_CELL_LOCATOR.source_bytes(),
                    locator: escrow::cell_locator(&crate::sofi::computed::match_cell_of(&terms)),
                },
            ]
        );
        assert_eq!(
            Publication::ComputedEscrowTerms(&terms).address().unwrap(),
            addr
        );
        assert_eq!(
            Publication::ComputedEscrowVaultGenesis {
                preimage: &genesis,
                terms: &computed(0x41),
            }
            .locators(),
            Err(SofiWireError::EscrowTermsNotCommitted)
        );
    }

    /// A gathered verdict is indexed under its cell's statement locator for
    /// its outcome.
    #[test]
    fn a_gathered_verdict_is_found_by_its_statement() {
        let terms = escrow_terms(0x40);
        let signer = crate::sofi::wire::EscrowSigner::new(ALG, &[0x5A; 64]).unwrap();
        let verdict = EscrowVerdict::new(
            *terms.external_commitment(),
            terms.outcome_table(),
            b"void",
            vec![crate::sofi::wire::VerdictSignature::new(signer, &[0x99; 3]).unwrap()],
        )
        .unwrap();
        assert_eq!(
            Publication::EscrowVerdict(&verdict).locators().unwrap(),
            vec![Locator {
                index_namespace: TAG_DSM_ESCROW_STATEMENT_LOCATOR.source_bytes(),
                locator: escrow::statement_locator(&escrow::verdict_cell_of(&terms), b"void"),
            }]
        );
    }
}
