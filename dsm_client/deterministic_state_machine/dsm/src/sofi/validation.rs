// SPDX-License-Identifier: Apache-2.0

//! `RouteValidation(P, G, E)` — static semantic validity, Valid or Invalid
//! over evidence in hand (SoFi Amendment S3).
//!
//! This is the whole of what a verifier can decide about an operation from the
//! operation itself: the arithmetic, the write sets, the policies, the scope
//! and the bytes. It reads NO attempt index, no storage finality, no parent
//! canonicality and no outcome — those belong to consumption (F4), and keeping
//! them out is what makes a verdict a function of `P` alone, so every
//! fulfillment of one precommit sees the same one.
//!
//! ## Two values, and what is not one
//!
//! - `Invalid` — a bound was violated, arithmetic disagreed, or a rule the
//!   verifier can evaluate was broken. Permanent.
//! - `Valid` — every check passed.
//!
//! When an object the check needs is not in hand the predicate is not
//! evaluated: the refusal is `Incomplete`, naming what is missing, and the
//! acquisition layer fetches it. Missing evidence can never be read as
//! invalidity, and a proven violation stands whatever else is missing. That asymmetry is the whole of R13-1/R13-2.
//!
//! ## What Valid does NOT create
//!
//! Credit. A valid route is a legitimate proposal, nothing more: the trader's
//! output becomes canonical only when the fulfillment resolves Realized and
//! `advance_resolved` installs `P.realize_root` (P15-9, R15-5).

use std::collections::{BTreeMap, BTreeSet};

use crate::ccb::state::{FeePolicy, MarketPolicy, ReleasePolicy};
use crate::dlv::route_commit::constant_product_output_classified;
use crate::economic::keys::balance_key;
use crate::economic::lineage::AcceptedClaim;
use crate::economic::state::{EconomicBalanceState, EconomicLeafState};
use crate::shared_lineage::BundleStep;

use super::admission::{preimage_admissible, NotAdmissible};
use super::conformance::Validation;
use super::derive;
use super::escrow;
use super::smt::{verify_batch, FoldEntry, FoldError};
use super::wire::{
    next_position, ComputedEscrowTerms, CoreEntry, DlvCore, EscrowKind, EscrowTerms,
    SettlementBody, SettlementPreimage, SwapHop, TraderCore, TraderFulfillmentBody,
    TraderPreBalance, TraderPrecommitBody, TraderRelationshipLeaf, ValidationRef,
    VaultRelationshipLeaf, VaultStateLeaf, MAX_SETTLEMENT_PREIMAGE_BYTES, VAULT_STATUS_ACTIVE,
    VAULT_STATUS_RETIRED,
};

type D32 = [u8; 32];

/// A refusal a verifier can prove from what it has. Every variant is
/// permanent: no amount of further evidence turns one into Valid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Invalid {
    /// `P(E)` exceeds the frozen byte bound (R8-12).
    PreimageTooLarge { bytes: usize, max: usize },
    /// `E` does not recompute from the preimage, so P names another operation.
    ExternalCommitmentMismatch,
    /// `P`'s legs are not exactly the operation's DLV parents.
    LegsDoNotMatchPrecommit,
    /// A core is not the trader's, or not at the successor position (P15-1).
    CoreIdentityMismatch,
    /// `P.void_root != T°.pre_root` (P15-2).
    VoidRootIsNotThePreRoot,
    /// `𝒞_E^pre` does not carry the typed parent reference of the parent `P`
    /// names, so `E` does not commit to the parent the operation extends
    /// (P conformance rule 2).
    ParentReferenceNotInClosure,
    /// `P.realize_root` is not what the trader core folds to under `E` (P15-2).
    RealizeRootIsNotTheFold,
    /// A core's entries do not fold: the paths are not of one tree.
    CoreDoesNotFold { reason: &'static str },
    /// A write set holds an entry the branch does not permit, or is missing
    /// one it requires (P15-7).
    WriteSetNotExact { core: &'static str },
    /// A leaf's stated pre-value is not the value of the evidence supplied
    /// for it.
    LeafPreValueMismatch,
    /// A leaf's post-value is not what the operation's own arithmetic makes it.
    LeafPostValueMismatch,
    /// A hop's output is not the constant-product output of its inputs.
    PriceIsNotTheConstantProduct { hop: usize },
    /// A hop's input is not the previous hop's output, or the route's ends are
    /// not the intent's.
    RouteDoesNotChain { hop: usize },
    /// A split route's hops do not sum to the intent's input and output
    /// (SoFi Amendment S19).
    SplitDoesNotSum,
    /// A token is not one of its vault's pair.
    TokenIsNotInTheVaultPair { hop: usize },
    /// The operation crosses a vault pinned to another storage set.
    NetworkScopeMismatch,
    /// A policy object the vault names does not decode under the beta profile.
    /// The family check lives in the decoder, so a release policy that is not
    /// the close family simply has no decoding — and therefore cannot
    /// authorize a close.
    PolicyDoesNotDecode { class: u16 },
    /// A close's reserves are not the vault's committed reserves, or the
    /// retired state is not both-zero at generation + 1.
    CloseDoesNotRetireExactly,
    /// The closer is not the vault's owner (P15-11).
    NotTheVaultOwner,
    /// The vault's own state does not derive the vault id it is stored under,
    /// so the state was taken from another vault.
    VaultIdIsNotTheOwnersDerivation,
    /// The operation touches a vault that is not Active. Retired is terminal.
    VaultIsNotActive,
    /// The close names the reserved DSM-succession authority, which this
    /// protocol has not activated (R18-1). A verifier KNOWS the branch is not
    /// live, so this is Invalid and never Incomplete.
    OwnerAuthorityNotActivated,
    /// More hops than this release runs (`ROUTE_MAX_LEGS`, SoFi §19.4 rule
    /// 2). The bytes are canonical; the route is not run, so it never
    /// consumes a key, and its keys are skipped like any refused route's.
    TooManyLegs { legs: usize, max: usize },
    /// A vault's generation, a reserve or a balance would overflow. Refused,
    /// never wrapped.
    CheckedArithmetic { what: &'static str },
    /// A relationship entry does not advance from the base the cores agree on.
    RelationshipBaseMismatch,
    /// A vault leaf the operation writes is not the class that key holds — an
    /// observed absence or a wrong leaf type, not a missing fetch.
    VaultLeafIsNotItsClass,
    /// `B°` names a core that is not the one `P(E)` carries. The reference is
    /// what binds the body to the cores, so a mismatch is not a detail.
    SettlementCoreReferenceMismatch { field: &'static str },
    /// A `V°` relationship entry, or the leaf it advances, belongs to another
    /// trader than the core's own marker says.
    RelationshipIdentityMismatch,
    /// A leg's setup names another trader than the precommit's.
    SetupNotThisTrader,
    /// A leg's setup names another vault than the leg's.
    SetupNotThisVault,
    /// A leg's setup is not signed by the precommit's trader key.
    SetupSignature(crate::sofi::signature::SignatureError),
    /// A leg's setup names a claim at its position other than the one the
    /// trader's lineage accepted there (SoFi §16, Amendment S9).
    SetupClaimRefIsNotTheAcceptedClaim,
    /// Lineage validation established the trader's lineage Invalid at or
    /// before the setup's position, so no claim was accepted there and the
    /// setup cannot be valid (SoFi Amendment S13). `reason` is lineage
    /// validation's own account of why.
    SetupLineageIsInvalid { reason: String },
    /// A token's committed policy does not parse.
    TokenPolicyDoesNotParse { token: D32 },
    /// A token's committed policy forbids transfer, so it cannot be a market
    /// leg — the vault's, or any hop's through it (SoFi §19.5, §49).
    TokenNotTransferable { token: D32 },
    /// `𝒞_E^pre` does not name exactly one `TraderPreBalance` for each
    /// balance `T°` states as present before the trade: one is missing, one
    /// matches no such entry, or two name one entry (SoFi Amendment S12).
    /// Known from the committed bytes, so never Incomplete.
    TraderPreBalanceSetNotExact,
    /// Bytes that re-derive the address `𝒞_E^pre` names are not a
    /// `TraderPreBalance`: `E` committed an object that has no reading.
    TraderPreBalanceDoesNotDecode(crate::ccb::decode::DecodeError),
    /// A `TraderPreBalance` names another trader than `P`'s.
    TraderPreBalanceNotThisTrader,
    /// A Close or a Swap names a vault whose terms are not a market: an
    /// escrow vault has no market and no owner close (SoFi Amendment S21).
    TermsAreNotAMarket,
    /// A Release names a vault whose terms are not escrow terms (SoFi
    /// Amendment S21).
    TermsAreNotEscrow,
    /// Bytes that re-derive the address an escrow vault's slots name are not
    /// `EscrowTerms`: the vault committed terms that have no reading.
    EscrowTermsDoNotDecode(crate::ccb::decode::DecodeError),
    /// A Release names a verdict cell other than the one its vault's terms
    /// derive.
    VerdictCellIsNotTheTerms,
    /// A Release names an outcome no branch of its vault's terms has.
    OutcomeHasNoBranch,
    /// A Release's trader is not the recipient of the branch it names.
    NotTheBranchRecipient,
    /// A Release's amount is not the vault's whole held amount, or the vault
    /// holds a second reserve.
    ReleaseIsNotTheWholeAmount,
    /// `F.precommit_id` does not name this `P`, so `F` is not this
    /// operation's exercise.
    FulfillmentNamesAnotherPrecommit,
    /// `F` fixes no attempt for a vault `P` names (conformance item 4), so
    /// no attempt consumed that vault's parent.
    NoAttemptForLeg,
}

/// The conjunction, as an accumulator: any Invalid dominates, and only in its
/// absence does missing evidence stop the predicate. A validator that returned
/// on the first missing object would let evidence a verifier happens not to
/// hold mask an invalidity it could already prove. So every
/// INDEPENDENTLY decidable check runs, and only checks that genuinely need the
/// missing datum are skipped.
#[derive(Debug, Default)]
struct Verdict {
    invalid: Option<Invalid>,
    missing: Option<Missing>,
}

impl Verdict {
    /// Fold one check's outcome in. The first Invalid is kept, because it is
    /// the one that is permanent.
    fn note(&mut self, outcome: Result<(), Refusal>) {
        match outcome {
            Ok(()) => {}
            Err(Refusal::Invalid(reason)) => {
                if self.invalid.is_none() {
                    self.invalid = Some(reason);
                }
            }
            Err(Refusal::Incomplete(what)) => {
                if self.missing.is_none() {
                    self.missing = Some(what);
                }
            }
        }
    }

    /// Run a check that produces a value, folding its refusal in and handing
    /// back `None` when it could not run.
    fn get<T>(&mut self, outcome: Result<T, Refusal>) -> Option<T> {
        match outcome {
            Ok(value) => Some(value),
            Err(refusal) => {
                self.note(Err(refusal));
                None
            }
        }
    }

    fn finish(self) -> Result<(), Refusal> {
        if let Some(reason) = self.invalid {
            return Err(Refusal::Invalid(reason));
        }
        if let Some(what) = self.missing {
            return Err(Refusal::Incomplete(what));
        }
        Ok(())
    }
}

/// An object the acquisition layer has not yet got for `RouteValidation`.
/// Never a statement about the operation, and never a predicate value: the
/// predicate is not evaluated until nothing is missing (Amendment S3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Missing {
    /// A policy object named by a vault state, by content address.
    Policy { addr: D32 },
    /// A `TraderPreBalance` `𝒞_E^pre` names, by its content address (SoFi
    /// Amendment S12).
    TraderPreBalance { addr: D32 },
    /// The pre-state of a vault leaf a core writes.
    VaultLeaf { vault_id: D32, key: D32 },
    /// The vault's own state leaf, which every branch needs.
    VaultState { vault_id: D32 },
    /// The signed setup envelope stored at `ρ` for one of P's legs.
    Setup { setup_ref: D32 },
    /// The claim this verifier accepted at a position of P's trader, which a
    /// setup names by `claim_ref`, or the lineage verdict that none can be
    /// (SoFi Amendments S9, S13).
    AcceptedClaim { economic_position: u64 },
    /// Lineage validation of P's trader has not reached a verdict at a
    /// setup's position yet, and its own account of why: the setup waits
    /// (SoFi Amendment S13).
    LineageNotEstablished {
        economic_position: u64,
        reason: String,
    },
    /// Bytes were supplied for an address but do not authenticate to it. They
    /// establish NOTHING — note 9: a non-verifying candidate can never prove
    /// invalidity, it only fails to supply the object.
    NonVerifyingObject { addr: D32 },
    /// The `TokenPolicyV3` bytes a market token's policy commit names.
    TokenPolicy { commit: D32 },
}

/// Why validation stopped. `Invalid` is the predicate's value. `Incomplete`
/// is not a value at all: the evidence lacks an object, so the predicate is
/// not evaluated yet, and the acquisition layer fetches what is named
/// (Amendment S3). A missing or non-verifying object never proves invalidity
/// (note 9); an invalidity provable from what is in hand stands regardless.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    Invalid(Invalid),
    Incomplete(Missing),
}

impl Refusal {
    /// The predicate's value, when the refusal is one.
    pub fn validation(&self) -> Result<Validation, Missing> {
        match self {
            Self::Invalid(_) => Ok(Validation::Invalid),
            Self::Incomplete(m) => Err(m.clone()),
        }
    }
}

/// What a trader's balance leaf held before the operation, as the exercise
/// carries it (SoFi Amendment S12).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TraderLeafPre {
    Balance(EconomicBalanceState),
    /// The leaf held nothing: a first credit of that token.
    Absent,
}

/// What a vault's leaf held before the operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VaultLeafPre {
    State(VaultStateLeaf),
    Relationship(VaultRelationshipLeaf),
    Absent,
}

/// Everything `RouteValidation` consumes, complete for its preimage. The
/// acquisition layer builds it only once every item [`EvidenceNeeds`] and the
/// fetched vault states name is in hand and authenticates; until then it
/// reports [`Missing`] and retries, and the predicate is not evaluated.
///
/// Gate G2: `Default` exists only under `cfg(test)`. Production code builds
/// this ONLY from fetched bytes, through [`Evidence::acquired`] at the end of
/// an acquisition (rebuild step R5): vault leaf pre values from the vault
/// lineage it fetched, policy objects from the immutable store under the
/// address the vault state commits, and the trader's `TraderPreBalance`
/// objects under the addresses `𝒞_E^pre` names. The trader's leaf pre values
/// are not supplied at all: `validate` derives them from `T°` and those
/// objects (SoFi Amendment S12). Nothing is defaulted or filled in.
#[derive(Debug, Clone)]
#[cfg_attr(test, derive(Default))]
pub struct Evidence {
    /// Canonical bytes by content address: the policy objects a vault names,
    /// and the `TraderPreBalance` objects `𝒞_E^pre` names.
    pub objects: BTreeMap<D32, Vec<u8>>,
    /// Pre-states of vault leaves, by `(vault_id, key)`.
    pub vault_leaves: BTreeMap<(D32, D32), VaultLeafPre>,
    /// The signed setup envelope stored at `ρ`, for every leg of P: what
    /// `SetupValid` is decided over (SoFi §16, §20.1).
    pub setups: BTreeMap<D32, Vec<u8>>,
    /// Exact `TokenPolicyV3` bytes by `policy_commit`, for both tokens of
    /// every vault the operation touches, an intermediate token included
    /// (SoFi §19.5, §49). Re-hashed to the commit under `TAG_DSM_POLICY` when
    /// consumed: bytes supplied under a commit prove nothing by themselves.
    pub token_policies: BTreeMap<D32, Vec<u8>>,
    /// What lineage validation established about P's trader at each setup's
    /// position: the claim it accepted there, which the setup's `claim_ref`
    /// is checked against, or the verdict that the lineage is invalid (SoFi
    /// Amendments S9, S13). Only lineage validation produces either.
    pub setup_lineages: BTreeMap<u64, SetupLineage>,
}

/// What a settlement preimage needs fetched before `validate` can reach a
/// verdict: every trader leaf a core reads or writes, and for every vault the
/// core touches, its state leaf and every leaf the core reads or writes. The
/// policy objects are named by the vault state once it is in hand
/// ([`EvidenceNeeds::policies_of`]).
///
/// Derived from the preimage alone, so an acquisition fetches exactly what
/// Core will consume — no more (nothing is trusted because it exists) and no
/// less (an item not fetched is `Incomplete`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct EvidenceNeeds {
    /// The addresses of the `TraderPreBalance` objects `𝒞_E^pre` names.
    pub trader_pre_balances: BTreeSet<D32>,
    /// Per vault: the keys of its leaves, the state key included.
    pub vaults: BTreeMap<D32, BTreeSet<D32>>,
    /// The `ρ` of every leg of P: each leg's setup envelope, for `SetupValid`.
    pub setups: BTreeSet<D32>,
}

impl EvidenceNeeds {
    pub fn of(precommit: &TraderPrecommitBody, preimage: &SettlementPreimage) -> Self {
        let setups = precommit.legs().iter().map(|leg| leg.setup_ref).collect();
        let trader_pre_balances = named_pre_balances(preimage).into_iter().collect();
        let mut vaults: BTreeMap<D32, BTreeSet<D32>> = BTreeMap::new();
        for core in preimage.dlv_cores() {
            let keys = vaults.entry(*core.vault_id()).or_default();
            keys.insert(derive::vault_state_key(core.vault_id()));
            keys.extend(core.entries().iter().map(CoreEntry::key));
        }
        if let SettlementBody::Close { vault_id, .. } | SettlementBody::Release { vault_id, .. } =
            preimage.settlement()
        {
            vaults
                .entry(*vault_id)
                .or_default()
                .insert(derive::vault_state_key(vault_id));
        }
        Self {
            trader_pre_balances,
            vaults,
            setups,
        }
    }

    /// The objects a vault state's slots name, by class and address: a
    /// market's three policies, or an escrow vault's one terms object (SoFi
    /// Amendment S21).
    /// The two token policies a vault's market names: what the transferable
    /// check of SoFi §49 is decided over, for both tokens of every hop.
    pub fn token_policies_of(market: &crate::ccb::state::MarketPolicy) -> [D32; 2] {
        [*market.token_a(), *market.token_b()]
    }

    pub fn policies_of(state: &VaultStateLeaf) -> Vec<(u16, D32)> {
        if VaultTerms::slots_name_escrow(state) {
            return vec![(crate::ccb::class::ESCROW_TERMS, state.market_policy)];
        }
        vec![
            (crate::ccb::class::MARKET_POLICY, state.market_policy),
            (crate::ccb::class::FEE_POLICY, state.fee_policy),
            (crate::ccb::class::RELEASE_POLICY, state.release_policy),
        ]
    }
}

/// What lineage validation established about a trader at one setup's
/// position (SoFi Amendments S9, S13).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SetupLineage {
    /// The claim lineage validation accepted at the position.
    Accepted(AcceptedClaim),
    /// Lineage validation established the lineage Invalid at or before the
    /// position.
    Invalid(InvalidLineage),
    /// Lineage validation has not reached a verdict at the position: the
    /// evidence it needs is not in hand, or it cannot yet pass a SoFi
    /// position. Nothing is established and the setup waits; `reason` is
    /// lineage validation's own account of why.
    NotEstablished { reason: String },
}

/// The verdict that a trader's lineage is invalid at or before a position,
/// as lineage validation returned it. No accepted claim is synthesized in
/// its place: the negative fact is the verdict itself (SoFi Amendment S13).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InvalidLineage {
    genesis: D32,
    device_id: D32,
    position: u64,
    reason: String,
}

/// What lineage validation of trader `(genesis, device_id)` up to `position`
/// establishes for a setup there (SoFi Amendment S13):
/// - an accepted claim is the claim the setup is checked against;
/// - `Invalid`, evidence that verified as wrong, and `Quarantined`, a
///   divergent write-once register cell, are the verdict that the lineage is
///   invalid at or before `position`;
/// - `Incomplete` (evidence not in hand) and `Unresolved` (a SoFi position
///   the walk cannot yet pass) establish nothing: `NotEstablished`, with the
///   failure as lineage validation reported it, class included. The setup
///   waits.
pub fn setup_lineage(
    genesis: D32,
    device_id: D32,
    position: u64,
    validated: Result<AcceptedClaim, crate::economic::provenance::PeerLineageFailure>,
) -> SetupLineage {
    use crate::economic::provenance::PeerLineageFailure as F;
    match validated {
        Ok(claim) => SetupLineage::Accepted(claim),
        Err(F::Invalid(reason) | F::Quarantined(reason)) => SetupLineage::Invalid(InvalidLineage {
            genesis,
            device_id,
            position,
            reason,
        }),
        Err(
            failure @ (F::Incomplete(..)
            | F::NotFinal(..)
            | F::Unresolved(..)
            | F::CarryRefused(..)),
        ) => SetupLineage::NotEstablished {
            reason: failure.to_string(),
        },
    }
}

impl Evidence {
    /// The one production constructor: what an acquisition fetched. Every
    /// item is checked again when consumed — an object against its address,
    /// a leaf against the core that names it — so supplying a map proves
    /// nothing by itself.
    pub fn acquired(
        objects: BTreeMap<D32, Vec<u8>>,
        vault_leaves: BTreeMap<(D32, D32), VaultLeafPre>,
        setups: BTreeMap<D32, Vec<u8>>,
        token_policies: BTreeMap<D32, Vec<u8>>,
        setup_lineages: BTreeMap<u64, SetupLineage>,
    ) -> Self {
        Self {
            objects,
            vault_leaves,
            setups,
            token_policies,
            setup_lineages,
        }
    }

    /// The bytes a vault's address names, AUTHENTICATED against that address
    /// under the class's own namespace.
    ///
    /// Supplying bytes under a key proves nothing — the map is the verifier's
    /// own cache, not evidence. Bytes that do not re-derive the requested
    /// address are a non-verifying candidate: they leave the object
    /// unsupplied (Incomplete) and can never make an operation Invalid, which
    /// is note 9 exactly. Only authenticated bytes may establish anything.
    fn policy_bytes(&self, addr: &D32, object_class: u16) -> Result<&[u8], Refusal> {
        let bytes = self
            .objects
            .get(addr)
            .map(Vec::as_slice)
            .ok_or(Refusal::Incomplete(Missing::Policy { addr: *addr }))?;
        let derived = crate::ccb::decode::policy_object_address(object_class, bytes).ok_or(
            Refusal::Incomplete(Missing::NonVerifyingObject { addr: *addr }),
        )?;
        if derived != *addr {
            return Err(Refusal::Incomplete(Missing::NonVerifyingObject {
                addr: *addr,
            }));
        }
        Ok(bytes)
    }

    /// The escrow terms at `addr`, AUTHENTICATED against it under the terms
    /// namespace (SoFi Amendment S21). Bytes not in hand, or that do not
    /// re-derive `addr`, supply nothing (note 9).
    fn terms_bytes(&self, addr: &D32) -> Result<&[u8], Refusal> {
        let bytes = self
            .objects
            .get(addr)
            .map(Vec::as_slice)
            .ok_or(Refusal::Incomplete(Missing::Policy { addr: *addr }))?;
        if escrow::terms_address_of(bytes) != *addr {
            return Err(Refusal::Incomplete(Missing::NonVerifyingObject {
                addr: *addr,
            }));
        }
        Ok(bytes)
    }

    /// The `TraderPreBalance` at `addr`, AUTHENTICATED against it. Bytes not
    /// in hand, or that do not re-derive `addr`, supply nothing (note 9).
    /// Bytes that do re-derive it are the object `E` committed, so one that
    /// does not decode is known to have no reading: Invalid.
    fn pre_balance(&self, addr: &D32) -> Result<TraderPreBalance, Refusal> {
        let bytes =
            self.objects
                .get(addr)
                .ok_or(Refusal::Incomplete(Missing::TraderPreBalance {
                    addr: *addr,
                }))?;
        if derive::closure_content_address(crate::ccb::class::SOFI_TRADER_PRE_BALANCE, bytes)
            != Some(*addr)
        {
            return Err(Refusal::Incomplete(Missing::NonVerifyingObject {
                addr: *addr,
            }));
        }
        TraderPreBalance::decode(bytes)
            .map_err(|why| Refusal::Invalid(Invalid::TraderPreBalanceDoesNotDecode(why)))
    }

    fn vault_leaf(&self, vault_id: &D32, key: &D32) -> Result<&VaultLeafPre, Refusal> {
        self.vault_leaves
            .get(&(*vault_id, *key))
            .ok_or(Refusal::Incomplete(Missing::VaultLeaf {
                vault_id: *vault_id,
                key: *key,
            }))
    }

    /// The vault's own state before the operation.
    ///
    /// A state the verifier has not fetched is Incomplete. A key it HAS
    /// fetched and found empty, or holding another leaf class, is Invalid:
    /// that is an observation about the vault, not a gap in what is held.
    pub(crate) fn vault_state(&self, vault_id: &D32) -> Result<VaultStateLeaf, Refusal> {
        let key = derive::vault_state_key(vault_id);
        match self.vault_leaf(vault_id, &key)? {
            VaultLeafPre::State(s) => Ok(s.clone()),
            VaultLeafPre::Absent | VaultLeafPre::Relationship(_) => {
                Err(Refusal::Invalid(Invalid::VaultLeafIsNotItsClass))
            }
        }
    }
}

/// A vault's three policy objects, each decoded from the bytes its content
/// address named. A policy is never taken on the operation's word.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Policies {
    pub market: MarketPolicy,
    pub fee: FeePolicy,
    pub release: ReleasePolicy,
}

impl Policies {
    /// The three policies `state` commits, from the objects `evidence` holds,
    /// each re-addressed before it is decoded.
    pub fn resolve(evidence: &Evidence, state: &VaultStateLeaf) -> Result<Self, Refusal> {
        let market = crate::ccb::decode::decode_market_policy(
            evidence.policy_bytes(&state.market_policy, crate::ccb::class::MARKET_POLICY)?,
        )
        .map_err(|_| {
            Refusal::Invalid(Invalid::PolicyDoesNotDecode {
                class: crate::ccb::class::MARKET_POLICY,
            })
        })?;
        let fee = crate::ccb::decode::decode_fee_policy(
            evidence.policy_bytes(&state.fee_policy, crate::ccb::class::FEE_POLICY)?,
        )
        .map_err(|_| {
            Refusal::Invalid(Invalid::PolicyDoesNotDecode {
                class: crate::ccb::class::FEE_POLICY,
            })
        })?;
        let release = crate::ccb::decode::decode_release_policy(
            evidence.policy_bytes(&state.release_policy, crate::ccb::class::RELEASE_POLICY)?,
        )
        .map_err(|_| {
            Refusal::Invalid(Invalid::PolicyDoesNotDecode {
                class: crate::ccb::class::RELEASE_POLICY,
            })
        })?;
        Ok(Self {
            market,
            fee,
            release,
        })
    }
}

/// What a vault's three policy slots name (SoFi §19.9, the slot rule): a
/// market's three policies, or one escrow terms object, which all three slots
/// name. The slots of a market name objects of three classes, each addressed
/// under its own namespace, so they can never all be equal: equal slots are
/// an escrow vault's, and the bytes they name must authenticate as its terms.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VaultTerms {
    Market(Policies),
    Escrow(EscrowTerms),
    /// Computed escrow terms (SoFi Amendment S22): the class of the bytes
    /// the slots name decides the kind.
    Computed(ComputedEscrowTerms),
}

impl VaultTerms {
    /// Whether `state`'s three slots name one object: an escrow vault's.
    pub fn slots_name_escrow(state: &VaultStateLeaf) -> bool {
        state.market_policy == state.fee_policy && state.fee_policy == state.release_policy
    }

    /// The terms `state` commits, from the objects `evidence` holds, each
    /// re-addressed before it is decoded.
    pub fn resolve(evidence: &Evidence, state: &VaultStateLeaf) -> Result<Self, Refusal> {
        if Self::slots_name_escrow(state) {
            let bytes = evidence.terms_bytes(&state.market_policy)?;
            let terms = EscrowKind::decode(bytes)
                .map_err(|why| Refusal::Invalid(Invalid::EscrowTermsDoNotDecode(why)))?;
            return Ok(match terms {
                EscrowKind::Signed(terms) => Self::Escrow(terms),
                EscrowKind::Computed(terms) => Self::Computed(terms),
            });
        }
        Ok(Self::Market(Policies::resolve(evidence, state)?))
    }

    /// A market's policies; an escrow vault has none, so a Close or a Swap
    /// against one is Invalid.
    pub fn market(self) -> Result<Policies, Refusal> {
        match self {
            Self::Market(policies) => Ok(policies),
            Self::Escrow(..) | Self::Computed(..) => {
                Err(Refusal::Invalid(Invalid::TermsAreNotAMarket))
            }
        }
    }

    /// An escrow vault's terms, of either kind; a market has none, so a
    /// Release against one is Invalid.
    pub fn escrow(self) -> Result<EscrowKind, Refusal> {
        match self {
            Self::Escrow(terms) => Ok(EscrowKind::Signed(terms)),
            Self::Computed(terms) => Ok(EscrowKind::Computed(terms)),
            Self::Market(..) => Err(Refusal::Invalid(Invalid::TermsAreNotEscrow)),
        }
    }

    /// The tokens the vault holds: a market's pair, or an escrow vault's one
    /// token.
    pub fn tokens(&self) -> Vec<D32> {
        match self {
            Self::Market(policies) => EvidenceNeeds::token_policies_of(&policies.market).to_vec(),
            Self::Escrow(terms) => vec![*terms.token()],
            Self::Computed(terms) => vec![*terms.token()],
        }
    }
}

/// The half of `SetupValid` for one leg of P (SoFi §16, §20.1) that a setup's
/// own bytes decide: the setup the leg names by `ρ` is the canonical envelope
/// whose body re-derives `ρ`, names P's trader and the leg's vault, and is
/// signed by P's trader key.
///
/// Bytes that do not authenticate to `ρ` supply nothing (note 9).
fn setup_signed(
    precommit: &TraderPrecommitBody,
    leg: &crate::sofi::wire::PrecommitLeg,
    evidence: &Evidence,
) -> Result<crate::sofi::publication::Signed<crate::sofi::wire::SofiSetupBody>, Refusal> {
    let bytes = evidence
        .setups
        .get(&leg.setup_ref)
        .ok_or(Refusal::Incomplete(Missing::Setup {
            setup_ref: leg.setup_ref,
        }))?;
    let non_verifying = || {
        Refusal::Incomplete(Missing::NonVerifyingObject {
            addr: leg.setup_ref,
        })
    };
    let (rho, signed) =
        crate::sofi::publication::recognize_setup(bytes).ok_or_else(non_verifying)?;
    if rho != leg.setup_ref {
        return Err(non_verifying());
    }
    let body = &signed.body;
    if body.genesis() != precommit.genesis() || body.device_id() != precommit.device_id() {
        return Err(Refusal::Invalid(Invalid::SetupNotThisTrader));
    }
    if *body.vault_id() != leg.vault_id {
        return Err(Refusal::Invalid(Invalid::SetupNotThisVault));
    }
    crate::sofi::signature::verify_setup(body, &signed.signature, precommit.claimant_public_key())
        .map_err(|e| Refusal::Invalid(Invalid::SetupSignature(e)))?;
    Ok(signed)
}

/// `SetupValid` for one leg of P (SoFi §16, §20.1): [`setup_signed`], and the
/// setup names by `claim_ref` the claim the trader's lineage accepted at its
/// position (Amendment S9). An accepted claim of another trader supplies
/// nothing.
fn setup_valid(
    precommit: &TraderPrecommitBody,
    leg: &crate::sofi::wire::PrecommitLeg,
    evidence: &Evidence,
) -> Result<(), Refusal> {
    let signed = setup_signed(precommit, leg, evidence)?;
    let body = &signed.body;
    let missing_claim = Refusal::Incomplete(Missing::AcceptedClaim {
        economic_position: body.position(),
    });
    let accepted = match evidence.setup_lineages.get(&body.position()) {
        None => return Err(missing_claim),
        Some(SetupLineage::Invalid(verdict)) => {
            // A verdict about another trader, or another position, says
            // nothing about this setup.
            if verdict.genesis != *body.genesis()
                || verdict.device_id != *body.device_id()
                || verdict.position != body.position()
            {
                return Err(missing_claim);
            }
            return Err(Refusal::Invalid(Invalid::SetupLineageIsInvalid {
                reason: verdict.reason.clone(),
            }));
        }
        Some(SetupLineage::NotEstablished { reason }) => {
            return Err(Refusal::Incomplete(Missing::LineageNotEstablished {
                economic_position: body.position(),
                reason: reason.clone(),
            }))
        }
        Some(SetupLineage::Accepted(accepted)) => accepted,
    };
    if accepted.genesis() != *body.genesis()
        || accepted.device_id() != *body.device_id()
        || accepted.economic_position() != body.position()
    {
        return Err(missing_claim);
    }
    if accepted.claim_ref() != *body.claim_ref() {
        return Err(Refusal::Invalid(
            Invalid::SetupClaimRefIsNotTheAcceptedClaim,
        ));
    }
    Ok(())
}

/// Every token of a vault the operation touches passes its policy for a
/// transfer (SoFi §19.5, §19.9, §49; MR-SOFI-0311): both tokens of a market,
/// an intermediate token of a route included, and an escrow vault's one
/// token. ERA and dBTC are pre-rooted and never consult a policy. Any other
/// token's `TokenPolicyV3` bytes are re-hashed to its commit before they
/// establish anything.
fn vault_tokens_permitted(
    core: &crate::sofi::wire::DlvCore,
    evidence: &Evidence,
) -> Result<(), Refusal> {
    let state = evidence.vault_state(core.vault_id())?;
    for commit in VaultTerms::resolve(evidence, &state)?.tokens() {
        if crate::core::token::builtin_token_id_for_policy_commit(&commit).is_some() {
            continue;
        }
        let bytes = evidence
            .token_policies
            .get(&commit)
            .ok_or(Refusal::Incomplete(Missing::TokenPolicy { commit }))?;
        let derived = crate::crypto::blake3::domain_hash_bytes(
            crate::common::domain_tags::TAG_DSM_POLICY,
            bytes,
        );
        if derived != commit {
            return Err(Refusal::Incomplete(Missing::NonVerifyingObject {
                addr: commit,
            }));
        }
        let policy = crate::economic::token_policy::parse_token_policy(bytes)
            .map_err(|_| Refusal::Invalid(Invalid::TokenPolicyDoesNotParse { token: commit }))?;
        crate::economic::issuance::check_market_leg_permitted(&policy)
            .map_err(|_| Refusal::Invalid(Invalid::TokenNotTransferable { token: commit }))?;
    }
    Ok(())
}

/// `RouteValidation(P, G, E)`: Valid or Invalid over complete evidence, or
/// the object still missing (Amendment S3).
pub fn route_validation(
    precommit: &TraderPrecommitBody,
    preimage: &SettlementPreimage,
    evidence: &Evidence,
) -> Result<Validation, Missing> {
    match validate(precommit, preimage, evidence) {
        Ok(()) => Ok(Validation::Valid),
        Err(r) => r.validation(),
    }
}

/// `RouteValidation` over the operation alone — nothing fetched and nothing
/// of the verifier's (MR-DSM-0041, MR-DSM-0042): `Some(reason)` when the
/// route is Invalid whatever storage holds, so nothing is read to know it;
/// `None` when nothing in hand refutes it. It is [`validate`] over empty
/// evidence: Invalid dominates whatever is missing, so an item that needs a
/// fetch never hides a refusal and never makes one.
pub fn route_invalid_in_hand(
    precommit: &TraderPrecommitBody,
    preimage: &SettlementPreimage,
) -> Option<Invalid> {
    let nothing = Evidence::acquired(
        BTreeMap::new(),
        BTreeMap::new(),
        BTreeMap::new(),
        BTreeMap::new(),
        BTreeMap::new(),
    );
    match validate(precommit, preimage, &nothing) {
        Err(Refusal::Invalid(why)) => Some(why),
        Ok(()) | Err(Refusal::Incomplete(..)) => None,
    }
}

/// One vault's state after the operation: the root its tree holds, and the
/// leaf preimages that root commits for the keys this operation touched.
///
/// Built by [`vault_post_states`] from the fold and by nothing else: what a
/// vault chain grows by (`VaultChain::extend`) and what the head store
/// records is always a state Core recomputed, never one a caller stated.
/// Another layer holds one only as Core hands it over, established: a
/// walk's generation or a realized advance's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultPostState {
    vault_id: D32,
    /// `R_g`: the root this operation was built on, as the core states it.
    /// Carried so a recorded head is its own chain link — a store that kept
    /// only the post root would hold a set of roots and not a chain, and a
    /// parent's status is asked about a GENERATION.
    pre_root: D32,
    /// `g`: the generation `pre_root` belongs to, from the pre state.
    pre_generation: u64,
    /// `R_{g+1}`: the post root the vault core's own entries fold to against
    /// the pre-root the core states. The same value `validate` computes and
    /// discards, returned here because the vault head store needs it.
    root: D32,
    /// The vault state leaf at `vault_state_key(v)`, with its generation
    /// advanced and its reserves priced by the vault's own policies.
    state: VaultStateLeaf,
    /// The relationship leaf this operation advanced, at its own key: the
    /// trader's leaf in THIS vault's tree, which is not the trader's own
    /// relationship leaf in its own tree.
    relationship: Option<(D32, VaultRelationshipLeaf)>,
    /// `E` of the operation that consumed `pre_root`: what a recorded
    /// generation names as the consumption that produced it.
    consumed_by: D32,
    /// The vault core's write set as the fold took it, every path against
    /// `pre_root`: what a held witness advances through (SoFi Amendment
    /// S24).
    entries: Vec<FoldEntry>,
    /// What a reader needs to read this generation (SoFi Amendment S23):
    /// the attempt that consumed `pre_root`, `E`, the trader's `(G, DevID,
    /// q)` and the route's other legs. Discovery only: the step a
    /// checkpoint's bundle carries for this generation.
    step: BundleStep,
    /// What the vault step's proof is proven from (owner ruling 2026-11-22):
    /// the pre state, the operation, the trader's relationship and both
    /// paths against `pre_root`, all as this recomputation took them. `None`
    /// where the operation is not the one shape the vault step proves (the
    /// state leaf and the trader's relationship leaf, nothing else).
    witness: Option<econ_vault_step::reference::StepWitness>,
}

impl VaultPostState {
    pub fn vault_id(&self) -> &D32 {
        &self.vault_id
    }

    /// `E` of the operation whose consumption of `pre_root` produced this
    /// state.
    pub fn consumed_by(&self) -> &D32 {
        &self.consumed_by
    }

    /// `R_g`, the root the operation was built on.
    pub fn pre_root(&self) -> &D32 {
        &self.pre_root
    }

    /// `g`, the generation of `pre_root`.
    pub fn pre_generation(&self) -> u64 {
        self.pre_generation
    }

    /// `R_{g+1}`, the post root.
    pub fn root(&self) -> &D32 {
        &self.root
    }

    /// `g + 1`, the generation of the post state.
    pub fn generation(&self) -> u64 {
        self.state.generation
    }

    pub fn state(&self) -> &VaultStateLeaf {
        &self.state
    }

    pub fn relationship(&self) -> Option<&(D32, VaultRelationshipLeaf)> {
        self.relationship.as_ref()
    }

    /// The write set that folds `pre_root` to `root`.
    pub fn entries(&self) -> &[FoldEntry] {
        &self.entries
    }

    /// This generation's bundle step.
    pub fn step(&self) -> &BundleStep {
        &self.step
    }

    /// The vault step's witness for this generation, when the operation is
    /// one the vault step proves.
    pub fn proof_witness(&self) -> Option<&econ_vault_step::reference::StepWitness> {
        self.witness.as_ref()
    }
}

#[cfg(test)]
impl VaultPostState {
    /// A post state stated for a test of what advances through one;
    /// in-crate only.
    pub(crate) fn of_write_set_for_test(
        vault_id: D32,
        pre_root: D32,
        root: D32,
        state: VaultStateLeaf,
        relationship: Option<(D32, VaultRelationshipLeaf)>,
        entries: Vec<FoldEntry>,
    ) -> Self {
        Self {
            vault_id,
            pre_root,
            pre_generation: state.generation - 1,
            root,
            state,
            relationship,
            consumed_by: [0xE5; 32],
            entries,
            step: BundleStep::Vault {
                attempt: 0,
                external_commitment: [0xE5; 32],
                trader_genesis: [0x61; 32],
                trader_device_id: [0x62; 32],
                trader_position: 1,
                siblings: Vec::new(),
            },
            witness: None,
        }
    }
}

/// The bundle step of the generation an exercise of `(P, F)` makes in
/// `vault_id` (SoFi Amendment S23), from the pair alone: the attempt `F`
/// fixed for that vault, `P`'s `E` and trader, `q = F.position`, and `P`'s
/// other legs as `(vault, parent root)`. Every reader of the pair derives
/// the same step.
fn vault_bundle_step(
    precommit: &TraderPrecommitBody,
    fulfillment: &TraderFulfillmentBody,
    vault_id: &D32,
) -> Result<BundleStep, Refusal> {
    require(
        *fulfillment.precommit_id() == derive::precommit_id(precommit),
        Invalid::FulfillmentNamesAnotherPrecommit,
    )?;
    let attempt = fulfillment
        .attempts()
        .iter()
        .find(|entry| entry.vault_id == *vault_id)
        .ok_or(Refusal::Invalid(Invalid::NoAttemptForLeg))?
        .attempt;
    Ok(BundleStep::Vault {
        attempt,
        external_commitment: *precommit.external_commitment(),
        trader_genesis: *precommit.genesis(),
        trader_device_id: *precommit.device_id(),
        trader_position: fulfillment.position(),
        siblings: precommit
            .legs()
            .iter()
            .filter(|leg| leg.vault_id != *vault_id)
            .map(|leg| (leg.vault_id, leg.parent_root))
            .collect(),
    })
}

/// Every vault's state after the operation, recomputed from the pre states the
/// evidence holds and the settlement's own terms — never read back from
/// anything the producer stated.
///
/// This is the vault side of [`trader_post_states`], and it exists for the
/// same reason: a verifier that resolves a position has to be able to keep
/// the state that position selected, or the next trade against that vault has
/// no evidence to stand on. It decides no canonicality. `advance_resolved`
/// already selected the state; this only says what the state IS.
///
/// The root is the fold's, so it is authenticated by the same arithmetic the
/// verdict used: the core's entries against the pre-root the core states. A
/// caller that stored a root from anywhere else would be storing an opinion.
///
/// Core's own: a recomputation is not an establishment. What reaches another
/// layer is a generation Core established — one a walk classified `Consumed`
/// ([`super::resolve::SofiReads::record_generation`]) or one a realized
/// advance selected ([`super::lineage::ResolvedAdvance::vault_generations`])
/// — so a device's record of a vault, which follows Core (MR-DSM-0331), is
/// written from nothing else.
pub(crate) fn vault_post_states(
    precommit: &TraderPrecommitBody,
    fulfillment: &TraderFulfillmentBody,
    preimage: &SettlementPreimage,
    evidence: &Evidence,
) -> Result<Vec<VaultPostState>, Refusal> {
    let e = *precommit.external_commitment();
    let mut out = Vec::with_capacity(preimage.dlv_cores().len());
    for core in preimage.dlv_cores() {
        let vault_id = *core.vault_id();
        let pre_state = evidence.vault_state(&vault_id)?;
        let post_state = match preimage.settlement() {
            SettlementBody::Swap { hops, .. } => {
                let (index, hop) = hops
                    .iter()
                    .enumerate()
                    .find(|(_, h)| h.vault_id == vault_id)
                    .ok_or(Refusal::Invalid(Invalid::LegsDoNotMatchPrecommit))?;
                let policies = VaultTerms::resolve(evidence, &pre_state)?.market()?;
                swap_vault_post(&pre_state, &policies, hop, index)?
            }
            SettlementBody::Close { .. } | SettlementBody::Release { .. } => {
                retire_vault_post(&pre_state)?
            }
        };
        // The state the core STATES must be the state the arithmetic reaches.
        // Without this the store would keep a state nothing verified.
        let state_key = derive::vault_state_key(&vault_id);
        let stated_post = core
            .entries()
            .iter()
            .find(|entry| entry.key() == state_key)
            .map(|entry| stated(entry).1)
            .ok_or(Refusal::Invalid(Invalid::WriteSetNotExact { core: "V°" }))?;
        let computed = derive::vault_state_leaf_value(&post_state)
            .map_err(|_| Refusal::Invalid(Invalid::LeafPostValueMismatch))?;
        require(
            stated_post == Some(computed),
            Invalid::LeafPostValueMismatch,
        )?;

        // The relationship leaf this operation advanced, if it advanced one.
        let relationship = core.entries().iter().find_map(|entry| match entry {
            CoreEntry::Relationship { base, .. } => Some((
                entry.key(),
                VaultRelationshipLeaf {
                    trader_genesis: *core.trader_genesis(),
                    trader_device_id: *core.trader_device_id(),
                    leaf: derive::relationship_leaf_next(base, &e),
                },
            )),
            _ => None,
        });

        let entries = dlv_fold_entries(core, &e, evidence)?;
        let root = fold_core(&entries, core.pre_root())?;
        let step = vault_bundle_step(precommit, fulfillment, &vault_id)?;
        let witness = step_witness(
            core,
            &pre_state,
            preimage.settlement(),
            evidence,
            &entries,
            &e,
            &step,
        )?;
        out.push(VaultPostState {
            vault_id,
            pre_root: *core.pre_root(),
            pre_generation: pre_state.generation,
            root,
            state: post_state,
            relationship,
            consumed_by: e,
            entries,
            step,
            witness,
        });
    }
    Ok(out)
}

/// The vault step's witness of one vault's generation, from what
/// `vault_post_states` already took: a swap's, a close's or a release's.
/// Each changes the vault's authenticated state, so each is a step of the
/// vault's recursive proof (owner, 2026-12-05: "If either modifies
/// authenticated DLV state, it must advance the recursive proof."). `None`
/// unless the vault core writes exactly the state leaf and the trader's
/// relationship leaf, the one shape the vault step proves.
fn step_witness(
    core: &DlvCore,
    pre_state: &VaultStateLeaf,
    settlement: &SettlementBody,
    evidence: &Evidence,
    entries: &[FoldEntry],
    e: &D32,
    step: &BundleStep,
) -> Result<Option<econ_vault_step::reference::StepWitness>, Refusal> {
    use econ_vault_step::reference as vs;
    let vault_id = *core.vault_id();
    let BundleStep::Vault { attempt, .. } = step else {
        return Ok(None);
    };
    let state_key = derive::vault_state_key(&vault_id);
    let rel_key =
        derive::relationship_key(core.trader_genesis(), core.trader_device_id(), &vault_id);
    let (Some(state_entry), Some(rel_entry), Some(relationship_base)) = (
        entries.iter().find(|entry| entry.key == state_key),
        entries.iter().find(|entry| entry.key == rel_key),
        core.entries().iter().find_map(|entry| match entry {
            CoreEntry::Relationship { base, .. } => Some(*base),
            _ => None,
        }),
    ) else {
        return Ok(None);
    };
    if entries.len() != 2 {
        return Ok(None);
    }
    let (token_a, token_b, fee_bps, hop, kind) = match settlement {
        SettlementBody::Swap { hops, .. } => {
            let Some(hop) = hops.iter().find(|hop| hop.vault_id == vault_id) else {
                return Ok(None);
            };
            let policies = Policies::resolve(evidence, pre_state)?;
            let (token_a, token_b) = (*policies.market.token_a(), *policies.market.token_b());
            (
                token_a,
                token_b,
                policies.fee.fee_bps(),
                vs::Hop {
                    in_is_a: hop.token_in == token_a,
                    amount_in: hop.amount_in,
                    amount_out: hop.amount_out,
                },
                vs::Kind::Swap,
            )
        }
        SettlementBody::Close { .. } => {
            let policies = Policies::resolve(evidence, pre_state)?;
            (
                *policies.market.token_a(),
                *policies.market.token_b(),
                policies.fee.fee_bps(),
                vs::Hop::none(),
                vs::Kind::Close,
            )
        }
        SettlementBody::Release {
            verdict_cell,
            outcome,
            ..
        } => {
            let terms = evidence.terms_bytes(&pre_state.market_policy)?.to_vec();
            // An escrow vault names no market pair and no fee. The step
            // takes a strictly ordered pair of 32-byte values all the same
            // and reads nothing of a release from it: the owner's two
            // coordinates, in order.
            let (low, high) = if pre_state.owner_genesis < pre_state.owner_device_id {
                (pre_state.owner_genesis, pre_state.owner_device_id)
            } else {
                (pre_state.owner_device_id, pre_state.owner_genesis)
            };
            if low == high {
                return Ok(None);
            }
            (
                low,
                high,
                0,
                vs::Hop::none(),
                vs::Kind::Release(vs::Release {
                    terms,
                    verdict_cell: *verdict_cell,
                    outcome: outcome.clone(),
                }),
            )
        }
    };
    Ok(Some(vs::StepWitness {
        vault_id,
        state: vs::VaultStateLeaf {
            owner_genesis: pre_state.owner_genesis,
            owner_device_id: pre_state.owner_device_id,
            create_position: pre_state.create_position,
            market_policy: pre_state.market_policy,
            fee_policy: pre_state.fee_policy,
            release_policy: pre_state.release_policy,
            storage_set_id: pre_state.storage_set_id,
            generation: pre_state.generation,
            reserve_a: pre_state.reserve_a,
            reserve_b: pre_state.reserve_b,
            status: pre_state.status,
        },
        token_a,
        token_b,
        fee_bps,
        hop,
        kind,
        trader_genesis: *core.trader_genesis(),
        trader_device_id: *core.trader_device_id(),
        relationship_base,
        relationship_present: rel_entry.pre.is_some(),
        external_commitment: *e,
        attempt: *attempt,
        state_path: state_entry.path.to_vec(),
        relationship_path: rel_entry.path.to_vec(),
    }))
}
/// What a settlement MOVES in the trader's own balances: `(token, credit,
/// debit)` per endpoint.
///
/// ONE derivation, shared by [`trader_post_states`] and by the adoption gate
/// in `sofi::lineage::advance_resolved`. They must not compute this
/// separately: a gate that disagreed with the transition about which tokens
/// are being received would be checking a different operation from the one
/// about to be installed.
///
/// ENDPOINTS ONLY, and that is what settles the multi-hop case. A route
/// `A -> B -> C` moves the trader's `A` and `C`; the intermediate `B` exists
/// only BETWEEN hops (`RouteValidation` requires `hops[i].token_out ==
/// hops[i+1].token_in`, and the route's ends to be the intent's), and it is
/// held by the DLVs across the hop rather than by the trader. So `B` never
/// becomes a trader balance leaf, and no rule about the trader's tokens
/// reaches it. A close is different: BOTH of the vault's reserve assets are
/// credited back to the owner. A release credits an escrow vault's one token
/// to the branch's recipient.
pub fn trader_movements(
    preimage: &SettlementPreimage,
    evidence: &Evidence,
) -> Result<Vec<(D32, u64, u64)>, Refusal> {
    Ok(match preimage.settlement() {
        SettlementBody::Swap {
            token_in,
            amount_in,
            token_out,
            exact_out,
            ..
        } => vec![(*token_out, *exact_out, 0), (*token_in, 0, *amount_in)],
        SettlementBody::Close {
            vault_id,
            reserve_a,
            reserve_b,
            ..
        } => {
            let state = evidence.vault_state(vault_id)?;
            let policies = VaultTerms::resolve(evidence, &state)?.market()?;
            vec![
                (*policies.market.token_a(), *reserve_a, 0),
                (*policies.market.token_b(), *reserve_b, 0),
            ]
        }
        // A release pays the whole amount of the vault's one token to the
        // branch's recipient, and debits nothing (SoFi Amendment S21).
        SettlementBody::Release {
            vault_id, amount, ..
        } => {
            let state = evidence.vault_state(vault_id)?;
            let terms = VaultTerms::resolve(evidence, &state)?.escrow()?;
            vec![(*terms.token(), *amount, 0)]
        }
    })
}

/// The tokens a settlement CREDITS to the trader — what actually arrives.
///
/// A debited token is not here: you cannot be handed a token by spending it,
/// and a balance you already hold was adopted before it arrived. Neither is a
/// zero credit, which writes no leaf.
pub fn trader_credits(
    preimage: &SettlementPreimage,
    evidence: &Evidence,
) -> Result<Vec<D32>, Refusal> {
    Ok(trader_movements(preimage, evidence)?
        .into_iter()
        .filter(|(_, credit, _)| *credit > 0)
        .map(|(token, _, _)| token)
        .collect())
}

/// One trader balance a settlement moves: the amount under the pre-root and
/// the amount under the realize root, for one token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TraderBalanceChange {
    pub policy_commit: D32,
    /// What the balance leaf held before the operation; zero for an absent
    /// leaf.
    pub before: u64,
    /// What it holds after; zero is a leaf absent after the operation.
    pub after: u64,
}

/// One entry of `T°` after the operation: its key, its post state, and — for
/// a balance leaf — the change the settlement made to it.
type TraderPost = (D32, Option<EconomicLeafState>, Option<TraderBalanceChange>);

/// The addresses of the `TraderPreBalance` objects `𝒞_E^pre` names, in
/// reference order (SoFi Amendment S12).
pub fn named_pre_balances(preimage: &SettlementPreimage) -> Vec<D32> {
    let mut out = Vec::new();
    for reference in preimage.settlement().closure().refs() {
        match reference {
            ValidationRef::ContentAddr { object_class, addr }
                if *object_class == crate::ccb::class::SOFI_TRADER_PRE_BALANCE =>
            {
                out.push(*addr)
            }
            ValidationRef::ContentAddr { .. }
            | ValidationRef::SingleRootClaim { .. }
            | ValidationRef::ConditionalClaim { .. }
            | ValidationRef::Setup { .. } => {}
        }
    }
    out
}

/// The token and amount of each `TraderPreBalance` `𝒞_E^pre` names, from the
/// objects `evidence` holds: the trader's balance before of every token it
/// held any of (SoFi Amendment S12).
pub(crate) fn trader_balances_before(
    preimage: &SettlementPreimage,
    evidence: &Evidence,
) -> Result<Vec<(D32, u64)>, Refusal> {
    named_pre_balances(preimage)
        .iter()
        .map(|addr| {
            let balance = evidence.pre_balance(addr)?;
            Ok((*balance.policy_commit(), balance.amount()))
        })
        .collect()
}

/// The trader's balances before the operation, for every balance entry of
/// `T°` (SoFi Amendment S12), read from the `TraderPreBalance` objects
/// `𝒞_E^pre` names and from nothing else — for every verifier, the trader
/// included. `T°` states each balance only by the hash of its leaf, so the
/// value arrives as an object. It counts only because it hashes to the leaf
/// the core states: [`check_trader_balances`] compares each with the value
/// `T°` states before the trade, and the post arithmetic binds it again.
///
/// - An entry that states its balance as absent is `Absent`, with no object.
/// - Every other balance entry has exactly one object, naming `P`'s trader
///   and keyed to the entry by `balance_key`.
/// - A count that differs, an object naming another trader, and an object
///   keyed to no such entry are Invalid: `E` commits all of it, so none of it
///   waits on the network. A missing number is wrong, never undecided.
/// - An object whose bytes are not in hand, or do not re-derive its address,
///   is missing (note 9): it proves nothing either way.
fn trader_pre_balances(
    precommit: &TraderPrecommitBody,
    preimage: &SettlementPreimage,
    evidence: &Evidence,
) -> Result<BTreeMap<D32, TraderLeafPre>, Refusal> {
    let mut stated_pre: BTreeMap<D32, Option<D32>> = BTreeMap::new();
    for entry in preimage.trader_core().entries() {
        match entry {
            CoreEntry::Mutation { .. } | CoreEntry::Read { .. } => {
                stated_pre.insert(entry.key(), stated(entry).0);
            }
            CoreEntry::Relationship { .. } => {}
        }
    }
    let present = stated_pre.values().filter(|value| value.is_some()).count();
    let named = named_pre_balances(preimage);
    require(named.len() == present, Invalid::TraderPreBalanceSetNotExact)?;

    let mut verdict = Verdict::default();
    let mut held: BTreeMap<D32, EconomicBalanceState> = BTreeMap::new();
    for addr in &named {
        let Some(balance) = verdict.get(evidence.pre_balance(addr)) else {
            continue;
        };
        if balance.trader_genesis() != precommit.genesis()
            || balance.trader_device_id() != precommit.device_id()
        {
            verdict.note(Err(Refusal::Invalid(
                Invalid::TraderPreBalanceNotThisTrader,
            )));
            continue;
        }
        held.insert(
            balance_key(
                precommit.genesis(),
                precommit.device_id(),
                balance.policy_commit(),
            ),
            EconomicBalanceState {
                policy_commit: *balance.policy_commit(),
                amount: balance.amount(),
            },
        );
    }
    verdict.finish()?;

    // Exactly one object for each balance the core states as present, and
    // none beside them. With the count above, an object keyed to no such
    // entry, or two keyed to one, leaves a stated balance without its number.
    let mut out = BTreeMap::new();
    for (key, value) in stated_pre {
        let pre = match (value, held.remove(&key)) {
            (None, None) => TraderLeafPre::Absent,
            (Some(_), Some(state)) => TraderLeafPre::Balance(state),
            (None, Some(_)) | (Some(_), None) => {
                return Err(Refusal::Invalid(Invalid::TraderPreBalanceSetNotExact))
            }
        };
        out.insert(key, pre);
    }
    Ok(out)
}

/// The one derivation behind [`trader_post_states`] and
/// [`trader_balance_changes`]: each post state recomputed from the pre state
/// the evidence holds and the movement the settlement commits, then bound to
/// the value the core states.
fn trader_posts(
    precommit: &TraderPrecommitBody,
    preimage: &SettlementPreimage,
    evidence: &Evidence,
) -> Result<Vec<TraderPost>, Refusal> {
    let e = *precommit.external_commitment();
    let movements = trader_movements(preimage, evidence)?;
    let pre = trader_pre_balances(precommit, preimage, evidence)?;
    let core = preimage.trader_core();
    let mut out = Vec::with_capacity(core.entries().len());
    for entry in core.entries() {
        let key = entry.key();
        let (post, change) = match entry {
            // A relationship advance states no post value of its own: the
            // next leaf is derived from the base and E, and the fold against
            // `P.R_realize` is what binds it (`trader_fold_entries`).
            CoreEntry::Relationship { vault_id, base, .. } => {
                out.push((
                    key,
                    Some(EconomicLeafState::Relationship(TraderRelationshipLeaf {
                        vault_id: *vault_id,
                        leaf: derive::relationship_leaf_next(base, &e),
                    })),
                    None,
                ));
                continue;
            }
            CoreEntry::Mutation { .. } | CoreEntry::Read { .. } => {
                let (token, credit, debit) = movements
                    .iter()
                    .find(|(t, ..)| {
                        balance_key(precommit.genesis(), precommit.device_id(), t) == key
                    })
                    .ok_or(Refusal::Invalid(Invalid::WriteSetNotExact { core: "T°" }))?;
                let before = match pre.get(&key) {
                    Some(TraderLeafPre::Balance(b)) if b.policy_commit == *token => b.amount,
                    Some(TraderLeafPre::Absent) => 0,
                    Some(TraderLeafPre::Balance(_)) | None => {
                        return Err(Refusal::Invalid(Invalid::LeafPreValueMismatch))
                    }
                };
                let after = before
                    .checked_add(*credit)
                    .and_then(|v| v.checked_sub(*debit))
                    .ok_or(Refusal::Invalid(Invalid::CheckedArithmetic {
                        what: "trader balance",
                    }))?;
                (
                    (after != 0).then_some(EconomicLeafState::Balance(EconomicBalanceState {
                        policy_commit: *token,
                        amount: after,
                    })),
                    TraderBalanceChange {
                        policy_commit: *token,
                        before,
                        after,
                    },
                )
            }
        };
        let value = post
            .as_ref()
            .map(|state| {
                state
                    .leaf_value()
                    .map_err(|_| Refusal::Invalid(Invalid::LeafPostValueMismatch))
            })
            .transpose()?;
        require(value == stated(entry).1, Invalid::LeafPostValueMismatch)?;
        out.push((key, post, Some(change)));
    }
    Ok(out)
}

/// The trader's leaves after the operation, for the keys `T°` touches — the
/// post STATE behind each post value the core states, so a verifier that
/// installs `P.R_realize` (stage 10 of §31, R13) also holds the leaves that
/// form it. Each state is recomputed from the pre state the evidence holds
/// and the movement the settlement commits, then bound to the value the core
/// states: a mismatch is the refusal `validate` gives for it. `None` is a leaf
/// absent after the operation (a zero balance). Keys the core does not touch
/// are unchanged and not listed.
pub fn trader_post_states(
    precommit: &TraderPrecommitBody,
    preimage: &SettlementPreimage,
    evidence: &Evidence,
) -> Result<Vec<(D32, Option<EconomicLeafState>)>, Refusal> {
    Ok(trader_posts(precommit, preimage, evidence)?
        .into_iter()
        .map(|(key, post, ..)| (key, post))
        .collect())
}

/// The trader balances the operation moves, each bound exactly as
/// [`trader_post_states`] binds its leaf: the balance before, from the pre
/// state the evidence holds, and after, recomputed from the settlement's
/// movement and equal to the value `T°` states under `P.R_realize`.
pub fn trader_balance_changes(
    precommit: &TraderPrecommitBody,
    preimage: &SettlementPreimage,
    evidence: &Evidence,
) -> Result<Vec<TraderBalanceChange>, Refusal> {
    Ok(trader_posts(precommit, preimage, evidence)?
        .into_iter()
        .filter_map(|(.., change)| change)
        .collect())
}

/// The same check, with the reason. Every refusal names what failed, so a test
/// asserts the rule rather than the verdict.
///
/// Checks compose under the three-valued conjunction rather than stopping at
/// the first refusal: an invalidity the verifier can already prove is never
/// masked by evidence it happens not to hold.
pub fn validate(
    precommit: &TraderPrecommitBody,
    preimage: &SettlementPreimage,
    evidence: &Evidence,
) -> Result<(), Refusal> {
    validate_each_setup(precommit, preimage, evidence, setup_valid)
}

/// The conjunction [`validate`] states, with `setup` as what each leg's setup
/// is held to.
fn validate_each_setup(
    precommit: &TraderPrecommitBody,
    preimage: &SettlementPreimage,
    evidence: &Evidence,
    setup: fn(
        &TraderPrecommitBody,
        &crate::sofi::wire::PrecommitLeg,
        &Evidence,
    ) -> Result<(), Refusal>,
) -> Result<(), Refusal> {
    let mut verdict = Verdict::default();

    let bytes = preimage
        .encode()
        .map_err(|_| Refusal::Invalid(Invalid::LegsDoNotMatchPrecommit))?;
    verdict.note(require(
        bytes.len() <= MAX_SETTLEMENT_PREIMAGE_BYTES,
        Invalid::PreimageTooLarge {
            bytes: bytes.len(),
            max: MAX_SETTLEMENT_PREIMAGE_BYTES,
        },
    ));
    // What this release runs, decided again here as stage 9 of §31 asks: at
    // most `ROUTE_MAX_LEGS` hops, and never the reserved owner authority
    // (R18-1). Both are read from `B°` alone, so a route past them is refuted
    // in hand and none of its legs is read.
    verdict.note(preimage_admissible(preimage).map_err(|refused| {
        Refusal::Invalid(match refused {
            NotAdmissible::TooManyLegs { legs, max } => Invalid::TooManyLegs { legs, max },
            NotAdmissible::OwnerAuthorityNotActivated => Invalid::OwnerAuthorityNotActivated,
        })
    }));
    // E binds the whole preimage, so this is what stops P naming one operation
    // and the preimage describing another.
    verdict.note(
        derive::recompute_e(preimage)
            .map_err(|_| Refusal::Invalid(Invalid::ExternalCommitmentMismatch))
            .and_then(|recomputed| {
                require(
                    recomputed == *precommit.external_commitment(),
                    Invalid::ExternalCommitmentMismatch,
                )
            }),
    );

    let trader_core = preimage.trader_core();
    verdict.note(require(
        trader_core.genesis() == precommit.genesis()
            && trader_core.device_id() == precommit.device_id()
            && Some(trader_core.position()) == next_position(precommit.position()).ok(),
        Invalid::CoreIdentityMismatch,
    ));
    // P15-2: the void root is where the lineage returns to, so it IS the core's
    // pre-root; there is no second place for them to disagree.
    verdict.note(require(
        *trader_core.pre_root() == *precommit.void_root(),
        Invalid::VoidRootIsNotThePreRoot,
    ));
    // P conformance rule 2: the parent P names is the typed parent reference
    // `𝒞_E^pre` carries. The closure is inside `B°`, so `E` commits to the
    // exact parent claim (ExactRegisteredParentClaim → 𝒞_E^pre → B° → E), and
    // a verifier fetches that claim by the reference.
    verdict.note(require(
        preimage
            .settlement()
            .closure()
            .refs()
            .contains(&precommit.parent_reference()),
        Invalid::ParentReferenceNotInClosure,
    ));
    // B° names its cores by digest. Those references are what bind the body to
    // the objects P(E) carries, so they are checked rather than assumed.
    verdict.note(check_settlement_core_references(precommit, preimage));

    // SetupValid for every required leg (SoFi §16, §20.1; MR-SOFI-0135,
    // 0205): canonical body encoding, ρ, the signature over m_setup, ClaimRef,
    // and the identity and vault relationship rules. FulfillmentConformance
    // carries only the durability half, SetupRegistered; without this,
    // setup validity would drop out of the conjunction realization depends on.
    for leg in precommit.legs() {
        verdict.note(setup(precommit, leg, evidence));
    }

    // Every token passes its policy on every SoFi leg, an intermediate token
    // included (SoFi §19.5, §49; MR-SOFI-0311): both tokens of every vault
    // the operation touches must be transferable.
    for core in preimage.dlv_cores() {
        verdict.note(vault_tokens_permitted(core, evidence));
    }

    match preimage.settlement() {
        SettlementBody::Swap {
            token_in,
            amount_in,
            token_out,
            exact_out,
            hops,
            ..
        } => validate_swap(
            &mut verdict,
            precommit,
            preimage,
            evidence,
            SwapIntent {
                token_in: *token_in,
                amount_in: *amount_in,
                token_out: *token_out,
                exact_out: *exact_out,
            },
            hops,
        ),
        SettlementBody::Close {
            vault_id,
            reserve_a,
            reserve_b,
            ..
        } => validate_close(
            &mut verdict,
            precommit,
            preimage,
            evidence,
            vault_id,
            *reserve_a,
            *reserve_b,
        ),
        SettlementBody::Release {
            vault_id,
            verdict_cell,
            outcome,
            amount,
            ..
        } => validate_release(
            &mut verdict,
            &ReleaseCheck {
                precommit,
                preimage,
                evidence,
                vault_id,
                verdict_cell,
                outcome,
                amount: *amount,
            },
        ),
    }
    verdict.finish()
}

/// `B°`'s core references must be the cores `P(E)` actually carries, and a
/// close's or a release's parent must be the leg `P` actually names.
///
/// Without this the references are decoration: the body could name one core
/// while the preimage carried another, and every later check would read the
/// carried one.
fn check_settlement_core_references(
    precommit: &TraderPrecommitBody,
    preimage: &SettlementPreimage,
) -> Result<(), Refusal> {
    let actual_trader = derive::trader_core_digest(
        &preimage
            .trader_core()
            .encode()
            .map_err(|_| Refusal::Invalid(Invalid::CoreIdentityMismatch))?,
    );
    let digest_of = |core: &DlvCore| -> Result<D32, Refusal> {
        Ok(derive::dlv_core_digest(&core.encode().map_err(|_| {
            Refusal::Invalid(Invalid::CoreIdentityMismatch)
        })?))
    };
    match preimage.settlement() {
        SettlementBody::Swap {
            hops,
            trader_core,
            dlv_cores,
            ..
        } => {
            require(
                *trader_core == actual_trader,
                Invalid::SettlementCoreReferenceMismatch {
                    field: "B°.trader_core",
                },
            )?;
            // One reference per carried core, positionally — P(E) fixes the
            // order by vault id, so there is nothing else it could mean.
            require(
                dlv_cores.len() == preimage.dlv_cores().len() && dlv_cores.len() == hops.len(),
                Invalid::SettlementCoreReferenceMismatch {
                    field: "B°.dlv_cores",
                },
            )?;
            for (reference, core) in dlv_cores.iter().zip(preimage.dlv_cores()) {
                require(
                    *reference == digest_of(core)?,
                    Invalid::SettlementCoreReferenceMismatch {
                        field: "B°.dlv_cores",
                    },
                )?;
            }
            Ok(())
        }
        SettlementBody::Close {
            vault_id,
            parent_root,
            setup_ref,
            trader_core,
            dlv_core,
            ..
        }
        | SettlementBody::Release {
            vault_id,
            parent_root,
            setup_ref,
            trader_core,
            dlv_core,
            ..
        } => {
            require(
                *trader_core == actual_trader,
                Invalid::SettlementCoreReferenceMismatch {
                    field: "B°.trader_core",
                },
            )?;
            let core = preimage.dlv_cores().first().ok_or(Refusal::Invalid(
                Invalid::SettlementCoreReferenceMismatch {
                    field: "B°.dlv_core",
                },
            ))?;
            require(
                preimage.dlv_cores().len() == 1 && *dlv_core == digest_of(core)?,
                Invalid::SettlementCoreReferenceMismatch {
                    field: "B°.dlv_core",
                },
            )?;
            // The one core is the vault B° names. Decided from the operation
            // alone: beside B°'s vault state only, an attempt whose core names
            // another vault was never refuted, since its evidence is read for
            // the core's vault, and it held B°'s vault's key for good (SA-84).
            require(
                *core.vault_id() == *vault_id,
                Invalid::SettlementCoreReferenceMismatch {
                    field: "B°.dlv_core.vault_id",
                },
            )?;
            // Its own parent must be the leg P names, and the core's.
            let leg = precommit
                .legs()
                .iter()
                .find(|l| l.vault_id == *vault_id)
                .ok_or(Refusal::Invalid(Invalid::LegsDoNotMatchPrecommit))?;
            require(
                *parent_root == leg.parent_root && *setup_ref == leg.setup_ref,
                Invalid::SettlementCoreReferenceMismatch {
                    field: "B°.parent_root/setup_ref",
                },
            )?;
            require(
                *core.pre_root() == *parent_root,
                Invalid::SettlementCoreReferenceMismatch {
                    field: "B°.parent_root",
                },
            )
        }
    }
}

struct SwapIntent {
    token_in: D32,
    amount_in: u64,
    token_out: D32,
    exact_out: u64,
}

/// The expected post-value of a trader balance leaf after a delta, and the
/// entry that must carry it.
fn balance_after(
    pre: &TraderLeafPre,
    policy_commit: &D32,
    credit: u64,
    debit: u64,
) -> Result<(Option<D32>, Option<D32>), Refusal> {
    let before = match pre {
        TraderLeafPre::Balance(b) => {
            if b.policy_commit != *policy_commit {
                return Err(Refusal::Invalid(Invalid::LeafPreValueMismatch));
            }
            b.amount
        }
        TraderLeafPre::Absent => 0,
    };
    let after = before
        .checked_add(credit)
        .and_then(|v| v.checked_sub(debit))
        .ok_or(Refusal::Invalid(Invalid::CheckedArithmetic {
            what: "trader balance",
        }))?;
    let pre_value = match pre {
        TraderLeafPre::Absent => None,
        TraderLeafPre::Balance(b) => Some(leaf_value_of_balance(b)?),
    };
    let post_value = if after == 0 {
        // A zero balance is the leaf's absence, never a leaf holding zero.
        None
    } else {
        Some(leaf_value_of_balance(&EconomicBalanceState {
            policy_commit: *policy_commit,
            amount: after,
        })?)
    };
    Ok((pre_value, post_value))
}

fn leaf_value_of_balance(state: &EconomicBalanceState) -> Result<D32, Refusal> {
    EconomicLeafState::Balance(state.clone())
        .leaf_value()
        .map_err(|_| {
            Refusal::Invalid(Invalid::CheckedArithmetic {
                what: "balance leaf encoding",
            })
        })
}

/// A core entry's stated pre and post, as the fold will read them.
pub(crate) fn stated(entry: &CoreEntry) -> (Option<D32>, Option<D32>) {
    match entry {
        CoreEntry::Mutation { pre, post, .. } => (absent_or(pre), absent_or(post)),
        CoreEntry::Read { value, .. } => (absent_or(value), absent_or(value)),
        CoreEntry::Relationship { .. } => (None, None),
    }
}

/// The wire carries a leaf's absence as the absent-leaf value, so the two
/// meanings never need a second encoding.
fn absent_or(value: &D32) -> Option<D32> {
    if *value == crate::economic::tree::ABSENT_LEAF {
        None
    } else {
        Some(*value)
    }
}

fn require(condition: bool, reason: Invalid) -> Result<(), Refusal> {
    if condition {
        Ok(())
    } else {
        Err(Refusal::Invalid(reason))
    }
}

/// The relationship entries of a core, by vault, with the base each states.
fn relationship_bases(entries: &[CoreEntry]) -> BTreeMap<D32, (D32, D32, D32)> {
    let mut out = BTreeMap::new();
    for e in entries {
        if let CoreEntry::Relationship {
            genesis,
            device_id,
            vault_id,
            base,
            ..
        } = e
        {
            out.insert(*vault_id, (*genesis, *device_id, *base));
        }
    }
    out
}

/// Turn a trader core's entries into fold entries, resolving each relationship
/// post through BindExt. This is the only place `E` enters a leaf value.
///
/// Everything comes from the core itself. A balance entry states its pre and
/// post values; a relationship entry's leaf before the operation is the one
/// its `base` names (SoFi Amendment S12), and the fold against `T°.pre_root`
/// is what proves the trader held it.
fn trader_fold_entries(
    core: &TraderCore,
    external_commitment: &D32,
) -> Result<Vec<FoldEntry>, Refusal> {
    let mut out = Vec::with_capacity(core.entries().len());
    for entry in core.entries() {
        let key = entry.key();
        let (pre, post) = match entry {
            CoreEntry::Mutation { .. } | CoreEntry::Read { .. } => stated(entry),
            CoreEntry::Relationship { vault_id, base, .. } => {
                let pre = Some(derive::trader_relationship_leaf_value(
                    &TraderRelationshipLeaf {
                        vault_id: *vault_id,
                        leaf: *base,
                    },
                ));
                let next = derive::relationship_leaf_next(base, external_commitment);
                let post = derive::trader_relationship_leaf_value(&TraderRelationshipLeaf {
                    vault_id: *vault_id,
                    leaf: next,
                });
                (pre, Some(post))
            }
        };
        out.push(FoldEntry {
            key,
            pre,
            post,
            path: Box::new(*entry_path(entry)?),
        });
    }
    Ok(out)
}

/// A verifier never panics on bytes it was handed. The wire constructor
/// already fixes the path depth, but this is the validation path: a malformed
/// entry that reached it is refused, not asserted away.
fn entry_path(
    entry: &CoreEntry,
) -> Result<&[D32; crate::economic::tree::ECONOMIC_SMT_HEIGHT], Refusal> {
    entry.path().try_into().map_err(|_| {
        Refusal::Invalid(Invalid::CoreDoesNotFold {
            reason: "an entry's authentication path is not one sibling per level",
        })
    })
}

/// Why [`generation_at`] could not place a root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum NotPlaced {
    /// The core's state entry path is not one sibling per level.
    Path(Refusal),
    /// The state leaf has no canonical value.
    Leaf(super::wire::SofiWireError),
}

/// The generation `state` places vault `vault_id`'s root `root` at, when
/// `preimage` carries that vault's core at `root` and the core's own path
/// proves `state` is the vault's state leaf under it: the state entry states
/// `state`'s value, and that value with the entry's path re-derives `root`.
/// `Ok(None)` when the preimage carries no such core or the core proves
/// another leaf; `Err` when the core's path is not one sibling per level, or
/// `state` has no value. The one fact refuting a named parent needs (SoFi
/// §23.5 arm (ii), MR-SOFI-0241), established from the exercise and one
/// object, with none of the route's validation evidence.
pub(crate) fn generation_at(
    preimage: &SettlementPreimage,
    vault_id: &D32,
    root: &D32,
    state: &VaultStateLeaf,
) -> Result<Option<u64>, NotPlaced> {
    let Some(core) = preimage
        .dlv_cores()
        .iter()
        .find(|core| core.vault_id() == vault_id && core.pre_root() == root)
    else {
        return Ok(None);
    };
    let key = derive::vault_state_key(vault_id);
    let Some(entry) = core.entries().iter().find(|entry| entry.key() == key) else {
        return Ok(None);
    };
    let Some(value) = stated(entry).0 else {
        return Ok(None);
    };
    let computed = derive::vault_state_leaf_value(state).map_err(NotPlaced::Leaf)?;
    let path = entry_path(entry).map_err(NotPlaced::Path)?;
    Ok((computed == value
        && crate::economic::tree::root_from_path(
            &key,
            &crate::economic::tree::leaf_node(&key, Some(&value)),
            path,
        ) == *root)
        .then_some(state.generation))
}

/// The pre values a vault core's leaves held, read from the core's own paths
/// against its pre-root (SoFi Amendment S24, the authenticated-root mode).
///
/// `state` is the vault state this verifier holds at that root. A
/// relationship entry's leaf is absent exactly when the absent leaf folds to
/// the pre-root by the entry's path; otherwise it is the leaf the entry's
/// base names, for this core's trader. Nothing here is taken on trust: the
/// fold over every entry ([`fold_core`]) accepts the core only when these
/// values and the paths are one tree under the pre-root, so an absence or a
/// base the tree does not hold cannot survive it.
pub fn vault_leaves_from_core(
    core: &DlvCore,
    state: &VaultStateLeaf,
) -> BTreeMap<(D32, D32), VaultLeafPre> {
    let vault_id = *core.vault_id();
    let mut out = BTreeMap::new();
    out.insert(
        (vault_id, derive::vault_state_key(&vault_id)),
        VaultLeafPre::State(state.clone()),
    );
    for entry in core.entries() {
        let CoreEntry::Relationship { base, .. } = entry else {
            continue;
        };
        let key = entry.key();
        // A path that is not one sibling per level proves nothing; the fold
        // refuses it whatever value is put beside it.
        let absent_root = entry_path(entry).map(|path| {
            crate::economic::tree::root_from_path(&key, &crate::economic::tree::ABSENT_LEAF, path)
        });
        let pre = match absent_root {
            Ok(root) if root == *core.pre_root() => VaultLeafPre::Absent,
            _ => VaultLeafPre::Relationship(VaultRelationshipLeaf {
                trader_genesis: *core.trader_genesis(),
                trader_device_id: *core.trader_device_id(),
                leaf: *base,
            }),
        };
        out.insert((vault_id, key), pre);
    }
    out
}

/// The same for a vault core, where a relationship leaf is the vault's own
/// class and the state leaf is checked by the caller.
fn dlv_fold_entries(
    core: &DlvCore,
    external_commitment: &D32,
    evidence: &Evidence,
) -> Result<Vec<FoldEntry>, Refusal> {
    let mut out = Vec::with_capacity(core.entries().len());
    for entry in core.entries() {
        let key = entry.key();
        let (pre, post) = match entry {
            CoreEntry::Mutation { .. } | CoreEntry::Read { .. } => stated(entry),
            CoreEntry::Relationship {
                genesis,
                device_id,
                base,
                ..
            } => {
                // The entry derives its OWN key from its own identity fields,
                // so an entry naming another trader would address that
                // trader's relationship key while the core wrote this
                // trader's value into it. All three identities must agree.
                require(
                    genesis == core.trader_genesis() && device_id == core.trader_device_id(),
                    Invalid::RelationshipIdentityMismatch,
                )?;
                // Both sides advance from the same h_j: the entry's base is
                // the core's relationship base, which is compared with T°'s.
                // Beside an absent vault-side leaf nothing else binds it, and
                // the vault's leaf became H(anything ‖ E) (SA-131).
                require(
                    *base == *core.relationship_base(),
                    Invalid::RelationshipBaseMismatch,
                )?;
                let held = evidence.vault_leaf(core.vault_id(), &key)?;
                let pre = match held {
                    VaultLeafPre::Absent => None,
                    VaultLeafPre::Relationship(r) => {
                        require(r.leaf == *base, Invalid::RelationshipBaseMismatch)?;
                        // And the leaf being advanced is this trader's leaf.
                        require(
                            r.trader_genesis == *core.trader_genesis()
                                && r.trader_device_id == *core.trader_device_id(),
                            Invalid::RelationshipIdentityMismatch,
                        )?;
                        Some(derive::vault_relationship_leaf_value(r))
                    }
                    VaultLeafPre::State(_) => {
                        return Err(Refusal::Invalid(Invalid::LeafPreValueMismatch))
                    }
                };
                let next = derive::relationship_leaf_next(base, external_commitment);
                let post = derive::vault_relationship_leaf_value(&VaultRelationshipLeaf {
                    trader_genesis: *core.trader_genesis(),
                    trader_device_id: *core.trader_device_id(),
                    leaf: next,
                });
                (pre, Some(post))
            }
        };
        out.push(FoldEntry {
            key,
            pre,
            post,
            path: Box::new(*entry_path(entry)?),
        });
    }
    Ok(out)
}

/// The core's entries, folded against the pre-root the core itself states.
///
/// Both refusals are `CoreDoesNotFold` and name which one happened. Reporting
/// a fold failure as `WriteSetNotExact` would name a rule the verifier never
/// checked here: a write set can be exactly the branch's own and still carry
/// paths from another tree.
fn fold_core(entries: &[FoldEntry], pre_root: &D32) -> Result<D32, Refusal> {
    verify_batch(pre_root, entries).map_err(|e| {
        Refusal::Invalid(Invalid::CoreDoesNotFold {
            reason: match e {
                FoldError::PreRootMismatch { .. } => {
                    "the entries do not fold to the core's own pre-root"
                }
                _ => "the entries' paths are not of one tree",
            },
        })
    })
}

/// `Fold(T°, E)`: the root a trader core's entries fold to under `E`, each
/// relationship advanced by `relationship_leaf_next` from the base the core
/// states — what `P.R_realize` must be. The producer computes it with this
/// function and the verifier checks it with the same one.
pub fn realize_root(core: &TraderCore, external_commitment: &D32) -> Result<D32, Refusal> {
    let entries = trader_fold_entries(core, external_commitment)?;
    fold_core(&entries, core.pre_root())
}

/// A vault's state after its owner's full close, or an escrow vault's release
/// (SoFi Amendment S21): the next generation, every reserve released, retired.
pub fn retire_vault_post(pre_state: &VaultStateLeaf) -> Result<VaultStateLeaf, Refusal> {
    let generation = pre_state.generation.checked_add(1).ok_or(Refusal::Invalid(
        Invalid::CheckedArithmetic {
            what: "vault generation",
        },
    ))?;
    Ok(VaultStateLeaf {
        generation,
        reserve_a: 0,
        reserve_b: 0,
        status: VAULT_STATUS_RETIRED,
        ..pre_state.clone()
    })
}

/// One vault's state before and after a swap hop, priced by its own policies:
/// the one computation the producer builds `V°` with and the verifier checks
/// it by.
pub fn swap_vault_post(
    state: &VaultStateLeaf,
    policies: &Policies,
    hop: &SwapHop,
    index: usize,
) -> Result<VaultStateLeaf, Refusal> {
    require(
        state.status == VAULT_STATUS_ACTIVE,
        Invalid::VaultIsNotActive,
    )?;
    let (token_a, token_b) = (*policies.market.token_a(), *policies.market.token_b());
    // Token policy: both sides of a hop are the vault's own pair, and a hop
    // cannot trade a token against itself.
    require(
        hop.token_in != hop.token_out
            && (hop.token_in == token_a || hop.token_in == token_b)
            && (hop.token_out == token_a || hop.token_out == token_b),
        Invalid::TokenIsNotInTheVaultPair { hop: index },
    )?;
    let in_is_a = hop.token_in == token_a;
    let (reserve_in, reserve_out) = if in_is_a {
        (state.reserve_a, state.reserve_b)
    } else {
        (state.reserve_b, state.reserve_a)
    };
    // THE one arithmetic (dlv::route_commit): the quote, the fold and this
    // verifier all reach the same function, so there is nothing to drift.
    let priced = constant_product_output_classified(
        hop.amount_in,
        reserve_in,
        reserve_out,
        policies.fee.fee_bps(),
    )
    .map_err(|_| Refusal::Invalid(Invalid::PriceIsNotTheConstantProduct { hop: index }))?;
    require(
        priced == hop.amount_out,
        Invalid::PriceIsNotTheConstantProduct { hop: index },
    )?;
    // The whole input stays in the pool, fee included; the output leaves it.
    let new_in = reserve_in
        .checked_add(hop.amount_in)
        .ok_or(Refusal::Invalid(Invalid::CheckedArithmetic {
            what: "reserve in",
        }))?;
    let new_out = reserve_out
        .checked_sub(hop.amount_out)
        .ok_or(Refusal::Invalid(Invalid::CheckedArithmetic {
            what: "reserve out",
        }))?;
    // A hop may not drain a pool: a zero reserve is not a tradeable vault.
    require(
        new_out > 0,
        Invalid::CheckedArithmetic {
            what: "reserve out",
        },
    )?;
    let generation =
        state
            .generation
            .checked_add(1)
            .ok_or(Refusal::Invalid(Invalid::CheckedArithmetic {
                what: "vault generation",
            }))?;
    let (reserve_a, reserve_b) = if in_is_a {
        (new_in, new_out)
    } else {
        (new_out, new_in)
    };
    Ok(VaultStateLeaf {
        generation,
        reserve_a,
        reserve_b,
        ..state.clone()
    })
}

/// The exact write set of one vault core, for either branch: its own state
/// leaf, and exactly one relationship advancement. Nothing else is permitted.
fn check_vault_write_set(
    core: &DlvCore,
    expected_state: &VaultStateLeaf,
    pre_state: &VaultStateLeaf,
) -> Result<(), Refusal> {
    let entries = core.entries();
    require(entries.len() == 2, Invalid::WriteSetNotExact { core: "V°" })?;
    let state_key = derive::vault_state_key(core.vault_id());
    let mut saw_state = false;
    let mut saw_relationship = false;
    for entry in entries {
        match entry {
            CoreEntry::Mutation { key, pre, post, .. } if *key == state_key => {
                let want_pre = derive::vault_state_leaf_value(pre_state)
                    .map_err(|_| Refusal::Invalid(Invalid::LeafPreValueMismatch))?;
                let want_post = derive::vault_state_leaf_value(expected_state)
                    .map_err(|_| Refusal::Invalid(Invalid::LeafPostValueMismatch))?;
                require(*pre == want_pre, Invalid::LeafPreValueMismatch)?;
                require(*post == want_post, Invalid::LeafPostValueMismatch)?;
                saw_state = true;
            }
            CoreEntry::Relationship {
                genesis,
                device_id,
                vault_id,
                ..
            } if vault_id == core.vault_id() => {
                require(
                    genesis == core.trader_genesis() && device_id == core.trader_device_id(),
                    Invalid::RelationshipIdentityMismatch,
                )?;
                saw_relationship = true;
            }
            _ => return Err(Refusal::Invalid(Invalid::WriteSetNotExact { core: "V°" })),
        }
    }
    require(
        saw_state && saw_relationship,
        Invalid::WriteSetNotExact { core: "V°" },
    )
}

/// What one hop moves: `(token_in, amount_in, token_out, amount_out)`.
pub type HopMovement = (D32, u64, D32, u64);

/// A route's endpoints from what its hops move (Amendment S19), in the same
/// shape: `(token_in, amount_in, token_out, exact_out)`. A split — two or
/// more hops that all trade the first hop's pair — sums its hops' inputs and
/// outputs, in checked arithmetic; any other route is a chain, from its first
/// hop's input to its last hop's output. The producer states the intent this
/// gives, and RouteValidation checks the hops against it.
pub fn route_endpoints(hops: &[HopMovement]) -> Result<HopMovement, Invalid> {
    let (Some(first), Some(last), Some(shape)) = (hops.first(), hops.last(), movement_shape(hops))
    else {
        return Err(Invalid::RouteDoesNotChain { hop: 0 });
    };
    if shape == RouteShape::Chain {
        return Ok((first.0, first.1, last.2, last.3));
    }
    let mut amount_in = 0u64;
    let mut exact_out = 0u64;
    for hop in hops {
        amount_in = amount_in
            .checked_add(hop.1)
            .ok_or(Invalid::CheckedArithmetic {
                what: "a split's input",
            })?;
        exact_out = exact_out
            .checked_add(hop.3)
            .ok_or(Invalid::CheckedArithmetic {
                what: "a split's output",
            })?;
    }
    Ok((first.0, amount_in, first.2, exact_out))
}

/// [`route_endpoints`] of a Swap route's hops.
pub fn swap_endpoints(hops: &[SwapHop]) -> Result<HopMovement, Invalid> {
    let movements: Vec<HopMovement> = hops
        .iter()
        .map(|h| (h.token_in, h.amount_in, h.token_out, h.amount_out))
        .collect();
    route_endpoints(&movements)
}

/// The shape `hops` take by what they move (Amendment S19): a split when
/// there are two or more and every one trades the first hop's pair, a chain
/// otherwise. `None` for no hops. [`route_endpoints`] states a route's ends
/// by it.
pub fn movement_shape(hops: &[HopMovement]) -> Option<RouteShape> {
    let first = hops.first()?;
    if hops.len() >= 2 && hops.iter().all(|h| h.0 == first.0 && h.2 == first.2) {
        Some(RouteShape::Split)
    } else {
        Some(RouteShape::Chain)
    }
}

/// The two shapes of a Swap route (Amendment S19).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteShape {
    /// Hop j's output is hop j + 1's input (§19.5).
    Chain,
    /// Every hop trades the intent's one pair, through distinct vaults.
    Split,
}

/// Which shape `hops` take: a split when there are two or more and every one
/// trades the intent's pair, a chain otherwise. `None` for no hops.
fn route_shape(intent: &SwapIntent, hops: &[SwapHop]) -> Option<RouteShape> {
    if hops.is_empty() {
        return None;
    }
    let pair = |hop: &SwapHop| hop.token_in == intent.token_in && hop.token_out == intent.token_out;
    if hops.len() >= 2 && hops.iter().all(pair) {
        Some(RouteShape::Split)
    } else {
        Some(RouteShape::Chain)
    }
}

/// A chain's ends are the intent's, and each hop feeds the next exactly.
fn chain_holds(intent: &SwapIntent, hops: &[SwapHop]) -> Vec<Result<(), Refusal>> {
    let mut checks = Vec::new();
    if let (Some(first), Some(last)) = (hops.first(), hops.last()) {
        checks.push(require(
            first.token_in == intent.token_in && first.amount_in == intent.amount_in,
            Invalid::RouteDoesNotChain { hop: 0 },
        ));
        checks.push(require(
            last.token_out == intent.token_out && last.amount_out == intent.exact_out,
            Invalid::RouteDoesNotChain {
                hop: hops.len() - 1,
            },
        ));
    }
    for (i, pair) in hops.windows(2).enumerate() {
        checks.push(require(
            pair[0].token_out == pair[1].token_in && pair[0].amount_out == pair[1].amount_in,
            Invalid::RouteDoesNotChain { hop: i + 1 },
        ));
    }
    checks
}

/// A split's hops sum to the intent's input and output, in checked
/// arithmetic (Amendment S19).
fn split_sums(intent: &SwapIntent, hops: &[SwapHop]) -> Result<(), Refusal> {
    let mut amount_in = 0u64;
    let mut amount_out = 0u64;
    for hop in hops {
        amount_in = amount_in
            .checked_add(hop.amount_in)
            .ok_or(Refusal::Invalid(Invalid::CheckedArithmetic {
                what: "a split's input",
            }))?;
        amount_out = amount_out
            .checked_add(hop.amount_out)
            .ok_or(Refusal::Invalid(Invalid::CheckedArithmetic {
                what: "a split's output",
            }))?;
    }
    require(
        amount_in == intent.amount_in && amount_out == intent.exact_out,
        Invalid::SplitDoesNotSum,
    )
}

#[allow(clippy::too_many_arguments)]
fn validate_swap(
    verdict: &mut Verdict,
    precommit: &TraderPrecommitBody,
    preimage: &SettlementPreimage,
    evidence: &Evidence,
    intent: SwapIntent,
    hops: &[SwapHop],
) {
    let e = *precommit.external_commitment();
    // The route's ends are the intent's, and its hops either chain or split
    // (Amendment S19). None of this needs evidence, so it is decided whatever
    // the verifier holds.
    verdict.note(require(
        intent.token_in != intent.token_out,
        Invalid::RouteDoesNotChain { hop: 0 },
    ));
    match route_shape(&intent, hops) {
        Some(RouteShape::Split) => verdict.note(split_sums(&intent, hops)),
        Some(RouteShape::Chain) => {
            for check in chain_holds(&intent, hops) {
                verdict.note(check);
            }
        }
        None => {
            verdict.note(Err(Refusal::Invalid(Invalid::RouteDoesNotChain { hop: 0 })));
            return;
        }
    }

    // P's legs are exactly the operation's DLV parents, with the same roots.
    verdict.note(require(
        precommit.legs().len() == hops.len(),
        Invalid::LegsDoNotMatchPrecommit,
    ));
    for hop in hops {
        verdict.note(
            precommit
                .legs()
                .iter()
                .find(|l| l.vault_id == hop.vault_id)
                .ok_or(Refusal::Invalid(Invalid::LegsDoNotMatchPrecommit))
                .and_then(|leg| {
                    require(
                        leg.parent_root == hop.parent_root && leg.setup_ref == hop.setup_ref,
                        Invalid::LegsDoNotMatchPrecommit,
                    )
                }),
        );
    }

    // Each vault: its own core, its own policies, its own price. A hop whose
    // evidence is missing contributes Incomplete and the REST still runs, so
    // an invalidity on any other hop is still proven.
    for (i, hop) in hops.iter().enumerate() {
        let Some(core) = verdict.get(
            preimage
                .dlv_cores()
                .iter()
                .find(|c| *c.vault_id() == hop.vault_id)
                .ok_or(Refusal::Invalid(Invalid::LegsDoNotMatchPrecommit)),
        ) else {
            continue;
        };
        verdict.note(require(
            core.trader_genesis() == precommit.genesis()
                && core.trader_device_id() == precommit.device_id(),
            Invalid::CoreIdentityMismatch,
        ));
        // The core's pre-root IS the DLV parent P named.
        verdict.note(require(
            *core.pre_root() == hop.parent_root,
            Invalid::LegsDoNotMatchPrecommit,
        ));
        // The state and the policies are separate fetches: a vault whose state
        // says Retired is invalid whether or not its policies were supplied.
        let state = verdict.get(evidence.vault_state(&hop.vault_id));
        if let Some(state) = state.as_ref() {
            verdict.note(require(
                state.status == VAULT_STATUS_ACTIVE,
                Invalid::VaultIsNotActive,
            ));
            verdict.note(require(
                state.storage_set_id == *precommit.storage_set_id(),
                Invalid::NetworkScopeMismatch,
            ));
        }
        let policies = state.as_ref().and_then(|state| {
            verdict.get(VaultTerms::resolve(evidence, state).and_then(VaultTerms::market))
        });
        if let (Some(state), Some(policies)) = (state.as_ref(), policies.as_ref()) {
            match swap_vault_post(state, policies, hop, i) {
                Ok(post_state) => verdict.note(check_vault_write_set(core, &post_state, state)),
                Err(refusal) => verdict.note(Err(refusal)),
            }
        }
        match dlv_fold_entries(core, &e, evidence) {
            Ok(entries) => verdict.note(fold_core(&entries, core.pre_root()).and(Ok(()))),
            Err(refusal) => verdict.note(Err(refusal)),
        }
    }

    // The trader side: one debit, one credit, one relationship per leg.
    let trader_core = preimage.trader_core();
    let bases = relationship_bases(trader_core.entries());
    verdict.note(require(
        bases.len() == hops.len(),
        Invalid::WriteSetNotExact { core: "T°" },
    ));
    for hop in hops {
        let Some((genesis, device_id, base)) = bases.get(&hop.vault_id) else {
            verdict.note(Err(Refusal::Invalid(Invalid::WriteSetNotExact {
                core: "T°",
            })));
            continue;
        };
        verdict.note(require(
            genesis == precommit.genesis() && device_id == precommit.device_id(),
            Invalid::CoreIdentityMismatch,
        ));
        // The two cores must agree on the relationship they are advancing.
        verdict.note(
            preimage
                .dlv_cores()
                .iter()
                .find(|c| *c.vault_id() == hop.vault_id)
                .ok_or(Refusal::Invalid(Invalid::LegsDoNotMatchPrecommit))
                .and_then(|core| {
                    require(
                        *core.relationship_base() == *base,
                        Invalid::RelationshipBaseMismatch,
                    )
                }),
        );
    }
    verdict.note(
        trader_pre_balances(precommit, preimage, evidence).and_then(|pre| {
            check_trader_balances(
                precommit,
                trader_core,
                &pre,
                &[
                    (intent.token_out, intent.exact_out, 0),
                    (intent.token_in, 0, intent.amount_in),
                ],
                hops.len(),
            )
        }),
    );

    verdict.note(realize_root(trader_core, &e).and_then(|post_root| {
        require(
            post_root == *precommit.realize_root(),
            Invalid::RealizeRootIsNotTheFold,
        )
    }));
}

/// The trader core holds exactly the named balance movements and one
/// relationship advancement per leg — no extra entry, none missing.
fn check_trader_balances(
    precommit: &TraderPrecommitBody,
    core: &TraderCore,
    pre: &BTreeMap<D32, TraderLeafPre>,
    movements: &[(D32, u64, u64)],
    relationships: usize,
) -> Result<(), Refusal> {
    require(
        core.entries().len() == movements.len() + relationships,
        Invalid::WriteSetNotExact { core: "T°" },
    )?;
    for (token, credit, debit) in movements {
        let key = balance_key(precommit.genesis(), precommit.device_id(), token);
        let entry = core
            .entries()
            .iter()
            .find(|e| e.key() == key)
            .ok_or(Refusal::Invalid(Invalid::WriteSetNotExact { core: "T°" }))?;
        let (want_pre, want_post) = balance_after(
            pre.get(&key)
                .ok_or(Refusal::Invalid(Invalid::WriteSetNotExact { core: "T°" }))?,
            token,
            *credit,
            *debit,
        )?;
        let (got_pre, got_post) = stated(entry);
        require(got_pre == want_pre, Invalid::LeafPreValueMismatch)?;
        require(got_post == want_post, Invalid::LeafPostValueMismatch)?;
    }
    Ok(())
}

fn validate_close(
    verdict: &mut Verdict,
    precommit: &TraderPrecommitBody,
    preimage: &SettlementPreimage,
    evidence: &Evidence,
    vault_id: &D32,
    reserve_a: u64,
    reserve_b: u64,
) {
    let e = *precommit.external_commitment();
    verdict.note(require(
        precommit.legs().len() == 1 && precommit.legs()[0].vault_id == *vault_id,
        Invalid::LegsDoNotMatchPrecommit,
    ));

    let state = verdict.get(evidence.vault_state(vault_id));
    if let Some(pre_state) = state.as_ref() {
        // P15-11: the origin owner, and only it. Today's mnemonic recovery
        // re-derives the same (G, DevID), so a recovered owner closes here.
        verdict.note(require(
            *precommit.genesis() == pre_state.owner_genesis
                && *precommit.device_id() == pre_state.owner_device_id,
            Invalid::NotTheVaultOwner,
        ));
        // The vault id is the owner's own derivation; a close cannot name
        // another vault's state.
        verdict.note(require(
            derive::vault_id(
                &pre_state.owner_genesis,
                &pre_state.owner_device_id,
                pre_state.create_position,
            ) == *vault_id,
            Invalid::VaultIdIsNotTheOwnersDerivation,
        ));
        verdict.note(require(
            pre_state.storage_set_id == *precommit.storage_set_id(),
            Invalid::NetworkScopeMismatch,
        ));
        verdict.note(require(
            pre_state.status == VAULT_STATUS_ACTIVE,
            Invalid::VaultIsNotActive,
        ));
        // Exactly the committed reserves, and nothing left behind.
        verdict.note(require(
            pre_state.reserve_a == reserve_a && pre_state.reserve_b == reserve_b,
            Invalid::CloseDoesNotRetireExactly,
        ));
    }

    let core = preimage.dlv_cores().first();
    if let (Some(core), Some(pre_state)) = (core, state.as_ref()) {
        verdict.note(require(
            preimage.dlv_cores().len() == 1 && *core.vault_id() == *vault_id,
            Invalid::LegsDoNotMatchPrecommit,
        ));
        match retire_vault_post(pre_state) {
            Ok(retired) => verdict.note(check_vault_write_set(core, &retired, pre_state)),
            Err(refusal) => verdict.note(Err(refusal)),
        }
    }
    if let Some(core) = core {
        match dlv_fold_entries(core, &e, evidence) {
            Ok(entries) => verdict.note(fold_core(&entries, core.pre_root()).and(Ok(()))),
            Err(refusal) => verdict.note(Err(refusal)),
        }
    }

    // The trader takes back exactly both reserves, in the pair's own tokens.
    // No debit: a close pays out, and constant-product pricing never applies.
    let trader_core = preimage.trader_core();
    let policies = state.as_ref().and_then(|state| {
        verdict.get(VaultTerms::resolve(evidence, state).and_then(VaultTerms::market))
    });
    if let Some(policies) = policies.as_ref() {
        verdict.note(
            trader_pre_balances(precommit, preimage, evidence).and_then(|pre| {
                check_trader_balances(
                    precommit,
                    trader_core,
                    &pre,
                    &[
                        (*policies.market.token_a(), reserve_a, 0),
                        (*policies.market.token_b(), reserve_b, 0),
                    ],
                    1,
                )
            }),
        );
    }
    let bases = relationship_bases(trader_core.entries());
    match bases.get(vault_id) {
        None => verdict.note(Err(Refusal::Invalid(Invalid::WriteSetNotExact {
            core: "T°",
        }))),
        Some((genesis, device_id, base)) => {
            verdict.note(require(
                genesis == precommit.genesis() && device_id == precommit.device_id(),
                Invalid::CoreIdentityMismatch,
            ));
            if let Some(core) = core {
                // V° is this trader's, as a swap requires: a core marked for
                // another trader advanced that trader's relationship key in
                // the vault being retired (SA-131).
                verdict.note(require(
                    core.trader_genesis() == precommit.genesis()
                        && core.trader_device_id() == precommit.device_id(),
                    Invalid::CoreIdentityMismatch,
                ));
                verdict.note(require(
                    *core.relationship_base() == *base,
                    Invalid::RelationshipBaseMismatch,
                ));
            }
        }
    }

    verdict.note(realize_root(trader_core, &e).and_then(|post_root| {
        require(
            post_root == *precommit.realize_root(),
            Invalid::RealizeRootIsNotTheFold,
        )
    }));
}

/// What a Release names, for [`validate_release`].
struct ReleaseCheck<'a> {
    precommit: &'a TraderPrecommitBody,
    preimage: &'a SettlementPreimage,
    evidence: &'a Evidence,
    vault_id: &'a D32,
    verdict_cell: &'a D32,
    outcome: &'a [u8],
    amount: u64,
}

/// RouteValidation for a Release (SoFi §19.9): one leg; the vault's terms are
/// escrow terms, whose cell is the one the release names and whose branch for
/// its outcome pays its trader; the whole amount of an Active escrow vault;
/// the closed write set, with the vault retired; and the realize root the
/// fold gives. No signature is verified here: the verdict proves its
/// authority where it occupies its cell, and resolution reads that fact.
fn validate_release(verdict: &mut Verdict, r: &ReleaseCheck<'_>) {
    let e = *r.precommit.external_commitment();
    verdict.note(require(
        r.precommit.legs().len() == 1 && r.precommit.legs()[0].vault_id == *r.vault_id,
        Invalid::LegsDoNotMatchPrecommit,
    ));

    let state = verdict.get(r.evidence.vault_state(r.vault_id));
    if let Some(pre_state) = state.as_ref() {
        // The vault id is the owner's own derivation; a release cannot name
        // another vault's state.
        verdict.note(require(
            derive::vault_id(
                &pre_state.owner_genesis,
                &pre_state.owner_device_id,
                pre_state.create_position,
            ) == *r.vault_id,
            Invalid::VaultIdIsNotTheOwnersDerivation,
        ));
        verdict.note(require(
            pre_state.storage_set_id == *r.precommit.storage_set_id(),
            Invalid::NetworkScopeMismatch,
        ));
        verdict.note(require(
            pre_state.status == VAULT_STATUS_ACTIVE,
            Invalid::VaultIsNotActive,
        ));
        // The whole held amount, and nothing chosen at release.
        verdict.note(require(
            r.amount > 0 && pre_state.reserve_a == r.amount && pre_state.reserve_b == 0,
            Invalid::ReleaseIsNotTheWholeAmount,
        ));
    }

    let terms = state
        .as_ref()
        .and_then(|s| verdict.get(VaultTerms::resolve(r.evidence, s).and_then(VaultTerms::escrow)));
    let trader_core = r.preimage.trader_core();
    if let Some(terms) = terms.as_ref() {
        // The cell the kind binds the vault to: `K_verdict` for signed
        // terms, `K_match` for computed ones (SoFi Amendment S22).
        let bound_to = match terms {
            EscrowKind::Signed(terms) => escrow::verdict_cell_of(terms),
            EscrowKind::Computed(terms) => super::computed::match_cell_of(terms),
        };
        verdict.note(require(
            bound_to == *r.verdict_cell,
            Invalid::VerdictCellIsNotTheTerms,
        ));
        match terms.recipient(r.outcome) {
            None => verdict.note(Err(Refusal::Invalid(Invalid::OutcomeHasNoBranch))),
            Some((genesis, device_id)) => verdict.note(require(
                genesis == r.precommit.genesis() && device_id == r.precommit.device_id(),
                Invalid::NotTheBranchRecipient,
            )),
        }
        // The recipient takes exactly the whole amount, in the vault's one
        // token, and is debited nothing.
        verdict.note(
            trader_pre_balances(r.precommit, r.preimage, r.evidence).and_then(|pre| {
                check_trader_balances(
                    r.precommit,
                    trader_core,
                    &pre,
                    &[(*terms.token(), r.amount, 0)],
                    1,
                )
            }),
        );
    }

    let core = r.preimage.dlv_cores().first();
    if let (Some(core), Some(pre_state)) = (core, state.as_ref()) {
        verdict.note(require(
            r.preimage.dlv_cores().len() == 1 && *core.vault_id() == *r.vault_id,
            Invalid::LegsDoNotMatchPrecommit,
        ));
        match retire_vault_post(pre_state) {
            Ok(retired) => verdict.note(check_vault_write_set(core, &retired, pre_state)),
            Err(refusal) => verdict.note(Err(refusal)),
        }
    }
    if let Some(core) = core {
        match dlv_fold_entries(core, &e, r.evidence) {
            Ok(entries) => verdict.note(fold_core(&entries, core.pre_root()).and(Ok(()))),
            Err(refusal) => verdict.note(Err(refusal)),
        }
    }

    let bases = relationship_bases(trader_core.entries());
    match bases.get(r.vault_id) {
        None => verdict.note(Err(Refusal::Invalid(Invalid::WriteSetNotExact {
            core: "T°",
        }))),
        Some((genesis, device_id, base)) => {
            verdict.note(require(
                genesis == r.precommit.genesis() && device_id == r.precommit.device_id(),
                Invalid::CoreIdentityMismatch,
            ));
            if let Some(core) = core {
                // V° is this trader's (SA-131), as in a close.
                verdict.note(require(
                    core.trader_genesis() == r.precommit.genesis()
                        && core.trader_device_id() == r.precommit.device_id(),
                    Invalid::CoreIdentityMismatch,
                ));
                verdict.note(require(
                    *core.relationship_base() == *base,
                    Invalid::RelationshipBaseMismatch,
                ));
            }
        }
    }

    verdict.note(realize_root(trader_core, &e).and_then(|post_root| {
        require(
            post_root == *r.precommit.realize_root(),
            Invalid::RealizeRootIsNotTheFold,
        )
    }));
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)] // fixtures; a failure here is the signal
pub(crate) mod fixtures {
    //! The swap fixture the validation tests are built on, shared with the
    //! conformance tests (R7): a real `P(E)`, its `E`, a precommit whose legs
    //! derive from it, and the acquired evidence.
    use super::*;
    /// The one fold over the economic tree's hashes, as `verify_batch` runs it.
    fn batch_fold(
        entries: &[crate::sofi::smt::FoldEntry],
    ) -> Result<crate::sofi::smt::Folded, crate::sofi::smt::FoldError> {
        crate::merkle::batch_fold::batch_fold::<crate::sofi::smt::fold::EconomicHashes>(entries)
    }
    use crate::economic::tree::EconomicSmt;
    use crate::sofi::wire::{PreEClosureIndex, PrecommitLeg, SofiSetupBody, ValidationRef};

    pub(crate) const G: D32 = [0x11; 32];
    /// The fixture trader's attestation digest. Its device id is derived from
    /// this and [`trader_keys`], as a genesis derives one (DSM Amendment A10).
    pub(crate) const TRADER_ATT_A: D32 = [0xA7; 32];

    /// `F` and `P` as `K_root(q)` holds them (SoFi Amendment S40): `F`
    /// signed under `sk`, the one signature of the trade.
    pub(crate) fn held_claim_under(
        p: &crate::sofi::wire::TraderPrecommitBody,
        f: &crate::sofi::wire::TraderFulfillmentBody,
        sk: &[u8],
    ) -> Vec<u8> {
        let signature = crate::crypto::sphincs::sphincs_sign(
            sk,
            &crate::sofi::derive::fulfillment_signing_digest(f),
        )
        .expect("the fixture signs F");
        let f_bytes = crate::sofi::publication::Publication::Fulfillment {
            body: f,
            signature: &signature,
        }
        .object_bytes()
        .expect("F encodes");
        crate::sofi::wire::AuthorizedSofiResolutionClaim::new(f_bytes, p.encode())
            .expect("F and P fit the cell")
            .encode()
    }

    /// `F` and `P` as `K_root(q)` holds them, `F` signed by the fixture
    /// trader.
    pub(crate) fn held_claim(
        p: &crate::sofi::wire::TraderPrecommitBody,
        f: &crate::sofi::wire::TraderFulfillmentBody,
    ) -> Vec<u8> {
        held_claim_under(p, f, &trader_keys().1)
    }

    /// A position `position` of trader `(G, dev())` settled conditionally:
    /// its `P` at `position - 1`, committing `pk`, with the given roots, and
    /// the `F` at `position` naming it under `pk` and [`TRADER_ATT_A`].
    pub(crate) fn conditional_position(
        position: u64,
        realize_root: D32,
        void_root: D32,
        pk: &[u8],
    ) -> (
        crate::sofi::wire::TraderPrecommitBody,
        crate::sofi::wire::TraderFulfillmentBody,
    ) {
        let vault = [0x33; 32];
        let p = crate::sofi::wire::TraderPrecommitBody::new(
            G,
            dev(),
            position - 1,
            crate::sofi::wire::ParentClaimRef::SingleRoot {
                claim_ref: [0x30; 32],
            },
            [0x36; 32],
            vec![crate::sofi::wire::PrecommitLeg {
                vault_id: vault,
                parent_root: [0x37; 32],
                setup_ref: [0x38; 32],
            }],
            realize_root,
            void_root,
            [0x39; 32],
            SIG_ALG,
            pk,
        )
        .expect("the parent precommit");
        let f = crate::sofi::wire::TraderFulfillmentBody::new(
            crate::sofi::derive::precommit_id(&p),
            vec![[0x32; 32]],
            vec![crate::sofi::wire::AttemptEntry {
                vault_id: vault,
                attempt: 0,
            }],
            position,
            SIG_ALG,
            pk,
            TRADER_ATT_A,
        )
        .expect("the parent fulfillment");
        (p, f)
    }

    /// The fixture trader's device id, `derive_devid(AK, AttA)` over
    /// [`trader_keys`] and [`TRADER_ATT_A`]: every claim the fixture trader
    /// signs names its own cells.
    pub(crate) fn dev() -> D32 {
        static DEV: std::sync::OnceLock<D32> = std::sync::OnceLock::new();
        *DEV.get_or_init(|| {
            crate::core::identity::genesis_v2::derive_devid(&trader_keys().0, &TRADER_ATT_A)
        })
    }
    pub(crate) const P_POS: u64 = 5;
    pub(crate) const P_CREATE: u64 = 7;
    pub(crate) const FEE_BPS: u32 = 30;
    pub(crate) const RESERVE_A: u64 = 10_000;
    pub(crate) const RESERVE_B: u64 = 20_000;
    pub(crate) const AMOUNT_IN: u64 = 1_000;
    pub(crate) const SIG_ALG: u16 = crate::ccb::genesis::sigalg::SPHINCS_PLUS_SPX256F;

    pub(crate) fn token(byte: u8) -> D32 {
        [byte; 32]
    }

    /// The position the trader's setups are made at, before `P`'s.
    pub(crate) const SETUP_POS: u64 = P_POS - 1;

    /// The digest of the claim the trader's lineage accepted at
    /// [`SETUP_POS`], which the trader's setups name.
    pub(crate) const SETUP_CLAIM_REF: D32 = [0xA0; 32];

    /// The claim this verifier accepted at [`SETUP_POS`], rehydrated from the
    /// trader's own admitted store.
    pub(crate) fn accepted_setup_claim() -> AcceptedClaim {
        AcceptedClaim::rehydrate_from_admitted_store(
            G,
            dev(),
            crate::economic::lineage::AdmittedEconomicPosition::SingleRoot {
                economic_position: SETUP_POS,
                economic_root: token(0x9A),
                claim_ref: SETUP_CLAIM_REF,
                claim_entry: crate::economic::lineage::activation_parent(),
            },
        )
        .expect("an ordinary admitted position")
    }

    /// The tokens a fixture route can walk: one more than its longest route.
    const FIXTURE_TOKENS: usize = 4;

    /// The trader's SPHINCS+ key pair `(pk, sk)`: `P`, `F` and every setup
    /// are signed with it. Key generation is slow, so it is made once.
    pub(crate) fn trader_keys() -> &'static (Vec<u8>, Vec<u8>) {
        static KEYS: std::sync::OnceLock<(Vec<u8>, Vec<u8>)> = std::sync::OnceLock::new();
        KEYS.get_or_init(|| crate::crypto::sphincs::generate_sphincs_keypair().expect("keypair"))
    }

    /// The `TokenPolicyV3` bytes of fixture token `i`: native, transferable,
    /// its whole supply released at creation, laid out as SoFi §47 packs it.
    fn token_policy_bytes(i: u8) -> Vec<u8> {
        token_policy_bytes_with(i, crate::economic::token_policy::POLICY_FLAG_TRANSFERABLE)
    }

    /// Fixture token `i` with the policy flags `flags`.
    pub(crate) fn token_policy_bytes_with(i: u8, flags: u8) -> Vec<u8> {
        token_policy_bytes_of(&G, &dev(), &trader_keys().0, i, flags, 1_000_000_000)
    }

    /// Fixture token `i` with the policy flags `flags`, created by the device
    /// `(genesis, device_id)`, `signer` its one signer, at a genesis supply of
    /// `supply`.
    pub(crate) fn token_policy_bytes_of(
        genesis: &D32,
        device_id: &D32,
        signer: &[u8],
        i: u8,
        flags: u8,
        supply: u64,
    ) -> Vec<u8> {
        use crate::economic::token_policy::{
            ReleaseRule, ALLOWLIST_KIND_NONE, SUPPLY_CLASS_NATIVE, TOKEN_KIND_FUNGIBLE,
            TOKEN_POLICY_VERSION,
        };
        let ticker = format!("T{i:02}");
        let alias = format!("Token {i}");
        let mut blob = vec![
            TOKEN_POLICY_VERSION,
            TOKEN_KIND_FUNGIBLE,
            SUPPLY_CLASS_NATIVE,
            flags,
            ReleaseRule::AllAtCreation.code(),
        ];
        blob.extend_from_slice(genesis);
        blob.extend_from_slice(device_id);
        blob.push(1);
        blob.push(1);
        blob.extend_from_slice(&(signer.len() as u16).to_be_bytes());
        blob.extend_from_slice(signer);
        blob.push(ticker.len() as u8);
        blob.extend_from_slice(ticker.as_bytes());
        blob.extend_from_slice(&(alias.len() as u16).to_be_bytes());
        blob.extend_from_slice(alias.as_bytes());
        blob.push(6);
        blob.extend_from_slice(&u128::from(supply).to_be_bytes());
        blob.extend_from_slice(&0u16.to_be_bytes());
        blob.extend_from_slice(&0u16.to_be_bytes());
        blob.push(ALLOWLIST_KIND_NONE);
        blob.extend_from_slice(&0u16.to_be_bytes());
        prost::Message::encode_to_vec(&crate::types::proto::TokenPolicyV3 { policy_bytes: blob })
    }

    /// `(policy_commit, bytes)` for policy bytes.
    pub(crate) fn committed(bytes: Vec<u8>) -> (D32, Vec<u8>) {
        (
            crate::crypto::blake3::domain_hash_bytes(
                crate::common::domain_tags::TAG_DSM_POLICY,
                &bytes,
            ),
            bytes,
        )
    }

    /// The fixture tokens as `(policy_commit, TokenPolicyV3 bytes)`, in
    /// ascending commit order: vault `j` trades token `j` for token `j + 1`,
    /// the strict order its market policy requires.
    pub(crate) fn tokens() -> &'static [(D32, Vec<u8>)] {
        static TOKENS: std::sync::OnceLock<Vec<(D32, Vec<u8>)>> = std::sync::OnceLock::new();
        TOKENS.get_or_init(|| {
            let mut tokens: Vec<(D32, Vec<u8>)> = (0..FIXTURE_TOKENS as u8)
                .map(|i| committed(token_policy_bytes(i)))
                .collect();
            tokens.sort();
            tokens
        })
    }

    /// Vault `j` trades the pair `(token j, token j+1)`, strictly ordered as
    /// the market policy requires, so an N-hop route walks t0 → t1 → … → tN
    /// and never trades a token against itself.
    pub(crate) fn pair(j: usize) -> (D32, D32) {
        (tokens()[j].0, tokens()[j + 1].0)
    }

    /// The trader's setup for `vault_id`, made at [`SETUP_POS`] under the
    /// trader's key.
    pub(crate) fn setup_body_for(vault_id: D32) -> SofiSetupBody {
        SofiSetupBody::new(
            G,
            dev(),
            SETUP_POS,
            vault_id,
            SETUP_CLAIM_REF,
            token(0xB0),
            SIG_ALG,
            &trader_keys().0,
        )
        .expect("a setup body")
    }

    /// The published form of `body`: the envelope carrying the trader's
    /// signature over `m_setup`.
    pub(crate) fn setup_envelope_of(body: &SofiSetupBody) -> Vec<u8> {
        let signature = crate::crypto::sphincs::sphincs_sign(
            &trader_keys().1,
            &derive::setup_signing_digest(body),
        )
        .expect("a setup signature");
        crate::sofi::publication::Publication::Setup {
            body,
            signature: &signature,
        }
        .object_bytes()
        .expect("a setup envelope")
    }

    /// The published setup for `vault_id`.
    pub(crate) fn setup_envelope_for(vault_id: D32) -> Vec<u8> {
        setup_envelope_of(&setup_body_for(vault_id))
    }

    /// `ρ` of the trader's setup for `vault_id`.
    pub(crate) fn setup_ref_for(vault_id: D32) -> D32 {
        derive::setup_ref(&setup_body_for(vault_id))
    }

    pub(crate) fn policies(j: usize) -> (MarketPolicy, FeePolicy, ReleasePolicy) {
        policies_over(pair(j))
    }

    /// A vault's policies over the market pair `(a, b)`.
    pub(crate) fn policies_over((a, b): (D32, D32)) -> (MarketPolicy, FeePolicy, ReleasePolicy) {
        (
            MarketPolicy::beta_constant_product(a, b).unwrap(),
            FeePolicy::new(FEE_BPS).unwrap(),
            ReleasePolicy::beta_owner_local_full_close(),
        )
    }

    /// The address a vault state names a policy by: the class's own
    /// content-addressing rule, which the validator re-derives.
    pub(crate) fn policy_addr(class: u16, bytes: &[u8]) -> D32 {
        crate::ccb::decode::policy_object_address(class, bytes).expect("a policy class")
    }

    pub(crate) fn vault_id_of(j: usize) -> D32 {
        derive::vault_id(&G, &dev(), P_CREATE + j as u64)
    }

    pub(crate) fn vault_state(
        j: usize,
        reserve_a: u64,
        reserve_b: u64,
        status: u16,
    ) -> VaultStateLeaf {
        vault_state_over(j, pair(j), reserve_a, reserve_b, status)
    }

    /// Vault `j`'s state over the market pair `market_pair`.
    pub(crate) fn vault_state_over(
        j: usize,
        market_pair: (D32, D32),
        reserve_a: u64,
        reserve_b: u64,
        status: u16,
    ) -> VaultStateLeaf {
        let (market, fee, release) = policies_over(market_pair);
        VaultStateLeaf {
            owner_genesis: G,
            owner_device_id: dev(),
            create_position: P_CREATE + j as u64,
            market_policy: policy_addr(crate::ccb::class::MARKET_POLICY, &market.encode()),
            fee_policy: policy_addr(crate::ccb::class::FEE_POLICY, &fee.encode()),
            release_policy: policy_addr(crate::ccb::class::RELEASE_POLICY, &release.encode()),
            storage_set_id: token(0x77),
            generation: 0,
            reserve_a,
            reserve_b,
            status,
        }
    }

    pub(crate) fn policy_objects(hops: usize) -> BTreeMap<D32, Vec<u8>> {
        policy_objects_over(&(0..hops.max(1)).map(pair).collect::<Vec<_>>())
    }

    /// The policy objects of vaults over `pairs`.
    pub(crate) fn policy_objects_over(pairs: &[(D32, D32)]) -> BTreeMap<D32, Vec<u8>> {
        let mut objects = BTreeMap::new();
        for market_pair in pairs {
            let (market, fee, release) = policies_over(*market_pair);
            for (class, bytes) in [
                (crate::ccb::class::MARKET_POLICY, market.encode()),
                (crate::ccb::class::FEE_POLICY, fee.encode()),
                (crate::ccb::class::RELEASE_POLICY, release.encode()),
            ] {
                objects.insert(policy_addr(class, &bytes), bytes);
            }
        }
        objects
    }

    pub(crate) fn path_of(tree: &EconomicSmt, key: &D32) -> Vec<D32> {
        tree.siblings(key).to_vec()
    }

    pub(crate) fn balance(policy_commit: D32, amount: u64) -> EconomicBalanceState {
        EconomicBalanceState {
            policy_commit,
            amount,
        }
    }

    pub(crate) fn balance_leaf_value(policy_commit: D32, amount: u64) -> D32 {
        EconomicLeafState::Balance(balance(policy_commit, amount))
            .leaf_value()
            .unwrap()
    }

    pub(crate) fn base_of(j: usize) -> D32 {
        derive::relationship_leaf_genesis(&derive::setup_id(&G, &dev(), P_POS, &vault_id_of(j)))
    }

    /// A whole operation, built the way a trader builds one: the trees first,
    /// then the cores against them, then E, then the roots E fixes.
    pub(crate) struct Fixture {
        pub(crate) precommit: TraderPrecommitBody,
        pub(crate) preimage: SettlementPreimage,
        pub(crate) evidence: Evidence,
        /// The exact envelope of the claim the trader registered at `P_POS`:
        /// the single-root parent `P` names, and `𝒞_E^pre` references.
        pub(crate) parent_claim: Vec<u8>,
    }

    impl Fixture {
        /// The closure objects the fixture's trader holds, each under the
        /// reference `𝒞_E^pre` names it by: the parent claim `P` names, and
        /// every `TraderPreBalance` (SoFi Amendment S12).
        pub(crate) fn closure_objects(&self) -> BTreeMap<ValidationRef, Vec<u8>> {
            let mut out =
                BTreeMap::from([(self.precommit.parent_reference(), self.parent_claim.clone())]);
            for addr in named_pre_balances(&self.preimage) {
                out.insert(
                    ValidationRef::ContentAddr {
                        object_class: crate::ccb::class::SOFI_TRADER_PRE_BALANCE,
                        addr,
                    },
                    self.evidence.objects[&addr].clone(),
                );
            }
            out
        }

        /// Those objects in `𝒞_E^pre` reference order, as an exercise
        /// carries them.
        pub(crate) fn closure_in_order(&self) -> Vec<Vec<u8>> {
            let objects = self.closure_objects();
            self.preimage
                .settlement()
                .closure()
                .refs()
                .iter()
                .map(|reference| objects[reference].clone())
                .collect()
        }

        /// The canonical `F` of the fixture's `P`, fixing attempt `3 + i`
        /// for its `i`-th leg.
        pub(crate) fn fulfillment(&self) -> TraderFulfillmentBody {
            let canonical = derive::canonical_legs(&self.preimage).unwrap();
            let shadows: Vec<D32> = self
                .precommit
                .legs()
                .iter()
                .map(|leg| {
                    canonical
                        .iter()
                        .find(|l| l.vault_id == leg.vault_id)
                        .unwrap()
                        .shadow_core
                })
                .collect();
            let mut set: Vec<D32> =
                crate::sofi::conformance::derive_policy_fulfillments(&self.precommit, &shadows)
                    .unwrap()
                    .iter()
                    .map(derive::policy_fulfillment_id)
                    .collect();
            set.sort();
            let attempts = self
                .precommit
                .legs()
                .iter()
                .enumerate()
                .map(|(i, leg)| crate::sofi::wire::AttemptEntry {
                    vault_id: leg.vault_id,
                    attempt: 3 + i as u64,
                })
                .collect();
            TraderFulfillmentBody::new(
                derive::precommit_id(&self.precommit),
                set,
                attempts,
                self.precommit.position() + 1,
                self.precommit.signature_alg(),
                self.precommit.claimant_public_key(),
                TRADER_ATT_A,
            )
            .unwrap()
        }
    }

    /// The trader's registered claim at [`P_POS`] over `root`, signed under
    /// the trader's key: the parent every fixture operation extends.
    pub(crate) fn parent_claim_envelope(root: D32) -> Vec<u8> {
        let body = crate::economic::claim::EconomicRootClaimBody::new(
            G,
            dev(),
            P_POS,
            root,
            token(0x78),
            token(0x77),
            SIG_ALG,
            &trader_keys().0,
            TRADER_ATT_A,
            crate::economic::lineage::activation_parent(),
        )
        .expect("a root claim body");
        crate::economic::claim_envelope::sign_economic_root_claim(&body, &trader_keys().1)
            .expect("a root claim envelope")
    }

    /// `closure` with the typed reference of `parent_claim`, in canonical order.
    pub(crate) fn with_parent(closure: PreEClosureIndex, parent_claim: &[u8]) -> PreEClosureIndex {
        closure
            .with(ValidationRef::SingleRootClaim {
                claim_ref: derive::claim_ref(parent_claim),
            })
            .expect("a closure with room for the parent")
    }

    /// The reference `𝒞_E^pre` names `balance` by (SoFi Amendment S12).
    pub(crate) fn pre_balance_ref(balance: &TraderPreBalance) -> ValidationRef {
        ValidationRef::ContentAddr {
            object_class: crate::ccb::class::SOFI_TRADER_PRE_BALANCE,
            addr: derive::trader_pre_balance_addr(balance),
        }
    }

    /// `closure` with the reference of `balance`, in canonical order.
    pub(crate) fn with_pre_balance(
        closure: PreEClosureIndex,
        balance: &TraderPreBalance,
    ) -> PreEClosureIndex {
        closure
            .with(pre_balance_ref(balance))
            .expect("a closure with room for the balance")
    }

    /// One vault's worth of a swap: its tree, its core, and the hop it prices.
    pub(crate) struct VaultParts {
        pub(crate) vault_id: D32,
        pub(crate) core: DlvCore,
        pub(crate) hop: SwapHop,
        pub(crate) parent_root: D32,
        pub(crate) state: VaultStateLeaf,
        pub(crate) relationship: VaultRelationshipLeaf,
        pub(crate) state_key: D32,
        pub(crate) rel_key: D32,
    }

    /// Vault `j` of a swap, trading the market pair `market_pair`.
    pub(crate) fn swap_vault_parts_over(
        j: usize,
        market_pair: (D32, D32),
        amount_in: u64,
        setup_ref: D32,
    ) -> VaultParts {
        let (token_in, token_out) = market_pair;
        let vault_id = vault_id_of(j);
        let rel_key = derive::relationship_key(&G, &dev(), &vault_id);
        let base = base_of(j);
        let state = vault_state_over(j, market_pair, RESERVE_A, RESERVE_B, VAULT_STATUS_ACTIVE);
        let amount_out =
            constant_product_output_classified(amount_in, RESERVE_A, RESERVE_B, FEE_BPS).unwrap();
        let relationship = VaultRelationshipLeaf {
            trader_genesis: G,
            trader_device_id: dev(),
            leaf: base,
        };
        let state_key = derive::vault_state_key(&vault_id);
        let mut tree = EconomicSmt::new();
        tree.insert(state_key, derive::vault_state_leaf_value(&state).unwrap());
        tree.insert(
            rel_key,
            derive::vault_relationship_leaf_value(&relationship),
        );

        let post_state = VaultStateLeaf {
            generation: state.generation + 1,
            reserve_a: RESERVE_A + amount_in,
            reserve_b: RESERVE_B - amount_out,
            ..state.clone()
        };
        let mut entries = vec![
            CoreEntry::Mutation {
                key: state_key,
                pre: derive::vault_state_leaf_value(&state).unwrap(),
                post: derive::vault_state_leaf_value(&post_state).unwrap(),
                path: path_of(&tree, &state_key),
            },
            CoreEntry::Relationship {
                genesis: G,
                device_id: dev(),
                vault_id,
                base,
                path: path_of(&tree, &rel_key),
            },
        ];
        entries.sort_by_key(|e| e.key());
        VaultParts {
            vault_id,
            core: DlvCore::new(vault_id, tree.root(), G, dev(), base, entries).unwrap(),
            hop: SwapHop {
                vault_id,
                parent_root: tree.root(),
                setup_ref,
                token_in,
                amount_in,
                token_out,
                amount_out,
            },
            parent_root: tree.root(),
            state,
            relationship,
            state_key,
            rel_key,
        }
    }

    pub(crate) fn swap_fixture_n(hops: usize) -> Fixture {
        swap_fixture_with(hops, PreEClosureIndex::new(Vec::new()).unwrap())
    }

    /// A swap over `hops` vaults whose leg `j` carries the trader's setup for
    /// that vault and whose `B°` commits `closure`.
    pub(crate) fn swap_fixture_with(hops: usize, closure: PreEClosureIndex) -> Fixture {
        swap_fixture_with_setups(hops, &|j| setup_body_for(vault_id_of(j)), closure)
    }

    /// A swap over `hops` vaults whose leg `j` carries the setup `setup(j)`,
    /// signed under the trader's key, and whose `B°` commits `closure`.
    pub(crate) fn swap_fixture_with_setups(
        hops: usize,
        setup: &dyn Fn(usize) -> SofiSetupBody,
        closure: PreEClosureIndex,
    ) -> Fixture {
        swap_fixture_over(&tokens()[..=hops], setup, closure)
    }

    /// A swap walking `route_tokens` in order — vault `j` trades token `j` for
    /// token `j + 1`, so they must ascend by commit — whose leg `j` carries
    /// `setup(j)` and whose `B°` commits `closure`. The evidence carries the
    /// policy bytes of every token that is not builtin.
    pub(crate) fn swap_fixture_over(
        route_tokens: &[(D32, Vec<u8>)],
        setup: &dyn Fn(usize) -> SofiSetupBody,
        closure: PreEClosureIndex,
    ) -> Fixture {
        let hops = route_tokens.len() - 1;
        let pairs: Vec<(D32, D32)> = route_tokens.windows(2).map(|w| (w[0].0, w[1].0)).collect();
        let mut parts: Vec<VaultParts> = Vec::new();
        let mut amount = AMOUNT_IN;
        for (j, pair) in pairs.iter().enumerate() {
            let part = swap_vault_parts_over(j, *pair, amount, derive::setup_ref(&setup(j)));
            amount = part.hop.amount_out;
            parts.push(part);
        }
        let intent_in = parts[0].hop.token_in;
        let intent_out = parts[hops - 1].hop.token_out;
        let exact_out = parts[hops - 1].hop.amount_out;

        // The trader's tree: the token spent, and one relationship per vault.
        let in_key = balance_key(&G, &dev(), &intent_in);
        let out_key = balance_key(&G, &dev(), &intent_out);
        let mut trader_tree = EconomicSmt::new();
        trader_tree.insert(in_key, balance_leaf_value(intent_in, 50_000));
        for (j, part) in parts.iter().enumerate() {
            let leaf = TraderRelationshipLeaf {
                vault_id: part.vault_id,
                leaf: base_of(j),
            };
            trader_tree.insert(part.rel_key, derive::trader_relationship_leaf_value(&leaf));
        }
        // The balance spent, as the exercise carries it (SoFi Amendment S12).
        let pre_balance = TraderPreBalance::new(G, dev(), intent_in, 50_000).unwrap();

        let mut trader_entries = vec![
            CoreEntry::Mutation {
                key: in_key,
                pre: balance_leaf_value(intent_in, 50_000),
                post: balance_leaf_value(intent_in, 50_000 - AMOUNT_IN),
                path: path_of(&trader_tree, &in_key),
            },
            CoreEntry::Mutation {
                key: out_key,
                pre: crate::economic::tree::ABSENT_LEAF,
                post: balance_leaf_value(intent_out, exact_out),
                path: path_of(&trader_tree, &out_key),
            },
        ];
        for (j, part) in parts.iter().enumerate() {
            trader_entries.push(CoreEntry::Relationship {
                genesis: G,
                device_id: dev(),
                vault_id: part.vault_id,
                base: base_of(j),
                path: path_of(&trader_tree, &part.rel_key),
            });
        }
        trader_entries.sort_by_key(|e| e.key());
        let trader_core =
            TraderCore::new(G, dev(), P_POS + 1, trader_tree.root(), trader_entries).unwrap();
        let parent_claim = parent_claim_envelope(trader_tree.root());
        let closure = with_pre_balance(with_parent(closure, &parent_claim), &pre_balance);

        let mut cores: Vec<DlvCore> = parts.iter().map(|p| p.core.clone()).collect();
        cores.sort_by_key(|c| *c.vault_id());
        // B° names its cores by DIGEST, positionally against P(E)'s own
        // vault-sorted order — not by vault id.
        let core_ids: Vec<D32> = cores
            .iter()
            .map(|c| derive::dlv_core_digest(&c.encode().unwrap()))
            .collect();
        let settlement = SettlementBody::Swap {
            token_in: intent_in,
            amount_in: AMOUNT_IN,
            token_out: intent_out,
            exact_out,
            hops: parts.iter().map(|p| p.hop).collect(),
            trader_core: derive::trader_core_digest(&trader_core.encode().unwrap()),
            dlv_cores: core_ids,
            closure,
        };
        let preimage = SettlementPreimage::new(settlement, trader_core.clone(), cores).unwrap();
        let e = derive::recompute_e(&preimage).unwrap();

        let mut vault_leaves = BTreeMap::new();
        for part in &parts {
            vault_leaves.insert(
                (part.vault_id, part.state_key),
                VaultLeafPre::State(part.state.clone()),
            );
            vault_leaves.insert(
                (part.vault_id, part.rel_key),
                VaultLeafPre::Relationship(part.relationship),
            );
        }
        let mut objects = policy_objects_over(&pairs);
        objects.insert(
            derive::trader_pre_balance_addr(&pre_balance),
            pre_balance.encode(),
        );
        let evidence = Evidence {
            objects,
            vault_leaves,
            setups: (0..hops)
                .map(|j| (parts[j].hop.setup_ref, setup_envelope_of(&setup(j))))
                .collect(),
            token_policies: route_tokens
                .iter()
                .filter(|(commit, _)| {
                    crate::core::token::builtin_token_id_for_policy_commit(commit).is_none()
                })
                .cloned()
                .collect(),
            setup_lineages: BTreeMap::from([(
                SETUP_POS,
                SetupLineage::Accepted(accepted_setup_claim()),
            )]),
        };
        // The realize root is what the core folds to UNDER E, so it cannot be
        // chosen: BindExt fills the relationship posts and the fold does the rest.
        let realize_root = {
            let entries = trader_fold_entries(&trader_core, &e).unwrap();
            batch_fold(&entries).unwrap().post_root
        };
        let legs: Vec<PrecommitLeg> = {
            let mut legs: Vec<PrecommitLeg> = parts
                .iter()
                .map(|p| PrecommitLeg {
                    vault_id: p.vault_id,
                    parent_root: p.parent_root,
                    setup_ref: p.hop.setup_ref,
                })
                .collect();
            legs.sort_by_key(|l| l.vault_id);
            legs
        };
        let precommit = TraderPrecommitBody::new(
            G,
            dev(),
            P_POS,
            crate::sofi::wire::ParentClaimRef::SingleRoot {
                claim_ref: derive::claim_ref(&parent_claim),
            },
            e,
            legs,
            realize_root,
            trader_tree.root(),
            token(0x77),
            SIG_ALG,
            &trader_keys().0,
        )
        .unwrap();
        Fixture {
            precommit,
            preimage,
            evidence,
            parent_claim,
        }
    }

    pub(crate) fn swap_fixture() -> Fixture {
        swap_fixture_n(1)
    }
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)] // test asserts; a failure here is the signal
pub(crate) mod tests {
    use super::fixtures::*;
    use super::*;
    use crate::economic::tree::{EconomicSmt, ECONOMIC_SMT_HEIGHT};
    /// The one fold over the economic tree's hashes, as `verify_batch` runs it.
    fn batch_fold(
        entries: &[crate::sofi::smt::FoldEntry],
    ) -> Result<crate::sofi::smt::Folded, crate::sofi::smt::FoldError> {
        crate::merkle::batch_fold::batch_fold::<crate::sofi::smt::fold::EconomicHashes>(entries)
    }
    use crate::sofi::wire::{OwnerAuthority, PreEClosureIndex, PrecommitLeg};

    #[test]
    fn a_well_formed_swap_is_valid() {
        let f = swap_fixture();
        assert_eq!(validate(&f.precommit, &f.preimage, &f.evidence), Ok(()));
        assert_eq!(
            route_validation(&f.precommit, &f.preimage, &f.evidence),
            Ok(Validation::Valid)
        );
    }

    /// Missing evidence leaves the predicate unevaluated and names what is
    /// missing, however much of the rest is present. It never hardens into
    /// Invalid.
    #[test]
    fn missing_evidence_is_named_never_invalid() {
        let f = swap_fixture();
        let (market, _, _) = policies(0);
        let mut without_policy = Evidence {
            objects: f.evidence.objects.clone(),
            vault_leaves: f.evidence.vault_leaves.clone(),
            setups: f.evidence.setups.clone(),
            token_policies: f.evidence.token_policies.clone(),
            setup_lineages: f.evidence.setup_lineages.clone(),
        };
        without_policy.objects.remove(&policy_addr(
            crate::ccb::class::MARKET_POLICY,
            &market.encode(),
        ));
        assert!(matches!(
            validate(&f.precommit, &f.preimage, &without_policy),
            Err(Refusal::Incomplete(Missing::Policy { .. }))
        ));
        assert!(matches!(
            route_validation(&f.precommit, &f.preimage, &without_policy),
            Err(Missing::Policy { .. })
        ));

        let mut without_leaf = Evidence {
            objects: f.evidence.objects.clone(),
            vault_leaves: BTreeMap::new(),
            setups: f.evidence.setups.clone(),
            token_policies: f.evidence.token_policies.clone(),
            setup_lineages: f.evidence.setup_lineages.clone(),
        };
        for addr in named_pre_balances(&f.preimage) {
            without_leaf.objects.remove(&addr);
        }
        assert!(matches!(
            route_validation(&f.precommit, &f.preimage, &without_leaf),
            Err(Missing::TraderPreBalance { .. } | Missing::VaultLeaf { .. })
        ));
    }

    /// SoFi §37, Gate G3, the vault-leaf row: with every pre value of the
    /// vaults' leaves withheld and everything else in hand, validation waits
    /// on a vault leaf by name; it is never Invalid for it. (The corrupt half
    /// of the row is `a_relationship_leaf_of_another_trader_is_invalid` and
    /// `a_vault_state_that_does_not_derive_its_own_id_is_invalid`.)
    #[test]
    fn a_vault_leaf_not_in_hand_waits() {
        let f = swap_fixture();
        let mut evidence = f.evidence.clone();
        evidence.vault_leaves.clear();
        assert!(matches!(
            validate(&f.precommit, &f.preimage, &evidence),
            Err(Refusal::Incomplete(Missing::VaultLeaf { .. }))
        ));
    }

    /// SoFi §37, Gate G3, the vault-leaf row's corrupt half for the vault's
    /// own state: its state key fetched and found empty, or holding a
    /// relationship leaf, is Invalid by name, never a wait. That is an
    /// observation about the vault, not a gap in what is held.
    ///
    /// MUTATION CONTROL: `vault_state` answering a missing state for such a
    /// key turns this red.
    #[test]
    fn a_vault_state_key_found_empty_or_holding_another_leaf_class_is_invalid() {
        let f = swap_fixture();
        let SettlementBody::Swap { hops, .. } = f.preimage.settlement() else {
            panic!("a swap fixture")
        };
        let vault_id = hops[0].vault_id;
        let key = derive::vault_state_key(&vault_id);
        for found in [
            VaultLeafPre::Absent,
            VaultLeafPre::Relationship(VaultRelationshipLeaf {
                trader_genesis: G,
                trader_device_id: dev(),
                leaf: [0x5E; 32],
            }),
        ] {
            let mut evidence = f.evidence.clone();
            evidence.vault_leaves.insert((vault_id, key), found);
            assert_eq!(
                validate(&f.precommit, &f.preimage, &evidence),
                Err(Refusal::Invalid(Invalid::VaultLeafIsNotItsClass))
            );
        }
    }

    /// A two-hop route: the trader spends t0, receives t2, and t1 never
    /// touches its balances — it moves inside the vaults.
    #[test]
    fn a_two_hop_route_chains_through_the_intermediate_token() {
        let f = swap_fixture_n(2);
        assert_eq!(validate(&f.precommit, &f.preimage, &f.evidence), Ok(()));
        let SettlementBody::Swap { hops, .. } = f.preimage.settlement() else {
            panic!("a swap fixture")
        };
        assert_eq!(hops.len(), 2);
        assert_eq!(hops[0].token_out, hops[1].token_in);
        assert_eq!(hops[0].amount_out, hops[1].amount_in);
        // The intermediate token has no trader entry: exactly two balance
        // movements and one relationship per leg.
        assert_eq!(f.preimage.trader_core().entries().len(), 4);
    }

    /// Audit SA-48, SoFi §19.4 rule 2 and §31 stage 9: a three-hop route
    /// whose every other rule holds is canonical bytes this release does not
    /// run. A verifier refuses it from `B°` alone, with nothing fetched, and
    /// a producer cannot build it.
    #[test]
    fn a_route_past_the_beta_hop_cap_is_invalid_with_nothing_fetched() {
        let f = swap_fixture_n(3);
        let SettlementBody::Swap { hops, .. } = f.preimage.settlement() else {
            panic!("a swap fixture")
        };
        assert_eq!(hops.len(), 3);
        // Canonical bytes within the bound: the cap is what refuses them.
        let bytes = f.preimage.encode().expect("three hops are canonical bytes");
        assert!(bytes.len() <= MAX_SETTLEMENT_PREIMAGE_BYTES);
        let past_the_cap = Invalid::TooManyLegs {
            legs: 3,
            max: crate::sofi::wire::ROUTE_MAX_LEGS,
        };
        assert_eq!(
            validate(&f.precommit, &f.preimage, &f.evidence),
            Err(Refusal::Invalid(past_the_cap.clone()))
        );
        assert_eq!(
            route_invalid_in_hand(&f.precommit, &f.preimage),
            Some(past_the_cap)
        );
    }

    /// Rebuild a fixture's settlement body with one field changed, keeping
    /// everything else — including E and the roots — as the honest trader
    /// built it. That is what makes each negative about ONE rule.
    fn with_swap<F: FnOnce(&mut Vec<SwapHop>, &mut u64, &mut u64)>(
        f: &Fixture,
        edit: F,
    ) -> SettlementPreimage {
        let SettlementBody::Swap {
            token_in,
            amount_in,
            token_out,
            exact_out,
            hops,
            trader_core,
            dlv_cores,
            closure,
        } = f.preimage.settlement().clone()
        else {
            panic!("a swap fixture")
        };
        let mut hops = hops;
        let mut amount_in = amount_in;
        let mut exact_out = exact_out;
        edit(&mut hops, &mut amount_in, &mut exact_out);
        SettlementPreimage::new(
            SettlementBody::Swap {
                token_in,
                amount_in,
                token_out,
                exact_out,
                hops,
                trader_core,
                dlv_cores,
                closure,
            },
            f.preimage.trader_core().clone(),
            f.preimage.dlv_cores().to_vec(),
        )
        .unwrap()
    }

    /// SoFi §37, Gate G4, MR-SOFI-0276: changing any byte of any evidence
    /// item changes `E` or produces a refusal. Across every object, setup and
    /// token policy the fixture's evidence holds, the first byte, the last,
    /// and every 61st between are each flipped in turn, and each vault leaf's
    /// value is moved; validation over the changed evidence never accepts.
    /// Each sampled byte of `P(E)` flipped fails to decode or recomputes
    /// another `E`.
    ///
    /// MUTATION CONTROL: dropping the re-hash of a token policy against its
    /// commit (or of an object against its address) turns this red.
    #[test]
    fn changing_any_evidence_byte_changes_e_or_is_refused() {
        let f = swap_fixture();
        let Ok(()) = validate(&f.precommit, &f.preimage, &f.evidence) else {
            panic!("the fixture's operation validates");
        };
        let flips = |bytes: &[u8]| -> Vec<Vec<u8>> {
            let mut at: BTreeSet<usize> = (0..bytes.len()).step_by(61).collect();
            at.extend(bytes.len().checked_sub(1));
            at.into_iter()
                .map(|i| {
                    let mut changed = bytes.to_vec();
                    changed[i] ^= 0x01;
                    changed
                })
                .collect()
        };
        let refused = |evidence: &Evidence, what: &str| {
            let Err(..) = validate(&f.precommit, &f.preimage, evidence) else {
                panic!("validation accepted evidence with {what} changed");
            };
        };
        for (addr, bytes) in &f.evidence.objects {
            for changed in flips(bytes) {
                let mut evidence = f.evidence.clone();
                evidence.objects.insert(*addr, changed);
                refused(&evidence, "an object's byte");
            }
        }
        for (rho, bytes) in &f.evidence.setups {
            for changed in flips(bytes) {
                let mut evidence = f.evidence.clone();
                evidence.setups.insert(*rho, changed);
                refused(&evidence, "a setup's byte");
            }
        }
        for (commit, bytes) in &f.evidence.token_policies {
            for changed in flips(bytes) {
                let mut evidence = f.evidence.clone();
                evidence.token_policies.insert(*commit, changed);
                refused(&evidence, "a token policy's byte");
            }
        }
        for (key, leaf) in &f.evidence.vault_leaves {
            let moved = match leaf {
                VaultLeafPre::State(state) => VaultLeafPre::State(VaultStateLeaf {
                    reserve_a: state.reserve_a + 1,
                    ..state.clone()
                }),
                VaultLeafPre::Relationship(relationship) => {
                    let mut leaf = relationship.leaf;
                    leaf[0] ^= 0x01;
                    VaultLeafPre::Relationship(VaultRelationshipLeaf {
                        leaf,
                        ..*relationship
                    })
                }
                VaultLeafPre::Absent => VaultLeafPre::Relationship(VaultRelationshipLeaf {
                    trader_genesis: G,
                    trader_device_id: [0x22; 32],
                    leaf: [0x23; 32],
                }),
            };
            let mut evidence = f.evidence.clone();
            evidence.vault_leaves.insert(*key, moved);
            refused(&evidence, "a vault leaf's value");
        }

        let e = derive::recompute_e(&f.preimage).expect("E");
        let bytes = f.preimage.encode().expect("P(E) encodes");
        for changed in flips(&bytes) {
            // A changed P(E) that does not decode is refused; one that does
            // recomputes another E.
            let recomputed = SettlementPreimage::decode(&changed)
                .map_err(|e| e.to_string())
                .and_then(|other| derive::recompute_e(&other).map_err(|e| e.to_string()));
            if let Ok(other) = recomputed {
                assert_ne!(other, e, "a changed byte of P(E) recomputed the same E");
            }
        }
    }

    #[test]
    fn an_off_by_one_output_is_invalid() {
        let f = swap_fixture();
        // One unit more out than the curve gives. E moves with it, so this is
        // the price check talking, not the commitment check.
        let bent = with_swap(&f, |hops, _, exact_out| {
            hops[0].amount_out += 1;
            *exact_out += 1;
        });
        let precommit = rebind(&f, &bent);
        assert_eq!(
            validate(&precommit, &bent, &f.evidence),
            Err(Refusal::Invalid(Invalid::PriceIsNotTheConstantProduct {
                hop: 0
            }))
        );
    }

    /// Replace the trader core, keeping `B°`'s reference to it honest and
    /// re-deriving `E`. A write-set negative must test the write set — not the
    /// core reference it would otherwise break on the way.
    fn with_trader_core(
        f: &Fixture,
        entries: Vec<CoreEntry>,
    ) -> (TraderPrecommitBody, SettlementPreimage) {
        let core = TraderCore::new(
            G,
            dev(),
            P_POS + 1,
            *f.preimage.trader_core().pre_root(),
            entries,
        )
        .unwrap();
        let reference = derive::trader_core_digest(&core.encode().unwrap());
        let settlement = match f.preimage.settlement().clone() {
            SettlementBody::Swap {
                token_in,
                amount_in,
                token_out,
                exact_out,
                hops,
                dlv_cores,
                closure,
                ..
            } => SettlementBody::Swap {
                token_in,
                amount_in,
                token_out,
                exact_out,
                hops,
                trader_core: reference,
                dlv_cores,
                closure,
            },
            SettlementBody::Close {
                vault_id,
                parent_root,
                setup_ref,
                owner_authority,
                reserve_a,
                reserve_b,
                dlv_core,
                closure,
                ..
            } => SettlementBody::Close {
                vault_id,
                parent_root,
                setup_ref,
                owner_authority,
                reserve_a,
                reserve_b,
                trader_core: reference,
                dlv_core,
                closure,
            },
            SettlementBody::Release {
                vault_id,
                parent_root,
                setup_ref,
                verdict_cell,
                outcome,
                amount,
                dlv_core,
                closure,
                ..
            } => SettlementBody::Release {
                vault_id,
                parent_root,
                setup_ref,
                verdict_cell,
                outcome,
                amount,
                trader_core: reference,
                dlv_core,
                closure,
            },
        };
        let preimage =
            SettlementPreimage::new(settlement, core, f.preimage.dlv_cores().to_vec()).unwrap();
        let precommit = rebind(f, &preimage);
        (precommit, preimage)
    }

    /// Re-point a precommit at an edited preimage, so the only thing under
    /// test is the rule, not `E`.
    fn rebind(f: &Fixture, preimage: &SettlementPreimage) -> TraderPrecommitBody {
        let e = derive::recompute_e(preimage).unwrap();
        TraderPrecommitBody::new(
            *f.precommit.genesis(),
            *f.precommit.device_id(),
            f.precommit.position(),
            *f.precommit.parent_claim_ref(),
            e,
            f.precommit.legs().to_vec(),
            *f.precommit.realize_root(),
            *f.precommit.void_root(),
            *f.precommit.storage_set_id(),
            f.precommit.signature_alg(),
            f.precommit.claimant_public_key(),
        )
        .unwrap()
    }

    /// A core whose paths are not all of one tree does not fold, and the
    /// refusal says so. It is not reported as a write-set violation: the write
    /// set here is exactly the branch's own.
    #[test]
    fn a_core_whose_paths_are_not_one_tree_does_not_fold() {
        let f = swap_fixture();
        let mut entries = f.preimage.trader_core().entries().to_vec();
        match &mut entries[0] {
            CoreEntry::Mutation { path, .. }
            | CoreEntry::Read { path, .. }
            | CoreEntry::Relationship { path, .. } => path[0] = token(0x7C),
        }
        let (precommit, bent) = with_trader_core(&f, entries);
        assert_eq!(
            validate(&precommit, &bent, &f.evidence),
            Err(Refusal::Invalid(Invalid::CoreDoesNotFold {
                reason: "the entries' paths are not of one tree",
            }))
        );
    }

    /// Restating the wrong root in BOTH places does not buy a trader anything.
    /// `P.void_root == T°.pre_root` then holds, and the entries still do not
    /// fold to it — so the second fold rule is what refuses this, naming the
    /// fold rather than the write set.
    #[test]
    fn a_pre_root_the_entries_do_not_produce_does_not_fold() {
        let f = swap_fixture();
        let forged = token(0x7C);
        let core = TraderCore::new(
            G,
            dev(),
            P_POS + 1,
            forged,
            f.preimage.trader_core().entries().to_vec(),
        )
        .unwrap();
        let SettlementBody::Swap {
            token_in,
            amount_in,
            token_out,
            exact_out,
            hops,
            dlv_cores,
            closure,
            ..
        } = f.preimage.settlement().clone()
        else {
            panic!("a swap")
        };
        let preimage = SettlementPreimage::new(
            SettlementBody::Swap {
                token_in,
                amount_in,
                token_out,
                exact_out,
                hops,
                trader_core: derive::trader_core_digest(&core.encode().unwrap()),
                dlv_cores,
                closure,
            },
            core,
            f.preimage.dlv_cores().to_vec(),
        )
        .unwrap();
        let precommit = TraderPrecommitBody::new(
            G,
            dev(),
            P_POS,
            *f.precommit.parent_claim_ref(),
            derive::recompute_e(&preimage).unwrap(),
            f.precommit.legs().to_vec(),
            *f.precommit.realize_root(),
            // The void root agrees with the forged pre-root, so P15-2's first
            // check passes and only the fold can catch this.
            forged,
            *f.precommit.storage_set_id(),
            f.precommit.signature_alg(),
            f.precommit.claimant_public_key(),
        )
        .unwrap();
        assert_eq!(
            validate(&precommit, &preimage, &f.evidence),
            Err(Refusal::Invalid(Invalid::CoreDoesNotFold {
                reason: "the entries do not fold to the core's own pre-root",
            }))
        );
    }

    /// MR-DSM-0041: a route refuted by its own bytes is Invalid with nothing
    /// fetched; a valid route has nothing refuted in hand, though its leaves
    /// and policies are not.
    #[test]
    fn what_the_operation_decides_alone_is_decided_before_any_read() {
        let f = swap_fixture_n(2);
        assert_eq!(route_invalid_in_hand(&f.precommit, &f.preimage), None);
        let bent = with_swap(&f, |hops, _, _| {
            hops[1].amount_in -= 1;
        });
        let precommit = rebind(&f, &bent);
        assert_eq!(
            route_invalid_in_hand(&precommit, &bent),
            Some(Invalid::RouteDoesNotChain { hop: 1 })
        );
    }

    /// SoFi Amendment S19: a route's endpoints by Core's one rule. A chain
    /// runs from its first hop's input to its last hop's output; a split
    /// trades one pair through every hop and sums them; the sums are
    /// checked.
    #[test]
    fn a_route_chains_or_splits_and_its_endpoints_follow() {
        let (a, b, c) = ([0x0A; 32], [0x0B; 32], [0x0C; 32]);
        assert_eq!(
            route_endpoints(&[(a, 10, b, 90), (b, 90, c, 80)]),
            Ok((a, 10, c, 80)),
            "a chain"
        );
        assert_eq!(
            route_endpoints(&[(a, 30, c, 250), (a, 30, c, 260)]),
            Ok((a, 60, c, 510)),
            "a split sums its legs"
        );
        assert_eq!(
            route_endpoints(&[(a, u64::MAX, c, 1), (a, 1, c, 1)]),
            Err(Invalid::CheckedArithmetic {
                what: "a split's input",
            })
        );
        assert_eq!(
            route_endpoints(&[]),
            Err(Invalid::RouteDoesNotChain { hop: 0 })
        );
        // The shape the endpoints follow, as a quote reports it.
        assert_eq!(
            movement_shape(&[(a, 10, b, 90), (b, 90, c, 80)]),
            Some(RouteShape::Chain)
        );
        assert_eq!(movement_shape(&[(a, 10, c, 90)]), Some(RouteShape::Chain));
        assert_eq!(
            movement_shape(&[(a, 30, c, 250), (a, 30, c, 260)]),
            Some(RouteShape::Split)
        );
        assert_eq!(movement_shape(&[]), None);
    }

    /// The fixture's two hops recut as a split (Amendment S19): both trade the
    /// intent's pair, A for C, their inputs and outputs summing to `sums`.
    fn as_split(f: &Fixture, sums: impl FnOnce(u64, u64) -> (u64, u64)) -> SettlementPreimage {
        with_swap(f, |hops, amount_in, exact_out| {
            let (pair_in, pair_out) = (hops[0].token_in, hops[1].token_out);
            hops[0].token_out = pair_out;
            hops[1].token_in = pair_in;
            let (total_in, total_out) = (
                hops[0].amount_in + hops[1].amount_in,
                hops[0].amount_out + hops[1].amount_out,
            );
            (*amount_in, *exact_out) = sums(total_in, total_out);
        })
    }

    /// A split whose legs sum to the intent is no chain, and its shape
    /// refutes nothing in hand.
    #[test]
    fn a_split_whose_legs_sum_to_the_intent_is_not_refuted_by_its_shape() {
        let f = swap_fixture_n(2);
        let split = as_split(&f, |total_in, total_out| (total_in, total_out));
        let precommit = rebind(&f, &split);
        let refuted = route_invalid_in_hand(&precommit, &split);
        assert!(
            !matches!(
                refuted,
                Some(Invalid::RouteDoesNotChain { .. } | Invalid::SplitDoesNotSum)
            ),
            "a split is a route: {refuted:?}"
        );
    }

    /// A split whose legs do not sum to the intent is Invalid, decided in hand.
    #[test]
    fn a_split_that_does_not_sum_to_the_intent_is_invalid() {
        let f = swap_fixture_n(2);
        let short = as_split(&f, |total_in, total_out| (total_in, total_out + 1));
        let precommit = rebind(&f, &short);
        assert_eq!(
            route_invalid_in_hand(&precommit, &short),
            Some(Invalid::SplitDoesNotSum)
        );
    }

    #[test]
    fn an_unchained_hop_is_invalid() {
        let f = swap_fixture_n(2);
        let bent = with_swap(&f, |hops, _, _| {
            // The second hop takes in one unit less than the first gave out.
            hops[1].amount_in -= 1;
        });
        let precommit = rebind(&f, &bent);
        assert_eq!(
            validate(&precommit, &bent, &f.evidence),
            Err(Refusal::Invalid(Invalid::RouteDoesNotChain { hop: 1 }))
        );
    }

    #[test]
    fn a_route_whose_ends_are_not_the_intent_is_invalid() {
        let f = swap_fixture();
        let bent = with_swap(&f, |_, amount_in, _| {
            *amount_in += 1;
        });
        let precommit = rebind(&f, &bent);
        assert_eq!(
            validate(&precommit, &bent, &f.evidence),
            Err(Refusal::Invalid(Invalid::RouteDoesNotChain { hop: 0 }))
        );
    }

    /// P conformance rule 2, before publication: a P naming a parent its
    /// `𝒞_E^pre` does not reference is Invalid, a single-root parent and a
    /// conditional one alike. The fixture's own parent is referenced.
    #[test]
    fn a_precommit_naming_a_parent_its_closure_does_not_carry_is_invalid() {
        let f = swap_fixture();
        assert!(f
            .preimage
            .settlement()
            .closure()
            .refs()
            .contains(&f.precommit.parent_reference()));
        for parent in [
            crate::sofi::wire::ParentClaimRef::SingleRoot {
                claim_ref: token(0x66),
            },
            crate::sofi::wire::ParentClaimRef::Conditional {
                fulfillment_id: token(0x67),
                claim_entry: token(0x68),
            },
        ] {
            let precommit = TraderPrecommitBody::new(
                *f.precommit.genesis(),
                *f.precommit.device_id(),
                f.precommit.position(),
                parent,
                *f.precommit.external_commitment(),
                f.precommit.legs().to_vec(),
                *f.precommit.realize_root(),
                *f.precommit.void_root(),
                *f.precommit.storage_set_id(),
                f.precommit.signature_alg(),
                f.precommit.claimant_public_key(),
            )
            .unwrap();
            assert_eq!(
                validate(&precommit, &f.preimage, &f.evidence),
                Err(Refusal::Invalid(Invalid::ParentReferenceNotInClosure))
            );
        }
    }

    #[test]
    fn a_token_outside_the_vaults_pair_is_invalid() {
        let f = swap_fixture();
        let bent = with_swap(&f, |hops, _, _| {
            hops[0].token_in = token(0x7E);
        });
        // The intent end moves with the hop, so the pair check is what speaks —
        // otherwise the route would simply fail to reach the intent's ends.
        let SettlementBody::Swap { hops, .. } = bent.settlement().clone() else {
            unreachable!()
        };
        let realigned = SettlementPreimage::new(
            SettlementBody::Swap {
                token_in: hops[0].token_in,
                amount_in: hops[0].amount_in,
                token_out: hops[0].token_out,
                exact_out: hops[0].amount_out,
                hops,
                trader_core: derive::trader_core_digest(
                    &f.preimage.trader_core().encode().unwrap(),
                ),
                dlv_cores: vec![derive::dlv_core_digest(
                    &f.preimage.dlv_cores()[0].encode().unwrap(),
                )],
                closure: f.preimage.settlement().closure().clone(),
            },
            f.preimage.trader_core().clone(),
            f.preimage.dlv_cores().to_vec(),
        )
        .unwrap();
        let precommit = rebind(&f, &realigned);
        assert_eq!(
            validate(&precommit, &realigned, &f.evidence),
            Err(Refusal::Invalid(Invalid::TokenIsNotInTheVaultPair {
                hop: 0
            }))
        );
    }

    #[test]
    fn precommit_roots_that_do_not_match_the_cores_are_invalid() {
        let f = swap_fixture();
        // P15-2: the void root IS the trader core's pre-root.
        let wrong_void = TraderPrecommitBody::new(
            *f.precommit.genesis(),
            *f.precommit.device_id(),
            f.precommit.position(),
            *f.precommit.parent_claim_ref(),
            *f.precommit.external_commitment(),
            f.precommit.legs().to_vec(),
            *f.precommit.realize_root(),
            token(0x01),
            *f.precommit.storage_set_id(),
            f.precommit.signature_alg(),
            f.precommit.claimant_public_key(),
        )
        .unwrap();
        assert_eq!(
            validate(&wrong_void, &f.preimage, &f.evidence),
            Err(Refusal::Invalid(Invalid::VoidRootIsNotThePreRoot))
        );

        // And the realize root is the fold, not a number the trader picks.
        let wrong_realize = TraderPrecommitBody::new(
            *f.precommit.genesis(),
            *f.precommit.device_id(),
            f.precommit.position(),
            *f.precommit.parent_claim_ref(),
            *f.precommit.external_commitment(),
            f.precommit.legs().to_vec(),
            token(0x02),
            *f.precommit.void_root(),
            *f.precommit.storage_set_id(),
            f.precommit.signature_alg(),
            f.precommit.claimant_public_key(),
        )
        .unwrap();
        assert_eq!(
            validate(&wrong_realize, &f.preimage, &f.evidence),
            Err(Refusal::Invalid(Invalid::RealizeRootIsNotTheFold))
        );
    }

    #[test]
    fn a_preimage_e_does_not_commit_to_is_invalid() {
        let f = swap_fixture();
        let other = swap_fixture_n(2);
        assert_eq!(
            validate(&f.precommit, &other.preimage, &other.evidence),
            Err(Refusal::Invalid(Invalid::ExternalCommitmentMismatch))
        );
    }

    /// The write sets are CLOSED: an extra trader entry is refused even though
    /// it folds and its own values are honest.
    #[test]
    fn an_extra_trader_entry_is_invalid() {
        let f = swap_fixture();
        let entries = {
            let mut entries = f.preimage.trader_core().entries().to_vec();
            entries.push(CoreEntry::Read {
                key: token(0x09),
                value: crate::economic::tree::ABSENT_LEAF,
                path: vec![[0u8; 32]; ECONOMIC_SMT_HEIGHT],
            });
            entries.sort_by_key(|e| e.key());
            entries
        };
        let (precommit, preimage) = with_trader_core(&f, entries);
        assert_eq!(
            validate(&precommit, &preimage, &f.evidence),
            Err(Refusal::Invalid(Invalid::WriteSetNotExact { core: "T°" }))
        );
    }

    /// A missing movement is the same rule from the other side.
    #[test]
    fn a_missing_trader_movement_is_invalid() {
        let f = swap_fixture();
        let entries = {
            let out_key = balance_key(&G, &dev(), &pair(0).1);
            f.preimage
                .trader_core()
                .entries()
                .iter()
                .filter(|e| e.key() != out_key)
                .cloned()
                .collect()
        };
        let (precommit, preimage) = with_trader_core(&f, entries);
        assert_eq!(
            validate(&precommit, &preimage, &f.evidence),
            Err(Refusal::Invalid(Invalid::WriteSetNotExact { core: "T°" }))
        );
    }

    /// A relationship advancing from a base the cores do not agree on.
    /// SA-131. On a first swap against a vault no relationship leaf is held
    /// there, and the vault core's Relationship entry carried a base nothing
    /// compared: T° advanced from h0 while the vault's leaf became H(X ‖ E),
    /// and the two chains parted for good. The entry's base is the core's
    /// relationship base, which is T°'s.
    /// MUTATION CONTROL: removing the base check in `dlv_fold_entries` turns
    /// this red.
    #[test]
    fn a_vault_core_advancing_from_another_base_is_invalid() {
        let f = swap_fixture();
        let core = f.preimage.dlv_cores()[0].clone();
        let entries = core
            .entries()
            .iter()
            .map(|e| match e {
                CoreEntry::Relationship {
                    genesis,
                    device_id,
                    vault_id,
                    path,
                    ..
                } => CoreEntry::Relationship {
                    genesis: *genesis,
                    device_id: *device_id,
                    vault_id: *vault_id,
                    base: token(0x03),
                    path: path.clone(),
                },
                other => other.clone(),
            })
            .collect();
        let bent_core = DlvCore::new(
            *core.vault_id(),
            *core.pre_root(),
            *core.trader_genesis(),
            *core.trader_device_id(),
            *core.relationship_base(),
            entries,
        )
        .unwrap();
        let SettlementBody::Swap {
            token_in,
            amount_in,
            token_out,
            exact_out,
            hops,
            trader_core,
            closure,
            ..
        } = f.preimage.settlement().clone()
        else {
            panic!("a swap fixture")
        };
        let bent = SettlementPreimage::new(
            SettlementBody::Swap {
                token_in,
                amount_in,
                token_out,
                exact_out,
                hops,
                trader_core,
                dlv_cores: vec![derive::dlv_core_digest(&bent_core.encode().unwrap())],
                closure,
            },
            f.preimage.trader_core().clone(),
            vec![bent_core],
        )
        .unwrap();
        let precommit = rebind(&f, &bent);
        let no_vault_relationship = Evidence {
            vault_leaves: f
                .evidence
                .vault_leaves
                .iter()
                .filter(|(_, leaf)| !matches!(leaf, VaultLeafPre::Relationship(_)))
                .map(|(k, v)| (*k, v.clone()))
                .collect(),
            ..f.evidence.clone()
        };
        assert_eq!(
            validate(&precommit, &bent, &no_vault_relationship),
            Err(Refusal::Invalid(Invalid::RelationshipBaseMismatch))
        );
    }

    /// SA-131. A close whose vault core is marked for another trader would
    /// advance that trader's relationship key in the vault it retires. V° is
    /// the trader's own, as a swap requires.
    /// MUTATION CONTROL: removing the core identity check from
    /// `validate_close` turns this red.
    #[test]
    fn a_close_whose_vault_core_names_another_trader_is_invalid() {
        let f = close_fixture(OwnerAuthority::Origin);
        let core = f.preimage.dlv_cores()[0].clone();
        let other = token(0x6D);
        let mut entries: Vec<CoreEntry> = core
            .entries()
            .iter()
            .map(|e| match e {
                CoreEntry::Relationship {
                    genesis,
                    vault_id,
                    base,
                    path,
                    ..
                } => CoreEntry::Relationship {
                    genesis: *genesis,
                    device_id: other,
                    vault_id: *vault_id,
                    base: *base,
                    path: path.clone(),
                },
                other => other.clone(),
            })
            .collect();
        // The relationship entry's key derives from the device it names, so
        // the entries are put back in the key order every core carries.
        entries.sort_by_key(CoreEntry::key);
        let bent_core = DlvCore::new(
            *core.vault_id(),
            *core.pre_root(),
            *core.trader_genesis(),
            other,
            *core.relationship_base(),
            entries,
        )
        .unwrap();
        let SettlementBody::Close {
            vault_id,
            parent_root,
            setup_ref,
            owner_authority,
            reserve_a,
            reserve_b,
            trader_core,
            closure,
            ..
        } = f.preimage.settlement().clone()
        else {
            panic!("a close fixture")
        };
        let bent = SettlementPreimage::new(
            SettlementBody::Close {
                vault_id,
                parent_root,
                setup_ref,
                owner_authority,
                reserve_a,
                reserve_b,
                trader_core,
                dlv_core: derive::dlv_core_digest(&bent_core.encode().unwrap()),
                closure,
            },
            f.preimage.trader_core().clone(),
            vec![bent_core],
        )
        .unwrap();
        let precommit = rebind(&f, &bent);
        assert_eq!(
            validate(&precommit, &bent, &f.evidence),
            Err(Refusal::Invalid(Invalid::CoreIdentityMismatch))
        );
    }

    #[test]
    fn a_wrong_relationship_base_is_invalid() {
        let f = swap_fixture();
        let entries = f
            .preimage
            .trader_core()
            .entries()
            .iter()
            .map(|e| match e {
                CoreEntry::Relationship {
                    genesis,
                    device_id,
                    vault_id,
                    path,
                    ..
                } => CoreEntry::Relationship {
                    genesis: *genesis,
                    device_id: *device_id,
                    vault_id: *vault_id,
                    base: token(0x03),
                    path: path.clone(),
                },
                other => other.clone(),
            })
            .collect();
        let (precommit, preimage) = with_trader_core(&f, entries);
        assert_eq!(
            validate(&precommit, &preimage, &f.evidence),
            Err(Refusal::Invalid(Invalid::RelationshipBaseMismatch))
        );
    }

    /// A vault pinned to another storage set is out of this network's scope.
    #[test]
    fn a_vault_in_another_storage_set_is_invalid() {
        let f = swap_fixture();
        let vault_id = *f.preimage.dlv_cores()[0].vault_id();
        let state_key = derive::vault_state_key(&vault_id);
        let mut evidence = Evidence {
            objects: f.evidence.objects.clone(),
            vault_leaves: f.evidence.vault_leaves.clone(),
            setups: f.evidence.setups.clone(),
            token_policies: f.evidence.token_policies.clone(),
            setup_lineages: f.evidence.setup_lineages.clone(),
        };
        let VaultLeafPre::State(state) = evidence.vault_leaves[&(vault_id, state_key)].clone()
        else {
            panic!("the state leaf")
        };
        evidence.vault_leaves.insert(
            (vault_id, state_key),
            VaultLeafPre::State(VaultStateLeaf {
                storage_set_id: token(0x7F),
                ..state
            }),
        );
        assert_eq!(
            validate(&f.precommit, &f.preimage, &evidence),
            Err(Refusal::Invalid(Invalid::NetworkScopeMismatch))
        );
    }

    /// An overflowing reserve is refused, never wrapped.
    #[test]
    fn an_overflowing_reserve_is_invalid() {
        let f = swap_fixture();
        let vault_id = *f.preimage.dlv_cores()[0].vault_id();
        let state_key = derive::vault_state_key(&vault_id);
        let mut evidence = Evidence {
            objects: f.evidence.objects.clone(),
            vault_leaves: f.evidence.vault_leaves.clone(),
            setups: f.evidence.setups.clone(),
            token_policies: f.evidence.token_policies.clone(),
            setup_lineages: f.evidence.setup_lineages.clone(),
        };
        let VaultLeafPre::State(state) = evidence.vault_leaves[&(vault_id, state_key)].clone()
        else {
            panic!("the state leaf")
        };
        evidence.vault_leaves.insert(
            (vault_id, state_key),
            VaultLeafPre::State(VaultStateLeaf {
                reserve_a: u64::MAX,
                ..state
            }),
        );
        // The price is computed against the real reserves, so this refuses at
        // the curve or at the checked add — either way, never a wrap.
        assert!(matches!(
            validate(&f.precommit, &f.preimage, &evidence),
            Err(Refusal::Invalid(
                Invalid::PriceIsNotTheConstantProduct { .. } | Invalid::CheckedArithmetic { .. }
            ))
        ));
    }
    /// A close, built the same way: the vault retires and the trader takes
    /// back exactly both reserves. No debit, and no curve anywhere.
    fn close_fixture(authority: OwnerAuthority) -> Fixture {
        close_fixture_for(authority, dev())
    }

    /// The same close, against a vault owned by `owner_device`. With `dev()` it
    /// is the trader's own vault; with anything else the operation is a close
    /// of someone else's, and every OTHER field stays self-consistent.
    fn close_fixture_for(authority: OwnerAuthority, owner_device: D32) -> Fixture {
        close_fixture_with(authority, owner_device, None)
    }

    /// `release_override` replaces the vault's release-policy bytes, so a
    /// vault released under another family is built CONSISTENTLY — its state,
    /// its leaf value and its core all agree, and the only thing wrong is the
    /// policy itself.
    fn close_fixture_with(
        authority: OwnerAuthority,
        owner_device: D32,
        release_override: Option<Vec<u8>>,
    ) -> Fixture {
        let (token_a, token_b) = pair(0);
        let vault_id = derive::vault_id(&G, &owner_device, P_CREATE);
        let rel_key = derive::relationship_key(&G, &dev(), &vault_id);
        let base =
            derive::relationship_leaf_genesis(&derive::setup_id(&G, &dev(), P_POS, &vault_id));
        let state = VaultStateLeaf {
            owner_device_id: owner_device,
            release_policy: match release_override.as_ref() {
                None => vault_state(0, RESERVE_A, RESERVE_B, VAULT_STATUS_ACTIVE).release_policy,
                Some(bytes) => policy_addr(crate::ccb::class::RELEASE_POLICY, bytes),
            },
            ..vault_state(0, RESERVE_A, RESERVE_B, VAULT_STATUS_ACTIVE)
        };
        let state_key = derive::vault_state_key(&vault_id);
        let relationship = VaultRelationshipLeaf {
            trader_genesis: G,
            trader_device_id: dev(),
            leaf: base,
        };
        let mut vault_tree = EconomicSmt::new();
        vault_tree.insert(state_key, derive::vault_state_leaf_value(&state).unwrap());
        vault_tree.insert(
            rel_key,
            derive::vault_relationship_leaf_value(&relationship),
        );

        let retired = VaultStateLeaf {
            generation: state.generation + 1,
            reserve_a: 0,
            reserve_b: 0,
            status: VAULT_STATUS_RETIRED,
            ..state.clone()
        };
        let mut vault_entries = vec![
            CoreEntry::Mutation {
                key: state_key,
                pre: derive::vault_state_leaf_value(&state).unwrap(),
                post: derive::vault_state_leaf_value(&retired).unwrap(),
                path: path_of(&vault_tree, &state_key),
            },
            CoreEntry::Relationship {
                genesis: G,
                device_id: dev(),
                vault_id,
                base,
                path: path_of(&vault_tree, &rel_key),
            },
        ];
        vault_entries.sort_by_key(|e| e.key());
        let dlv_core =
            DlvCore::new(vault_id, vault_tree.root(), G, dev(), base, vault_entries).unwrap();

        let a_key = balance_key(&G, &dev(), &token_a);
        let b_key = balance_key(&G, &dev(), &token_b);
        let trader_rel = TraderRelationshipLeaf {
            vault_id,
            leaf: base,
        };
        let mut trader_tree = EconomicSmt::new();
        trader_tree.insert(rel_key, derive::trader_relationship_leaf_value(&trader_rel));

        let mut trader_entries = vec![
            CoreEntry::Mutation {
                key: a_key,
                pre: crate::economic::tree::ABSENT_LEAF,
                post: balance_leaf_value(token_a, RESERVE_A),
                path: path_of(&trader_tree, &a_key),
            },
            CoreEntry::Mutation {
                key: b_key,
                pre: crate::economic::tree::ABSENT_LEAF,
                post: balance_leaf_value(token_b, RESERVE_B),
                path: path_of(&trader_tree, &b_key),
            },
            CoreEntry::Relationship {
                genesis: G,
                device_id: dev(),
                vault_id,
                base,
                path: path_of(&trader_tree, &rel_key),
            },
        ];
        trader_entries.sort_by_key(|e| e.key());
        let trader_core =
            TraderCore::new(G, dev(), P_POS + 1, trader_tree.root(), trader_entries).unwrap();
        let parent_claim = parent_claim_envelope(trader_tree.root());

        let settlement = SettlementBody::Close {
            vault_id,
            parent_root: vault_tree.root(),
            setup_ref: setup_ref_for(vault_id),
            owner_authority: authority,
            reserve_a: RESERVE_A,
            reserve_b: RESERVE_B,
            trader_core: derive::trader_core_digest(&trader_core.encode().unwrap()),
            dlv_core: derive::dlv_core_digest(&dlv_core.encode().unwrap()),
            closure: with_parent(PreEClosureIndex::new(Vec::new()).unwrap(), &parent_claim),
        };
        let preimage =
            SettlementPreimage::new(settlement, trader_core.clone(), vec![dlv_core]).unwrap();
        let e = derive::recompute_e(&preimage).unwrap();

        let mut objects = policy_objects(1);
        if let Some(bytes) = release_override {
            objects.insert(
                policy_addr(crate::ccb::class::RELEASE_POLICY, &bytes),
                bytes,
            );
        }
        let evidence = Evidence {
            objects,
            vault_leaves: BTreeMap::from([
                ((vault_id, state_key), VaultLeafPre::State(state)),
                (
                    (vault_id, rel_key),
                    VaultLeafPre::Relationship(relationship),
                ),
            ]),
            setups: BTreeMap::from([(setup_ref_for(vault_id), setup_envelope_for(vault_id))]),
            token_policies: tokens()[..=1].iter().cloned().collect(),
            setup_lineages: BTreeMap::from([(
                SETUP_POS,
                SetupLineage::Accepted(accepted_setup_claim()),
            )]),
        };
        let realize_root = {
            let entries = trader_fold_entries(&trader_core, &e).unwrap();
            batch_fold(&entries).unwrap().post_root
        };
        let precommit = TraderPrecommitBody::new(
            G,
            dev(),
            P_POS,
            crate::sofi::wire::ParentClaimRef::SingleRoot {
                claim_ref: derive::claim_ref(&parent_claim),
            },
            e,
            vec![PrecommitLeg {
                vault_id,
                parent_root: vault_tree.root(),
                setup_ref: setup_ref_for(vault_id),
            }],
            realize_root,
            trader_tree.root(),
            token(0x77),
            SIG_ALG,
            &trader_keys().0,
        )
        .unwrap();
        Fixture {
            precommit,
            preimage,
            evidence,
            parent_claim,
        }
    }

    /// SA-84. A close whose one vault core names a vault other than B°'s is
    /// refuted from the operation alone, with nothing about either vault in
    /// hand. The vault id was compared only beside B°'s vault state, which
    /// the acquisition reads for the core's vault, so such an attempt was never
    /// refuted and held B°'s vault's attempt key for good.
    /// MUTATION CONTROL: removing the vault-id check from
    /// `check_settlement_core_references` turns this red.
    #[test]
    fn a_close_whose_core_names_another_vault_is_invalid_in_hand() {
        let f = close_fixture(OwnerAuthority::Origin);
        let core = f.preimage.dlv_cores()[0].clone();
        let elsewhere = DlvCore::new(
            token(0x5E),
            *core.pre_root(),
            *core.trader_genesis(),
            *core.trader_device_id(),
            *core.relationship_base(),
            core.entries().to_vec(),
        )
        .unwrap();
        let SettlementBody::Close {
            vault_id,
            parent_root,
            setup_ref,
            owner_authority,
            reserve_a,
            reserve_b,
            trader_core,
            closure,
            ..
        } = f.preimage.settlement().clone()
        else {
            panic!("a close fixture")
        };
        let bent = SettlementPreimage::new(
            SettlementBody::Close {
                vault_id,
                parent_root,
                setup_ref,
                owner_authority,
                reserve_a,
                reserve_b,
                trader_core,
                dlv_core: derive::dlv_core_digest(&elsewhere.encode().unwrap()),
                closure,
            },
            f.preimage.trader_core().clone(),
            vec![elsewhere],
        )
        .unwrap();
        let precommit = rebind(&f, &bent);
        let no_vault_leaves = Evidence {
            vault_leaves: BTreeMap::new(),
            ..f.evidence.clone()
        };
        assert_eq!(
            validate(&precommit, &bent, &no_vault_leaves),
            Err(Refusal::Invalid(Invalid::SettlementCoreReferenceMismatch {
                field: "B°.dlv_core.vault_id",
            }))
        );
    }

    #[test]
    fn a_well_formed_close_by_the_origin_owner_is_valid() {
        let f = close_fixture(OwnerAuthority::Origin);
        assert_eq!(validate(&f.precommit, &f.preimage, &f.evidence), Ok(()));
    }

    /// R18-1: the reserved branch has canonical bytes AND a live refusal. It is
    /// Invalid, never Incomplete — the verifier KNOWS it is not activated, so
    /// no amount of further evidence could change the answer.
    #[test]
    fn a_close_naming_the_reserved_dsm_successor_is_invalid_not_unavailable() {
        let f = close_fixture(OwnerAuthority::DsmSuccessor {
            authority_class: 0x1234,
            authority_addr: token(0x5D),
        });
        assert_eq!(
            validate(&f.precommit, &f.preimage, &f.evidence),
            Err(Refusal::Invalid(Invalid::OwnerAuthorityNotActivated))
        );
        assert_eq!(
            route_validation(&f.precommit, &f.preimage, &f.evidence),
            Ok(Validation::Invalid)
        );
        // Even with NOTHING fetched it is Invalid: the branch is refused before
        // any evidence is consulted.
        assert_eq!(
            route_validation(&f.precommit, &f.preimage, &Evidence::default()),
            Ok(Validation::Invalid)
        );
    }

    /// P15-11: `(G, DevID)` must be the vault's origin owner. Today's mnemonic
    /// recovery re-derives the same pair, which is why it still closes.
    #[test]
    fn a_close_by_another_identity_is_invalid() {
        let f = close_fixture(OwnerAuthority::Origin);
        let vault_id = *f.preimage.dlv_cores()[0].vault_id();
        let state_key = derive::vault_state_key(&vault_id);
        let mut evidence = Evidence {
            objects: f.evidence.objects.clone(),
            vault_leaves: f.evidence.vault_leaves.clone(),
            setups: f.evidence.setups.clone(),
            token_policies: f.evidence.token_policies.clone(),
            setup_lineages: f.evidence.setup_lineages.clone(),
        };
        let VaultLeafPre::State(state) = evidence.vault_leaves[&(vault_id, state_key)].clone()
        else {
            panic!("the state leaf")
        };
        evidence.vault_leaves.insert(
            (vault_id, state_key),
            VaultLeafPre::State(VaultStateLeaf {
                owner_device_id: token(0x2F),
                ..state
            }),
        );
        assert_eq!(
            validate(&f.precommit, &f.preimage, &evidence),
            Err(Refusal::Invalid(Invalid::NotTheVaultOwner))
        );
    }

    /// Rebuild a close with one field of the body changed.
    fn with_close<F: FnOnce(&mut u64, &mut u64)>(f: &Fixture, edit: F) -> SettlementPreimage {
        let SettlementBody::Close {
            vault_id,
            parent_root,
            setup_ref,
            owner_authority,
            mut reserve_a,
            mut reserve_b,
            trader_core,
            dlv_core,
            closure,
        } = f.preimage.settlement().clone()
        else {
            panic!("a close fixture")
        };
        edit(&mut reserve_a, &mut reserve_b);
        SettlementPreimage::new(
            SettlementBody::Close {
                vault_id,
                parent_root,
                setup_ref,
                owner_authority,
                reserve_a,
                reserve_b,
                trader_core,
                dlv_core,
                closure,
            },
            f.preimage.trader_core().clone(),
            f.preimage.dlv_cores().to_vec(),
        )
        .unwrap()
    }

    #[test]
    fn a_close_claiming_the_wrong_reserves_is_invalid() {
        let f = close_fixture(OwnerAuthority::Origin);
        let bent = with_close(&f, |a, _| *a -= 1);
        let precommit = rebind(&f, &bent);
        assert_eq!(
            validate(&precommit, &bent, &f.evidence),
            Err(Refusal::Invalid(Invalid::CloseDoesNotRetireExactly))
        );
    }

    /// A close that leaves a reserve behind, or does not retire the vault, is
    /// refused by the exact post-state check.
    #[test]
    fn a_close_that_does_not_retire_the_vault_is_invalid() {
        let f = close_fixture(OwnerAuthority::Origin);
        let vault_id = *f.preimage.dlv_cores()[0].vault_id();
        let state_key = derive::vault_state_key(&vault_id);
        let VaultLeafPre::State(pre_state) =
            f.evidence.vault_leaves[&(vault_id, state_key)].clone()
        else {
            panic!("the state leaf")
        };
        // Retired, but with a unit left in a reserve.
        let sloppy = VaultStateLeaf {
            generation: pre_state.generation + 1,
            reserve_a: 1,
            reserve_b: 0,
            status: VAULT_STATUS_RETIRED,
            ..pre_state.clone()
        };
        let core = &f.preimage.dlv_cores()[0];
        let entries: Vec<CoreEntry> = core
            .entries()
            .iter()
            .map(|e| match e {
                CoreEntry::Mutation { key, pre, path, .. } if *key == state_key => {
                    CoreEntry::Mutation {
                        key: *key,
                        pre: *pre,
                        post: derive::vault_state_leaf_value(&sloppy).unwrap(),
                        path: path.clone(),
                    }
                }
                other => other.clone(),
            })
            .collect();
        let bent_core = DlvCore::new(
            vault_id,
            *core.pre_root(),
            G,
            dev(),
            *core.relationship_base(),
            entries,
        )
        .unwrap();
        let settlement = match f.preimage.settlement().clone() {
            SettlementBody::Close {
                vault_id,
                parent_root,
                setup_ref,
                owner_authority,
                reserve_a,
                reserve_b,
                trader_core,
                closure,
                ..
            } => SettlementBody::Close {
                vault_id,
                parent_root,
                setup_ref,
                owner_authority,
                reserve_a,
                reserve_b,
                trader_core,
                // B°'s reference follows the core it names, so this negative
                // is about the retired state and nothing else.
                dlv_core: derive::dlv_core_digest(&bent_core.encode().unwrap()),
                closure,
            },
            other => other,
        };
        let preimage = SettlementPreimage::new(
            settlement,
            f.preimage.trader_core().clone(),
            vec![bent_core],
        )
        .unwrap();
        let precommit = rebind(&f, &preimage);
        assert_eq!(
            validate(&precommit, &preimage, &f.evidence),
            Err(Refusal::Invalid(Invalid::LeafPostValueMismatch))
        );
    }

    /// R14: a vault's post state is recomputed from the pre state and the
    /// settlement's own terms, and bound to what `V°` states. The root is the
    /// fold's — the same value the verdict used — so a store that keeps it
    /// keeps an authenticated root and not an opinion.
    #[test]
    fn vault_post_states_are_recomputed_and_bound_to_the_stated_values() {
        let f = fixtures::swap_fixture_n(2);
        let posts =
            vault_post_states(&f.precommit, &f.fulfillment(), &f.preimage, &f.evidence).unwrap();
        assert_eq!(posts.len(), f.preimage.dlv_cores().len());
        for post in &posts {
            let core = f
                .preimage
                .dlv_cores()
                .iter()
                .find(|c| *c.vault_id() == post.vault_id)
                .unwrap();
            let pre = f.evidence.vault_state(&post.vault_id).unwrap();
            // The generation advanced by exactly one and the vault stays live.
            assert_eq!(post.state.generation, pre.generation + 1);
            assert_eq!(post.state.status, VAULT_STATUS_ACTIVE);
            // The reserves moved by the hop, in the pool's own direction.
            assert_ne!(
                (post.state.reserve_a, post.state.reserve_b),
                (pre.reserve_a, pre.reserve_b)
            );
            // The root is the fold's, against the pre-root the core states.
            let entries =
                dlv_fold_entries(core, f.precommit.external_commitment(), &f.evidence).unwrap();
            assert_eq!(post.root, fold_core(&entries, core.pre_root()).unwrap());
            assert_ne!(post.root, *core.pre_root(), "the vault moved");
            // The record is its own chain link: where it came from, and at
            // which generation.
            assert_eq!(post.pre_root, *core.pre_root());
            assert_eq!(post.pre_generation, pre.generation);
            assert_eq!(post.state.generation, post.pre_generation + 1);
            // The relationship leaf advanced is this trader's, in the VAULT's
            // tree. It sits at the SAME key as the trader's own relationship
            // leaf — one derivation, `relationship_key(G, DevID, v)` — in a
            // DIFFERENT tree, and the two leaves carry different shapes: the
            // vault's names the trader, the trader's names the vault. A first
            // draft of this test asserted the keys differ, and the values
            // above are what corrected it.
            let (key, leaf) = post.relationship.unwrap();
            assert_eq!(leaf.trader_genesis, *core.trader_genesis());
            assert_eq!(leaf.trader_device_id, *core.trader_device_id());
            assert_eq!(
                key,
                derive::relationship_key(
                    f.precommit.genesis(),
                    f.precommit.device_id(),
                    &post.vault_id
                ),
                "one key derivation, two trees"
            );
            // The two leaves at that key are not interchangeable: the vault's
            // holds the trader's identity, the trader's holds the vault id,
            // and they hash under different tags.
            let in_vault = derive::vault_relationship_leaf_value(&leaf);
            let in_trader = derive::trader_relationship_leaf_value(&TraderRelationshipLeaf {
                vault_id: post.vault_id,
                leaf: leaf.leaf,
            });
            assert_ne!(in_vault, in_trader);
        }
        assert_ne!(posts[0].root, posts[1].root, "two vaults, two roots");
    }

    /// SoFi Amendment S23 (MR-SOFI-0399): each vault generation carries the
    /// bundle step its exercise derives — the attempt `F` fixed for that
    /// vault, `E`, the trader's `(G, DevID, q)` and the route's other legs —
    /// from `(P, F)` alone; an `F` of another `P`, or one that fixes no
    /// attempt for a leg, is not this operation's exercise.
    /// MUTATION CONTROL: taking another leg's attempt, or dropping the
    /// precommit check, turns this red.
    #[test]
    fn each_vault_generation_carries_the_bundle_step_its_exercise_derives() {
        let f = fixtures::swap_fixture_n(2);
        let fulfillment = f.fulfillment();
        let posts =
            vault_post_states(&f.precommit, &fulfillment, &f.preimage, &f.evidence).unwrap();
        assert_eq!(posts.len(), 2);
        for post in &posts {
            let (i, _) = f
                .precommit
                .legs()
                .iter()
                .enumerate()
                .find(|(_, leg)| leg.vault_id == post.vault_id)
                .unwrap();
            let other = f
                .precommit
                .legs()
                .iter()
                .find(|leg| leg.vault_id != post.vault_id)
                .unwrap();
            assert_eq!(
                post.step(),
                &BundleStep::Vault {
                    attempt: 3 + i as u64,
                    external_commitment: *f.precommit.external_commitment(),
                    trader_genesis: *f.precommit.genesis(),
                    trader_device_id: *f.precommit.device_id(),
                    trader_position: f.precommit.position() + 1,
                    siblings: vec![(other.vault_id, other.parent_root)],
                }
            );
        }

        let with = |precommit_id: D32, attempts: &[crate::sofi::wire::AttemptEntry]| {
            TraderFulfillmentBody::new(
                precommit_id,
                fulfillment.policy_fulfillment_set().to_vec(),
                attempts.to_vec(),
                fulfillment.position(),
                fulfillment.signature_alg(),
                fulfillment.claimant_public_key(),
                fixtures::TRADER_ATT_A,
            )
            .unwrap()
        };
        assert_eq!(
            vault_post_states(
                &f.precommit,
                &with([0x0A; 32], fulfillment.attempts()),
                &f.preimage,
                &f.evidence
            ),
            Err(Refusal::Invalid(Invalid::FulfillmentNamesAnotherPrecommit))
        );
        let last = fulfillment.attempts().len() - 1;
        assert_eq!(
            vault_post_states(
                &f.precommit,
                &with(*fulfillment.precommit_id(), &fulfillment.attempts()[..last]),
                &f.preimage,
                &f.evidence
            ),
            Err(Refusal::Invalid(Invalid::NoAttemptForLeg))
        );
    }

    /// A `V°` that states a post state the arithmetic does not reach is
    /// refused, so nothing unverified can be stored as a vault head.
    #[test]
    fn a_vault_core_stating_another_post_state_yields_no_head() {
        let f = fixtures::swap_fixture_n(1);
        let core = &f.preimage.dlv_cores()[0];
        let state_key = derive::vault_state_key(core.vault_id());
        let mut entries = core.entries().to_vec();
        let i = entries
            .iter()
            .position(|entry| entry.key() == state_key)
            .unwrap();
        if let CoreEntry::Mutation { post, .. } = &mut entries[i] {
            *post = fixtures::token(0x7E);
        }
        let bent = DlvCore::new(
            *core.vault_id(),
            *core.pre_root(),
            *core.trader_genesis(),
            *core.trader_device_id(),
            *core.relationship_base(),
            entries,
        )
        .unwrap();
        let preimage = SettlementPreimage::new(
            f.preimage.settlement().clone(),
            f.preimage.trader_core().clone(),
            vec![bent],
        )
        .unwrap();
        assert_eq!(
            vault_post_states(&f.precommit, &f.fulfillment(), &preimage, &f.evidence),
            Err(Refusal::Invalid(Invalid::LeafPostValueMismatch))
        );
    }

    /// R13, stage 10: the post states behind `P.R_realize` are recomputed
    /// from the pre states and the movements the settlement commits — the
    /// debit of `amount_in`, the credit of `exact_out`, the next relationship
    /// leaf — and each is bound to the value `T°` states. A core stating
    /// another post value is refused, never believed.
    #[test]
    fn trader_post_states_are_recomputed_and_bound_to_the_stated_values() {
        let f = fixtures::swap_fixture_n(1);
        let SettlementBody::Swap {
            token_in,
            amount_in,
            token_out,
            exact_out,
            ..
        } = f.preimage.settlement().clone()
        else {
            panic!("a swap fixture")
        };
        let post = trader_post_states(&f.precommit, &f.preimage, &f.evidence).unwrap();
        assert_eq!(post.len(), f.preimage.trader_core().entries().len());
        let in_key = balance_key(f.precommit.genesis(), f.precommit.device_id(), &token_in);
        let out_key = balance_key(f.precommit.genesis(), f.precommit.device_id(), &token_out);
        let before =
            TraderPreBalance::decode(&f.evidence.objects[&named_pre_balances(&f.preimage)[0]])
                .unwrap();
        assert_eq!(
            *before.policy_commit(),
            token_in,
            "the fixture holds the token spent"
        );
        let state_at = |key: &D32| post.iter().find(|(k, _)| k == key).unwrap().1.clone();
        assert_eq!(
            state_at(&in_key),
            Some(EconomicLeafState::Balance(EconomicBalanceState {
                policy_commit: token_in,
                amount: before.amount() - amount_in,
            }))
        );
        assert_eq!(
            state_at(&out_key),
            Some(EconomicLeafState::Balance(EconomicBalanceState {
                policy_commit: token_out,
                amount: exact_out,
            }))
        );
        let e = *f.precommit.external_commitment();
        for entry in f.preimage.trader_core().entries() {
            if let CoreEntry::Relationship { vault_id, base, .. } = entry {
                assert_eq!(
                    state_at(&entry.key()),
                    Some(EconomicLeafState::Relationship(TraderRelationshipLeaf {
                        vault_id: *vault_id,
                        leaf: derive::relationship_leaf_next(base, &e),
                    }))
                );
            }
        }
        // Every post state's value is the one the core states, so the fold
        // of these states over the pre tree is R_realize.
        for (key, state) in &post {
            let entry = f
                .preimage
                .trader_core()
                .entries()
                .iter()
                .find(|en| en.key() == *key)
                .unwrap();
            if let CoreEntry::Mutation { post, .. } = entry {
                assert_eq!(
                    state.as_ref().map(|s| s.leaf_value().unwrap()),
                    absent_or(post)
                );
            }
        }

        // A T° stating another post value for the token spent.
        let core = f.preimage.trader_core();
        let mut entries = core.entries().to_vec();
        let i = entries.iter().position(|en| en.key() == in_key).unwrap();
        if let CoreEntry::Mutation { post, .. } = &mut entries[i] {
            *post = fixtures::token(0x77);
        }
        let bent = TraderCore::new(
            *core.genesis(),
            *core.device_id(),
            core.position(),
            *core.pre_root(),
            entries,
        )
        .unwrap();
        let settlement = match f.preimage.settlement().clone() {
            SettlementBody::Swap {
                token_in,
                amount_in,
                token_out,
                exact_out,
                hops,
                dlv_cores,
                closure,
                ..
            } => SettlementBody::Swap {
                token_in,
                amount_in,
                token_out,
                exact_out,
                hops,
                trader_core: derive::trader_core_digest(&bent.encode().unwrap()),
                dlv_cores,
                closure,
            },
            other => other,
        };
        let preimage =
            SettlementPreimage::new(settlement, bent, f.preimage.dlv_cores().to_vec()).unwrap();
        let precommit = rebind(&f, &preimage);
        assert_eq!(
            trader_post_states(&precommit, &preimage, &f.evidence),
            Err(Refusal::Invalid(Invalid::LeafPostValueMismatch))
        );
    }

    /// A vault whose release policy is not the close family does not close.
    /// The family rule lives in the decoder, so such a policy has no decoding
    /// at all — which is why the refusal names the class that failed.
    #[test]
    fn a_close_against_another_release_policy_is_invalid() {
        let bogus = {
            let mut bytes = ReleasePolicy::beta_owner_local_full_close().encode();
            let n = bytes.len();
            bytes[n - 4..n - 2].copy_from_slice(&[0x00, 0x09]);
            bytes
        };
        let f = close_fixture_with(OwnerAuthority::Origin, dev(), Some(bogus));
        assert_eq!(
            validate(&f.precommit, &f.preimage, &f.evidence),
            Err(Refusal::Invalid(Invalid::PolicyDoesNotDecode {
                class: crate::ccb::class::RELEASE_POLICY
            }))
        );
    }

    /// The close pays out; no constant-product arithmetic is ever applied to
    /// it. Proven by the amounts: the trader receives the reserves EXACTLY,
    /// which the curve would never produce.
    #[test]
    fn a_close_pays_the_reserves_exactly_and_never_prices_them() {
        let f = close_fixture(OwnerAuthority::Origin);
        assert_eq!(validate(&f.precommit, &f.preimage, &f.evidence), Ok(()));
        let (token_a, token_b) = pair(0);
        let a_key = balance_key(&G, &dev(), &token_a);
        let b_key = balance_key(&G, &dev(), &token_b);
        for (key, token, amount) in [(a_key, token_a, RESERVE_A), (b_key, token_b, RESERVE_B)] {
            let entry = f
                .preimage
                .trader_core()
                .entries()
                .iter()
                .find(|e| e.key() == key)
                .expect("a credit per reserve");
            let CoreEntry::Mutation { post, .. } = entry else {
                panic!("a credit is a mutation")
            };
            assert_eq!(*post, balance_leaf_value(token, amount));
            // The curve on the same inputs gives something else entirely.
            let priced =
                constant_product_output_classified(amount, RESERVE_A, RESERVE_B, FEE_BPS).unwrap();
            assert_ne!(priced, amount);
        }
    }

    /// A vault that has already retired is terminal: no swap touches it.
    /// Without this the operation would be caught only by the post-state
    /// comparison, which is a different rule entirely.
    #[test]
    fn a_swap_against_a_retired_vault_is_invalid() {
        let f = swap_fixture();
        let vault_id = *f.preimage.dlv_cores()[0].vault_id();
        let state_key = derive::vault_state_key(&vault_id);
        let mut evidence = Evidence {
            objects: f.evidence.objects.clone(),
            vault_leaves: f.evidence.vault_leaves.clone(),
            setups: f.evidence.setups.clone(),
            token_policies: f.evidence.token_policies.clone(),
            setup_lineages: f.evidence.setup_lineages.clone(),
        };
        let VaultLeafPre::State(state) = evidence.vault_leaves[&(vault_id, state_key)].clone()
        else {
            panic!("the state leaf")
        };
        evidence.vault_leaves.insert(
            (vault_id, state_key),
            VaultLeafPre::State(VaultStateLeaf {
                status: VAULT_STATUS_RETIRED,
                ..state
            }),
        );
        assert_eq!(
            validate(&f.precommit, &f.preimage, &evidence),
            Err(Refusal::Invalid(Invalid::VaultIsNotActive))
        );
    }

    /// A close of SOMEONE ELSE'S vault: the vault id IS that owner's own
    /// derivation, so the state is entirely self-consistent and the identity
    /// rule is the only thing that can refuse it.
    #[test]
    fn a_close_of_another_owners_vault_is_invalid_on_identity_alone() {
        let f = close_fixture(OwnerAuthority::Origin);
        let vault_id = *f.preimage.dlv_cores()[0].vault_id();
        let state_key = derive::vault_state_key(&vault_id);
        let mut evidence = Evidence {
            objects: f.evidence.objects.clone(),
            vault_leaves: f.evidence.vault_leaves.clone(),
            setups: f.evidence.setups.clone(),
            token_policies: f.evidence.token_policies.clone(),
            setup_lineages: f.evidence.setup_lineages.clone(),
        };
        let VaultLeafPre::State(state) = evidence.vault_leaves[&(vault_id, state_key)].clone()
        else {
            panic!("the state leaf")
        };
        // The owner whose derivation lands on exactly this vault id — found by
        // construction, not by search: the id is a function of the owner, so
        // re-deriving it for the other owner is what makes the state honest.
        let other_owner = token(0x2F);
        let owned_elsewhere = VaultStateLeaf {
            owner_device_id: other_owner,
            create_position: state.create_position,
            ..state
        };
        let foreign_id = derive::vault_id(
            &owned_elsewhere.owner_genesis,
            &owned_elsewhere.owner_device_id,
            owned_elsewhere.create_position,
        );
        evidence.vault_leaves.insert(
            (foreign_id, derive::vault_state_key(&foreign_id)),
            VaultLeafPre::State(owned_elsewhere.clone()),
        );
        // Point the whole operation at that vault: same shape, other owner.
        let repointed = close_fixture_for(OwnerAuthority::Origin, other_owner);
        assert_eq!(
            validate(
                &repointed.precommit,
                &repointed.preimage,
                &repointed.evidence
            ),
            Err(Refusal::Invalid(Invalid::NotTheVaultOwner))
        );
    }

    /// A state lifted from another vault: the owner matches the closer, but
    /// the id it is stored under is not that owner's derivation.
    #[test]
    fn a_vault_state_that_does_not_derive_its_own_id_is_invalid() {
        let f = close_fixture(OwnerAuthority::Origin);
        let vault_id = *f.preimage.dlv_cores()[0].vault_id();
        let state_key = derive::vault_state_key(&vault_id);
        let mut evidence = Evidence {
            objects: f.evidence.objects.clone(),
            vault_leaves: f.evidence.vault_leaves.clone(),
            setups: f.evidence.setups.clone(),
            token_policies: f.evidence.token_policies.clone(),
            setup_lineages: f.evidence.setup_lineages.clone(),
        };
        let VaultLeafPre::State(state) = evidence.vault_leaves[&(vault_id, state_key)].clone()
        else {
            panic!("the state leaf")
        };
        evidence.vault_leaves.insert(
            (vault_id, state_key),
            VaultLeafPre::State(VaultStateLeaf {
                create_position: state.create_position + 99,
                ..state
            }),
        );
        assert_eq!(
            validate(&f.precommit, &f.preimage, &evidence),
            Err(Refusal::Invalid(Invalid::VaultIdIsNotTheOwnersDerivation))
        );
    }

    // ── the four invariants the owner's review of #908 required ──────────

    /// A: `Invalid ∧ Incomplete = Invalid`. A Retired vault is already enough
    /// to prove invalidity, so a missing policy must NOT turn the answer into
    /// Incomplete. Evidence a verifier happens not to hold cannot mask an
    /// invalidity it can already prove.
    #[test]
    fn a_provable_invalidity_is_not_masked_by_missing_evidence() {
        let f = swap_fixture();
        let vault_id = *f.preimage.dlv_cores()[0].vault_id();
        let state_key = derive::vault_state_key(&vault_id);
        let (market, _, _) = policies(0);
        let mut evidence = Evidence {
            objects: f.evidence.objects.clone(),
            vault_leaves: f.evidence.vault_leaves.clone(),
            setups: f.evidence.setups.clone(),
            token_policies: f.evidence.token_policies.clone(),
            setup_lineages: f.evidence.setup_lineages.clone(),
        };
        let VaultLeafPre::State(state) = evidence.vault_leaves[&(vault_id, state_key)].clone()
        else {
            panic!("the state leaf")
        };
        evidence.vault_leaves.insert(
            (vault_id, state_key),
            VaultLeafPre::State(VaultStateLeaf {
                status: VAULT_STATUS_RETIRED,
                ..state
            }),
        );
        // ... and the market policy is not held at all.
        evidence.objects.remove(&policy_addr(
            crate::ccb::class::MARKET_POLICY,
            &market.encode(),
        ));
        assert_eq!(
            route_validation(&f.precommit, &f.preimage, &evidence),
            Ok(Validation::Invalid)
        );
        assert_eq!(
            validate(&f.precommit, &f.preimage, &evidence),
            Err(Refusal::Invalid(Invalid::VaultIsNotActive))
        );
    }

    /// A, across hops: missing evidence on hop 0 must not hide an invalidity
    /// on hop 1.
    #[test]
    fn an_invalidity_on_a_later_hop_survives_a_gap_on_an_earlier_one() {
        let f = swap_fixture_n(2);
        let SettlementBody::Swap { hops, .. } = f.preimage.settlement().clone() else {
            panic!("a swap fixture")
        };
        let (first, second) = (hops[0].vault_id, hops[1].vault_id);
        let mut evidence = Evidence {
            objects: f.evidence.objects.clone(),
            vault_leaves: f.evidence.vault_leaves.clone(),
            setups: f.evidence.setups.clone(),
            token_policies: f.evidence.token_policies.clone(),
            setup_lineages: f.evidence.setup_lineages.clone(),
        };
        // Hop 0's state is simply not held.
        evidence
            .vault_leaves
            .remove(&(first, derive::vault_state_key(&first)));
        // Hop 1's vault is Retired — provable, and it must win.
        let second_key = derive::vault_state_key(&second);
        let VaultLeafPre::State(state) = evidence.vault_leaves[&(second, second_key)].clone()
        else {
            panic!("the state leaf")
        };
        evidence.vault_leaves.insert(
            (second, second_key),
            VaultLeafPre::State(VaultStateLeaf {
                status: VAULT_STATUS_RETIRED,
                ..state
            }),
        );
        assert_eq!(
            route_validation(&f.precommit, &f.preimage, &evidence),
            Ok(Validation::Invalid)
        );
    }

    /// B: `B°`'s core references are binding, not decorative. Each one is
    /// checked against the core `P(E)` actually carries.
    #[test]
    fn a_settlement_body_naming_another_core_is_invalid() {
        let f = swap_fixture();
        // The vault id in place of the core digest — exactly the shape the
        // fixture used before this was checked at all.
        let bent = match f.preimage.settlement().clone() {
            SettlementBody::Swap {
                token_in,
                amount_in,
                token_out,
                exact_out,
                hops,
                trader_core,
                closure,
                ..
            } => SettlementBody::Swap {
                token_in,
                amount_in,
                token_out,
                exact_out,
                hops,
                trader_core,
                dlv_cores: vec![*f.preimage.dlv_cores()[0].vault_id()],
                closure,
            },
            other => other,
        };
        let preimage = SettlementPreimage::new(
            bent,
            f.preimage.trader_core().clone(),
            f.preimage.dlv_cores().to_vec(),
        )
        .unwrap();
        let precommit = rebind(&f, &preimage);
        assert_eq!(
            validate(&precommit, &preimage, &f.evidence),
            Err(Refusal::Invalid(Invalid::SettlementCoreReferenceMismatch {
                field: "B°.dlv_cores"
            }))
        );
    }

    /// B, the trader side and the close side.
    #[test]
    fn a_settlement_body_naming_another_trader_core_or_parent_is_invalid() {
        let f = swap_fixture();
        let bent = match f.preimage.settlement().clone() {
            SettlementBody::Swap {
                token_in,
                amount_in,
                token_out,
                exact_out,
                hops,
                dlv_cores,
                closure,
                ..
            } => SettlementBody::Swap {
                token_in,
                amount_in,
                token_out,
                exact_out,
                hops,
                trader_core: token(0x0E),
                dlv_cores,
                closure,
            },
            other => other,
        };
        let preimage = SettlementPreimage::new(
            bent,
            f.preimage.trader_core().clone(),
            f.preimage.dlv_cores().to_vec(),
        )
        .unwrap();
        let precommit = rebind(&f, &preimage);
        assert_eq!(
            validate(&precommit, &preimage, &f.evidence),
            Err(Refusal::Invalid(Invalid::SettlementCoreReferenceMismatch {
                field: "B°.trader_core"
            }))
        );

        // A close whose body names a parent the leg does not.
        let c = close_fixture(OwnerAuthority::Origin);
        let bent = match c.preimage.settlement().clone() {
            SettlementBody::Close {
                vault_id,
                setup_ref,
                owner_authority,
                reserve_a,
                reserve_b,
                trader_core,
                dlv_core,
                closure,
                ..
            } => SettlementBody::Close {
                vault_id,
                parent_root: token(0x0D),
                setup_ref,
                owner_authority,
                reserve_a,
                reserve_b,
                trader_core,
                dlv_core,
                closure,
            },
            other => other,
        };
        let preimage = SettlementPreimage::new(
            bent,
            c.preimage.trader_core().clone(),
            c.preimage.dlv_cores().to_vec(),
        )
        .unwrap();
        let precommit = rebind(&c, &preimage);
        assert_eq!(
            validate(&precommit, &preimage, &c.evidence),
            Err(Refusal::Invalid(Invalid::SettlementCoreReferenceMismatch {
                field: "B°.parent_root/setup_ref"
            }))
        );
    }

    /// C: bytes supplied under an address prove nothing until they
    /// authenticate to it. Garbage under a requested key leaves the object
    /// UNSUPPLIED — it can never make a valid operation permanently Invalid
    /// (note 9).
    #[test]
    fn bytes_that_do_not_authenticate_to_their_address_are_unavailable_not_invalid() {
        let f = swap_fixture();
        let (market, _, _) = policies(0);
        let addr = policy_addr(crate::ccb::class::MARKET_POLICY, &market.encode());
        let mut evidence = Evidence {
            objects: f.evidence.objects.clone(),
            vault_leaves: f.evidence.vault_leaves.clone(),
            setups: f.evidence.setups.clone(),
            token_policies: f.evidence.token_policies.clone(),
            setup_lineages: f.evidence.setup_lineages.clone(),
        };
        // Garbage, under the address of a policy that really exists.
        evidence
            .objects
            .insert(addr, b"not a policy at all".to_vec());
        assert_eq!(
            validate(&f.precommit, &f.preimage, &evidence),
            Err(Refusal::Incomplete(Missing::NonVerifyingObject { addr }))
        );
        assert_eq!(
            route_validation(&f.precommit, &f.preimage, &evidence),
            Err(Missing::NonVerifyingObject { addr })
        );

        // Well-formed bytes of the RIGHT class, under the WRONG address, are
        // the same: they are not the object that was asked for.
        let (other_market, _, _) = policies(1);
        evidence.objects.insert(addr, other_market.encode());
        assert_eq!(
            route_validation(&f.precommit, &f.preimage, &evidence),
            Err(Missing::NonVerifyingObject { addr })
        );
        // And supplying the real object validates, so the refusal really was
        // about the evidence and not about the operation.
        evidence.objects.insert(addr, market.encode());
        assert_eq!(
            route_validation(&f.precommit, &f.preimage, &evidence),
            Ok(Validation::Valid)
        );
    }

    /// D: a `V°` marked for trader A may not advance trader B's relationship.
    /// The entry derives its own key from its own identity fields, so without
    /// this the core could write an A-valued leaf under B's key.
    #[test]
    fn a_vault_core_may_not_advance_another_traders_relationship() {
        let f = swap_fixture();
        let core = &f.preimage.dlv_cores()[0];
        let other_trader = token(0x3B);
        let mut entries: Vec<CoreEntry> = core
            .entries()
            .iter()
            .map(|e| match e {
                CoreEntry::Relationship {
                    vault_id,
                    base,
                    path,
                    ..
                } => CoreEntry::Relationship {
                    // The core's marker still says (G, dev()); the entry says
                    // another device, and so addresses another key.
                    genesis: G,
                    device_id: other_trader,
                    vault_id: *vault_id,
                    base: *base,
                    path: path.clone(),
                },
                other => other.clone(),
            })
            .collect();
        // The bent entry addresses another key, so the entries take that
        // key's place in canonical order: the core is well formed, and only
        // its relationship entry is wrong.
        entries.sort_by_key(CoreEntry::key);
        let bent_core = DlvCore::new(
            *core.vault_id(),
            *core.pre_root(),
            G,
            dev(),
            *core.relationship_base(),
            entries,
        )
        .unwrap();
        let settlement = match f.preimage.settlement().clone() {
            SettlementBody::Swap {
                token_in,
                amount_in,
                token_out,
                exact_out,
                hops,
                trader_core,
                closure,
                ..
            } => SettlementBody::Swap {
                token_in,
                amount_in,
                token_out,
                exact_out,
                hops,
                trader_core,
                dlv_cores: vec![derive::dlv_core_digest(&bent_core.encode().unwrap())],
                closure,
            },
            other => other,
        };
        let preimage = SettlementPreimage::new(
            settlement,
            f.preimage.trader_core().clone(),
            vec![bent_core],
        )
        .unwrap();
        let precommit = rebind(&f, &preimage);
        assert_eq!(
            validate(&precommit, &preimage, &f.evidence),
            Err(Refusal::Invalid(Invalid::RelationshipIdentityMismatch))
        );
    }

    /// D, the leaf side: even with a matching entry, the leaf being advanced
    /// must be this trader's own.
    #[test]
    fn a_relationship_leaf_of_another_trader_is_invalid() {
        let f = swap_fixture();
        let core = &f.preimage.dlv_cores()[0];
        let vault_id = *core.vault_id();
        let rel_key = derive::relationship_key(&G, &dev(), &vault_id);
        let mut evidence = Evidence {
            objects: f.evidence.objects.clone(),
            vault_leaves: f.evidence.vault_leaves.clone(),
            setups: f.evidence.setups.clone(),
            token_policies: f.evidence.token_policies.clone(),
            setup_lineages: f.evidence.setup_lineages.clone(),
        };
        let VaultLeafPre::Relationship(leaf) = evidence.vault_leaves[&(vault_id, rel_key)].clone()
        else {
            panic!("the relationship leaf")
        };
        evidence.vault_leaves.insert(
            (vault_id, rel_key),
            VaultLeafPre::Relationship(VaultRelationshipLeaf {
                trader_device_id: token(0x3C),
                ..leaf
            }),
        );
        assert_eq!(
            validate(&f.precommit, &f.preimage, &evidence),
            Err(Refusal::Invalid(Invalid::RelationshipIdentityMismatch))
        );
    }

    // ── SetupValid (SoFi §16, §20.1, Amendment S9) ─────────────────────────

    /// A one-hop swap whose leg carries `body`, signed under the trader's key.
    fn with_setup(body: crate::sofi::wire::SofiSetupBody) -> Fixture {
        swap_fixture_with_setups(
            1,
            &|j| {
                assert_eq!(j, 0, "a one-hop swap has one leg");
                body.clone()
            },
            PreEClosureIndex::new(Vec::new()).unwrap(),
        )
    }

    fn setup_at(
        genesis: D32,
        device: D32,
        vault: D32,
        claim_ref: D32,
    ) -> crate::sofi::wire::SofiSetupBody {
        crate::sofi::wire::SofiSetupBody::new(
            genesis,
            device,
            SETUP_POS,
            vault,
            claim_ref,
            token(0xB0),
            SIG_ALG,
            &trader_keys().0,
        )
        .unwrap()
    }

    #[test]
    fn a_setup_not_held_or_not_its_reference_is_missing() {
        let f = swap_fixture();
        let rho = f.precommit.legs()[0].setup_ref;
        let mut evidence = f.evidence.clone();
        evidence.setups.remove(&rho);
        assert_eq!(
            validate(&f.precommit, &f.preimage, &evidence),
            Err(Refusal::Incomplete(Missing::Setup { setup_ref: rho }))
        );
        evidence.setups.insert(rho, b"not a setup".to_vec());
        assert_eq!(
            validate(&f.precommit, &f.preimage, &evidence),
            Err(Refusal::Incomplete(Missing::NonVerifyingObject {
                addr: rho
            }))
        );
        // Another setup's envelope under this reference.
        evidence
            .setups
            .insert(rho, setup_envelope_for(vault_id_of(1)));
        assert_eq!(
            validate(&f.precommit, &f.preimage, &evidence),
            Err(Refusal::Incomplete(Missing::NonVerifyingObject {
                addr: rho
            }))
        );
    }

    #[test]
    fn a_setup_of_another_trader_or_vault_is_invalid() {
        let f = with_setup(setup_at(
            token(0x33),
            dev(),
            vault_id_of(0),
            SETUP_CLAIM_REF,
        ));
        assert_eq!(
            validate(&f.precommit, &f.preimage, &f.evidence),
            Err(Refusal::Invalid(Invalid::SetupNotThisTrader))
        );
        let f = with_setup(setup_at(G, dev(), vault_id_of(1), SETUP_CLAIM_REF));
        assert_eq!(
            validate(&f.precommit, &f.preimage, &f.evidence),
            Err(Refusal::Invalid(Invalid::SetupNotThisVault))
        );
    }

    /// A setup is the trader's when its body commits the key `P` commits.
    /// Two different things can go wrong, and they get different answers:
    ///
    /// - The trader's setup body under a signature its committed key did not
    ///   make is not a setup at all — signing is deterministic, so one body
    ///   has exactly one valid envelope, and anyone can publish a copy with a
    ///   junk signature under the same `ρ`. It is not established, never
    ///   Invalid: a copy cannot condemn the trader's route.
    /// - A setup that verifies under its own key, and that key is not the one
    ///   `P` commits, is this `P`'s setup signed by someone else: Invalid.
    #[test]
    fn a_setup_is_the_traders_only_under_the_key_p_commits() {
        let f = swap_fixture();
        let rho = f.precommit.legs()[0].setup_ref;
        let (other_pk, other_sk) = crate::crypto::sphincs::generate_sphincs_keypair().unwrap();
        assert_ne!(other_pk, trader_keys().0);
        let body = setup_body_for(vault_id_of(0));
        let copy = crate::sofi::publication::Publication::Setup {
            body: &body,
            signature: &crate::crypto::sphincs::sphincs_sign(
                &other_sk,
                &derive::setup_signing_digest(&body),
            )
            .unwrap(),
        }
        .object_bytes()
        .unwrap();
        let mut evidence = f.evidence.clone();
        evidence.setups.insert(rho, copy);
        assert_eq!(
            validate(&f.precommit, &f.preimage, &evidence),
            Err(Refusal::Incomplete(Missing::NonVerifyingObject {
                addr: rho
            }))
        );

        let theirs = crate::sofi::wire::SofiSetupBody::new(
            G,
            dev(),
            SETUP_POS,
            vault_id_of(0),
            SETUP_CLAIM_REF,
            token(0xB0),
            SIG_ALG,
            &other_pk,
        )
        .unwrap();
        let f = with_setup(theirs.clone());
        let rho = f.precommit.legs()[0].setup_ref;
        let signed_by_them = crate::sofi::publication::Publication::Setup {
            body: &theirs,
            signature: &crate::crypto::sphincs::sphincs_sign(
                &other_sk,
                &derive::setup_signing_digest(&theirs),
            )
            .unwrap(),
        }
        .object_bytes()
        .unwrap();
        let mut evidence = f.evidence.clone();
        evidence.setups.insert(rho, signed_by_them);
        assert_eq!(
            validate(&f.precommit, &f.preimage, &evidence),
            Err(Refusal::Invalid(Invalid::SetupSignature(
                crate::sofi::signature::SignatureError::NotTheExpectedSigner { what: "SofiSetup" }
            )))
        );
    }

    /// Amendment S9: the setup names the claim the trader's lineage accepted
    /// at its position, and no other.
    #[test]
    fn a_setup_naming_another_claim_than_the_accepted_one_is_invalid() {
        let f = with_setup(setup_at(G, dev(), vault_id_of(0), token(0xA1)));
        assert_eq!(
            validate(&f.precommit, &f.preimage, &f.evidence),
            Err(Refusal::Invalid(
                Invalid::SetupClaimRefIsNotTheAcceptedClaim
            ))
        );
        assert_eq!(
            route_validation(&f.precommit, &f.preimage, &f.evidence),
            Ok(Validation::Invalid)
        );
    }

    /// Without the claim the verifier accepted at the setup's position, the
    /// setup is not decided yet; an accepted claim of another trader supplies
    /// nothing.
    #[test]
    fn a_setup_whose_accepted_claim_is_not_in_hand_is_missing() {
        let f = swap_fixture();
        let missing = Err(Refusal::Incomplete(Missing::AcceptedClaim {
            economic_position: SETUP_POS,
        }));
        let mut evidence = f.evidence.clone();
        evidence.setup_lineages.clear();
        assert_eq!(validate(&f.precommit, &f.preimage, &evidence), missing);
        let foreign = crate::economic::lineage::AcceptedClaim::rehydrate_from_admitted_store(
            token(0x33),
            dev(),
            crate::economic::lineage::AdmittedEconomicPosition::SingleRoot {
                economic_position: SETUP_POS,
                economic_root: token(0x9A),
                claim_ref: SETUP_CLAIM_REF,
                claim_entry: crate::economic::lineage::activation_parent(),
            },
        )
        .unwrap();
        evidence
            .setup_lineages
            .insert(SETUP_POS, SetupLineage::Accepted(foreign));
        assert_eq!(validate(&f.precommit, &f.preimage, &evidence), missing);
    }

    /// SoFi Amendment S13: lineage validation that establishes the trader's
    /// lineage Invalid — evidence that verified as wrong, or a divergent
    /// register cell — makes the setup Invalid, and so the route. No accepted
    /// claim is synthesized: the verdict itself is the negative fact.
    #[test]
    fn a_setup_on_a_lineage_known_invalid_is_invalid() {
        use crate::economic::provenance::PeerLineageFailure as F;
        let f = swap_fixture();
        for (verdict, reason) in [
            (
                F::Invalid("a step's witness does not fold".to_string()),
                "a step's witness does not fold",
            ),
            (
                F::Quarantined("two claims hold the register cell".to_string()),
                "two claims hold the register cell",
            ),
        ] {
            let mut evidence = f.evidence.clone();
            evidence.setup_lineages.clear();
            let lineage = setup_lineage(G, dev(), SETUP_POS, Err(verdict));
            evidence.setup_lineages.insert(SETUP_POS, lineage);
            // The refusal carries lineage validation's own reason.
            assert_eq!(
                validate(&f.precommit, &f.preimage, &evidence),
                Err(Refusal::Invalid(Invalid::SetupLineageIsInvalid {
                    reason: reason.to_string(),
                }))
            );
            assert_eq!(
                route_validation(&f.precommit, &f.preimage, &evidence),
                Ok(Validation::Invalid)
            );
        }
    }

    /// A lineage whose verdict is not established yet — evidence not in hand,
    /// or a SoFi position the walk cannot pass yet — establishes nothing, and
    /// the setup waits, with lineage validation's reason: not known is never
    /// read as known invalid.
    #[test]
    fn a_lineage_not_established_leaves_the_setup_waiting() {
        use crate::economic::provenance::PeerLineageFailure as F;
        let f = swap_fixture();
        for pending in [
            F::Incomplete("the register cell is not decided yet".to_string()),
            F::Unresolved("a conditional position has not resolved".to_string()),
        ] {
            let reason = pending.to_string();
            let lineage = setup_lineage(G, dev(), SETUP_POS, Err(pending));
            assert_eq!(
                lineage,
                SetupLineage::NotEstablished {
                    reason: reason.clone()
                }
            );
            let mut evidence = f.evidence.clone();
            evidence.setup_lineages.insert(SETUP_POS, lineage);
            assert_eq!(
                validate(&f.precommit, &f.preimage, &evidence),
                Err(Refusal::Incomplete(Missing::LineageNotEstablished {
                    economic_position: SETUP_POS,
                    reason,
                }))
            );
        }
        let mut evidence = f.evidence.clone();
        evidence.setup_lineages.clear();
        assert_eq!(
            validate(&f.precommit, &f.preimage, &evidence),
            Err(Refusal::Incomplete(Missing::AcceptedClaim {
                economic_position: SETUP_POS,
            }))
        );
    }

    /// A verdict about another trader, or about another position, says
    /// nothing about this setup: it neither poisons it nor stands in for its
    /// accepted claim.
    #[test]
    fn an_invalid_verdict_about_another_lineage_or_position_supplies_nothing() {
        use crate::economic::provenance::PeerLineageFailure as F;
        let f = swap_fixture();
        let missing = Err(Refusal::Incomplete(Missing::AcceptedClaim {
            economic_position: SETUP_POS,
        }));
        for (genesis, position) in [(token(0x33), SETUP_POS), (G, SETUP_POS + 1)] {
            let mut evidence = f.evidence.clone();
            let lineage = setup_lineage(
                genesis,
                dev(),
                position,
                Err(F::Invalid("another lineage".to_string())),
            );
            evidence.setup_lineages.insert(SETUP_POS, lineage);
            assert_eq!(validate(&f.precommit, &f.preimage, &evidence), missing);
        }
    }

    // ── The transferable check on every leg (SoFi §49, MR-SOFI-0311) ────────

    #[test]
    fn a_market_tokens_policy_not_in_hand_is_missing() {
        let f = swap_fixture();
        let (token_a, _) = pair(0);
        let mut evidence = f.evidence.clone();
        evidence.token_policies.remove(&token_a);
        assert_eq!(
            validate(&f.precommit, &f.preimage, &evidence),
            Err(Refusal::Incomplete(Missing::TokenPolicy {
                commit: token_a
            }))
        );
        // Another token's policy under this commit is not this token's.
        let (other, other_bytes) = tokens()[2].clone();
        assert_ne!(other, token_a);
        evidence.token_policies.insert(token_a, other_bytes);
        assert_eq!(
            validate(&f.precommit, &f.preimage, &evidence),
            Err(Refusal::Incomplete(Missing::NonVerifyingObject {
                addr: token_a
            }))
        );
    }

    /// Both tokens of a vault must permit transfer, whichever side the
    /// trader spends.
    #[test]
    fn a_token_whose_policy_forbids_transfer_cannot_be_a_market_leg() {
        let locked = committed(token_policy_bytes_with(9, 0));
        let mut route = vec![tokens()[0].clone(), locked.clone()];
        route.sort();
        let f = swap_fixture_over(
            &route,
            &|j| setup_body_for(vault_id_of(j)),
            PreEClosureIndex::new(Vec::new()).unwrap(),
        );
        assert_eq!(
            validate(&f.precommit, &f.preimage, &f.evidence),
            Err(Refusal::Invalid(Invalid::TokenNotTransferable {
                token: locked.0
            }))
        );
    }

    /// Authenticated policy bytes that do not parse make the token no market
    /// leg: the commit is the token's identity, and its policy is not a
    /// policy.
    #[test]
    fn a_token_whose_committed_policy_does_not_parse_cannot_be_a_market_leg() {
        let broken = committed(prost::Message::encode_to_vec(
            &crate::types::proto::TokenPolicyV3 {
                policy_bytes: b"not a policy blob".to_vec(),
            },
        ));
        let mut route = vec![tokens()[0].clone(), broken.clone()];
        route.sort();
        let f = swap_fixture_over(
            &route,
            &|j| setup_body_for(vault_id_of(j)),
            PreEClosureIndex::new(Vec::new()).unwrap(),
        );
        assert_eq!(
            validate(&f.precommit, &f.preimage, &f.evidence),
            Err(Refusal::Invalid(Invalid::TokenPolicyDoesNotParse {
                token: broken.0
            }))
        );
    }

    /// The token between two hops moves inside the vaults and never touches
    /// the trader's balances, and it is checked all the same.
    #[test]
    fn an_intermediate_token_must_permit_transfer_too() {
        // A non-transferable token whose commit sorts strictly between two
        // fixture tokens, so an ascending two-hop route passes through it.
        let (lower, locked, upper) = (9u8..=u8::MAX)
            .find_map(|i| {
                let locked = committed(token_policy_bytes_with(i, 0));
                let lower = tokens().iter().rev().find(|t| t.0 < locked.0)?.clone();
                let upper = tokens().iter().find(|t| t.0 > locked.0)?.clone();
                Some((lower, locked, upper))
            })
            .expect("a locked token between two fixture tokens");
        let f = swap_fixture_over(
            &[lower, locked.clone(), upper],
            &|j| setup_body_for(vault_id_of(j)),
            PreEClosureIndex::new(Vec::new()).unwrap(),
        );
        assert_eq!(
            validate(&f.precommit, &f.preimage, &f.evidence),
            Err(Refusal::Invalid(Invalid::TokenNotTransferable {
                token: locked.0
            }))
        );
    }

    /// ERA and dBTC are pre-rooted: no policy bytes are consulted for them.
    #[test]
    fn a_builtin_token_needs_no_policy_bytes() {
        let era = crate::core::token::token_state_manager::era_policy_commit();
        let mut route = vec![(era, Vec::new()), tokens()[0].clone()];
        route.sort();
        let f = swap_fixture_over(
            &route,
            &|j| setup_body_for(vault_id_of(j)),
            PreEClosureIndex::new(Vec::new()).unwrap(),
        );
        assert!(!f.evidence.token_policies.contains_key(&era));
        assert_eq!(validate(&f.precommit, &f.preimage, &f.evidence), Ok(()));
    }

    // ── SoFi Amendment S12: the trader's balances before the trade ──────────

    /// The balance the fixture's trader spends, as its exercise carries it.
    fn carried_pre_balance(f: &Fixture) -> TraderPreBalance {
        let named = named_pre_balances(&f.preimage);
        assert_eq!(named.len(), 1, "the swap fixture spends one balance");
        TraderPreBalance::decode(&f.evidence.objects[&named[0]]).unwrap()
    }

    /// `f`'s operation with `𝒞_E^pre` naming the parent `P` names and each
    /// of `objects` as a `TraderPreBalance`, re-pointed so `E` and
    /// `P.R_realize` follow the new closure: the only thing under test is
    /// Amendment S12. The evidence holds exactly `objects` under their
    /// addresses, beside everything else the fixture holds.
    fn with_pre_balance_bytes(
        f: &Fixture,
        objects: &[Vec<u8>],
    ) -> (TraderPrecommitBody, SettlementPreimage, Evidence) {
        let mut closure = with_parent(PreEClosureIndex::new(Vec::new()).unwrap(), &f.parent_claim);
        let mut evidence = f.evidence.clone();
        for addr in named_pre_balances(&f.preimage) {
            evidence.objects.remove(&addr);
        }
        for bytes in objects {
            let addr =
                derive::closure_content_address(crate::ccb::class::SOFI_TRADER_PRE_BALANCE, bytes)
                    .unwrap();
            closure = closure
                .with(ValidationRef::ContentAddr {
                    object_class: crate::ccb::class::SOFI_TRADER_PRE_BALANCE,
                    addr,
                })
                .unwrap();
            evidence.objects.insert(addr, bytes.clone());
        }
        let settlement = match f.preimage.settlement().clone() {
            SettlementBody::Swap {
                token_in,
                amount_in,
                token_out,
                exact_out,
                hops,
                trader_core,
                dlv_cores,
                ..
            } => SettlementBody::Swap {
                token_in,
                amount_in,
                token_out,
                exact_out,
                hops,
                trader_core,
                dlv_cores,
                closure,
            },
            SettlementBody::Close { .. } | SettlementBody::Release { .. } => {
                panic!("a swap fixture")
            }
        };
        let preimage = SettlementPreimage::new(
            settlement,
            f.preimage.trader_core().clone(),
            f.preimage.dlv_cores().to_vec(),
        )
        .unwrap();
        let e = derive::recompute_e(&preimage).unwrap();
        let precommit = TraderPrecommitBody::new(
            *f.precommit.genesis(),
            *f.precommit.device_id(),
            f.precommit.position(),
            *f.precommit.parent_claim_ref(),
            e,
            f.precommit.legs().to_vec(),
            realize_root(preimage.trader_core(), &e).unwrap(),
            *f.precommit.void_root(),
            *f.precommit.storage_set_id(),
            f.precommit.signature_alg(),
            f.precommit.claimant_public_key(),
        )
        .unwrap();
        (precommit, preimage, evidence)
    }

    fn with_pre_balances(
        f: &Fixture,
        balances: &[TraderPreBalance],
    ) -> (TraderPrecommitBody, SettlementPreimage, Evidence) {
        let objects: Vec<Vec<u8>> = balances.iter().map(TraderPreBalance::encode).collect();
        with_pre_balance_bytes(f, &objects)
    }

    /// The helper itself changes nothing a verifier judges: the honest
    /// balance, re-carried, is still Valid. Every refusal below is the
    /// amendment's, not the rebuild's.
    #[test]
    fn a_rebuilt_closure_carrying_the_honest_balance_is_valid() {
        let f = swap_fixture();
        let (precommit, preimage, evidence) = with_pre_balances(&f, &[carried_pre_balance(&f)]);
        assert_eq!(validate(&precommit, &preimage, &evidence), Ok(()));
    }

    /// A balance `T°` states as present before the trade must have its number
    /// in the closure. A trade without it is Invalid, decided from its own
    /// bytes: nothing is fetched to know it, and it is never left undecided,
    /// which would let a trader freeze every vault it trades through.
    #[test]
    fn a_balance_the_closure_does_not_carry_is_invalid() {
        let f = swap_fixture();
        let (precommit, preimage, evidence) = with_pre_balances(&f, &[]);
        assert_eq!(
            validate(&precommit, &preimage, &evidence),
            Err(Refusal::Invalid(Invalid::TraderPreBalanceSetNotExact))
        );
        assert_eq!(
            route_invalid_in_hand(&precommit, &preimage),
            Some(Invalid::TraderPreBalanceSetNotExact)
        );
    }

    /// A trader that states a larger balance than the leaf its core commits
    /// is refused: the number counts only because it hashes to that leaf.
    #[test]
    fn a_balance_that_is_not_the_leaf_the_core_states_is_invalid() {
        let f = swap_fixture();
        let honest = carried_pre_balance(&f);
        let inflated = TraderPreBalance::new(
            *honest.trader_genesis(),
            *honest.trader_device_id(),
            *honest.policy_commit(),
            honest.amount() + 1_000_000,
        )
        .unwrap();
        let (precommit, preimage, evidence) = with_pre_balances(&f, &[inflated]);
        assert_eq!(
            validate(&precommit, &preimage, &evidence),
            Err(Refusal::Invalid(Invalid::LeafPreValueMismatch))
        );
    }

    /// A balance naming another trader is not this trader's number.
    #[test]
    fn a_balance_of_another_trader_is_invalid() {
        let f = swap_fixture();
        let honest = carried_pre_balance(&f);
        let theirs = TraderPreBalance::new(
            token(0x55),
            *honest.trader_device_id(),
            *honest.policy_commit(),
            honest.amount(),
        )
        .unwrap();
        let (precommit, preimage, evidence) = with_pre_balances(&f, &[theirs]);
        assert_eq!(
            validate(&precommit, &preimage, &evidence),
            Err(Refusal::Invalid(Invalid::TraderPreBalanceNotThisTrader))
        );
    }

    /// A number keyed to no balance the core states as present — the token
    /// the trader receives, which it did not hold, or a token the trade never
    /// touches — matches nothing, and the balance the core does state is then
    /// left without its number.
    #[test]
    fn a_balance_keyed_to_no_stated_balance_is_invalid() {
        let f = swap_fixture();
        let honest = carried_pre_balance(&f);
        let SettlementBody::Swap { token_out, .. } = f.preimage.settlement() else {
            panic!("a swap fixture")
        };
        for token in [*token_out, token(0x57)] {
            let stray = TraderPreBalance::new(
                *honest.trader_genesis(),
                *honest.trader_device_id(),
                token,
                7,
            )
            .unwrap();
            let (precommit, preimage, evidence) = with_pre_balances(&f, &[stray]);
            assert_eq!(
                validate(&precommit, &preimage, &evidence),
                Err(Refusal::Invalid(Invalid::TraderPreBalanceSetNotExact))
            );
        }
    }

    /// Two numbers for one balance, or one beside a balance the core does not
    /// state, are refused: the closure carries exactly one per stated balance.
    #[test]
    fn extra_balances_in_the_closure_are_invalid() {
        let f = swap_fixture();
        let honest = carried_pre_balance(&f);
        let second = TraderPreBalance::new(
            *honest.trader_genesis(),
            *honest.trader_device_id(),
            *honest.policy_commit(),
            honest.amount() + 1,
        )
        .unwrap();
        let (precommit, preimage, evidence) = with_pre_balances(&f, &[honest, second]);
        assert_eq!(
            validate(&precommit, &preimage, &evidence),
            Err(Refusal::Invalid(Invalid::TraderPreBalanceSetNotExact))
        );
        assert_eq!(
            route_invalid_in_hand(&precommit, &preimage),
            Some(Invalid::TraderPreBalanceSetNotExact)
        );
    }

    /// Bytes at an address the closure names that are not a
    /// `TraderPreBalance` are an object `E` committed with no reading.
    #[test]
    fn bytes_at_a_named_address_that_are_not_a_balance_are_invalid() {
        let f = swap_fixture();
        let not_a_balance = f.parent_claim.clone();
        let (precommit, preimage, evidence) = with_pre_balance_bytes(&f, &[not_a_balance]);
        assert!(matches!(
            validate(&precommit, &preimage, &evidence),
            Err(Refusal::Invalid(Invalid::TraderPreBalanceDoesNotDecode(..)))
        ));
    }

    /// A number the closure names but the verifier does not hold yet leaves
    /// the predicate unevaluated: the verifier waits and fetches, and the
    /// absence is never read as a verdict.
    #[test]
    fn a_named_balance_not_in_hand_waits() {
        let f = swap_fixture();
        let mut evidence = f.evidence.clone();
        let named = named_pre_balances(&f.preimage);
        for addr in &named {
            evidence.objects.remove(addr);
        }
        assert_eq!(
            validate(&f.precommit, &f.preimage, &evidence),
            Err(Refusal::Incomplete(Missing::TraderPreBalance {
                addr: named[0]
            }))
        );
    }

    /// Bytes supplied under the named address that do not re-derive it prove
    /// nothing either way (note 9) — even when they are a well-formed
    /// balance of this trader.
    #[test]
    fn bytes_that_do_not_re_derive_the_named_address_prove_nothing() {
        let f = swap_fixture();
        let honest = carried_pre_balance(&f);
        let addr = named_pre_balances(&f.preimage)[0];
        let other = TraderPreBalance::new(
            *honest.trader_genesis(),
            *honest.trader_device_id(),
            *honest.policy_commit(),
            honest.amount() + 1,
        )
        .unwrap();
        let mut evidence = f.evidence.clone();
        evidence.objects.insert(addr, other.encode());
        assert_eq!(
            validate(&f.precommit, &f.preimage, &evidence),
            Err(Refusal::Incomplete(Missing::NonVerifyingObject { addr }))
        );
    }

    /// The attack the amendment closes, judged by a verifier that holds
    /// nothing of the trader's: a trader that pays into the vault without
    /// debiting its own balance — its core states the spent balance's post
    /// as the pre — is refused from the exercise's own bytes.
    #[test]
    fn a_trade_that_does_not_debit_the_trader_is_invalid_from_the_exercise_alone() {
        let f = swap_fixture();
        let honest = carried_pre_balance(&f);
        let spent_key = balance_key(&G, &dev(), honest.policy_commit());
        let entries: Vec<CoreEntry> = f
            .preimage
            .trader_core()
            .entries()
            .iter()
            .map(|entry| match entry {
                CoreEntry::Mutation { key, pre, path, .. } if *key == spent_key => {
                    CoreEntry::Mutation {
                        key: *key,
                        pre: *pre,
                        post: *pre,
                        path: path.clone(),
                    }
                }
                other => other.clone(),
            })
            .collect();
        let (precommit, preimage) = with_trader_core(&f, entries);
        assert_eq!(
            validate(&precommit, &preimage, &f.evidence),
            Err(Refusal::Invalid(Invalid::LeafPostValueMismatch))
        );
    }

    // ── escrow vaults (SoFi Amendment S21) ────────────────────────────────

    use crate::sofi::wire::{EscrowBranch, EscrowOutcome, EscrowSigner};

    /// What an escrow fixture settles.
    pub(crate) enum EscrowOp {
        Release {
            outcome: &'static [u8],
            amount: u64,
            verdict_cell: Option<D32>,
        },
        Close,
    }

    /// The amount the fixture's escrow vault holds.
    const STAKE: u64 = 2_500;
    /// The escrow vault's owner when it is not the trader.
    pub(crate) const OTHER_OWNER: D32 = [0x0B; 32];

    /// The referee, the one signer of every fixture outcome. Static validity
    /// verifies no signature, so its key signs nothing here.
    fn referee() -> EscrowSigner {
        EscrowSigner::new(SIG_ALG, &[0x5A; 64]).unwrap()
    }

    /// The fixture's terms: "a-wins" pays the trader, "b-wins" another
    /// identity, "void" the vault's owner; the referee decides each.
    fn escrow_terms(owner_device: D32) -> EscrowTerms {
        let branch = |outcome: &[u8], to: (D32, D32)| {
            EscrowBranch::new(
                EscrowOutcome::new(outcome, vec![referee()]).unwrap(),
                to.0,
                to.1,
            )
        };
        EscrowTerms::new(
            tokens()[0].0,
            escrow::external_commitment(b"fixture match"),
            vec![
                branch(b"a-wins", (G, dev())),
                branch(b"b-wins", (token(0xB1), token(0xB2))),
                branch(b"void", (G, owner_device)),
            ],
        )
        .unwrap()
    }

    /// The fixture's computed terms (SoFi Amendment S22): "a-wins" pays the
    /// trader, "b-wins" another identity, "void" the vault's owner; a program
    /// and two session keys decide. Static validity runs no program and
    /// verifies no signature, so neither key signs anything here.
    fn computed_terms(owner_device: D32) -> ComputedEscrowTerms {
        use crate::sofi::wire::{ComputedBranch, ComputedTable};
        ComputedEscrowTerms::new(
            tokens()[0].0,
            escrow::external_commitment(b"fixture match"),
            ComputedTable::new(
                token(0x9A),
                token(0x5E),
                EscrowSigner::new(SIG_ALG, &[0x3A; 64]).unwrap(),
                EscrowSigner::new(SIG_ALG, &[0x3B; 64]).unwrap(),
                crate::sofi::computed::start_commitment(&[0x3C; 32]),
                crate::sofi::computed::start_commitment(&[0x3D; 32]),
            )
            .unwrap(),
            vec![
                ComputedBranch::new(b"a-wins", G, dev()),
                ComputedBranch::new(b"b-wins", token(0xB1), token(0xB2)),
                ComputedBranch::new(b"void", G, owner_device),
            ],
        )
        .unwrap()
    }

    /// The cell a kind of terms binds its vault to: `K_verdict` or `K_match`.
    fn bound_cell(terms: &EscrowKind) -> D32 {
        match terms {
            EscrowKind::Signed(terms) => escrow::verdict_cell_of(terms),
            EscrowKind::Computed(terms) => crate::sofi::computed::match_cell_of(terms),
        }
    }

    /// An escrow vault's state at its parent: all three slots name the terms
    /// at `addr`, the stake in `reserve_a`, nothing in `reserve_b`.
    fn escrow_state_at(owner_device: D32, addr: D32) -> VaultStateLeaf {
        VaultStateLeaf {
            owner_genesis: G,
            owner_device_id: owner_device,
            create_position: P_CREATE,
            market_policy: addr,
            fee_policy: addr,
            release_policy: addr,
            storage_set_id: token(0x77),
            generation: 0,
            reserve_a: STAKE,
            reserve_b: 0,
            status: VAULT_STATUS_ACTIVE,
        }
    }

    /// One operation against an escrow vault of `owner_device`, by the
    /// fixture trader, built the way a trader builds one: the vault retires,
    /// the trader takes the stake and is debited nothing.
    pub(crate) fn escrow_fixture(owner_device: D32, op: EscrowOp) -> Fixture {
        escrow_fixture_of(
            owner_device,
            EscrowKind::Signed(escrow_terms(owner_device)),
            op,
        )
    }

    /// The same operation against an escrow vault of either kind.
    fn escrow_fixture_of(owner_device: D32, terms: EscrowKind, op: EscrowOp) -> Fixture {
        let held = *terms.token();
        let terms_bytes = match &terms {
            EscrowKind::Signed(terms) => terms.encode(),
            EscrowKind::Computed(terms) => terms.encode(),
        };
        let terms_addr = escrow::terms_address_of(&terms_bytes);
        let vault_id = derive::vault_id(&G, &owner_device, P_CREATE);
        let rel_key = derive::relationship_key(&G, &dev(), &vault_id);
        let base =
            derive::relationship_leaf_genesis(&derive::setup_id(&G, &dev(), P_POS, &vault_id));
        let state = escrow_state_at(owner_device, terms_addr);
        let state_key = derive::vault_state_key(&vault_id);
        let relationship = VaultRelationshipLeaf {
            trader_genesis: G,
            trader_device_id: dev(),
            leaf: base,
        };
        let mut vault_tree = EconomicSmt::new();
        vault_tree.insert(state_key, derive::vault_state_leaf_value(&state).unwrap());
        vault_tree.insert(
            rel_key,
            derive::vault_relationship_leaf_value(&relationship),
        );
        let retired = retire_vault_post(&state).unwrap();
        let mut vault_entries = vec![
            CoreEntry::Mutation {
                key: state_key,
                pre: derive::vault_state_leaf_value(&state).unwrap(),
                post: derive::vault_state_leaf_value(&retired).unwrap(),
                path: path_of(&vault_tree, &state_key),
            },
            CoreEntry::Relationship {
                genesis: G,
                device_id: dev(),
                vault_id,
                base,
                path: path_of(&vault_tree, &rel_key),
            },
        ];
        vault_entries.sort_by_key(|e| e.key());
        let dlv_core =
            DlvCore::new(vault_id, vault_tree.root(), G, dev(), base, vault_entries).unwrap();

        let held_key = balance_key(&G, &dev(), &held);
        let mut trader_tree = EconomicSmt::new();
        trader_tree.insert(
            rel_key,
            derive::trader_relationship_leaf_value(&TraderRelationshipLeaf {
                vault_id,
                leaf: base,
            }),
        );
        let mut trader_entries = vec![
            CoreEntry::Mutation {
                key: held_key,
                pre: crate::economic::tree::ABSENT_LEAF,
                post: balance_leaf_value(held, STAKE),
                path: path_of(&trader_tree, &held_key),
            },
            CoreEntry::Relationship {
                genesis: G,
                device_id: dev(),
                vault_id,
                base,
                path: path_of(&trader_tree, &rel_key),
            },
        ];
        trader_entries.sort_by_key(|e| e.key());
        let trader_core =
            TraderCore::new(G, dev(), P_POS + 1, trader_tree.root(), trader_entries).unwrap();
        let parent_claim = parent_claim_envelope(trader_tree.root());
        let trader_core_ref = derive::trader_core_digest(&trader_core.encode().unwrap());
        let dlv_core_ref = derive::dlv_core_digest(&dlv_core.encode().unwrap());
        let closure = with_parent(PreEClosureIndex::new(Vec::new()).unwrap(), &parent_claim);
        let settlement = match op {
            EscrowOp::Release {
                outcome,
                amount,
                verdict_cell,
            } => SettlementBody::Release {
                vault_id,
                parent_root: vault_tree.root(),
                setup_ref: setup_ref_for(vault_id),
                verdict_cell: match verdict_cell {
                    Some(cell) => cell,
                    None => bound_cell(&terms),
                },
                outcome: outcome.to_vec(),
                amount,
                trader_core: trader_core_ref,
                dlv_core: dlv_core_ref,
                closure,
            },
            EscrowOp::Close => SettlementBody::Close {
                vault_id,
                parent_root: vault_tree.root(),
                setup_ref: setup_ref_for(vault_id),
                owner_authority: OwnerAuthority::Origin,
                reserve_a: STAKE,
                reserve_b: 0,
                trader_core: trader_core_ref,
                dlv_core: dlv_core_ref,
                closure,
            },
        };
        let preimage =
            SettlementPreimage::new(settlement, trader_core.clone(), vec![dlv_core]).unwrap();
        let e = derive::recompute_e(&preimage).unwrap();
        let evidence = Evidence {
            objects: BTreeMap::from([(terms_addr, terms_bytes)]),
            vault_leaves: BTreeMap::from([
                ((vault_id, state_key), VaultLeafPre::State(state)),
                (
                    (vault_id, rel_key),
                    VaultLeafPre::Relationship(relationship),
                ),
            ]),
            setups: BTreeMap::from([(setup_ref_for(vault_id), setup_envelope_for(vault_id))]),
            token_policies: tokens()[..1].iter().cloned().collect(),
            setup_lineages: BTreeMap::from([(
                SETUP_POS,
                SetupLineage::Accepted(accepted_setup_claim()),
            )]),
        };
        let realize_root = {
            let entries = trader_fold_entries(&trader_core, &e).unwrap();
            batch_fold(&entries).unwrap().post_root
        };
        let precommit = TraderPrecommitBody::new(
            G,
            dev(),
            P_POS,
            crate::sofi::wire::ParentClaimRef::SingleRoot {
                claim_ref: derive::claim_ref(&parent_claim),
            },
            e,
            vec![PrecommitLeg {
                vault_id,
                parent_root: vault_tree.root(),
                setup_ref: setup_ref_for(vault_id),
            }],
            realize_root,
            trader_tree.root(),
            token(0x77),
            SIG_ALG,
            &trader_keys().0,
        )
        .unwrap();
        Fixture {
            precommit,
            preimage,
            evidence,
            parent_claim,
        }
    }

    pub(crate) fn release(outcome: &'static [u8]) -> EscrowOp {
        EscrowOp::Release {
            outcome,
            amount: STAKE,
            verdict_cell: None,
        }
    }

    fn refusal_of(f: &Fixture) -> Result<(), Refusal> {
        validate(&f.precommit, &f.preimage, &f.evidence)
    }

    #[test]
    fn a_release_to_its_branchs_recipient_is_valid_and_retires_the_vault() {
        let f = escrow_fixture(OTHER_OWNER, release(b"a-wins"));
        assert_eq!(refusal_of(&f), Ok(()));
        // The recipient takes the whole stake in the vault's one token, and
        // the vault retires at the next generation with nothing left.
        assert_eq!(
            trader_credits(&f.preimage, &f.evidence),
            Ok(vec![tokens()[0].0])
        );
        let posts =
            vault_post_states(&f.precommit, &f.fulfillment(), &f.preimage, &f.evidence).unwrap();
        assert_eq!(posts.len(), 1);
        assert_eq!(posts[0].state().status, VAULT_STATUS_RETIRED);
        assert_eq!(
            (posts[0].state().reserve_a, posts[0].state().reserve_b),
            (0, 0)
        );
        assert_eq!(posts[0].generation(), 1);
    }

    #[test]
    fn a_release_of_a_branch_that_pays_someone_else_is_invalid() {
        let f = escrow_fixture(OTHER_OWNER, release(b"b-wins"));
        assert_eq!(
            refusal_of(&f),
            Err(Refusal::Invalid(Invalid::NotTheBranchRecipient))
        );
    }

    #[test]
    fn a_release_of_an_outcome_no_branch_has_is_invalid() {
        let f = escrow_fixture(OTHER_OWNER, release(b"draw"));
        assert_eq!(
            refusal_of(&f),
            Err(Refusal::Invalid(Invalid::OutcomeHasNoBranch))
        );
    }

    #[test]
    fn a_release_naming_another_verdict_cell_is_invalid() {
        let f = escrow_fixture(
            OTHER_OWNER,
            EscrowOp::Release {
                outcome: b"a-wins",
                amount: STAKE,
                verdict_cell: Some(token(0xCE)),
            },
        );
        assert_eq!(
            refusal_of(&f),
            Err(Refusal::Invalid(Invalid::VerdictCellIsNotTheTerms))
        );
    }

    #[test]
    fn a_release_of_less_than_the_whole_stake_is_invalid() {
        let f = escrow_fixture(
            OTHER_OWNER,
            EscrowOp::Release {
                outcome: b"a-wins",
                amount: STAKE - 1,
                verdict_cell: None,
            },
        );
        assert_eq!(
            refusal_of(&f),
            Err(Refusal::Invalid(Invalid::ReleaseIsNotTheWholeAmount))
        );
    }

    /// An escrow vault has no owner close: its owner gets the stake back only
    /// through a branch that pays it.
    #[test]
    fn the_owner_of_an_escrow_vault_cannot_close_it() {
        let f = escrow_fixture(dev(), EscrowOp::Close);
        assert_eq!(
            refusal_of(&f),
            Err(Refusal::Invalid(Invalid::TermsAreNotAMarket))
        );
        // Its own "void" branch, decided by the referee, is how it does.
        let void = escrow_fixture(dev(), release(b"void"));
        assert_eq!(refusal_of(&void), Ok(()));
    }

    /// A Release against a market vault: the slots name a market's three
    /// policies, so there are no escrow terms to release by.
    #[test]
    fn a_release_against_a_market_vault_is_invalid() {
        let mut f = escrow_fixture(OTHER_OWNER, release(b"a-wins"));
        let vault_id = derive::vault_id(&G, &OTHER_OWNER, P_CREATE);
        let state_key = derive::vault_state_key(&vault_id);
        let market = VaultStateLeaf {
            owner_device_id: OTHER_OWNER,
            create_position: P_CREATE,
            generation: 0,
            reserve_a: STAKE,
            reserve_b: 0,
            ..vault_state(0, STAKE, 0, VAULT_STATUS_ACTIVE)
        };
        f.evidence
            .vault_leaves
            .insert((vault_id, state_key), VaultLeafPre::State(market));
        f.evidence.objects.extend(policy_objects(1));
        f.evidence.token_policies = tokens()[..=1].iter().cloned().collect();
        assert_eq!(
            refusal_of(&f),
            Err(Refusal::Invalid(Invalid::TermsAreNotEscrow))
        );
    }

    /// A Swap through an escrow vault: it has no market to price by.
    #[test]
    fn a_swap_through_an_escrow_vault_is_invalid() {
        let mut f = swap_fixture();
        let vault_id = vault_id_of(0);
        let state_key = derive::vault_state_key(&vault_id);
        let terms = escrow_terms(dev());
        let addr = escrow::terms_address(&terms);
        let VaultLeafPre::State(market) = f.evidence.vault_leaves[&(vault_id, state_key)].clone()
        else {
            panic!("the swap fixture's vault has a state")
        };
        let escrowed = VaultStateLeaf {
            market_policy: addr,
            fee_policy: addr,
            release_policy: addr,
            ..market
        };
        f.evidence
            .vault_leaves
            .insert((vault_id, state_key), VaultLeafPre::State(escrowed));
        f.evidence.objects.insert(addr, terms.encode());
        assert_eq!(
            refusal_of(&f),
            Err(Refusal::Invalid(Invalid::TermsAreNotAMarket))
        );
    }

    /// Terms that authenticate to the address the slots name but are not
    /// escrow terms are Invalid; bytes that do not authenticate prove nothing
    /// and are still missing (note 9).
    #[test]
    fn escrow_terms_are_taken_only_from_bytes_that_authenticate() {
        let mut f = escrow_fixture(OTHER_OWNER, release(b"a-wins"));
        let addr = escrow::terms_address(&escrow_terms(OTHER_OWNER));
        f.evidence.objects.insert(addr, b"not the terms".to_vec());
        assert_eq!(
            refusal_of(&f),
            Err(Refusal::Incomplete(Missing::NonVerifyingObject { addr }))
        );
    }

    // ── computed escrow vaults (SoFi Amendment S22) ───────────────────────

    fn computed_fixture(owner_device: D32, op: EscrowOp) -> Fixture {
        escrow_fixture_of(
            owner_device,
            EscrowKind::Computed(computed_terms(owner_device)),
            op,
        )
    }

    /// A Release against a computed vault names its match cell, and takes
    /// the whole stake to the recipient of the branch it names; the vault
    /// retires as a signed escrow vault does.
    #[test]
    fn a_release_of_a_computed_vault_names_its_match_cell() {
        let f = computed_fixture(OTHER_OWNER, release(b"a-wins"));
        assert_eq!(refusal_of(&f), Ok(()));
        assert_eq!(
            trader_credits(&f.preimage, &f.evidence),
            Ok(vec![tokens()[0].0])
        );
        let posts =
            vault_post_states(&f.precommit, &f.fulfillment(), &f.preimage, &f.evidence).unwrap();
        assert_eq!(posts[0].state().status, VAULT_STATUS_RETIRED);

        // The verdict cell the same Y would have under signed terms is not
        // this vault's cell, and neither is any other.
        let signed_cell = escrow::verdict_cell_of(&escrow_terms(OTHER_OWNER));
        for cell in [signed_cell, token(0xCE)] {
            let f = computed_fixture(
                OTHER_OWNER,
                EscrowOp::Release {
                    outcome: b"a-wins",
                    amount: STAKE,
                    verdict_cell: Some(cell),
                },
            );
            assert_eq!(
                refusal_of(&f),
                Err(Refusal::Invalid(Invalid::VerdictCellIsNotTheTerms))
            );
        }
    }

    /// The recipient check is unchanged: a computed branch pays only its own
    /// recipient, and a label the terms do not have pays no one.
    #[test]
    fn a_computed_release_pays_only_its_branchs_recipient() {
        let f = computed_fixture(OTHER_OWNER, release(b"b-wins"));
        assert_eq!(
            refusal_of(&f),
            Err(Refusal::Invalid(Invalid::NotTheBranchRecipient))
        );
        // The owner's void branch shares the trader's genesis, not its
        // device: it pays the owner, not the trader.
        let f = computed_fixture(OTHER_OWNER, release(b"void"));
        assert_eq!(
            refusal_of(&f),
            Err(Refusal::Invalid(Invalid::NotTheBranchRecipient))
        );
        let f = computed_fixture(OTHER_OWNER, release(b"draw"));
        assert_eq!(
            refusal_of(&f),
            Err(Refusal::Invalid(Invalid::OutcomeHasNoBranch))
        );
        // The owner's own void branch is how its stake returns.
        let void = computed_fixture(dev(), release(b"void"));
        assert_eq!(refusal_of(&void), Ok(()));
        // And it has no owner close.
        let close = computed_fixture(dev(), EscrowOp::Close);
        assert_eq!(
            refusal_of(&close),
            Err(Refusal::Invalid(Invalid::TermsAreNotAMarket))
        );
    }

    /// The class of the bytes the slots name is the kind: bytes of another
    /// class that authenticate to the address are no escrow terms.
    #[test]
    fn terms_of_another_class_are_no_escrow_terms() {
        let mut f = computed_fixture(OTHER_OWNER, release(b"a-wins"));
        let not_terms = crate::sofi::wire::VaultCreation {
            vault_id: token(0x01),
            genesis_root: token(0x02),
            amount_a: STAKE,
            amount_b: 0,
        }
        .encode();
        let addr = escrow::terms_address_of(&not_terms);
        let vault_id = derive::vault_id(&G, &OTHER_OWNER, P_CREATE);
        let state_key = derive::vault_state_key(&vault_id);
        f.evidence.vault_leaves.insert(
            (vault_id, state_key),
            VaultLeafPre::State(escrow_state_at(OTHER_OWNER, addr)),
        );
        f.evidence.objects.insert(addr, not_terms);
        assert!(matches!(
            refusal_of(&f),
            Err(Refusal::Invalid(Invalid::EscrowTermsDoNotDecode(
                crate::ccb::decode::DecodeError::WrongClass { .. }
            )))
        ));
    }

    // ── SoFi §36, Gate G3: each condition corrupted alone (MR-SOFI-0275) ──
    //
    // Owner ruling 6 (2026-10-27): every security-relevant condition on an
    // item `P(E)` embeds needs a test that corrupts that condition alone, so
    // that the condition's own refusal is the first one, and a mutation
    // control. Each test below changes one thing and keeps every check that
    // runs before it satisfied; a "withheld" companion holds back the
    // evidence another check would need, where two checks name the same
    // refusal and one would otherwise always answer first.

    /// `f`'s operation rebuilt from `settlement`, `trader_core` and `cores`,
    /// with `P` re-pointed at the `E` they give.
    fn rebuilt(
        f: &Fixture,
        settlement: SettlementBody,
        trader_core: TraderCore,
        cores: Vec<DlvCore>,
    ) -> (TraderPrecommitBody, SettlementPreimage) {
        let preimage = SettlementPreimage::new(settlement, trader_core, cores).unwrap();
        (rebind(f, &preimage), preimage)
    }

    fn core_digest(core: &DlvCore) -> D32 {
        derive::dlv_core_digest(&core.encode().unwrap())
    }

    /// `f`'s settlement body with `edit` applied, over the same cores.
    fn with_body(
        f: &Fixture,
        edit: impl FnOnce(&mut SettlementBody),
    ) -> (TraderPrecommitBody, SettlementPreimage) {
        let mut body = f.preimage.settlement().clone();
        edit(&mut body);
        rebuilt(
            f,
            body,
            f.preimage.trader_core().clone(),
            f.preimage.dlv_cores().to_vec(),
        )
    }

    /// `f` with vault core `index` replaced by `core`, `B°` naming it.
    fn with_vault_core(
        f: &Fixture,
        index: usize,
        core: DlvCore,
    ) -> (TraderPrecommitBody, SettlementPreimage) {
        let mut cores = f.preimage.dlv_cores().to_vec();
        let mut body = f.preimage.settlement().clone();
        match &mut body {
            SettlementBody::Swap { dlv_cores, .. } => dlv_cores[index] = core_digest(&core),
            SettlementBody::Close { dlv_core, .. } | SettlementBody::Release { dlv_core, .. } => {
                *dlv_core = core_digest(&core)
            }
        }
        cores[index] = core;
        rebuilt(f, body, f.preimage.trader_core().clone(), cores)
    }

    /// `core` with another pre-root, trader device and entries.
    fn core_with(core: &DlvCore, pre_root: D32, device: D32, entries: Vec<CoreEntry>) -> DlvCore {
        DlvCore::new(
            *core.vault_id(),
            pre_root,
            *core.trader_genesis(),
            device,
            *core.relationship_base(),
            entries,
        )
        .unwrap()
    }

    /// `entries` with every relationship entry's device and base set, back
    /// in the key order every core carries.
    fn relationships_as(entries: &[CoreEntry], device: D32, base: Option<D32>) -> Vec<CoreEntry> {
        let mut out: Vec<CoreEntry> = entries
            .iter()
            .map(|e| match e {
                CoreEntry::Relationship {
                    genesis,
                    vault_id,
                    base: own,
                    path,
                    ..
                } => CoreEntry::Relationship {
                    genesis: *genesis,
                    device_id: device,
                    vault_id: *vault_id,
                    base: match base {
                        Some(chosen) => chosen,
                        None => *own,
                    },
                    path: path.clone(),
                },
                other => other.clone(),
            })
            .collect();
        out.sort_by_key(CoreEntry::key);
        out
    }

    /// `f`'s precommit with `legs` and `realize_root` in place of its own.
    fn precommit_with(
        f: &Fixture,
        legs: Vec<PrecommitLeg>,
        realize_root: D32,
    ) -> TraderPrecommitBody {
        TraderPrecommitBody::new(
            *f.precommit.genesis(),
            *f.precommit.device_id(),
            f.precommit.position(),
            *f.precommit.parent_claim_ref(),
            *f.precommit.external_commitment(),
            legs,
            realize_root,
            *f.precommit.void_root(),
            *f.precommit.storage_set_id(),
            f.precommit.signature_alg(),
            f.precommit.claimant_public_key(),
        )
        .unwrap()
    }

    /// `f`'s legs and a second one, for vault 1, whose setup `evidence`
    /// holds: everything about it is in order except that it is there.
    fn with_extra_leg(f: &Fixture) -> (TraderPrecommitBody, Evidence) {
        let extra = vault_id_of(1);
        let mut legs = f.precommit.legs().to_vec();
        legs.push(PrecommitLeg {
            vault_id: extra,
            parent_root: token(0x5D),
            setup_ref: setup_ref_for(extra),
        });
        legs.sort_by_key(|l| l.vault_id);
        let mut evidence = f.evidence.clone();
        evidence
            .setups
            .insert(setup_ref_for(extra), setup_envelope_for(extra));
        (
            precommit_with(f, legs, *f.precommit.realize_root()),
            evidence,
        )
    }

    /// `f`'s evidence with the state leaf of `vault_id` edited.
    fn with_state(f: &Fixture, vault_id: D32, edit: impl FnOnce(&mut VaultStateLeaf)) -> Evidence {
        let key = derive::vault_state_key(&vault_id);
        let mut evidence = f.evidence.clone();
        let VaultLeafPre::State(mut state) = evidence.vault_leaves[&(vault_id, key)].clone() else {
            panic!("the vault's state leaf")
        };
        edit(&mut state);
        evidence
            .vault_leaves
            .insert((vault_id, key), VaultLeafPre::State(state));
        evidence
    }

    fn state_of(f: &Fixture, vault_id: D32) -> VaultStateLeaf {
        let VaultLeafPre::State(state) =
            f.evidence.vault_leaves[&(vault_id, derive::vault_state_key(&vault_id))].clone()
        else {
            panic!("the vault's state leaf")
        };
        state
    }

    fn the_vault(f: &Fixture) -> D32 {
        *f.preimage.dlv_cores()[0].vault_id()
    }

    /// A close and a release, each well formed.
    fn close_and_release() -> [Fixture; 2] {
        [
            close_fixture(OwnerAuthority::Origin),
            escrow_fixture(OTHER_OWNER, release(b"a-wins")),
        ]
    }

    fn refused(
        precommit: &TraderPrecommitBody,
        preimage: &SettlementPreimage,
        evidence: &Evidence,
    ) -> Result<(), Refusal> {
        validate(precommit, preimage, evidence)
    }

    /// `T°` is `P`'s trader at `p + 1` (§36, `T°`).
    /// MUTATION CONTROL: removing the trader core identity check turns this
    /// red (M05).
    #[test]
    fn a_trader_core_of_another_identity_or_position_is_invalid() {
        let f = swap_fixture();
        let core = f.preimage.trader_core();
        for (genesis, device, position) in [
            (token(0x5A), dev(), P_POS + 1),
            (G, token(0x5A), P_POS + 1),
            (G, dev(), P_POS + 2),
        ] {
            let other = TraderCore::new(
                genesis,
                device,
                position,
                *core.pre_root(),
                core.entries().to_vec(),
            )
            .unwrap();
            let mut body = f.preimage.settlement().clone();
            let SettlementBody::Swap { trader_core, .. } = &mut body else {
                panic!("a swap fixture")
            };
            *trader_core = derive::trader_core_digest(&other.encode().unwrap());
            let (precommit, preimage) = rebuilt(&f, body, other, f.preimage.dlv_cores().to_vec());
            assert_eq!(
                refused(&precommit, &preimage, &f.evidence),
                Err(Refusal::Invalid(Invalid::CoreIdentityMismatch)),
                "T° at ({genesis:?}, {device:?}, {position})"
            );
        }
    }

    /// A close's or a release's `B°.trader_core` is the digest of the `T°`
    /// `P(E)` carries (§36, `B°`).
    /// MUTATION CONTROL: removing that check for a close or a release turns
    /// this red (M09).
    #[test]
    fn a_close_or_release_naming_another_trader_core_is_invalid() {
        for f in close_and_release() {
            let (precommit, preimage) = with_body(&f, |body| match body {
                SettlementBody::Close { trader_core, .. }
                | SettlementBody::Release { trader_core, .. } => *trader_core = token(0x5E),
                SettlementBody::Swap { .. } => panic!("a close or a release"),
            });
            assert_eq!(
                refused(&precommit, &preimage, &f.evidence),
                Err(Refusal::Invalid(Invalid::SettlementCoreReferenceMismatch {
                    field: "B°.trader_core",
                }))
            );
        }
    }

    /// A swap's `B°.dlv_cores` has one reference per carried core and per
    /// hop (§36, `B°`).
    /// MUTATION CONTROL: removing the count check turns this red (M10).
    #[test]
    fn a_swap_naming_more_core_references_than_it_carries_is_invalid() {
        let f = swap_fixture();
        let (precommit, preimage) = with_body(&f, |body| {
            let SettlementBody::Swap { dlv_cores, .. } = body else {
                panic!("a swap fixture")
            };
            dlv_cores.push(token(0x5E));
        });
        assert_eq!(
            refused(&precommit, &preimage, &f.evidence),
            Err(Refusal::Invalid(Invalid::SettlementCoreReferenceMismatch {
                field: "B°.dlv_cores",
            }))
        );
    }

    /// A close's or a release's `B°.dlv_core` is the digest of its one core
    /// (§36, `B°`).
    /// MUTATION CONTROL: removing that check turns this red (M12).
    #[test]
    fn a_close_or_release_naming_another_vault_core_is_invalid() {
        for f in close_and_release() {
            let (precommit, preimage) = with_body(&f, |body| match body {
                SettlementBody::Close { dlv_core, .. }
                | SettlementBody::Release { dlv_core, .. } => *dlv_core = token(0x5E),
                SettlementBody::Swap { .. } => panic!("a close or a release"),
            });
            assert_eq!(
                refused(&precommit, &preimage, &f.evidence),
                Err(Refusal::Invalid(Invalid::SettlementCoreReferenceMismatch {
                    field: "B°.dlv_core",
                }))
            );
        }
    }

    /// A close's or a release's core starts from the parent `B°` and `P`'s
    /// leg name (§36, `B°`, `V°`).
    /// MUTATION CONTROL: removing the core's pre-root check turns this red
    /// (M15).
    #[test]
    fn a_close_or_release_whose_core_starts_from_another_root_is_invalid() {
        for f in close_and_release() {
            let core = &f.preimage.dlv_cores()[0];
            let moved = core_with(
                core,
                token(0x5F),
                *core.trader_device_id(),
                core.entries().to_vec(),
            );
            let (precommit, preimage) = with_vault_core(&f, 0, moved);
            assert_eq!(
                refused(&precommit, &preimage, &f.evidence),
                Err(Refusal::Invalid(Invalid::SettlementCoreReferenceMismatch {
                    field: "B°.parent_root",
                }))
            );
        }
    }

    /// Policy bytes that authenticate to the address the vault state names
    /// and do not decode make the operation Invalid (§36, policy objects):
    /// the fee at the denominator, and a market pair out of order.
    /// MUTATION CONTROL: a substituted fee policy for one that does not
    /// decode turns this red (M34), and a substituted market policy (MKT).
    #[test]
    fn policy_bytes_that_authenticate_but_do_not_decode_are_invalid() {
        let f = swap_fixture();
        let vault_id = the_vault(&f);
        let (market, fee, _) = policies(0);

        let mut fee_bytes = fee.encode();
        let at = fee_bytes.len() - 4;
        fee_bytes[at..].copy_from_slice(&10_000u32.to_be_bytes());
        let fee_addr = policy_addr(crate::ccb::class::FEE_POLICY, &fee_bytes);
        let mut evidence = with_state(&f, vault_id, |s| s.fee_policy = fee_addr);
        evidence.objects.insert(fee_addr, fee_bytes);
        assert_eq!(
            refused(&f.precommit, &f.preimage, &evidence),
            Err(Refusal::Invalid(Invalid::PolicyDoesNotDecode {
                class: crate::ccb::class::FEE_POLICY,
            }))
        );

        let mut market_bytes = market.encode();
        let tokens_at = market_bytes.len() - 64;
        let (a, b) = (
            market_bytes[tokens_at..tokens_at + 32].to_vec(),
            market_bytes[tokens_at + 32..].to_vec(),
        );
        market_bytes[tokens_at..tokens_at + 32].copy_from_slice(&b);
        market_bytes[tokens_at + 32..].copy_from_slice(&a);
        let market_addr = policy_addr(crate::ccb::class::MARKET_POLICY, &market_bytes);
        let mut evidence = with_state(&f, vault_id, |s| s.market_policy = market_addr);
        evidence.objects.insert(market_addr, market_bytes);
        assert_eq!(
            refused(&f.precommit, &f.preimage, &evidence),
            Err(Refusal::Invalid(Invalid::PolicyDoesNotDecode {
                class: crate::ccb::class::MARKET_POLICY,
            }))
        );
    }

    /// The intent trades two distinct tokens (§36, `B°`). A two-hop chain
    /// back to the token it spends is refused by this rule before the
    /// chain's end is.
    /// MUTATION CONTROL: removing the distinct-tokens check turns this red
    /// (M35).
    #[test]
    fn an_intent_trading_a_token_for_itself_is_invalid() {
        let f = swap_fixture_n(2);
        let (precommit, preimage) = with_body(&f, |body| {
            let SettlementBody::Swap {
                token_in,
                token_out,
                ..
            } = body
            else {
                panic!("a swap fixture")
            };
            *token_out = *token_in;
        });
        assert_eq!(
            refused(&precommit, &preimage, &f.evidence),
            Err(Refusal::Invalid(Invalid::RouteDoesNotChain { hop: 0 }))
        );
    }

    /// The last hop pays the intent's exact output (§36, `B°`).
    /// MUTATION CONTROL: removing the last-hop check turns this red (M108).
    #[test]
    fn a_route_whose_last_hop_does_not_pay_the_intent_is_invalid() {
        let f = swap_fixture_n(2);
        let (precommit, preimage) = with_body(&f, |body| {
            let SettlementBody::Swap { exact_out, .. } = body else {
                panic!("a swap fixture")
            };
            *exact_out += 1;
        });
        assert_eq!(
            refused(&precommit, &preimage, &f.evidence),
            Err(Refusal::Invalid(Invalid::RouteDoesNotChain { hop: 1 }))
        );
    }

    /// `P` has exactly one leg per hop (§36, `B°` against `P`).
    /// MUTATION CONTROL: removing the leg count check turns this red (M36).
    #[test]
    fn a_precommit_naming_a_leg_no_hop_trades_is_invalid() {
        let f = swap_fixture();
        let (precommit, evidence) = with_extra_leg(&f);
        assert_eq!(
            refused(&precommit, &f.preimage, &evidence),
            Err(Refusal::Invalid(Invalid::LegsDoNotMatchPrecommit))
        );
    }

    /// Each hop is a leg of `P` with the same parent root and setup.
    /// MUTATION CONTROL: removing the per-hop leg check turns this red (M37).
    #[test]
    fn a_hop_whose_leg_names_another_parent_is_invalid() {
        let f = swap_fixture();
        let mut legs = f.precommit.legs().to_vec();
        legs[0].parent_root = token(0x5D);
        let precommit = precommit_with(&f, legs, *f.precommit.realize_root());
        assert_eq!(
            refused(&precommit, &f.preimage, &f.evidence),
            Err(Refusal::Invalid(Invalid::LegsDoNotMatchPrecommit))
        );
    }

    /// A swap's vault core is marked for `P`'s trader (§36, `Vj°`).
    /// MUTATION CONTROL: removing the swap core identity check turns this red
    /// (M38).
    #[test]
    fn a_swap_core_marked_for_another_trader_is_invalid() {
        let f = swap_fixture();
        let core = &f.preimage.dlv_cores()[0];
        let other = token(0x6D);
        let marked = core_with(
            core,
            *core.pre_root(),
            other,
            relationships_as(core.entries(), other, None),
        );
        let (precommit, preimage) = with_vault_core(&f, 0, marked);
        assert_eq!(
            refused(&precommit, &preimage, &f.evidence),
            Err(Refusal::Invalid(Invalid::CoreIdentityMismatch))
        );
    }

    /// A swap's vault core starts from the parent its hop names (§36, `Vj°`).
    /// MUTATION CONTROL: removing that check turns this red (M39).
    #[test]
    fn a_swap_core_starting_from_another_root_than_its_hop_is_invalid() {
        let f = swap_fixture();
        let core = &f.preimage.dlv_cores()[0];
        let moved = core_with(
            core,
            token(0x5C),
            *core.trader_device_id(),
            core.entries().to_vec(),
        );
        let (precommit, preimage) = with_vault_core(&f, 0, moved);
        assert_eq!(
            refused(&precommit, &preimage, &f.evidence),
            Err(Refusal::Invalid(Invalid::LegsDoNotMatchPrecommit))
        );
    }

    /// `T°` advances exactly one relationship per hop (§36, `T°`). With the
    /// balances the trader spends withheld, the balance check cannot run, and
    /// the extra relationship is still proven Invalid.
    /// MUTATION CONTROL: removing the relationship count check turns this red
    /// (M43).
    #[test]
    fn an_extra_trader_relationship_is_invalid_with_its_balances_withheld() {
        let f = swap_fixture();
        let mut entries = f.preimage.trader_core().entries().to_vec();
        let Some(CoreEntry::Relationship { path, .. }) = entries
            .iter()
            .find(|e| matches!(e, CoreEntry::Relationship { .. }))
            .cloned()
        else {
            panic!("the trader's relationship entry")
        };
        entries.push(CoreEntry::Relationship {
            genesis: G,
            device_id: dev(),
            vault_id: vault_id_of(1),
            base: base_of(1),
            path,
        });
        entries.sort_by_key(CoreEntry::key);
        let (precommit, preimage) = with_trader_core(&f, entries);
        let mut withheld = f.evidence.clone();
        for addr in named_pre_balances(&preimage) {
            withheld.objects.remove(&addr);
        }
        assert_eq!(
            refused(&precommit, &preimage, &withheld),
            Err(Refusal::Invalid(Invalid::WriteSetNotExact { core: "T°" }))
        );
    }

    /// Every hop's vault has its relationship entry in `T°` (§36, `T°`).
    /// MUTATION CONTROL: removing that check turns this red (M44).
    #[test]
    fn a_trader_core_advancing_another_vault_than_a_hops_is_invalid() {
        let f = swap_fixture_n(2);
        let second = vault_id_of(1);
        let entries: Vec<CoreEntry> = {
            let mut out: Vec<CoreEntry> = f
                .preimage
                .trader_core()
                .entries()
                .iter()
                .map(|e| match e {
                    CoreEntry::Relationship {
                        genesis,
                        device_id,
                        vault_id,
                        base,
                        path,
                    } if *vault_id == second => CoreEntry::Relationship {
                        genesis: *genesis,
                        device_id: *device_id,
                        vault_id: token(0x5B),
                        base: *base,
                        path: path.clone(),
                    },
                    other => other.clone(),
                })
                .collect();
            out.sort_by_key(CoreEntry::key);
            out
        };
        let (precommit, preimage) = with_trader_core(&f, entries);
        assert_eq!(
            refused(&precommit, &preimage, &f.evidence),
            Err(Refusal::Invalid(Invalid::WriteSetNotExact { core: "T°" }))
        );
    }

    /// `T°`'s relationship entries name `P`'s trader (§36, `T°`).
    /// MUTATION CONTROL: removing that check for a swap turns this red (M45),
    /// for a close (M78), and for a release (M93).
    #[test]
    fn a_trader_relationship_naming_another_trader_is_invalid() {
        for f in [
            swap_fixture(),
            close_fixture(OwnerAuthority::Origin),
            escrow_fixture(OTHER_OWNER, release(b"a-wins")),
        ] {
            let entries = relationships_as(f.preimage.trader_core().entries(), token(0x6D), None);
            let (precommit, preimage) = with_trader_core(&f, entries);
            assert_eq!(
                refused(&precommit, &preimage, &f.evidence),
                Err(Refusal::Invalid(Invalid::CoreIdentityMismatch))
            );
        }
    }

    /// `swap_vault_post` prices only an Active vault. Route validation
    /// checks the status before it prices, so the function's own check is
    /// reached here directly, as the producer and `vault_post_states` reach
    /// it.
    /// MUTATION CONTROL: removing the status check in `swap_vault_post`
    /// turns this red (M48).
    #[test]
    fn a_retired_vault_has_no_swap_post_state() {
        let f = swap_fixture();
        let SettlementBody::Swap { hops, .. } = f.preimage.settlement() else {
            panic!("a swap fixture")
        };
        let state = VaultStateLeaf {
            status: VAULT_STATUS_RETIRED,
            ..state_of(&f, hops[0].vault_id)
        };
        let policies = Policies::resolve(&f.evidence, &state).unwrap();
        assert_eq!(
            swap_vault_post(&state, &policies, &hops[0], 0),
            Err(Refusal::Invalid(Invalid::VaultIsNotActive))
        );
    }

    /// A reserve that the input would carry past `u64::MAX` is refused, and
    /// so is a generation at its last value; neither wraps.
    /// MUTATION CONTROL: a wrapping reserve add turns this red (M51), and a
    /// wrapping generation (M54).
    #[test]
    fn a_reserve_or_generation_that_would_overflow_has_no_swap_post_state() {
        let f = swap_fixture();
        let SettlementBody::Swap { hops, .. } = f.preimage.settlement() else {
            panic!("a swap fixture")
        };
        let honest = state_of(&f, hops[0].vault_id);
        let policies = Policies::resolve(&f.evidence, &honest).unwrap();
        // Both reserves near the top, so the curve still pays out and only
        // the input side overflows.
        let full = VaultStateLeaf {
            reserve_a: u64::MAX - 500,
            reserve_b: u64::MAX - 500,
            ..honest.clone()
        };
        let mut hop = hops[0];
        hop.amount_out = constant_product_output_classified(
            hop.amount_in,
            full.reserve_a,
            full.reserve_b,
            FEE_BPS,
        )
        .unwrap();
        assert_eq!(
            swap_vault_post(&full, &policies, &hop, 0),
            Err(Refusal::Invalid(Invalid::CheckedArithmetic {
                what: "reserve in"
            }))
        );
        let last = VaultStateLeaf {
            generation: u64::MAX,
            ..honest
        };
        assert_eq!(
            swap_vault_post(&last, &policies, &hops[0], 0),
            Err(Refusal::Invalid(Invalid::CheckedArithmetic {
                what: "vault generation",
            }))
        );
    }

    /// A vault core holds its state leaf and its own relationship, and
    /// nothing else (§36, `Vj°`): a third entry, for this vault under
    /// another trader's identity, is refused by the count before the
    /// identity rule sees it.
    /// MUTATION CONTROL: removing the two-entry check turns this red (M55).
    #[test]
    fn a_vault_core_with_a_third_entry_is_invalid() {
        let f = swap_fixture();
        let core = &f.preimage.dlv_cores()[0];
        let Some(CoreEntry::Relationship { path, .. }) = core
            .entries()
            .iter()
            .find(|e| matches!(e, CoreEntry::Relationship { .. }))
            .cloned()
        else {
            panic!("the vault core's relationship entry")
        };
        let mut entries = core.entries().to_vec();
        entries.push(CoreEntry::Relationship {
            genesis: G,
            device_id: token(0x6D),
            vault_id: *core.vault_id(),
            base: *core.relationship_base(),
            path,
        });
        entries.sort_by_key(CoreEntry::key);
        let widened = core_with(core, *core.pre_root(), *core.trader_device_id(), entries);
        let (precommit, preimage) = with_vault_core(&f, 0, widened);
        assert_eq!(
            refused(&precommit, &preimage, &f.evidence),
            Err(Refusal::Invalid(Invalid::WriteSetNotExact { core: "V°" }))
        );
    }

    /// A vault core's state entry starts from the value of the state leaf
    /// fetched for it (§36, vault leaf pre values).
    /// MUTATION CONTROL: removing the pre-value check turns this red (M56).
    #[test]
    fn a_vault_core_starting_from_another_state_than_the_fetched_one_is_invalid() {
        let f = swap_fixture();
        let evidence = with_state(&f, the_vault(&f), |s| s.generation += 1);
        assert_eq!(
            refused(&f.precommit, &f.preimage, &evidence),
            Err(Refusal::Invalid(Invalid::LeafPreValueMismatch))
        );
    }

    /// A vault core's relationship entry names the core's own trader (§36,
    /// `Vj°`). With the vault's policies withheld the write-set check cannot
    /// run, and the fold's own identity rule still proves it Invalid.
    /// MUTATION CONTROL: removing the fold's identity check turns this red
    /// (M61).
    #[test]
    fn a_vault_relationship_entry_naming_another_trader_is_invalid_with_the_policies_withheld() {
        let f = swap_fixture();
        let core = &f.preimage.dlv_cores()[0];
        let entries = relationships_as(core.entries(), token(0x6D), None);
        let bent = core_with(core, *core.pre_root(), *core.trader_device_id(), entries);
        let (precommit, preimage) = with_vault_core(&f, 0, bent);
        let state = state_of(&f, the_vault(&f));
        let mut withheld = f.evidence.clone();
        withheld.objects.remove(&state.market_policy);
        assert_eq!(
            refused(&precommit, &preimage, &withheld),
            Err(Refusal::Invalid(Invalid::RelationshipIdentityMismatch))
        );
    }

    /// A vault core without its relationship entry is refused (§36, `Vj°`).
    /// MUTATION CONTROL: the two write-set rules that each refuse it, the
    /// stray-entry rule and the both-present rule, removed together turn
    /// this red (M59_60); each alone is answered by the other.
    #[test]
    fn a_vault_core_without_its_relationship_entry_is_invalid() {
        let f = swap_fixture();
        let core = &f.preimage.dlv_cores()[0];
        let mut entries: Vec<CoreEntry> = core
            .entries()
            .iter()
            .map(|e| match e {
                CoreEntry::Relationship { path, .. } => CoreEntry::Read {
                    key: token(0x5A),
                    value: token(0x5B),
                    path: path.clone(),
                },
                other => other.clone(),
            })
            .collect();
        entries.sort_by_key(CoreEntry::key);
        let stray = core_with(core, *core.pre_root(), *core.trader_device_id(), entries);
        let (precommit, preimage) = with_vault_core(&f, 0, stray);
        assert_eq!(
            refused(&precommit, &preimage, &f.evidence),
            Err(Refusal::Invalid(Invalid::WriteSetNotExact { core: "V°" }))
        );
    }

    /// The leaf fetched at a vault's relationship key is the base the core
    /// advances, and never a state leaf (§36, vault leaf pre values).
    /// MUTATION CONTROL: removing the fetched-base check turns this red
    /// (M63), and treating a state leaf there as absent (M65).
    #[test]
    fn the_leaf_at_a_vaults_relationship_key_is_the_base_it_advances() {
        let f = swap_fixture();
        let vault_id = the_vault(&f);
        let rel_key = derive::relationship_key(&G, &dev(), &vault_id);

        let mut moved = f.evidence.clone();
        moved.vault_leaves.insert(
            (vault_id, rel_key),
            VaultLeafPre::Relationship(VaultRelationshipLeaf {
                trader_genesis: G,
                trader_device_id: dev(),
                leaf: token(0x03),
            }),
        );
        assert_eq!(
            refused(&f.precommit, &f.preimage, &moved),
            Err(Refusal::Invalid(Invalid::RelationshipBaseMismatch))
        );

        let mut state_there = f.evidence.clone();
        state_there.vault_leaves.insert(
            (vault_id, rel_key),
            VaultLeafPre::State(state_of(&f, vault_id)),
        );
        assert_eq!(
            refused(&f.precommit, &f.preimage, &state_there),
            Err(Refusal::Invalid(Invalid::LeafPreValueMismatch))
        );
    }

    /// A close or a release has exactly one leg, for its vault (§36, `B°`
    /// against `P`).
    /// MUTATION CONTROL: removing the one-leg check for a close turns this
    /// red (M69), and for a release (M82).
    #[test]
    fn a_close_or_release_whose_precommit_names_a_second_leg_is_invalid() {
        for f in close_and_release() {
            let (precommit, evidence) = with_extra_leg(&f);
            assert_eq!(
                refused(&precommit, &f.preimage, &evidence),
                Err(Refusal::Invalid(Invalid::LegsDoNotMatchPrecommit))
            );
        }
    }

    /// A close's or a release's vault is in `P`'s storage set and Active
    /// (§36, vault leaf pre values).
    /// MUTATION CONTROL: removing the scope check for a close turns this red
    /// (M72), for a release (M84); the status check for a close (M73), for a
    /// release (M85).
    #[test]
    fn a_close_or_release_of_a_vault_out_of_scope_or_retired_is_invalid() {
        for f in close_and_release() {
            let vault_id = the_vault(&f);
            assert_eq!(
                refused(
                    &f.precommit,
                    &f.preimage,
                    &with_state(&f, vault_id, |s| s.storage_set_id = token(0x7F))
                ),
                Err(Refusal::Invalid(Invalid::NetworkScopeMismatch))
            );
            assert_eq!(
                refused(
                    &f.precommit,
                    &f.preimage,
                    &with_state(&f, vault_id, |s| s.status = VAULT_STATUS_RETIRED)
                ),
                Err(Refusal::Invalid(Invalid::VaultIsNotActive))
            );
        }
    }

    /// A release's vault state derives the vault id it is stored under (§36,
    /// vault leaf pre values).
    /// MUTATION CONTROL: removing that check for a release turns this red
    /// (M83).
    #[test]
    fn a_release_whose_state_does_not_derive_its_vault_id_is_invalid() {
        let f = escrow_fixture(OTHER_OWNER, release(b"a-wins"));
        let evidence = with_state(&f, the_vault(&f), |s| s.create_position += 1);
        assert_eq!(
            refused(&f.precommit, &f.preimage, &evidence),
            Err(Refusal::Invalid(Invalid::VaultIdIsNotTheOwnersDerivation))
        );
    }

    /// A close's or a release's `T°` advances the vault's relationship.
    /// With the vault's terms withheld the balance check cannot run, and the
    /// missing relationship is still proven Invalid.
    /// MUTATION CONTROL: removing that check for a close turns this red
    /// (M77), and for a release (M92).
    #[test]
    fn a_close_or_release_without_its_trader_relationship_is_invalid_with_the_terms_withheld() {
        for f in close_and_release() {
            let entries: Vec<CoreEntry> = f
                .preimage
                .trader_core()
                .entries()
                .iter()
                .filter(|e| !matches!(e, CoreEntry::Relationship { .. }))
                .cloned()
                .collect();
            let (precommit, preimage) = with_trader_core(&f, entries);
            let state = state_of(&f, the_vault(&f));
            let mut withheld = f.evidence.clone();
            withheld.objects.remove(&state.market_policy);
            assert_eq!(
                refused(&precommit, &preimage, &withheld),
                Err(Refusal::Invalid(Invalid::WriteSetNotExact { core: "T°" }))
            );
        }
    }

    /// A close's or a release's vault core advances from the base `T°`
    /// advances (§36, `T°` and `V°`).
    /// MUTATION CONTROL: removing the base check for a close turns this red
    /// (M80), and for a release (M95).
    #[test]
    fn a_close_or_release_whose_trader_relationship_starts_from_another_base_is_invalid() {
        for f in close_and_release() {
            let entries =
                relationships_as(f.preimage.trader_core().entries(), dev(), Some(token(0x03)));
            let (precommit, preimage) = with_trader_core(&f, entries);
            assert_eq!(
                refused(&precommit, &preimage, &f.evidence),
                Err(Refusal::Invalid(Invalid::RelationshipBaseMismatch))
            );
        }
    }

    /// A close's or a release's realize root is `Fold(T°, E)` (§36, `T°`).
    /// MUTATION CONTROL: removing the fold check for a close turns this red
    /// (M81), and for a release (M96).
    #[test]
    fn a_close_or_release_whose_realize_root_is_not_the_fold_is_invalid() {
        for f in close_and_release() {
            let precommit = precommit_with(&f, f.precommit.legs().to_vec(), token(0x5B));
            assert_eq!(
                refused(&precommit, &f.preimage, &f.evidence),
                Err(Refusal::Invalid(Invalid::RealizeRootIsNotTheFold))
            );
        }
    }

    /// A release's vault core is marked for `P`'s trader (SA-131).
    /// MUTATION CONTROL: removing that check for a release turns this red
    /// (M94).
    #[test]
    fn a_release_whose_vault_core_names_another_trader_is_invalid() {
        let f = escrow_fixture(OTHER_OWNER, release(b"a-wins"));
        let core = &f.preimage.dlv_cores()[0];
        let other = token(0x6D);
        let marked = core_with(
            core,
            *core.pre_root(),
            other,
            relationships_as(core.entries(), other, None),
        );
        let (precommit, preimage) = with_vault_core(&f, 0, marked);
        assert_eq!(
            refused(&precommit, &preimage, &f.evidence),
            Err(Refusal::Invalid(Invalid::CoreIdentityMismatch))
        );
    }

    /// A debit never exceeds the trader's pre balance, and a credit never
    /// carries it past `u64::MAX` (§36, trader leaf pre values).
    /// MUTATION CONTROL: wrapping balance arithmetic turns this red (M101).
    #[test]
    fn a_trader_balance_is_never_overdrawn_or_wrapped() {
        let commit = tokens()[0].0;
        for (amount, credit, debit) in [(10, 0, 11), (u64::MAX, 1, 0)] {
            assert_eq!(
                balance_after(
                    &TraderLeafPre::Balance(balance(commit, amount)),
                    &commit,
                    credit,
                    debit
                ),
                Err(Refusal::Invalid(Invalid::CheckedArithmetic {
                    what: "trader balance",
                })),
                "a balance of {amount} credited {credit} and debited {debit}"
            );
        }
    }

    /// Every movement has its entry in `T°`, with the entry count kept, so
    /// the count rule cannot answer for the missing one (§36, `T°`).
    /// MUTATION CONTROL: skipping a movement with no entry turns this red
    /// (M104).
    #[test]
    fn a_trader_core_missing_a_movement_with_its_count_kept_is_invalid() {
        let f = swap_fixture();
        let SettlementBody::Swap { token_out, .. } = f.preimage.settlement() else {
            panic!("a swap fixture")
        };
        let out_key = balance_key(&G, &dev(), token_out);
        let mut entries: Vec<CoreEntry> = f
            .preimage
            .trader_core()
            .entries()
            .iter()
            .map(|e| match e {
                CoreEntry::Mutation {
                    key,
                    pre,
                    post,
                    path,
                } if *key == out_key => CoreEntry::Mutation {
                    key: balance_key(&G, &dev(), &token(0x5A)),
                    pre: *pre,
                    post: *post,
                    path: path.clone(),
                },
                other => other.clone(),
            })
            .collect();
        entries.sort_by_key(CoreEntry::key);
        let (precommit, preimage) = with_trader_core(&f, entries);
        assert_eq!(
            refused(&precommit, &preimage, &f.evidence),
            Err(Refusal::Invalid(Invalid::WriteSetNotExact { core: "T°" }))
        );
    }
}
