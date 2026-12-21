// SPDX-License-Identifier: Apache-2.0

//! The validated side of the economic lineage.
//!
//! ## The separation is enforced by the compiler, not by discipline
//!
//! [`ValidatedEconomicRoot`] has a private field and **no public constructor
//! that takes a [`RegisteredEconomicRoot`]**. There is no `From`, no
//! `into_validated`, no `assume_valid`. The only way to obtain position 0 is
//! [`activate`], which checks the activation precondition; positions above 0
//! require substrate acceptance that this module does not yet have (see
//! "What is missing" below).
//!
//! That is deliberate. `accepted_root != valid_root` is the single most
//! load-bearing statement in the economic design, and a convenience conversion
//! — added later, in a hurry, "just for this call site" — is exactly how it
//! would stop being true. Making the coercion unwritable costs nothing and
//! removes the failure mode.
//!
//! ```text
//! ValidatedEconomicRoot(0) = the canonical EMPTY economic root
//!                            verifier-derived, never trader-chosen
//! ```
//!
//! ## Activation: no legacy snapshot, ever
//!
//! `R_econ(0) = empty` is non-circular for a **fresh** identity. It is not a
//! valid bootstrap for a device that already holds balances, reserves,
//! receipts or an outstanding offline allocation: taking whatever the device
//! currently holds and calling it position 0 would let the device assert its
//! own opening balances, which re-creates self-rooting at the base of the
//! lineage — the precise defect the whole construction exists to remove.
//!
//! So a device holding value cannot activate. A migration protocol for
//! existing holdings is future work; it must never be an implicit snapshot.
//!
//! What is checked is what the device held at its **activation point**: the
//! head its first admission was built on. While that admission is pending the
//! head already carries its credit (the advance and the pending admission
//! commit together), so the activation point is the head less exactly that
//! admission's own witness —
//! [`EconomicActivationSnapshot::before_first_admission`]. Value the first
//! admission did not credit is still value held at the activation point.
//!
//! ## Advancing a validated root
//!
//! Conjunctive, and every clause is checked:
//!
//! ```text
//! ValidatedEconomicRoot(k) == witness.pre_economic_root
//! the registration is for position k+1
//! registered post_economic_root == witness.post_economic_root
//! verify_mutation_sequence(pre, mutations) == witness.post_economic_root
//! the accepted substrate and the witness bind THE SAME operation_digest
//! registered admission_manifest_addr == the manifest's own address
//! the manifest's provenance index equals what the credit sources reference
//! ```
//!
//! The shared `operation_digest` is the clause that is easiest to omit and
//! most costly to omit. Without it a trader presents a perfectly valid
//! successor and a perfectly valid economic transition **describing different
//! operations** — each verifies alone, and the pair means nothing.
//!
//! ## Provenance is checked here too
//!
//! A closed write set proves *what changed*, never *why a credit may appear*.
//! A lineage validated without provenance would accept a trader crediting
//! itself from nothing, because every mutation in a self-crediting write set
//! is individually well-formed. [`advance_validated`] therefore requires a
//! [`ProvenanceResolver`] and refuses unless every positive credit is funded
//! by exactly one verified source of the right asset and amount.
//!
//! The resolver returns already-validated objects, which is what makes the
//! acyclicity rule structural: an external source resolves from a root this
//! verifier has itself validated, never from the transition being validated.

use crate::economic::admission::PendingAdmissionKind;
use crate::economic::claim::{verify_manifest_provenance_index, EconomicAdmissionManifest};
use crate::economic::provenance::{
    verify_transition_provenance, FundedCredit, ProvenanceContext, ProvenanceError,
    ProvenanceResolver,
};
use crate::economic::register::RegisteredEconomicRoot;
use crate::economic::state::EconomicLeafState;
use crate::economic::tree::empty_economic_root;
use crate::economic::witness::{
    verify_mutation_sequence, EconomicTransitionWitness, EconomicWitnessError,
};
use crate::types::device_state::DeviceState;

/// A root this verifier has established is the result of a valid transition
/// from a validated predecessor.
///
/// **Verifier-derived.** There is no network event that declares a root
/// validated, and no message a peer can send that produces one of these.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValidatedEconomicRoot {
    economic_position: u64,
    economic_root: [u8; 32],
    /// The entry digest of the exact claim holding the root cell at this
    /// position: what the claim at the next position must name as its
    /// `parent_claim_ref`. [`activation_parent`] at the activation root,
    /// which no claim holds.
    claim_entry: [u8; 32],
}

impl ValidatedEconomicRoot {
    /// Rehydrate THIS DEVICE'S OWN admitted position from its local durable
    /// store.
    ///
    /// This deliberately punctures the no-constructor property for exactly one
    /// case: a coordinate that `advance_validated` produced ON THIS DEVICE and
    /// that was durably recorded in the same transaction that cleared the
    /// pending admission. Without it, a restarted producer could never resume.
    ///
    /// It is NOT for peers, NOT for registered roots, NOT for anything read
    /// from a network. Feeding it any of those is fabrication — the exact
    /// forgery the private constructor exists to prevent — and a resolver or
    /// verifier calling it has a bug by definition. The alternative
    /// (re-verifying the whole lineage on every restart) remains the recovery
    /// truth when the local store is questionable.
    pub fn rehydrate_from_admitted_store(
        admitted: AdmittedEconomicPosition,
    ) -> Result<Self, PredecessorHasNotSelected> {
        match admitted {
            AdmittedEconomicPosition::SingleRoot {
                economic_position,
                economic_root,
                claim_entry,
                ..
            }
            | AdmittedEconomicPosition::ResolvedSofi {
                economic_position,
                selected_root: economic_root,
                claim_entry,
                ..
            } => Ok(Self {
                economic_position,
                economic_root,
                claim_entry,
            }),
            // An unresolved conditional position has two roots and has
            // selected neither: there is no root to return.
            AdmittedEconomicPosition::UnresolvedSofi {
                economic_position,
                fulfillment_id,
                ..
            } => Err(PredecessorHasNotSelected {
                economic_position,
                fulfillment_id,
            }),
        }
    }

    /// The SoFi counterpart of `advance_validated`, for a position whose
    /// claim is conditional (`C_q`).
    ///
    /// **Only `sofi::lineage::advance_resolved` may call this**, and
    /// `ci/sofi_validated_root_constructors.sh` proves it: the
    /// conjunction that earns a validated root at `q` lives there, and a
    /// second caller would be a second, unreviewed definition of what
    /// "validated" means. It is the same puncture as
    /// `rehydrate_from_admitted_store`, kept just as narrow.
    pub(crate) fn from_resolved_sofi_position(
        economic_position: u64,
        economic_root: [u8; 32],
        claim_entry: [u8; 32],
    ) -> Self {
        Self {
            economic_position,
            economic_root,
            claim_entry,
        }
    }

    /// A root the peer step verifier validates a step from: the root before
    /// a carried step, with the claim before it, both proven by the carry's
    /// recursion; or the root and claim a conditional position's own pair
    /// names, taken only because they are final at the cell routed from
    /// them. `advance_validated` then refuses a witness built on any other
    /// root and a claim naming any other parent. Never a root a peer merely
    /// states.
    /// **Only the peer step verifier may call this**, from one place
    /// (`peer_lineage::authenticated_root`).
    pub(crate) fn from_verifier_memo(
        economic_position: u64,
        economic_root: [u8; 32],
        claim_entry: [u8; 32],
    ) -> Self {
        Self {
            economic_position,
            economic_root,
            claim_entry,
        }
    }

    pub fn economic_position(&self) -> u64 {
        self.economic_position
    }

    pub fn economic_root(&self) -> [u8; 32] {
        self.economic_root
    }

    /// The entry digest of the exact claim at this position,
    /// [`activation_parent`] at the activation root: what the next claim
    /// names as its parent.
    pub fn claim_entry(&self) -> [u8; 32] {
        self.claim_entry
    }

    /// The producer's tree at this root, from this device's leaf cache, and
    /// the balances a write set starts from (SoFi §2.1: the SDK computes no
    /// root of its own).
    ///
    /// THE CACHE IS NEVER AN AUTHORITY. Every row is bound to the state its
    /// bytes decode to, and the rows are refused unless they recompute this
    /// root. The root commits the exact key and value of every leaf, so a row
    /// that passes both is the leaf the root holds, under the key its
    /// transition derived. A balance the root does not hold never reaches a
    /// write set.
    pub fn admitted_tree(&self, rows: &[LeafRow]) -> Result<AdmittedTree, LeafCacheError> {
        let (tree, states) = tree_of_rows(rows, &self.economic_root)?;
        Ok(AdmittedTree {
            root: *self,
            tree,
            balances: balances_of(states),
        })
    }
}

/// Every balance the leaves `rows` hold, once they recompute `root` under the
/// same check [`ValidatedEconomicRoot::admitted_tree`] makes of a leaf cache:
/// for leaves a replay of a lineage folded, whose root its walk proved.
pub(crate) fn balances_of_rows(
    rows: &[LeafRow],
    root: &[u8; 32],
) -> Result<std::collections::BTreeMap<[u8; 32], u64>, LeafCacheError> {
    Ok(balances_of(tree_of_rows(rows, root)?.1))
}

/// The balances among `states`, by policy commit.
fn balances_of(states: Vec<EconomicLeafState>) -> std::collections::BTreeMap<[u8; 32], u64> {
    let mut balances = std::collections::BTreeMap::new();
    for state in states {
        match state {
            EconomicLeafState::Balance(b) => {
                balances.insert(b.policy_commit, b.amount);
            }
            // Write-once records a write set inserts and never starts
            // from: a consumed source, and the creation records a write
            // set refuses to create twice by reading the tree.
            EconomicLeafState::ConsumedSource(..)
            | EconomicLeafState::VaultCreation(..)
            | EconomicLeafState::TokenCreation(..) => {}
            // A SoFi relationship's base is read by `sofi::validation`, by
            // key, with the vault's own evidence; a write set's balances
            // have no slot for it.
            EconomicLeafState::Relationship(..) => {}
        }
    }
    balances
}

/// One row of a device's economic leaf cache: the leaf key, the leaf value,
/// and the canonical bytes of the state that value hashes.
pub type LeafRow = ([u8; 32], [u8; 32], Vec<u8>);

/// Why a leaf cache is not the tree of the root it is offered for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LeafCacheError {
    /// A row's bytes are not a canonical leaf state.
    RowDoesNotDecode {
        key: [u8; 32],
        why: crate::ccb::decode::DecodeError,
    },
    /// A state has no canonical bytes, so it has no leaf value.
    StateHasNoBytes {
        key: [u8; 32],
        why: crate::ccb::CcbError,
    },
    /// A row's value is not the hash of the state its bytes decode to.
    RowIsNotItsState { key: [u8; 32] },
    /// The rows do not recompute the root.
    DoesNotRecomputeTheRoot {
        root: [u8; 32],
        recomputed: [u8; 32],
    },
}

impl core::fmt::Display for LeafCacheError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let id = crate::utils::text_id::encode_base32_crockford;
        match self {
            Self::RowDoesNotDecode { key, why } => write!(
                f,
                "the leaf cache row at {} is not a canonical leaf state: {why:?}",
                id(key)
            ),
            Self::StateHasNoBytes { key, why } => write!(
                f,
                "the state at {} has no canonical bytes: {why:?}",
                id(key)
            ),
            Self::RowIsNotItsState { key } => write!(
                f,
                "the leaf cache row at {} holds a value that is not its state's",
                id(key)
            ),
            Self::DoesNotRecomputeTheRoot { root, recomputed } => write!(
                f,
                "the leaf cache does not recompute the root {}: it gives {}",
                id(root),
                id(recomputed)
            ),
        }
    }
}

impl std::error::Error for LeafCacheError {}

/// `rows` as a tree, each row bound to the state its bytes decode to, and
/// refused unless the tree recomputes `root`. The states come back in the
/// rows' order. The one place a leaf cache becomes a tree, for the producer
/// ([`ValidatedEconomicRoot::admitted_tree`]) and for a resolved SoFi
/// position (`sofi::lineage::ResolvedAdvance::installed_leaves`).
pub(crate) fn tree_of_rows(
    rows: &[LeafRow],
    root: &[u8; 32],
) -> Result<(crate::economic::tree::EconomicSmt, Vec<EconomicLeafState>), LeafCacheError> {
    let mut tree = crate::economic::tree::EconomicSmt::new();
    let mut states = Vec::with_capacity(rows.len());
    for (key, value, ccb) in rows {
        let state = crate::economic::decode::decode_leaf_state(ccb)
            .map_err(|why| LeafCacheError::RowDoesNotDecode { key: *key, why })?;
        let state_value = state
            .leaf_value()
            .map_err(|why| LeafCacheError::StateHasNoBytes { key: *key, why })?;
        if state_value != *value {
            return Err(LeafCacheError::RowIsNotItsState { key: *key });
        }
        tree.insert(*key, *value);
        states.push(state);
    }
    let recomputed = tree.root();
    if recomputed != *root {
        return Err(LeafCacheError::DoesNotRecomputeTheRoot {
            root: *root,
            recomputed,
        });
    }
    Ok((tree, states))
}

/// The producer's tree at a validated root, and the balances a write set
/// starts from: what [`ValidatedEconomicRoot::admitted_tree`] binds to the
/// root. A producer builds on it and computes no root of its own.
#[derive(Debug, Clone)]
pub struct AdmittedTree {
    root: ValidatedEconomicRoot,
    tree: crate::economic::tree::EconomicSmt,
    balances: std::collections::BTreeMap<[u8; 32], u64>,
}

impl AdmittedTree {
    /// The validated root the tree recomputes.
    pub fn root(&self) -> &ValidatedEconomicRoot {
        &self.root
    }

    pub fn tree(&self) -> &crate::economic::tree::EconomicSmt {
        &self.tree
    }

    /// Every balance the root holds, by policy commit.
    pub fn balances(&self) -> &std::collections::BTreeMap<[u8; 32], u64> {
        &self.balances
    }

    /// The tree and the balances, for a producer whose write set advances
    /// the tree from here.
    pub fn into_parts(
        self,
    ) -> (
        crate::economic::tree::EconomicSmt,
        std::collections::BTreeMap<[u8; 32], u64>,
    ) {
        (self.tree, self.balances)
    }
}

/// The claim Core accepted at one position of one trader's lineage, by the
/// digest of its exact envelope (`ClaimRef_p`, SoFi §16). A setup's
/// `claim_ref` is checked against this (SoFi Amendment S9).
///
/// Verifier-derived, like [`ValidatedEconomicRoot`]: [`advance_validated`]
/// produces one for an ordinary position, `sofi::lineage::advance_resolved`
/// for a SoFi position, and [`Self::rehydrate_from_admitted_store`] for this
/// device's own admitted position. There is no other constructor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AcceptedClaim {
    genesis: [u8; 32],
    device_id: [u8; 32],
    economic_position: u64,
    claim_ref: [u8; 32],
}

impl AcceptedClaim {
    /// Rehydrate THIS DEVICE'S OWN accepted claim from its admitted store,
    /// on exactly the terms of
    /// [`ValidatedEconomicRoot::rehydrate_from_admitted_store`]: a coordinate
    /// this device validated and recorded, never a peer's and never anything
    /// read from a network. An unresolved position was registered but never
    /// accepted, so it yields none.
    pub fn rehydrate_from_admitted_store(
        genesis: [u8; 32],
        device_id: [u8; 32],
        admitted: AdmittedEconomicPosition,
    ) -> Result<Self, PredecessorHasNotSelected> {
        match admitted {
            AdmittedEconomicPosition::SingleRoot {
                economic_position,
                claim_ref,
                ..
            }
            | AdmittedEconomicPosition::ResolvedSofi {
                economic_position,
                claim_ref,
                ..
            } => Ok(Self {
                genesis,
                device_id,
                economic_position,
                claim_ref,
            }),
            AdmittedEconomicPosition::UnresolvedSofi {
                economic_position,
                fulfillment_id,
                ..
            } => Err(PredecessorHasNotSelected {
                economic_position,
                fulfillment_id,
            }),
        }
    }

    /// A claim at any coordinate, for a test's resolver to answer with.
    #[cfg(test)]
    pub(crate) fn at_coordinate_for_test(
        genesis: [u8; 32],
        device_id: [u8; 32],
        economic_position: u64,
        claim_ref: [u8; 32],
    ) -> Self {
        Self::from_resolved_sofi_position(genesis, device_id, economic_position, claim_ref)
    }

    /// The SoFi counterpart, for a position whose claim is `C_q`. **Only
    /// `sofi::lineage::advance_resolved` may call this**, for the same reason
    /// as [`ValidatedEconomicRoot::from_resolved_sofi_position`].
    pub(crate) fn from_resolved_sofi_position(
        genesis: [u8; 32],
        device_id: [u8; 32],
        economic_position: u64,
        claim_ref: [u8; 32],
    ) -> Self {
        Self {
            genesis,
            device_id,
            economic_position,
            claim_ref,
        }
    }

    pub fn genesis(&self) -> [u8; 32] {
        self.genesis
    }

    pub fn device_id(&self) -> [u8; 32] {
        self.device_id
    }

    pub fn economic_position(&self) -> u64 {
        self.economic_position
    }

    pub fn claim_ref(&self) -> [u8; 32] {
        self.claim_ref
    }
}

/// What [`advance_validated`] establishes at the registered position: the
/// validated root, the credits it funded, and the claim it accepted.
#[derive(Debug, Clone)]
pub struct ValidatedAdvance {
    pub root: ValidatedEconomicRoot,
    pub funded: Vec<FundedCredit>,
    pub claim: AcceptedClaim,
    /// The EK steps the credits' acceptance checks fetched and verified: a
    /// verifier records them once the step passes whole (SA-93).
    pub ek_steps: Vec<crate::economic::peer_acceptance::VerifiedEkStep>,
}

/// The device's own admitted position, as the durable store records it.
///
/// A bare `(position, root)` pair cannot express a conditional position, which
/// is exactly why one was dangerous: something has to be written in the root
/// column, and whatever is written becomes indistinguishable from a selected
/// root. The kind travels with the coordinate so the distinction survives a
/// restart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdmittedEconomicPosition {
    /// An ordinary position. Its root is the one the register holds, in the
    /// claim whose envelope digest is `claim_ref`.
    SingleRoot {
        economic_position: u64,
        economic_root: [u8; 32],
        claim_ref: [u8; 32],
        /// The entry digest of the claim's exact envelope: what the next
        /// claim names as its parent.
        claim_entry: [u8; 32],
    },
    /// A conditional SoFi position whose route resolved and selected a root.
    /// Realized selects `realize_root`; Void selects the predecessor's root.
    /// Either way exactly one root is usable, and it is this one.
    ResolvedSofi {
        economic_position: u64,
        selected_root: [u8; 32],
        fulfillment_id: [u8; 32],
        /// The digest of the position's conditional claim `C_q`.
        claim_ref: [u8; 32],
        /// The entry digest of what holds the position's root cell: what the
        /// next claim names as its parent.
        claim_entry: [u8; 32],
    },
    /// A conditional SoFi position that has not resolved. It commits two roots
    /// and has selected neither, so nothing descends from it.
    UnresolvedSofi {
        economic_position: u64,
        fulfillment_id: [u8; 32],
        realize_root: [u8; 32],
        void_root: [u8; 32],
    },
}

/// The predecessor is a conditional position that has selected no root.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PredecessorHasNotSelected {
    pub economic_position: u64,
    pub fulfillment_id: [u8; 32],
}

impl core::fmt::Display for PredecessorHasNotSelected {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "the admitted position {} is conditional on fulfillment {} and has selected \
             no root: nothing descends from it until the route resolves",
            self.economic_position,
            crate::utils::text_id::encode_base32_crockford(&self.fulfillment_id)
        )
    }
}

impl std::error::Error for PredecessorHasNotSelected {}

impl AdmittedEconomicPosition {
    pub fn economic_position(&self) -> u64 {
        match self {
            Self::SingleRoot {
                economic_position, ..
            }
            | Self::ResolvedSofi {
                economic_position, ..
            }
            | Self::UnresolvedSofi {
                economic_position, ..
            } => *economic_position,
        }
    }

    /// What the fence must decide about this position as a PARENT.
    ///
    /// The mapping is the whole point of carrying the kind: a resolved
    /// conditional position parents exactly its selected root, an unresolved
    /// one parents nothing, and an ordinary position is unconstrained.
    pub fn predecessor_claim(&self) -> crate::sofi::lineage::PredecessorClaim {
        use crate::sofi::lineage::PredecessorClaim;
        match self {
            Self::SingleRoot { .. } => PredecessorClaim::SingleRoot,
            Self::ResolvedSofi { selected_root, .. } => PredecessorClaim::ConditionalResolved {
                selected_root: *selected_root,
            },
            Self::UnresolvedSofi { .. } => PredecessorClaim::ConditionalUnresolved,
        }
    }
}

/// What the device currently holds, as observed by the activating device
/// itself.
///
/// Every field is a reason activation might be refused. A device that cannot
/// answer one of these has not established that it holds nothing, and
/// defaulting an unknown to "empty" would be assuming exactly the thing being
/// checked — so the caller must state both.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EconomicActivationSnapshot {
    pub online_balances_empty: bool,
    pub outstanding_offline_allocation: bool,
}

impl EconomicActivationSnapshot {
    /// The snapshot of a genuinely fresh identity.
    pub fn fresh() -> Self {
        Self {
            online_balances_empty: true,
            outstanding_offline_allocation: false,
        }
    }

    /// What `head` held at its activation point while its FIRST economic
    /// admission is pending: the head less exactly that admission's own
    /// transition, as `first`, the admission's frozen witness, states it.
    ///
    /// The activation point is the head the first admission was built on, and
    /// once the admission is locally accepted that is no longer the head: the
    /// advance and the pending admission commit in one transaction, so an
    /// admission held at any later step (its evidence not yet stored, its
    /// claim not yet final) leaves its own credit on the head, fenced. Asking
    /// whether the head as it stands holds value counts that credit as value
    /// held before position 0, and refuses the one transition that roots the
    /// lineage.
    ///
    /// From the activation root every mutation of `first` inserts a leaf, and
    /// each balance leaf it inserts is a credit the advance applied, so taking
    /// those credits off the head gives back the head the admission was built
    /// on. Activation is not loosened: whatever the head holds that the first
    /// admission did not credit was held at the activation point, and
    /// [`activate`] refuses it. An outstanding allocation is read off the head
    /// as it stands, because a DSM-backed admission moves none.
    ///
    /// `first` is taken only as the pending admission's own witness: its
    /// operation digest and post-root are the admission's, and its mutations
    /// verify from the activation root under this head's identity.
    pub fn before_first_admission(
        head: &DeviceState,
        first: &EconomicTransitionWitness,
    ) -> Result<Self, ActivationPointUnreadable> {
        let pending = head
            .pending_economic_admission()
            .ok_or(ActivationPointUnreadable::NothingPending)?;
        let activation_root = empty_economic_root();
        let not_first = || ActivationPointUnreadable::NotAFirstAdmission {
            economic_position: pending.economic_position,
        };
        // Only a DSM-backed admission can be a device's first: an offline load
        // debits an online balance the activation root does not hold, an
        // unload moves an allocation activation refuses, and a conditional
        // position right after the activation root is Invalid.
        if pending.kind != PendingAdmissionKind::DsmBacked
            || pending.economic_position != 1
            || pending.pre_economic_root != activation_root
        {
            return Err(not_first());
        }
        let coords = pending.acceptance().ok_or_else(not_first)?;
        if first.pre_economic_root != activation_root
            || first.operation_digest != pending.operation_digest
            || first.post_economic_root != coords.post_economic_root
        {
            return Err(ActivationPointUnreadable::WitnessOfAnotherTransition);
        }
        verify_mutation_sequence(
            &first.mutation_sequence(),
            &head.genesis_digest(),
            &head.devid(),
        )
        .map_err(ActivationPointUnreadable::WitnessDoesNotVerify)?;

        let mut held = head.balances_snapshot().clone();
        for mutation in &first.mutations {
            if let Some(EconomicLeafState::Balance(credit)) = &mutation.post_state {
                let rest = held
                    .get(&credit.policy_commit)
                    .and_then(|amount| amount.checked_sub(credit.amount))
                    .ok_or(ActivationPointUnreadable::CreditNotOnHead {
                        policy_commit: credit.policy_commit,
                    })?;
                // The advance removes a balance that reaches zero, so the
                // credit that created an entry takes the entry back with it.
                if rest == 0 {
                    held.remove(&credit.policy_commit);
                } else {
                    held.insert(credit.policy_commit, rest);
                }
            }
        }
        Ok(Self {
            online_balances_empty: held.is_empty(),
            outstanding_offline_allocation: head.holds_offline_value(),
        })
    }
}

/// Why the activation point of a device with a pending first admission could
/// not be read off its head and that admission's witness.
///
/// Each is incoherent local state, never a verdict about value: the head, the
/// pending admission and its frozen witness are written together.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActivationPointUnreadable {
    /// The head carries no pending admission: its activation point, if it has
    /// not activated, is the head itself.
    NothingPending,
    /// The pending admission is not a locally accepted, DSM-backed admission
    /// at position 1 on the activation root.
    NotAFirstAdmission { economic_position: u64 },
    /// The witness names another operation, another post-root, or a pre-root
    /// that is not the activation root.
    WitnessOfAnotherTransition,
    /// The witness's mutations do not verify from the activation root under
    /// the head's identity.
    WitnessDoesNotVerify(EconomicWitnessError),
    /// The head does not hold a credit the first admission made.
    CreditNotOnHead { policy_commit: [u8; 32] },
}

impl core::fmt::Display for ActivationPointUnreadable {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NothingPending => write!(
                f,
                "the head carries no pending admission: its activation point is the head itself"
            ),
            Self::NotAFirstAdmission { economic_position } => write!(
                f,
                "the pending admission at position {economic_position} is not a first admission \
                 (a locally accepted, DSM-backed admission at position 1 on the activation root)"
            ),
            Self::WitnessOfAnotherTransition => write!(
                f,
                "the witness is not the pending first admission's: it names another operation, \
                 another post-root, or a pre-root other than the activation root"
            ),
            Self::WitnessDoesNotVerify(e) => write!(
                f,
                "the pending first admission's witness does not verify from the activation \
                 root: {e}"
            ),
            Self::CreditNotOnHead { policy_commit } => write!(
                f,
                "the head does not hold the credit of {} its pending first admission made",
                crate::utils::text_id::encode_base32_crockford(policy_commit)
            ),
        }
    }
}

impl std::error::Error for ActivationPointUnreadable {}

/// Why a device may not activate an economic lineage at the empty root.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UnsupportedLegacyEconomicState {
    pub snapshot: EconomicActivationSnapshot,
}

impl core::fmt::Display for UnsupportedLegacyEconomicState {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "cannot activate an economic lineage on a device that already holds value \
             (balances_empty={}, outstanding_allocation={}): \
             calling the current holdings position 0 would let the device assert its own opening \
             balances, which is self-rooting at the base of the lineage. Beta: use a fresh \
             identity. A migration protocol is future work and must never be an implicit snapshot",
            self.snapshot.online_balances_empty, self.snapshot.outstanding_offline_allocation
        )
    }
}

impl std::error::Error for UnsupportedLegacyEconomicState {}

/// What the claim at position 1 names as its `parent_claim_ref`: no claim
/// holds the activation root, so its parent is the entry digest of the
/// canonical empty root itself, which every verifier derives identically and
/// no claim's bytes give.
pub fn activation_parent() -> [u8; 32] {
    crate::storage_cell::entry_digest(&empty_economic_root())
}

/// The ONLY way to obtain a `ValidatedEconomicRoot`.
///
/// Succeeds exactly when the device holds nothing, and yields position 0 at
/// the canonical empty root — a value every verifier derives identically
/// without being told it.
pub fn activate(
    snapshot: EconomicActivationSnapshot,
) -> Result<ValidatedEconomicRoot, UnsupportedLegacyEconomicState> {
    let clean = snapshot.online_balances_empty && !snapshot.outstanding_offline_allocation;
    if !clean {
        return Err(UnsupportedLegacyEconomicState { snapshot });
    }
    Ok(ValidatedEconomicRoot {
        economic_position: 0,
        economic_root: empty_economic_root(),
        claim_entry: activation_parent(),
    })
}

/// A verified DSM-successor acceptance: the exact operation the successor
/// carried and the successor's chain-state commitment.
///
/// Private fields, and built only from a
/// [`VerifiedDsmSuccessor`](crate::economic::successor_evidence::VerifiedDsmSuccessor),
/// which only the verifier makes: the exact `C_dsm+` / `sigma_dsm` evidence at
/// `evidence_addr` was checked and carries `verified_operation` and commits
/// `c_dsm_plus`, which is what the v2 economic operation id binds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptedDsmSuccessor {
    verified_operation: crate::types::operations::Operation,
    operation_digest: [u8; 32],
    c_dsm_plus: [u8; 32],
    /// The successor's parent tip from the verified evidence preimage —
    /// with `c_dsm_plus` this is the successor's own `(parent, tip)` pair,
    /// the value acceptance-evidence verification binds the countersigned
    /// B-side pair to.
    embedded_parent: [u8; 32],
    evidence_addr: [u8; 32],
}

/// A verified offline-boundary acceptance: the boundary its body folds to, and
/// the address of the exact body bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AcceptedOfflineBoundary {
    verified: crate::economic::offline_boundary::VerifiedOfflineBoundary,
    evidence_addr: [u8; 32],
}

/// A substrate acceptance the caller has **verified** — TYPED, because the
/// two substrates prove different things and the manifest states which one an
/// admission used. `advance_validated` requires SAME-KIND equality with the
/// manifest's substrate slot; erasing the kind here would let a DSM successor
/// validate against a manifest naming an offline boundary (or vice versa)
/// whenever the digests happened to agree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AcceptedSubstrate {
    // Boxed, both: the successor arm carries the verified operation (~500B)
    // and the boundary arm the verified boundary's roots; unboxed, every
    // substrate would be the size of the largest.
    DsmSuccessor(Box<AcceptedDsmSuccessor>),
    OfflineBoundary(Box<AcceptedOfflineBoundary>),
}

impl AcceptedSubstrate {
    /// The successor `verify_dsm_successor_evidence` established, at the
    /// address of its exact bytes. `VerifiedDsmSuccessor` has no other
    /// constructor, so the successor cannot be asserted here.
    pub fn from_verified_dsm_successor(
        verified: crate::economic::successor_evidence::VerifiedDsmSuccessor,
    ) -> Self {
        Self::DsmSuccessor(Box::new(AcceptedDsmSuccessor {
            operation_digest: verified.operation_digest(),
            c_dsm_plus: verified.c_dsm_plus(),
            embedded_parent: verified.embedded_parent(),
            evidence_addr: verified.evidence_addr(),
            verified_operation: verified.into_operation(),
        }))
    }

    /// The boundary body `OfflineBoundaryBody::verify` established, at the
    /// address of its exact bytes. `VerifiedOfflineBoundary` has no other
    /// constructor, so the boundary cannot be asserted here.
    pub fn from_verified_offline_boundary(
        verified: crate::economic::offline_boundary::VerifiedOfflineBoundary,
        evidence_addr: [u8; 32],
    ) -> Self {
        Self::OfflineBoundary(Box::new(AcceptedOfflineBoundary {
            verified,
            evidence_addr,
        }))
    }

    /// The verified offline boundary, for an offline-boundary substrate.
    pub fn offline_boundary(
        &self,
    ) -> Option<&crate::economic::offline_boundary::VerifiedOfflineBoundary> {
        match self {
            Self::DsmSuccessor(_) => None,
            Self::OfflineBoundary(b) => Some(&b.verified),
        }
    }

    pub fn operation_digest(&self) -> [u8; 32] {
        match self {
            Self::DsmSuccessor(s) => s.operation_digest,
            Self::OfflineBoundary(b) => b.verified.operation_digest(),
        }
    }

    pub fn evidence_addr(&self) -> [u8; 32] {
        match self {
            Self::DsmSuccessor(s) => s.evidence_addr,
            Self::OfflineBoundary(b) => b.evidence_addr,
        }
    }

    /// The accepted DSM successor's own `(embedded_parent, C_dsm+)` pair —
    /// what an acceptance bundle's countersigned B-side pair must equal.
    /// `None` for an offline boundary (which can consume no peer debit).
    pub fn dsm_successor_pair(&self) -> Option<([u8; 32], [u8; 32])> {
        match self {
            Self::DsmSuccessor(s) => Some((s.embedded_parent, s.c_dsm_plus)),
            Self::OfflineBoundary(_) => None,
        }
    }

    /// The exact operation the VERIFIED substrate carried — the provenance
    /// context's one source for operation-level facts (0x0026 reads the
    /// settle's `c_n`/`x`/amounts from it). `None` for an offline boundary.
    pub fn dsm_verified_operation(&self) -> Option<&crate::types::operations::Operation> {
        match self {
            Self::DsmSuccessor(s) => Some(&s.verified_operation),
            Self::OfflineBoundary(_) => None,
        }
    }
}

/// Why a registered root is not a validated successor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EconomicValidationError {
    /// The witness does not start from the validated predecessor.
    PreRootIsNotThePredecessor {
        predecessor: [u8; 32],
        witness_pre: [u8; 32],
    },
    /// The registered claim names a parent claim other than the one holding
    /// the predecessor's root cell ([`activation_parent`] after the
    /// activation root).
    ParentClaimIsNotThePredecessors {
        predecessor: [u8; 32],
        named: [u8; 32],
    },
    /// The registration is not for the next position.
    PositionIsNotSuccessor { previous: u64, registered: u64 },
    /// The registered claim names another trader than the lineage under
    /// validation.
    RegisteredClaimNamesAnotherTrader,
    /// A `SofiSetup` names a predecessor position that is not the one its
    /// transition actually extends (F1: `p` is the position `ClaimRef_p`
    /// names, and the setup lands at `p + 1`).
    SetupPositionIsNotThePredecessor { body: u64, predecessor: u64 },
    /// A `SofiSetup`'s `R_T^setup` is not the root its own transition
    /// produces.
    ///
    /// The field is DERIVED, never asserted: it is the trader economic root
    /// after the P15-6 absent→`h⁰` insertion is applied to the root the
    /// parent claim names. Without this equality a correctly signed first
    /// setup could put ANY 32 bytes there, and the index would then pin a `ρ`
    /// committing them forever — the uniqueness rule would hold over a value
    /// nothing had checked.
    SetupRootIsNotTheDerivedRoot { body: [u8; 32], derived: [u8; 32] },
    /// The registered root and the witness disagree about the result.
    RegisteredRootDiffersFromWitness {
        registered: [u8; 32],
        witness: [u8; 32],
    },
    /// The mutations do not produce the claimed post-root.
    Transition(EconomicWitnessError),
    /// The accepted substrate and the witness describe DIFFERENT operations.
    OperationDigestMismatch {
        substrate: [u8; 32],
        witness: [u8; 32],
    },
    /// The witness names an economic operation id that is not the v2 identity
    /// of the accepted successor (`H(G ‖ DevID ‖ C_dsm+)`).
    EconomicOperationIdMismatch {
        expected: [u8; 32],
        witness: [u8; 32],
    },
    /// The accepted substrate and the manifest's substrate slot are different
    /// KINDS (DSM successor vs offline boundary).
    SubstrateKindMismatch,
    /// Same kind, but the manifest names different substrate evidence than
    /// the acceptance actually used.
    SubstrateEvidenceMismatch {
        manifest: [u8; 32],
        accepted: [u8; 32],
    },
    /// The witness names an economic operation id that is not the identity
    /// of the verified offline boundary.
    OfflineBoundaryIdMismatch {
        expected: [u8; 32],
        witness: [u8; 32],
    },
    /// The witness is not the exact economic effect of the accepted
    /// operation.
    WriteSet(crate::economic::write_set::WriteSetError),
    /// The registration names a manifest other than the one supplied.
    ManifestAddrMismatch {
        registered: [u8; 32],
        computed: [u8; 32],
    },
    /// The manifest or its provenance index is malformed.
    Manifest(crate::ccb::CcbError),
    /// A credit in this transition is not funded.
    Provenance(ProvenanceError),
}

impl core::fmt::Display for EconomicValidationError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::PreRootIsNotThePredecessor { .. } => write!(
                f,
                "economic validation: the witness does not start from the validated predecessor"
            ),
            Self::ParentClaimIsNotThePredecessors { .. } => write!(
                f,
                "economic validation: the claim names a parent claim other than the \
                 predecessor's"
            ),
            Self::SetupPositionIsNotThePredecessor { body, predecessor } => write!(
                f,
                "economic validation: setup names predecessor position {body} but extends \
                 {predecessor} — `p` is the position the parent claim names, and the setup \
                 lands at p + 1"
            ),
            Self::SetupRootIsNotTheDerivedRoot { .. } => write!(
                f,
                "economic validation: the setup's R_T^setup is not the root its own \
                 transition produces — the field is DERIVED from the parent root by the \
                 P15-6 absent→h⁰ insertion, never asserted by the body"
            ),
            Self::RegisteredClaimNamesAnotherTrader => write!(
                f,
                "economic validation: the registered claim names another trader than the \
                 lineage under validation"
            ),
            Self::PositionIsNotSuccessor {
                previous,
                registered,
            } => write!(
                f,
                "economic validation: registration is at position {registered}, which is not the \
                 successor of {previous}"
            ),
            Self::RegisteredRootDiffersFromWitness { .. } => write!(
                f,
                "economic validation: the registered root and the witness disagree about the \
                 result of the transition"
            ),
            Self::Transition(e) => write!(f, "economic validation: {e}"),
            Self::OperationDigestMismatch { .. } => write!(
                f,
                "economic validation: the accepted substrate and the economic transition bind \
                 DIFFERENT operation digests — each is individually valid and the pair describes \
                 two different operations"
            ),
            Self::EconomicOperationIdMismatch { .. } => write!(
                f,
                "economic validation: the witness's economic operation id is not the v2 \
                 identity of the accepted successor — it names WHICH successor performed the \
                 operation, and this witness names a different one"
            ),
            Self::SubstrateKindMismatch => write!(
                f,
                "economic validation: the accepted substrate and the manifest's substrate slot \
                 are different kinds"
            ),
            Self::SubstrateEvidenceMismatch { .. } => write!(
                f,
                "economic validation: the manifest names different substrate evidence than the \
                 acceptance actually used — the evidence DAG would no longer be the evidence"
            ),
            Self::OfflineBoundaryIdMismatch { .. } => write!(
                f,
                "economic validation: the witness's economic operation id is not the identity \
                 of the offline boundary its substrate verifies to"
            ),
            Self::WriteSet(e) => write!(f, "economic validation: {e}"),
            Self::ManifestAddrMismatch { .. } => write!(
                f,
                "economic validation: the registration names a different admission manifest than \
                 the one supplied"
            ),
            Self::Manifest(e) => write!(f, "economic validation: manifest: {e}"),
            Self::Provenance(e) => write!(f, "economic validation: {e}"),
        }
    }
}

impl std::error::Error for EconomicValidationError {}

/// Advance a validated root by one position.
///
/// `genesis` and `device_id` must be the **authenticated** identity whose tree
/// this is, from authority resolution — never taken from the objects being
/// validated, since every leaf key binds them.
// Each argument is a SEPARATE authenticated input to the conjunctive predicate
// — predecessor, registration, manifest, witness, substrate acceptance,
// provenance resolver, and the two identity components. Bundling any of them
// to satisfy the arity lint would hide which facts the caller must establish
// independently.
#[allow(clippy::too_many_arguments)]
pub fn advance_validated(
    previous: &ValidatedEconomicRoot,
    registered: &RegisteredEconomicRoot,
    manifest: &EconomicAdmissionManifest,
    witness: &EconomicTransitionWitness,
    accepted: &AcceptedSubstrate,
    resolver: &dyn ProvenanceResolver,
    genesis: &[u8; 32],
    device_id: &[u8; 32],
    // From the AUTHENTICATED Genesis v3 — recovered by recomputation, never
    // taken from the claimant beside the claim.
    network_id: &[u8],
    // The P0–P6-proven authority key. Provenance arms that verify signed
    // claims bind against THIS, because storage-node bearer attribution is
    // not the cryptographic identity binding.
    proven_ak: &[u8],
) -> Result<ValidatedAdvance, EconomicValidationError> {
    if registered.trader_genesis() != *genesis || registered.trader_devid() != *device_id {
        return Err(EconomicValidationError::RegisteredClaimNamesAnotherTrader);
    }
    if previous.economic_root != witness.pre_economic_root {
        return Err(EconomicValidationError::PreRootIsNotThePredecessor {
            predecessor: previous.economic_root,
            witness_pre: witness.pre_economic_root,
        });
    }
    // The rolling commitment: the signed claim names the exact claim holding
    // the predecessor's root cell, so its signature covers that claim and,
    // through it, every earlier one.
    if registered.parent_claim_ref() != previous.claim_entry {
        return Err(EconomicValidationError::ParentClaimIsNotThePredecessors {
            predecessor: previous.claim_entry,
            named: registered.parent_claim_ref(),
        });
    }
    if registered.economic_position() != previous.economic_position.saturating_add(1) {
        return Err(EconomicValidationError::PositionIsNotSuccessor {
            previous: previous.economic_position,
            registered: registered.economic_position(),
        });
    }
    if registered.post_economic_root() != witness.post_economic_root {
        return Err(EconomicValidationError::RegisteredRootDiffersFromWitness {
            registered: registered.post_economic_root(),
            witness: witness.post_economic_root,
        });
    }
    // The clause that stops a valid successor being paired with a valid
    // transition for a DIFFERENT operation. For a DSM successor the digest is
    // DERIVED from the verified operation bytes inside the constructor, so
    // this equality reaches back to the operation itself.
    if accepted.operation_digest() != witness.operation_digest {
        return Err(EconomicValidationError::OperationDigestMismatch {
            substrate: accepted.operation_digest(),
            witness: witness.operation_digest,
        });
    }
    // SAME-KIND substrate binding: the manifest's substrate slot must name
    // the kind AND the exact evidence the acceptance used. Without this, a
    // caller validates one authenticated successor while the registered
    // manifest names a different evidence object — the transition might pass
    // on coinciding digests, but the evidence DAG would no longer be the
    // evidence actually used.
    match (accepted, &manifest.substrate) {
        (
            AcceptedSubstrate::DsmSuccessor(s),
            crate::economic::claim::AdmissionSubstrate::DsmSuccessor { evidence_addr },
        ) => {
            if *evidence_addr != s.evidence_addr {
                return Err(EconomicValidationError::SubstrateEvidenceMismatch {
                    manifest: *evidence_addr,
                    accepted: s.evidence_addr,
                });
            }
            // v2 operation identity: the witness must name THIS successor,
            // not merely this operation. Two successors can carry
            // byte-identical operations; `C_dsm+` is what tells them apart,
            // and `consumed_source.consumer_economic_operation_id` depends
            // on it being told apart.
            let expected = crate::economic::admission::dsm_economic_operation_id(
                genesis,
                device_id,
                &s.c_dsm_plus,
            );
            if expected != witness.economic_operation_id {
                return Err(EconomicValidationError::EconomicOperationIdMismatch {
                    expected,
                    witness: witness.economic_operation_id,
                });
            }
            // The operation ↔ write-set binding: the mutations must be the
            // EXACT semantic effect of the verified operation — no missing
            // mutation, no extra mutation, exact asset, exact amount, exact
            // role, exact source kind. Everything else here proves the write
            // set internally consistent and funded; THIS proves it is the
            // write set of this operation.
            crate::economic::write_set::verify_operation_write_set(
                &s.verified_operation,
                genesis,
                device_id,
                witness,
                registered.economic_position(),
            )
            .map_err(EconomicValidationError::WriteSet)?;
        }
        (
            AcceptedSubstrate::OfflineBoundary(b),
            crate::economic::claim::AdmissionSubstrate::OfflineBoundary { evidence_addr },
        ) => {
            if *evidence_addr != b.evidence_addr {
                return Err(EconomicValidationError::SubstrateEvidenceMismatch {
                    manifest: *evidence_addr,
                    accepted: b.evidence_addr,
                });
            }
            // The boundary's identity is hashed from the roots it starts
            // from; the witness must name exactly that boundary.
            if b.verified.operation_id() != witness.economic_operation_id {
                return Err(EconomicValidationError::OfflineBoundaryIdMismatch {
                    expected: b.verified.operation_id(),
                    witness: witness.economic_operation_id,
                });
            }
            // The boundary ↔ write-set binding: a load is its exact debit,
            // an unload its exact credit funded by the offline debit, and the
            // consumption of that debit.
            crate::economic::write_set::verify_boundary_write_set(
                &b.verified,
                genesis,
                device_id,
                witness,
            )
            .map_err(EconomicValidationError::WriteSet)?;
        }
        _ => return Err(EconomicValidationError::SubstrateKindMismatch),
    }
    let computed = manifest.addr().map_err(EconomicValidationError::Manifest)?;
    if registered.admission_manifest_addr() != computed {
        return Err(EconomicValidationError::ManifestAddrMismatch {
            registered: registered.admission_manifest_addr(),
            computed,
        });
    }
    verify_manifest_provenance_index(manifest, witness)
        .map_err(EconomicValidationError::Manifest)?;

    let derived = verify_mutation_sequence(&witness.mutation_sequence(), genesis, device_id)
        .map_err(EconomicValidationError::Transition)?;

    // F1: `R_T^setup` IS THE ROOT THIS TRANSITION PRODUCES, and `p` is the
    // position it extends.
    //
    // `derived` comes from the verified mutation sequence, so comparing
    // against it is comparing against the root the P15-6 absent→`h⁰`
    // insertion actually yields from the predecessor — which is exactly the
    // normative relation, with nothing taken on the body's word. The
    // predecessor root is `previous.economic_root()`, the root the parent
    // claim names, and the setup lands at `p + 1`.
    //
    // `ClaimRef_p` is checked by `SetupValid` against the claim this
    // verifier accepted at `p` (SoFi Amendment S9); `p` and `R_T^setup` need
    // no such evidence, so they are established here.
    if let Some(crate::types::operations::Operation::SofiSetup { setup_body, .. }) =
        accepted.dsm_verified_operation()
    {
        let body = crate::sofi::wire::SofiSetupBody::decode(setup_body).map_err(|_| {
            EconomicValidationError::WriteSet(
                crate::economic::write_set::WriteSetError::MalformedVaultOperation {
                    detail: "a setup body that is not canonical has no write set",
                },
            )
        })?;
        if body.position() != previous.economic_position() {
            return Err(EconomicValidationError::SetupPositionIsNotThePredecessor {
                body: body.position(),
                predecessor: previous.economic_position(),
            });
        }
        if *body.setup_root() != derived {
            return Err(EconomicValidationError::SetupRootIsNotTheDerivedRoot {
                body: *body.setup_root(),
                derived,
            });
        }
    }

    // Conjunctive with everything above: the write set is closed AND every
    // credit in it is funded. Checked last because it is the most expensive
    // and the cheap structural clauses should reject first.
    // The canonical register set for the claimant's network, resolved
    // FAIL-CLOSED: an unknown network refuses rather than defaulting, and a
    // winning claim naming any other set is foreign whatever its bytes say.
    let profile =
        crate::economic::register::resolve_root_register_profile(network_id).map_err(|e| {
            EconomicValidationError::Provenance(ProvenanceError::RegisterNotResolvable(match e {
                crate::economic::register::RegisterResolutionError::UnknownNetwork { .. } => {
                    "no register profile for the claimant's network"
                }
                _ => "register profile not derivable",
            }))
        })?;
    // The set id is a function of `(member_id, register_incarnation_id)`
    // pairs, so it is re-derived from what the resolver offers and refused
    // unless the membership is exactly this network's. The resolver supplies
    // candidates; this is where they stop being taken on trust.
    let candidate = resolver
        .root_register_candidate_set(network_id)
        .map_err(|failure| {
            EconomicValidationError::Provenance(ProvenanceError::RegisterNotEstablished(failure))
        })?;
    // The candidate must re-derive the network's PINNED set id. Membership
    // alone would leave the incarnations to whatever the catalog offered.
    profile.verify_candidate(&candidate).map_err(|_| {
        EconomicValidationError::Provenance(ProvenanceError::RegisterNotResolvable(
            "the resolved register set is not this network's pinned register",
        ))
    })?;
    let canonical_set = profile.storage_set_id;
    let ctx = ProvenanceContext {
        genesis,
        device_id,
        economic_position: registered.economic_position(),
        network_id,
        proven_ak,
        canonical_storage_set_id: canonical_set,
        substrate_b_pair: accepted.dsm_successor_pair(),
        verified_operation: accepted.dsm_verified_operation(),
        offline_boundary: accepted.offline_boundary(),
    };
    let (funded, ek_steps) = verify_transition_provenance(witness, resolver, &ctx)
        .map_err(EconomicValidationError::Provenance)?;

    // The transfer and burn conjuncts (SoFi §49, DSM §61) are the write
    // set's: `verify_operation_write_set` above refuses a Transfer or Burn
    // its token's committed policy forbids, from the policy bytes the signed
    // operation carries, for every verifier of the step and for the
    // producer before its head commits (owner question 9, 2026-10-27).

    // A SoFi operation cannot reach here — `verify_operation_write_set`
    // refuses it by name above — and if it ever did, "no DLV transition"
    // would be a false statement about an operation that moves DLV
    // reserves. Each carries ITS OWN reason forward rather than one
    // borrowed from whichever arm was written first.
    if let Some(crate::types::operations::Operation::SofiFulfill { .. }) =
        accepted.dsm_verified_operation()
    {
        return Err(EconomicValidationError::WriteSet(
            crate::economic::write_set::WriteSetError::SofiWriteSetBelongsToTheResolvedPath,
        ));
    }

    Ok(ValidatedAdvance {
        root: ValidatedEconomicRoot {
            economic_position: registered.economic_position(),
            economic_root: derived,
            claim_entry: registered.claim_entry(),
        },
        funded,
        claim: AcceptedClaim {
            genesis: *genesis,
            device_id: *device_id,
            economic_position: registered.economic_position(),
            claim_ref: registered.claim_ref(),
        },
        ek_steps,
    })
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)] // test asserts; a failure here is the signal
mod admitted_position_tests {
    use super::*;
    use crate::sofi::lineage::{descendant_fence, FenceError, PredecessorClaim};

    const REALIZE: [u8; 32] = [0xA1; 32];
    const VOID: [u8; 32] = [0xB1; 32];
    const FID: [u8; 32] = [0xF1; 32];
    const CLAIM_REF: [u8; 32] = [0xC7; 32];

    /// A leaf cache row for `state`, under one device's keys.
    fn row(state: &EconomicLeafState) -> LeafRow {
        (
            state.leaf_key(&[0x11; 32], &[0x12; 32]),
            state.leaf_value().unwrap(),
            state.encode().unwrap(),
        )
    }

    fn balance(policy_commit: u8, amount: u64) -> EconomicLeafState {
        EconomicLeafState::Balance(
            crate::economic::state::EconomicBalanceState::new([policy_commit; 32], amount).unwrap(),
        )
    }

    /// The root `rows` recompute, computed apart from the function under test.
    fn root_of(rows: &[LeafRow]) -> [u8; 32] {
        let mut tree = crate::economic::tree::EconomicSmt::new();
        for (key, value, ..) in rows {
            tree.insert(*key, *value);
        }
        tree.root()
    }

    /// This device's position 3, admitted at `root`.
    fn admitted_at(root: [u8; 32]) -> ValidatedEconomicRoot {
        ValidatedEconomicRoot::rehydrate_from_admitted_store(AdmittedEconomicPosition::SingleRoot {
            economic_position: 3,
            economic_root: root,
            claim_ref: CLAIM_REF,
            claim_entry: crate::economic::lineage::activation_parent(),
        })
        .unwrap()
    }

    /// The cache of two balances and a SoFi relationship.
    fn cache() -> Vec<LeafRow> {
        vec![
            row(&balance(0x7A, 40)),
            row(&balance(0x7B, 9)),
            row(&EconomicLeafState::Relationship(
                crate::sofi::wire::TraderRelationshipLeaf {
                    vault_id: [0xC1; 32],
                    leaf: [0x0B; 32],
                },
            )),
        ]
    }

    /// THE PRODUCER'S TREE IS CORE'S (SoFi §2.1). The cache of an admitted
    /// root gives the tree that recomputes it and every balance it holds; the
    /// relationship leaf is in the tree and not among the balances.
    #[test]
    fn the_producer_tree_is_the_cache_of_the_admitted_root() {
        let rows = cache();
        let validated = admitted_at(root_of(&rows));
        let admitted = validated.admitted_tree(&rows).unwrap();
        assert_eq!(admitted.root(), &validated);
        assert_eq!(admitted.tree().root(), validated.economic_root());
        assert_eq!(
            admitted.balances(),
            &std::collections::BTreeMap::from([([0x7A; 32], 40), ([0x7B; 32], 9)])
        );
    }

    /// A CACHE THAT IS NOT THE ADMITTED ROOT'S BUILDS NOTHING. A balance row
    /// rewritten consistently to a larger amount, a row whose bytes are
    /// another state than its value hashes, and a row that is no state at
    /// all are each refused: a producer never starts a write set from a
    /// balance the validated root does not hold.
    /// MUTATION CONTROL: the root check removed, or the row binding removed,
    /// turns this red.
    #[test]
    fn a_leaf_cache_that_is_not_the_admitted_roots_is_refused() {
        let rows = cache();
        let root = root_of(&rows);
        let validated = admitted_at(root);

        let mut inflated = rows.clone();
        inflated[0] = row(&balance(0x7A, 4_000));
        assert!(matches!(
            validated.admitted_tree(&inflated),
            Err(LeafCacheError::DoesNotRecomputeTheRoot { root: named, .. }) if named == root
        ));

        let mut forged = rows.clone();
        forged[0].2 = balance(0x7A, 4_000).encode().unwrap();
        assert_eq!(root_of(&forged), root, "the root still recomputes");
        assert!(matches!(
            validated.admitted_tree(&forged),
            Err(LeafCacheError::RowIsNotItsState { key }) if key == rows[0].0
        ));

        let mut junk = rows.clone();
        junk[1].2 = vec![0x00, 0x01];
        assert!(matches!(
            validated.admitted_tree(&junk),
            Err(LeafCacheError::RowDoesNotDecode { key, .. }) if key == rows[1].0
        ));
    }

    /// At activation the root is the empty root: an empty cache is its tree,
    /// with nothing to spend, and a row left from anything else is refused.
    #[test]
    fn at_activation_the_producer_tree_is_empty() {
        let zero = activate(EconomicActivationSnapshot::fresh()).unwrap();
        let admitted = zero.admitted_tree(&[]).unwrap();
        assert!(admitted.balances().is_empty());
        assert_eq!(admitted.tree().root(), zero.economic_root());
        assert!(matches!(
            zero.admitted_tree(&cache()),
            Err(LeafCacheError::DoesNotRecomputeTheRoot { .. })
        ));
    }

    /// AN UNRESOLVED POSITION MINTS NOTHING, from either of its two roots.
    ///
    /// The store used to hand back a bare `(position, root)` and this returned
    /// a validated root for it unconditionally — no verifier, on the device's
    /// own say-so. A conditional position has to put SOMETHING in a root
    /// column, and whatever went there would have been laundered into
    /// "validated" on the next restart.
    #[test]
    fn no_validated_root_is_minted_from_an_unresolved_position() {
        let unresolved = AdmittedEconomicPosition::UnresolvedSofi {
            economic_position: 9,
            fulfillment_id: FID,
            realize_root: REALIZE,
            void_root: VOID,
        };
        let refusal = ValidatedEconomicRoot::rehydrate_from_admitted_store(unresolved)
            .expect_err("it has selected no root");
        assert_eq!(
            refusal,
            PredecessorHasNotSelected {
                economic_position: 9,
                fulfillment_id: FID,
            }
        );
        // Neither committed root appears in the refusal: nothing read one.
        let rendered = refusal.to_string();
        for root in [REALIZE, VOID] {
            assert!(
                !rendered.contains(&crate::utils::text_id::encode_base32_crockford(&root)),
                "a committed root leaked: {rendered}"
            );
        }
    }

    /// A RESOLVED position yields EXACTLY the selected root — the one the
    /// route chose, not the one it could have chosen.
    #[test]
    fn a_resolved_position_yields_exactly_the_selected_root() {
        for selected in [REALIZE, VOID] {
            let resolved = AdmittedEconomicPosition::ResolvedSofi {
                economic_position: 9,
                selected_root: selected,
                fulfillment_id: FID,
                claim_ref: CLAIM_REF,
                claim_entry: crate::economic::lineage::activation_parent(),
            };
            let validated = ValidatedEconomicRoot::rehydrate_from_admitted_store(resolved).unwrap();
            assert_eq!(validated.economic_root(), selected);
            assert_eq!(validated.economic_position(), 9);

            // And the fence admits a descendant on THAT root and no other.
            assert_eq!(
                descendant_fence(resolved.predecessor_claim(), &selected),
                Ok(())
            );
            let other = if selected == REALIZE { VOID } else { REALIZE };
            assert_eq!(
                descendant_fence(resolved.predecessor_claim(), &other),
                Err(FenceError::PreRootIsNotTheSelectedRoot {
                    selected,
                    descendant_pre: other,
                })
            );
        }
    }

    /// The kind decides what the position can parent, and the three answers
    /// are distinct.
    #[test]
    fn the_claim_kind_decides_what_may_descend() {
        let ordinary = AdmittedEconomicPosition::SingleRoot {
            economic_position: 9,
            economic_root: REALIZE,
            claim_ref: CLAIM_REF,
            claim_entry: crate::economic::lineage::activation_parent(),
        };
        assert_eq!(ordinary.predecessor_claim(), PredecessorClaim::SingleRoot);
        // An ordinary position is unconstrained by the fence: its own root is
        // checked by the equality the caller already performs.
        assert_eq!(
            descendant_fence(ordinary.predecessor_claim(), &VOID),
            Ok(())
        );

        let unresolved = AdmittedEconomicPosition::UnresolvedSofi {
            economic_position: 9,
            fulfillment_id: FID,
            realize_root: REALIZE,
            void_root: VOID,
        };
        assert_eq!(
            unresolved.predecessor_claim(),
            PredecessorClaim::ConditionalUnresolved
        );
        for attempt in [REALIZE, VOID] {
            assert_eq!(
                descendant_fence(unresolved.predecessor_claim(), &attempt),
                Err(FenceError::PredecessorIsUnresolved),
                "neither branch may be guessed"
            );
        }
    }
}
