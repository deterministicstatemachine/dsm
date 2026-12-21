// SPDX-License-Identifier: Apache-2.0

//! Where a resolved SoFi position joins the validated economic lineage, and
//! where a vault's genesis becomes acceptable.
//!
//! The roots a trader's lineage takes are derived here too, so the SDK never
//! computes one (SoFi §2.1): a setup body's `R_T^setup` ([`setup_body`]), and
//! the leaf cache behind a resolved position's root
//! ([`ResolvedAdvance::installed_leaves`]).
//!
//! `advance_resolved` is the ONLY new constructor of a
//! [`ValidatedEconomicRoot`] at a SoFi position (P15-10). Everything it needs
//! is either recomputed here or already validated: nothing is read out of the
//! root register and believed, because the register records what a member was
//! told, not what a verifier established.
//!
//! ## Which root the position installs
//!
//! | Resolution | Root |
//! |---|---|
//! | Realized | `P.realize_root` |
//! | Void | the predecessor's root — the lineage continues where it was |
//! | Invalid | none, ever: the lineage is terminal at `p` |
//!
//! A position whose facts are not complete is not resolved, and installs
//! nothing.
//!
//! Void installing the previous root IS "SofiVoid has zero mutations": the
//! position exists, it is terminal, and it moved nothing.

use crate::economic::lineage::{tree_of_rows, LeafCacheError, LeafRow, ValidatedEconomicRoot};
use crate::economic::state::EconomicLeafState;
use crate::economic::tree::EconomicSmt;
use crate::sofi::validation::{
    trader_balance_changes, trader_credits, trader_post_states, vault_post_states, Evidence,
    TraderBalanceChange, VaultPostState,
};
use crate::sofi::wire::{SettlementPreimage, SofiSetupBody, TraderRelationshipLeaf};
use crate::types::device_state::DeviceState;

use super::derive;
use super::facts::{Established, EstablishedFacts};
use super::resolution::{
    effect_of, resolve_position, resolve_refuted_in_hand, Incomplete, PositionEffect, Resolution,
};
use super::wire::{
    next_position, ParentClaimRef, SofiWireError, TraderFulfillmentBody, TraderPrecommitBody,
    VaultGenesisPreimage, VaultStateLeaf,
};

type D32 = [u8; 32];

/// Why a resolved position does not advance the lineage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdvanceError {
    /// `q` is not `p + 1`, or not the successor of the validated predecessor.
    PositionIsNotSuccessor {
        previous: u64,
        precommit: u64,
        fulfillment: u64,
    },
    /// The predecessor's root is not what `P` was built on (P15-2).
    PreRootIsNotThePredecessor { previous: D32, void_root: D32 },
    /// The claim registered at `K_root(p)` is not the one `P` names.
    ParentClaimMismatch,
    /// The facts handed over were established for another exercise: they
    /// name another fulfillment, or another `E`, than `(P, F)`.
    FactsAreNotThisOperation { expected: D32, facts: D32 },
    /// The facts are complete and the ladder does not resolve the position
    /// yet (Amendment S7): nothing is installed, and the caller reads again.
    FactsIncomplete(Incomplete),
    /// The position resolved Invalid: the lineage is terminal here, and no
    /// root follows it.
    LineageIsTerminal,
    /// The ladder over an in-hand refutation answered something other than
    /// Invalid. It never does (`resolve_refuted_in_hand`); stated so that a
    /// change to it is refused here rather than installed.
    RefutedYetNotTerminal,
    /// The credits of a realized position could not be derived from the
    /// evidence the verdict was reached on.
    CreditsNotDerivable,
    /// A realized position credits a token this device has not adopted.
    TokenNotAdopted { policy_commit: D32 },
    /// The balances a realized position moves could not be derived from the
    /// evidence the verdict was reached on, and validation's reason why.
    BalancesNotDerivable(crate::sofi::validation::Refusal),
    /// The state a realized position selected for a vault it moved could
    /// not be recomputed from the evidence the verdict was reached on, and
    /// validation's reason why.
    VaultStatesNotDerivable(crate::sofi::validation::Refusal),
    /// The preimage the facts were established over describes a different
    /// operation from the one being installed: its settlement does not
    /// recompute this `P`'s `E`.
    PreimageIsNotThisOperation { expected: D32, derived: D32 },
    /// A counter has no successor.
    Counter(SofiWireError),
}

impl core::fmt::Display for AdvanceError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::PositionIsNotSuccessor {
                previous,
                precommit,
                fulfillment,
            } => write!(
                f,
                "a resolved position advances p + 1 only: previous {previous}, \
                 P at {precommit}, F at {fulfillment}"
            ),
            Self::PreRootIsNotThePredecessor { .. } => {
                write!(f, "P was not built on the validated predecessor's root")
            }
            Self::ParentClaimMismatch => {
                write!(f, "the claim at K_root(p) is not the one P names")
            }
            Self::FactsAreNotThisOperation { expected, facts } => write!(
                f,
                "the facts were established for another exercise: E {} was expected, \
                 they are bound to {}",
                crate::utils::text_id::encode_base32_crockford(expected),
                crate::utils::text_id::encode_base32_crockford(facts)
            ),
            Self::FactsIncomplete(incomplete) => write!(
                f,
                "the position is not resolved yet over these facts: {incomplete:?}"
            ),
            Self::LineageIsTerminal => {
                write!(f, "the position resolved Invalid: no root follows it")
            }
            Self::RefutedYetNotTerminal => write!(
                f,
                "an exercise refuted in hand resolved to something other than Invalid: \
                 the ladder and the advance disagree, and nothing is installed"
            ),
            Self::CreditsNotDerivable => write!(
                f,
                "the credits of this realized position are not derivable from its evidence"
            ),
            Self::BalancesNotDerivable(why) => write!(
                f,
                "the balances this realized position moves are not derivable from its \
                 evidence: {why:?}"
            ),
            Self::VaultStatesNotDerivable(why) => write!(
                f,
                "the vault states this realized position selected are not derivable from \
                 its evidence: {why:?}"
            ),
            Self::TokenNotAdopted { policy_commit } => write!(
                f,
                "advance: refusing to credit token {} — this device has not adopted its \
                 policy; adoption (ADD TOKEN) must precede receipt, and a settlement that \
                 roots the token on the receiver's behalf does not satisfy it",
                crate::utils::text_id::encode_base32_crockford(policy_commit)
            ),
            Self::PreimageIsNotThisOperation { expected, derived } => write!(
                f,
                "the facts' preimage is another operation's: E {} was expected, its \
                 settlement recomputes {}",
                crate::utils::text_id::encode_base32_crockford(expected),
                crate::utils::text_id::encode_base32_crockford(derived)
            ),
            Self::Counter(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for AdvanceError {}

/// THE ADOPTION INVARIANT, on the resolved SoFi seam:
///
/// ```text
/// SoFiRealized(T°)  =>  for every token T credited by T°, Adopted(S_pre, T)
/// ```
///
/// This mirrors the gate `DeviceState::advance` applies to ordinary credits.
/// The resolved SoFi path does not pass through `advance` — it recomputes
/// `trader_post_states`, recomputes the economic root and admits the position
/// directly — so without this the gate was simply absent on that path, and a
/// realized route could land a token the receiver never adopted.
///
/// **Nobody adopts on the receiver's behalf.** A token's policy is anchored
/// to ITS CREATOR's chain, which is a different anchor from the DLV policy's
/// owner and usually a different party, so a vault's market policy naming a
/// token establishes nothing about the receiver having adopted it. The
/// adoption leaf lives in the receiver's own state and gets there by its own
/// `AddToken`, before any value under that policy arrives — which is what
/// keeps receipt verifiable offline.
///
/// Only CREDITS are gated. A debit is the trader spending what it already
/// holds, and the multi-hop intermediate is never credited to the trader at
/// all (see [`trader_credits`]), so a route passing through an asset does not
/// oblige the trader to adopt it — that asset is the DLVs' across the hop.
///
/// `receiver` is `S_pre`: the state this advance is about to succeed. Its
/// adoptions are the ones that count, because adoption must PRECEDE receipt.
fn adoption_admits(
    precommit: &TraderPrecommitBody,
    preimage: &SettlementPreimage,
    evidence: &Evidence,
    receiver: &DeviceState,
) -> Result<(), AdvanceError> {
    // The preimage must describe THIS operation. Without this, facts
    // established over some other, fully adopted settlement could install
    // this one's root behind it — the gate would be checking an operation
    // nobody was installing. `E` is what `P` commits its settlement by, so
    // recomputing it from the preimage's own bytes is the binding.
    let derived = derive::recompute_e(preimage).map_err(|_| AdvanceError::CreditsNotDerivable)?;
    let expected = *precommit.external_commitment();
    if derived != expected {
        return Err(AdvanceError::PreimageIsNotThisOperation { expected, derived });
    }
    let credits =
        trader_credits(preimage, evidence).map_err(|_| AdvanceError::CreditsNotDerivable)?;
    for policy_commit in credits {
        if !receiver.has_adopted(&policy_commit) {
            return Err(AdvanceError::TokenNotAdopted { policy_commit });
        }
    }
    Ok(())
}

/// The trader balances a resolved position moves, as [`advance_resolved`]
/// derived them from the settlement and the evidence its verdict was reached
/// on. A Void moves none. Only `advance_resolved` builds one, so the balances
/// a device head takes from a resolution are the ones the installed root
/// holds, never a caller's list ([`DeviceState::with_resolved_position`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedBalances(Vec<TraderBalanceChange>);

impl ResolvedBalances {
    pub fn changes(&self) -> &[TraderBalanceChange] {
        &self.0
    }
}

/// The trader leaves a resolved position writes, as [`advance_resolved`]
/// derived them from the same settlement and evidence as its balances: each
/// key `T°` touches and its state after the operation, `None` for a leaf the
/// operation leaves absent. A Void writes none. Only `advance_resolved`
/// builds one, so the leaves behind an installed root are Core's, never a
/// caller's list ([`ResolvedAdvance::installed_leaves`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedLeafStates(Vec<(D32, Option<EconomicLeafState>)>);

/// The whole leaf cache behind the root a resolved position installs: every
/// row's bytes are the state its value hashes, and together the rows
/// recompute that root. Only [`ResolvedAdvance::installed_leaves`] builds
/// one, so a device writes the cache it admits without recomputing a root
/// of its own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstalledLeaves(Vec<LeafRow>);

impl InstalledLeaves {
    pub fn rows(&self) -> &[LeafRow] {
        &self.0
    }
}

/// What [`advance_resolved`] establishes at `q`: the resolution the ladder
/// reached and its effect, the validated root, the claim `C_q` accepted
/// there, the trader balances and leaves the root moved, and the state each
/// vault it moved is in after it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedAdvance {
    pub resolution: Resolution,
    pub effect: PositionEffect,
    pub root: ValidatedEconomicRoot,
    pub claim: crate::economic::lineage::AcceptedClaim,
    pub balances: ResolvedBalances,
    pub leaf_states: ResolvedLeafStates,
    vault_generations: Vec<VaultPostState>,
}

impl ResolvedAdvance {
    /// The state each vault a `Realized` position moved is in after it,
    /// recomputed by the fold from the evidence the verdict was reached on
    ///: what this device keeps so the next trade against that vault
    /// has evidence to stand on, and what its record of the vault follows
    /// (MR-DSM-0331). A Void moved no vault, and has none.
    pub fn vault_generations(&self) -> &[VaultPostState] {
        &self.vault_generations
    }

    /// The leaf cache behind the root this advance installs: `current`, the
    /// cache behind the predecessor's root, with the leaves the position
    /// writes put in and the leaves it leaves absent taken out.
    ///
    /// THE ROOT IS CORE'S. Every row is bound to the state its bytes decode
    /// to, and the rows are refused unless they recompute the root installed
    /// at `q` (`economic::lineage::tree_of_rows`, the producer tree's rule
    /// too). A Void writes nothing, so its rows are `current`, which must
    /// recompute the predecessor's root it reinstalls.
    pub fn installed_leaves(
        &self,
        current: Vec<LeafRow>,
    ) -> Result<InstalledLeaves, LeafCacheError> {
        let mut cache: std::collections::BTreeMap<D32, (D32, Vec<u8>)> = current
            .into_iter()
            .map(|(key, value, ccb)| (key, (value, ccb)))
            .collect();
        for (key, state) in &self.leaf_states.0 {
            match state {
                Some(state) => {
                    let no_bytes = |why| LeafCacheError::StateHasNoBytes { key: *key, why };
                    let value = state.leaf_value().map_err(no_bytes)?;
                    cache.insert(*key, (value, state.encode().map_err(no_bytes)?));
                }
                None => {
                    cache.remove(key);
                }
            }
        }
        let rows: Vec<LeafRow> = cache
            .into_iter()
            .map(|(key, (value, ccb))| (key, value, ccb))
            .collect();
        tree_of_rows(&rows, &self.root.economic_root())?;
        Ok(InstalledLeaves(rows))
    }
}

/// Advance the validated lineage through a resolved SoFi position (P15-10).
///
/// THE VERDICT IS DERIVED HERE. `established` is what this verifier
/// established about the exercise — facts Core built from reads Core
/// evaluated (`facts::establish`), or its own bytes' refutation — and the
/// ladder (`resolve_position`, §24) runs over them inside this function. No
/// caller names a resolution: a root is installed on the ladder's answer and
/// on nothing else. `Void` installs the predecessor's root and moves
/// nothing; `Realized` installs `P.realize_root` and moves exactly the
/// balances Core derives from the evidence the verdict was reached on;
/// `Invalid` installs nothing, ever.
///
/// Every other conjunct is independent and each is a separate reason to
/// refuse: the positions chain, the predecessor's root is the one `P` was
/// built on, the parent claim is the one `P` names, the facts are this
/// operation's, and — for a realized route — every token it credits is one
/// `receiver` adopted before. `C_q` is derived from `(P, F)` for the claim
/// accepted at `q`; the register holds what a member was told, and the
/// registration the facts stand on was itself read by Core from the pair.
pub fn advance_resolved(
    previous: &ValidatedEconomicRoot,
    precommit: &TraderPrecommitBody,
    fulfillment: &TraderFulfillmentBody,
    parent_claim: &ParentClaimRef,
    established: &Established,
    receiver: &DeviceState,
) -> Result<ResolvedAdvance, AdvanceError> {
    let derived = derive_resolved(previous, precommit, fulfillment, parent_claim, established)?;
    if let Some(facts) = derived.realized_over {
        // The adoption invariant, inside the function that installs the
        // root, so that no caller can reach a realized advance without it.
        adoption_admits(precommit, &facts.preimage, &facts.evidence, receiver)?;
    }
    moved_by(derived, precommit, fulfillment)
}

/// The trader's OWN resolved position, replayed by a wallet restored from its
/// phrase (DSM Amendment A40): the verdict, the root, the claim, the balances,
/// the leaves and the vault states exactly as [`advance_resolved`] derived them
/// on the device that took the position, from the same public objects and the
/// same facts, by the same functions.
///
/// What it leaves out is the adoption precondition. The trader's device held
/// it when it admitted the position, and refused a realized advance without
/// it, so a position its register holds already passed it. A restored device
/// rebuilds what that admission installed; nothing in it depends on adoption,
/// and the leaves are refused unless they recompute the root the register
/// holds ([`ResolvedAdvance::installed_leaves`]).
pub fn advance_own_replayed(
    previous: &ValidatedEconomicRoot,
    precommit: &TraderPrecommitBody,
    fulfillment: &TraderFulfillmentBody,
    parent_claim: &ParentClaimRef,
    established: &Established,
) -> Result<ResolvedAdvance, AdvanceError> {
    let derived = derive_resolved(previous, precommit, fulfillment, parent_claim, established)?;
    moved_by(derived, precommit, fulfillment)
}

/// What the verdict `derived` moves: for a `Realized` one, the balances the
/// realize root holds for the tokens T° moves, the leaves it holds for every
/// key T° touches, and the state each leg selected, all from the bytes the
/// verdict was reached on; for a `Void`, nothing.
fn moved_by(
    derived: Derived<'_>,
    precommit: &TraderPrecommitBody,
    fulfillment: &TraderFulfillmentBody,
) -> Result<ResolvedAdvance, AdvanceError> {
    let (balances, leaf_states, vault_generations) = match derived.realized_over {
        Some(facts) => {
            let balances = ResolvedBalances(
                trader_balance_changes(precommit, &facts.preimage, &facts.evidence)
                    .map_err(AdvanceError::BalancesNotDerivable)?,
            );
            let leaves = ResolvedLeafStates(
                trader_post_states(precommit, &facts.preimage, &facts.evidence)
                    .map_err(AdvanceError::BalancesNotDerivable)?,
            );
            // The state each leg selected, from the same bytes: recomputed by
            // the fold, never read back from what the producer stated in `V°`.
            let vaults =
                vault_post_states(precommit, fulfillment, &facts.preimage, &facts.evidence)
                    .map_err(AdvanceError::VaultStatesNotDerivable)?;
            (balances, leaves, vaults)
        }
        // Zero mutations: the lineage continues exactly where it was.
        None => (
            ResolvedBalances(Vec::new()),
            ResolvedLeafStates(Vec::new()),
            Vec::new(),
        ),
    };
    Ok(ResolvedAdvance {
        resolution: derived.resolution,
        effect: effect_of(derived.resolution),
        balances,
        leaf_states,
        root: derived.root,
        claim: derived.claim,
        vault_generations,
    })
}

/// What a verifier that is not the trader establishes at a resolved SoFi
/// position of that trader's lineage: the resolution, the validated root and
/// the claim accepted at `q`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerResolvedAdvance {
    pub resolution: Resolution,
    pub root: ValidatedEconomicRoot,
    pub claim: crate::economic::lineage::AcceptedClaim,
}

/// Advance ANOTHER trader's validated lineage through one of its resolved SoFi
/// positions (P15-9: a peer walk passes a resolved position).
///
/// The verdict, the root and the accepted claim are derived exactly as
/// [`advance_resolved`] derives them, by the same function, over facts this
/// verifier established itself: the ladder decides, `Realized` installs
/// `P.realize_root`, `Void` the predecessor's root, and `Invalid` nothing.
///
/// What it leaves out is the adoption precondition. Adoption is a rule of the
/// RECEIVING device: its `AddToken` leaves live in that device's own state,
/// not in its economic root, and they must precede a receipt so that the
/// device can verify the receipt offline. A verifier walking someone else's
/// lineage holds no such state. The root the position installs does not
/// depend on it, and a trader whose own device refused a realized advance for
/// want of an adoption never builds a position past `q` for anyone to walk.
pub fn advance_peer_resolved(
    previous: &ValidatedEconomicRoot,
    precommit: &TraderPrecommitBody,
    fulfillment: &TraderFulfillmentBody,
    parent_claim: &ParentClaimRef,
    established: &Established,
) -> Result<PeerResolvedAdvance, AdvanceError> {
    let derived = derive_resolved(previous, precommit, fulfillment, parent_claim, established)?;
    Ok(PeerResolvedAdvance {
        resolution: derived.resolution,
        root: derived.root,
        claim: derived.claim,
    })
}

/// The verdict at `q` and what it installs, for every verifier of the
/// position: its trader ([`advance_resolved`]) and anyone walking its lineage
/// ([`advance_peer_resolved`]).
struct Derived<'e> {
    resolution: Resolution,
    root: ValidatedEconomicRoot,
    claim: crate::economic::lineage::AcceptedClaim,
    /// The facts a `Realized` verdict was reached on; `None` otherwise.
    realized_over: Option<&'e EstablishedFacts>,
}

/// Derive the verdict at `q` from what this verifier established, and the root
/// and the claim it installs. Every conjunct is independent and each is a
/// separate reason to refuse: the positions chain, the predecessor's root is
/// the one `P` was built on, the parent claim is the one `P` names, and the
/// facts are this operation's. `C_q` is derived from `(P, F)`: the register
/// holds what a member was told, and the registration the facts stand on was
/// itself read by Core from the pair.
fn derive_resolved<'e>(
    previous: &ValidatedEconomicRoot,
    precommit: &TraderPrecommitBody,
    fulfillment: &TraderFulfillmentBody,
    parent_claim: &ParentClaimRef,
    established: &'e Established,
) -> Result<Derived<'e>, AdvanceError> {
    let q = next_position(precommit.position()).map_err(AdvanceError::Counter)?;
    if fulfillment.position() != q || previous.economic_position() != precommit.position() {
        return Err(AdvanceError::PositionIsNotSuccessor {
            previous: previous.economic_position(),
            precommit: precommit.position(),
            fulfillment: fulfillment.position(),
        });
    }
    // P15-2, at advance: the root P returns to on a void IS the predecessor's.
    if previous.economic_root() != *precommit.void_root() {
        return Err(AdvanceError::PreRootIsNotThePredecessor {
            previous: previous.economic_root(),
            void_root: *precommit.void_root(),
        });
    }
    if *parent_claim != *precommit.parent_claim_ref() {
        return Err(AdvanceError::ParentClaimMismatch);
    }
    // A conditional parent is named by the exact value its root cell holds,
    // F under its one signature and P: the predecessor's own claim entry
    // (DSM Amendment A48), as a single-root claim's parent is.
    if let ParentClaimRef::Conditional { claim_entry, .. } = precommit.parent_claim_ref() {
        if *claim_entry != previous.claim_entry() {
            return Err(AdvanceError::ParentClaimMismatch);
        }
    }
    // The facts must be THIS operation's: established for this F, bound to
    // this P's E. Facts of another exercise, however resolved, install
    // nothing here.
    let expected = *precommit.external_commitment();
    if *established.fulfillment_id() != derive::fulfillment_id(fulfillment)
        || *established.external_commitment() != expected
    {
        return Err(AdvanceError::FactsAreNotThisOperation {
            expected,
            facts: *established.external_commitment(),
        });
    }
    let (resolution, root, realized_over) = match established {
        Established::Facts(facts) => {
            let resolution =
                resolve_position(&facts.route_facts()).map_err(AdvanceError::FactsIncomplete)?;
            match resolution {
                Resolution::Realized => (resolution, *precommit.realize_root(), Some(&**facts)),
                // Zero mutations: the lineage continues exactly where it was.
                Resolution::Void => (resolution, previous.economic_root(), None),
                Resolution::Invalid => return Err(AdvanceError::LineageIsTerminal),
            }
        }
        Established::RefutedInHand(refuted) => {
            // Registration is the one fact the ladder asks of a refuted
            // exercise; registered, it is Invalid whatever the cells say.
            match resolve_refuted_in_hand(refuted.pair).map_err(AdvanceError::FactsIncomplete)? {
                Resolution::Invalid => return Err(AdvanceError::LineageIsTerminal),
                Resolution::Realized | Resolution::Void => {
                    return Err(AdvanceError::RefutedYetNotTerminal)
                }
            }
        }
    };
    // C_q is DERIVED from (P, F): the claim accepted at q is the one they
    // derive, never one read out of a register.
    let c_q = derive::resolution_claim(precommit, fulfillment).encode();
    let derived_digest = derive::claim_ref(&c_q);
    // What the next claim names as its parent: the root cell's id of the
    // claim holding it (`economic::register::read_root_cell`).
    // The claim at q + 1 names K_root(q)'s exact value, F under its one
    // signature and P, as its parent (DSM Amendment A48).
    let claim_entry = *established.claim_entry();
    Ok(Derived {
        resolution,
        root: ValidatedEconomicRoot::from_resolved_sofi_position(q, root, claim_entry),
        claim: crate::economic::lineage::AcceptedClaim::from_resolved_sofi_position(
            *precommit.genesis(),
            *precommit.device_id(),
            q,
            derived_digest,
        ),
        realized_over,
    })
}

/// What the verifier knows about the claim at a predecessor position, for the
/// core-local fence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PredecessorClaim {
    /// An ordinary single-root claim. Its root is validated or it is not, and
    /// that is the whole question.
    SingleRoot,
    /// A conditional SoFi claim `C_q` that has not resolved. It commits TWO
    /// roots and has selected neither.
    ConditionalUnresolved,
    /// A conditional claim that resolved and selected a root.
    ConditionalResolved { selected_root: D32 },
}

// THERE IS NO TERMINAL ARM, AND ITS ABSENCE IS THE RULE.
//
// A SoFi resolution that ends Invalid selects NO economic root, so it is never
// admitted: it produces no `AdmittedEconomicPosition`, and therefore no
// `PredecessorClaim` describes it. A terminal arm here would model something
// this type cannot mean — "an admitted economic predecessor that has no root"
// — and `descendant_fence` would then be refusing a value nothing could ever
// hand it.
//
// The boundary is proven, not asserted: see
// `a_terminal_resolution_never_becomes_an_admitted_position`.
//
// If a terminal outcome ever needs to be persisted for recovery, diagnostics
// or resolution history, it belongs in the RESOLUTION domain, not in the
// admitted economic lineage.

/// Why a descendant may not be built on this predecessor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FenceError {
    /// The predecessor is conditional and undecided. A descendant built now
    /// would be built on a root the lineage has not chosen.
    PredecessorIsUnresolved,
    /// The descendant is built on a root the predecessor did not select.
    PreRootIsNotTheSelectedRoot { selected: D32, descendant_pre: D32 },
}

impl core::fmt::Display for FenceError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::PredecessorIsUnresolved => write!(
                f,
                "the claim at the predecessor position is conditional and has not \
                 resolved: it commits two roots and has selected neither"
            ),
            Self::PreRootIsNotTheSelectedRoot { .. } => write!(
                f,
                "the descendant is built on a root the predecessor did not select"
            ),
        }
    }
}

impl std::error::Error for FenceError {}

/// THE CORE-LOCAL FENCE (F2): nothing descends from a conditional predecessor
/// until that predecessor has chosen a root.
///
/// The STORAGE fence is a different check and a weaker one — it requires the
/// predecessor to be storage-resolved, which a member can see. This one is the
/// verifier's: a position can be storage-resolved and still undecided, because
/// whether the route realized depends on evidence a member never evaluates. A
/// descendant admitted on that basis would be built on a root the lineage had
/// not chosen, and half of the time it is the wrong one.
///
/// **Wired, and its refusals unreachable.** Both paths that create the next
/// local economic position cross it — the advance that stages an admission
/// plan and the transaction that makes local acceptance durable — and
/// `ci/admitted_predecessor_readers_fenced.sh` fails the build if a third
/// descendant-producing path appears without it.
///
/// What it can refuse is a property of the WRITERS and the builders, not of
/// this rule. `record_admitted_with_conn` records the claim kind of the
/// position it is given, and a resolved SoFi position is recorded as
/// `ResolvedSofi` (`CoreSDK::admit_resolved_sofi_position`), so after a trade
/// `predecessor_claim()` answers `ConditionalResolved` and the next descendant
/// crosses the selected-root check. It passes: every builder builds on the
/// root the resolution selected. No writer records `UnresolvedSofi`, so
/// `ConditionalUnresolved` is never answered. A test of either refusal would
/// have to stage a descendant no production builder makes, which is why the
/// gate is static rather than a runtime mutation.
///
/// The invariant is installed ahead of anything that could trip it on
/// purpose: a descendant path added without the fence would bypass a check
/// nothing could yet catch, and would become a live hole the day a writer of
/// unresolved positions, or a builder on another root, arrives.
pub fn descendant_fence(
    predecessor: PredecessorClaim,
    descendant_pre_root: &D32,
) -> Result<(), FenceError> {
    match predecessor {
        PredecessorClaim::SingleRoot => Ok(()),
        PredecessorClaim::ConditionalUnresolved => Err(FenceError::PredecessorIsUnresolved),
        PredecessorClaim::ConditionalResolved { selected_root } => {
            if selected_root == *descendant_pre_root {
                Ok(())
            } else {
                Err(FenceError::PreRootIsNotTheSelectedRoot {
                    selected: selected_root,
                    descendant_pre: *descendant_pre_root,
                })
            }
        }
    }
}

/// What a setup names besides the predecessor it is built on: the trader's
/// identity, the vault, the claim registered at `p` (`ClaimRef_p`, SoFi
/// Amendment S9), and the key that signs `m_setup`.
#[derive(Debug, Clone, Copy)]
pub struct SetupNames<'a> {
    pub genesis: D32,
    pub device_id: D32,
    pub vault_id: D32,
    pub claim_ref: D32,
    pub signature_alg: u16,
    pub claimant_public_key: &'a [u8],
}

/// Why a setup body cannot be built on a predecessor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SetupBodyError {
    /// The tree handed over is not the validated predecessor's root, so
    /// `R_T^setup` derived from it would describe a mutation of another state.
    PreTreeIsNotThePredecessor { predecessor: D32, tree: D32 },
    /// This identity already holds a relationship with that vault. `h⁰` is a
    /// function of the setup id, so a second setup would reset a chain that
    /// has already advanced.
    SetupAlreadyExists,
    /// The relationship leaf has no canonical bytes.
    LeafHasNoBytes(crate::ccb::CcbError),
    /// The body has no canonical bytes in this shape.
    Wire(SofiWireError),
}

impl core::fmt::Display for SetupBodyError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::PreTreeIsNotThePredecessor { .. } => write!(
                f,
                "the economic tree is not the validated predecessor's root: R_T^setup derived \
                 from it would describe a mutation of another state"
            ),
            Self::SetupAlreadyExists => write!(
                f,
                "this identity already holds a relationship with that vault; h⁰ is the setup \
                 id's derivation and a second setup would reset the chain"
            ),
            Self::LeafHasNoBytes(why) => {
                write!(f, "the relationship leaf has no canonical bytes: {why:?}")
            }
            Self::Wire(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for SetupBodyError {}

/// The relationship setup's body (F1, §29), unsigned: what the trader signs as
/// `m_setup` and carries in its `SofiSetup` transition.
///
/// `R_T^setup` IS DERIVED HERE, by the P15-6 insertion the transition's write
/// set makes: `h⁰` of the setup id at `p`, inserted from absent at this
/// device's relationship key for `v`, on the tree whose root is the validated
/// predecessor's. Neither `p` nor `setup_root` is the caller's: `p` is the
/// predecessor's position, and `setup_root` is the root after that insertion.
/// The verifier re-derives both from the verified mutation sequence and
/// refuses a body naming anything else (`economic::lineage`,
/// `SetupPositionIsNotThePredecessor` and `SetupRootIsNotTheDerivedRoot`).
pub fn setup_body(
    previous: &ValidatedEconomicRoot,
    pre_tree: &EconomicSmt,
    names: &SetupNames<'_>,
) -> Result<SofiSetupBody, SetupBodyError> {
    // `p`, `R_p` and `R_T^setup` come from one predecessor context: a tree at
    // another root would yield a self-consistent body for a state this device
    // does not stand on, which the verifier then refuses.
    let (predecessor, tree) = (previous.economic_root(), pre_tree.root());
    if tree != predecessor {
        return Err(SetupBodyError::PreTreeIsNotThePredecessor { predecessor, tree });
    }
    let position = previous.economic_position();
    let sigma = derive::setup_id(&names.genesis, &names.device_id, position, &names.vault_id);
    let state = EconomicLeafState::Relationship(TraderRelationshipLeaf {
        vault_id: names.vault_id,
        leaf: derive::relationship_leaf_genesis(&sigma),
    });
    let key = state.leaf_key(&names.genesis, &names.device_id);
    // From absent, as the write set inserts it: a relationship that already
    // exists is refused there, so a root computed over it is one no
    // transition reaches.
    if pre_tree.get(&key).is_some() {
        return Err(SetupBodyError::SetupAlreadyExists);
    }
    let mut post = pre_tree.clone();
    post.insert(
        key,
        state.leaf_value().map_err(SetupBodyError::LeafHasNoBytes)?,
    );
    SofiSetupBody::new(
        names.genesis,
        names.device_id,
        position,
        names.vault_id,
        names.claim_ref,
        post.root(),
        names.signature_alg,
        names.claimant_public_key,
    )
    .map_err(SetupBodyError::Wire)
}

/// Why a vault's market policy is not the one its genesis state commits:
/// what the creation builder refuses before the owner signs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GenesisError {
    /// The pair is not strictly ordered, so the market policy would admit two
    /// encodings of one market.
    TokenPairNotOrdered,
    /// The supplied market-policy bytes do not re-derive the address the vault
    /// state commits. They establish nothing about this vault's market:
    /// non-verifying bytes are not evidence, they are noise.
    MarketPolicyIsNotTheCommittedOne,
    /// The market-policy bytes are not a canonical `MarketPolicy`.
    MarketPolicyDoesNotDecode,
}

impl core::fmt::Display for GenesisError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::TokenPairNotOrdered => write!(f, "the token pair is not strictly ordered"),
            Self::MarketPolicyIsNotTheCommittedOne => write!(
                f,
                "the market-policy bytes do not re-derive the address the vault state \
                 commits: they are not this vault's market"
            ),
            Self::MarketPolicyDoesNotDecode => {
                write!(
                    f,
                    "the market-policy bytes are not a canonical MarketPolicy"
                )
            }
        }
    }
}

impl std::error::Error for GenesisError {}

/// What an accepted genesis commits its vault to: a market, signed escrow
/// terms (SoFi Amendment S21), or computed escrow terms (Amendment S22).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GenesisTerms {
    Market(crate::ccb::state::MarketPolicy),
    Escrow(super::wire::EscrowTerms),
    Computed(super::wire::ComputedEscrowTerms),
}

/// A vault genesis a verifier accepted (SoFi §19.8 `GenesisAccepted`): the
/// genesis preimage that the owner's validated transition at `p_create`
/// carried, with the market or the escrow terms it commits. Only
/// [`genesis_accepted`] constructs it, and a walk of a vault starts from
/// nothing else (§30 step 1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptedVaultGenesis {
    vault_id: D32,
    preimage: VaultGenesisPreimage,
    genesis_root: D32,
    terms: GenesisTerms,
    owner_statement: Option<D32>,
}

impl AcceptedVaultGenesis {
    /// A genesis stated for a test of what reads one: the owner baseline's
    /// authentication takes an accepted genesis as given; in-crate only.
    #[cfg(test)]
    pub(crate) fn of_preimage_for_test(
        preimage: VaultGenesisPreimage,
        market: crate::ccb::state::MarketPolicy,
    ) -> Self {
        let vault_id = preimage.vault_id();
        let genesis_root = genesis_root(&vault_id, &preimage.state).expect("the genesis state");
        Self {
            vault_id,
            preimage,
            genesis_root,
            terms: GenesisTerms::Market(market),
            owner_statement: None,
        }
    }

    /// `v = vault_id(G_o, DevID_o, p_create)`.
    pub fn vault_id(&self) -> &D32 {
        &self.vault_id
    }

    /// The preimage the owner's creation carried.
    pub fn preimage(&self) -> &VaultGenesisPreimage {
        &self.preimage
    }

    /// `V_0`, the vault's state at generation zero.
    pub fn state(&self) -> &VaultStateLeaf {
        &self.preimage.state
    }

    /// `R_0`.
    pub fn genesis_root(&self) -> &D32 {
        &self.genesis_root
    }

    /// What `V_0` commits the vault to.
    pub fn terms(&self) -> &GenesisTerms {
        &self.terms
    }

    /// The signed escrow terms `V_0` commits; a market vault and a computed
    /// escrow vault have none.
    pub fn escrow(&self) -> Option<&super::wire::EscrowTerms> {
        match &self.terms {
            GenesisTerms::Escrow(terms) => Some(terms),
            GenesisTerms::Market(..) | GenesisTerms::Computed(..) => None,
        }
    }

    /// The computed escrow terms `V_0` commits (SoFi Amendment S22); a
    /// market vault and a signed escrow vault have none.
    pub fn computed(&self) -> Option<&super::wire::ComputedEscrowTerms> {
        match &self.terms {
            GenesisTerms::Computed(terms) => Some(terms),
            GenesisTerms::Market(..) | GenesisTerms::Escrow(..) => None,
        }
    }

    /// The step statement `T` of the owner's carry at `p_create` that the
    /// owner's creation was accepted through (its anchors): what a
    /// conditional carry's witness W names for this vault's leg. Every
    /// genesis the SoFi verifier accepts holds it (`Verifier::vault_genesis`:
    /// from the carry Core verified at `p_create`, or kept with the genesis);
    /// `None` for an acceptance not joined to its owner's carry, which
    /// `payer_carry::owner_statements` refuses at its leg.
    pub fn owner_statement(&self) -> Option<&D32> {
        self.owner_statement.as_ref()
    }

    /// This acceptance with the owner carry's statement `T` it was accepted
    /// beside. Data only: nothing it establishes changes.
    pub fn with_owner_statement(mut self, statement: D32) -> Self {
        self.owner_statement = Some(statement);
        self
    }
}

/// Evidence genesis acceptance consumes that is not in hand. A network
/// status: the vault is neither accepted nor refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GenesisMissing {
    /// The `TokenPolicyV3` bytes one of the vault's two tokens commits, or
    /// bytes that do not re-hash to that commit.
    TokenPolicy { commit: D32 },
}

/// Why a vault genesis is not accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GenesisInvalid {
    /// The fetched bytes are not a canonical genesis preimage.
    PreimageDoesNotDecode,
    /// The validated transition is not the owner's at `p_create`.
    NotTheOwnersCreationPosition,
    /// The owner's validated transition at `p_create` is not a vault
    /// creation, or created a vault from other preimage bytes.
    NotTheCreationTheOwnerMade,
    /// `V_0` is not at generation zero.
    NotGenerationZero { generation: u64 },
    /// `V_0` is not Active.
    NotActive { status: u16 },
    /// `V_0` names a storage set other than the network's pinned set.
    NotThePinnedSet { named: D32, pinned: D32 },
    /// No root register profile is pinned for this network.
    NoPinnedSet,
    /// `V_0` does not encode, so it has no `R_0`.
    StateDoesNotEncode,
    /// The carried market-policy bytes are not the policy `V_0` commits, or
    /// not a canonical policy with an ordered pair.
    Market(GenesisError),
    /// A token's committed policy does not parse.
    TokenPolicyDoesNotParse { token: D32 },
    /// A token's policy refuses it as a market leg (§49: `transferable`
    /// binds vault creation).
    TokenNotTransferable { token: D32 },
    /// The carried escrow terms are not the object all three of `V_0`'s
    /// slots name (SoFi Amendment S21).
    EscrowTermsNotCommitted,
    /// The carried escrow terms do not decode.
    EscrowTermsDoNotDecode(crate::ccb::decode::DecodeError),
    /// An escrow vault's `V_0` holds no stake, or holds a second reserve.
    NotAnEscrowStake { reserve_a: u64, reserve_b: u64 },
}

/// Why genesis acceptance has no answer yet, or its answer is no.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GenesisRefusal {
    Missing(GenesisMissing),
    Invalid(GenesisInvalid),
}

/// SoFi §19.8 `GenesisAccepted`, over the genesis preimage bytes a verifier
/// fetched under `vault_genesis_locator(v)` and the owner's transition at
/// `p_create` as the verifier's own walk of the owner's lineage validated it.
///
/// The validated transition carries the conjuncts its write set enforces:
/// `v` derived from the owner coordinates and `p_create`, reserves equal to
/// the funded amounts and the debits, the creation record's `R_0` recomputed
/// from `V_0`, and the funded pair the market policy authorizes. Acceptance
/// binds the fetched bytes to that transition — the operation the owner
/// signed carried exactly these bytes — and adds what the transition does not
/// decide: `V_0` at generation zero and Active, on the network's pinned set,
/// with both tokens transferable (§49).
///
/// `token_policies` holds `TokenPolicyV3` bytes by `policy_commit`; each is
/// re-hashed to its commit before it establishes anything.
pub fn genesis_accepted(
    network_id: &[u8],
    preimage_bytes: &[u8],
    owner: &crate::economic::provenance::ValidatedPeerTransition,
    token_policies: &std::collections::BTreeMap<D32, Vec<u8>>,
) -> Result<AcceptedVaultGenesis, GenesisRefusal> {
    creation_accepted(
        network_id,
        preimage_bytes,
        &OwnerCreation {
            genesis: owner.peer_genesis(),
            device_id: owner.peer_devid(),
            position: owner.validated_root().economic_position(),
            operation: owner.verified_operation().ok_or(GenesisRefusal::Invalid(
                GenesisInvalid::NotTheCreationTheOwnerMade,
            ))?,
        },
        token_policies,
    )
}

/// A genesis this device accepted before, re-accepted from what it kept
/// (SoFi Amendment S43): the exact preimage bytes, the owner's creation
/// operation that the walk of the owner's lineage validated at
/// `p_create`, and the token policy bytes acceptance read. The owner's
/// lineage is not walked again: the device keeps that proven step, as a
/// receiver keeps each payer's last proven state. Every other check of
/// acceptance runs again over the kept bytes.
pub fn kept_genesis_accepted(
    network_id: &[u8],
    preimage_bytes: &[u8],
    owner: &KeptOwnerCreation,
    token_policies: &std::collections::BTreeMap<D32, Vec<u8>>,
) -> Result<AcceptedVaultGenesis, GenesisRefusal> {
    creation_accepted(
        network_id,
        preimage_bytes,
        &OwnerCreation {
            genesis: &owner.genesis,
            device_id: &owner.device_id,
            position: owner.position,
            operation: &owner.operation,
        },
        token_policies,
    )
    .map(|accepted| accepted.with_owner_statement(owner.statement))
}

/// The owner's creation a device kept from the walk that validated it: the
/// owner, its creation position and the operation it made there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeptOwnerCreation {
    pub genesis: D32,
    pub device_id: D32,
    pub position: u64,
    pub operation: crate::types::operations::Operation,
    /// The step statement `T` of the owner's carry at `position` the
    /// creation was accepted through: the anchors of the carry Core verified
    /// when it accepted the step ([`AcceptedVaultGenesis::owner_statement`]),
    /// kept with the genesis.
    pub statement: D32,
}

/// The owner's validated transition, as far as acceptance reads it.
struct OwnerCreation<'a> {
    genesis: &'a D32,
    device_id: &'a D32,
    position: u64,
    operation: &'a crate::types::operations::Operation,
}

/// The terms object the owner's creation carried beside its genesis.
enum Carried<'a> {
    Market(&'a [u8]),
    Escrow(&'a [u8]),
}

fn creation_accepted(
    network_id: &[u8],
    preimage_bytes: &[u8],
    owner: &OwnerCreation<'_>,
    token_policies: &std::collections::BTreeMap<D32, Vec<u8>>,
) -> Result<AcceptedVaultGenesis, GenesisRefusal> {
    let invalid = GenesisRefusal::Invalid;
    let preimage = VaultGenesisPreimage::decode(preimage_bytes)
        .map_err(|_| invalid(GenesisInvalid::PreimageDoesNotDecode))?;
    if preimage.owner_genesis != *owner.genesis
        || preimage.owner_device_id != *owner.device_id
        || preimage.create_position != owner.position
    {
        return Err(invalid(GenesisInvalid::NotTheOwnersCreationPosition));
    }
    // The creation the owner made: a market's, carrying its market policy,
    // or an escrow vault's, carrying its terms (SoFi Amendment S21).
    let (genesis_preimage, carried) = match owner.operation {
        crate::types::operations::Operation::SofiVaultCreate {
            genesis_preimage,
            market_policy_preimage,
            ..
        } => (genesis_preimage, Carried::Market(market_policy_preimage)),
        crate::types::operations::Operation::EscrowVaultCreate {
            genesis_preimage,
            terms,
            ..
        } => (genesis_preimage, Carried::Escrow(terms)),
        _ => return Err(invalid(GenesisInvalid::NotTheCreationTheOwnerMade)),
    };
    if genesis_preimage.as_slice() != preimage_bytes {
        return Err(invalid(GenesisInvalid::NotTheCreationTheOwnerMade));
    }
    let state = &preimage.state;
    if state.generation != 0 {
        return Err(invalid(GenesisInvalid::NotGenerationZero {
            generation: state.generation,
        }));
    }
    if state.status != super::wire::VAULT_STATUS_ACTIVE {
        return Err(invalid(GenesisInvalid::NotActive {
            status: state.status,
        }));
    }
    let pinned = crate::economic::register::resolve_root_register_profile(network_id)
        .map_err(|_| invalid(GenesisInvalid::NoPinnedSet))?
        .storage_set_id;
    if state.storage_set_id != pinned {
        return Err(invalid(GenesisInvalid::NotThePinnedSet {
            named: state.storage_set_id,
            pinned,
        }));
    }
    let vault_id = preimage.vault_id();
    let genesis_root =
        genesis_root(&vault_id, state).map_err(|_| invalid(GenesisInvalid::StateDoesNotEncode))?;
    let terms = match carried {
        Carried::Market(market_policy_preimage) => {
            let committed = crate::ccb::decode::policy_object_address(
                crate::ccb::class::MARKET_POLICY,
                market_policy_preimage,
            );
            if committed != Some(state.market_policy) {
                return Err(invalid(GenesisInvalid::Market(
                    GenesisError::MarketPolicyIsNotTheCommittedOne,
                )));
            }
            // `token_a < token_b`: a `MarketPolicy` with an unordered pair does not
            // decode.
            let market =
                crate::ccb::decode::decode_market_policy(market_policy_preimage).map_err(|_| {
                    invalid(GenesisInvalid::Market(
                        GenesisError::MarketPolicyDoesNotDecode,
                    ))
                })?;
            for token in [*market.token_a(), *market.token_b()] {
                token_is_a_market_leg(&token, token_policies)?;
            }
            GenesisTerms::Market(market)
        }
        // An escrow vault (SoFi Amendment S21): its three slots name the
        // carried terms, it holds a stake and nothing else, and the token
        // its terms name passes its policy for a transfer (§49).
        Carried::Escrow(terms_bytes) => {
            let addr = super::escrow::terms_address_of(terms_bytes);
            if state.market_policy != addr
                || state.fee_policy != addr
                || state.release_policy != addr
            {
                return Err(invalid(GenesisInvalid::EscrowTermsNotCommitted));
            }
            // The class of the bytes decides the kind (SoFi Amendment S22):
            // signed terms or computed terms, and nothing else.
            let terms = super::wire::EscrowKind::decode(terms_bytes)
                .map_err(|e| invalid(GenesisInvalid::EscrowTermsDoNotDecode(e)))?;
            if state.reserve_a == 0 || state.reserve_b != 0 {
                return Err(invalid(GenesisInvalid::NotAnEscrowStake {
                    reserve_a: state.reserve_a,
                    reserve_b: state.reserve_b,
                }));
            }
            token_is_a_market_leg(terms.token(), token_policies)?;
            match terms {
                super::wire::EscrowKind::Signed(terms) => GenesisTerms::Escrow(terms),
                super::wire::EscrowKind::Computed(terms) => GenesisTerms::Computed(terms),
            }
        }
    };
    Ok(AcceptedVaultGenesis {
        vault_id,
        preimage,
        genesis_root,
        terms,
        owner_statement: None,
    })
}

/// §49: `transferable` binds vault creation for both tokens. ERA and dBTC are
/// pre-rooted and consult no policy.
fn token_is_a_market_leg(
    token: &D32,
    token_policies: &std::collections::BTreeMap<D32, Vec<u8>>,
) -> Result<(), GenesisRefusal> {
    if crate::core::token::builtin_token_id_for_policy_commit(token).is_some() {
        return Ok(());
    }
    let missing = GenesisRefusal::Missing(GenesisMissing::TokenPolicy { commit: *token });
    let bytes = token_policies.get(token).ok_or(missing.clone())?;
    let derived =
        crate::crypto::blake3::domain_hash_bytes(crate::common::domain_tags::TAG_DSM_POLICY, bytes);
    if derived != *token {
        return Err(missing);
    }
    let policy = crate::economic::token_policy::parse_token_policy(bytes).map_err(|_| {
        GenesisRefusal::Invalid(GenesisInvalid::TokenPolicyDoesNotParse { token: *token })
    })?;
    crate::economic::issuance::check_market_leg_permitted(&policy).map_err(|_| {
        GenesisRefusal::Invalid(GenesisInvalid::TokenNotTransferable { token: *token })
    })
}

/// `R_0` — the vault's tree holding exactly its own state leaf, and no
/// relationship leaves: nobody has traded with it yet.
pub fn genesis_root(vault_id: &D32, state: &VaultStateLeaf) -> Result<D32, SofiWireError> {
    let key = derive::vault_state_key(vault_id);
    let value = derive::vault_state_leaf_value(state)?;
    let mut tree = crate::economic::tree::EconomicSmt::new();
    tree.insert(key, value);
    Ok(tree.root())
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)] // test asserts; a failure here is the signal
mod tests {
    use super::*;
    use crate::economic::state::EconomicLeafState;
    use crate::route_chain::{CellFact, ChainState};
    use crate::sofi::conformance::Validation;
    use crate::sofi::facts::{EstablishedFacts, RefutedPosition};
    use crate::sofi::registration::PairStanding;
    use crate::sofi::resolution::{LegFacts, ParentPosition, ParentStatus, RefutedInHand};
    use crate::sofi::validation::fixtures::{swap_fixture_n, Fixture};
    use crate::sofi::wire::{PrecommitLeg, TraderRelationshipLeaf};
    use crate::sofi::wire::{VaultCreation, VaultGenesisPreimage, VAULT_STATUS_ACTIVE};

    const G: D32 = [0x11; 32];
    use crate::sofi::validation::fixtures::dev;
    const P_POS: u64 = 5;
    /// The entry digest of `K_root(q)`'s value the stated facts carry.
    const HELD_ENTRY: D32 = [0x7C; 32];
    const SIG_ALG: u16 = crate::ccb::genesis::sigalg::SPHINCS_PLUS_SPX256F;

    fn d(byte: u8) -> D32 {
        [byte; 32]
    }

    fn precommit(void_root: D32, realize_root: D32) -> TraderPrecommitBody {
        TraderPrecommitBody::new(
            G,
            dev(),
            P_POS,
            ParentClaimRef::SingleRoot { claim_ref: d(0x66) },
            d(0xEE),
            vec![PrecommitLeg {
                vault_id: d(0xC1),
                parent_root: d(0xC2),
                setup_ref: d(0x55),
            }],
            realize_root,
            void_root,
            d(0x77),
            SIG_ALG,
            &[0x01; 64],
        )
        .unwrap()
    }

    /// `F` of `p`: one attempt for each of its legs, as every fulfillment
    /// names, which is what a realized advance derives each vault's
    /// generation from.
    fn fulfillment(p: &TraderPrecommitBody) -> TraderFulfillmentBody {
        TraderFulfillmentBody::new(
            derive::precommit_id(p),
            vec![d(0x01)],
            p.legs()
                .iter()
                .map(|leg| crate::sofi::wire::AttemptEntry {
                    vault_id: leg.vault_id,
                    attempt: 0,
                })
                .collect(),
            P_POS + 1,
            SIG_ALG,
            &[0x01; 64],
            crate::sofi::validation::fixtures::TRADER_ATT_A,
        )
        .unwrap()
    }

    fn previous(root: D32) -> ValidatedEconomicRoot {
        ValidatedEconomicRoot::rehydrate_from_admitted_store(
            crate::economic::lineage::AdmittedEconomicPosition::SingleRoot {
                economic_position: P_POS,
                economic_root: root,
                claim_ref: d(0x66),
                claim_entry: crate::economic::lineage::activation_parent(),
            },
        )
        .expect("an ordinary admitted position")
    }

    /// How the ladder resolves the facts stated for a position: what each
    /// leg's cell holds, and whether the route is statically valid.
    #[derive(Clone, Copy)]
    enum Shape {
        /// Every leg final on this operation's `E`, canonical and live.
        Realized,
        /// Every leg final on ANOTHER operation's `E`: a reserved key lost.
        Void,
        /// `RouteValidation = Invalid`.
        Invalid,
    }

    /// The facts of `p`'s exercise as Core would establish them for a
    /// position of `shape`, stated directly: this module tests the advance's
    /// own conjuncts and what it does with the ladder's answer over the
    /// facts. That the facts' producer states nothing a read did not
    /// establish is `facts`' own test.
    fn established(
        p: &TraderPrecommitBody,
        f: &TraderFulfillmentBody,
        preimage: &SettlementPreimage,
        evidence: &Evidence,
        shape: Shape,
    ) -> Established {
        let e = *p.external_commitment();
        let held_by = match shape {
            Shape::Realized | Shape::Invalid => e,
            Shape::Void => d(0x0E),
        };
        let legs = p
            .legs()
            .iter()
            .map(|_| LegFacts {
                cell: CellFact::Held {
                    id: held_by,
                    state: ChainState::Final,
                },
                parent: ParentStatus::Canonical,
                attempt_live: true,
                parent_consumed_elsewhere: false,
            })
            .collect();
        let keys = p
            .legs()
            .iter()
            .map(|leg| {
                let attempt = f
                    .attempts()
                    .iter()
                    .find(|a| a.vault_id == leg.vault_id)
                    .map_or(0, |a| a.attempt);
                (leg.vault_id, leg.parent_root, attempt)
            })
            .collect();
        Established::Facts(Box::new(EstablishedFacts {
            fulfillment_id: derive::fulfillment_id(f),
            claim_entry: HELD_ENTRY,
            external_commitment: e,
            pair: PairStanding::Registered,
            conformance: Validation::Valid,
            parent: ParentPosition::SingleRoot {
                named: *p.parent_claim_ref(),
                held: *p.parent_claim_ref(),
                held_root: *p.void_root(),
            },
            parent_pre_root: *p.void_root(),
            validation: match shape {
                Shape::Invalid => Validation::Invalid,
                Shape::Realized | Shape::Void => Validation::Valid,
            },
            storage_resolved: true,
            verdict: crate::sofi::resolution::VerdictFact::NotARelease,
            legs,
            keys,
            preimage: preimage.clone(),
            evidence: evidence.clone(),
        }))
    }

    /// Any settlement preimage, for facts whose preimage the advance never
    /// reads: a void moves nothing and an invalid installs nothing.
    fn any_preimage() -> SettlementPreimage {
        swap_fixture_n(1).preimage
    }

    /// A receiver whose adoptions the advance never consults, for the same
    /// two cases.
    fn bare_receiver() -> DeviceState {
        DeviceState::new(G, dev(), vec![0x01; 32])
    }

    /// The fixture's own one-hop swap, and a receiver that HAS adopted what
    /// it credits. The facts must describe this very operation — their
    /// preimage has to recompute `P`'s `E` — so these tests stand on the
    /// real rig rather than the synthetic precommit above, whose `E` is a
    /// literal no settlement could produce.
    fn realized_rig() -> (Fixture, DeviceState) {
        let fx = swap_fixture_n(1);
        let mut receiver = DeviceState::new(G, dev(), vec![0x01; 32]);
        for policy_commit in trader_credits(&fx.preimage, &fx.evidence).unwrap() {
            receiver = receiver.adopt_token(policy_commit).unwrap();
        }
        (fx, receiver)
    }

    /// DSM Amendment A48: a `P` on a conditional parent names the exact value
    /// that parent's root cell holds, `F` under its one signature and `P`.
    /// The predecessor's claim entry is that value's digest; a `P` naming the
    /// same fulfillment under any other value is refused, and the one naming
    /// it exactly advances.
    #[test]
    fn a_p_on_a_conditional_parent_names_its_exact_signed_value() {
        let (fx, receiver) = realized_rig();
        let base = &fx.precommit;
        let held_entry = d(0x91);
        let on_conditional = |claim_entry| {
            TraderPrecommitBody::new(
                *base.genesis(),
                *base.device_id(),
                base.position(),
                ParentClaimRef::Conditional {
                    fulfillment_id: d(0x90),
                    claim_entry,
                },
                *base.external_commitment(),
                base.legs().to_vec(),
                *base.realize_root(),
                *base.void_root(),
                *base.storage_set_id(),
                base.signature_alg(),
                base.claimant_public_key(),
            )
            .unwrap()
        };
        let previous = ValidatedEconomicRoot::from_resolved_sofi_position(
            base.position(),
            *base.void_root(),
            held_entry,
        );
        let advance = |p: &TraderPrecommitBody| {
            let f = fulfillment(p);
            advance_resolved(
                &previous,
                p,
                &f,
                p.parent_claim_ref(),
                &established(p, &f, &fx.preimage, &fx.evidence, Shape::Realized),
                &receiver,
            )
        };
        assert_eq!(
            advance(&on_conditional(d(0x92))).map(|a| a.resolution),
            Err(AdvanceError::ParentClaimMismatch),
            "the same fulfillment under another value is another parent"
        );
        assert_eq!(
            advance(&on_conditional(held_entry)).map(|a| a.resolution),
            Ok(Resolution::Realized),
            "the exact value the parent's cell holds"
        );
    }

    #[test]
    fn a_realized_position_installs_the_realize_root() {
        let (fx, receiver) = realized_rig();
        let p = fx.precommit.clone();
        let f = fulfillment(&p);
        let advanced = advance_resolved(
            &previous(*p.void_root()),
            &p,
            &f,
            p.parent_claim_ref(),
            &established(&p, &f, &fx.preimage, &fx.evidence, Shape::Realized),
            &receiver,
        )
        .unwrap();
        assert_eq!(advanced.resolution, Resolution::Realized);
        assert_eq!(advanced.effect, PositionEffect::InstallRealizeRoot);
        assert_eq!(advanced.root.economic_position(), P_POS + 1);
        assert_eq!(advanced.root.economic_root(), *p.realize_root());
        // The claim at q + 1 names K_root(q)'s exact value, the one the facts
        // were established over (DSM Amendment A48).
        assert_eq!(advanced.root.claim_entry(), HELD_ENTRY);
        // The claim accepted at q is C_q, derived from (P, F).
        assert_eq!(
            (
                advanced.claim.genesis(),
                advanced.claim.device_id(),
                advanced.claim.economic_position(),
                advanced.claim.claim_ref()
            ),
            (
                G,
                dev(),
                P_POS + 1,
                derive::claim_ref(&derive::resolution_claim(&p, &f).encode())
            )
        );
    }

    /// THE VERDICT IS THE LADDER'S. Over the same `P`, `F`, evidence and
    /// receiver, the root the advance installs follows what the facts say:
    /// legs final on this operation's `E` install the realize root; a leg
    /// final on another operation's `E` — a reserved key lost — installs the
    /// predecessor's root and moves nothing. Nothing a caller passes names
    /// the resolution; there is no argument to name it with.
    /// MUTATION CONTROL: an advance that installs on anything but the
    /// ladder's answer over these facts turns this red.
    #[test]
    fn the_installed_root_follows_the_ladder_over_the_facts() {
        let (fx, receiver) = realized_rig();
        let p = fx.precommit.clone();
        let f = fulfillment(&p);
        let realized = advance_resolved(
            &previous(*p.void_root()),
            &p,
            &f,
            p.parent_claim_ref(),
            &established(&p, &f, &fx.preimage, &fx.evidence, Shape::Realized),
            &receiver,
        )
        .unwrap();
        assert_eq!(realized.resolution, Resolution::Realized);
        assert_eq!(realized.root.economic_root(), *p.realize_root());
        assert!(!realized.balances.changes().is_empty());

        let void = advance_resolved(
            &previous(*p.void_root()),
            &p,
            &f,
            p.parent_claim_ref(),
            &established(&p, &f, &fx.preimage, &fx.evidence, Shape::Void),
            &receiver,
        )
        .unwrap();
        assert_eq!(void.resolution, Resolution::Void);
        assert_eq!(void.effect, PositionEffect::InstallPreviousRoot);
        assert_eq!(void.root.economic_root(), *p.void_root());
        assert!(void.balances.changes().is_empty());

        assert_eq!(
            advance_resolved(
                &previous(*p.void_root()),
                &p,
                &f,
                p.parent_claim_ref(),
                &established(&p, &f, &fx.preimage, &fx.evidence, Shape::Invalid),
                &receiver,
            ),
            Err(AdvanceError::LineageIsTerminal)
        );
    }

    /// Facts the ladder does not resolve install nothing, and say why: an
    /// unregistered fulfillment (rung 0), a leg whose key is still open
    /// (rung 6). Not a result, and never a root.
    #[test]
    fn facts_the_ladder_does_not_resolve_install_nothing() {
        let (fx, receiver) = realized_rig();
        let p = fx.precommit.clone();
        let f = fulfillment(&p);
        let Established::Facts(complete) =
            established(&p, &f, &fx.preimage, &fx.evidence, Shape::Realized)
        else {
            unreachable!("stated facts")
        };
        let unregistered = EstablishedFacts {
            pair: PairStanding::Pending,
            ..(*complete).clone()
        };
        assert_eq!(
            advance_resolved(
                &previous(*p.void_root()),
                &p,
                &f,
                p.parent_claim_ref(),
                &Established::Facts(Box::new(unregistered)),
                &receiver,
            ),
            Err(AdvanceError::FactsIncomplete(Incomplete::NotRegistered))
        );
        let open = EstablishedFacts {
            legs: vec![LegFacts {
                cell: CellFact::Open,
                ..complete.legs[0]
            }],
            storage_resolved: false,
            ..*complete
        };
        assert_eq!(
            advance_resolved(
                &previous(*p.void_root()),
                &p,
                &f,
                p.parent_claim_ref(),
                &Established::Facts(Box::new(open)),
                &receiver,
            ),
            Err(AdvanceError::FactsIncomplete(Incomplete::StorageNotFinal))
        );
    }

    /// An exercise refuted by its own bytes installs nothing: registered, it
    /// is Invalid and the lineage is terminal; unregistered, it is not
    /// resolved at all (§24 step 0).
    #[test]
    fn a_refuted_exercise_installs_nothing() {
        let pre = d(0xA0);
        let p = precommit(pre, d(0xA1));
        let f = fulfillment(&p);
        let refuted = |pair| {
            Established::RefutedInHand(RefutedPosition {
                fulfillment_id: derive::fulfillment_id(&f),
                claim_entry: HELD_ENTRY,
                external_commitment: *p.external_commitment(),
                refuted: RefutedInHand::Conformance,
                pair,
            })
        };
        assert_eq!(
            advance_resolved(
                &previous(pre),
                &p,
                &f,
                p.parent_claim_ref(),
                &refuted(PairStanding::Registered),
                &bare_receiver(),
            ),
            Err(AdvanceError::LineageIsTerminal)
        );
        assert_eq!(
            advance_resolved(
                &previous(pre),
                &p,
                &f,
                p.parent_claim_ref(),
                &refuted(PairStanding::Pending),
                &bare_receiver(),
            ),
            Err(AdvanceError::FactsIncomplete(Incomplete::NotRegistered))
        );
    }

    /// The swap the realized rig resolves: `AMOUNT_IN` of its first token
    /// out of the trader's 50 000, and its exact output of the last one in.
    fn swap_terms(fx: &Fixture) -> (D32, D32, u64) {
        match fx.preimage.settlement() {
            crate::sofi::wire::SettlementBody::Swap {
                token_in,
                token_out,
                exact_out,
                ..
            } => (*token_in, *token_out, *exact_out),
            crate::sofi::wire::SettlementBody::Close { .. }
            | crate::sofi::wire::SettlementBody::Release { .. } => {
                panic!("the realized rig is a swap")
            }
        }
    }

    /// A Realized position moves the trader's balances to what its realize
    /// root holds, and a head holding what the pre-root held takes exactly
    /// those balances.
    #[test]
    fn a_realized_position_moves_exactly_the_balances_its_realize_root_holds() {
        use crate::sofi::validation::fixtures::AMOUNT_IN;
        let (fx, receiver) = realized_rig();
        let (token_in, token_out, exact_out) = swap_terms(&fx);
        let p = fx.precommit.clone();
        let f = fulfillment(&p);
        let advanced = advance_resolved(
            &previous(*p.void_root()),
            &p,
            &f,
            p.parent_claim_ref(),
            &established(&p, &f, &fx.preimage, &fx.evidence, Shape::Realized),
            &receiver,
        )
        .unwrap();
        let mut changes = advanced.balances.changes().to_vec();
        changes.sort_by_key(|c| c.policy_commit);
        let mut expected = vec![
            TraderBalanceChange {
                policy_commit: token_in,
                before: 50_000,
                after: 50_000 - AMOUNT_IN,
            },
            TraderBalanceChange {
                policy_commit: token_out,
                before: 0,
                after: exact_out,
            },
        ];
        expected.sort_by_key(|c| c.policy_commit);
        assert_eq!(changes, expected);

        let holding = receiver.created_token(token_in, 50_000).unwrap();
        let resolved = holding.with_resolved_position(&advanced.balances).unwrap();
        assert_eq!(resolved.balance(&token_in), 50_000 - AMOUNT_IN);
        assert_eq!(resolved.balance(&token_out), exact_out);
        // The balances only: the resolution is not a transition, so the
        // device root is the one that registered the position.
        assert_eq!(resolved.root(), holding.root());
    }

    /// The balances a resolution moves start from the pre-root's. A head that
    /// holds anything else did not register the position, and takes nothing.
    #[test]
    fn a_head_that_does_not_hold_the_pre_balances_takes_no_resolution() {
        let (fx, receiver) = realized_rig();
        let (token_in, ..) = swap_terms(&fx);
        let p = fx.precommit.clone();
        let f = fulfillment(&p);
        let advanced = advance_resolved(
            &previous(*p.void_root()),
            &p,
            &f,
            p.parent_claim_ref(),
            &established(&p, &f, &fx.preimage, &fx.evidence, Shape::Realized),
            &receiver,
        )
        .unwrap();
        assert!(receiver.with_resolved_position(&advanced.balances).is_err());
        let short = receiver.created_token(token_in, 49_999).unwrap();
        assert!(short.with_resolved_position(&advanced.balances).is_err());
    }

    /// A Void position moves nothing: the head it leaves is the head it had.
    #[test]
    fn a_void_position_moves_no_balance() {
        let pre = d(0xA0);
        let p = precommit(pre, d(0xA1));
        let f = fulfillment(&p);
        let advanced = advance_resolved(
            &previous(pre),
            &p,
            &f,
            p.parent_claim_ref(),
            &established(&p, &f, &any_preimage(), &Evidence::default(), Shape::Void),
            &bare_receiver(),
        )
        .unwrap();
        assert!(advanced.balances.changes().is_empty());
    }

    /// SofiVoid has zero mutations: the position exists, it is terminal, and
    /// the lineage continues exactly where it was.
    #[test]
    fn a_void_position_installs_the_previous_root() {
        let pre = d(0xA0);
        let p = precommit(pre, d(0xA1));
        let f = fulfillment(&p);
        let advanced = advance_resolved(
            &previous(pre),
            &p,
            &f,
            p.parent_claim_ref(),
            &established(&p, &f, &any_preimage(), &Evidence::default(), Shape::Void),
            &bare_receiver(),
        )
        .unwrap();
        assert_eq!(advanced.resolution, Resolution::Void);
        assert_eq!(advanced.root.economic_position(), P_POS + 1);
        assert_eq!(advanced.root.economic_root(), pre);
    }

    /// A leaf cache row for `state`, as this device's tree holds it.
    fn row_of(state: &EconomicLeafState) -> LeafRow {
        (
            state.leaf_key(&G, &dev()),
            state.leaf_value().unwrap(),
            state.encode().unwrap(),
        )
    }

    /// The root `rows` recompute: what the test expects, computed apart from
    /// the function under test.
    fn root_of(rows: &[LeafRow]) -> D32 {
        let mut tree = EconomicSmt::new();
        for (key, value, ..) in rows {
            tree.insert(*key, *value);
        }
        tree.root()
    }

    /// The realized rig's trader before the trade: the token it spends and
    /// its relationship with the one vault, the cache behind `P.void_root`.
    fn rig_rows(fx: &Fixture) -> Vec<LeafRow> {
        use crate::sofi::validation::fixtures::{balance, base_of, vault_id_of};
        let (token_in, ..) = swap_terms(fx);
        vec![
            row_of(&EconomicLeafState::Balance(balance(token_in, 50_000))),
            row_of(&EconomicLeafState::Relationship(TraderRelationshipLeaf {
                vault_id: vault_id_of(0),
                leaf: base_of(0),
            })),
        ]
    }

    /// An ordinary cache of two balances, and the void advance over it: the
    /// predecessor's root is the one these rows recompute.
    fn void_over_rows() -> (Vec<LeafRow>, ResolvedAdvance) {
        use crate::sofi::validation::fixtures::balance;
        let rows = vec![
            row_of(&EconomicLeafState::Balance(balance(d(0x7A), 40))),
            row_of(&EconomicLeafState::Balance(balance(d(0x7B), 9))),
        ];
        let pre = root_of(&rows);
        let p = precommit(pre, d(0xA1));
        let f = fulfillment(&p);
        let advanced = advance_resolved(
            &previous(pre),
            &p,
            &f,
            p.parent_claim_ref(),
            &established(&p, &f, &any_preimage(), &Evidence::default(), Shape::Void),
            &bare_receiver(),
        )
        .unwrap();
        (rows, advanced)
    }

    /// THE LEAVES BEHIND A REALIZED ROOT ARE CORE'S (SoFi §2.1). The
    /// predecessor's cache with what `T°` writes put in recomputes
    /// `P.R_realize`, and the rows are exactly the states the trade leaves:
    /// the token spent, the token received, the relationship advanced by `E`.
    /// The device writes them and computes no root of its own.
    #[test]
    fn a_realized_position_installs_the_leaves_that_recompute_its_realize_root() {
        use crate::sofi::validation::fixtures::{balance, base_of, vault_id_of, AMOUNT_IN};
        let (fx, receiver) = realized_rig();
        let (token_in, token_out, exact_out) = swap_terms(&fx);
        let p = fx.precommit.clone();
        let f = fulfillment(&p);
        let current = rig_rows(&fx);
        assert_eq!(root_of(&current), *p.void_root(), "the predecessor's cache");
        let advanced = advance_resolved(
            &previous(*p.void_root()),
            &p,
            &f,
            p.parent_claim_ref(),
            &established(&p, &f, &fx.preimage, &fx.evidence, Shape::Realized),
            &receiver,
        )
        .unwrap();
        let installed = advanced.installed_leaves(current).unwrap();
        assert_eq!(root_of(installed.rows()), *p.realize_root());
        let mut expected = vec![
            row_of(&EconomicLeafState::Balance(balance(
                token_in,
                50_000 - AMOUNT_IN,
            ))),
            row_of(&EconomicLeafState::Balance(balance(token_out, exact_out))),
            row_of(&EconomicLeafState::Relationship(TraderRelationshipLeaf {
                vault_id: vault_id_of(0),
                leaf: derive::relationship_leaf_next(&base_of(0), p.external_commitment()),
            })),
        ];
        expected.sort();
        assert_eq!(installed.rows(), expected.as_slice());
    }

    /// A WALLET RESTORED FROM ITS PHRASE REBUILDS EXACTLY WHAT ITS DEVICE
    /// ADMITTED (DSM Amendment A40). Over the same `P`, `F` and facts, the
    /// replay of the trader's own position derives the same verdict, root,
    /// claim, balances, leaves and vault states as the advance its device ran,
    /// realized or void. A restored device holds no adoption yet and needs
    /// none: its leaves still recompute the realize root over the cache the
    /// position was taken on, and over any other cache they are refused.
    /// MUTATION CONTROL: a replay that leaves out the leaves a realized
    /// position writes turns this red.
    #[test]
    fn a_replayed_own_position_derives_exactly_what_its_device_admitted() {
        use crate::sofi::validation::fixtures::balance;
        let (fx, receiver) = realized_rig();
        let p = fx.precommit.clone();
        let f = fulfillment(&p);
        for shape in [Shape::Realized, Shape::Void] {
            let facts = established(&p, &f, &fx.preimage, &fx.evidence, shape);
            let admitted = advance_resolved(
                &previous(*p.void_root()),
                &p,
                &f,
                p.parent_claim_ref(),
                &facts,
                &receiver,
            )
            .unwrap();
            let replayed = advance_own_replayed(
                &previous(*p.void_root()),
                &p,
                &f,
                p.parent_claim_ref(),
                &facts,
            )
            .unwrap();
            assert_eq!(replayed, admitted);
        }

        let facts = established(&p, &f, &fx.preimage, &fx.evidence, Shape::Realized);
        assert!(matches!(
            advance_resolved(
                &previous(*p.void_root()),
                &p,
                &f,
                p.parent_claim_ref(),
                &facts,
                &bare_receiver(),
            ),
            Err(AdvanceError::TokenNotAdopted { .. })
        ));
        let replayed = advance_own_replayed(
            &previous(*p.void_root()),
            &p,
            &f,
            p.parent_claim_ref(),
            &facts,
        )
        .unwrap();
        let installed = replayed.installed_leaves(rig_rows(&fx)).unwrap();
        assert_eq!(root_of(installed.rows()), *p.realize_root());
        let mut other = rig_rows(&fx);
        other.push(row_of(&EconomicLeafState::Balance(balance(d(0x7C), 3))));
        assert!(matches!(
            replayed.installed_leaves(other),
            Err(LeafCacheError::DoesNotRecomputeTheRoot { root, .. })
                if root == *p.realize_root()
        ));
    }

    /// A CACHE THAT IS NOT THE PREDECESSOR'S INSTALLS NOTHING. A realized
    /// trade over a cache holding a leaf `P.void_root` does not, and a void
    /// over a cache missing one, give rows that do not recompute the root the
    /// advance installed: each is refused, and nothing is handed back to
    /// write. A void over the whole cache installs it unchanged.
    /// MUTATION CONTROL: the root check removed turns this red.
    #[test]
    fn leaves_that_do_not_recompute_the_installed_root_are_refused() {
        use crate::sofi::validation::fixtures::balance;
        let (fx, receiver) = realized_rig();
        let p = fx.precommit.clone();
        let f = fulfillment(&p);
        let realized = advance_resolved(
            &previous(*p.void_root()),
            &p,
            &f,
            p.parent_claim_ref(),
            &established(&p, &f, &fx.preimage, &fx.evidence, Shape::Realized),
            &receiver,
        )
        .unwrap();
        let mut extra = rig_rows(&fx);
        extra.push(row_of(&EconomicLeafState::Balance(balance(d(0x7C), 3))));
        assert!(matches!(
            realized.installed_leaves(extra),
            Err(LeafCacheError::DoesNotRecomputeTheRoot { root, .. })
                if root == *p.realize_root()
        ));

        let (rows, void) = void_over_rows();
        // The cache comes back in key order, the order it is stored in.
        let mut in_key_order = rows.clone();
        in_key_order.sort();
        assert_eq!(
            void.installed_leaves(rows.clone()).unwrap().rows(),
            in_key_order.as_slice()
        );
        assert!(matches!(
            void.installed_leaves(rows[..1].to_vec()),
            Err(LeafCacheError::DoesNotRecomputeTheRoot { root, .. })
                if root == root_of(&rows)
        ));
    }

    /// EVERY ROW'S BYTES ARE THE STATE ITS VALUE HASHES. A row whose key and
    /// value are right — so the root still recomputes — but whose bytes are
    /// another state's, or no state at all, is refused: the cache a device
    /// decodes its balances from is the one the root commits.
    /// MUTATION CONTROL: the row binding removed turns this red.
    #[test]
    fn a_row_whose_bytes_are_not_its_state_is_refused() {
        use crate::sofi::validation::fixtures::balance;
        let (rows, void) = void_over_rows();
        let key = rows[0].0;
        let mut forged = rows.clone();
        forged[0].2 = EconomicLeafState::Balance(balance(d(0x7A), 41))
            .encode()
            .unwrap();
        assert_eq!(
            root_of(&forged),
            root_of(&rows),
            "the root still recomputes"
        );
        assert_eq!(
            void.installed_leaves(forged),
            Err(LeafCacheError::RowIsNotItsState { key })
        );
        let mut junk = rows;
        junk[0].2 = vec![0x00, 0x01];
        assert!(matches!(
            void.installed_leaves(junk),
            Err(LeafCacheError::RowDoesNotDecode { key: at, .. }) if at == key
        ));
    }

    /// The names a setup in these tests carries besides its predecessor.
    fn setup_names(vault_id: D32) -> SetupNames<'static> {
        SetupNames {
            genesis: G,
            device_id: dev(),
            vault_id,
            claim_ref: d(0x66),
            signature_alg: SIG_ALG,
            claimant_public_key: &[0x01; 64],
        }
    }

    /// THE SETUP BODY IS CORE'S (SoFi §2.1, F1). On a predecessor at `p`
    /// whose tree holds a balance, the body names `p` and the root of that
    /// tree with `h⁰` of the setup id at `p` inserted at the relationship key
    /// — the leaf a trade over the vault later advances from.
    #[test]
    fn a_setup_body_names_its_predecessor_and_the_root_the_insertion_gives() {
        use crate::sofi::validation::fixtures::balance;
        let vault_id = d(0xC1);
        let held = [row_of(&EconomicLeafState::Balance(balance(d(0x7A), 40)))];
        let mut pre_tree = EconomicSmt::new();
        pre_tree.insert(held[0].0, held[0].1);
        let body =
            setup_body(&previous(root_of(&held)), &pre_tree, &setup_names(vault_id)).unwrap();
        let h0 = derive::relationship_leaf_genesis(&derive::setup_id(&G, &dev(), P_POS, &vault_id));
        let after = [
            held[0].clone(),
            row_of(&EconomicLeafState::Relationship(TraderRelationshipLeaf {
                vault_id,
                leaf: h0,
            })),
        ];
        assert_eq!(body.position(), P_POS);
        assert_eq!(*body.setup_root(), root_of(&after));
        assert_eq!(
            (
                *body.genesis(),
                *body.device_id(),
                *body.vault_id(),
                *body.claim_ref()
            ),
            (G, dev(), vault_id, d(0x66))
        );
    }

    /// A setup body is built only on the predecessor's own tree, and only
    /// from absent: a tree at another root, and a vault this identity already
    /// holds a relationship with, are refused before anything is signed.
    #[test]
    fn a_setup_body_is_not_built_off_the_predecessor_or_over_a_relationship() {
        use crate::sofi::validation::fixtures::balance;
        let vault_id = d(0xC1);
        let held = row_of(&EconomicLeafState::Balance(balance(d(0x7A), 40)));
        let mut pre_tree = EconomicSmt::new();
        pre_tree.insert(held.0, held.1);
        assert_eq!(
            setup_body(&previous(d(0xA0)), &pre_tree, &setup_names(vault_id)),
            Err(SetupBodyError::PreTreeIsNotThePredecessor {
                predecessor: d(0xA0),
                tree: pre_tree.root(),
            })
        );
        let first = setup_body(
            &previous(pre_tree.root()),
            &pre_tree,
            &setup_names(vault_id),
        )
        .unwrap();
        let mut set_up = pre_tree.clone();
        let relationship = row_of(&EconomicLeafState::Relationship(TraderRelationshipLeaf {
            vault_id,
            leaf: derive::relationship_leaf_genesis(&derive::setup_id(
                &G,
                &dev(),
                P_POS,
                &vault_id,
            )),
        }));
        set_up.insert(relationship.0, relationship.1);
        assert_eq!(set_up.root(), *first.setup_root());
        assert_eq!(
            setup_body(&previous(set_up.root()), &set_up, &setup_names(vault_id)),
            Err(SetupBodyError::SetupAlreadyExists)
        );
    }

    #[test]
    fn an_invalid_position_installs_nothing() {
        let pre = d(0xA0);
        let p = precommit(pre, d(0xA1));
        let f = fulfillment(&p);
        assert_eq!(
            advance_resolved(
                &previous(pre),
                &p,
                &f,
                p.parent_claim_ref(),
                &established(
                    &p,
                    &f,
                    &any_preimage(),
                    &Evidence::default(),
                    Shape::Invalid
                ),
                &bare_receiver(),
            ),
            Err(AdvanceError::LineageIsTerminal)
        );
    }

    /// Each conjunct is a separate reason to refuse, so removing any one of
    /// them is a hole rather than a nuance.
    #[test]
    fn advance_is_refused_on_each_missing_conjunct() {
        let pre = d(0xA0);
        let realize = d(0xA1);
        let p = precommit(pre, realize);
        let f = fulfillment(&p);
        let facts = established(&p, &f, &any_preimage(), &Evidence::default(), Shape::Void);

        // The predecessor is at another position.
        assert!(matches!(
            advance_resolved(
                &ValidatedEconomicRoot::rehydrate_from_admitted_store(
                    crate::economic::lineage::AdmittedEconomicPosition::SingleRoot {
                        economic_position: P_POS + 3,
                        economic_root: pre,
                        claim_ref: d(0x66),
                        claim_entry: crate::economic::lineage::activation_parent(),
                    },
                )
                .expect("an ordinary admitted position"),
                &p,
                &f,
                p.parent_claim_ref(),
                &facts,
                &bare_receiver(),
            ),
            Err(AdvanceError::PositionIsNotSuccessor { .. })
        ));

        // F is not at q.
        let wrong_q = TraderFulfillmentBody::new(
            derive::precommit_id(&p),
            vec![d(0x01)],
            vec![crate::sofi::wire::AttemptEntry {
                vault_id: d(0xC1),
                attempt: 0,
            }],
            P_POS + 2,
            SIG_ALG,
            &[0x01; 64],
            crate::sofi::validation::fixtures::TRADER_ATT_A,
        )
        .unwrap();
        assert!(matches!(
            advance_resolved(
                &previous(pre),
                &p,
                &wrong_q,
                p.parent_claim_ref(),
                &facts,
                &bare_receiver()
            ),
            Err(AdvanceError::PositionIsNotSuccessor { .. })
        ));

        // P was built on another root (P15-2).
        assert!(matches!(
            advance_resolved(
                &previous(d(0xBB)),
                &p,
                &f,
                p.parent_claim_ref(),
                &facts,
                &bare_receiver()
            ),
            Err(AdvanceError::PreRootIsNotThePredecessor { .. })
        ));

        // The claim at K_root(p) is not the one P names.
        assert_eq!(
            advance_resolved(
                &previous(pre),
                &p,
                &f,
                &ParentClaimRef::Conditional {
                    fulfillment_id: d(0x77),
                    claim_entry: d(0x78),
                },
                &facts,
                &bare_receiver()
            ),
            Err(AdvanceError::ParentClaimMismatch)
        );

        // The facts were established for another exercise.
        let other = precommit(pre, d(0xA2));
        let other_facts = established(
            &other,
            &fulfillment(&other),
            &any_preimage(),
            &Evidence::default(),
            Shape::Void,
        );
        assert!(matches!(
            advance_resolved(
                &previous(pre),
                &p,
                &f,
                p.parent_claim_ref(),
                &other_facts,
                &bare_receiver()
            ),
            Err(AdvanceError::FactsAreNotThisOperation { .. })
        ));
    }

    /// A fulfillment of ANOTHER precommit is another exercise, so facts
    /// established for this one cannot advance the position under it even
    /// at the right place in the lineage.
    #[test]
    fn a_fulfillment_of_another_precommit_cannot_advance_this_position() {
        let pre = d(0xA0);
        let p = precommit(pre, d(0xA1));
        let other = precommit(pre, d(0xA2));
        let f = fulfillment(&p);
        let other_f = fulfillment(&other);
        assert_ne!(derive::precommit_id(&p), derive::precommit_id(&other));
        assert!(matches!(
            advance_resolved(
                &previous(pre),
                &p,
                &other_f,
                p.parent_claim_ref(),
                &established(&p, &f, &any_preimage(), &Evidence::default(), Shape::Void),
                &bare_receiver(),
            ),
            Err(AdvanceError::FactsAreNotThisOperation { .. })
        ));
    }

    // ── genesis ──────────────────────────────────────────────────────────

    fn genesis_state(reserve_a: u64, reserve_b: u64, generation: u64) -> VaultStateLeaf {
        VaultStateLeaf {
            owner_genesis: G,
            owner_device_id: dev(),
            create_position: P_POS,
            market_policy: market().2,
            fee_policy: d(0x32),
            release_policy: d(0x33),
            storage_set_id: d(0x77),
            generation,
            reserve_a,
            reserve_b,
            status: VAULT_STATUS_ACTIVE,
        }
    }

    fn market() -> (crate::ccb::state::MarketPolicy, Vec<u8>, D32) {
        let policy =
            crate::ccb::state::MarketPolicy::beta_constant_product(d(0x40), d(0x41)).unwrap();
        let bytes = policy.encode();
        let addr =
            crate::ccb::decode::policy_object_address(crate::ccb::class::MARKET_POLICY, &bytes)
                .unwrap();
        (policy, bytes, addr)
    }

    fn genesis_parts() -> (VaultGenesisPreimage, VaultCreation) {
        let state = genesis_state(1_000, 2_000, 0);
        let preimage = VaultGenesisPreimage {
            owner_genesis: G,
            owner_device_id: dev(),
            create_position: P_POS,
            state: state.clone(),
        };
        let vault_id = preimage.vault_id();
        let creation = VaultCreation {
            vault_id,
            genesis_root: genesis_root(&vault_id, &state).unwrap(),
            amount_a: 1_000,
            amount_b: 2_000,
        };
        (preimage, creation)
    }

    /// `R_0` holds the state leaf and nothing else.
    #[test]
    fn the_genesis_root_holds_only_the_state_leaf() {
        let (preimage, creation) = genesis_parts();
        let vault_id = preimage.vault_id();
        let mut with_a_relationship = crate::economic::tree::EconomicSmt::new();
        with_a_relationship.insert(
            derive::vault_state_key(&vault_id),
            derive::vault_state_leaf_value(&preimage.state).unwrap(),
        );
        with_a_relationship.insert(derive::relationship_key(&G, &dev(), &vault_id), d(0x5B));
        assert_ne!(creation.genesis_root, with_a_relationship.root());
    }

    /// The relationship leaf is an economic leaf with the SoFi key.
    #[test]
    fn the_relationship_leaf_is_an_economic_leaf_with_the_sofi_key() {
        let leaf = TraderRelationshipLeaf {
            vault_id: d(0xC1),
            leaf: d(0x0B),
        };
        let state = EconomicLeafState::Relationship(leaf);
        assert_eq!(
            state.class(),
            crate::ccb::class::SOFI_TRADER_RELATIONSHIP_LEAF
        );
        assert_eq!(state.encode().unwrap(), leaf.encode());
        assert_eq!(
            state.leaf_key(&G, &dev()),
            derive::relationship_key(&G, &dev(), &d(0xC1))
        );
        // It carries no amount, so it can never be read as a credit needing a
        // funding source.
        assert_eq!(state.credit_amount(), None);
    }

    /// And the creation record is one too, with ITS own key.
    #[test]
    fn the_creation_record_is_an_economic_leaf_with_its_own_key() {
        let record = VaultCreation {
            vault_id: d(0xC1),
            genesis_root: d(0x0C),
            amount_a: 1,
            amount_b: 2,
        };
        let state = EconomicLeafState::VaultCreation(record);
        assert_eq!(state.class(), crate::ccb::class::SOFI_VAULT_CREATION);
        assert_eq!(state.encode().unwrap(), record.encode());
        assert_eq!(
            state.leaf_key(&G, &dev()),
            derive::vault_creation_key(&G, &dev(), &d(0xC1))
        );
        // NOT the storage locator: an economic address and a storage
        // coordinate are different namespaces, and one derivation serving both
        // is how they collide.
        assert_ne!(
            state.leaf_key(&G, &dev()),
            derive::vault_genesis_locator(&d(0xC1))
        );
        assert_eq!(state.credit_amount(), None);
    }

    // ── the core-local fence ─────────────────────────────────────────────

    /// A conditional predecessor that has not resolved blocks EVERYTHING
    /// beneath it, whichever of its two roots a descendant guesses.
    #[test]
    fn nothing_descends_from_an_unresolved_conditional_predecessor() {
        for guess in [d(0xA0), d(0xA1), d(0x00)] {
            assert_eq!(
                descendant_fence(PredecessorClaim::ConditionalUnresolved, &guess),
                Err(FenceError::PredecessorIsUnresolved)
            );
        }
    }

    /// Once it resolves, exactly one root is admissible — the one it selected.
    #[test]
    fn a_resolved_predecessor_admits_only_the_root_it_selected() {
        let selected = d(0xA1);
        assert_eq!(
            descendant_fence(
                PredecessorClaim::ConditionalResolved {
                    selected_root: selected
                },
                &selected
            ),
            Ok(())
        );
        assert_eq!(
            descendant_fence(
                PredecessorClaim::ConditionalResolved {
                    selected_root: selected
                },
                &d(0xA0)
            ),
            Err(FenceError::PreRootIsNotTheSelectedRoot {
                selected,
                descendant_pre: d(0xA0)
            })
        );
    }

    /// TERMINAL IS NOT A PREDECESSOR STATE — the boundary that replaces the
    /// old fabricated `ConditionalTerminal` assertion.
    ///
    /// That test built a value no production path could construct and checked
    /// the fence refused it, which proved only that the arm existed. The real
    /// rule is upstream: a resolution ending Invalid selects NO root, so
    /// `advance_resolved` returns `LineageIsTerminal` and yields no
    /// `ValidatedEconomicRoot`. With no root there is nothing to record — every
    /// `AdmittedEconomicPosition` arm carries either a selected root or the two
    /// a route committed — so no `PredecessorClaim` ever describes a terminal
    /// position and the fence is never asked about one.
    #[test]
    fn a_terminal_resolution_never_becomes_an_admitted_position() {
        let pre = d(0x70);
        let p = precommit(pre, d(0xA1));
        let f = fulfillment(&p);
        // 1. Terminal yields no validated root, so the chain stops here.
        assert_eq!(
            advance_resolved(
                &previous(pre),
                &p,
                &f,
                p.parent_claim_ref(),
                &established(
                    &p,
                    &f,
                    &any_preimage(),
                    &Evidence::default(),
                    Shape::Invalid
                ),
                &bare_receiver()
            ),
            Err(AdvanceError::LineageIsTerminal)
        );

        // 2. And no admitted shape could carry one if it did. Exhaustive on
        //    purpose: a new `AdmittedEconomicPosition` arm fails to compile
        //    HERE, forcing a ruling on whether it may be a predecessor.
        use crate::economic::lineage::AdmittedEconomicPosition;
        let shapes = [
            AdmittedEconomicPosition::SingleRoot {
                economic_position: 4,
                economic_root: d(0xA0),
                claim_ref: d(0x66),
                claim_entry: crate::economic::lineage::activation_parent(),
            },
            AdmittedEconomicPosition::ResolvedSofi {
                economic_position: 4,
                selected_root: d(0xA0),
                fulfillment_id: d(0xF1),
                claim_ref: d(0x66),
                claim_entry: crate::economic::lineage::activation_parent(),
            },
            AdmittedEconomicPosition::UnresolvedSofi {
                economic_position: 4,
                fulfillment_id: d(0xF1),
                realize_root: d(0xA1),
                void_root: d(0xA2),
            },
        ];
        for shape in shapes {
            match shape {
                AdmittedEconomicPosition::SingleRoot { .. }
                | AdmittedEconomicPosition::ResolvedSofi { .. }
                | AdmittedEconomicPosition::UnresolvedSofi { .. } => {}
            }
            // Every shape maps to a claim the fence can decide — none is
            // terminal, and none needs a terminal arm to be decided.
            let _ = descendant_fence(shape.predecessor_claim(), &d(0xA0));
        }

        // 3. The ordinary predecessor still does not fence.
        assert_eq!(
            descendant_fence(PredecessorClaim::SingleRoot, &d(0xA0)),
            Ok(())
        );
    }

    /// THE ADOPTION INVARIANT on the resolved SoFi seam. Everything else about
    /// this operation is in order — positions chain, roots match, the claim is
    /// the one `P` names — and it is still refused, because the token it would
    /// credit was never adopted here. Nobody adopts on the receiver's behalf.
    /// SoFi Amendment S15 (MR-SOFI-0348): adoption is the trader's own
    /// construction predicate, not part of resolving its position for anyone
    /// else. The facts the trader's own advance refuses for want of an
    /// adoption advance another verifier's walk to the same root and the same
    /// accepted claim, with no adoption state of the trader's in hand.
    #[test]
    fn another_verifier_resolves_the_position_without_the_traders_adoptions() {
        let (fx, _) = realized_rig();
        let p = fx.precommit.clone();
        let f = fulfillment(&p);
        let credits = trader_credits(&fx.preimage, &fx.evidence).unwrap();
        let facts = established(&p, &f, &fx.preimage, &fx.evidence, Shape::Realized);
        let bare = DeviceState::new(G, dev(), vec![0x01; 32]);
        let previous_root = previous(*p.void_root());
        assert_eq!(
            advance_resolved(&previous_root, &p, &f, p.parent_claim_ref(), &facts, &bare),
            Err(AdvanceError::TokenNotAdopted {
                policy_commit: credits[0]
            })
        );
        let peer = advance_peer_resolved(&previous_root, &p, &f, p.parent_claim_ref(), &facts)
            .expect("another verifier resolves the position");
        let adopter = bare.adopt_token(credits[0]).unwrap();
        let own = advance_resolved(
            &previous_root,
            &p,
            &f,
            p.parent_claim_ref(),
            &facts,
            &adopter,
        )
        .expect("the trader that adopted it advances");
        assert_eq!(peer.resolution, Resolution::Realized);
        assert_eq!(peer.root, own.root);
        assert_eq!(peer.claim, own.claim);
    }

    #[test]
    fn a_realized_position_crediting_an_unadopted_token_is_refused() {
        let (fx, _) = realized_rig();
        let p = fx.precommit.clone();
        let f = fulfillment(&p);
        let credits = trader_credits(&fx.preimage, &fx.evidence).unwrap();
        assert_eq!(credits.len(), 1, "a one-hop swap credits its output only");
        let facts = established(&p, &f, &fx.preimage, &fx.evidence, Shape::Realized);

        // A receiver that has adopted NOTHING.
        let bare = DeviceState::new(G, dev(), vec![0x01; 32]);
        assert!(!bare.has_adopted(&credits[0]));
        assert_eq!(
            advance_resolved(
                &previous(*p.void_root()),
                &p,
                &f,
                p.parent_claim_ref(),
                &facts,
                &bare,
            ),
            Err(AdvanceError::TokenNotAdopted {
                policy_commit: credits[0]
            })
        );

        // The same bytes, once the policy was installed here first.
        let adopter = bare.adopt_token(credits[0]).unwrap();
        assert!(advance_resolved(
            &previous(*p.void_root()),
            &p,
            &f,
            p.parent_claim_ref(),
            &facts,
            &adopter,
        )
        .is_ok());
    }

    /// The gate cannot be skipped by withholding what it reads: a realized
    /// advance derives its credits and balances from the evidence inside the
    /// facts, and facts whose evidence holds nothing are refused rather than
    /// crediting nothing. There is no argument a caller can omit to avoid
    /// being checked.
    #[test]
    fn a_realized_advance_without_the_evidence_it_was_reached_on_is_refused() {
        let (fx, receiver) = realized_rig();
        let p = fx.precommit.clone();
        let f = fulfillment(&p);
        assert!(matches!(
            advance_resolved(
                &previous(*p.void_root()),
                &p,
                &f,
                p.parent_claim_ref(),
                &established(&p, &f, &fx.preimage, &Evidence::default(), Shape::Realized),
                &receiver,
            ),
            Err(AdvanceError::CreditsNotDerivable | AdvanceError::BalancesNotDerivable(..))
        ));
    }

    /// Nor by presenting SOMEBODY ELSE'S facts. Facts established for another
    /// operation — another `P`, `F` and `E` — are refused at the binding;
    /// facts bound to this operation whose preimage is another settlement's
    /// are refused where `E` is recomputed. A producer holding the evidence
    /// of a fully adopted settlement cannot install this operation's root
    /// behind it: the gate would be checking an operation nobody was
    /// installing.
    #[test]
    fn facts_established_for_another_operation_are_refused() {
        let (fx, receiver) = realized_rig();
        let other = swap_fixture_n(2);
        let p = fx.precommit.clone();
        let f = fulfillment(&p);
        let other_f = fulfillment(&other.precommit);
        assert!(matches!(
            advance_resolved(
                &previous(*p.void_root()),
                &p,
                &f,
                p.parent_claim_ref(),
                &established(
                    &other.precommit,
                    &other_f,
                    &other.preimage,
                    &other.evidence,
                    Shape::Realized
                ),
                &receiver,
            ),
            Err(AdvanceError::FactsAreNotThisOperation { .. })
        ));
        // Bound to this operation, over another operation's preimage.
        assert!(matches!(
            advance_resolved(
                &previous(*p.void_root()),
                &p,
                &f,
                p.parent_claim_ref(),
                &established(&p, &f, &other.preimage, &other.evidence, Shape::Realized),
                &receiver,
            ),
            Err(AdvanceError::PreimageIsNotThisOperation { .. })
        ));
    }

    /// A VOID moves nothing, so it needs no adoption: refusing it would
    /// strand a lineage over a token that never arrived.
    #[test]
    fn a_void_needs_no_adoption() {
        let (fx, _) = realized_rig();
        let p = fx.precommit.clone();
        let f = fulfillment(&p);
        let advanced = advance_resolved(
            &previous(*p.void_root()),
            &p,
            &f,
            p.parent_claim_ref(),
            &established(&p, &f, &fx.preimage, &fx.evidence, Shape::Void),
            &bare_receiver(),
        )
        .unwrap();
        assert_eq!(advanced.root.economic_root(), *p.void_root());
    }

    /// THE MULTI-HOP CASE. A route `A -> B -> C` obliges the trader to have
    /// adopted `C` and nothing else. `B` is held by the DLVs across the hop
    /// and never becomes a trader balance leaf, so requiring its adoption
    /// would refuse a route over an asset the trader never receives.
    #[test]
    fn a_route_does_not_oblige_the_trader_to_adopt_what_it_passes_through() {
        let fx = swap_fixture_n(2);
        let p = fx.precommit.clone();
        let f = fulfillment(&p);
        let hops = match fx.preimage.settlement() {
            crate::sofi::wire::SettlementBody::Swap { hops, .. } => hops.clone(),
            crate::sofi::wire::SettlementBody::Close { .. }
            | crate::sofi::wire::SettlementBody::Release { .. } => unreachable!("a swap fixture"),
        };
        assert_eq!(hops.len(), 2);
        let intermediate = hops[0].token_out;
        assert_eq!(
            intermediate, hops[1].token_in,
            "B is what the hops chain on"
        );

        let credits = trader_credits(&fx.preimage, &fx.evidence).unwrap();
        assert_eq!(credits, vec![hops[1].token_out], "the route's END, only");
        assert!(
            !credits.contains(&intermediate),
            "the trader is never credited what the route passes through"
        );

        // A receiver that adopted the OUTPUT only — not the intermediate.
        let receiver = DeviceState::new(G, dev(), vec![0x01; 32])
            .adopt_token(hops[1].token_out)
            .unwrap();
        assert!(!receiver.has_adopted(&intermediate));
        assert!(advance_resolved(
            &previous(*p.void_root()),
            &p,
            &f,
            p.parent_claim_ref(),
            &established(&p, &f, &fx.preimage, &fx.evidence, Shape::Realized),
            &receiver,
        )
        .is_ok());
    }

    /// The fence and the advance agree: a position that `advance_resolved`
    /// produced is exactly one a descendant may build on, and the root it
    /// installed is the only one admissible.
    #[test]
    fn the_fence_admits_exactly_what_the_advance_installed() {
        let (fx, receiver) = realized_rig();
        let p = fx.precommit.clone();
        let (pre, realize) = (*p.void_root(), *p.realize_root());
        let f = fulfillment(&p);
        for (shape, expected) in [(Shape::Realized, realize), (Shape::Void, pre)] {
            let advanced = advance_resolved(
                &previous(pre),
                &p,
                &f,
                p.parent_claim_ref(),
                &established(&p, &f, &fx.preimage, &fx.evidence, shape),
                &receiver,
            )
            .unwrap();
            assert_eq!(
                descendant_fence(
                    PredecessorClaim::ConditionalResolved {
                        selected_root: advanced.root.economic_root()
                    },
                    &expected
                ),
                Ok(())
            );
            // And the branch it did NOT take is refused.
            let other = if expected == realize { pre } else { realize };
            assert!(descendant_fence(
                PredecessorClaim::ConditionalResolved {
                    selected_root: advanced.root.economic_root()
                },
                &other
            )
            .is_err());
        }
    }
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)] // test asserts; a failure here is the signal
pub(crate) mod genesis_acceptance {
    //! SoFi §19.8 `GenesisAccepted` over a creation signed with the owner's
    //! key and policy bytes that re-hash to their commits. Each test changes
    //! one thing the owner's validated creation or `V_0` holds and names the
    //! conjunct that refuses it.

    use std::collections::BTreeMap;

    use super::*;
    use crate::ccb::state::{FeePolicy, MarketPolicy, ReleasePolicy};
    use crate::sofi::validation::fixtures::{
        committed, token_policy_bytes_with, tokens, trader_keys, dev, G, P_CREATE,
    };
    use crate::sofi::wire::{VaultCreation, VAULT_STATUS_ACTIVE, VAULT_STATUS_RETIRED};
    use crate::types::operations::Operation;

    const NETWORK: &[u8] = crate::economic::register::BETA_NETWORK_ID;

    fn pinned_set() -> D32 {
        crate::economic::register::resolve_root_register_profile(NETWORK)
            .expect("the beta network pins a register set")
            .storage_set_id
    }

    fn addr(class: u16, bytes: &[u8]) -> D32 {
        crate::ccb::decode::policy_object_address(class, bytes).expect("a policy class")
    }

    /// A creation as the owner signed it, with what a verifier fetched.
    pub(crate) struct Creation {
        pub(crate) preimage_bytes: Vec<u8>,
        operation: Operation,
        token_policies: BTreeMap<D32, Vec<u8>>,
    }

    /// `V_0` over `pair` at generation zero, Active, on the pinned set.
    fn genesis_state(pair: (D32, D32)) -> (VaultStateLeaf, Vec<u8>) {
        let market = MarketPolicy::beta_constant_product(pair.0, pair.1).unwrap();
        let market_bytes = market.encode();
        let fee = FeePolicy::new(30).unwrap();
        let release = ReleasePolicy::beta_owner_local_full_close();
        let state = VaultStateLeaf {
            owner_genesis: G,
            owner_device_id: dev(),
            create_position: P_CREATE,
            market_policy: addr(crate::ccb::class::MARKET_POLICY, &market_bytes),
            fee_policy: addr(crate::ccb::class::FEE_POLICY, &fee.encode()),
            release_policy: addr(crate::ccb::class::RELEASE_POLICY, &release.encode()),
            storage_set_id: pinned_set(),
            generation: 0,
            reserve_a: 1_000,
            reserve_b: 2_000,
            status: VAULT_STATUS_ACTIVE,
        };
        (state, market_bytes)
    }

    /// The creation of `state` as the owner signs it — over the operation's
    /// signing bytes, with the owner's key — and the verifier's token
    /// policies.
    fn creation_of(state: VaultStateLeaf, market_bytes: Vec<u8>, pair: (D32, D32)) -> Creation {
        let preimage = VaultGenesisPreimage {
            owner_genesis: G,
            owner_device_id: dev(),
            create_position: P_CREATE,
            state,
        };
        let vault_id = preimage.vault_id();
        let record = VaultCreation {
            vault_id,
            genesis_root: genesis_root(&vault_id, &preimage.state).unwrap(),
            amount_a: preimage.state.reserve_a,
            amount_b: preimage.state.reserve_b,
        };
        let preimage_bytes = preimage.encode().unwrap();
        let funding_policies = carried_for(&[pair.0, pair.1]);
        let build = |signature: Vec<u8>| Operation::SofiVaultCreate {
            genesis_preimage: preimage_bytes.clone(),
            creation: record.encode(),
            market_policy_preimage: market_bytes.clone(),
            funding_a_policy_commit: pair.0,
            funding_b_policy_commit: pair.1,
            funding_policies: funding_policies.clone(),
            signature,
        };
        let signing = (build(Vec::new())).signing_bytes();
        let operation =
            build(crate::crypto::sphincs::sphincs_sign(&trader_keys().1, &signing).unwrap());
        Creation {
            preimage_bytes,
            operation,
            token_policies: tokens().iter().cloned().collect(),
        }
    }

    pub(crate) fn valid() -> Creation {
        let pair = (tokens()[0].0, tokens()[1].0);
        let (state, market_bytes) = genesis_state(pair);
        creation_of(state, market_bytes, pair)
    }

    fn accept_at(c: &Creation, position: u64) -> Result<AcceptedVaultGenesis, GenesisRefusal> {
        creation_accepted(
            NETWORK,
            &c.preimage_bytes,
            &OwnerCreation {
                genesis: &G,
                device_id: &dev(),
                position,
                operation: &c.operation,
            },
            &c.token_policies,
        )
    }

    pub(crate) fn accept(c: &Creation) -> Result<AcceptedVaultGenesis, GenesisRefusal> {
        accept_at(c, P_CREATE)
    }

    #[test]
    fn the_genesis_the_owners_creation_carried_is_accepted() {
        let c = valid();
        assert_eq!(
            crate::sofi::signature::verify_operation(&c.operation, &trader_keys().0),
            Ok(()),
            "the creation is signed under the owner's key"
        );
        let accepted = accept(&c).unwrap();
        let preimage = VaultGenesisPreimage::decode(&c.preimage_bytes).unwrap();
        assert_eq!(accepted.vault_id(), &preimage.vault_id());
        assert_eq!(
            accepted.genesis_root(),
            &genesis_root(&preimage.vault_id(), &preimage.state).unwrap()
        );
        assert_eq!(accepted.state(), &preimage.state);
        assert_eq!(
            match accepted.terms() {
                GenesisTerms::Market(market) => market.token_a(),
                other => panic!("a market vault, not {other:?}"),
            },
            &tokens()[0].0
        );
    }

    /// Fetched bytes are accepted only as the bytes the owner's creation
    /// carried: another genesis for the same vault, and a transition that
    /// created no vault, bind nothing.
    #[test]
    fn a_genesis_the_owner_did_not_create_is_refused() {
        let mut c = valid();
        let mut other = VaultGenesisPreimage::decode(&c.preimage_bytes).unwrap();
        other.state.reserve_a += 1;
        c.preimage_bytes = other.encode().unwrap();
        assert_eq!(
            accept(&c),
            Err(GenesisRefusal::Invalid(
                GenesisInvalid::NotTheCreationTheOwnerMade
            ))
        );

        let mut c = valid();
        c.operation = Operation::Noop;
        assert_eq!(
            accept(&c),
            Err(GenesisRefusal::Invalid(
                GenesisInvalid::NotTheCreationTheOwnerMade
            ))
        );
    }

    /// SoFi Amendment S43: a kept genesis is re-accepted over its own
    /// bytes, and only the exact acceptance kept stands. One changed byte of
    /// the preimage, another operation, or another creation position is
    /// refused, never accepted; nothing kept stands in for evidence that
    /// changed (the binding of owner, 2026-10-01, kept under the owner's
    /// supersession of 2026-12-07: "There is no reason to repeatedly
    /// establish an immutable historical fact, provided the retained
    /// evidence remains valid.").
    /// MUTATION CONTROL: `kept_genesis_accepted` taking the creation position
    /// from the kept preimage's own claim, not from the kept creation, turns
    /// the last refusal red: another position is accepted.
    #[test]
    fn a_kept_genesis_stands_only_on_its_own_unchanged_bytes() {
        let c = valid();
        let kept = KeptOwnerCreation {
            genesis: G,
            device_id: dev(),
            position: P_CREATE,
            operation: c.operation.clone(),
            statement: [0x7A; 32],
        };
        let accepted = kept_genesis_accepted(NETWORK, &c.preimage_bytes, &kept, &c.token_policies)
            .expect("the kept genesis re-accepts");
        // The owner carry's statement T kept with the creation comes back
        // with the acceptance, and decides nothing else of it.
        assert_eq!(accepted.owner_statement(), Some(&[0x7A; 32]));
        assert_eq!(
            accepted,
            accept(&c).unwrap().with_owner_statement([0x7A; 32]),
            "the same acceptance as the walk's"
        );

        let mut changed = VaultGenesisPreimage::decode(&c.preimage_bytes).unwrap();
        changed.state.reserve_a += 1;
        assert_eq!(
            kept_genesis_accepted(
                NETWORK,
                &changed.encode().unwrap(),
                &kept,
                &c.token_policies
            ),
            Err(GenesisRefusal::Invalid(
                GenesisInvalid::NotTheCreationTheOwnerMade
            ))
        );
        let mut byte = c.preimage_bytes.clone();
        let last = byte.len() - 1;
        byte[last] ^= 1;
        match kept_genesis_accepted(NETWORK, &byte, &kept, &c.token_policies) {
            Err(GenesisRefusal::Invalid(..)) => {}
            other => panic!("one changed byte is refused, not {other:?}"),
        }
        let other_op = KeptOwnerCreation {
            operation: Operation::Noop,
            ..kept.clone()
        };
        assert_eq!(
            kept_genesis_accepted(NETWORK, &c.preimage_bytes, &other_op, &c.token_policies),
            Err(GenesisRefusal::Invalid(
                GenesisInvalid::NotTheCreationTheOwnerMade
            ))
        );
        let other_position = KeptOwnerCreation {
            position: P_CREATE + 1,
            ..kept
        };
        assert_eq!(
            kept_genesis_accepted(
                NETWORK,
                &c.preimage_bytes,
                &other_position,
                &c.token_policies
            ),
            Err(GenesisRefusal::Invalid(
                GenesisInvalid::NotTheOwnersCreationPosition
            ))
        );
    }

    /// The validated transition must be the owner's at `p_create`: the
    /// owner's transition at another position creates nothing at `v`.
    #[test]
    fn a_transition_at_another_position_is_not_the_creation() {
        assert_eq!(
            accept_at(&valid(), P_CREATE + 1),
            Err(GenesisRefusal::Invalid(
                GenesisInvalid::NotTheOwnersCreationPosition
            ))
        );
    }

    #[test]
    fn a_genesis_past_generation_zero_is_refused() {
        let pair = (tokens()[0].0, tokens()[1].0);
        let (mut state, market_bytes) = genesis_state(pair);
        state.generation = 3;
        assert_eq!(
            accept(&creation_of(state, market_bytes, pair)),
            Err(GenesisRefusal::Invalid(GenesisInvalid::NotGenerationZero {
                generation: 3
            }))
        );
    }

    #[test]
    fn a_retired_genesis_is_refused() {
        let pair = (tokens()[0].0, tokens()[1].0);
        let (mut state, market_bytes) = genesis_state(pair);
        state.status = VAULT_STATUS_RETIRED;
        assert_eq!(
            accept(&creation_of(state, market_bytes, pair)),
            Err(GenesisRefusal::Invalid(GenesisInvalid::NotActive {
                status: VAULT_STATUS_RETIRED
            }))
        );
    }

    #[test]
    fn a_genesis_on_another_storage_set_is_refused() {
        let pair = (tokens()[0].0, tokens()[1].0);
        let (mut state, market_bytes) = genesis_state(pair);
        state.storage_set_id = [0x77; 32];
        assert_eq!(
            accept(&creation_of(state, market_bytes, pair)),
            Err(GenesisRefusal::Invalid(GenesisInvalid::NotThePinnedSet {
                named: [0x77; 32],
                pinned: pinned_set(),
            }))
        );
    }

    /// The market the vault trades is the policy `V_0` commits: bytes of
    /// another market carried beside it establish nothing about this vault.
    #[test]
    fn a_carried_market_that_is_not_the_committed_one_is_refused() {
        let pair = (tokens()[0].0, tokens()[1].0);
        let (state, market_bytes) = genesis_state(pair);
        let other = MarketPolicy::beta_constant_product(tokens()[1].0, tokens()[2].0)
            .unwrap()
            .encode();
        assert_ne!(other, market_bytes);
        assert_eq!(
            accept(&creation_of(state, other, pair)),
            Err(GenesisRefusal::Invalid(GenesisInvalid::Market(
                GenesisError::MarketPolicyIsNotTheCommittedOne
            )))
        );
    }

    /// A token policy not in hand, or bytes that are another token's, leave
    /// acceptance without an answer; neither is a refusal of the vault.
    #[test]
    fn a_token_policy_not_in_hand_is_missing() {
        let mut c = valid();
        let token_b = tokens()[1].0;
        c.token_policies.remove(&token_b);
        assert_eq!(
            accept(&c),
            Err(GenesisRefusal::Missing(GenesisMissing::TokenPolicy {
                commit: token_b
            }))
        );
        c.token_policies.insert(token_b, tokens()[2].1.clone());
        assert_eq!(
            accept(&c),
            Err(GenesisRefusal::Missing(GenesisMissing::TokenPolicy {
                commit: token_b
            }))
        );
    }

    /// §49: `transferable` binds vault creation, whichever side the token is.
    #[test]
    fn a_vault_over_a_token_that_forbids_transfer_is_refused() {
        let locked = committed(token_policy_bytes_with(9, 0));
        let mut pair = [tokens()[0].0, locked.0];
        pair.sort();
        let pair = (pair[0], pair[1]);
        let (state, market_bytes) = genesis_state(pair);
        let mut c = creation_of(state, market_bytes, pair);
        c.token_policies.insert(locked.0, locked.1);
        assert_eq!(
            accept(&c),
            Err(GenesisRefusal::Invalid(
                GenesisInvalid::TokenNotTransferable { token: locked.0 }
            ))
        );
    }

    /// ERA is pre-rooted: a vault over it consults no ERA policy.
    #[test]
    fn a_pre_rooted_token_consults_no_policy() {
        let era = crate::core::token::token_state_manager::era_policy_commit();
        let mut pair = [tokens()[0].0, era];
        pair.sort();
        let pair = (pair[0], pair[1]);
        let (state, market_bytes) = genesis_state(pair);
        let mut c = creation_of(state, market_bytes, pair);
        c.token_policies
            .retain(|commit, _| *commit == tokens()[0].0);
        assert!(accept(&c).is_ok());
    }
    // ── escrow vaults (SoFi Amendment S21) ────────────────────────────────

    /// Terms over `token`: one "void" branch the referee decides, paying the
    /// owner.
    fn escrow_terms_over(token: D32) -> crate::sofi::wire::EscrowTerms {
        let referee = crate::sofi::wire::EscrowSigner::new(
            crate::ccb::sigalg::SPHINCS_PLUS_SPX256F,
            &[0x5A; 64],
        )
        .unwrap();
        crate::sofi::wire::EscrowTerms::new(
            token,
            crate::sofi::escrow::external_commitment(b"a match"),
            vec![crate::sofi::wire::EscrowBranch::new(
                crate::sofi::wire::EscrowOutcome::new(b"void", vec![referee]).unwrap(),
                G,
                dev(),
            )],
        )
        .unwrap()
    }

    /// `V_0` of an escrow vault whose three slots name `addr`.
    fn escrow_state(addr: D32, reserve_a: u64, reserve_b: u64) -> VaultStateLeaf {
        VaultStateLeaf {
            owner_genesis: G,
            owner_device_id: dev(),
            create_position: P_CREATE,
            market_policy: addr,
            fee_policy: addr,
            release_policy: addr,
            storage_set_id: pinned_set(),
            generation: 0,
            reserve_a,
            reserve_b,
            status: VAULT_STATUS_ACTIVE,
        }
    }

    /// The policies a creation funding `funded` carries: that of each token
    /// that is not pre-rooted, from the fixture tokens or the
    /// non-transferable token 9.
    fn carried_for(funded: &[D32]) -> Vec<Vec<u8>> {
        let locked = committed(token_policy_bytes_with(9, 0));
        funded
            .iter()
            .filter(|c| crate::core::token::builtin_token_id_for_policy_commit(c).is_none())
            .map(|c| {
                tokens()
                    .iter()
                    .chain(std::iter::once(&locked))
                    .find(|(commit, _)| commit == c)
                    .map(|(_, bytes)| bytes.clone())
                    .expect("a fixture token")
            })
            .collect()
    }

    /// The escrow creation of `state`, carrying `terms_bytes` and the staked
    /// token's policy, as the owner signs it.
    fn escrow_creation_of(state: VaultStateLeaf, terms_bytes: Vec<u8>) -> Creation {
        let staked = *crate::sofi::wire::EscrowKind::decode(&terms_bytes)
            .expect("fixture terms decode")
            .token();
        escrow_creation_carrying(state, terms_bytes, carried_for(&[staked]))
    }

    /// The escrow creation of `state` carrying `funding_policies`: terms that
    /// do not decode name no staked token, so their creation carries none.
    fn escrow_creation_carrying(
        state: VaultStateLeaf,
        terms_bytes: Vec<u8>,
        funding_policies: Vec<Vec<u8>>,
    ) -> Creation {
        let preimage = VaultGenesisPreimage {
            owner_genesis: G,
            owner_device_id: dev(),
            create_position: P_CREATE,
            state,
        };
        let vault_id = preimage.vault_id();
        let record = VaultCreation {
            vault_id,
            genesis_root: genesis_root(&vault_id, &preimage.state).unwrap(),
            amount_a: preimage.state.reserve_a,
            amount_b: preimage.state.reserve_b,
        };
        let preimage_bytes = preimage.encode().unwrap();
        let build = |signature: Vec<u8>| Operation::EscrowVaultCreate {
            genesis_preimage: preimage_bytes.clone(),
            creation: record.encode(),
            terms: terms_bytes.clone(),
            funding_policies: funding_policies.clone(),
            signature,
        };
        let signing = build(Vec::new()).signing_bytes();
        let operation =
            build(crate::crypto::sphincs::sphincs_sign(&trader_keys().1, &signing).unwrap());
        Creation {
            preimage_bytes,
            operation,
            token_policies: tokens().iter().cloned().collect(),
        }
    }

    fn escrow_valid() -> (Creation, crate::sofi::wire::EscrowTerms) {
        let terms = escrow_terms_over(tokens()[0].0);
        let state = escrow_state(crate::sofi::escrow::terms_address(&terms), 2_500, 0);
        (escrow_creation_of(state, terms.encode()), terms)
    }

    #[test]
    fn an_escrow_genesis_the_owner_created_is_accepted_with_its_terms() {
        let (c, terms) = escrow_valid();
        assert_eq!(
            crate::sofi::signature::verify_operation(&c.operation, &trader_keys().0),
            Ok(()),
            "the escrow creation is signed under the owner's key"
        );
        let accepted = accept(&c).expect("accepted");
        assert_eq!(accepted.escrow(), Some(&terms));
        assert!(
            !matches!(accepted.terms(), GenesisTerms::Market(..)),
            "an escrow vault has no market"
        );
        assert_eq!(accepted.state().reserve_a, 2_500);
    }

    #[test]
    fn an_escrow_genesis_is_refused_for_terms_its_slots_do_not_name() {
        let terms = escrow_terms_over(tokens()[0].0);
        let addr = crate::sofi::escrow::terms_address(&terms);
        // The slots name one object and the creation carried another.
        let other = escrow_terms_over(tokens()[1].0);
        let c = escrow_creation_of(escrow_state(addr, 2_500, 0), other.encode());
        assert_eq!(
            accept(&c),
            Err(GenesisRefusal::Invalid(
                GenesisInvalid::EscrowTermsNotCommitted
            ))
        );
        // One slot naming something else is no escrow vault.
        let one_off = VaultStateLeaf {
            release_policy: [0x0F; 32],
            ..escrow_state(addr, 2_500, 0)
        };
        let c = escrow_creation_of(one_off, terms.encode());
        assert_eq!(
            accept(&c),
            Err(GenesisRefusal::Invalid(
                GenesisInvalid::EscrowTermsNotCommitted
            ))
        );
        // Bytes the slots name that are not escrow terms.
        let garbage = b"no terms".to_vec();
        let c = escrow_creation_carrying(
            escrow_state(crate::sofi::escrow::terms_address_of(&garbage), 2_500, 0),
            garbage,
            Vec::new(),
        );
        assert!(matches!(
            accept(&c),
            Err(GenesisRefusal::Invalid(
                GenesisInvalid::EscrowTermsDoNotDecode(..)
            ))
        ));
    }

    #[test]
    fn an_escrow_genesis_holding_a_second_reserve_or_no_stake_is_refused() {
        let terms = escrow_terms_over(tokens()[0].0);
        let addr = crate::sofi::escrow::terms_address(&terms);
        for (a, b) in [(2_500, 7), (0, 0)] {
            let c = escrow_creation_of(escrow_state(addr, a, b), terms.encode());
            assert_eq!(
                accept(&c),
                Err(GenesisRefusal::Invalid(GenesisInvalid::NotAnEscrowStake {
                    reserve_a: a,
                    reserve_b: b
                }))
            );
        }
    }

    /// §49: the held token passes its policy for a transfer.
    #[test]
    fn an_escrow_vault_over_a_token_that_forbids_transfer_is_refused() {
        let locked = committed(token_policy_bytes_with(9, 0));
        let terms = escrow_terms_over(locked.0);
        let mut c = escrow_creation_of(
            escrow_state(crate::sofi::escrow::terms_address(&terms), 2_500, 0),
            terms.encode(),
        );
        c.token_policies.insert(locked.0, locked.1);
        assert_eq!(
            accept(&c),
            Err(GenesisRefusal::Invalid(
                GenesisInvalid::TokenNotTransferable { token: locked.0 }
            ))
        );
    }

    // ── computed escrow vaults (SoFi Amendment S22) ───────────────────────

    /// Computed terms over `token`: a program and two session keys decide,
    /// and every branch pays the owner. Acceptance runs no program and
    /// verifies no session key.
    fn computed_terms_over(token: D32) -> crate::sofi::wire::ComputedEscrowTerms {
        use crate::sofi::wire::{ComputedBranch, ComputedTable, EscrowSigner};
        let key =
            |b: u8| EscrowSigner::new(crate::ccb::sigalg::SPHINCS_PLUS_SPX256F, &[b; 64]).unwrap();
        crate::sofi::wire::ComputedEscrowTerms::new(
            token,
            crate::sofi::escrow::external_commitment(b"a match"),
            ComputedTable::new(
                [0x9A; 32],
                [0x5E; 32],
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
    }

    /// The class of the carried bytes decides the kind: computed terms are
    /// accepted as computed terms, never as signed ones, and the slot, stake
    /// and token rules are the signed kind's.
    #[test]
    fn a_computed_escrow_genesis_is_accepted_with_its_terms() {
        let terms = computed_terms_over(tokens()[0].0);
        let addr = crate::sofi::escrow::terms_address_of(&terms.encode());
        let c = escrow_creation_of(escrow_state(addr, 2_500, 0), terms.encode());
        let accepted = accept(&c).expect("accepted");
        assert_eq!(accepted.computed(), Some(&terms));
        assert_eq!(
            accepted.escrow(),
            None,
            "computed terms are not signed terms"
        );
        assert!(
            !matches!(accepted.terms(), GenesisTerms::Market(..)),
            "an escrow vault has no market"
        );

        // The slots naming other bytes, a second reserve and a token that
        // forbids transfer are refused as for signed terms.
        let other = computed_terms_over(tokens()[1].0);
        let c = escrow_creation_of(escrow_state(addr, 2_500, 0), other.encode());
        assert_eq!(
            accept(&c),
            Err(GenesisRefusal::Invalid(
                GenesisInvalid::EscrowTermsNotCommitted
            ))
        );
        let c = escrow_creation_of(escrow_state(addr, 2_500, 7), terms.encode());
        assert_eq!(
            accept(&c),
            Err(GenesisRefusal::Invalid(GenesisInvalid::NotAnEscrowStake {
                reserve_a: 2_500,
                reserve_b: 7
            }))
        );
        let locked = committed(token_policy_bytes_with(9, 0));
        let locked_terms = computed_terms_over(locked.0);
        let mut c = escrow_creation_of(
            escrow_state(
                crate::sofi::escrow::terms_address_of(&locked_terms.encode()),
                2_500,
                0,
            ),
            locked_terms.encode(),
        );
        c.token_policies.insert(locked.0, locked.1);
        assert_eq!(
            accept(&c),
            Err(GenesisRefusal::Invalid(
                GenesisInvalid::TokenNotTransferable { token: locked.0 }
            ))
        );
    }

    /// Canonical bytes of a class that is neither kind of escrow terms are
    /// no escrow terms, however they are addressed.
    #[test]
    fn an_escrow_genesis_of_another_class_is_refused() {
        let not_terms = VaultCreation {
            vault_id: [0x01; 32],
            genesis_root: [0x02; 32],
            amount_a: 2_500,
            amount_b: 0,
        }
        .encode();
        let c = escrow_creation_carrying(
            escrow_state(crate::sofi::escrow::terms_address_of(&not_terms), 2_500, 0),
            not_terms,
            Vec::new(),
        );
        assert!(matches!(
            accept(&c),
            Err(GenesisRefusal::Invalid(
                GenesisInvalid::EscrowTermsDoNotDecode(
                    crate::ccb::decode::DecodeError::WrongClass { .. }
                )
            ))
        ));
    }
}
