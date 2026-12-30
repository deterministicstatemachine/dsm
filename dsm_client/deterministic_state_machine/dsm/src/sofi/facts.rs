// SPDX-License-Identifier: Apache-2.0

//! What a verifier established about one exercise, from what it read: the
//! facts the resolution ladder reads, built here and nowhere else.
//!
//! Stage 9 of §31 and rebuild step R12 split the work in two. The SDK
//! fetches: the position pair, the attempt cells, the objects conformance
//! and validation consume, a vault's genesis. Core establishes: every read is
//! evaluated by Core into a fact bound to what it was read at
//! ([`RegistrationRead`], [`AttemptCellRead`], [`AttemptWalk`],
//! [`VaultChain`]), and [`establish`] turns those facts, over the evidence,
//! into the [`RouteFacts`] the ladder reads. The predicates are recomputed
//! here — `FulfillmentConformance` and `RouteValidation` over the evidence
//! in hand — so no value the ladder reads was ever stated by a caller.
//!
//! An exercise refuted by its own bytes reads nothing more
//! ([`refuted_in_hand`], MR-DSM-0041, MR-DSM-0042): for the trader's own
//! position, its registration is the one fact the ladder asks of it (§24
//! step 0); at a walked key, the cell it was found at.
//!
//! A fact this verifier has not established is never handed to the ladder in
//! another fact's place: it is [`NotEstablished`], named, and the caller
//! reads and relays again (Amendment S7). The one three-valued fact is a
//! leg's parent status, whose `Unavailable` is the ladder's own value for a
//! parent the verifier's chain has not reached.

use std::collections::BTreeMap;

use crate::economic::lineage::AdmittedEconomicPosition;
use crate::route_chain::{CellFact, ChainState, Missing as CellMissing};

use super::conformance::{
    conformance_invalid_in_hand, fulfillment_conformance, ConformanceEvidence, ConformanceMissing,
    Validation,
};
use super::derive;
use super::escrow::EscrowCellRead;
use super::exercise::{AttemptCellRead, RecognizedExercise};
use super::registration::{PairStanding, RegistrationRead};
use super::resolution::{
    AttemptWalk, GroundRouteFacts, LegFacts, ParentPosition, ParentStatus, RefutedInHand,
    RouteFacts, VaultChain, VerdictFact,
};
use super::validation::{route_invalid_in_hand, route_validation, vault_post_states, Evidence, Missing};
use super::wire::{ParentClaimRef, SettlementBody, SettlementPreimage};

type D32 = [u8; 32];

/// An exercise refuted by its own bytes, bound to the exercise it refutes:
/// `FulfillmentConformance(F) = Invalid` from the exercise alone, or
/// `RouteValidation(P, G, E) = Invalid` from `P` and `P(E)` alone. Built by
/// [`refuted_in_hand`] over those bytes and by nothing else.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InHandRefutation {
    external_commitment: D32,
    fulfillment_id: D32,
    refuted: RefutedInHand,
}

impl InHandRefutation {
    pub fn fulfillment_id(&self) -> &D32 {
        &self.fulfillment_id
    }

    pub fn external_commitment(&self) -> &D32 {
        &self.external_commitment
    }

    pub fn refuted(&self) -> RefutedInHand {
        self.refuted
    }
}

/// What the exercise's own bytes refute, before any read (MR-DSM-0041).
pub fn refuted_in_hand(exercise: &RecognizedExercise) -> Option<InHandRefutation> {
    let bind = |refuted| InHandRefutation {
        external_commitment: *exercise.external_commitment(),
        fulfillment_id: derive::fulfillment_id(&exercise.fulfillment().body),
        refuted,
    };
    if conformance_invalid_in_hand(
        exercise.precommit(),
        &exercise.fulfillment().body,
        &exercise.fulfillment().signature,
        exercise.preimage(),
        exercise.closure(),
    )
    .is_some()
    {
        return Some(bind(RefutedInHand::Conformance));
    }
    route_invalid_in_hand(exercise.precommit(), exercise.preimage())?;
    Some(bind(RefutedInHand::Route {
        legs: exercise.precommit().legs().len(),
    }))
}

/// A fact the ladder reads that this verifier has not established. Never a
/// result and never recorded: the caller reads, relays and retries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NotEstablished {
    /// The exercise's `F`, signed, and `P` are no `K_root(q)` value.
    NotAHeldClaim(String),
    /// The reads of the position pair do not decide registration yet.
    Registration(CellMissing),
    /// Conformance evidence not in hand after the retry budget.
    ConformanceEvidence(Vec<ConformanceMissing>),
    /// Route evidence not in hand after the retry budget.
    RouteEvidence(Vec<Missing>),
    /// `P` names a parent this verifier has not established at `p`.
    ParentUnresolved { parent: ParentClaimRef },
    /// A leg's attempt cell is not decided by its reads yet.
    AttemptCell {
        vault_id: D32,
        attempt: u64,
        missing: CellMissing,
    },
    /// A leg's earlier keys were not all classified: past the walk budget or
    /// the chain depth, or a key among them is not resolved.
    AttemptLiveness { vault_id: D32, attempt: u64 },
    /// A Release's verdict cell is not decided by its reads yet (SoFi
    /// Amendment S21).
    VerdictCell {
        verdict_cell: D32,
        missing: CellMissing,
    },
    /// A computed Release's start cell is not decided by its reads yet (SoFi
    /// Amendment S22).
    StartCell {
        start_cell: D32,
        missing: CellMissing,
    },
    /// The outcome program a computed Release's terms pin is not registered
    /// with this verifier (SoFi Amendment S22): nothing at its match cell is
    /// established, and nothing is guessed.
    OutcomeProgramNotRegistered { program: D32 },
    /// The reads handed over are not about this exercise: a registration of
    /// another position, a cell of another key, evidence of another
    /// operation. Not a network status — the caller mis-assembled them —
    /// and never a verdict.
    NotThisExercise(&'static str),
}

/// What was read about one leg of `P`: its attempt cell, the vault's chain
/// as this verifier established it, and the walk over the earlier keys of
/// that leg's chain when its attempt is above zero.
#[derive(Debug, Clone, Copy)]
pub struct LegReads<'a> {
    pub cell: &'a AttemptCellRead,
    /// The canonical chain of the leg's vault, when this verifier has one.
    /// A vault with no chain is `Unavailable` for the leg naming it.
    pub chain: Option<&'a VaultChain>,
    /// The walk from the first key of the leg's parent, for
    /// `AttemptLive(K^(a))`. Not needed at attempt zero.
    pub walk: Option<&'a AttemptWalk>,
    /// The vault state leaf the exercise's core states at the leg's parent
    /// root, read by its value, when the chain does not name that root: what
    /// places the parent at its generation, so the chain can refute it with
    /// no validation evidence (§23.5 arm (ii)).
    pub parent_state: Option<&'a super::wire::VaultStateLeaf>,
}

/// Everything that was read about one exercise, each item as Core evaluated
/// it.
#[derive(Debug, Clone, Copy)]
pub struct ExerciseReads<'a> {
    pub exercise: &'a RecognizedExercise,
    /// The position pair of `F.q`, routed by the root `P` was built on.
    pub registration: &'a RegistrationRead,
    /// What `FulfillmentConformance(F)` reads.
    pub conformance: &'a ConformanceEvidence,
    /// What `RouteValidation(P, G, E)` reads.
    pub evidence: &'a Evidence,
    /// What this verifier established about the trader's lineage at `P.p`
    /// ([`TraderAtParent`]); `None` while it has not. Nothing else resolves
    /// a parent.
    pub parent: Option<TraderAtParent>,
    /// One entry per leg of `P`, in P's leg order.
    pub legs: &'a [LegReads<'a>],
    /// For a Release, its verdict cell as Core read it (SoFi Amendment S21);
    /// `None` for every other operation.
    pub verdict: Option<&'a EscrowCellRead>,
}

/// What this verifier established about the trader's lineage at `p`: the
/// claim it holds there, or that it holds none, ever, because lineage
/// validation established it Invalid at or before `p` (SoFi Amendment S13,
/// the verdict `validation::setup_lineage` reads for setups). A lineage not
/// established yet is neither: no fact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TraderAtParent {
    /// The claim final at the trader's `K_root(p)` and the root it installed.
    Held(ResolvedParent),
    /// The trader's lineage is Invalid at or before `p`.
    LineageInvalid,
}

/// What this verifier itself established at `p`: the claim that holds the
/// trader's `K_root(p)`, as a `P` names it, and the root the lineage holds
/// there — for a conditional position, the root its resolution selected.
/// Established from this verifier's own admitted position, or by that step of
/// the trader validated one hop (DSM Amendment A14; SoFi Amendment S15). The one fact about a parent the facts read: a claim `P`
/// carries is never its own authority.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolvedParent {
    pub economic_position: u64,
    pub selected_root: D32,
    pub named: ParentClaimRef,
}

impl ResolvedParent {
    /// What an admitted position records: the claim it accepted and the root
    /// it holds. Nothing for a conditional position not resolved yet.
    pub fn of(admitted: &AdmittedEconomicPosition) -> Option<Self> {
        match admitted {
            AdmittedEconomicPosition::ResolvedSofi {
                economic_position,
                selected_root,
                fulfillment_id,
                claim_entry,
                ..
            } => Some(Self {
                economic_position: *economic_position,
                selected_root: *selected_root,
                named: ParentClaimRef::Conditional {
                    fulfillment_id: *fulfillment_id,
                    claim_entry: *claim_entry,
                },
            }),
            AdmittedEconomicPosition::SingleRoot {
                economic_position,
                economic_root,
                claim_ref,
                ..
            } => Some(Self {
                economic_position: *economic_position,
                selected_root: *economic_root,
                named: ParentClaimRef::SingleRoot {
                    claim_ref: *claim_ref,
                },
            }),
            AdmittedEconomicPosition::UnresolvedSofi { .. } => None,
        }
    }
}

/// What is read about one exercise before any of its validation evidence:
/// the position pair, this verifier's own resolution of `p`, and each leg's
/// cell, chain and walk. Every item is one [`ExerciseReads`] holds too.
#[derive(Debug, Clone, Copy)]
pub struct GroundReads<'a> {
    pub exercise: &'a RecognizedExercise,
    pub registration: &'a RegistrationRead,
    pub parent: Option<TraderAtParent>,
    pub legs: &'a [LegReads<'a>],
    /// For a Release, its verdict cell (SoFi Amendment S21).
    pub verdict: Option<&'a EscrowCellRead>,
}

/// The facts of one exercise that stand without its validation evidence:
/// registration, whether its position went to another claim, the trader
/// parent, and each leg's cell, liveness and consumption elsewhere. A leg's
/// parent is `Canonical` only where the vault's chain names it, and never
/// refuted: refuting one needs the generation the evidence places it at.
/// Enough for the skips that need no validation evidence (SoFi §23.5 and
/// MR-SOFI-0241; Amendment S14); never enough to resolve a position or to
/// consume a key. Built by [`establish_ground`] and [`establish_key_ground`]
/// and by nothing else.
#[derive(Debug, Clone)]
pub struct GroundFacts {
    pub(crate) fulfillment_id: D32,
    pub(crate) pair: PairStanding,
    /// The trader parent, when it was read: `None` decides every skip that
    /// does not need it, and none that does.
    pub(crate) parent: Option<ParentPosition>,
    pub(crate) parent_pre_root: D32,
    /// A Release's standing at its verdict cell (SoFi Amendment S21).
    pub(crate) verdict: VerdictFact,
    /// One per leg of `P`, in P's leg order ([`establish_ground`]); or the
    /// walked key's leg alone ([`establish_key_ground`]).
    pub(crate) legs: Vec<LegFacts>,
    /// The key each leg's facts are about: `(vault, parent root, attempt)`.
    pub(crate) keys: Vec<(D32, D32, u64)>,
}

impl GroundFacts {
    pub fn fulfillment_id(&self) -> &D32 {
        &self.fulfillment_id
    }

    pub(crate) fn route_ground(&self) -> GroundRouteFacts<'_> {
        GroundRouteFacts {
            fulfillment_id: self.fulfillment_id,
            pair: self.pair,
            parent: self.parent,
            parent_pre_root: self.parent_pre_root,
            verdict: self.verdict,
            legs: &self.legs,
        }
    }

    /// The facts of the leg at `K^(attempt)` of `vault_id` at `parent_root`,
    /// when `P` has one there.
    pub(crate) fn leg_at(
        &self,
        vault_id: &D32,
        parent_root: &D32,
        attempt: u64,
    ) -> Option<LegFacts> {
        self.keys
            .iter()
            .position(|k| *k == (*vault_id, *parent_root, attempt))
            .and_then(|i| self.legs.get(i).copied())
    }
}

/// The complete facts of one exercise, as this verifier established them:
/// what the ladder reads, and the evidence it was read over. Built by
/// [`establish`] and by nothing else; `pub(crate)` fields so that the
/// ladder's own tests can state facts, and nothing outside this crate can.
#[derive(Debug, Clone)]
pub struct EstablishedFacts {
    pub(crate) fulfillment_id: D32,
    /// The storage-cell entry digest of `K_root(q)`'s exact value: `F`, under
    /// its one signature, and `P` (SoFi Amendment S40). What the claim at
    /// `q + 1` names as its parent (`parent_claim_ref`, DSM Amendment A48).
    pub(crate) claim_entry: D32,
    pub(crate) external_commitment: D32,
    pub(crate) pair: PairStanding,
    pub(crate) conformance: Validation,
    pub(crate) parent: ParentPosition,
    pub(crate) parent_pre_root: D32,
    pub(crate) validation: Validation,
    pub(crate) storage_resolved: bool,
    /// A Release's standing at its verdict cell (SoFi Amendment S21).
    pub(crate) verdict: VerdictFact,
    /// One per leg of `P`, in P's leg order.
    pub(crate) legs: Vec<LegFacts>,
    /// The key each leg's facts are about: `(vault, parent root, attempt)`.
    pub(crate) keys: Vec<(D32, D32, u64)>,
    /// `P(E)`, as the exercise carries it.
    pub(crate) preimage: SettlementPreimage,
    /// The evidence `RouteValidation` was decided over — the same bytes a
    /// realized advance derives its credits and balances from.
    pub(crate) evidence: Evidence,
}

impl EstablishedFacts {
    pub fn fulfillment_id(&self) -> &D32 {
        &self.fulfillment_id
    }

    pub fn external_commitment(&self) -> &D32 {
        &self.external_commitment
    }

    pub fn preimage(&self) -> &SettlementPreimage {
        &self.preimage
    }

    pub fn evidence(&self) -> &Evidence {
        &self.evidence
    }

    pub(crate) fn route_facts(&self) -> RouteFacts<'_> {
        RouteFacts {
            fulfillment_id: self.fulfillment_id,
            pair: self.pair,
            conformance: self.conformance,
            parent: self.parent,
            parent_pre_root: self.parent_pre_root,
            validation: self.validation,
            storage_resolved: self.storage_resolved,
            verdict: self.verdict,
            legs: &self.legs,
        }
    }

    /// The facts of the leg at `K^(attempt)` of `vault_id` at `parent_root`,
    /// when `P` has one there.
    pub(crate) fn leg_at(
        &self,
        vault_id: &D32,
        parent_root: &D32,
        attempt: u64,
    ) -> Option<LegFacts> {
        self.keys
            .iter()
            .position(|k| *k == (*vault_id, *parent_root, attempt))
            .and_then(|i| self.legs.get(i).copied())
    }
}

/// What this verifier established about the trader's own exercise: its
/// complete facts, or that its own bytes refute it. The one input a resolved
/// advance takes.
#[derive(Debug, Clone)]
pub enum Established {
    Facts(Box<EstablishedFacts>),
    RefutedInHand(RefutedPosition),
}

/// A position whose exercise is refuted in hand, with the one fact the
/// ladder asks of it: where that exercise stands at its pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RefutedPosition {
    pub(crate) fulfillment_id: D32,
    /// As [`EstablishedFacts`]' `claim_entry`.
    pub(crate) claim_entry: D32,
    pub(crate) external_commitment: D32,
    pub(crate) refuted: RefutedInHand,
    pub(crate) pair: PairStanding,
}

impl Established {
    /// The trader's own position over an exercise its bytes refute: nothing
    /// is read beyond the registration the caller read to find it.
    pub fn refuted(
        exercise: &RecognizedExercise,
        refutation: &InHandRefutation,
        registration: &RegistrationRead,
    ) -> Result<Self, NotEstablished> {
        if refutation.fulfillment_id != exercise.fulfillment_id() {
            return Err(NotEstablished::NotThisExercise(
                "the refutation is of another exercise",
            ));
        }
        if !registration.is_of(exercise.precommit(), &exercise.fulfillment().body) {
            return Err(NotEstablished::NotThisExercise(
                "the registration read is of another position",
            ));
        }
        Ok(Self::RefutedInHand(RefutedPosition {
            fulfillment_id: refutation.fulfillment_id,
            claim_entry: held_claim_entry(exercise)?,
            external_commitment: refutation.external_commitment,
            refuted: refutation.refuted,
            pair: registration.standing_of(exercise.precommit(), &exercise.fulfillment().body),
        }))
    }

    pub fn fulfillment_id(&self) -> &D32 {
        match self {
            Self::Facts(facts) => &facts.fulfillment_id,
            Self::RefutedInHand(refuted) => &refuted.fulfillment_id,
        }
    }

    /// The entry digest of `K_root(q)`'s exact value, `F` signed and `P`.
    pub fn claim_entry(&self) -> &D32 {
        match self {
            Self::Facts(facts) => &facts.claim_entry,
            Self::RefutedInHand(refuted) => &refuted.claim_entry,
        }
    }

    pub fn external_commitment(&self) -> &D32 {
        match self {
            Self::Facts(facts) => &facts.external_commitment,
            Self::RefutedInHand(refuted) => &refuted.external_commitment,
        }
    }
}

/// The storage-cell entry digest of the value `K_root(q)` holds for this
/// exercise: `F`, under its one signature, and `P` (SoFi Amendment S40), the
/// bytes a relayer writes there. The exact signed `F` is in it, not only its
/// body's id (DSM Amendment A48).
fn held_claim_entry(exercise: &RecognizedExercise) -> Result<D32, NotEstablished> {
    let not_held = |e: super::wire::SofiWireError| NotEstablished::NotAHeldClaim(e.to_string());
    let signed = exercise.fulfillment();
    let f_bytes = super::publication::Publication::Fulfillment {
        body: &signed.body,
        signature: &signed.signature,
    }
    .object_bytes()
    .map_err(not_held)?;
    let held =
        super::wire::AuthorizedSofiResolutionClaim::new(f_bytes, exercise.precommit().encode())
            .map_err(not_held)?;
    Ok(crate::storage_cell::entry_digest(&held.encode()))
}

/// A reserved key permanently resolved for the route of `f`: final on
/// anything, or its leader link held by another fulfillment, which no later
/// value can take from it. A key held on `f` itself and not final is not
/// resolved yet.
fn permanently_resolved(cell: &CellFact, f: &D32) -> bool {
    match cell {
        CellFact::Held {
            state: ChainState::Final,
            ..
        } => true,
        CellFact::Held { id, .. } => id != f,
        CellFact::Open => false,
    }
}

/// The complete facts of one exercise over what was read about it.
///
/// Registration from the position pair (R10): the pair decides for every `F`
/// at `q` at once, and a position held by another claim is this `F`'s
/// position lost (Section 21.1; the skip of SoFi Amendment S14). `FulfillmentConformance` and
/// `RouteValidation` recomputed over the evidence (R5, R7). The trader
/// parent from the position this verifier resolved itself. Each leg's cell
/// at its successor key (R11), its parent against the vault's established
/// chain at the generation the evidence places it, and its liveness from the
/// walk over the earlier keys of that leg's chain.
pub fn establish(reads: &ExerciseReads<'_>) -> Result<EstablishedFacts, NotEstablished> {
    let exercise = reads.exercise;
    let precommit = exercise.precommit();
    let fulfillment = &exercise.fulfillment().body;
    let ground = establish_ground(&GroundReads {
        exercise,
        registration: reads.registration,
        parent: reads.parent,
        legs: reads.legs,
        verdict: reads.verdict,
    })?;
    let f = ground.fulfillment_id;

    // FulfillmentConformance over the evidence, recomputed here (R7).
    if reads.conformance.precommit != *precommit
        || reads.conformance.preimage != *exercise.preimage()
    {
        return Err(NotEstablished::NotThisExercise(
            "the conformance evidence is of another operation",
        ));
    }
    let conformance = match fulfillment_conformance(
        fulfillment,
        &exercise.fulfillment().signature,
        reads.conformance,
    ) {
        Ok(verdict) => verdict.verdict(),
        Err(missing) => return Err(NotEstablished::ConformanceEvidence(vec![missing])),
    };

    // RouteValidation over the evidence, recomputed here (R5).
    let validation = match route_validation(precommit, exercise.preimage(), reads.evidence) {
        Ok(validation) => validation,
        Err(missing) => return Err(NotEstablished::RouteEvidence(vec![missing])),
    };

    // The GENERATION each leg's parent sits at, recomputed from the pre
    // states the evidence holds rather than asserted by the operation that
    // names the parent. Without it a parent cannot be refuted, only placed
    // positively, so a vault missing here keeps the status the ground facts
    // gave it: `Canonical` where its chain names the parent, else
    // `Unavailable`, and never `Orphaned`.
    let generations: BTreeMap<D32, u64> =
        match vault_post_states(precommit, fulfillment, exercise.preimage(), reads.evidence) {
            Ok(posts) => posts
                .iter()
                .map(|post| (*post.vault_id(), post.pre_generation()))
                .collect(),
            Err(..) => BTreeMap::new(),
        };
    let mut legs = ground.legs;
    for ((leg, read), facts) in precommit.legs().iter().zip(reads.legs).zip(legs.iter_mut()) {
        // The chain decides, three-valued, at the generation the evidence
        // places the parent.
        if let (Some(chain), Some(generation)) = (read.chain, generations.get(&leg.vault_id)) {
            facts.parent = chain.status_of(*generation, &leg.parent_root);
        }
    }
    let storage_resolved = ground.pair == PairStanding::Registered
        && legs.iter().all(|l| permanently_resolved(&l.cell, &f));
    Ok(EstablishedFacts {
        fulfillment_id: f,
        claim_entry: held_claim_entry(exercise)?,
        external_commitment: *exercise.external_commitment(),
        pair: ground.pair,
        conformance,
        parent: ground.parent.ok_or(NotEstablished::ParentUnresolved {
            parent: *precommit.parent_claim_ref(),
        })?,
        parent_pre_root: ground.parent_pre_root,
        validation,
        storage_resolved,
        verdict: ground.verdict,
        legs,
        keys: ground.keys,
        preimage: exercise.preimage().clone(),
        evidence: reads.evidence.clone(),
    })
}

/// The trader parent the ladder reads (§23.3, §6.62): `named` is the claim
/// `P` names at `position`, `held` what this verifier established the
/// trader's lineage holds there. A single-root parent carries both claims and
/// the root, for the ladder to compare. A conditional parent held as `P`
/// names it selected the root it holds. One that another claim holds never
/// registered at `position` and never will (pair mutual exclusion), so it
/// selects no root, ever: terminal, the position Invalid and the key it holds
/// skipped, never left waiting. A lineage known Invalid at or before
/// `position` holds no claim there, ever, whatever `P` names: terminal the
/// same way. `None` while `held` is not established at `position`: no fact.
fn parent_position(
    named: ParentClaimRef,
    position: u64,
    held: Option<TraderAtParent>,
) -> Option<ParentPosition> {
    let held = match held? {
        TraderAtParent::LineageInvalid => return Some(ParentPosition::LineageInvalid),
        TraderAtParent::Held(held) => held,
    };
    let held = (held.economic_position == position).then_some(held)?;
    Some(match named {
        ParentClaimRef::SingleRoot { .. } => ParentPosition::SingleRoot {
            named,
            held: held.named,
            held_root: held.selected_root,
        },
        ParentClaimRef::Conditional { .. } if held.named == named => {
            ParentPosition::ConditionalSelected {
                selected_root: held.selected_root,
            }
        }
        ParentClaimRef::Conditional { .. } => ParentPosition::ConditionalNoRoot,
    })
}

/// The facts of one exercise that need none of its validation evidence
/// ([`GroundFacts`]), over the reads a verifier makes before it acquires
/// any: the registration from the position pair, the trader parent from this
/// verifier's own resolution of `p`, and each leg's cell and walk. The same
/// rules [`establish`] applies, which builds its facts on these.
pub fn establish_ground(reads: &GroundReads<'_>) -> Result<GroundFacts, NotEstablished> {
    let exercise = reads.exercise;
    let precommit = exercise.precommit();
    let (pair, parent) = pair_and_parent(exercise, reads.registration, reads.parent)?;

    // Every leg of P at the attempt F fixed for it. The attempts cover the
    // legs exactly: that is conformance item 4, decided in hand.
    if reads.legs.len() != precommit.legs().len() {
        return Err(NotEstablished::NotThisExercise(
            "one cell read per leg of P, in P's leg order",
        ));
    }
    let mut legs = Vec::with_capacity(precommit.legs().len());
    let mut keys = Vec::with_capacity(precommit.legs().len());
    for (leg, read) in precommit.legs().iter().zip(reads.legs) {
        let (facts, key) = leg_facts(exercise, leg, read)?;
        legs.push(facts);
        keys.push(key);
    }
    Ok(GroundFacts {
        fulfillment_id: exercise.fulfillment_id(),
        pair,
        parent,
        parent_pre_root: *precommit.void_root(),
        verdict: verdict_fact(exercise, reads.verdict)?,
        legs,
        keys,
    })
}

/// What is read about one exercise for the key a walk found it at, before
/// any of its other legs is read: the position pair, this verifier's own
/// resolution of `p`, the walked leg's cell, chain and walk, and a Release's
/// verdict cell.
#[derive(Debug, Clone, Copy)]
pub struct KeyGroundReads<'a> {
    pub exercise: &'a RecognizedExercise,
    pub registration: &'a RegistrationRead,
    /// This verifier's resolution of `p`, when it was read. `None`: the skips
    /// that stand without the trader parent are decided, and that one is not.
    pub parent: Option<TraderAtParent>,
    /// The leg of `P` at the walked key.
    pub key: LegReads<'a>,
    /// For a Release, its verdict cell (SoFi Amendment S21).
    pub verdict: Option<&'a EscrowCellRead>,
}

/// The facts of one exercise that need none of its validation evidence and
/// stand on the walked key alone: the [`GroundFacts`] of [`establish_ground`]
/// with one leg, the leg of `P` at that key. Every skip that needs no
/// validation evidence and no other leg holds over them: a pair lost, a
/// trader parent the lineage did not take, a Release's verdict on another
/// outcome, or the walked leg's own parent consumed elsewhere. They decide a
/// skip before the other legs are read, whose liveness can need walks past
/// `CHAIN_DEPTH`: a key held by an exercise whose pair was lost stayed
/// unclassified for good behind such a walk (SA-83). Over one leg they are
/// never enough to keep a key live, to resolve a position or to consume a
/// key.
pub fn establish_key_ground(reads: &KeyGroundReads<'_>) -> Result<GroundFacts, NotEstablished> {
    let exercise = reads.exercise;
    let precommit = exercise.precommit();
    let (pair, parent) = pair_and_parent(exercise, reads.registration, reads.parent)?;
    let leg = precommit
        .legs()
        .iter()
        .find(|leg| {
            leg.vault_id == *reads.key.cell.vault_id()
                && leg.parent_root == *reads.key.cell.parent_root()
        })
        .ok_or(NotEstablished::NotThisExercise(
            "the walked key is of no leg of P",
        ))?;
    let (facts, key) = leg_facts(exercise, leg, &reads.key)?;
    Ok(GroundFacts {
        fulfillment_id: exercise.fulfillment_id(),
        pair,
        parent,
        parent_pre_root: *precommit.void_root(),
        verdict: verdict_fact(exercise, reads.verdict)?,
        legs: vec![facts],
        keys: vec![key],
    })
}

/// Where this exercise's `F` stands at its pair, and the trader parent `P`
/// names as this verifier established it, when `resolved` holds the read of
/// it. A read that does not place the trader at `p` is not established.
fn pair_and_parent(
    exercise: &RecognizedExercise,
    registration: &RegistrationRead,
    resolved: Option<TraderAtParent>,
) -> Result<(PairStanding, Option<ParentPosition>), NotEstablished> {
    let precommit = exercise.precommit();
    let fulfillment = &exercise.fulfillment().body;
    if !registration.is_of(precommit, fulfillment) {
        return Err(NotEstablished::NotThisExercise(
            "the registration read is of another position",
        ));
    }
    // Where this F stands at its pair, with P in hand (SoFi Amendments S14,
    // S20): lost to any other fulfillment holding K_ful(q)'s leader link, or
    // to any claim at K_root(q) other than derive(P, F); misbodied when that
    // claim names F under another body.
    let pair = registration.standing_of(precommit, fulfillment);

    // The trader parent: what `P` names must be what the trader's lineage
    // holds at `p` — the claim final at its `K_root(p)` and the root that
    // claim installed — as this verifier itself established it, from its own
    // admitted position or that step of the trader validated one hop (DSM
    // Amendment A14; SoFi Amendment S15). A claim `P` carries is never
    // its own authority (§6.62).
    let named = *precommit.parent_claim_ref();
    let parent = match resolved {
        None => None,
        Some(held) => Some(
            parent_position(named, precommit.position(), Some(held))
                .ok_or(NotEstablished::ParentUnresolved { parent: named })?,
        ),
    };
    Ok((pair, parent))
}

/// The facts of `leg` of `P` from its cell, chain and walk, and the key they
/// are about.
fn leg_facts(
    exercise: &RecognizedExercise,
    leg: &super::wire::PrecommitLeg,
    read: &LegReads<'_>,
) -> Result<(LegFacts, (D32, D32, u64)), NotEstablished> {
    let fulfillment = &exercise.fulfillment().body;
    let f = exercise.fulfillment_id();
    let attempt = fulfillment
        .attempts()
        .iter()
        .find(|a| a.vault_id == leg.vault_id)
        .map(|a| a.attempt)
        .ok_or(NotEstablished::NotThisExercise(
            "F names no attempt for a leg of P",
        ))?;
    if *read.cell.vault_id() != leg.vault_id
        || *read.cell.parent_root() != leg.parent_root
        || read.cell.attempt() != attempt
    {
        return Err(NotEstablished::NotThisExercise(
            "a cell read is of another key than the leg's",
        ));
    }
    let cell = read.cell.fact();
    // The chain establishes a root it names positively. One it does not name
    // it refutes only at the generation the parent sits at, which the state
    // leaf the exercise's own core proves under that root gives (§23.5 arm
    // (ii): no validation evidence); without it the parent waits.
    let parent = match read.chain {
        Some(chain) if chain.names(&leg.parent_root) => ParentStatus::Canonical,
        Some(chain) => match read.parent_state.map(|state| {
            super::validation::generation_at(
                exercise.preimage(),
                &leg.vault_id,
                &leg.parent_root,
                state,
            )
        }) {
            Some(Ok(Some(generation))) => chain.status_of(generation, &leg.parent_root),
            Some(Err(why)) => {
                log::debug!("[sofi facts] the parent is not placed by its core: {why:?}");
                ParentStatus::Unavailable
            }
            Some(Ok(None)) | None => ParentStatus::Unavailable,
        },
        None => ParentStatus::Unavailable,
    };
    // `AttemptLive`: every earlier key of this leg's chain is skipped,
    // established by a walk from the first key.
    let (attempt_live, parent_consumed_elsewhere) = if attempt == 0 {
        (true, false)
    } else {
        let not_live = NotEstablished::AttemptLiveness {
            vault_id: leg.vault_id,
            attempt,
        };
        match read.walk {
            Some(walk)
                if *walk.vault_id() == leg.vault_id && *walk.parent_root() == leg.parent_root =>
            {
                walk.liveness_of(attempt, &f).ok_or(not_live)?
            }
            Some(..) | None => return Err(not_live),
        }
    };
    Ok((
        LegFacts {
            cell,
            parent,
            attempt_live,
            parent_consumed_elsewhere,
        },
        (leg.vault_id, leg.parent_root, attempt),
    ))
}

/// A Release's standing at the verdict its cell holds (SoFi Amendment S21):
/// the cell the release names, read by Core, and nothing else.
fn verdict_fact(
    exercise: &RecognizedExercise,
    verdict: Option<&EscrowCellRead>,
) -> Result<VerdictFact, NotEstablished> {
    Ok(match exercise.preimage().settlement() {
        SettlementBody::Release {
            verdict_cell,
            outcome,
            ..
        } => {
            let read = verdict.ok_or(NotEstablished::NotThisExercise(
                "a release is read with its verdict cell",
            ))?;
            if read.key() != *verdict_cell {
                return Err(NotEstablished::NotThisExercise(
                    "the verdict cell read is not the one the release names",
                ));
            }
            VerdictFact::Release(read.standing_for(outcome))
        }
        SettlementBody::Swap { .. } | SettlementBody::Close { .. } => VerdictFact::NotARelease,
    })
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)] // test asserts; a failure here is the signal
mod tests {
    use super::*;
    use crate::economic::lineage::ValidatedEconomicRoot;
    use crate::route_chain::fixtures::{committed_set, committed_set_id, Cell};
    use crate::route_chain::ROUTE_LEN;
    use crate::sofi::exercise::fixtures::{exercise as build_exercise, held as held_claim};
    use crate::sofi::exercise::{attempt_resolution, recognize_exercise, AttemptCell};
    use crate::sofi::lineage::advance_resolved;
    use crate::sofi::publication::Publication;
    use crate::sofi::registration::{fulfillment_registered, PositionCells};
    use crate::sofi::resolution::{
        classify_attempt, resolve_position, trader_parent_impossible, walk, AttemptClass,
        Incomplete, KeyFacts, Resolution,
    };
    use crate::sofi::proven_trader_tests::swap_fixture_n;
    use crate::sofi::validation::fixtures::Fixture;
    use crate::sofi::validation::trader_credits;
    use crate::sofi::wire::{TraderFulfillmentBody, TraderPrecommitBody};
    use crate::types::device_state::DeviceState;

    const OTHER_ROOT: D32 = [0x77; 32];
    const OTHER_CLAIM: D32 = [0x7C; 32];
    const OTHER_E: D32 = [0x11; 32];

    /// One operation's reads, as the SDK fetches them: the position pair
    /// with `F` and `C_q` final, every leg's cell holding the exercise
    /// final, the conformance and route evidence the fixture supplies, and
    /// a chain per vault naming the leg's parent at generation zero.
    struct Reads {
        exercise: RecognizedExercise,
        registration: RegistrationRead,
        conformance: ConformanceEvidence,
        evidence: Evidence,
        cells: Vec<AttemptCellRead>,
        chains: BTreeMap<D32, VaultChain>,
        /// What holds the trader's `K_root(p)`, as this verifier established
        /// it: by default the claim `P` names, at the root `P` was built on.
        parent: Option<TraderAtParent>,
    }

    impl Reads {
        fn legs(&self) -> Vec<LegReads<'_>> {
            self.cells
                .iter()
                .zip(self.exercise.precommit().legs())
                .map(|(cell, leg)| LegReads {
                    cell,
                    chain: self.chains.get(&leg.vault_id),
                    walk: None,
                    parent_state: None,
                })
                .collect()
        }

        fn establish(&self, legs: &[LegReads<'_>]) -> Result<EstablishedFacts, NotEstablished> {
            establish(&ExerciseReads {
                exercise: &self.exercise,
                registration: &self.registration,
                conformance: &self.conformance,
                evidence: &self.evidence,
                parent: self.parent,
                legs,
                verdict: None,
            })
        }
    }

    /// The pair of `f`'s position, routed by `parent_root`, with the envelope
    /// final at `K_ful(q)` and `root_holds`, the bytes `K_root(q)` holds,
    /// final there, which is left open when there are none.
    fn registration_read(
        p: &TraderPrecommitBody,
        f: &TraderFulfillmentBody,
        signature: &[u8],
        parent_root: &D32,
        root_holds: Option<Vec<u8>>,
    ) -> RegistrationRead {
        let cells = PositionCells::new(
            p.genesis(),
            p.device_id(),
            f.position(),
            parent_root,
            &committed_set(),
            &committed_set_id(),
        )
        .unwrap();
        let envelope = Publication::Fulfillment { body: f, signature }
            .object_bytes()
            .unwrap();
        let mut ful = Cell::at(cells.fulfillment());
        ful.write(&envelope, ROUTE_LEN - 1, &[]);
        let mut root = Cell::at(cells.root().routed());
        if let Some(held) = root_holds {
            root.write(&held, ROUTE_LEN - 1, &[]);
        }
        fulfillment_registered(&cells, &ful.evidence(), &root.evidence()).unwrap()
    }

    /// `K^(attempt)` of `vault_id` at `parent_root`, holding `bytes` final
    /// when given, open otherwise.
    fn cell_read(
        vault_id: &D32,
        parent_root: &D32,
        attempt: u64,
        bytes: Option<&[u8]>,
    ) -> AttemptCellRead {
        let at = AttemptCell::new(
            vault_id,
            parent_root,
            attempt,
            &committed_set(),
            &committed_set_id(),
        )
        .unwrap();
        let mut cell = Cell::at(at.routed());
        if let Some(bytes) = bytes {
            cell.write(bytes, ROUTE_LEN - 1, &[]);
        }
        attempt_resolution(&at, &cell.evidence()).unwrap()
    }

    /// What `FulfillmentConformance(F)` reads for the fixture's exercise.
    fn conformance_evidence(
        fx: &Fixture,
        exercise: &RecognizedExercise,
        prior_attempts: BTreeMap<(D32, u64), CellFact>,
    ) -> ConformanceEvidence {
        ConformanceEvidence {
            precommit: exercise.precommit().clone(),
            preimage: fx.preimage.clone(),
            closure: exercise.closure_objects(),
            setups: fx.evidence.setups.clone(),
            prior_attempts,
            parent_fulfillment: None,
        }
    }

    /// The reads of a route of `legs` legs exercised at `attempts`, every
    /// cell holding the exercise final.
    fn reads(legs: usize, attempts: &[u64]) -> (Fixture, Reads) {
        reads_of(swap_fixture_n(legs), attempts)
    }

    /// The reads of `fx`'s operation exercised at `attempts`, every cell
    /// holding the exercise final.
    fn reads_of(fx: Fixture, attempts: &[u64]) -> (Fixture, Reads) {
        let built = build_exercise(&fx, attempts);
        let bytes = built.exercise.encode();
        let exercise = recognize_exercise(&bytes).expect("the fixture's exercise recognizes");
        let registration = registration_read(
            &built.precommit,
            &built.fulfillment,
            &exercise.fulfillment().signature,
            built.precommit.void_root(),
            Some(held_claim(&built.precommit, &built.fulfillment)),
        );
        let cells = built
            .precommit
            .legs()
            .iter()
            .zip(attempts)
            .map(|(leg, attempt)| {
                cell_read(&leg.vault_id, &leg.parent_root, *attempt, Some(&bytes))
            })
            .collect();
        let chains = built
            .precommit
            .legs()
            .iter()
            .map(|leg| {
                (
                    leg.vault_id,
                    chain_naming(&fx, &leg.vault_id, leg.parent_root),
                )
            })
            .collect();
        let conformance = conformance_evidence(&fx, &exercise, BTreeMap::new());
        let evidence = fx.evidence.clone();
        let parent = Some(TraderAtParent::Held(held_parent(&built.precommit)));
        (
            fx,
            Reads {
                exercise,
                registration,
                conformance,
                evidence,
                cells,
                chains,
                parent,
            },
        )
    }

    /// The chain of `vault_id` as this verifier would have established it
    /// for the fixture: `root` at the generation the fixture's vault state
    /// sits at, and a distinct filler root at each generation before it (a
    /// chain is read positionally, from generation zero).
    fn chain_naming(fx: &Fixture, vault_id: &D32, root: D32) -> VaultChain {
        let state_key = derive::vault_state_key(vault_id);
        let generation = match fx.evidence.vault_leaves.get(&(*vault_id, state_key)) {
            Some(crate::sofi::validation::VaultLeafPre::State(state)) => state.generation,
            _ => panic!("the fixture's evidence holds the vault's state"),
        };
        let mut roots: Vec<D32> = (0..generation).map(|g| [0xF0 ^ (g as u8); 32]).collect();
        roots.push(root);
        VaultChain::of_roots_for_test(roots)
    }

    /// The validated predecessor the fixture's `P` was built on.
    fn previous(p: &TraderPrecommitBody) -> ValidatedEconomicRoot {
        let ParentClaimRef::SingleRoot { claim_ref } = *p.parent_claim_ref() else {
            panic!("the fixture's P has an ordinary parent")
        };
        ValidatedEconomicRoot::rehydrate_from_admitted_store(AdmittedEconomicPosition::SingleRoot {
            economic_position: p.position(),
            economic_root: *p.void_root(),
            claim_ref,
            claim_entry: crate::economic::lineage::activation_parent(),
        })
        .unwrap()
    }

    /// FROM READS TO ROOT, with nothing stated in between: the pair final,
    /// every leg's cell final on the exercise, the chain naming each parent,
    /// the predicates recomputed over the evidence. The facts say what the
    /// reads say, the ladder answers Realized, and the advance installs the
    /// realize root on that answer.
    #[test]
    fn a_consumed_route_is_established_from_its_reads_and_installs_the_realize_root() {
        let (fx, r) = reads(1, &[0]);
        let facts = r.establish(&r.legs()).expect("every read decides");
        let p = &r.exercise.precommit();
        let f = &r.exercise.fulfillment().body;
        assert_eq!(facts.fulfillment_id, derive::fulfillment_id(f));
        assert_eq!(facts.external_commitment(), p.external_commitment());
        assert_eq!(facts.pair, PairStanding::Registered);
        assert_eq!(
            facts.conformance,
            Validation::Valid,
            "conformance recomputed over the evidence"
        );
        assert_eq!(
            facts.validation,
            Validation::Valid,
            "validation recomputed over the evidence"
        );
        assert_eq!(
            facts.parent,
            ParentPosition::SingleRoot {
                named: *p.parent_claim_ref(),
                held: *p.parent_claim_ref(),
                held_root: *p.void_root(),
            },
            "the trader holds the very claim P names, at P's root"
        );
        assert_eq!(facts.parent_pre_root, *p.void_root());
        assert!(facts.storage_resolved);
        assert_eq!(facts.legs.len(), 1);
        assert_eq!(
            facts.legs[0],
            LegFacts {
                cell: CellFact::Held {
                    id: derive::fulfillment_id(&r.exercise.fulfillment().body),
                    state: ChainState::Final
                },
                parent: ParentStatus::Canonical,
                attempt_live: true,
                parent_consumed_elsewhere: false,
            }
        );
        assert_eq!(
            facts.keys[0],
            (p.legs()[0].vault_id, p.legs()[0].parent_root, 0)
        );
        assert_eq!(
            resolve_position(&facts.route_facts()),
            Ok(Resolution::Realized)
        );

        let mut receiver = DeviceState::new(*p.genesis(), *p.device_id(), vec![0x01; 32]);
        for credit in trader_credits(&fx.preimage, &fx.evidence).unwrap() {
            receiver = receiver.adopt_token(credit).unwrap();
        }
        let advanced = advance_resolved(
            &previous(p),
            p,
            f,
            p.parent_claim_ref(),
            &Established::Facts(Box::new(facts)),
            &receiver,
        )
        .expect("the route realized");
        assert_eq!(advanced.resolution, Resolution::Realized);
        assert_eq!(advanced.root.economic_root(), *p.realize_root());
    }

    /// The reads are bound: a registration read of another pair, a cell read
    /// of another key, or one read too few is not a fact about this
    /// exercise, and nothing is established from it.
    #[test]
    fn reads_of_another_position_or_key_establish_nothing() {
        let (_, r) = reads(1, &[0]);
        let p = &r.exercise.precommit();
        let f = &r.exercise.fulfillment().body;
        let legs = r.legs();

        // The pair routed by another root is another position's pair.
        let elsewhere = Reads {
            registration: registration_read(
                p,
                f,
                &r.exercise.fulfillment().signature,
                &OTHER_ROOT,
                Some(held_claim(p, f)),
            ),
            ..reads_like(&r)
        };
        assert!(matches!(
            elsewhere.establish(&legs),
            Err(NotEstablished::NotThisExercise(..))
        ));

        // A cell read at another attempt of the leg's vault.
        let leg = &p.legs()[0];
        let other_key = cell_read(&leg.vault_id, &leg.parent_root, 3, None);
        let at_other_key = [LegReads {
            cell: &other_key,
            chain: r.chains.get(&leg.vault_id),
            walk: None,
            parent_state: None,
        }];
        assert!(matches!(
            r.establish(&at_other_key),
            Err(NotEstablished::NotThisExercise(..))
        ));

        // One read per leg, in P's leg order.
        assert!(matches!(
            r.establish(&[]),
            Err(NotEstablished::NotThisExercise(..))
        ));
    }

    fn reads_like(r: &Reads) -> Reads {
        Reads {
            exercise: r.exercise.clone(),
            registration: r.registration.clone(),
            conformance: r.conformance.clone(),
            evidence: r.evidence.clone(),
            cells: r.cells.clone(),
            chains: r.chains.clone(),
            parent: r.parent,
        }
    }

    /// What an honest trader's lineage holds at `P.p`: the claim `P` names,
    /// at the root `P` was built on.
    fn held_parent(p: &TraderPrecommitBody) -> ResolvedParent {
        ResolvedParent {
            economic_position: p.position(),
            selected_root: *p.void_root(),
            named: *p.parent_claim_ref(),
        }
    }

    /// The single-root parent `P` names is what the trader's lineage holds at
    /// `p` — the claim final at its `K_root(p)` and the root it installed —
    /// as this verifier established it, never a claim `P` carries for itself
    /// (§6.62; SoFi §17.1 rules 2–3, DSM Amendment A14, SoFi Amendment S15).
    /// Here the fixture's parent claim verifies, names the trader, `p` and
    /// `P`'s root, and is signed under `P`'s key, but the trader's lineage
    /// holds another claim at `p`: `P` was built on a position the trader
    /// never held. The position is Invalid, and the vault's key is passed
    /// over, never consumed: a vault cannot be drained against a balance the
    /// trader's lineage never held.
    #[test]
    fn a_parent_claim_the_trader_does_not_hold_at_p_never_realizes() {
        let (_, mut r) = reads(1, &[0]);
        let held = held_parent(r.exercise.precommit());
        r.parent = Some(TraderAtParent::Held(ResolvedParent {
            named: ParentClaimRef::SingleRoot {
                claim_ref: OTHER_CLAIM,
            },
            ..held
        }));
        let facts = r.establish(&r.legs()).expect("every read decides");
        assert_eq!(
            resolve_position(&facts.route_facts()),
            Ok(Resolution::Invalid),
            "built on a claim the trader's lineage never held at p"
        );
        let (class, ..) = classify_attempt(&facts.route_facts(), &facts.legs[0]);
        assert_eq!(
            class,
            AttemptClass::Skipped,
            "the vault's key is passed over"
        );
    }

    /// The same, where the lineage holds the very claim `P` names but at
    /// another root than the one `P` was built on.
    #[test]
    fn a_parent_at_another_root_than_the_trader_holds_never_realizes() {
        let (_, mut r) = reads(1, &[0]);
        let held = held_parent(r.exercise.precommit());
        r.parent = Some(TraderAtParent::Held(ResolvedParent {
            selected_root: OTHER_ROOT,
            ..held
        }));
        let facts = r.establish(&r.legs()).expect("every read decides");
        assert_eq!(
            resolve_position(&facts.route_facts()),
            Ok(Resolution::Invalid),
            "built on a root the trader's lineage never held at p"
        );
        let (class, ..) = classify_attempt(&facts.route_facts(), &facts.legs[0]);
        assert_eq!(
            class,
            AttemptClass::Skipped,
            "the vault's key is passed over"
        );
    }

    /// A single-root parent this verifier has not established at `p` — the
    /// trader's lineage not walked there, or not established yet — is not a
    /// fact the ladder reads: nothing resolves, and nothing is refuted.
    #[test]
    fn a_single_root_parent_not_established_at_p_is_no_fact() {
        let (_, mut r) = reads(1, &[0]);
        r.parent = None;
        assert_eq!(
            r.establish(&r.legs()).err(),
            Some(NotEstablished::ParentUnresolved {
                parent: *r.exercise.precommit().parent_claim_ref()
            })
        );
    }

    /// Pre-audit item 12, §23.3: a conditional parent counts only as the
    /// claim the trader's lineage holds at `p`. Held as `P` names it, it
    /// selected the root it holds. Held by another fulfillment's claim, or by
    /// an ordinary claim, the claim `P` names never registered at `p` and
    /// never will: it selects no root, the parent is impossible, and the key
    /// its exercise holds is skipped rather than left waiting for a parent
    /// that cannot come. What a walk holds at another position is no fact
    /// about `p`, and neither is a lineage not walked there.
    #[test]
    fn a_conditional_parent_another_claim_holds_selects_no_root() {
        let (position, root) = (7, [0x77; 32]);
        let named = ParentClaimRef::Conditional {
            fulfillment_id: [0xF7; 32],
            claim_entry: [0xE7; 32],
        };
        let held = |claim| {
            Some(TraderAtParent::Held(ResolvedParent {
                economic_position: position,
                selected_root: root,
                named: claim,
            }))
        };
        assert_eq!(
            parent_position(named, position, held(named)),
            Some(ParentPosition::ConditionalSelected {
                selected_root: root
            })
        );
        for other in [
            ParentClaimRef::Conditional {
                fulfillment_id: [0xF8; 32],
                claim_entry: [0xE7; 32],
            },
            // The same F's body under another signature: another value at
            // K_root(p), so not the claim P names (DSM Amendment A48).
            ParentClaimRef::Conditional {
                fulfillment_id: [0xF7; 32],
                claim_entry: [0xE8; 32],
            },
            ParentClaimRef::SingleRoot {
                claim_ref: [0xC7; 32],
            },
        ] {
            let parent = parent_position(named, position, held(other));
            assert_eq!(
                parent,
                Some(ParentPosition::ConditionalNoRoot),
                "{other:?} holds p"
            );
            assert!(
                parent.is_some_and(|parent| trader_parent_impossible(&parent, &root)),
                "terminal: the position is Invalid and its keys are skipped"
            );
        }
        assert_eq!(
            parent_position(named, position + 1, held(named)),
            None,
            "the claim held at another position"
        );
        assert_eq!(parent_position(named, position, None), None);
    }

    /// Pre-audit 12f, SoFi §23.3 and Amendment S13: a trader's lineage that
    /// lineage validation established Invalid at or before `p` holds no claim
    /// there, ever. Whatever `P` names, single-root or conditional, its
    /// parent is terminal: the position is Invalid and the key its exercise
    /// holds is skipped, never left waiting for a lineage that cannot yield
    /// a claim. On the old code the walk's verdict reached the facts as no
    /// parent at all, and the key waited forever.
    #[test]
    fn a_parent_on_a_lineage_known_invalid_is_terminal() {
        for named in [
            ParentClaimRef::SingleRoot {
                claim_ref: [0xC7; 32],
            },
            ParentClaimRef::Conditional {
                fulfillment_id: [0xF7; 32],
                claim_entry: [0xE7; 32],
            },
        ] {
            assert_eq!(
                parent_position(named, 7, Some(TraderAtParent::LineageInvalid)),
                Some(ParentPosition::LineageInvalid),
                "{named:?}"
            );
            assert!(trader_parent_impossible(
                &ParentPosition::LineageInvalid,
                &[0x77; 32]
            ));
        }

        let (_, mut r) = reads(1, &[0]);
        r.parent = Some(TraderAtParent::LineageInvalid);
        let facts = r.establish(&r.legs()).expect("every read decides");
        assert_eq!(
            resolve_position(&facts.route_facts()),
            Ok(Resolution::Invalid),
            "built on a lineage that holds nothing at p"
        );
        let (class, ..) = classify_attempt(&facts.route_facts(), &facts.legs[0]);
        assert_eq!(
            class,
            AttemptClass::Skipped,
            "the vault's key is passed over"
        );
    }

    // Pre-audit 12k (SoFi Amendment S20), a pair final on `F` whose root
    // cell names `F` under another body than `derive(P, F)`, cannot be held
    // under SoFi Amendment S40: `K_root(q)` holds `F` and the `P` its `I_P`
    // fixes, and `C_q` is derived from them. The refusal of every other body
    // is `signature::tests::any_change_to_p_f_or_the_held_bytes_is_refused`.

    /// Registration is read from the pair, never assumed: with `C_q` not
    /// final at `K_root(q)` the position is unregistered, the ladder stops
    /// at rung 0, and nothing is lost either.
    #[test]
    fn an_unregistered_position_is_not_resolved() {
        let (_, mut r) = reads(1, &[0]);
        let p = &r.exercise.precommit();
        let f = &r.exercise.fulfillment().body;
        r.registration = registration_read(
            p,
            f,
            &r.exercise.fulfillment().signature,
            p.void_root(),
            None,
        );
        let facts = r.establish(&r.legs()).expect("every read decides");
        assert_eq!(facts.pair, PairStanding::Pending);
        assert!(!facts.storage_resolved);
        assert_eq!(
            resolve_position(&facts.route_facts()),
            Err(Incomplete::NotRegistered)
        );
    }

    /// SoFi §23.5 arm (ii), MR-SOFI-0241: a parent the chain refutes is
    /// refuted with no validation evidence. The ground facts — what the walk
    /// skips a key on before any evidence is acquired — place the leg's
    /// parent at its generation from the state leaf the exercise's own core
    /// proves under the parent root, and the chain, naming another root
    /// there, refutes it. A leaf the core does not prove places nothing, and
    /// with no leaf the parent waits.
    ///
    /// MUTATION CONTROL: dropping the `parent_state` arm from `leg_facts`
    /// turns the first assertion red: the parent waits, and a key held by an
    /// exercise of the orphaned route is not skipped while evidence is
    /// outstanding.
    #[test]
    fn a_parent_the_chain_refutes_is_orphaned_without_validation_evidence() {
        let (fx, mut r) = reads(1, &[0]);
        let leg = r.exercise.precommit().legs()[0];
        r.chains
            .insert(leg.vault_id, chain_naming(&fx, &leg.vault_id, OTHER_ROOT));
        let state = match fx
            .evidence
            .vault_leaves
            .get(&(leg.vault_id, derive::vault_state_key(&leg.vault_id)))
        {
            Some(crate::sofi::validation::VaultLeafPre::State(state)) => state.clone(),
            other => panic!("the fixture's evidence holds the vault's state: {other:?}"),
        };
        let parent_with = |parent_state: Option<&super::super::wire::VaultStateLeaf>| {
            let legs: Vec<LegReads<'_>> = r
                .legs()
                .into_iter()
                .map(|read| LegReads {
                    parent_state,
                    ..read
                })
                .collect();
            match establish_ground(&GroundReads {
                exercise: &r.exercise,
                registration: &r.registration,
                parent: r.parent,
                legs: &legs,
                verdict: None,
            }) {
                Ok(ground) => ground.legs[0].parent,
                Err(why) => panic!("the ground facts decide: {why:?}"),
            }
        };
        assert_eq!(parent_with(Some(&state)), ParentStatus::Orphaned);
        let unproven = super::super::wire::VaultStateLeaf {
            reserve_a: state.reserve_a + 1,
            ..state.clone()
        };
        assert_eq!(
            parent_with(Some(&unproven)),
            ParentStatus::Unavailable,
            "a leaf the core does not prove places nothing"
        );
        assert_eq!(
            parent_with(None),
            ParentStatus::Unavailable,
            "with no leaf the parent waits"
        );
    }

    /// A leg's parent is decided against the chain this verifier
    /// established: a chain naming another root at the parent's generation
    /// refutes it — the route is Void — and no chain at all leaves the
    /// position waiting, never refuted.
    #[test]
    fn a_parent_the_chain_refutes_voids_and_one_it_has_not_placed_waits() {
        let (fx, mut r) = reads(1, &[0]);
        let vault_id = r.exercise.precommit().legs()[0].vault_id;
        r.chains
            .insert(vault_id, chain_naming(&fx, &vault_id, OTHER_ROOT));
        let refuted = r.establish(&r.legs()).expect("every read decides");
        assert_eq!(refuted.legs[0].parent, ParentStatus::Orphaned);
        assert_eq!(
            resolve_position(&refuted.route_facts()),
            Ok(Resolution::Void)
        );

        r.chains.clear();
        let waiting = r.establish(&r.legs()).expect("every read decides");
        assert_eq!(waiting.legs[0].parent, ParentStatus::Unavailable);
        assert_eq!(
            resolve_position(&waiting.route_facts()),
            Err(Incomplete::StorageNotFinal)
        );
    }

    /// A leg whose key is open is not resolved: the facts say so, and the
    /// ladder waits.
    #[test]
    fn an_open_leg_keeps_the_position_unresolved() {
        let (_, mut r) = reads(1, &[0]);
        let leg = r.exercise.precommit().legs()[0];
        r.cells = vec![cell_read(&leg.vault_id, &leg.parent_root, 0, None)];
        let facts = r.establish(&r.legs()).expect("every read decides");
        assert_eq!(facts.legs[0].cell, CellFact::Open);
        assert!(!facts.storage_resolved);
        assert_eq!(
            resolve_position(&facts.route_facts()),
            Err(Incomplete::StorageNotFinal)
        );
    }

    /// SA-83. A key held by an exercise whose pair is lost is dead on facts
    /// that stand on the key alone, before the other legs are read. Here the
    /// route's second leg is at attempt 1 and no walk established its
    /// liveness, as when that walk would reach past `CHAIN_DEPTH`: the facts
    /// over every leg are not established, and those over the walked key
    /// skip it.
    /// MUTATION CONTROL: requiring every leg's facts for the walked key, as
    /// the classification did, leaves the key unclassified and turns this
    /// red.
    #[test]
    fn a_key_whose_pair_is_lost_is_dead_before_the_other_legs_are_read() {
        let (_, mut r) = reads(2, &[0, 1]);
        let precommit = r.exercise.precommit().clone();
        let fulfillment = r.exercise.fulfillment().body.clone();
        // Another F of the trader's, naming the same P, holds K_root(q).
        let rival = TraderFulfillmentBody::new(
            derive::precommit_id(&precommit),
            vec![OTHER_CLAIM],
            fulfillment.attempts().to_vec(),
            fulfillment.position(),
            fulfillment.signature_alg(),
            fulfillment.claimant_public_key(),
            *fulfillment.claimant_att_a(),
        )
        .expect("the rival fulfillment");
        let another = held_claim(&precommit, &rival);
        r.registration = registration_read(
            &precommit,
            &fulfillment,
            &r.exercise.fulfillment().signature,
            precommit.void_root(),
            Some(another),
        );
        let ground = |legs: &[LegReads<'_>]| {
            establish_ground(&GroundReads {
                exercise: &r.exercise,
                registration: &r.registration,
                parent: r.parent,
                legs,
                verdict: None,
            })
        };
        let second = precommit.legs()[1].vault_id;
        assert!(matches!(
            ground(&r.legs()),
            Err(NotEstablished::AttemptLiveness { vault_id, attempt: 1 }) if vault_id == second
        ));

        let first = precommit.legs()[0];
        let at_key = establish_key_ground(&KeyGroundReads {
            exercise: &r.exercise,
            registration: &r.registration,
            parent: r.parent,
            key: r.legs()[0],
            verdict: None,
        })
        .expect("the walked key's own facts");
        let leg = at_key
            .leg_at(&first.vault_id, &first.parent_root, 0)
            .expect("the walked key's leg");
        assert_eq!(
            crate::sofi::resolution::skip_without_evidence(&at_key.route_ground(), &leg).0,
            AttemptClass::Skipped
        );
    }

    /// `AttemptLive` at an attempt above zero is a walk from the first key
    /// that reached it, and nothing less: no walk, or a walk that did not
    /// reach the attempt, establishes nothing; a walk over the earlier key
    /// skipped establishes it.
    #[test]
    fn liveness_above_attempt_zero_is_the_walk_that_reached_it() {
        let fx = swap_fixture_n(1);
        let built = build_exercise(&fx, &[1]);
        let bytes = built.exercise.encode();
        let exercise = recognize_exercise(&bytes).expect("the fixture's exercise recognizes");
        let leg = built.precommit.legs()[0];
        let (v, root) = (leg.vault_id, leg.parent_root);
        // Conformance item 5: the key this attempt skips past is final on
        // another operation.
        let prior = BTreeMap::from([(
            (v, 0),
            CellFact::Held {
                id: OTHER_E,
                state: ChainState::Final,
            },
        )]);
        let r = Reads {
            registration: registration_read(
                &built.precommit,
                &built.fulfillment,
                &exercise.fulfillment().signature,
                built.precommit.void_root(),
                Some(held_claim(&built.precommit, &built.fulfillment)),
            ),
            conformance: conformance_evidence(&fx, &exercise, prior),
            evidence: fx.evidence.clone(),
            cells: vec![cell_read(&v, &root, 1, Some(&bytes))],
            chains: BTreeMap::from([(v, chain_naming(&fx, &v, root))]),
            parent: Some(TraderAtParent::Held(held_parent(&built.precommit))),
            exercise,
        };

        // No walk: not established.
        assert!(matches!(
            r.establish(&r.legs()),
            Err(NotEstablished::AttemptLiveness { vault_id, attempt: 1 }) if vault_id == v
        ));
        // A walk that did not reach the attempt: not established.
        let short = walk(&v, &root, 0, 16, |_| None);
        fn with<'a>(r: &'a Reads, v: &D32, w: &'a AttemptWalk) -> Vec<LegReads<'a>> {
            vec![LegReads {
                cell: &r.cells[0],
                chain: r.chains.get(v),
                walk: Some(w),
                parent_state: None,
            }]
        }
        assert!(matches!(
            r.establish(&with(&r, &v, &short)),
            Err(NotEstablished::AttemptLiveness { vault_id, attempt: 1 }) if vault_id == v
        ));
        // A walk over key 0 skipped — held final by an operation whose
        // route is statically Invalid — reaches attempt 1: live.
        let rejected = LegFacts {
            cell: CellFact::Held {
                id: OTHER_E,
                state: ChainState::Final,
            },
            parent: ParentStatus::Canonical,
            attempt_live: true,
            parent_consumed_elsewhere: false,
        };
        let rejected_legs = [rejected];
        let reached = walk(&v, &root, 0, 1, |attempt| {
            (attempt == 0).then(|| {
                KeyFacts::complete_at(
                    v,
                    root,
                    0,
                    RouteFacts {
                        fulfillment_id: OTHER_E,
                        pair: PairStanding::Registered,
                        conformance: Validation::Valid,
                        parent: ParentPosition::SingleRoot {
                            named: *built.precommit.parent_claim_ref(),
                            held: *built.precommit.parent_claim_ref(),
                            held_root: root,
                        },
                        parent_pre_root: root,
                        validation: Validation::Invalid,
                        storage_resolved: true,
                        verdict: VerdictFact::NotARelease,
                        legs: &rejected_legs,
                    },
                    rejected,
                )
            })
        });
        let facts = r
            .establish(&with(&r, &v, &reached))
            .expect("every read decides");
        assert!(facts.legs[0].attempt_live);
        assert!(!facts.legs[0].parent_consumed_elsewhere);
        assert_eq!(facts.keys[0], (v, root, 1));
        assert_eq!(
            resolve_position(&facts.route_facts()),
            Ok(Resolution::Realized)
        );
    }

    /// A refutation is bound to the exercise it refutes, and the position it
    /// is stated for is bound to its registration read; registration is the
    /// one fact read into it.
    #[test]
    fn a_refuted_position_is_bound_to_its_exercise_and_its_registration() {
        let (_, r) = reads(1, &[0]);
        let p = &r.exercise.precommit();
        let f = &r.exercise.fulfillment().body;
        let refutation = InHandRefutation {
            external_commitment: *p.external_commitment(),
            fulfillment_id: derive::fulfillment_id(f),
            refuted: RefutedInHand::Conformance,
        };
        let Established::RefutedInHand(position) =
            Established::refuted(&r.exercise, &refutation, &r.registration).unwrap()
        else {
            panic!("a refutation")
        };
        assert_eq!(position.pair, PairStanding::Registered);
        assert_eq!(position.refuted, RefutedInHand::Conformance);

        let other = InHandRefutation {
            fulfillment_id: OTHER_E,
            ..refutation
        };
        assert!(matches!(
            Established::refuted(&r.exercise, &other, &r.registration),
            Err(NotEstablished::NotThisExercise(..))
        ));
        let elsewhere = registration_read(
            p,
            f,
            &r.exercise.fulfillment().signature,
            &OTHER_ROOT,
            Some(held_claim(p, f)),
        );
        assert!(matches!(
            Established::refuted(&r.exercise, &refutation, &elsewhere),
            Err(NotEstablished::NotThisExercise(..))
        ));
        let unregistered = registration_read(
            p,
            f,
            &r.exercise.fulfillment().signature,
            p.void_root(),
            None,
        );
        let Established::RefutedInHand(position) =
            Established::refuted(&r.exercise, &refutation, &unregistered).unwrap()
        else {
            panic!("a refutation")
        };
        assert_eq!(position.pair, PairStanding::Pending);
    }

    /// Audit SA-48: a three-hop route never holds a vault's key: this
    /// release does not run the route (`ROUTE_MAX_LEGS`, SoFi §19.4 rule 2,
    /// §31 stage 9). One proof holds at most `ROUTE_MAX_LEGS` steps (SoFi
    /// Amendment S45), so bytes carrying the route can only carry another
    /// trade's proof, of fewer legs than it has: they are no exercise, no member admits them at a
    /// leg's key, and a cell holding them reads open. Rebuilt from its
    /// published objects, where it carries no record, the operation is
    /// refuted by its own bytes, and a key final on its `F` is skipped with
    /// nothing read about it.
    #[test]
    fn a_route_past_the_beta_hop_cap_is_refuted_at_every_key_it_holds() {
        use crate::sofi::exercise::{attempt_write_occupying, recognize_rebuilt, DlvWriteRefusal};
        let fx = swap_fixture_n(3);
        let built = build_exercise(&fx, &[0, 0, 0]);
        let carried = built.exercise.encode();
        assert!(
            recognize_exercise(&carried).is_none(),
            "no proof holds three legs, so the bytes are no exercise"
        );
        for leg in built.precommit.legs() {
            let key = derive::successor_attempt_key(&leg.vault_id, &leg.parent_root, 0);
            assert_eq!(
                attempt_write_occupying(&carried, &key).err(),
                Some(DlvWriteRefusal::NotAnExercise),
                "a member admits the route at a leg's key"
            );
            assert_eq!(
                cell_read(&leg.vault_id, &leg.parent_root, 0, Some(&carried)).fact(),
                CellFact::Open,
                "the route holds a leg's key"
            );
        }

        let x = &built.exercise;
        let objects = crate::sofi::wire::SofiExercise::new(
            x.fulfillment().to_vec(),
            x.precommit().to_vec(),
            x.preimage().to_vec(),
            x.witnesses().to_vec(),
            x.closure().to_vec(),
            Vec::new(),
            Vec::new(),
        )
        .unwrap()
        .encode();
        let rebuilt = recognize_rebuilt(&objects).expect("the route's objects rebuild");
        let refutation = refuted_in_hand(&rebuilt).expect("refuted by its own bytes");
        assert_eq!(refutation.refuted(), RefutedInHand::Route { legs: 3 });
        let final_on_it = CellFact::Held {
            id: *refutation.fulfillment_id(),
            state: ChainState::Final,
        };
        assert_eq!(
            crate::sofi::resolution::skip_in_hand(
                refutation.refuted(),
                &final_on_it,
                refutation.fulfillment_id()
            ),
            (
                AttemptClass::Skipped,
                Some(crate::sofi::resolution::SkipReason::RejectedFinalRoute(
                    crate::sofi::resolution::ImpossibleArm::ValidationInvalid
                ))
            )
        );
        // Two hops are run: the same fixture at the cap is not refuted.
        let (_, two) = reads(2, &[0, 0]);
        assert_eq!(refuted_in_hand(&two.exercise), None);
    }

    /// SoFi Amendment S51: a vault's key is held by the fulfillment its
    /// exercise carries, never by the settlement. One trader signs two
    /// fulfillments of one `P` over two vaults, `F0` at the keys (0, 0) and
    /// `F1` at (0, 1), and gives its position to `F1`. `F0`'s exercise is final
    /// at both first keys, so the first vault's state is open to another
    /// trade: `F1` names that same first key, does not hold it, and is Void.
    ///
    /// MUTATION CONTROL: `RecognizedExercise::fulfillment_id` answering with
    /// `E` makes `F1` Realized over a vault state another trade may consume.
    #[test]
    fn two_fulfillments_of_one_settlement_realize_once() {
        let fx = swap_fixture_n(2);
        let (first, second) = (build_exercise(&fx, &[0, 0]), build_exercise(&fx, &[0, 1]));
        let (x0, x1) = (first.exercise.encode(), second.exercise.encode());
        let f0 = recognize_exercise(&x0).expect("F0's exercise");
        let f1 = recognize_exercise(&x1).expect("F1's exercise");
        assert_eq!(f0.external_commitment(), f1.external_commitment());
        assert_ne!(f0.fulfillment().body, f1.fulfillment().body);
        let p = second.precommit.clone();
        let (l0, l1) = (p.legs()[0], p.legs()[1]);
        let registration = registration_read(
            &p,
            &second.fulfillment,
            &f1.fulfillment().signature,
            p.void_root(),
            Some(held_claim(&p, &second.fulfillment)),
        );
        let chains: BTreeMap<D32, VaultChain> = p
            .legs()
            .iter()
            .map(|l| (l.vault_id, chain_naming(&fx, &l.vault_id, l.parent_root)))
            .collect();
        let parent = Some(TraderAtParent::Held(held_parent(&p)));

        // Each vault's walk skips its first key: the exercise there carries
        // F0, whose position F1 took.
        let mut reached = Vec::new();
        for leg in [&l0, &l1] {
            let cell = cell_read(&leg.vault_id, &leg.parent_root, 0, Some(&x0));
            let ground = establish_key_ground(&KeyGroundReads {
                exercise: cell.exercise().expect("F0's exercise holds the key"),
                registration: &registration,
                parent,
                key: LegReads {
                    cell: &cell,
                    chain: chains.get(&leg.vault_id),
                    walk: None,
                    parent_state: None,
                },
                verdict: None,
            })
            .expect("the key's facts");
            let at_key = ground
                .leg_at(&leg.vault_id, &leg.parent_root, 0)
                .expect("the leg at the key");
            assert_eq!(
                crate::sofi::resolution::skip_without_evidence(&ground.route_ground(), &at_key),
                (
                    AttemptClass::Skipped,
                    Some(crate::sofi::resolution::SkipReason::RejectedFinalInadmissible)
                )
            );
            reached.push((
                cell.fact(),
                walk(&leg.vault_id, &leg.parent_root, 0, 1, |attempt| {
                    (attempt == 0)
                        .then(|| KeyFacts::ground(&cell, &ground))
                        .flatten()
                }),
            ));
        }

        // F1's own exercise is final at the second vault's key 1.
        let cells = [
            cell_read(&l0.vault_id, &l0.parent_root, 0, Some(&x0)),
            cell_read(&l1.vault_id, &l1.parent_root, 1, Some(&x1)),
        ];
        let legs = [
            LegReads {
                cell: &cells[0],
                chain: chains.get(&l0.vault_id),
                walk: None,
                parent_state: None,
            },
            LegReads {
                cell: &cells[1],
                chain: chains.get(&l1.vault_id),
                walk: Some(&reached[1].1),
                parent_state: None,
            },
        ];
        let prior = BTreeMap::from([((l1.vault_id, 0), reached[1].0)]);
        let conformance = conformance_evidence(&fx, &f1, prior);
        let facts = establish(&ExerciseReads {
            exercise: &f1,
            registration: &registration,
            conformance: &conformance,
            evidence: &fx.evidence,
            parent,
            legs: &legs,
            verdict: None,
        })
        .expect("every read decides");
        assert_eq!(resolve_position(&facts.route_facts()), Ok(Resolution::Void));
    }
}
