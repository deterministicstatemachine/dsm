// SPDX-License-Identifier: Apache-2.0

//! The SoFi verifier: what is read, in what order, and what it establishes —
//! stage 3 and stages 9–10 of §31, the walk of §30, rebuild steps R5, R7,
//! R10–R12 and R14 — over a [`SofiReads`] the SDK implements with bytes,
//! cells and its own local records, and nothing else.
//!
//! Core decides; the reads supply. Every cell is derived here from committed
//! state (`AttemptCell`, `PositionCells`) and evaluated here from every
//! seat's reads; every object is recognized here from its bytes; every
//! predicate is recomputed here over the evidence gathered; every fact the
//! ladder reads is established here ([`super::facts::establish`]) and the
//! ladder runs inside `advance_resolved`. Nothing an implementor of
//! [`SofiReads`] answers is a verdict: a member that did not answer is a
//! [`ReadFailure`], a network status; bytes are bytes until Core recognizes
//! them; a local record is this device's own earlier conclusion, checked
//! before it is stood on.
//!
//! The one thing this module does not do is I/O, and the one thing the SDK
//! does with a [`Verifier`] is answer its reads — the shape of the peer
//! lineage walker (`economic::peer_lineage::PeerEvidenceFetcher`), which
//! walks a foreign lineage the same way.

use std::collections::{BTreeMap, BTreeSet};

use crate::ccb::StorageSetMembers;
use crate::economic::lineage::{AcceptedClaim, ValidatedEconomicRoot};
use crate::economic::provenance::{PeerLineageFailure, ValidatedPeerTransition};
use crate::economic::register::{root_completion};
use crate::economic::state::EconomicLeafState;
use crate::economic::tree::EconomicSmt;
use crate::route_chain::{
    CellEvidence, CellFact, ChainState, CompletionProof, Missing as CellMissing, RoutedCell,
};

use super::conformance::{
    fulfillment_conformance, ConformanceEvidence, ConformanceMissing, FulfillmentConformance,
    Validation,
};
use super::derive;
use super::computed::{
    match_completion, match_resolution, start_completion, start_resolution, ComputedCellRead,
    ComputedCells, MatchUnread, ProgramRegistry,
};
use super::escrow::{
    verdict_completion, verdict_resolution, EscrowCellRead, UnboundCell, VerdictCell,
    VerdictCellRead,
};
use super::exercise::{
    attempt_completion, attempt_resolution, AttemptCell, AttemptCellRead, HeaderCell, HeaderRead,
    RecognizedExercise,
};
use super::facts::{
    establish, establish_ground, establish_key_ground, refuted_in_hand, Established,
    EstablishedFacts, ExerciseReads, GroundFacts, GroundReads, InHandRefutation, KeyGroundReads,
    LegReads, NotEstablished, ResolvedParent, TraderAtParent,
};
use super::lineage::{
    advance_own_replayed, advance_peer_resolved, AdvanceError, PeerResolvedAdvance,
    ResolvedAdvance, genesis_accepted, kept_genesis_accepted, AcceptedVaultGenesis,
    KeptOwnerCreation, GenesisInvalid, GenesisMissing, GenesisRefusal,
};
use super::publication::{recognize_setup, Signed};
use super::registration::{
    fulfillment_completion, fulfillment_registered, PositionCells, Registration, RegistrationRead,
};
use super::resolution::{
    skip_without_evidence, walk, AttemptClass, AttemptWalk, KeyFacts, VaultChain, WalkOutcome,
};
use super::storage::{Discovered, Resolved};
use super::validation::{
    route_validation, setup_lineage, vault_leaves_from_core, Evidence, EvidenceNeeds, Missing,
    SetupLineage, VaultLeafPre, VaultPostState,
};
use super::wire::{
    CoreEntry, DlvCore, ParentClaimRef, SettlementBody, SettlementPreimage, SofiResolutionClaim,
    TraderCore, TraderFulfillmentBody, TraderPreBalance, TraderPrecommitBody, ValidationRef,
    VaultGenesisPreimage, VaultStateLeaf,
};
use crate::common::domain_tags::TAG_DSM_SOFI_VAULT_LEAF_STATE;
use crate::crypto::domain::TaggedHashDomain;

type D32 = [u8; 32];

/// What a round of evidence reads of a trader's lineage at the positions of
/// the setups it holds.
type ReadLineages<'a> = dyn Fn(&BTreeMap<D32, Vec<u8>>) -> BTreeMap<u64, SetupLineage> + 'a;

/// The pre values of one vault's leaves, by `(vault_id, key)`.
pub type VaultLeaves = BTreeMap<(D32, D32), VaultLeafPre>;
/// An accepted vault genesis and the token policies read to accept it.
type GenesisWithPolicies = (AcceptedVaultGenesis, BTreeMap<D32, Vec<u8>>);

/// Keys one walk examines before it hands back a cursor (Section 23.6): a
/// budget only, never a verdict — resuming at the cursor lands the same
/// answer as one longer walk.
pub const WALK_BUDGET: usize = 16;

/// How far the facts of one exercise reach into the chains of its OTHER legs:
/// a two-leg route's liveness at leg 2 is a walk over leg 2's earlier keys,
/// whose exercises may themselves be routes. Past this depth a leg's
/// liveness is not established, and the facts of the exercise are not
/// complete.
pub const CHAIN_DEPTH: usize = 2;

/// Acquisition rounds before the evidence is `Exhausted`.
pub const ACQUIRE_ROUNDS: usize = 3;

/// The one entry a reader reads to have a vault's newest state: the header
/// leader's last. The DLV's header keeps an entry at its leader only when
/// its record's proof extends the last one's (`exercise::header_extends`),
/// so that entry is the vault's newest state and its proof, and nothing
/// further back is read or checked.
const HEADER_NEWEST: u64 = 1;

/// A read that could not be made: a member did not answer, a local store
/// failed. A network status, never a verdict, and never a fact about the
/// operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReadFailure(pub String);

impl core::fmt::Display for ReadFailure {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.0)
    }
}

/// What this device's record of a vault held at a generation that Core's
/// walk established otherwise (MR-DSM-0331).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Contradicted {
    /// Another root.
    Root,
    /// The same root, built on another root or by another consumption.
    Link,
    /// The same root and link, with another bundle step.
    Step,
}

/// A generation of this device's record of a vault that contradicted what
/// Core established there, replaced by it together with every generation
/// recorded above it (MR-DSM-0331). The record is a cache of what Core
/// established and has no standing to block Core; the replacement is named
/// so that it is never silent. It decides nothing about the contradiction:
/// it records no verdict on the vault and refuses nothing on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplacedRecord {
    pub vault_id: D32,
    /// The lowest generation the record contradicted.
    pub generation: u64,
    /// The root the record held at `generation`; `None` where it held a
    /// bundle step there and no root.
    pub recorded_root: Option<D32>,
    /// The root Core established at `generation`.
    pub established_root: D32,
    pub contradicted: Contradicted,
}

impl core::fmt::Display for ReplacedRecord {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "vault {}: the record at generation {} held root {} ({:?} contradicted); Core \
             established root {} there, and the record from there up is replaced by it",
            short_id(&self.vault_id),
            self.generation,
            self.recorded_root
                .as_ref()
                .map_or_else(|| "none".to_string(), short_id),
            self.contradicted,
            short_id(&self.established_root)
        )
    }
}

/// Why the verifier could not proceed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifierFailure {
    /// A read could not be made.
    Read(String),
    /// What was read refutes the premise the verifier was working from: a
    /// vault's genesis is refused, this device's own record of a chain
    /// contradicts itself.
    Refused(String),
}

impl core::fmt::Display for VerifierFailure {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Read(why) => write!(f, "read: {why}"),
            Self::Refused(why) => write!(f, "refused: {why}"),
        }
    }
}

impl From<ReadFailure> for VerifierFailure {
    fn from(failure: ReadFailure) -> Self {
        Self::Read(failure.0)
    }
}

/// What the verifier reads. Every answer is bytes, cells or this device's
/// own records; the verifier recognizes, evaluates and checks all of it.
pub trait SofiReads {
    /// Every seat's reads of `cell` (storage spec §9): what each seat holds,
    /// its committed state from a mirror, and each later seat's own mirror
    /// of the leader. Each seat's log is read keeping what `keep` keeps,
    /// the copies the verifier's reading of the cell can count. The verifier
    /// evaluates the route chains.
    fn cell(
        &self,
        cell: &RoutedCell,
        keep: &(dyn Fn(&crate::route_chain::RouteEntry) -> bool + Sync),
    ) -> Result<CellEvidence, ReadFailure>;
    /// `P` by `PrecommitId`: the one stored body under the id that re-derives
    /// it (R8).
    fn precommit(&self, id: &D32) -> Result<Resolved<TraderPrecommitBody>, ReadFailure>;
    /// `F` by `FulfillmentId`.
    fn fulfillment(&self, id: &D32)
        -> Result<Resolved<Signed<TraderFulfillmentBody>>, ReadFailure>;
    /// `P(E)` by `E`: the one preimage published under its locator whose
    /// bytes re-derive `E` (SoFi Amendment S25: an exercise is rebuilt from
    /// its public objects).
    fn preimage(
        &self,
        external_commitment: &D32,
    ) -> Result<Resolved<SettlementPreimage>, ReadFailure>;
    /// The exact stored envelope bytes of the setup at `ρ`.
    fn setup_bytes(&self, setup_ref: &D32) -> Result<Resolved<Vec<u8>>, ReadFailure>;
    /// The exact bytes at a content address once `Stored` holds for them;
    /// `None` when they are not established.
    fn stored_bytes(&self, addr: &D32) -> Result<Option<Vec<u8>>, ReadFailure>;
    /// `TokenPolicyV3` bytes for `policy_commit`, rooted on the creator's
    /// chain. The verifier re-hashes them; `Err` when they are not in hand.
    fn token_policy_bytes(&self, policy_commit: &D32) -> Result<Vec<u8>, ReadFailure>;
    /// Every preimage published under vault `vault_id`'s genesis locator that
    /// recognizes to it, with its exact bytes, in append order.
    fn vault_genesis_candidates(
        &self,
        vault_id: &D32,
    ) -> Result<Discovered<(VaultGenesisPreimage, Vec<u8>)>, ReadFailure>;
    /// The vault named by every preimage published under token `t`'s vault
    /// token locator that decodes as a vault genesis preimage, in append
    /// order (Amendment S16). Candidates only: a route search ranks them by
    /// what their published geneses and records state, and accepts the
    /// genesis of a vault only when it tries a route through it (SoFi
    /// Amendment S37).
    fn vault_token_candidates(&self, token: &D32) -> Result<Discovered<D32>, ReadFailure>;
    /// The vault named by every preimage published under verdict cell
    /// `verdict_cell`'s cell locator that decodes as a vault genesis
    /// preimage, in append order (SoFi Amendment S21). Candidates only:
    /// [`Verifier::vaults_of_cell`] accepts each genesis and checks its terms
    /// derive the cell before it is a vault bound to it.
    fn escrow_cell_candidates(&self, verdict_cell: &D32) -> Result<Discovered<D32>, ReadFailure>;
    /// The genesis of vault `vault_id` this device accepted before, kept
    /// durably (SoFi Amendment S43); `None` when it kept none.
    fn kept_genesis(&self, _vault_id: &D32) -> Result<Option<KeptGenesis>, ReadFailure> {
        Ok(None)
    }
    /// Keep the genesis of `vault_id` this device just accepted, durably.
    fn keep_genesis(&self, _vault_id: &D32, _kept: &KeptGenesis) -> Result<(), ReadFailure> {
        Ok(())
    }
    /// The owner's transition at its creation position, validated by the
    /// peer lineage walk, with the step statement `T` of the carry it was
    /// accepted through when the reads hold it ([`VaultOwner`]).
    fn vault_owner(
        &self,
        genesis: &D32,
        device_id: &D32,
        position: u64,
    ) -> Result<VaultOwner, PeerLineageFailure>;
    /// This device's own record of vault `vault_id`'s state leaf at the
    /// generation it established `root` at, or `None` when it established no
    /// generation there. Every other leaf an operation reads is proven by
    /// its core's own path against that root (SoFi Amendment S24).
    fn vault_state_at(
        &self,
        vault_id: &D32,
        root: &D32,
    ) -> Result<Option<VaultStateLeaf>, ReadFailure>;
    /// The bytes the immutable store holds under `namespace` at the inner
    /// digest `inner`, or `None` when no member serves them. Core checks
    /// what it reads against the digest it asked for (SoFi Amendment S26:
    /// a history's nodes and head, a vault's state leaf by its value).
    fn immutable_object(
        &self,
        namespace: TaggedHashDomain<'static>,
        inner: &D32,
    ) -> Result<Option<Vec<u8>>, ReadFailure>;
    /// The operations of a vault at its header cell (`HeaderCell::operation`)
    /// among the last `count` entries its leader holds, read from the leader
    /// now and never from anything kept. The read never starts at the
    /// leader's first entry unless the cell holds no more than it asks for,
    /// and nothing before those entries is read, so what it costs does not
    /// grow with how many operations the vault has taken. Discovery only:
    /// nothing read is checked against a commitment, and each operation is
    /// checked as any is, by its proof and at its own key.
    fn header_cell(&self, cell: &HeaderCell, count: u64) -> Result<HeaderRead, ReadFailure>;
    /// The root trader `(genesis, device_id)`'s lineage selected AT
    /// `position`, and the reference a later `P` names it by: the step there
    /// validated from its own parent (DSM Amendment A14; SoFi Amendment S15),
    /// a conditional position resolved from SoFi's public objects. What a
    /// check resolves another trader's conditional parent with.
    fn trader_root_at(
        &self,
        genesis: &D32,
        device_id: &D32,
        position: u64,
    ) -> Result<(ValidatedEconomicRoot, ParentClaimRef), PeerLineageFailure>;
    /// The claim lineage validation accepted at `position` of trader
    /// `(genesis, device_id)`: from this device's own admitted store when the
    /// trader is this device, and from the peer lineage walk otherwise —
    /// never this device's claim under another trader's name. A failure
    /// keeps the class lineage validation gave it; Core reads which classes
    /// are verdicts (`validation::setup_lineage`, SoFi Amendment S13).
    fn accepted_claim_at(
        &self,
        genesis: &D32,
        device_id: &D32,
        position: u64,
    ) -> Result<AcceptedClaim, PeerLineageFailure>;
    /// Record the vault's state at a proof record Core verified, whose
    /// recursive proof stands for every step below it (SoFi Amendment S36): the record's
    /// root at its generation and the whole tree it carries, what a chain
    /// starting there witnesses itself from. The record follows Core: what it
    /// held at that generation that contradicts the record is replaced, with
    /// every generation above it, and named.
    fn record_proven(
        &self,
        head: &super::vault_proof::ProvenVaultHead,
    ) -> Result<Option<ReplacedRecord>, ReadFailure>;
    /// Record a generation Core's walk established, `genesis` its vault's
    /// accepted genesis. The record follows Core: what it held there that
    /// contradicts `post` is replaced, with every generation recorded above
    /// it, and named. Where no proof record of the generation is published
    /// yet, the reader proves it and publishes one (owner ruling
    /// 2026-11-22), so the next reader checks one proof.
    fn record_generation(
        &self,
        post: &VaultPostState,
        genesis: &AcceptedVaultGenesis,
    ) -> Result<Option<ReplacedRecord>, ReadFailure>;
    /// Keep the completion proof of the value final at `cell` (storage spec
    /// §9 rule 11), with the reads `evidence` that showed it final. A final
    /// value holds the cell for good, so those reads answer for the cell
    /// again for as long as the reads are kept; nothing else read at a cell
    /// does. A proof kept for a value is never replaced by another.
    fn keep_completion(
        &self,
        cell: &RoutedCell,
        evidence: &CellEvidence,
        proof: &CompletionProof,
    ) -> Result<(), ReadFailure>;
    /// What this device keeps for `value` at `cell` (storage spec §9 rule
    /// 11): its completion proof, the record that fresh reads refuted it
    /// before SoFi Amendment S42, or nothing.
    fn kept_completion(
        &self,
        cell: &RoutedCell,
        value: &[u8],
    ) -> Result<KeptCompletion, ReadFailure>;
    /// The judgement an earlier walk kept for `key` ([`Self::keep_judgement`]),
    /// or `None`.
    fn kept_judgement(&self, key: &JudgedKey) -> Result<Option<KeptJudgement>, ReadFailure>;
    /// Keep the judgement of a key a walk skipped. The walk keeps one only
    /// when the key's cell is final on the exercise it holds and the walk
    /// classified that exercise `Skipped` there: a key that can never consume
    /// its parent, on facts each of which is permanent (a final cell, and an
    /// arm of `RouteImpossible`, a conformance verdict or a lost position, all
    /// monotone). The judgement answers for the key again for as long as the
    /// reads keep it; nothing else a walk establishes is kept.
    fn keep_judgement(&self, key: JudgedKey, judgement: KeptJudgement) -> Result<(), ReadFailure>;
}

/// What a device keeps for a value final at a cell (storage spec §9 rule 11).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeptCompletion {
    /// Nothing: the value has not been relied on here.
    None,
    /// The completion proof kept when the value was first relied on.
    Kept(CompletionProof),
    /// Fresh reads refuted the proof kept for the value, recorded before
    /// SoFi Amendment S42 ended the fresh re-read; it stays refuted.
    Refuted,
}

/// An attempt key as a walk judged it: the pinned set its cell is routed
/// over, the vault, the parent root and the attempt, and the exact bytes of
/// the exercise holding the cell, final. Another exercise's bytes at the
/// same key are another key.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct JudgedKey {
    set_id: D32,
    vault_id: D32,
    parent_root: D32,
    attempt: u64,
    exercise: Vec<u8>,
}

impl JudgedKey {
    /// The key `read` was read at, when an exercise holds its cell finally:
    /// the only reads whose judgement can stand for good.
    fn of(set_id: D32, read: &AttemptCellRead) -> Option<Self> {
        let CellFact::Held {
            state: ChainState::Final,
            ..
        } = read.fact()
        else {
            return None;
        };
        Some(Self {
            set_id,
            vault_id: *read.vault_id(),
            parent_root: *read.parent_root(),
            attempt: read.attempt(),
            exercise: read.value()?.to_vec(),
        })
    }
}

/// A walk's judgement of one attempt key that can never consume its parent:
/// the read that found the exercise holding it, and what the walk knew of
/// that exercise ([`SofiReads::keep_judgement`]). Built by the walk and by
/// nothing else; the reads only keep it and hand it back.
#[derive(Debug, Clone)]
pub struct KeptJudgement(KeyKnown);

/// This device's own `R_econ` leaves, checked against the root they claim to
/// form. Built from the device's leaf cache for its validated root, or by a
/// test from leaves it holds — never from a root somebody sent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalLeaves {
    genesis: D32,
    device_id: D32,
    root: D32,
    leaves: BTreeMap<D32, EconomicLeafState>,
}

impl LocalLeaves {
    /// Leaves of `(genesis, device_id)` that must recompute `root`; anything
    /// else is refused.
    pub fn checked(
        genesis: D32,
        device_id: D32,
        root: D32,
        leaves: impl IntoIterator<Item = (D32, EconomicLeafState)>,
    ) -> Result<Self, LeavesDoNotRecomputeTheRoot> {
        let mut tree = EconomicSmt::new();
        let mut map = BTreeMap::new();
        for (key, state) in leaves {
            let value = state
                .leaf_value()
                .map_err(|e| LeavesDoNotRecomputeTheRoot(format!("encode leaf state: {e}")))?;
            tree.insert(key, value);
            map.insert(key, state);
        }
        if tree.root() != root {
            return Err(LeavesDoNotRecomputeTheRoot(
                "local leaves do not recompute the validated root — discarded".to_string(),
            ));
        }
        Ok(Self {
            genesis,
            device_id,
            root,
            leaves: map,
        })
    }

    /// The `TraderPreBalance` of every balance `core` states as present
    /// before the operation (SoFi Amendment S12): the values the exercise
    /// carries, so that a verifier that is not this device can judge it. A
    /// key the core writes as a balance that holds any other leaf is refused.
    pub fn pre_balances(
        &self,
        core: &TraderCore,
    ) -> Result<Vec<TraderPreBalance>, LeavesDoNotRecomputeTheRoot> {
        let mut out = Vec::new();
        for entry in core.entries() {
            match entry {
                CoreEntry::Relationship { .. } => {}
                CoreEntry::Mutation { .. } | CoreEntry::Read { .. } => {
                    match self.leaves.get(&entry.key()) {
                        None => {}
                        Some(EconomicLeafState::Balance(b)) => out.push(
                            TraderPreBalance::new(
                                self.genesis,
                                self.device_id,
                                b.policy_commit,
                                b.amount,
                            )
                            .map_err(|e| {
                                LeavesDoNotRecomputeTheRoot(format!(
                                    "a balance before the trade: {e}"
                                ))
                            })?,
                        ),
                        Some(
                            EconomicLeafState::Relationship(..)
                            | EconomicLeafState::ConsumedSource(..)
                            | EconomicLeafState::VaultCreation(..)
                            | EconomicLeafState::TokenCreation(..),
                        ) => {
                            return Err(LeavesDoNotRecomputeTheRoot(
                                "a trader core writes a balance at a key holding another leaf"
                                    .to_string(),
                            ))
                        }
                    }
                }
            }
        }
        Ok(out)
    }

    /// Every vault this device created: the creation record its validated
    /// root commits for each one (P15-12), in key order.
    pub fn vault_creations(&self) -> Vec<super::wire::VaultCreation> {
        let mut out = Vec::new();
        for state in self.leaves.values() {
            if let EconomicLeafState::VaultCreation(creation) = state {
                out.push(*creation);
            }
        }
        out
    }

    /// The relationship leaf this device holds with `vault_id`, if any.
    pub fn relationship(&self, vault_id: &D32) -> Option<super::wire::TraderRelationshipLeaf> {
        let key = derive::relationship_key(&self.genesis, &self.device_id, vault_id);
        match self.leaves.get(&key) {
            Some(EconomicLeafState::Relationship(leaf)) => Some(*leaf),
            Some(..) | None => None,
        }
    }
}

/// Leaves that do not form the root they were said to form.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeavesDoNotRecomputeTheRoot(pub String);

impl core::fmt::Display for LeavesDoNotRecomputeTheRoot {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(&self.0)
    }
}

/// Whether a discovery examined every candidate and established each one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ScanExtent {
    Whole,
    Short,
}

/// What this verifier established about vault `v`'s genesis (SoFi §19.8;
/// §30 step 1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VaultGenesis {
    /// The owner's validated creation carried this genesis, and it is
    /// accepted.
    Accepted(Box<AcceptedVaultGenesis>),
    /// No preimage the owner's creation carried is published under the
    /// vault's locator.
    NotPublished,
    /// The owner's lineage reaches `p_create` through a position whose route
    /// has not resolved: nothing a fetch can supply decides it yet.
    OwnerUnresolved(String),
    /// The genesis is refused: the owner's lineage is invalid or quarantined,
    /// or the genesis the owner created fails acceptance.
    Refused(String),
}

/// What an acquisition produced: the complete evidence a Core predicate
/// consumes, or what is still not in hand. Predicates are Valid or Invalid
/// only; these are the separate acquisition statuses (Amendment S3, owner
/// 2026-09-23).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Acquired<T, M> {
    /// Everything the predicate consumes is in hand and authenticates.
    Complete(T),
    /// The retry budget is spent and these items are still not in hand: the
    /// operation fails on the network. The caller evaluates nothing and
    /// records nothing.
    Exhausted(Vec<M>),
}

/// The objects one exercise's conformance is decided over: the trader's
/// signed `P` and `F`, `P(E)`, and the exact bytes the trader holds for the
/// closure references only it can supply — the registered claim envelope a
/// `SingleRootClaim` names, the final claim bytes at `K_root(p)` a
/// `ConditionalClaim` names. Core re-derives every reference from the
/// bytes; nothing here is trusted.
/// Why a position's exercise is not rebuilt yet from its public objects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RebuildMissing {
    /// `P(E)` is not established under its locator.
    Preimage,
    /// What conformance reads is not in hand.
    Evidence(Vec<ConformanceMissing>),
    /// The objects do not build an exercise.
    Build(super::exercise::ExerciseBuildError),
    /// The built exercise does not recognize: its objects are not one
    /// operation's.
    Unrecognized,
    /// A leg's step is not proven: its vault is not established at the
    /// leg's parent root, the route's evidence is not in hand, or the step
    /// does not prove.
    Proof(String),
}

/// What an exercise is rebuilt for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Rebuilt {
    /// The position's objects, to establish its facts: no proof record, and
    /// never what a key holds.
    Objects,
    /// The swap itself, to carry to the keys its `F` names: each leg's step
    /// proven from the proof accepted at the leg's parent root.
    ForItsKeys,
}

#[derive(Debug, Clone, Copy)]
pub struct ExerciseObjects<'a> {
    pub precommit: &'a TraderPrecommitBody,
    pub preimage: &'a SettlementPreimage,
    pub fulfillment: &'a TraderFulfillmentBody,
    pub fulfillment_signature: &'a [u8],
    pub own_objects: &'a BTreeMap<ValidationRef, Vec<u8>>,
}

/// What the verifier brings: its reads, the network's pinned set, the
/// network, and the position it resolved itself. Every
/// field is an established fact of THIS verifier; none is trusted because
/// somebody sent it.
pub struct Verifier<'a, R: SofiReads + ?Sized> {
    pub reads: &'a R,
    /// The network's pinned set, as the local catalog resolves it: cells
    /// are routed over it, and `RoutedCell::new` refuses members that do
    /// not re-derive `set_id`.
    pub members: &'a StorageSetMembers,
    pub set_id: D32,
    pub network_id: &'a [u8],
    /// What this verifier itself resolved at a conditional position: what a
    /// `P` naming that fulfillment as its parent was built on. Core reads
    /// what it selected. Another trader's conditional parent is resolved by
    /// frontier-relative verification of that trader's lineage
    /// ([`SofiReads::trader_root_at`]); one neither resolves is not
    /// established.
    pub parent: Option<ResolvedParent>,
    /// The vault geneses this request's verifiers accepted. Each is read
    /// from the network the first time one of them needs it and stood on
    /// after: a quote or a trade reads a vault's genesis once, not once for
    /// each token's discovery, each chain and each head. Only an acceptance
    /// is kept; anything not established is read again.
    accepted: AcceptedGeneses,
    /// The outcome programs this verifier runs (SoFi Amendment S22), by the
    /// hash each is pinned by. Registered by the verifier's own caller
    /// ([`Verifier::with_programs`]); a computed escrow vault whose program
    /// is not here has no established outcome.
    programs: ProgramRegistry,
    /// The finals this verifier's operation checked against fresh reads
    /// ([`Verifier::rely_on_final`]).
    /// What this verifier's walks replaced in this device's record of a
    /// vault ([`Verifier::replaced_records`]).
    replaced: std::sync::Mutex<Vec<ReplacedRecord>>,
    /// Each vault's state at a proof record's root, Core verified, by vault
    /// and root: the state a trade carried in hand was priced on, at its
    /// parent, when this device holds nothing of the vault. Held for the verification
    /// alone; never recorded as a generation this device holds.
    proven_states: std::sync::Mutex<BTreeMap<(D32, D32), VaultStateLeaf>>,
    /// The proof record each exercise this verifier read carries, Core
    /// checked, by vault and the root it proves: a trade's record is read
    /// from the trade, never found by search.
    carried: std::sync::Mutex<BTreeMap<(D32, D32), super::vault_proof::CheckedRecord>>,
    /// The commitment of the proof accepted with a vault's state at a root,
    /// by vault and root (`CheckedRecord::commitment`): the genesis root at the
    /// accepted genesis, which no proof made; a record's own at the root this
    /// verifier established with it. A swap is recognized at a key of that
    /// root only when its proof names this commitment
    /// (`AttemptCell::extending`).
    accepted_proofs: std::sync::Mutex<BTreeMap<(D32, D32), D32>>,
    /// Each vault's newest proof record, from its header leader's last entry,
    /// as this verifier read it once for the operation: `None` for a header
    /// that holds no operation yet. Read once and never again: every chain
    /// this verifier gives for the vault comes from this proof or from a
    /// record already in hand.
    heads: std::sync::Mutex<BTreeMap<D32, Option<super::vault_proof::ProvenVaultHead>>>,
}

/// Why the records of a swap's legs and their proof are not made
/// ([`Verifier::leg_records`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LegProofMissing {
    /// This verifier does not establish the vault at the leg's parent root:
    /// the record that proves it there is not in hand.
    ParentNotEstablished { vault_id: D32 },
    /// The route's evidence is not in hand after the acquisition rounds.
    Evidence(Vec<Missing>),
    /// The step does not prove: why.
    NotProven(String),
}

impl core::fmt::Display for LegProofMissing {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::ParentNotEstablished { vault_id } => write!(
                f,
                "vault {} is not established at the leg's parent root",
                short_id(vault_id)
            ),
            Self::Evidence(missing) => {
                write!(f, "the route's evidence is not in hand: {missing:?}")
            }
            Self::NotProven(why) => write!(f, "{why}"),
        }
    }
}

/// Vault geneses one operation accepted from the network, keyed by the vault
/// and the address of the exact genesis bytes the acceptance bound to the
/// owner's creation: what the verifiers of one operation share
/// ([`Verifier::new`]). A verdict is reused only for those bytes.
pub type AcceptedGeneses =
    std::sync::Arc<std::sync::Mutex<BTreeMap<(D32, D32), AcceptedVaultGenesis>>>;

/// The owner's transition at its creation position as acceptance validated
/// it, and the step statement `T` of the owner's carry it was accepted
/// through (the verified carry's anchors, `payer_carry::CarriedState::terms`,
/// which the transition holds: `ValidatedPeerTransition::carry_statement`):
/// what a conditional carry's witness W names for a leg on the vault.
#[derive(Debug, Clone)]
pub struct VaultOwner {
    pub transition: ValidatedPeerTransition,
    pub statement: D32,
}

impl VaultOwner {
    /// The owner's step as acceptance validated it, with the statement of
    /// the carry the same check accepted it through. A step accepted through
    /// no carry has none: refused as a missing carry (DSM Amendment A47),
    /// never taken without its `T`.
    pub fn of(transition: ValidatedPeerTransition) -> Result<Self, PeerLineageFailure> {
        let statement = *transition.carry_statement().ok_or(PeerLineageFailure::CarryRefused(
            crate::economic::payer_carry::CarryRefusal::Missing,
        ))?;
        Ok(Self {
            transition,
            statement,
        })
    }
}

/// What a device keeps of a vault genesis it accepted (SoFi Amendment S43):
/// the exact preimage bytes, the owner's creation operation the walk of the
/// owner's lineage validated, and the token policy bytes acceptance read.
/// Re-accepted from these by [`kept_genesis_accepted`]; the owner's lineage
/// is not walked again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeptGenesis {
    pub preimage: Vec<u8>,
    pub owner: KeptOwnerCreation,
    pub token_policies: BTreeMap<D32, Vec<u8>>,
}

/// The evidence a genesis verdict is bound to: the immutable address of the
/// exact preimage bytes, which acceptance requires to equal the bytes the
/// owner's creation carried.
fn genesis_evidence(bytes: &[u8]) -> D32 {
    crate::storage_object::immutable_addr(
        crate::common::domain_tags::TAG_DSM_SOFI_VAULT_GENESIS_OBJECT,
        bytes,
    )
}

/// The genesis already accepted for `vault_id`: a vault has one.
fn accepted_for<'m, T>(memo: &'m BTreeMap<(D32, D32), T>, vault_id: &D32) -> Option<&'m T> {
    memo.iter()
        .find(|((vault, ..), ..)| vault == vault_id)
        .map(|(.., accepted)| accepted)
}

impl<'a, R: SofiReads + ?Sized> Verifier<'a, R> {
    /// A verifier over `reads` and the pinned set, standing on the geneses
    /// `accepted` holds: ones this request's verifiers accepted from the
    /// network, or none.
    pub fn new(
        reads: &'a R,
        members: &'a StorageSetMembers,
        set_id: D32,
        network_id: &'a [u8],
        parent: Option<ResolvedParent>,
        accepted: AcceptedGeneses,
    ) -> Self {
        Self {
            reads,
            members,
            set_id,
            network_id,
            parent,
            accepted,
            programs: ProgramRegistry::new(),
            replaced: std::sync::Mutex::new(Vec::new()),
            proven_states: std::sync::Mutex::new(BTreeMap::new()),
            carried: std::sync::Mutex::new(BTreeMap::new()),
            accepted_proofs: std::sync::Mutex::new(BTreeMap::new()),
            heads: std::sync::Mutex::new(BTreeMap::new()),
        }
    }

    /// Every generation of this device's record of a vault that this
    /// verifier's walks found contradicting what Core established, and
    /// replaced, in the order they were met.
    pub fn replaced_records(&self) -> Result<Vec<ReplacedRecord>, VerifierFailure> {
        self.replaced
            .lock()
            .map(|replaced| replaced.clone())
            .map_err(|e| VerifierFailure::Read(format!("the replaced records: {e}")))
    }

    /// This verifier, running the outcome programs `programs` holds (SoFi
    /// Amendment S22). Registration is the verifier's own act: nothing a
    /// party sends adds a program.
    pub fn with_programs(mut self, programs: ProgramRegistry) -> Self {
        self.programs = programs;
        self
    }
}

/// Where a walk over one parent's attempt chain ended, with the exercise
/// that consumed the parent when one did — its consumed route's `V°` post
/// root is the next parent (Section 30, step 3) — and, when it stopped
/// unresolved at a key it could not classify, why. Carries what it
/// classified, so that a walk resumed at its cursor ([`Verifier::continue_walk`])
/// still stands on every earlier key.
#[derive(Debug)]
pub struct Walked {
    pub outcome: WalkOutcome,
    /// The walk as [`walk`] made it: what a leg's liveness is read from.
    pub walk: AttemptWalk,
    pub consumed: Option<RecognizedExercise>,
    pub not_established: Option<NotEstablished>,
    known: BTreeMap<u64, KeyKnown>,
    /// The reading of the key the walk stopped on unresolved when it read
    /// that key and classified nothing there: an open cell, or an exercise
    /// whose facts are not established.
    stopped_on: Option<AttemptCellRead>,
}

impl Walked {
    /// The reading this walk made of the key it stopped on unresolved, when
    /// it read one: the key's cell as the walk saw it, so a caller asking what
    /// holds that key has the answer of this very walk in hand and need not
    /// read it again. `None` past any other stop, and when the reads did not
    /// decide the key.
    pub fn unresolved_reading(&self) -> Option<&AttemptCellRead> {
        let WalkOutcome::Unresolved { attempt } = self.outcome else {
            return None;
        };
        match self.known.get(&attempt) {
            Some(key) => Some(&key.read),
            None => self
                .stopped_on
                .as_ref()
                .filter(|read| read.attempt() == attempt),
        }
    }
}

/// What this verifier knows about one exercise.
#[derive(Debug, Clone)]
enum Known {
    /// Refuted by its own bytes: nothing else was read.
    RefutedInHand(InHandRefutation),
    /// Dead on the facts that need no validation evidence (MR-SOFI-0241):
    /// none of its validation evidence was acquired.
    Ground(Box<GroundFacts>),
    /// The complete facts established over the reads.
    Facts(Box<EstablishedFacts>),
}

/// The walked key is dead on `ground`: its leg there is skipped on the facts
/// that need no validation evidence.
fn dead_at(ground: &GroundFacts, key: WalkedKey<'_>) -> bool {
    ground
        .leg_at(
            key.read.vault_id(),
            key.read.parent_root(),
            key.read.attempt(),
        )
        .is_some_and(|leg| {
            skip_without_evidence(&ground.route_ground(), &leg).0 == AttemptClass::Skipped
        })
}

/// One key the walk classified: the read that found the exercise holding
/// it, and what is known about that exercise.
#[derive(Debug, Clone)]
struct KeyKnown {
    read: AttemptCellRead,
    known: Known,
}

impl KeyKnown {
    /// Whether a walk skips this key on what is known of it: the key can
    /// never consume its parent ([`AttemptClass::Skipped`]). A walk of this
    /// one key moves past it exactly when it is skipped.
    fn skipped(&self) -> bool {
        matches!(
            walk(
                self.read.vault_id(),
                self.read.parent_root(),
                self.read.attempt(),
                1,
                |_| self.key_facts(),
            )
            .outcome(),
            WalkOutcome::Continue { .. } | WalkOutcome::CounterExhausted { .. }
        )
    }

    /// The facts of this key as Core binds them to it: the exercise the read
    /// holds, and the facts established for that exercise.
    fn key_facts(&self) -> Option<KeyFacts<'_>> {
        match &self.known {
            Known::Facts(facts) => KeyFacts::of(&self.read, facts),
            Known::Ground(ground) => KeyFacts::ground(&self.read, ground),
            Known::RefutedInHand(refutation) => KeyFacts::refuted(&self.read, refutation),
        }
    }
}

/// What [`Verifier::read_legs`] read about one exercise before any of its
/// validation evidence: its position's registration, and one cell and one
/// walk per leg of `P`, in P's leg order.
struct LegsRead {
    registration: RegistrationRead,
    cells: Vec<AttemptCellRead>,
    walks: Vec<Option<AttemptWalk>>,
    /// Per leg, the state leaf its core states at a parent root the chain
    /// does not name ([`Verifier::parent_state`]).
    parent_states: Vec<Option<VaultStateLeaf>>,
    /// For a Release, the cell its vault's kind binds it to: the verdict
    /// cell (SoFi Amendment S21) or the start and match cells (Amendment
    /// S22).
    verdict: Option<EscrowCellRead>,
    /// For a Release against an accepted computed escrow vault, the terms
    /// its accepted genesis commits, which `verdict` was read under.
    computed_terms: Option<super::wire::ComputedEscrowTerms>,
}

impl LegsRead {
    /// The reads of each leg of `precommit`, with its vault's chain.
    fn legs<'a>(
        &'a self,
        precommit: &TraderPrecommitBody,
        chains: &'a BTreeMap<D32, VaultChain>,
    ) -> Vec<LegReads<'a>> {
        precommit
            .legs()
            .iter()
            .zip(
                self.cells
                    .iter()
                    .zip(self.walks.iter())
                    .zip(self.parent_states.iter()),
            )
            .map(|(leg, ((cell, walk), parent_state))| LegReads {
                cell,
                chain: chains.get(&leg.vault_id),
                walk: walk.as_ref(),
                parent_state: parent_state.as_ref(),
            })
            .collect()
    }
}

/// The key an exercise was found at while walking a chain: its read, and the
/// walk over the keys before it, which reached it by skipping every one.
#[derive(Clone, Copy)]
struct WalkedKey<'a> {
    read: &'a AttemptCellRead,
    reached: &'a AttemptWalk,
}

fn short_id(id: &D32) -> String {
    crate::utils::text_id::encode_base32_crockford(id)
}

/// Each leg's parent, by `(vault id, parent root)`.
type LegParents = Vec<((D32, D32), super::vault_proof::LegParent)>;

/// The step of each leg of `precommit`, over `validated`, each from its
/// parent among `parents`.
fn steps_from(
    precommit: &TraderPrecommitBody,
    fulfillment: &TraderFulfillmentBody,
    preimage: &SettlementPreimage,
    validated: &Evidence,
    parents: &LegParents,
) -> Result<super::vault_proof::LegSteps, LegProofMissing> {
    super::vault_proof::leg_steps(
        precommit,
        fulfillment,
        preimage,
        validated,
        &|vault_id, root| {
            parents
                .iter()
                .find(|(at, _)| *at == (*vault_id, *root))
                .map(|(_, parent)| parent.clone())
        },
    )
    .map_err(|e| LegProofMissing::NotProven(e.to_string()))
}

impl<R: SofiReads + ?Sized> Verifier<'_, R> {
    // ── cells ───────────────────────────────────────────────────────────

    /// `K^(attempt)` of `vault_id` at `parent_root`, routed over the set.
    pub fn attempt_cell(
        &self,
        vault_id: &D32,
        parent_root: &D32,
        attempt: u64,
    ) -> Result<AttemptCell, VerifierFailure> {
        let accepted = self
            .accepted_proofs
            .lock()
            .map_err(|e| VerifierFailure::Read(format!("the accepted proofs: {e}")))?
            .get(&(*vault_id, *parent_root))
            .copied();
        self.attempt_cell_extending(vault_id, parent_root, attempt, accepted.as_ref())
    }

    /// `K^(attempt)` of `vault_id` at `parent_root` for a reader that holds
    /// `parent`, the commitment of the proof accepted at `parent_root`
    /// (`AttemptCell::extending`), or holds none.
    fn attempt_cell_extending(
        &self,
        vault_id: &D32,
        parent_root: &D32,
        attempt: u64,
        parent: Option<&D32>,
    ) -> Result<AttemptCell, VerifierFailure> {
        let cell = AttemptCell::new(vault_id, parent_root, attempt, self.members, &self.set_id)
            .map_err(|e| VerifierFailure::Refused(format!("attempt cell: {e:?}")))?;
        Ok(match parent {
            Some(parent) => cell.extending(parent),
            None => cell,
        })
    }

    /// Hold `commitment` as the proof accepted with `vault_id`'s state at
    /// `root`.
    fn accept_proof(
        &self,
        vault_id: &D32,
        root: &D32,
        commitment: &D32,
    ) -> Result<(), VerifierFailure> {
        self.accepted_proofs
            .lock()
            .map_err(|e| VerifierFailure::Read(format!("the accepted proofs: {e}")))?
            .insert((*vault_id, *root), *commitment);
        Ok(())
    }

    /// The two cells of trader `(genesis, device_id)`'s position `position`,
    /// routed by `s(q)` from `parent_root` over the set.
    pub fn position_cells(
        &self,
        genesis: &D32,
        device_id: &D32,
        position: u64,
        parent_root: &D32,
    ) -> Result<PositionCells, VerifierFailure> {
        PositionCells::new(
            genesis,
            device_id,
            position,
            parent_root,
            self.members,
            &self.set_id,
        )
        .map_err(|e| VerifierFailure::Refused(format!("position cells: {e:?}")))
    }

    /// The verdict cell at `verdict_cell`, routed over the set (SoFi
    /// Amendment S21).
    pub fn verdict_cell(&self, verdict_cell: &D32) -> Result<VerdictCell, VerifierFailure> {
        VerdictCell::new(verdict_cell, self.members, &self.set_id)
            .map_err(|e| VerifierFailure::Refused(format!("verdict cell: {e:?}")))
    }

    /// Rely on the value final at `cell` (SoFi Amendments S10 and S42).
    /// `built` is the completion proof Core built from `evidence`, the reads
    /// that showed the value final: authenticated reads of every seat, each
    /// link committed by its seat's ByteCommit as the mirrors hold it. A
    /// final value holds its cell for good (§9; `DSMRouteChain.final_stable`),
    /// so those reads establish it, and nothing is read again: the reads are
    /// kept, with the proof already kept for the value or, when none is,
    /// with `built`. A proof refuted before Amendment S42 stays refuted: the
    /// value is never relied on through it, the inner `Err`.
    fn rely_on_final(
        &self,
        cell: &RoutedCell,
        evidence: &CellEvidence,
        built: CompletionProof,
    ) -> Result<Result<(), CellMissing>, VerifierFailure> {
        let proof = match self.reads.kept_completion(cell, &built.value)? {
            KeptCompletion::Refuted => return Ok(Err(CellMissing::CompletionRefuted)),
            KeptCompletion::Kept(kept) => kept,
            KeptCompletion::None => built,
        };
        self.reads.keep_completion(cell, evidence, &proof)?;
        Ok(Ok(()))
    }

    // ── reads ───────────────────────────────────────────────────────────

    /// The verdict cell at `verdict_cell` as a Release reads it (SoFi
    /// Amendment S21): its route chains evaluated from every seat's reads into
    /// a read bound to the key. A verdict final at the cell is relied on only
    /// through its completion proof, checked against fresh reads (Amendment
    /// S10, [`Self::rely_on_final`]). Reads that do not decide the
    /// cell yet are the inner `Err`: a network status, never an open cell.
    pub fn read_verdict_cell(
        &self,
        verdict_cell: &D32,
    ) -> Result<Result<VerdictCellRead, CellMissing>, VerifierFailure> {
        let cell = self.verdict_cell(verdict_cell)?;
        let evidence = self.reads.cell(cell.routed(), &cell.keeps())?;
        let read = match verdict_resolution(&cell, &evidence) {
            Ok(read) => read,
            Err(missing) => return Ok(Err(missing)),
        };
        if let CellFact::Held {
            state: ChainState::Final,
            ..
        } = read.fact()
        {
            let (.., proof) = verdict_completion(&cell, &read, &evidence)
                .map_err(|missing| {
                    VerifierFailure::Read(format!("verdict completion: {missing:?}"))
                })?
                .ok_or_else(|| {
                    VerifierFailure::Read(
                        "verdict completion: a final verdict has no completion proof".to_string(),
                    )
                })?;
            if let Err(missing) = self.rely_on_final(cell.routed(), &evidence, proof)? {
                return Ok(Err(missing));
            }
        }
        Ok(Ok(read))
    }

    /// The application cell at `cell_key` (DSM Amendment A35): its route
    /// chains evaluated from every seat's reads into a read bound to the key.
    /// A write final at the cell is relied on only through its completion
    /// proof, checked against fresh reads (Amendment S10,
    /// [`Self::rely_on_final`]). Reads that do not decide the cell yet are
    /// the inner `Err`: a network status, never an open cell.
    pub fn read_app_cell(
        &self,
        cell_key: &D32,
    ) -> Result<Result<crate::app_cell::AppCellRead, CellMissing>, VerifierFailure> {
        let cell = crate::app_cell::AppCell::new(cell_key, self.members, &self.set_id)
            .map_err(|e| VerifierFailure::Refused(format!("application cell: {e:?}")))?;
        let evidence = self.reads.cell(cell.routed(), &cell.keeps())?;
        let read = match crate::app_cell::resolution(&cell, &evidence) {
            Ok(read) => read,
            Err(missing) => return Ok(Err(missing)),
        };
        if let CellFact::Held {
            state: ChainState::Final,
            ..
        } = read.fact()
        {
            let (.., proof) = crate::app_cell::completion(&cell, &read, &evidence)
                .map_err(|missing| {
                    VerifierFailure::Read(format!("application cell completion: {missing:?}"))
                })?
                .ok_or_else(|| {
                    VerifierFailure::Read(
                        "application cell completion: a final write has no completion proof"
                            .to_string(),
                    )
                })?;
            if let Err(missing) = self.rely_on_final(cell.routed(), &evidence, proof)? {
                return Ok(Err(missing));
            }
        }
        Ok(Ok(read))
    }

    /// The offline origin cell of `account_root` of `bundle` (DSM Amendment
    /// A39): its route chains evaluated from every seat's reads into a
    /// read bound to the key. A step final at the cell is relied on only
    /// through its completion proof, checked against fresh reads (Amendment
    /// S10, [`Self::rely_on_final`]). Reads that do not decide the cell yet are
    /// the inner `Err`: a network status, never an open cell.
    pub fn read_origin_cell(
        &self,
        bundle: &D32,
        account_root: &D32,
    ) -> Result<Result<crate::offline_origin::OriginRead, CellMissing>, VerifierFailure> {
        let cell = crate::offline_origin::OriginCell::new(
            bundle,
            account_root,
            self.members,
            &self.set_id,
        )
        .map_err(|e| VerifierFailure::Refused(format!("origin cell: {e:?}")))?;
        let evidence = self.reads.cell(cell.routed(), &cell.keeps())?;
        let read = match crate::offline_origin::resolution(&cell, &evidence) {
            Ok(read) => read,
            Err(missing) => return Ok(Err(missing)),
        };
        if let CellFact::Held {
            state: ChainState::Final,
            ..
        } = read.fact()
        {
            let (.., proof) = crate::offline_origin::completion(&cell, &read, &evidence)
                .map_err(|missing| {
                    VerifierFailure::Read(format!("origin cell completion: {missing:?}"))
                })?
                .ok_or_else(|| {
                    VerifierFailure::Read(
                        "origin cell completion: a final step has no completion proof".to_string(),
                    )
                })?;
            if let Err(missing) = self.rely_on_final(cell.routed(), &evidence, proof)? {
                return Ok(Err(missing));
            }
        }
        Ok(Ok(read))
    }

    /// The start and match cells of a computed escrow vault as a Release
    /// reads them (SoFi Amendment S22): the start cell first, and the match
    /// cell only once a Start holds it. A Start, a Withdraw or an occupant
    /// final at its cell is relied on only through its completion proof,
    /// checked against fresh reads (Amendment S10, [`Self::rely_on_final`]).
    /// Reads that do not decide a cell yet, and a program this verifier has
    /// not registered, are the inner `Err`: nothing is established.
    pub fn read_computed_cells(
        &self,
        terms: &super::wire::ComputedEscrowTerms,
    ) -> Result<Result<ComputedCellRead, NotEstablished>, VerifierFailure> {
        let cells = ComputedCells::new(terms, self.members, &self.set_id)
            .map_err(|e| VerifierFailure::Refused(format!("computed cells: {e:?}")))?;
        let start_evidence = self
            .reads
            .cell(cells.start_routed(), &cells.keeps_start())?;
        let start = match start_resolution(&cells, &start_evidence) {
            Ok(read) => read,
            Err(missing) => {
                return Ok(Err(NotEstablished::StartCell {
                    start_cell: *cells.start_key(),
                    missing,
                }))
            }
        };
        if let CellFact::Held {
            state: ChainState::Final,
            ..
        } = start.fact()
        {
            let proof = start_completion(&cells, &start, &start_evidence)
                .map_err(|missing| VerifierFailure::Read(format!("start completion: {missing:?}")))?
                .ok_or_else(|| {
                    VerifierFailure::Read(
                        "start completion: a final Start or Withdraw has no completion proof"
                            .to_string(),
                    )
                })?;
            if let Err(missing) =
                self.rely_on_final(cells.start_routed(), &start_evidence, proof)?
            {
                return Ok(Err(NotEstablished::StartCell {
                    start_cell: *cells.start_key(),
                    missing,
                }));
            }
        }
        // The match cell counts for nothing until a Start holds the start
        // cell, and is not read before.
        let started = matches!(
            (start.held(), start.fact()),
            (Some(super::wire::StartKind::Start), CellFact::Held { .. })
        );
        let matched = if started {
            let evidence = self
                .reads
                .cell(cells.match_routed(), &cells.keeps_match(&self.programs))?;
            let read = match match_resolution(&cells, &evidence, &self.programs) {
                Ok(read) => read,
                Err(MatchUnread::ProgramNotRegistered { program }) => {
                    return Ok(Err(NotEstablished::OutcomeProgramNotRegistered { program }))
                }
                Err(MatchUnread::Missing(missing)) => {
                    return Ok(Err(NotEstablished::VerdictCell {
                        verdict_cell: *cells.match_key(),
                        missing,
                    }))
                }
            };
            if let CellFact::Held {
                state: ChainState::Final,
                ..
            } = read.fact()
            {
                let proof = match_completion(&cells, &read, &evidence)
                    .map_err(|missing| {
                        VerifierFailure::Read(format!("match completion: {missing:?}"))
                    })?
                    .ok_or_else(|| {
                        VerifierFailure::Read(
                            "match completion: a final occupant has no completion proof"
                                .to_string(),
                        )
                    })?;
                if let Err(missing) = self.rely_on_final(cells.match_routed(), &evidence, proof)? {
                    return Ok(Err(NotEstablished::VerdictCell {
                        verdict_cell: *cells.match_key(),
                        missing,
                    }));
                }
            }
            Some(read)
        } else {
            None
        };
        ComputedCellRead::of(start, matched)
            .map(Ok)
            .map_err(|e| VerifierFailure::Refused(format!("computed cells: {e:?}")))
    }

    /// What a Release against `vault_id` stands on (SoFi Amendments S21,
    /// S22): the computed cells when the vault's accepted genesis commits
    /// computed terms, and otherwise the verdict cell the release names. A
    /// release against a vault that is not an accepted computed escrow vault
    /// reads the cell it names, as before: whatever it names, RouteValidation
    /// decides whether it is that vault's. A release naming a cell other than
    /// its computed vault's `K_match` reads nothing: nothing holds there for
    /// that vault, and RouteValidation refutes it, so its key is skipped
    /// rather than held unread.
    fn read_release_cells(
        &self,
        vault_id: &D32,
        verdict_cell: &D32,
    ) -> Result<Result<EscrowCellRead, NotEstablished>, VerifierFailure> {
        Ok(self
            .release_cells(vault_id, verdict_cell)?
            .map(|(read, _)| read))
    }

    /// [`Self::read_release_cells`], with the computed terms the read stood
    /// on handed back beside it: the same reads, in the same order.
    fn release_cells(
        &self,
        vault_id: &D32,
        verdict_cell: &D32,
    ) -> Result<Result<ReleaseCells, NotEstablished>, VerifierFailure> {
        let computed = match self.vault_genesis(vault_id) {
            Ok(VaultGenesis::Accepted(accepted)) => accepted.computed().cloned(),
            Ok(
                VaultGenesis::NotPublished
                | VaultGenesis::OwnerUnresolved(_)
                | VaultGenesis::Refused(_),
            )
            | Err(VerifierFailure::Refused(_)) => None,
            Err(failure @ VerifierFailure::Read(_)) => return Err(failure),
        };
        Ok(match computed {
            Some(terms) => match UnboundCell::of(&terms, verdict_cell) {
                Some(unbound) => Ok((EscrowCellRead::Unbound(unbound), Some(terms))),
                None => self
                    .read_computed_cells(&terms)?
                    .map(|read| (EscrowCellRead::Computed(read), Some(terms))),
            },
            None => match self.read_verdict_cell(verdict_cell)? {
                Ok(read) => Ok((EscrowCellRead::Signed(read), None)),
                Err(missing) => Err(NotEstablished::VerdictCell {
                    verdict_cell: *verdict_cell,
                    missing,
                }),
            },
        })
    }

    /// `SuccessorResolution(K^(attempt))` of `vault_id` at `parent_root`, as
    /// the ladder reads it (Section 23.1): the cell's route chains evaluated
    /// from every seat's reads into a read bound to the key. An exercise
    /// final at the cell is relied on only through its completion proof,
    /// checked against fresh reads (storage spec §9 rule 11, SoFi Amendment
    /// S10, [`Self::rely_on_final`]). Reads that do not decide the cell yet — its leader unread, or its
    /// leader link not yet committed — are the inner `Err`: a network status
    /// for the caller to retry, never an open cell.
    pub fn read_attempt_cell(
        &self,
        vault_id: &D32,
        parent_root: &D32,
        attempt: u64,
    ) -> Result<Result<AttemptCellRead, CellMissing>, VerifierFailure> {
        let cell = self.attempt_cell(vault_id, parent_root, attempt)?;
        self.read_cell_at(&cell)
    }

    fn read_cell_at(
        &self,
        cell: &AttemptCell,
    ) -> Result<Result<AttemptCellRead, CellMissing>, VerifierFailure> {
        let cell = cell.clone();
        let evidence = self.reads.cell(cell.routed(), &cell.keeps())?;
        let read = match attempt_resolution(&cell, &evidence) {
            Ok(read) => read,
            Err(missing) => return Ok(Err(missing)),
        };
        if let CellFact::Held {
            state: ChainState::Final,
            ..
        } = read.fact()
        {
            let (.., proof) = attempt_completion(&cell, &evidence)
                .map_err(|missing| {
                    VerifierFailure::Read(format!("attempt completion: {missing:?}"))
                })?
                .ok_or_else(|| {
                    VerifierFailure::Read(
                        "attempt completion: a final exercise has no completion proof".to_string(),
                    )
                })?;
            if let Err(missing) = self.rely_on_final(cell.routed(), &evidence, proof)? {
                return Ok(Err(missing));
            }
        }
        if let Some(exercise) = read.exercise() {
            self.note_records(exercise)?;
        }
        Ok(Ok(read))
    }

    /// Hold what the records `exercise` carries state, each one Core checked
    /// when it recognized the exercise: the vault's state at the record's
    /// parent root and at its root, both rebuilt to those roots from the
    /// record's leaves; the record by its root; and where the trade that
    /// made its parent root was written.
    fn note_records(&self, exercise: &RecognizedExercise) -> Result<(), VerifierFailure> {
        let poisoned =
            |e: &dyn core::fmt::Display| VerifierFailure::Read(format!("the carried records: {e}"));
        for record in exercise.records() {
            let header = record.header();
            {
                let mut states = self.proven_states.lock().map_err(|e| poisoned(&e))?;
                states.insert(
                    (header.vault_id, header.parent_root),
                    record.parent_state().clone(),
                );
                states.insert((header.vault_id, header.root), record.tree().state.clone());
            }
            self.carried
                .lock()
                .map_err(|e| poisoned(&e))?
                .insert((header.vault_id, header.root), record.clone());
        }
        Ok(())
    }

    /// The record that proves `vault_id` at `root`: one an exercise this
    /// verifier already read carries, its proof checked once when the
    /// exercise was recognized. Nothing is read for it: the recursive proof
    /// stands for the vault's whole history, and no earlier trade's record is
    /// ever fetched. `None` where no record in hand has `root`.
    fn record_at_root(
        &self,
        vault_id: &D32,
        genesis: &AcceptedVaultGenesis,
        root: &D32,
    ) -> Result<Option<super::vault_proof::ProvenVaultHead>, VerifierFailure> {
        let record = self
            .carried
            .lock()
            .map_err(|e| VerifierFailure::Read(format!("the carried records: {e}")))?
            .get(&(*vault_id, *root))
            .cloned();
        record
            .map(|record| self.proven(vault_id, genesis, record))
            .transpose()
    }

    /// A record in hand built on `root`: its proof establishes `root` as the
    /// vault's proven state below it. `None` where no record in hand was
    /// built on `root`.
    fn record_on_parent(
        &self,
        vault_id: &D32,
        genesis: &AcceptedVaultGenesis,
        root: &D32,
    ) -> Result<Option<super::vault_proof::ProvenVaultHead>, VerifierFailure> {
        let record = self
            .carried
            .lock()
            .map_err(|e| VerifierFailure::Read(format!("the carried records: {e}")))?
            .iter()
            .find(|((vault, _), record)| vault == vault_id && record.header().parent_root == *root)
            .map(|(_, record)| record)
            .cloned();
        record
            .map(|record| self.proven(vault_id, genesis, record))
            .transpose()
    }

    /// `record` as `vault_id`'s proven head from the accepted `genesis`. A
    /// record whose chain starts elsewhere is refused: it is no record of
    /// this vault's chain.
    fn proven(
        &self,
        vault_id: &D32,
        genesis: &AcceptedVaultGenesis,
        record: super::vault_proof::CheckedRecord,
    ) -> Result<super::vault_proof::ProvenVaultHead, VerifierFailure> {
        record
            .proven_from(vault_id, genesis.genesis_root())
            .map_err(|why| {
                VerifierFailure::Refused(format!(
                    "vault {}: a record's chain: {why:?}",
                    short_id(vault_id)
                ))
            })
    }

    /// `vault_id`'s newest proof record: the header leader's last entry
    /// (SoFi Amendment S40), read once by this verifier and kept for the
    /// operation. The DLV keeps an entry there only when its proof extends
    /// the entry before it, so this one proof is the vault's newest state
    /// and its whole history; nothing behind it is read. `None` while the
    /// header holds no operation.
    fn newest_head(
        &self,
        vault_id: &D32,
        genesis: &AcceptedVaultGenesis,
    ) -> Result<Option<super::vault_proof::ProvenVaultHead>, VerifierFailure> {
        let poisoned =
            |e: &dyn core::fmt::Display| VerifierFailure::Read(format!("the newest heads: {e}"));
        if let Some(head) = self.heads.lock().map_err(|e| poisoned(&e))?.get(vault_id) {
            return Ok(head.clone());
        }
        let cell = HeaderCell::new(vault_id, genesis.genesis_root(), self.members, &self.set_id)
            .map_err(|e| VerifierFailure::Refused(format!("header cell: {e:?}")))?;
        let read = self.reads.header_cell(&cell, HEADER_NEWEST)?;
        let mut head = None;
        for exercise in read.operations.iter().rev() {
            self.note_records(exercise)?;
            if head.is_none() {
                if let Some(record) = exercise.record_of(vault_id) {
                    head = Some(self.proven(vault_id, genesis, record.clone())?);
                }
            }
        }
        self.heads
            .lock()
            .map_err(|e| poisoned(&e))?
            .insert(*vault_id, head.clone());
        Ok(head)
    }

    /// `FulfillmentRegistered` at position `position` of trader `(genesis,
    /// device_id)`, derived from the route-chain reads of the two cells
    /// (Part II §13, rebuild step R10). `parent_root` is `R_p`, the root the
    /// verifier validated itself, from which `s(q)` and the route follow.
    /// It reads as registered only once the completion proofs of both cells
    /// hold over fresh reads (SoFi Amendment S10, [`Self::rely_on_final`]).
    ///
    /// Both cells are decided from their bytes alone (SoFi Amendment S20):
    /// no precommit is read, so nothing a fulfillment names can make this
    /// read wait, and the answer is the same at every time. The inner `Err` is
    /// what the reads do not yet show.
    pub fn read_registration(
        &self,
        genesis: &D32,
        device_id: &D32,
        position: u64,
        parent_root: &D32,
    ) -> Result<Result<RegistrationRead, CellMissing>, VerifierFailure> {
        let cells = self.position_cells(genesis, device_id, position, parent_root)?;
        let ful_evidence = self
            .reads
            .cell(cells.fulfillment(), &cells.keeps_fulfillment())?;
        let root_evidence = self
            .reads
            .cell(cells.root().routed(), &cells.root().keeps())?;
        let registration = match fulfillment_registered(&cells, &ful_evidence, &root_evidence) {
            Ok(registration) => registration,
            Err(missing) => return Ok(Err(missing)),
        };
        if let Registration::Registered(..) = registration.registration() {
            let (.., ful_proof) = fulfillment_completion(&cells, &ful_evidence)
                .map_err(|missing| {
                    VerifierFailure::Read(format!("fulfillment completion: {missing:?}"))
                })?
                .ok_or_else(|| {
                    VerifierFailure::Read(
                        "fulfillment completion: a final value has no proof".to_string(),
                    )
                })?;
            if let Err(missing) =
                self.rely_on_final(cells.fulfillment(), &ful_evidence, ful_proof)?
            {
                return Ok(Err(missing));
            }
            let (.., root_proof) = root_completion(cells.root(), &root_evidence)
                .map_err(|missing| {
                    VerifierFailure::Read(format!("root claim completion: {missing:?}"))
                })?
                .ok_or_else(|| {
                    VerifierFailure::Read(
                        "root claim completion: a final value has no proof".to_string(),
                    )
                })?;
            if let Err(missing) =
                self.rely_on_final(cells.root().routed(), &root_evidence, root_proof)?
            {
                return Ok(Err(missing));
            }
        }
        Ok(Ok(registration))
    }

    /// The cell an attempt above zero skips past, read from the committed
    /// set: for every leg the fulfillment names at attempt `a > 0`, the
    /// storage fact at `K^(a-1)` of that leg's vault at its parent root.
    ///
    /// ONE PATH, SHARED (owner ruling). The producer's install (R9)
    /// and the verifier's resolution (R12) read the same cell the same way,
    /// because they answer the same question: conformance item 5 requires
    /// the key before this one to have a permanent storage resolution
    /// (§20.2), and that key alone, however many keys come before it. A key
    /// whose reads do not decide it yet is absent from the map, and
    /// conformance names it missing. An attempt of zero has no earlier key
    /// and contributes no entry.
    pub fn acquire_prior_attempts(
        &self,
        precommit: &TraderPrecommitBody,
        fulfillment: &TraderFulfillmentBody,
    ) -> Result<BTreeMap<(D32, u64), CellFact>, VerifierFailure> {
        let mut cells = BTreeMap::new();
        for entry in fulfillment.attempts() {
            // F naming a leg P does not is conformance item 4's refusal;
            // there is no parent root to read a cell at.
            let Some(leg) = precommit
                .legs()
                .iter()
                .find(|l| l.vault_id == entry.vault_id)
            else {
                continue;
            };
            let Some(earlier) = entry.attempt.checked_sub(1) else {
                continue;
            };
            match self.read_attempt_cell(&leg.vault_id, &leg.parent_root, earlier)? {
                Ok(read) => {
                    cells.insert((entry.vault_id, earlier), read.fact());
                }
                Err(undecided) => {
                    log::info!("[sofi verifier] K^({earlier}) is not decided yet: {undecided:?}")
                }
            }
        }
        Ok(cells)
    }

    /// The exact bytes final at `K_root(position)` of trader
    /// `(genesis, device_id)`, routed by the root its lineage holds at the
    /// position before: what anyone reads where the trader carries its own
    /// claim (SoFi Amendment S25). `None` while that root or the cell is not
    /// established; the caller's predicate checks what the bytes are.
    fn final_root_claim(
        &self,
        genesis: &D32,
        device_id: &D32,
        position: u64,
    ) -> Result<Option<Vec<u8>>, VerifierFailure> {
        let Some(before) = position.checked_sub(1) else {
            return Ok(None);
        };
        let routing = match self.reads.trader_root_at(genesis, device_id, before) {
            Ok((root, ..)) => root.economic_root(),
            Err(failure) => {
                log::info!(
                    "[sofi verifier] the root before position {position} is not established: \
                     {failure:?}"
                );
                return Ok(None);
            }
        };
        let cells = self.position_cells(genesis, device_id, position, &routing)?;
        let evidence = self
            .reads
            .cell(cells.root().routed(), &cells.root().keeps())?;
        Ok(
            match crate::economic::register::read_root_cell(cells.root(), &evidence) {
                Ok(crate::route_chain::CellReading::Held {
                    value,
                    state: ChainState::Final,
                    ..
                }) => Some(value),
                Ok(..) | Err(..) => None,
            },
        )
    }

    /// One round of reading what `FulfillmentConformance(F)` reads: `P` and
    /// `P(E)` from the objects, every leg's setup under its `ρ` (R8), the
    /// closure objects by the rule of each reference kind, and item 5's
    /// earlier attempt cells.
    fn gather_conformance(
        &self,
        objects: &ExerciseObjects<'_>,
    ) -> Result<ConformanceEvidence, VerifierFailure> {
        let mut setups = BTreeMap::new();
        for leg in objects.precommit.legs() {
            if let Resolved::Kept(bytes) = self.reads.setup_bytes(&leg.setup_ref)? {
                setups.insert(leg.setup_ref, bytes);
            }
        }
        let mut closure = BTreeMap::new();
        for reference in objects.preimage.settlement().closure().refs() {
            let bytes = match reference {
                ValidationRef::ContentAddr { addr, .. } => match objects.own_objects.get(reference)
                {
                    Some(bytes) => Some(bytes.clone()),
                    None => self.reads.stored_bytes(addr)?,
                },
                ValidationRef::Setup { setup_ref } => match self.reads.setup_bytes(setup_ref)? {
                    Resolved::Kept(bytes) => Some(bytes),
                    Resolved::None | Resolved::Unavailable => None,
                },
                // The parent claim: carried by its trader, or the bytes final
                // at the trader's K_root of that position, which anyone reads
                // (SoFi Amendment S25). Conformance checks them either way.
                ValidationRef::SingleRootClaim { .. } => match objects.own_objects.get(reference) {
                    Some(bytes) => Some(bytes.clone()),
                    None => self.final_root_claim(
                        objects.precommit.genesis(),
                        objects.precommit.device_id(),
                        objects.precommit.position(),
                    )?,
                },
                ValidationRef::ConditionalClaim {
                    genesis,
                    device_id,
                    position,
                    ..
                } => match objects.own_objects.get(reference) {
                    Some(bytes) => Some(bytes.clone()),
                    None => self.final_root_claim(genesis, device_id, *position)?,
                },
            };
            if let Some(bytes) = bytes {
                closure.insert(*reference, bytes);
            }
        }
        // Item 1 for a conditional parent: the F whose id P names, by that
        // id. Its id is the hash of its body, so the kept bytes are that F.
        let parent_fulfillment = match objects.precommit.parent_claim_ref() {
            ParentClaimRef::Conditional { fulfillment_id } => {
                match self.reads.fulfillment(fulfillment_id)? {
                    Resolved::Kept(signed) => Some(signed.body),
                    Resolved::None | Resolved::Unavailable => None,
                }
            }
            ParentClaimRef::SingleRoot { .. } => None,
        };
        Ok(ConformanceEvidence {
            precommit: objects.precommit.clone(),
            preimage: objects.preimage.clone(),
            closure,
            setups,
            prior_attempts: self.acquire_prior_attempts(objects.precommit, objects.fulfillment)?,
            parent_fulfillment,
        })
    }

    /// A position's exercise, rebuilt from its public objects (SoFi
    /// Amendment S25): `P` and `F` as the registration and the store hold
    /// them, `P(E)` under its locator, and the closure every verifier
    /// acquires — nothing carried by the trader. What
    /// the ladder then decides over it is what it decides over the exercise in
    /// hand, so a position whose key another exercise holds resolves for
    /// anyone, Void or Invalid alike. Anything not yet in hand is `Err`: the
    /// position waits, and nothing is decided.
    pub fn rebuild_exercise(
        &self,
        precommit: &TraderPrecommitBody,
        fulfillment: &Signed<TraderFulfillmentBody>,
    ) -> Result<Result<RecognizedExercise, RebuildMissing>, VerifierFailure> {
        self.rebuild(precommit, fulfillment, Rebuilt::Objects)
    }

    /// [`Self::rebuild_exercise`] as the swap a relay carries to the keys its
    /// `F` names (SoFi Amendment S39): each leg's step is proven here, from
    /// the proof accepted with the vault at the leg's parent root, since a
    /// key recognizes a swap only with its proof. Any party that holds the
    /// vault there proves the same step. A close or a release proves none.
    pub fn rebuild_exercise_for_its_keys(
        &self,
        precommit: &TraderPrecommitBody,
        fulfillment: &Signed<TraderFulfillmentBody>,
    ) -> Result<Result<RecognizedExercise, RebuildMissing>, VerifierFailure> {
        self.rebuild(precommit, fulfillment, Rebuilt::ForItsKeys)
    }

    /// The record of each leg of the swap `objects` are, in `P`'s leg
    /// order, and the one proof of them all: each leg's step extended from
    /// the proof accepted with the vault's state at the leg's parent root,
    /// as this verifier established it from the accepted genesis. The inner
    /// `Err` says why they are not made.
    pub fn leg_records(
        &self,
        objects: &ExerciseObjects<'_>,
    ) -> Result<Result<super::vault_proof::LegRecords, LegProofMissing>, VerifierFailure> {
        Ok(match self.leg_steps(objects)? {
            Ok(steps) => steps
                .prove()
                .map_err(|e| LegProofMissing::NotProven(e.to_string())),
            Err(why) => Err(why),
        })
    }

    /// The step of each leg of the swap `objects` are, each with the vault
    /// at its parent root as this verifier established it from the accepted
    /// genesis: everything [`Self::leg_records`] reads, with nothing proven
    /// yet. What it returns borrows nothing and reads nothing more, so it
    /// may be proven while the operation's other stages run.
    pub fn leg_steps(
        &self,
        objects: &ExerciseObjects<'_>,
    ) -> Result<Result<super::vault_proof::LegSteps, LegProofMissing>, VerifierFailure> {
        let parents = match self.leg_parents(objects.precommit)? {
            Ok(parents) => parents,
            Err(why) => return Ok(Err(why)),
        };
        let validated = match self.acquire_evidence(
            objects.precommit,
            objects.preimage,
            objects.own_objects,
        )? {
            Acquired::Complete(validated) => validated,
            Acquired::Exhausted(missing) => return Ok(Err(LegProofMissing::Evidence(missing))),
        };
        Ok(steps_from(
            objects.precommit,
            objects.fulfillment,
            objects.preimage,
            &validated,
            &parents,
        ))
    }

    /// [`Self::leg_steps`] over `validated`, the evidence the route `P` and
    /// `P(E)` name was validated on, in the caller's hand: nothing of it is
    /// acquired again. A producer has it from the moment its draft is
    /// checked, before `F` is signed or anything is published, and `F`'s
    /// body from the moment it is built, so its proof is made while it
    /// signs, publishes and decides `F`'s conformance. The steps are the
    /// ones [`Self::leg_steps`] returns for the same objects.
    pub fn leg_steps_over(
        &self,
        precommit: &TraderPrecommitBody,
        preimage: &SettlementPreimage,
        fulfillment: &TraderFulfillmentBody,
        validated: &Evidence,
    ) -> Result<Result<super::vault_proof::LegSteps, LegProofMissing>, VerifierFailure> {
        Ok(match self.leg_parents(precommit)? {
            Ok(parents) => steps_from(precommit, fulfillment, preimage, validated, &parents),
            Err(why) => Err(why),
        })
    }

    /// The vault each leg of `precommit` is proven from, by vault and parent
    /// root ([`Self::leg_parent`]).
    fn leg_parents(
        &self,
        precommit: &TraderPrecommitBody,
    ) -> Result<Result<LegParents, LegProofMissing>, VerifierFailure> {
        let mut parents = Vec::with_capacity(precommit.legs().len());
        for leg in precommit.legs() {
            match self.leg_parent(&leg.vault_id, &leg.parent_root)? {
                Some(parent) => parents.push(((leg.vault_id, leg.parent_root), parent)),
                None => {
                    return Ok(Err(LegProofMissing::ParentNotEstablished {
                        vault_id: leg.vault_id,
                    }))
                }
            }
        }
        Ok(Ok(parents))
    }

    fn rebuild(
        &self,
        precommit: &TraderPrecommitBody,
        fulfillment: &Signed<TraderFulfillmentBody>,
        rebuilt: Rebuilt,
    ) -> Result<Result<RecognizedExercise, RebuildMissing>, VerifierFailure> {
        let preimage = match self.reads.preimage(precommit.external_commitment())? {
            Resolved::Kept(preimage) => preimage,
            Resolved::None | Resolved::Unavailable => return Ok(Err(RebuildMissing::Preimage)),
        };
        let carried = BTreeMap::new();
        let objects = ExerciseObjects {
            precommit,
            preimage: &preimage,
            fulfillment: &fulfillment.body,
            fulfillment_signature: &fulfillment.signature,
            own_objects: &carried,
        };
        let evidence = match self.acquire_conformance_evidence(&objects)? {
            Acquired::Complete(evidence) => evidence,
            Acquired::Exhausted(missing) => return Ok(Err(RebuildMissing::Evidence(missing))),
        };
        // Rebuilt as the position's objects, it is no vault's trade: it
        // carries no record and no proof, is read from no key and consumes
        // nothing (SoFi Amendment S36). Rebuilt for its keys, it carries
        // each leg's record and their one proof, made here: what holds a key
        // is recognized from the key's own bytes, records and all.
        let records = match rebuilt {
            Rebuilt::ForItsKeys => match self.leg_records(&objects)? {
                Ok(records) => records,
                Err(why) => return Ok(Err(RebuildMissing::Proof(why.to_string()))),
            },
            Rebuilt::Objects => super::vault_proof::LegRecords::default(),
        };
        let exercise = match super::exercise::exercise_from_objects(&objects, &evidence, records) {
            Ok(exercise) => exercise,
            Err(why) => return Ok(Err(RebuildMissing::Build(why))),
        };
        let bytes = exercise.encode();
        Ok(match rebuilt {
            Rebuilt::Objects => super::exercise::recognize_rebuilt(&bytes),
            Rebuilt::ForItsKeys => super::exercise::recognize_exercise(&bytes),
        }
        .ok_or(RebuildMissing::Unrecognized))
    }

    /// Acquire what `FulfillmentConformance(F)` reads, and ask the predicate
    /// whether it is complete: `Complete` once conformance reaches a verdict
    /// over it, `Exhausted` naming what is still missing after the retry
    /// budget (Amendment S3).
    pub fn acquire_conformance_evidence(
        &self,
        objects: &ExerciseObjects<'_>,
    ) -> Result<Acquired<ConformanceEvidence, ConformanceMissing>, VerifierFailure> {
        let mut missing = Vec::new();
        for round in 1..=ACQUIRE_ROUNDS {
            let evidence = self.gather_conformance(objects)?;
            match fulfillment_conformance(
                objects.fulfillment,
                objects.fulfillment_signature,
                &evidence,
            ) {
                Ok(FulfillmentConformance::Valid | FulfillmentConformance::Invalid(..)) => {
                    return Ok(Acquired::Complete(evidence))
                }
                Err(what) => {
                    log::info!(
                        "[sofi verifier] conformance round {round}/{ACQUIRE_ROUNDS}: not in hand: {what:?}"
                    );
                    missing = vec![what];
                }
            }
        }
        Ok(Acquired::Exhausted(missing))
    }

    /// Acquire everything `P` and `P(E)` need, from storage and the objects
    /// the operation carries, and ask the predicate whether it is complete.
    /// `Complete` once `route_validation` reaches a verdict over it;
    /// `Exhausted` naming what is still missing after [`ACQUIRE_ROUNDS`]
    /// rounds. Any verifier judges any trader's route the same way: the
    /// trader's balances before the trade come from the `TraderPreBalance`
    /// objects `𝒞_E^pre` names (SoFi Amendment S12), and `carried` are the
    /// closure objects the exercise, or the producer's own draft, holds.
    pub fn acquire_evidence(
        &self,
        precommit: &TraderPrecommitBody,
        preimage: &SettlementPreimage,
        carried: &BTreeMap<ValidationRef, Vec<u8>>,
    ) -> Result<Acquired<Evidence, Missing>, VerifierFailure> {
        self.acquire_rounds(
            precommit,
            preimage,
            carried,
            &|setups| self.setup_lineages_of(precommit, setups),
            route_validation,
        )
    }

    /// Read what `P` and `P(E)` name, round by round, until `verdict` reaches
    /// one over it.
    fn acquire_rounds(
        &self,
        precommit: &TraderPrecommitBody,
        preimage: &SettlementPreimage,
        carried: &BTreeMap<ValidationRef, Vec<u8>>,
        lineages: &ReadLineages<'_>,
        verdict: fn(
            &TraderPrecommitBody,
            &SettlementPreimage,
            &Evidence,
        ) -> Result<Validation, Missing>,
    ) -> Result<Acquired<Evidence, Missing>, VerifierFailure> {
        let needs = EvidenceNeeds::of(precommit, preimage);
        let mut missing = Vec::new();
        // Token policies the predicate named as missing in an earlier round:
        // an escrow vault's token is named by its terms, which the round
        // before fetched (SoFi Amendment S21).
        let mut named_tokens: BTreeSet<D32> = BTreeSet::new();
        for round in 1..=ACQUIRE_ROUNDS {
            let evidence = self.gather(preimage, &needs, carried, &named_tokens, lineages)?;
            match verdict(precommit, preimage, &evidence) {
                Ok(Validation::Valid | Validation::Invalid) => {
                    return Ok(Acquired::Complete(evidence))
                }
                Err(what) => {
                    log::info!(
                        "[sofi verifier] evidence round {round}/{ACQUIRE_ROUNDS}: not in hand: {what:?}"
                    );
                    if let Missing::TokenPolicy { commit } = &what {
                        named_tokens.insert(*commit);
                    }
                    missing = vec![what];
                }
            }
        }
        Ok(Acquired::Exhausted(missing))
    }

    /// The claims the trader's lineage accepted at each of `setups`' positions.
    fn setup_lineages_of(
        &self,
        precommit: &TraderPrecommitBody,
        setups: &BTreeMap<D32, Vec<u8>>,
    ) -> BTreeMap<u64, SetupLineage> {
        let mut lineages = BTreeMap::new();
        for bytes in setups.values() {
            if let Some((.., signed)) = recognize_setup(bytes) {
                let position = signed.body.position();
                let validated = self.reads.accepted_claim_at(
                    precommit.genesis(),
                    precommit.device_id(),
                    position,
                );
                lineages.insert(
                    position,
                    setup_lineage(
                        *precommit.genesis(),
                        *precommit.device_id(),
                        position,
                        validated,
                    ),
                );
            }
        }
        lineages
    }

    /// One round of reading every item `needs` names: the trader's
    /// `TraderPreBalance` objects from what the operation carries or the
    /// immutable store, vault leaf pre values from the vault's accepted
    /// genesis at `R_0` or the generation this device established at the
    /// root the core names, policy objects from the immutable store under the
    /// addresses the vault state commits, token policies rooted by this
    /// device, setups at each `ρ`, and what `lineages` reads at their
    /// positions.
    fn gather(
        &self,
        preimage: &SettlementPreimage,
        needs: &EvidenceNeeds,
        carried: &BTreeMap<ValidationRef, Vec<u8>>,
        named_tokens: &BTreeSet<D32>,
        lineages: &ReadLineages<'_>,
    ) -> Result<Evidence, VerifierFailure> {
        let mut objects: BTreeMap<D32, Vec<u8>> = BTreeMap::new();
        for addr in &needs.trader_pre_balances {
            let reference = ValidationRef::ContentAddr {
                object_class: crate::ccb::class::SOFI_TRADER_PRE_BALANCE,
                addr: *addr,
            };
            let bytes = match carried.get(&reference) {
                Some(bytes) => Some(bytes.clone()),
                None => self.reads.stored_bytes(addr)?,
            };
            if let Some(bytes) = bytes {
                objects.insert(*addr, bytes);
            }
        }

        let mut vault_leaves: VaultLeaves = BTreeMap::new();
        let mut token_policies: BTreeMap<D32, Vec<u8>> = BTreeMap::new();
        for vault_id in needs.vaults.keys() {
            let Some(state) = self.vault_pre(preimage, vault_id, &mut vault_leaves)? else {
                continue;
            };
            for (class, addr) in EvidenceNeeds::policies_of(&state) {
                let Some(bytes) = self.reads.stored_bytes(&addr)? else {
                    continue;
                };
                // The tokens a market names are what the transferable check
                // reads. Bytes that are not a market name none, and the
                // predicate refuses them.
                if class == crate::ccb::class::MARKET_POLICY {
                    if let Ok(market) = crate::ccb::decode::decode_market_policy(&bytes) {
                        for commit in EvidenceNeeds::token_policies_of(&market) {
                            if crate::core::token::builtin_token_id_for_policy_commit(&commit)
                                .is_some()
                            {
                                continue;
                            }
                            match self.reads.token_policy_bytes(&commit) {
                                Ok(policy) => {
                                    token_policies.insert(commit, policy);
                                }
                                Err(failure) => {
                                    log::info!(
                                        "[sofi verifier] token policy not in hand: {failure}"
                                    )
                                }
                            }
                        }
                    }
                }
                objects.insert(addr, bytes);
            }
        }
        // The token policies the predicate named in an earlier round. A read
        // that cannot be made is a network status for the whole acquisition.
        for commit in named_tokens {
            if !token_policies.contains_key(commit) {
                token_policies.insert(*commit, self.reads.token_policy_bytes(commit)?);
            }
        }

        let mut setups: BTreeMap<D32, Vec<u8>> = BTreeMap::new();
        for setup_ref in &needs.setups {
            let Resolved::Kept(bytes) = self.reads.setup_bytes(setup_ref)? else {
                continue;
            };
            setups.insert(*setup_ref, bytes);
        }
        let setup_lineages = lineages(&setups);

        Ok(Evidence::acquired(
            objects,
            vault_leaves,
            setups,
            token_policies,
            setup_lineages,
        ))
    }

    /// The pre values of vault `v`'s leaves at the root the operation's core
    /// names, into `vault_leaves`, and the vault state they hold (SoFi
    /// Amendment S24, the authenticated-root mode). The state is the accepted
    /// genesis's at `R_0`, and past it the one this device established at
    /// that root; every other leaf is proven by the core's own path against
    /// the root ([`vault_leaves_from_core`]). `None` when the state is not in
    /// hand.
    fn vault_pre(
        &self,
        preimage: &SettlementPreimage,
        vault_id: &D32,
        vault_leaves: &mut VaultLeaves,
    ) -> Result<Option<VaultStateLeaf>, VerifierFailure> {
        let Some(core) = preimage
            .dlv_cores()
            .iter()
            .find(|core| core.vault_id() == vault_id)
        else {
            return Ok(None);
        };
        let pre_root = *core.pre_root();
        let genesis = match self.vault_genesis(vault_id)? {
            VaultGenesis::Accepted(genesis) => genesis,
            VaultGenesis::NotPublished | VaultGenesis::OwnerUnresolved(..) => return Ok(None),
            VaultGenesis::Refused(why) => {
                return Err(VerifierFailure::Refused(format!(
                    "vault {} genesis refused: {why}",
                    short_id(vault_id)
                )))
            }
        };
        let proven = self
            .proven_states
            .lock()
            .map_err(|e| VerifierFailure::Read(format!("the proven states: {e}")))?
            .get(&(*vault_id, pre_root))
            .cloned();
        let state = if *genesis.genesis_root() == pre_root {
            genesis.state().clone()
        } else if let Some(state) = proven {
            state
        } else {
            match self.reads.vault_state_at(vault_id, &pre_root)? {
                Some(state) => state,
                // A root this device did not establish a generation at: the
                // vault's state there from the proof record whose root it is,
                // Core verified (SoFi Amendment S36); or the state leaf the
                // core states there, read by its value (SoFi Amendment S26).
                // The core's path binds either to the root, which validation
                // folds.
                None => match self.recorded_state(vault_id, &genesis, &pre_root)? {
                    Some(state) => state,
                    None => match self.published_state(core)? {
                        Some(state) => state,
                        None => return Ok(None),
                    },
                },
            }
        };
        vault_leaves.extend(vault_leaves_from_core(core, &state));
        Ok(Some(state))
    }

    /// `vault_id`'s state at `root` from the record of the trade that made
    /// `root`, Core verified back to the accepted `genesis`; `None` where
    /// this verifier reads no such record.
    fn recorded_state(
        &self,
        vault_id: &D32,
        genesis: &AcceptedVaultGenesis,
        root: &D32,
    ) -> Result<Option<VaultStateLeaf>, VerifierFailure> {
        Ok(self
            .record_at_root(vault_id, genesis, root)?
            .map(|head| head.tree().state.clone()))
    }

    /// The state leaf a vault core states at its pre-root, read from the
    /// immutable store by the value the core names (SoFi Amendment S26),
    /// when those bytes re-derive that value.
    fn published_state(&self, core: &DlvCore) -> Result<Option<VaultStateLeaf>, VerifierFailure> {
        let state_key = derive::vault_state_key(core.vault_id());
        let Some(value) = core
            .entries()
            .iter()
            .find(|entry| entry.key() == state_key)
            .and_then(|entry| super::validation::stated(entry).0)
        else {
            return Ok(None);
        };
        let Some(bytes) = self
            .reads
            .immutable_object(TAG_DSM_SOFI_VAULT_LEAF_STATE, &value)?
        else {
            return Ok(None);
        };
        Ok(match VaultStateLeaf::decode(&bytes) {
            Ok(state) => match derive::vault_state_leaf_value(&state) {
                Ok(derived) if derived == value => Some(state),
                Ok(..) | Err(..) => None,
            },
            Err(..) => None,
        })
    }

    /// Vault `v`'s genesis as this verifier accepts it: every preimage
    /// published under `vault_genesis_locator(v)` that recognizes to `v`,
    /// bound to the owner's creation as a walk of the owner's lineage
    /// validates it.
    ///
    /// Every candidate is tried, so a preimage appended first by anyone else
    /// cannot stand in front of the owner's: only the bytes the owner's
    /// creation carried are accepted. Every candidate names the same owner
    /// and `p_create`, because `v` derives from them.
    pub fn vault_genesis(&self, vault_id: &D32) -> Result<VaultGenesis, VerifierFailure> {
        let memo = || {
            self.accepted.lock().map_err(|e| {
                VerifierFailure::Read(format!("vault genesis: the accepted geneses: {e}"))
            })
        };
        // A vault has one accepted genesis: the bytes the owner's one
        // creation at `p_create` carried, which `v` names (SoFi Amendment
        // S43). Once accepted it is stood on, by this operation and, kept,
        // by every later one: no scan and no walk of the owner's lineage.
        if let Some(accepted) = accepted_for(&*memo()?, vault_id) {
            return Ok(VaultGenesis::Accepted(Box::new(accepted.clone())));
        }
        if let Some(kept) = self.reads.kept_genesis(vault_id)? {
            let accepted = self.kept_accepted(vault_id, &kept).map_err(|why| {
                VerifierFailure::Refused(format!(
                    "vault genesis: what this device kept does not accept: {why}"
                ))
            })?;
            memo()?.insert(
                (*vault_id, genesis_evidence(&kept.preimage)),
                accepted.clone(),
            );
            return Ok(VaultGenesis::Accepted(Box::new(accepted)));
        }
        // A candidate the scan could not establish may be the owner's
        // genesis, so only a complete scan says it is not published
        // (storage §4).
        let (candidates, complete) = match self.reads.vault_genesis_candidates(vault_id)? {
            Discovered::Complete(candidates) => (candidates, true),
            Discovered::Partial(candidates) => (candidates, false),
        };
        let not_published = || {
            if complete {
                Ok(VaultGenesis::NotPublished)
            } else {
                Err(VerifierFailure::Read(
                    "vault genesis: the locator scan did not establish every candidate".to_string(),
                ))
            }
        };
        let Some((first, ..)) = candidates.first() else {
            return not_published();
        };
        let VaultOwner {
            transition: owner,
            statement,
        } = match self.reads.vault_owner(
            &first.owner_genesis,
            &first.owner_device_id,
            first.create_position,
        ) {
            Ok(owner) => owner,
            Err(PeerLineageFailure::Incomplete(why)) => {
                return Err(VerifierFailure::Read(format!("vault owner lineage: {why}")))
            }
            // Not accepted without a binding carry (DSM Amendment A47); one may
            // still be published, so it is read again, never taken as refused.
            Err(PeerLineageFailure::CarryRefused(why)) => {
                return Err(VerifierFailure::Read(format!("vault owner lineage: {why}")))
            }
            Err(PeerLineageFailure::Unresolved(why)) => {
                return Ok(VaultGenesis::OwnerUnresolved(why))
            }
            Err(PeerLineageFailure::Invalid(why) | PeerLineageFailure::Quarantined(why)) => {
                return Ok(VaultGenesis::Refused(format!("the owner's lineage: {why}")))
            }
        };
        let mut refused = None;
        for (.., bytes) in &candidates {
            match self.accept_with_policies(bytes, &owner)? {
                Ok((accepted, token_policies)) => {
                    let accepted = accepted.with_owner_statement(statement);
                    if let Some(operation) = owner.verified_operation() {
                        self.reads.keep_genesis(
                            vault_id,
                            &KeptGenesis {
                                preimage: bytes.clone(),
                                owner: KeptOwnerCreation {
                                    genesis: *owner.peer_genesis(),
                                    device_id: *owner.peer_devid(),
                                    position: owner.validated_root().economic_position(),
                                    operation: operation.clone(),
                                    statement,
                                },
                                token_policies,
                            },
                        )?;
                    }
                    memo()?.insert((*vault_id, genesis_evidence(bytes)), accepted.clone());
                    return Ok(VaultGenesis::Accepted(Box::new(accepted)));
                }
                Err(GenesisInvalid::NotTheCreationTheOwnerMade) => {}
                Err(why) => refused = Some(why),
            }
        }
        match refused {
            Some(why) => Ok(VaultGenesis::Refused(format!("{why:?}"))),
            None => not_published(),
        }
    }

    /// `kept` re-accepted for `vault_id` over its own bytes, or why not.
    /// Only an acceptance is kept, so bytes that do not accept to `vault_id`
    /// are this device's own store contradicting itself: a refusal.
    fn kept_accepted(
        &self,
        vault_id: &D32,
        kept: &KeptGenesis,
    ) -> Result<AcceptedVaultGenesis, String> {
        let accepted = kept_genesis_accepted(
            self.network_id,
            &kept.preimage,
            &kept.owner,
            &kept.token_policies,
        )
        .map_err(|e| format!("{e:?}"))?;
        if accepted.vault_id() != vault_id {
            return Err("it accepts to another vault".to_string());
        }
        Ok(accepted)
    }

    /// SoFi Amendment S21: the escrow vaults bound to `verdict_cell`, found
    /// under its cell locator, in the order the index names them.
    ///
    /// Discovery carries no authority. A candidate is kept only when its
    /// genesis is accepted — bound to the owner's validated creation — and the
    /// escrow terms that acceptance resolves derive `verdict_cell`; anything
    /// else appended under the locator is passed over, so a vault bound to
    /// another cell is never found among the linked ones. A candidate the
    /// reads cannot establish yet, or a scan that stopped short, makes the
    /// discovery `Partial`; an index read that could not be made is a
    /// `VerifierFailure::Read`.
    pub fn vaults_of_cell(
        &self,
        verdict_cell: &D32,
    ) -> Result<Discovered<AcceptedVaultGenesis>, VerifierFailure> {
        // An index read that could not be made is the caller's network status:
        // nothing is established and nothing refuted (storage §4).
        let (candidates, mut scan) = match self.reads.escrow_cell_candidates(verdict_cell)? {
            Discovered::Complete(candidates) => (candidates, ScanExtent::Whole),
            Discovered::Partial(candidates) => (candidates, ScanExtent::Short),
        };
        let mut examined = BTreeSet::new();
        let mut vaults = Vec::new();
        for vault_id in candidates {
            if !examined.insert(vault_id) {
                continue;
            }
            match self.vault_genesis(&vault_id) {
                Ok(VaultGenesis::Accepted(accepted)) => {
                    // The cell the vault's kind binds it to: `K_verdict` or
                    // `K_match` (SoFi Amendment S22).
                    let bound_to = match accepted.terms() {
                        super::lineage::GenesisTerms::Escrow(terms) => {
                            Some(super::escrow::verdict_cell_of(terms))
                        }
                        super::lineage::GenesisTerms::Computed(terms) => {
                            Some(super::computed::match_cell_of(terms))
                        }
                        super::lineage::GenesisTerms::Market(..) => None,
                    };
                    if bound_to == Some(*verdict_cell) {
                        vaults.push(*accepted);
                    }
                }
                // Not a vault anyone created, or a genesis refused: not a
                // vault bound to the cell.
                Ok(VaultGenesis::NotPublished | VaultGenesis::Refused(_))
                | Err(VerifierFailure::Refused(_)) => {}
                // Not established yet: it may be one.
                Ok(VaultGenesis::OwnerUnresolved(_)) | Err(VerifierFailure::Read(_)) => {
                    scan = ScanExtent::Short
                }
            }
        }
        Ok(match scan {
            ScanExtent::Whole => Discovered::Complete(vaults),
            ScanExtent::Short => Discovered::Partial(vaults),
        })
    }

    /// `GenesisAccepted` over one candidate, reading the token policies the
    /// predicate names as missing. It consults at most the two tokens of the
    /// market, and a policy it names again after it was supplied is not the
    /// committed one.
    fn accept_with_policies(
        &self,
        bytes: &[u8],
        owner: &ValidatedPeerTransition,
    ) -> Result<Result<GenesisWithPolicies, GenesisInvalid>, VerifierFailure> {
        let mut policies = BTreeMap::new();
        loop {
            match genesis_accepted(self.network_id, bytes, owner, &policies) {
                Ok(accepted) => return Ok(Ok((accepted, policies))),
                Err(GenesisRefusal::Invalid(why)) => return Ok(Err(why)),
                Err(GenesisRefusal::Missing(GenesisMissing::TokenPolicy { commit })) => {
                    if policies.contains_key(&commit) {
                        return Err(VerifierFailure::Refused(
                            "vault token policy: the rooted bytes are not the committed policy"
                                .to_string(),
                        ));
                    }
                    let policy = self.reads.token_policy_bytes(&commit).map_err(|failure| {
                        VerifierFailure::Read(format!("vault token policy: {failure}"))
                    })?;
                    policies.insert(commit, policy);
                }
            }
        }
    }

    // ── the chain (§30, R14) ─────────────────────────────────────────────

    /// The chain of `vault_id` at its newest proof record, the header
    /// leader's last entry, or at the accepted genesis while the header holds
    /// none ([`Self::proven_chain`]). The record's recursive proof stands for
    /// the vault's whole history: no earlier trade is read. What this device
    /// recorded of the vault establishes nothing here.
    pub fn chain(&self, vault_id: &D32) -> Result<VaultChain, VerifierFailure> {
        self.proven_chain(*vault_id, None)
    }

    /// The verified record of `vault_id`'s chain from `genesis_root` in the
    /// header leader's last entry, the vault's newest state: what a
    /// search ranks a vault by before it establishes it. Nothing here is
    /// accepted: a record stands only as the vault's chain establishes it.
    pub fn header_records(
        &self,
        vault_id: &D32,
        genesis_root: &D32,
    ) -> Result<Vec<super::vault_proof::CheckedRecord>, VerifierFailure> {
        let cell = HeaderCell::new(vault_id, genesis_root, self.members, &self.set_id)
            .map_err(|e| VerifierFailure::Refused(format!("header cell: {e:?}")))?;
        let read = self.reads.header_cell(&cell, HEADER_NEWEST)?;
        Ok(read
            .operations
            .iter()
            .rev()
            .filter_map(|exercise| exercise.record_of(vault_id).cloned())
            .collect())
    }

    /// What a swap on `vault_id` at `root` is proven from: the vault there
    /// with the proof accepted with it, as this verifier established it from
    /// the accepted genesis. `None` where the vault is not established at
    /// `root`: nothing is proven on a root this verifier does not hold.
    pub fn leg_parent(
        &self,
        vault_id: &D32,
        root: &D32,
    ) -> Result<Option<super::vault_proof::LegParent>, VerifierFailure> {
        use super::vault_proof::LegParent;
        let VaultGenesis::Accepted(genesis) = self.vault_genesis(vault_id)? else {
            return Ok(None);
        };
        if root == genesis.genesis_root() {
            return super::vault_proof::genesis_tree(&genesis)
                .map(|tree| Some(LegParent::Genesis(Box::new(tree))))
                .map_err(|e| VerifierFailure::Refused(format!("the genesis tree: {e}")));
        }
        if !self.chain_until(vault_id, root)?.names(root) {
            return Ok(None);
        }
        Ok(self
            .record_at_root(vault_id, &genesis, root)?
            .map(|head| LegParent::Proven(Box::new(head))))
    }

    /// `vault_id`'s chain past `parent_root`, where the exercise final at
    /// its key `K^(attempt)` there consumed it: the record that exercise
    /// carries for the vault, built on `parent_root`, is the chain's head.
    /// It is the proof the vault's header points at once the pointer is
    /// written, so nothing is read for it but the key, which the walk that
    /// found it consumed read final and kept (SoFi Amendment S42). `None`
    /// where the key is not final, or its exercise carries no record of the
    /// vault built on `parent_root` (a close, SoFi Amendment S36).
    pub fn chain_past(
        &self,
        vault_id: &D32,
        parent_root: &D32,
        attempt: u64,
    ) -> Result<Option<VaultChain>, VerifierFailure> {
        let VaultGenesis::Accepted(genesis) = self.vault_genesis(vault_id)? else {
            return Ok(None);
        };
        let Ok(read) = self.read_attempt_cell(vault_id, parent_root, attempt)? else {
            return Ok(None);
        };
        if !matches!(
            read.fact(),
            CellFact::Held {
                state: ChainState::Final,
                ..
            }
        ) {
            return Ok(None);
        }
        let Some(record) = read
            .exercise()
            .and_then(|exercise| exercise.record_of(vault_id))
            .filter(|record| record.header().parent_root == *parent_root)
            .cloned()
        else {
            return Ok(None);
        };
        let head = self.proven(vault_id, &genesis, record)?;
        self.chain_at(vault_id, &head, None).map(Some)
    }

    /// `vault_id`'s chain as far as it names `root`: what resolving a
    /// position whose leg was built on `root` needs.
    pub fn chain_until(&self, vault_id: &D32, root: &D32) -> Result<VaultChain, VerifierFailure> {
        self.proven_chain(*vault_id, Some(root))
    }

    /// `vault_id`'s chain from one proof in hand, never from its history. The
    /// recursive proof of a record verifies its own step together with every
    /// step before it, so the record establishes its root and the root it was
    /// built on, and nothing under it is read or checked again:
    ///
    /// - asked for `root`, a record this verifier already holds whose root is
    ///   `root`, or that was built on `root`;
    /// - otherwise the vault's newest record, the header leader's last entry,
    ///   read once ([`Self::newest_head`]);
    /// - with no record at the header, the accepted genesis.
    ///
    /// A root none of these names is not established by this chain. Nothing
    /// is searched for it, and no earlier trade is fetched.
    fn proven_chain(
        &self,
        vault_id: D32,
        until: Option<&D32>,
    ) -> Result<VaultChain, VerifierFailure> {
        let genesis = match self.vault_genesis(&vault_id)? {
            VaultGenesis::Accepted(genesis) => *genesis,
            // Not established yet. The chain is empty, and an empty chain
            // refutes nothing.
            VaultGenesis::NotPublished | VaultGenesis::OwnerUnresolved(..) => {
                return Ok(VaultChain::default())
            }
            VaultGenesis::Refused(why) => {
                return Err(VerifierFailure::Refused(format!(
                    "chain: vault {} genesis refused: {why}",
                    short_id(&vault_id)
                )))
            }
        };
        // No proof made the genesis: a swap on it names the genesis root as
        // what it extended.
        self.accept_proof(&vault_id, genesis.genesis_root(), genesis.genesis_root())?;
        if until == Some(genesis.genesis_root()) {
            return Ok(VaultChain::from_genesis(&genesis));
        }
        if let Some(root) = until {
            if let Some(head) = self.record_at_root(&vault_id, &genesis, root)? {
                return self.chain_at(&vault_id, &head, until);
            }
            if let Some(head) = self.record_on_parent(&vault_id, &genesis, root)? {
                return self.chain_at(&vault_id, &head, until);
            }
        }
        match self.newest_head(&vault_id, &genesis)? {
            Some(head) => self.chain_at(&vault_id, &head, until),
            // A header that holds no operation is a vault no trade has
            // recorded: its genesis. A trade from it is decided at its key.
            None => Ok(VaultChain::from_genesis(&genesis)),
        }
    }

    /// The chain one proven record gives: at `until` when the record was
    /// built on it, the proof's parent with the commitment the proof names
    /// there; otherwise at the record's own root, accepted with its proof.
    fn chain_at(
        &self,
        vault_id: &D32,
        head: &super::vault_proof::ProvenVaultHead,
        until: Option<&D32>,
    ) -> Result<VaultChain, VerifierFailure> {
        if until == Some(head.r_prev()) {
            self.accept_proof(vault_id, head.r_prev(), head.parent_commitment())?;
            return Ok(VaultChain::from_proven_parent(head));
        }
        self.accept_proof(vault_id, head.root(), head.commitment())?;
        if let Some(replaced) = self.reads.record_proven(head)? {
            log::warn!("[sofi verifier] {replaced}");
            self.replaced
                .lock()
                .map_err(|e| VerifierFailure::Read(format!("the replaced records: {e}")))?
                .push(replaced);
        }
        Ok(VaultChain::from_proof(head))
    }

    /// Establish the parents of the OTHER legs of whatever sits at this key,
    /// so a multi-leg consumption can be classified. Returns whether anything
    /// new was established — if nothing was, retrying the walk would read the
    /// same cells and reach the same answer.
    fn establish_siblings(
        &self,
        vault_id: &D32,
        current: &D32,
        attempt: u64,
        in_hand: Option<&AttemptCellRead>,
        chains: &mut BTreeMap<D32, VaultChain>,
    ) -> Result<bool, VerifierFailure> {
        // The walk that stopped here read the key: its reading is what holds
        // the key now, as this pass knows it. Only a key the walk could not
        // decide is read again.
        let exercise = match in_hand {
            Some(read) => read.exercise().cloned(),
            None => match self.read_attempt_cell(vault_id, current, attempt)? {
                Ok(read) => read.into_exercise(),
                Err(missing) => {
                    log::info!("[sofi chain] attempt {attempt} is not decided yet: {missing:?}");
                    None
                }
            },
        };
        let Some(exercise) = exercise else {
            return Ok(false);
        };
        let mut learned = false;
        for leg in exercise.precommit().legs() {
            if leg.vault_id == *vault_id {
                continue;
            }
            // A sibling's chain in hand that names this leg's parent answers
            // it. One that does not was established while this vault's own
            // chain stood lower, and the sibling could reach no further than
            // this chain did then: it is asked for again, resumed where it
            // stood, now that this chain has moved on. Kept as it was, the
            // third two-hop exercise in a row over one pair of vaults named a
            // parent no chain in hand held, and both vaults stopped there for
            // every verifier (found on the rig, 2026-11-22).
            if chains
                .get(&leg.vault_id)
                .is_some_and(|known| known.names(&leg.parent_root))
            {
                continue;
            }
            // The sibling's chain is asked for up to the parent this leg
            // names. Its chain to the head starts at the newest proof record,
            // which can stand above that parent once the sibling has moved
            // on: the leg's parent is then below everything the chain
            // establishes, and the exercise is never decided. Asked for up to
            // the parent, the chain starts at the record whose root it is, or
            // walks from the genesis to it (rig, 2026-11-24: a two-hop
            // exercise held its vault's next key for good once the other
            // vault had moved on).
            //
            // POSITIVE evidence only for the RETRY decision: a sibling chain
            // that names the parent is new information and the walk is worth
            // repeating; one that does not name it changes no answer, so
            // repeating would read the same cells and stall the same way.
            // The chain is handed over either way — the resolver, not this
            // loop, decides what it means.
            let sibling = self.proven_chain(leg.vault_id, Some(&leg.parent_root))?;
            log::info!(
                "[sofi chain] sibling vault {} for parent {}: chain from generation {} to {:?}, names it: {}, stopped: {:?}",
                short_id(&leg.vault_id),
                short_id(&leg.parent_root),
                sibling.base(),
                sibling.head().map(|(generation, root)| (generation, short_id(&root))),
                sibling.names(&leg.parent_root),
                sibling.not_complete()
            );
            learned |= sibling.names(&leg.parent_root);
            chains.insert(leg.vault_id, sibling);
        }
        Ok(learned)
    }

    // ── resolution (§31 stage 9, R12) ────────────────────────────────────

    /// Section 30, step 2: walk the attempt keys of `vault_id` at
    /// `parent_root` from `cursor`, reading each cell, establishing what is
    /// known about the exercise it holds and classifying it. A skipped key
    /// moves on, a consumed key stops with its exercise, anything else is
    /// unresolved; a spent budget hands back a cursor. `chains` is what this
    /// verifier established for the vaults the walked exercises name.
    pub fn walk_parent(
        &self,
        chains: &BTreeMap<D32, VaultChain>,
        vault_id: &D32,
        parent_root: &D32,
        cursor: u64,
        budget: usize,
    ) -> Result<Walked, VerifierFailure> {
        self.walk_chain(
            chains,
            *vault_id,
            *parent_root,
            cursor,
            budget,
            CHAIN_DEPTH,
            BTreeMap::new(),
        )
    }

    /// Resume a walk whose budget ran out (`WalkOutcome::Continue`) at its
    /// cursor, over everything it already classified: the answer is the same
    /// as one longer walk's, and a key reached this way still has every
    /// earlier key behind it for its liveness.
    pub fn continue_walk(
        &self,
        chains: &BTreeMap<D32, VaultChain>,
        previous: Walked,
        budget: usize,
    ) -> Result<Walked, VerifierFailure> {
        let cursor = match previous.outcome {
            WalkOutcome::Continue { cursor } => cursor,
            WalkOutcome::Consumed { attempt }
            | WalkOutcome::Unresolved { attempt }
            | WalkOutcome::CounterExhausted { attempt } => attempt,
        };
        self.walk_chain(
            chains,
            *previous.walk.vault_id(),
            *previous.walk.parent_root(),
            cursor,
            budget,
            CHAIN_DEPTH,
            previous.known,
        )
    }

    /// The chains in `chains`, each as it decides the parent its leg of
    /// `precommit` names: a chain from the genesis, or one that names that
    /// root, is kept; one that starts above it, at a newer proof record
    /// (SoFi Amendment S36), is asked for again up to that root. Kept as it
    /// was, a leg whose parent sits below the vault's newest record read its
    /// parent Unavailable, the route never read as consumed, and the
    /// position stayed StorageNotFinal for good (found 2026-11-25).
    fn chains_at_parents(
        &self,
        chains: &BTreeMap<D32, VaultChain>,
        precommit: &TraderPrecommitBody,
    ) -> Result<BTreeMap<D32, VaultChain>, VerifierFailure> {
        let mut at = chains.clone();
        for leg in precommit.legs() {
            let decides = at
                .get(&leg.vault_id)
                .is_none_or(|chain| chain.base() == 0 || chain.names(&leg.parent_root));
            if !decides {
                let chain = self.proven_chain(leg.vault_id, Some(&leg.parent_root))?;
                at.insert(leg.vault_id, chain);
            }
        }
        Ok(at)
    }

    /// Stage 9 of §31: what this verifier establishes about the trader's own
    /// exercise, read back from a leg's cell (`read_attempt_cell`) — how the
    /// device finds its own exercise again after a restart (R13) — over the
    /// registration of its position, which the caller read to find that
    /// exercise. A refuted exercise reads nothing more: its registration is
    /// the one fact the ladder asks of it (§24 step 0), and it is in hand.
    /// The ladder runs inside `advance_resolved`, over what is returned here.
    pub fn establish_own(
        &self,
        chains: &BTreeMap<D32, VaultChain>,
        recognized: &RecognizedExercise,
        registration: &RegistrationRead,
    ) -> Result<Result<Established, NotEstablished>, VerifierFailure> {
        Ok(self
            .establish_own_read(chains, recognized, registration)?
            .map(|(established, _)| established))
    }

    /// [`Self::establish_own`], with what the release's cells read handed
    /// back beside the facts (none for a swap, a close, or an exercise
    /// refuted in hand): the same reads, in the same order, and the same
    /// facts.
    fn establish_own_read(
        &self,
        chains: &BTreeMap<D32, VaultChain>,
        recognized: &RecognizedExercise,
        registration: &RegistrationRead,
    ) -> Result<Result<(Established, Option<ReleaseReading>), NotEstablished>, VerifierFailure>
    {
        if let Some(refutation) = refuted_in_hand(recognized) {
            log::info!(
                "[sofi verifier] the exercise is refuted in hand: {:?}",
                refutation.refuted()
            );
            return Ok(Established::refuted(recognized, &refutation, registration)
                .map(|established| (established, None)));
        }
        let at_parents = self.chains_at_parents(chains, recognized.precommit())?;
        let chains = &at_parents;
        let read =
            match self.read_legs(chains, recognized, None, CHAIN_DEPTH, Some(registration))? {
                Ok(read) => read,
                Err(why) => return Ok(Err(why)),
            };
        let legs = read.legs(recognized.precommit(), chains);
        let facts = self.complete_facts(recognized, &read, &legs)?;
        let release = ReleaseReading::of(recognized.preimage().settlement(), read);
        Ok(facts.map(|facts| (Established::Facts(Box::new(facts)), release)))
    }

    #[allow(clippy::too_many_arguments)]
    fn walk_chain(
        &self,
        chains: &BTreeMap<D32, VaultChain>,
        vault_id: D32,
        parent_root: D32,
        cursor: u64,
        budget: usize,
        depth: usize,
        mut known: BTreeMap<u64, KeyKnown>,
    ) -> Result<Walked, VerifierFailure> {
        // The walk asks for keys in order and stops on the first it cannot
        // classify; a key it asks for that is not read yet is read, and the
        // walk resumes. The chunking is invisible to the answer.
        loop {
            let walked = walk(&vault_id, &parent_root, cursor, budget, |attempt| {
                known.get(&attempt).and_then(KeyKnown::key_facts)
            });
            let outcome = walked.outcome();
            let done = |consumed, not_established, known, stopped_on| Walked {
                outcome,
                walk: walked,
                consumed,
                not_established,
                known,
                stopped_on,
            };
            match outcome {
                WalkOutcome::Unresolved { attempt } if !known.contains_key(&attempt) => {
                    let read = match self.read_attempt_cell(&vault_id, &parent_root, attempt)? {
                        Ok(read) => read,
                        Err(missing) => {
                            return Ok(done(
                                None,
                                Some(NotEstablished::AttemptCell {
                                    vault_id,
                                    attempt,
                                    missing,
                                }),
                                known,
                                None,
                            ))
                        }
                    };
                    // An open key is unresolved, never a skip: no key is ever
                    // dead.
                    let Some(exercise) = read.exercise().cloned() else {
                        return Ok(done(None, None, known, Some(read)));
                    };
                    // A key an earlier walk skipped, held finally by these
                    // very bytes, can never consume its parent: its
                    // judgement stands, and nothing about its exercise is
                    // read or judged again.
                    let judged = JudgedKey::of(self.set_id, &read);
                    if let Some(key) = &judged {
                        if let Some(KeptJudgement(kept)) = self.reads.kept_judgement(key)? {
                            known.insert(attempt, kept);
                            continue;
                        }
                    }
                    // The walk reached this key by skipping every one before
                    // it. That liveness is stated as the walk over them, for
                    // the facts to read, never as a flag.
                    let reached = walk(
                        &vault_id,
                        &parent_root,
                        0,
                        usize::try_from(attempt).unwrap_or(usize::MAX),
                        |a| known.get(&a).and_then(KeyKnown::key_facts),
                    );
                    let key = WalkedKey {
                        read: &read,
                        reached: &reached,
                    };
                    match self.facts_of(chains, &exercise, key, depth)? {
                        Ok(facts) => {
                            let judgement = KeyKnown { read, known: facts };
                            // Kept only when the cell is final on the
                            // exercise and the key is skipped: every skip
                            // stands on permanent facts. Anything else, a
                            // consumption included, is judged again.
                            if let Some(key) = judged.filter(|_| judgement.skipped()) {
                                self.reads
                                    .keep_judgement(key, KeptJudgement(judgement.clone()))?;
                            }
                            known.insert(attempt, judgement);
                        }
                        Err(why) => return Ok(done(None, Some(why), known, Some(read))),
                    }
                }
                WalkOutcome::Consumed { attempt } => {
                    let consumed = known
                        .get(&attempt)
                        .and_then(|key| key.read.exercise().cloned());
                    return Ok(done(consumed, None, known, None));
                }
                WalkOutcome::Unresolved { .. }
                | WalkOutcome::CounterExhausted { .. }
                | WalkOutcome::Continue { .. } => return Ok(done(None, None, known, None)),
            }
        }
    }

    /// What is known about the exercise found at the walked `key`: refuted by
    /// its own bytes, dead on the facts that need no validation evidence
    /// (MR-SOFI-0241, Amendment S14), or the complete facts established over
    /// the reads made here. `key`'s cell is in hand, and the walk established
    /// its liveness by reaching it.
    fn facts_of(
        &self,
        chains: &BTreeMap<D32, VaultChain>,
        exercise: &RecognizedExercise,
        key: WalkedKey<'_>,
        depth: usize,
    ) -> Result<Result<Known, NotEstablished>, VerifierFailure> {
        if let Some(refutation) = refuted_in_hand(exercise) {
            log::info!(
                "[sofi verifier] the exercise is refuted in hand: {:?}",
                refutation.refuted()
            );
            return Ok(Ok(Known::RefutedInHand(refutation)));
        }

        // A key dead on facts that stand on it alone — the position's
        // registration, the trader's parent, a Release's verdict, and the
        // walked leg's own cell and walk — is skipped before any other leg is
        // read. Another leg's liveness can need walks past `depth`, and a key
        // held by an exercise whose pair was lost stayed unclassified for good
        // behind them (SA-83).
        let precommit = exercise.precommit();
        let at_parents = self.chains_at_parents(chains, precommit)?;
        let chains = &at_parents;
        let registration = match self.read_registration(
            precommit.genesis(),
            precommit.device_id(),
            exercise.fulfillment().body.position(),
            precommit.void_root(),
        )? {
            Ok(registration) => registration,
            Err(missing) => return Ok(Err(NotEstablished::Registration(missing))),
        };
        let verdict = match exercise.preimage().settlement() {
            SettlementBody::Release {
                vault_id,
                verdict_cell,
                ..
            } => match self.read_release_cells(vault_id, verdict_cell)? {
                Ok(read) => Some(read),
                Err(why) => return Ok(Err(why)),
            },
            SettlementBody::Swap { .. } | SettlementBody::Close { .. } => None,
        };
        let key_state = self.parent_state(
            exercise.preimage(),
            key.read.vault_id(),
            key.read.parent_root(),
            chains.get(key.read.vault_id()),
        )?;
        // The trader parent is the one-hop check of the trader's step (DSM
        // Amendment A14), and only one skip stands on it. Every other skip
        // stands on DSM finality alone: a pair lost at `K_ful(q)` registers
        // no other `F` there, ever, whatever `p` holds. So the key is judged
        // first without the parent, and the parent is read only for a key no
        // other fact skips.
        let key_reads = |parent| KeyGroundReads {
            exercise,
            registration: &registration,
            parent,
            key: LegReads {
                cell: key.read,
                chain: chains.get(key.read.vault_id()),
                walk: Some(key.reached),
                parent_state: key_state.as_ref(),
            },
            verdict: verdict.as_ref(),
        };
        match establish_key_ground(&key_reads(None)) {
            Ok(ground) if dead_at(&ground, key) => {
                return Ok(Ok(Known::Ground(Box::new(ground))));
            }
            Ok(..) => {}
            Err(why) => return Ok(Err(why)),
        }
        let Some(parent) = self.parent_for(exercise) else {
            return Ok(Err(NotEstablished::ParentUnresolved {
                parent: *precommit.parent_claim_ref(),
            }));
        };
        match establish_key_ground(&key_reads(Some(parent))) {
            Ok(ground) if dead_at(&ground, key) => {
                return Ok(Ok(Known::Ground(Box::new(ground))));
            }
            Ok(..) => {}
            Err(why) => return Ok(Err(why)),
        }

        let read = match self.read_legs(chains, exercise, Some(key), depth, Some(&registration))? {
            Ok(read) => read,
            Err(why) => return Ok(Err(why)),
        };
        let legs = read.legs(exercise.precommit(), chains);

        // A cell that is dead on the facts needing no validation evidence is
        // skipped here, before any of that evidence is acquired, so evidence
        // that is not in hand never holds a dead cell live.
        let ground = match establish_ground(&GroundReads {
            exercise,
            registration: &read.registration,
            parent: Some(parent),
            legs: &legs,
            verdict: read.verdict.as_ref(),
        }) {
            Ok(ground) => ground,
            Err(why) => return Ok(Err(why)),
        };
        if dead_at(&ground, key) {
            return Ok(Ok(Known::Ground(Box::new(ground))));
        }
        Ok(self
            .complete_facts(exercise, &read, &legs)?
            .map(|facts| Known::Facts(Box::new(facts))))
    }

    /// What every classification of an exercise stands on, read before any of
    /// its validation evidence: the registration of its position, and each
    /// leg's cell and walk. `walked` is the key the exercise was found at,
    /// whose cell is in hand; `registration` is the position's registration
    /// when the caller already read it, and is read here otherwise.
    fn read_legs(
        &self,
        chains: &BTreeMap<D32, VaultChain>,
        exercise: &RecognizedExercise,
        walked: Option<WalkedKey<'_>>,
        depth: usize,
        registration: Option<&RegistrationRead>,
    ) -> Result<Result<LegsRead, NotEstablished>, VerifierFailure> {
        let precommit = exercise.precommit();
        let fulfillment = &exercise.fulfillment().body;

        // Registration from the position pair (R10). The pair decides for
        // every F at q at once.
        let registration = match registration {
            Some(registration) => registration.clone(),
            None => match self.read_registration(
                precommit.genesis(),
                precommit.device_id(),
                fulfillment.position(),
                precommit.void_root(),
            )? {
                Ok(registration) => registration,
                Err(missing) => return Ok(Err(NotEstablished::Registration(missing))),
            },
        };

        // Every leg of P at the attempt F fixed for it: its cell, and the
        // walk over the earlier keys of its chain when its attempt is above
        // zero. The attempts cover the legs exactly: that is conformance
        // item 4, decided in hand.
        let mut cells = Vec::with_capacity(precommit.legs().len());
        let mut walks: Vec<Option<AttemptWalk>> = Vec::with_capacity(precommit.legs().len());
        for leg in precommit.legs() {
            let attempt = fulfillment
                .attempts()
                .iter()
                .find(|a| a.vault_id == leg.vault_id)
                .map(|a| a.attempt)
                .ok_or_else(|| {
                    VerifierFailure::Refused(
                        "resolve: F names no attempt for a leg of P, past its in-hand check"
                            .to_string(),
                    )
                })?;
            let at_walked_key = walked.filter(|k| {
                *k.read.vault_id() == leg.vault_id
                    && *k.read.parent_root() == leg.parent_root
                    && k.read.attempt() == attempt
            });
            let (cell, walk) = match at_walked_key {
                Some(key) => (key.read.clone(), Some(*key.reached)),
                None => {
                    let cell =
                        match self.read_attempt_cell(&leg.vault_id, &leg.parent_root, attempt)? {
                            Ok(read) => read,
                            Err(missing) => {
                                return Ok(Err(NotEstablished::AttemptCell {
                                    vault_id: leg.vault_id,
                                    attempt,
                                    missing,
                                }))
                            }
                        };
                    // `AttemptLive`: every earlier key of this leg's chain is
                    // skipped, established by walking them. The keys are read
                    // in chunks of the walk's budget, which never ends the
                    // walk (§23.6), and then walked once from the first key
                    // over everything read.
                    let walk = if attempt == 0 {
                        None
                    } else {
                        let not_live = NotEstablished::AttemptLiveness {
                            vault_id: leg.vault_id,
                            attempt,
                        };
                        let Some(below) = depth.checked_sub(1) else {
                            return Ok(Err(not_live));
                        };
                        let chunk_from = |cursor: u64| {
                            usize::try_from(attempt - cursor)
                                .map_or(WALK_BUDGET, |keys| keys.min(WALK_BUDGET))
                        };
                        // Two passes at most, as a chain's extension takes
                        // them (`next_generation`): an earlier key can hold a
                        // route whose other leg's parent no chain in hand
                        // names yet. That leg's vault is walked, and the keys
                        // are walked again once with its chain. Without it a
                        // key behind a route stayed unclassified, and the
                        // position on it was held for good (found on the rig,
                        // 2026-11-22).
                        let mut with_siblings: Option<BTreeMap<D32, VaultChain>> = None;
                        let chunk = loop {
                            let in_hand = match &with_siblings {
                                Some(more) => more,
                                None => chains,
                            };
                            let mut chunk = self.walk_chain(
                                in_hand,
                                leg.vault_id,
                                leg.parent_root,
                                0,
                                chunk_from(0),
                                below,
                                BTreeMap::new(),
                            )?;
                            loop {
                                if let Some(why) = chunk.not_established {
                                    return Ok(Err(why));
                                }
                                match chunk.outcome {
                                    WalkOutcome::Continue { cursor } if cursor < attempt => {
                                        chunk = self.walk_chain(
                                            in_hand,
                                            leg.vault_id,
                                            leg.parent_root,
                                            cursor,
                                            chunk_from(cursor),
                                            below,
                                            chunk.known,
                                        )?;
                                    }
                                    WalkOutcome::Continue { .. }
                                    | WalkOutcome::Consumed { .. }
                                    | WalkOutcome::Unresolved { .. }
                                    | WalkOutcome::CounterExhausted { .. } => break,
                                }
                            }
                            match chunk.outcome {
                                WalkOutcome::Unresolved { attempt: stalled }
                                    if stalled < attempt && with_siblings.is_none() =>
                                {
                                    let mut more = chains.clone();
                                    if !self.establish_siblings(
                                        &leg.vault_id,
                                        &leg.parent_root,
                                        stalled,
                                        chunk.unresolved_reading(),
                                        &mut more,
                                    )? {
                                        break chunk;
                                    }
                                    with_siblings = Some(more);
                                }
                                _ => break chunk,
                            }
                        };
                        if let WalkOutcome::Unresolved { attempt: stalled } = chunk.outcome {
                            let on = match chunk.unresolved_reading() {
                                Some(read) => match read.exercise() {
                                    Some(held) => {
                                        let p = held.precommit();
                                        format!(
                                            "{:?}, exercised by device {} at its position {}",
                                            read.fact(),
                                            short_id(p.device_id()),
                                            p.position()
                                        )
                                    }
                                    None => format!("{:?}, no exercise", read.fact()),
                                },
                                None => "not read".to_string(),
                            };
                            log::info!(
                                "[sofi verifier] vault {} at parent {}: attempt {attempt} waits on attempt {stalled}: {on}",
                                short_id(&leg.vault_id),
                                short_id(&leg.parent_root)
                            );
                        }
                        let keys_below = usize::try_from(attempt).map_err(|e| {
                            VerifierFailure::Refused(format!("attempt {attempt}: {e}"))
                        })?;
                        Some(walk(&leg.vault_id, &leg.parent_root, 0, keys_below, |a| {
                            chunk.known.get(&a).and_then(KeyKnown::key_facts)
                        }))
                    };
                    (cell, walk)
                }
            };
            cells.push(cell);
            walks.push(walk);
        }
        let mut parent_states = Vec::with_capacity(precommit.legs().len());
        for leg in precommit.legs() {
            parent_states.push(self.parent_state(
                exercise.preimage(),
                &leg.vault_id,
                &leg.parent_root,
                chains.get(&leg.vault_id),
            )?);
        }
        // A Release stands on the cell its vault's kind binds it to (SoFi
        // Amendments S21, S22): the verdict cell, or the start and match
        // cells. Nothing is read for any other operation.
        let (verdict, computed_terms) = match exercise.preimage().settlement() {
            SettlementBody::Release {
                vault_id,
                verdict_cell,
                ..
            } => match self.release_cells(vault_id, verdict_cell)? {
                Ok((read, terms)) => (Some(read), terms),
                Err(why) => return Ok(Err(why)),
            },
            SettlementBody::Swap { .. } | SettlementBody::Close { .. } => (None, None),
        };
        Ok(Ok(LegsRead {
            registration,
            cells,
            walks,
            parent_states,
            verdict,
            computed_terms,
        }))
    }

    /// The state leaf `preimage`'s core for `vault_id` states at
    /// `parent_root`, read by its value (SoFi Amendment S26), when the vault's
    /// chain does not name that root: what places a parent the chain does not
    /// hold at its generation, so the chain can refute it with no validation
    /// evidence (§23.5 arm (ii), MR-SOFI-0241). `None` when the chain names
    /// the root, when there is no chain, or when the leaf is not in hand.
    fn parent_state(
        &self,
        preimage: &SettlementPreimage,
        vault_id: &D32,
        parent_root: &D32,
        chain: Option<&VaultChain>,
    ) -> Result<Option<VaultStateLeaf>, VerifierFailure> {
        match chain {
            Some(chain) if !chain.names(parent_root) => {}
            Some(..) | None => return Ok(None),
        }
        let Some(core) = preimage
            .dlv_cores()
            .iter()
            .find(|core| core.vault_id() == vault_id && core.pre_root() == parent_root)
        else {
            return Ok(None);
        };
        self.published_state(core)
    }

    /// The complete facts of the exercise over `read`: its validation
    /// evidence acquired, `FulfillmentConformance` and `RouteValidation`
    /// recomputed, and the facts established over all of it.
    fn complete_facts(
        &self,
        exercise: &RecognizedExercise,
        read: &LegsRead,
        legs: &[LegReads<'_>],
    ) -> Result<Result<EstablishedFacts, NotEstablished>, VerifierFailure> {
        let precommit = exercise.precommit();
        let fulfillment = &exercise.fulfillment().body;

        // What FulfillmentConformance reads (R7), the exercise supplying the
        // objects only its trader held.
        let own = exercise.closure_objects();
        let objects = ExerciseObjects {
            precommit,
            preimage: exercise.preimage(),
            fulfillment,
            fulfillment_signature: &exercise.fulfillment().signature,
            own_objects: &own,
        };
        let conformance = match self.acquire_conformance_evidence(&objects)? {
            Acquired::Complete(evidence) => evidence,
            Acquired::Exhausted(missing) => {
                return Ok(Err(NotEstablished::ConformanceEvidence(missing)))
            }
        };

        // What RouteValidation reads (R5).
        let evidence = match self.acquire_evidence(precommit, exercise.preimage(), &own)? {
            Acquired::Complete(evidence) => evidence,
            Acquired::Exhausted(missing) => return Ok(Err(NotEstablished::RouteEvidence(missing))),
        };

        let reads = ExerciseReads {
            exercise,
            registration: &read.registration,
            conformance: &conformance,
            evidence: &evidence,
            parent: self.parent_for(exercise),
            legs,
            verdict: read.verdict.as_ref(),
        };
        Ok(establish(&reads))
    }

    /// What the trader's lineage holds at the position `exercise`'s `P`
    /// names as its parent — the claim final at its `K_root(p)` and the root
    /// that claim installed — as this verifier establishes it: its own
    /// admitted position when that is the claim `P` names, and otherwise that
    /// step of the trader validated one hop (DSM Amendment A14; SoFi
    /// Amendment S15). Whether what is held is what `P` names is the facts'
    /// to decide (§6.62). A lineage the walk establishes Invalid at or before
    /// that position, or quarantines for a divergent write-once register
    /// cell, holds nothing there, ever: the verdict reaches the facts as such
    /// (SoFi Amendment S13, the same classes `validation::setup_lineage`
    /// reads). `None` while the reads do not establish the lineage at that
    /// position: the facts then report the parent unresolved, and nothing is
    /// refuted.
    fn parent_for(&self, exercise: &RecognizedExercise) -> Option<TraderAtParent> {
        let precommit = exercise.precommit();
        let position = precommit.position();
        if let Some(own) = self.parent {
            if own.named == *precommit.parent_claim_ref() && own.economic_position == position {
                return Some(TraderAtParent::Held(own));
            }
        }
        trader_at_parent(
            position,
            self.reads
                .trader_root_at(precommit.genesis(), precommit.device_id(), position),
        )
    }
}

/// What the one-hop check of a trader's step at `position` establishes there
/// (DSM Amendment A14; SoFi Amendment S15): the claim it holds and its root;
/// or, when the walk establishes the lineage Invalid at or before `position`
/// — an Invalid step, or a divergent write-once register cell it
/// quarantines — that it holds nothing there, ever (SoFi Amendment S13, the
/// classes `validation::setup_lineage` reads). Evidence not in hand and a
/// position the walk cannot pass yet establish nothing.
fn trader_at_parent(
    position: u64,
    walked: Result<(ValidatedEconomicRoot, ParentClaimRef), PeerLineageFailure>,
) -> Option<TraderAtParent> {
    match walked {
        Ok((root, named)) => held_at(
            position,
            root.economic_position(),
            root.economic_root(),
            named,
        )
        .map(TraderAtParent::Held),
        Err(PeerLineageFailure::Invalid(..) | PeerLineageFailure::Quarantined(..)) => {
            Some(TraderAtParent::LineageInvalid)
        }
        Err(
            PeerLineageFailure::Incomplete(..)
            | PeerLineageFailure::Unresolved(..)
            | PeerLineageFailure::CarryRefused(..),
        ) => None,
    }
}

/// What a trader's lineage holds at `position`, from a walk that reached
/// `root_position`: the claim `named` final there and the `root` it
/// installed. A walk that reached another position holds nothing at this
/// one.
fn held_at(
    position: u64,
    root_position: u64,
    root: D32,
    named: ParentClaimRef,
) -> Option<ResolvedParent> {
    (root_position == position).then_some(ResolvedParent {
        economic_position: position,
        selected_root: root,
        named,
    })
}

/// Resolves another trader's conditional position for a one-hop check of that
/// trader's step (DSM Amendment A14, SoFi Amendment S15):
/// Core's own verdict over SoFi's public objects for that position alone.
pub struct PeerPositionResolver<'a, R: SofiReads + ?Sized> {
    pub reads: &'a R,
    /// The network's pinned set, over which the position's cells are routed.
    pub members: &'a StorageSetMembers,
    pub set_id: D32,
    pub network_id: &'a [u8],
    /// The outcome programs the verifier walking the lineage runs (SoFi
    /// Amendment S22): a position whose leg releases a computed escrow vault
    /// is resolved under the same registry, never under an empty one.
    pub programs: &'a ProgramRegistry,
}

impl<R: SofiReads + ?Sized> crate::economic::peer_lineage::ConditionalPositionResolver
    for PeerPositionResolver<'_, R>
{
    fn resolve(
        &self,
        previous: &crate::economic::lineage::ValidatedEconomicRoot,
        parent: &ParentClaimRef,
        held: &SofiResolutionClaim,
    ) -> Result<
        (
            crate::economic::lineage::ValidatedEconomicRoot,
            AcceptedClaim,
        ),
        PeerLineageFailure,
    > {
        let advanced = self
            .after(previous, parent)
            .peer_position(previous, parent, held)?;
        Ok((advanced.root, advanced.claim))
    }

    fn resolve_read(
        &self,
        previous: &crate::economic::lineage::ValidatedEconomicRoot,
        parent: &ParentClaimRef,
        held: &SofiResolutionClaim,
    ) -> Result<
        (
            crate::economic::lineage::ValidatedEconomicRoot,
            AcceptedClaim,
            Option<PositionReading>,
        ),
        PeerLineageFailure,
    > {
        let (advanced, reading) = self
            .after(previous, parent)
            .peer_position_read(previous, parent, held)?;
        Ok((advanced.root, advanced.claim, Some(reading)))
    }

    fn replay(
        &self,
        previous: &crate::economic::lineage::ValidatedEconomicRoot,
        parent: &ParentClaimRef,
        held: &SofiResolutionClaim,
    ) -> Result<ResolvedAdvance, PeerLineageFailure> {
        self.after(previous, parent)
            .own_position_replayed(previous, parent, held)
    }
}

impl<R: SofiReads + ?Sized> PeerPositionResolver<'_, R> {
    /// A verifier of the position after `previous`.
    fn after(
        &self,
        previous: &crate::economic::lineage::ValidatedEconomicRoot,
        parent: &ParentClaimRef,
    ) -> Verifier<'_, R> {
        // The walk authenticated `q − 1` itself: `parent` is the claim it
        // accepted there and `previous` the root it holds — for a SoFi
        // position, the root that resolution selected. What a `P` at `q`
        // names as its parent is compared against exactly that (§6.62).
        let resolved = Some(ResolvedParent {
            economic_position: previous.economic_position(),
            selected_root: previous.economic_root(),
            named: *parent,
        });
        Verifier::new(
            self.reads,
            self.members,
            self.set_id,
            self.network_id,
            resolved,
            AcceptedGeneses::default(),
        )
        .with_programs(self.programs.clone())
    }
}

impl<R: SofiReads + ?Sized> Verifier<'_, R> {
    /// Advance ANOTHER trader's lineage through its SoFi position `q`, whose
    /// root cell holds the conditional claim `held` (SoFi Amendment S15; P15-9:
    /// a peer walk passes a resolved position).
    ///
    /// The same stages the trader's own device runs for its own position, over
    /// this verifier's reads: the registration from the position pair, `P` by
    /// its id, the exercise read back from the first leg's cell, each vault's
    /// canonical chain, and the facts Core establishes over them. The ladder
    /// then runs inside [`advance_peer_resolved`]. `held` counts only as the
    /// claim `(P, F)` derive: its two roots are the ones the resolution chooses
    /// between, or the position is Invalid.
    ///
    /// `previous` is the root the walk validated at `p`; `parent` is the claim
    /// the walk accepted there; `self.parent` is the walk's own resolution of
    /// `p` when `p` was itself a SoFi position. A read not in hand is
    /// `Incomplete`, facts that do not decide `q` yet are `Unresolved`, and
    /// only a verified contradiction is `Invalid`.
    pub fn peer_position(
        &self,
        previous: &crate::economic::lineage::ValidatedEconomicRoot,
        parent_claim: &ParentClaimRef,
        held: &SofiResolutionClaim,
    ) -> Result<PeerResolvedAdvance, PeerLineageFailure> {
        Ok(self.peer_position_read(previous, parent_claim, held)?.0)
    }

    /// [`Self::peer_position`], with what its native resolution read handed
    /// back beside the advance ([`PositionReading`]): the same reads, in the
    /// same order, and the same answer. What a conditional carry of the
    /// position is bound to (`payer_carry::bind_to_conditional`).
    pub fn peer_position_read(
        &self,
        previous: &crate::economic::lineage::ValidatedEconomicRoot,
        parent_claim: &ParentClaimRef,
        held: &SofiResolutionClaim,
    ) -> Result<(PeerResolvedAdvance, PositionReading), PeerLineageFailure> {
        let facts = self.position_facts(previous, held)?;
        let advanced = advance_peer_resolved(
            previous,
            &facts.precommit,
            &facts.fulfillment,
            parent_claim,
            &facts.established,
        )
        .map_err(|e| advance_failure(held.position, e))?;
        Ok((advanced, facts.reading))
    }

    /// The trader's OWN position `q`, replayed by a wallet restored from its
    /// phrase (DSM Amendment A40): the same stages and the same facts as
    /// [`Self::peer_position`], and what the realization installed, derived as
    /// the trader's device derived it ([`advance_own_replayed`]).
    pub fn own_position_replayed(
        &self,
        previous: &crate::economic::lineage::ValidatedEconomicRoot,
        parent_claim: &ParentClaimRef,
        held: &SofiResolutionClaim,
    ) -> Result<ResolvedAdvance, PeerLineageFailure> {
        let facts = self.position_facts(previous, held)?;
        advance_own_replayed(
            previous,
            &facts.precommit,
            &facts.fulfillment,
            parent_claim,
            &facts.established,
        )
        .map_err(|e| advance_failure(held.position, e))
    }

    /// What a verifier establishes of a trader's position `q`, whose root
    /// cell holds `held`, over its own reads: `P`, the registered `F` and the
    /// facts the ladder decides over.
    fn position_facts(
        &self,
        previous: &crate::economic::lineage::ValidatedEconomicRoot,
        held: &SofiResolutionClaim,
    ) -> Result<PositionFacts, PeerLineageFailure> {
        use PeerLineageFailure::{Incomplete, Invalid, Unresolved};
        let q = held.position;
        let read = |e: VerifierFailure| Incomplete(format!("position {q}: {e}"));

        // The registration, from the pair (R10). The claim final at the root
        // cell names one fulfillment; the pair must hold that one registered.
        let registration = self
            .read_registration(&held.genesis, &held.device_id, q, &previous.economic_root())
            .map_err(read)?
            .map_err(|missing| {
                Incomplete(format!("position {q}: the registration: {missing:?}"))
            })?;
        let fulfillment = match registration.registration() {
            Registration::Registered(signed)
                if derive::fulfillment_id(&signed.body) == held.fulfillment_id =>
            {
                signed.clone()
            }
            other => {
                return Err(Unresolved(format!(
                    "position {q}: the pair does not hold the registered fulfillment the root \
                     cell's claim names ({other:?})"
                )))
            }
        };
        let precommit = match self
            .reads
            .precommit(fulfillment.body.precommit_id())
            .map_err(|e| read(e.into()))?
        {
            Resolved::Kept(precommit) => precommit,
            Resolved::None | Resolved::Unavailable => {
                return Err(Incomplete(format!(
                    "position {q}: the precommit the fulfillment names is not in hand"
                )))
            }
        };
        // `held` counts only as the claim (P, F) derive (Amendment S15).
        // Registration pairs the cells by `FulfillmentId(F)` from their bytes
        // alone (Amendment S20), so the body is compared here, where `P` is in
        // hand: a claim naming F with another body is not F's `C_q`, and the
        // position is Invalid for the trader's lineage. A final value is the
        // cell's only one, so once they agree its two roots are the ones the
        // resolution chooses between.
        if derive::resolution_claim(&precommit, &fulfillment.body) != *held {
            return Err(Invalid(format!(
                "position {q}: the claim at K_root(q) names the fulfillment, but it is not the \
                 claim its P and F derive"
            )));
        }

        // The exercise, read back from the first leg's cell.
        let first = precommit
            .legs()
            .first()
            .ok_or_else(|| Invalid(format!("position {q}: P names no leg")))?;
        let attempt = fulfillment
            .body
            .attempts()
            .iter()
            .find(|a| a.vault_id == first.vault_id)
            .map(|a| a.attempt)
            .ok_or_else(|| {
                Invalid(format!(
                    "position {q}: F names no attempt for P's first leg"
                ))
            })?;
        let in_cell = self
            .read_attempt_cell(&first.vault_id, &first.parent_root, attempt)
            .map_err(read)?
            .map_err(|missing| {
                Incomplete(format!("position {q}: the first leg's cell: {missing:?}"))
            })?;
        // The cell-entry id of the exact bytes the cell holds: what a
        // conditional carry names as the exercise.
        let in_cell_entry = in_cell.value().map(crate::storage_cell::entry_digest);
        let (exercise, exercise_entry) = match (in_cell.into_exercise(), in_cell_entry) {
            (Some(exercise), entry)
                if derive::fulfillment_id(&exercise.fulfillment().body) == held.fulfillment_id =>
            {
                (exercise, entry)
            }
            // Another exercise holds the key F names, or none does yet: the
            // position's own exercise is rebuilt from its public objects, and
            // the ladder decides over it exactly as over the exercise in hand
            // (SoFi Amendment S25).
            (Some(..) | None, _) => match self
                .rebuild_exercise(&precommit, &fulfillment)
                .map_err(read)?
            {
                Ok(rebuilt) => (rebuilt, None),
                Err(missing) => {
                    return Err(Incomplete(format!(
                        "position {q}: its exercise is not rebuilt from public objects yet: \
                         {missing:?}"
                    )))
                }
            },
        };

        // Each vault's canonical chain as far as the parent the leg names,
        // and the facts over them.
        let mut chains: BTreeMap<D32, VaultChain> = BTreeMap::new();
        for leg in precommit.legs() {
            if let std::collections::btree_map::Entry::Vacant(slot) = chains.entry(leg.vault_id) {
                slot.insert(
                    self.chain_until(&leg.vault_id, &leg.parent_root)
                        .map_err(read)?,
                );
            }
        }
        let (established, release) = self
            .establish_own_read(&chains, &exercise, &registration)
            .map_err(read)?
            .map_err(|why| match why {
                NotEstablished::Registration(..)
                | NotEstablished::ConformanceEvidence(..)
                | NotEstablished::RouteEvidence(..)
                | NotEstablished::AttemptCell { .. }
                | NotEstablished::VerdictCell { .. }
                | NotEstablished::StartCell { .. } => {
                    Incomplete(format!("position {q}: the facts: {why:?}"))
                }
                NotEstablished::ParentUnresolved { .. }
                | NotEstablished::AttemptLiveness { .. }
                | NotEstablished::OutcomeProgramNotRegistered { .. }
                | NotEstablished::NotThisExercise(..) => {
                    Unresolved(format!("position {q}: the facts: {why:?}"))
                }
            })?;
        // Each leg's vault's creation as the owner's verified carry names it:
        // the statement the genesis this verifier accepted for the leg holds,
        // from the geneses it already accepted building the chains above
        // (nothing is read for it); none for a leg whose genesis it holds
        // without one.
        let creations = {
            let memo = self.accepted.lock().map_err(|e| {
                Incomplete(format!("position {q}: the accepted geneses: {e}"))
            })?;
            precommit
                .legs()
                .iter()
                .map(|leg| {
                    accepted_for(&*memo, &leg.vault_id)
                        .and_then(|genesis| genesis.owner_statement().copied())
                })
                .collect()
        };
        Ok(PositionFacts {
            reading: PositionReading {
                exercise_entry,
                parent: *precommit.parent_claim_ref(),
                release,
                creations,
            },
            precommit,
            fulfillment: fulfillment.body,
            established,
        })
    }
}

/// A Release's cell read, and the computed terms it was read under (none for
/// a signed escrow vault's verdict cell).
type ReleaseCells = (EscrowCellRead, Option<super::wire::ComputedEscrowTerms>);

/// What [`Verifier::position_facts`] establishes of one position.
struct PositionFacts {
    precommit: TraderPrecommitBody,
    fulfillment: TraderFulfillmentBody,
    established: Established,
    reading: PositionReading,
}

/// What native resolution read of a conditional position while it resolved
/// it, handed back as data ([`Verifier::peer_position_read`]): nothing here is
/// read for it, and nothing decides on it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PositionReading {
    /// The cell-entry id (`storage_cell::entry_digest`) of the exact bytes
    /// of the exercise the first leg's attempt cell holds, when resolution
    /// stood on that exercise; none when it stood on one rebuilt from public
    /// objects (SoFi Amendment S25).
    pub exercise_entry: Option<D32>,
    /// The parent `P` names, as Core decoded it from `P`.
    pub parent: ParentClaimRef,
    /// For a Release, what its vault's cells read.
    pub release: Option<ReleaseReading>,
    /// Per leg of `P`, in `P`'s order, the step statement `T` of the leg's
    /// vault's creation the genesis resolution stood on holds (the anchors of
    /// the owner's carry Core accepted the creation through); none for a leg
    /// whose genesis holds none.
    pub creations: Vec<Option<D32>>,
}

/// What a Release's cells read when native resolution stood on them: the
/// release's vault and outcome, the read of the cell its vault's kind binds
/// it to (the verdict cell, or the start and match cells), and for a
/// computed escrow vault the terms its accepted genesis commits, which the
/// cells were read under.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseReading {
    pub vault_id: D32,
    pub outcome: Vec<u8>,
    pub read: EscrowCellRead,
    pub computed_terms: Option<super::wire::ComputedEscrowTerms>,
}

impl ReleaseReading {
    /// A Release's reading out of `read`, the reads its facts stood on; none
    /// for a swap or a close.
    fn of(settlement: &SettlementBody, read: LegsRead) -> Option<Self> {
        match (settlement, read.verdict) {
            (
                SettlementBody::Release {
                    vault_id, outcome, ..
                },
                Some(cells),
            ) => Some(Self {
                vault_id: *vault_id,
                outcome: outcome.clone(),
                read: cells,
                computed_terms: read.computed_terms,
            }),
            _ => None,
        }
    }
}

/// Why the advance at `q` refused, as a walk of the trader's lineage reads it.
fn advance_failure(q: u64, e: AdvanceError) -> PeerLineageFailure {
    use PeerLineageFailure::{Invalid, Unresolved};
    match e {
        // Complete facts the ladder does not resolve yet, or facts read at
        // a cell some other exercise holds: nothing is known wrong.
        AdvanceError::FactsIncomplete(..) | AdvanceError::FactsAreNotThisOperation { .. } => {
            Unresolved(format!("position {q}: {e}"))
        }
        AdvanceError::LineageIsTerminal
        | AdvanceError::PositionIsNotSuccessor { .. }
        | AdvanceError::PreRootIsNotThePredecessor { .. }
        | AdvanceError::ParentClaimMismatch
        | AdvanceError::RefutedYetNotTerminal
        | AdvanceError::CreditsNotDerivable
        | AdvanceError::TokenNotAdopted { .. }
        | AdvanceError::BalancesNotDerivable(..)
        | AdvanceError::VaultStatesNotDerivable(..)
        | AdvanceError::PreimageIsNotThisOperation { .. }
        | AdvanceError::Counter(..) => Invalid(format!("position {q}: {e}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// SoFi Amendment S16: another trader's conditional parent resolves only
    /// to the position `P` names, held by the fulfillment `P` names.
    /// SoFi Amendment S43: a vault has one accepted genesis, found by the
    /// vault alone; another vault finds nothing.
    #[test]
    fn an_accepted_genesis_is_found_by_its_vault() {
        let (vault, other) = ([0x5A; 32], [0x5B; 32]);
        let mut memo = BTreeMap::new();
        memo.insert((vault, genesis_evidence(b"the genesis bytes")), "verdict");
        memo.insert(
            ([0x5C; 32], genesis_evidence(b"another")),
            "another vault's",
        );
        assert_eq!(accepted_for(&memo, &vault), Some(&"verdict"));
        assert_eq!(accepted_for(&memo, &other), None);
    }

    /// Pre-audit 12f, SoFi Amendment S13: the walk's verdict reaches the
    /// facts as what it is. A lineage the walk establishes Invalid at or
    /// before `p`, or quarantines for a divergent register cell, holds
    /// nothing at `p`, ever; evidence not in hand and a position the walk
    /// cannot pass yet establish nothing; a walk that holds a claim at `p`
    /// holds it there and nowhere else. On the old code every failure read as
    /// no parent, so a key held on an invalid lineage waited forever.
    #[test]
    fn the_walks_verdict_on_a_traders_lineage_reaches_the_facts() {
        use crate::economic::provenance::PeerLineageFailure as F;
        for verdict in [
            F::Invalid("a step's witness does not fold".to_string()),
            F::Quarantined("two claims hold the register cell".to_string()),
        ] {
            assert_eq!(
                trader_at_parent(7, Err(verdict)),
                Some(TraderAtParent::LineageInvalid)
            );
        }
        for pending in [
            F::Incomplete("the register cell is not decided yet".to_string()),
            F::Unresolved("a conditional position has not resolved".to_string()),
        ] {
            assert_eq!(trader_at_parent(7, Err(pending)), None);
        }
        let named = ParentClaimRef::SingleRoot {
            claim_ref: [0xC7; 32],
        };
        let at = |position| {
            ValidatedEconomicRoot::rehydrate_from_admitted_store(
                crate::economic::lineage::AdmittedEconomicPosition::SingleRoot {
                    economic_position: position,
                    economic_root: [0x77; 32],
                    claim_ref: [0xC7; 32],
                },
            )
            .expect("an ordinary admitted position")
        };
        assert_eq!(
            trader_at_parent(7, Ok((at(7), named))),
            Some(TraderAtParent::Held(ResolvedParent {
                economic_position: 7,
                selected_root: [0x77; 32],
                named,
            }))
        );
        assert_eq!(trader_at_parent(7, Ok((at(6), named))), None);
    }

    /// What a walk holds counts only at the position it reached: there it is
    /// the claim final at `K_root(p)` and its root, whichever kind of claim
    /// that is, for the facts to compare with what `P` names (§6.62); a walk
    /// that reached another position holds nothing at `p`.
    #[test]
    fn what_a_walk_holds_counts_only_at_the_position_it_reached() {
        let (position, root) = (7, [0x77; 32]);
        for named in [
            ParentClaimRef::Conditional {
                fulfillment_id: [0xF7; 32],
            },
            ParentClaimRef::SingleRoot {
                claim_ref: [0xC7; 32],
            },
        ] {
            assert_eq!(
                held_at(position, position, root, named),
                Some(ResolvedParent {
                    economic_position: position,
                    selected_root: root,
                    named,
                })
            );
            assert_eq!(
                held_at(position, position + 1, root, named),
                None,
                "the root of another position"
            );
        }
    }
}
