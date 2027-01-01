// SPDX-License-Identifier: Apache-2.0

//! Section 17.5, rebuild step R11: the exercise, and what counts at a
//! successor key.
//!
//! The value written to each successor key of a route is one canonical
//! object, [`SofiExercise`], carrying the signed envelope of `F`, the
//! trader's signed `C_q`, the signed envelope of `P`, `P(E)`, every `G_j` and
//! every closure object, and, for a swap, the proof record of each leg's
//! new generation (SoFi Amendment S36 as amended 2026-12-04:
//! `sofi::vault_proof`). At the key
//! `K^(a)` of vault `v` at parent `R_n`, the value that counts is the first
//! exercise at the leader whose `F` names `(v, a)` in its attempts and whose
//! `P` names `(v, R_n)` in its legs — everything else at the key counts as
//! nothing (P1, OnlyExercisesCount). An exercise cannot exist unless the
//! trader exercised, because it carries `F`, which only the trader can sign;
//! everything else in it is bound to `F` by hashed preimages; and it names
//! its own attempt, so it cannot count at another key. A swap whose record
//! of a leg is missing, does not verify, or is the record of another header
//! than the one its own `P`, `F` and `E` name is not an exercise: it holds
//! no key, takes no leader link's place and stands in no other trade's way.
//!
//! Recognition establishes that the bytes ARE an exercise naming the key. It
//! is not validation: whether the route it carries realizes is the ladder's
//! question (rebuild step R12), answered from the same bytes.

use crate::route_chain::{
    completion_proof, evaluate, CellError, CellEvidence, CellFact, CellReading, CompletionProof,
    Missing, RoutedCell,
};
use super::conformance::closure_object_verifies;
use super::derive;
use super::publication::{recognize_policy_fulfillment, Publication, Signed};
use super::vault_proof::{check_records, CheckedRecord, LegRecords, VaultHeader};
use super::signature::authorize;
use super::wire::{
    AuthorizedSofiResolutionClaim, DlvPolicyFulfillmentBody, SettlementBody, SettlementPreimage,
    SofiExercise, TraderFulfillmentBody, TraderPrecommitBody, ValidationRef,
};

type D32 = [u8; 32];

/// An exercise whose bytes rebuilt into the objects it carries, bound to one
/// another: `F` is `P`'s, signed under `P`'s key, and proves `P`'s device,
/// so the pair is what `K_root(q)` holds (SoFi Amendment S40), `P(E)` recomputes
/// `P`'s `E`, the witnesses are the set `F` commits, the closure carries
/// one object per reference in `𝒞_E^pre`, and a swap carries, for each leg
/// of `P`, a record whose header is the leg's own (its vault, its parent
/// root, the key `F`'s attempt derives there, and `E`), all of them records
/// of the exercise's one proof, which Core verified (SoFi Amendment S45),
/// and that proof states this trader's own position: `C_q` its claim, `P`'s
/// void root before it and `P`'s realize root after.
/// [`recognize_exercise`] is its only
/// constructor and the fields are read-only, so every one of these bindings
/// holds for every value of the type.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecognizedExercise {
    fulfillment: Signed<TraderFulfillmentBody>,
    precommit: TraderPrecommitBody,
    preimage: SettlementPreimage,
    witnesses: Vec<DlvPolicyFulfillmentBody>,
    closure: Vec<Vec<u8>>,
    external_commitment: D32,
    records: Vec<CheckedRecord>,
    bytes: Vec<u8>,
}

impl RecognizedExercise {
    /// The verified proof record of `vault_id`'s new generation: one per leg
    /// of a swap, none of a close or a release.
    pub fn record_of(&self, vault_id: &D32) -> Option<&CheckedRecord> {
        self.records
            .iter()
            .find(|record| record.header().vault_id == *vault_id)
    }

    /// Every verified proof record the exercise carries, in `P`'s leg order.
    pub fn records(&self) -> &[CheckedRecord] {
        &self.records
    }

    /// The trader's carry at `q` were this trade realized: the exercise's one
    /// proof, as a register publishes a carry (`economic::payer_carry`). None
    /// for an exercise rebuilt from published objects alone.
    pub fn realized_carry(&self) -> Option<Vec<u8>> {
        self.records.first().map(CheckedRecord::carry_record)
    }

    /// The exact bytes recognized: what a writer carries to every leg key its
    /// `F` names.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// `F`, signed.
    pub fn fulfillment(&self) -> &Signed<TraderFulfillmentBody> {
        &self.fulfillment
    }

    /// `P`.
    pub fn precommit(&self) -> &TraderPrecommitBody {
        &self.precommit
    }

    /// `P(E)`.
    pub fn preimage(&self) -> &SettlementPreimage {
        &self.preimage
    }

    /// The closure objects as carried, in reference order.
    pub fn closure(&self) -> &[Vec<u8>] {
        &self.closure
    }

    /// `E`, as `P` commits it and `P(E)` recomputes it.
    pub fn external_commitment(&self) -> &D32 {
        &self.external_commitment
    }

    /// `FulfillmentId(F)`: what a successor key's holder is named by (SoFi
    /// Amendment S51). It fixes `P`, and so `E`; two fulfillments of one `P`
    /// are two holders.
    pub fn fulfillment_id(&self) -> D32 {
        derive::fulfillment_id(&self.fulfillment.body)
    }

    /// The closure objects this exercise carries, each under the reference
    /// in `𝒞_E^pre` it answers: the exercise carries them in reference order
    /// (Section 17.5), and recognition requires one per reference. Nothing is
    /// trusted because it is here: Core re-derives every reference from the
    /// bytes it is handed.
    pub fn closure_objects(&self) -> std::collections::BTreeMap<ValidationRef, Vec<u8>> {
        self.preimage
            .settlement()
            .closure()
            .refs()
            .iter()
            .copied()
            .zip(self.closure.iter().cloned())
            .collect()
    }
}

/// Why an exercise could not be built from its objects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExerciseBuildError {
    /// A leg of `P` has no canonical leg in `P(E)`, so its witness does not
    /// derive.
    Witnesses(String),
    /// The evidence holds no bytes for a closure reference.
    Closure(ValidationRef),
    /// An object has no canonical encoding.
    Wire(String),
}

impl core::fmt::Display for ExerciseBuildError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Witnesses(why) => write!(f, "witnesses: {why}"),
            Self::Closure(reference) => write!(f, "closure: no object for {reference:?}"),
            Self::Wire(why) => write!(f, "wire: {why}"),
        }
    }
}

impl std::error::Error for ExerciseBuildError {}

/// The exercise of a position, from its objects: `F` in its envelope, `P`
/// bare (SoFi Amendment S40), `P(E)`, the canonical witnesses derived from `P` and the
/// shadows `P(E)` commits, every closure object in reference order from
/// the evidence its conformance is decided on, and `records`, the record of
/// each leg in `P`'s leg order with the one proof of them all
/// (`vault_proof::LegSteps::prove`), neither for an exercise rebuilt from
/// published objects alone. A function of public objects
/// (SoFi Amendment S25): whoever builds it — the trader writing its legs, or
/// a verifier whose key another exercise holds — builds the same exercise.
pub fn exercise_from_objects(
    objects: &super::resolve::ExerciseObjects<'_>,
    evidence: &super::conformance::ConformanceEvidence,
    records: LegRecords,
) -> Result<SofiExercise, ExerciseBuildError> {
    let wire = |e: &dyn core::fmt::Display| ExerciseBuildError::Wire(e.to_string());
    let canonical = derive::canonical_legs(objects.preimage)
        .map_err(|e| ExerciseBuildError::Witnesses(e.to_string()))?;
    let shadows: Vec<[u8; 32]> = objects
        .precommit
        .legs()
        .iter()
        .map(|leg| {
            canonical
                .iter()
                .find(|l| l.vault_id == leg.vault_id)
                .map(|l| l.shadow_core)
                .ok_or_else(|| {
                    ExerciseBuildError::Witnesses("a leg P(E) does not derive".to_string())
                })
        })
        .collect::<Result<_, _>>()?;
    let witnesses: Vec<Vec<u8>> =
        super::conformance::derive_policy_fulfillments(objects.precommit, &shadows)
            .map_err(|e| ExerciseBuildError::Witnesses(format!("{e:?}")))?
            .iter()
            .map(DlvPolicyFulfillmentBody::encode)
            .collect();
    let mut closure = Vec::new();
    for reference in objects.preimage.settlement().closure().refs() {
        let bytes = evidence
            .closure
            .get(reference)
            .ok_or(ExerciseBuildError::Closure(*reference))?;
        closure.push(bytes.clone());
    }
    SofiExercise::new(
        Publication::Fulfillment {
            body: objects.fulfillment,
            signature: objects.fulfillment_signature,
        }
        .object_bytes()
        .map_err(|e| wire(&e))?,
        Publication::Precommit(objects.precommit)
            .object_bytes()
            .map_err(|e| wire(&e))?,
        objects.preimage.encode().map_err(|e| wire(&e))?,
        witnesses,
        closure,
        records.records,
        records.proof,
    )
    .map_err(|e| wire(&e))
}

/// Rebuild the objects an exercise carries and check their binding to one
/// another. `None` for bytes that are not one exercise of one operation. A
/// swap without the verified proof record of every leg is not one: this is
/// what every read of a vault's key recognizes with.
pub fn recognize_exercise(bytes: &[u8]) -> Option<RecognizedExercise> {
    if let Some(recognized) = recognized_before(bytes) {
        return Some(recognized);
    }
    let recognized = recognize(bytes, Records::Carried)?;
    keep_recognized(bytes, &recognized);
    Some(recognized)
}

/// The exercises this process recognized last, each with its exact bytes.
/// Recognition is a function of the bytes alone, and one operation reads the
/// same exercise at every key it names: a trader's own swap was recognized
/// when it was built, when its first key was read back, once for each leg,
/// and once for each header pointer, every time verifying each leg's proof
/// and `F`'s signature again (about 0.4 s a time on a Galaxy A16, measured
/// 2026-12-08). Bytes that compare equal to bytes already recognized are the
/// same exercise, so the objects recognized then are handed back. Only
/// recognized bytes are kept, matched whole, never by a digest: bytes that
/// differ anywhere are recognized from scratch.
static RECOGNIZED: parking_lot::Mutex<Vec<(Vec<u8>, RecognizedExercise)>> =
    parking_lot::Mutex::new(Vec::new());

/// How many recognized exercises are kept: an operation's own, and the
/// newest operation of each vault a quote or a walk reads beside it. An
/// exercise is under a megabyte.
const RECOGNIZED_KEPT: usize = 16;

fn recognized_before(bytes: &[u8]) -> Option<RecognizedExercise> {
    let kept = RECOGNIZED.lock();
    kept.iter()
        .find(|(held, _)| held.as_slice() == bytes)
        .map(|(_, recognized)| recognized.clone())
}

fn keep_recognized(bytes: &[u8], recognized: &RecognizedExercise) {
    let mut kept = RECOGNIZED.lock();
    if kept.iter().any(|(held, _)| held.as_slice() == bytes) {
        return;
    }
    if kept.len() == RECOGNIZED_KEPT {
        kept.remove(0);
    }
    kept.push((bytes.to_vec(), recognized.clone()));
}

/// The objects of a position a verifier rebuilt from what is published
/// (SoFi Amendment S25), to establish the facts of a trade whose key another
/// exercise holds. It carries no proof record and proves no step, so it is
/// never what a key holds: bytes read from a key go through
/// [`recognize_exercise`]. A rebuilt exercise that carries records is
/// refused.
pub(crate) fn recognize_rebuilt(bytes: &[u8]) -> Option<RecognizedExercise> {
    recognize(bytes, Records::None)
}

/// Whether the exercise recognized is read from a key, where a swap carries
/// its records, or rebuilt from published objects, where it carries none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Records {
    Carried,
    None,
}

fn recognize(bytes: &[u8], carried: Records) -> Option<RecognizedExercise> {
    let exercise = SofiExercise::decode(bytes).ok()?;
    // F and P are the trade's one authorization (SoFi Amendment S40),
    // recognized exactly as K_root(q) recognizes them: F names this P, is
    // signed under the key P commits, and that key with F's AttA derives the
    // device P names. The pair is what K_root(q) holds, so whatever holds a
    // vault key carries everything a relayer needs to register its F, and a
    // trader that withholds its pair cannot hold the key forever.
    let authorized = match authorize(exercise.fulfillment(), exercise.precommit()) {
        Ok(authorized) => authorized,
        Err(why) => {
            log::info!("[sofi exercise] not an exercise: {why}");
            return None;
        }
    };
    let pid = derive::precommit_id(&authorized.precommit);
    let fulfillment = authorized.fulfillment;
    let precommit = authorized.precommit;
    // The exercise's F and P are the value a relayer writes at `K_root(q)`
    // (`0x007A`, SoFi Amendment S40).
    let held = match AuthorizedSofiResolutionClaim::new(
        exercise.fulfillment().to_vec(),
        exercise.precommit().to_vec(),
    ) {
        Ok(held) => held,
        Err(why) => {
            log::info!("[sofi exercise] not an exercise: its F and P are no K_root value: {why}");
            return None;
        }
    };
    let preimage = SettlementPreimage::decode(exercise.preimage()).ok()?;
    let e = derive::recompute_e(&preimage).ok()?;
    if e != *precommit.external_commitment() {
        return None;
    }
    // The witnesses are P's own, one per leg in leg order, and together they
    // are exactly the set F commits.
    if exercise.witnesses().len() != precommit.legs().len() {
        return None;
    }
    let mut witnesses = Vec::with_capacity(exercise.witnesses().len());
    let mut ids = Vec::with_capacity(exercise.witnesses().len());
    for (leg, w) in precommit.legs().iter().zip(exercise.witnesses()) {
        let (id, body) = recognize_policy_fulfillment(w)?;
        if body.precommit_id != pid
            || body.external_commitment != e
            || body.vault_id != leg.vault_id
            || body.parent_root != leg.parent_root
        {
            return None;
        }
        ids.push(id);
        witnesses.push(body);
    }
    ids.sort();
    if fulfillment.body.policy_fulfillment_set() != ids.as_slice() {
        return None;
    }
    // The closure is bound to `F` through `E` too (§17.5): each object is the
    // one its reference in `𝒞_E^pre` names, by the rule conformance item 8
    // decides it by. Bytes carrying any other object are not this
    // exercise, so they hold no key and can never stand where it should.
    let refs = preimage.settlement().closure().refs();
    if exercise.closure().len() != refs.len() {
        return None;
    }
    for (reference, bytes) in refs.iter().zip(exercise.closure()) {
        if !closure_object_verifies(reference, bytes).is_some_and(|verifies| verifies) {
            return None;
        }
    }
    // An exercise carries the record of each leg's new generation, a
    // swap's, a close's or a release's, since each changes the vault's
    // authenticated state, and the one proof of them all (SoFi Amendment
    // S45). Each is the record of the header this exercise's own objects
    // name: the leg's vault and parent root from `P`, the key `F`'s attempt
    // derives there, `E` as `P(E)` recomputes it, and the op digest the
    // settlement names (a release's verdict cell and outcome; none for a
    // swap or a close). The root and the generation are the record's, held
    // to Core's own fold where the consumption is judged. Nothing of the
    // header is a hash of these bytes or of the proof, so neither commits
    // the other.
    let records = if carried == Records::None {
        if !exercise.records().is_empty() {
            return None;
        }
        Vec::new()
    } else {
        if exercise.records().len() != precommit.legs().len() {
            return None;
        }
        let op_digest = econ_vault_step::reference::op_digest(match preimage.settlement() {
            SettlementBody::Release {
                verdict_cell,
                outcome,
                ..
            } => Some((verdict_cell, outcome.as_slice())),
            SettlementBody::Swap { .. } | SettlementBody::Close { .. } => None,
        });
        // The proof is verified once, for every leg's record and for the
        // trader's position.
        let checked = match check_records(exercise.records(), exercise.proof()) {
            Ok(checked) => checked,
            Err(why) => {
                log::info!("[sofi exercise] not an exercise: its records are refused: {why}");
                return None;
            }
        };
        // The position the proof states is this trade's: `C_q`, the very `F`
        // and `P` in hand, the claim of `P`'s trader at `q`, from the root
        // `P` was built on to the one it realizes. The trade the proof opened
        // is therefore this one, and its trader could pay for it.
        let position = &checked.position;
        if position.claim != crate::storage_cell::entry_digest(&held.encode())
            || position.genesis != *precommit.genesis()
            || position.device != *precommit.device_id()
            || position.position != fulfillment.body.position()
            || position.register_set != *precommit.storage_set_id()
            || position.root_prev != *precommit.void_root()
            || position.root != *precommit.realize_root()
        {
            log::info!("[sofi exercise] not an exercise: its proof is of another position");
            return None;
        }
        let records = checked.records;
        for (leg, record) in precommit.legs().iter().zip(&records) {
            let attempt = fulfillment
                .body
                .attempts()
                .iter()
                .find(|a| a.vault_id == leg.vault_id)?
                .attempt;
            let named = VaultHeader {
                vault_id: leg.vault_id,
                parent_root: leg.parent_root,
                root: record.header().root,
                generation: record.header().generation,
                cell_key: derive::successor_attempt_key(&leg.vault_id, &leg.parent_root, attempt),
                settlement: e,
            };
            if record.header().commitment() != named.commitment()
                || *record.op_digest() != op_digest
            {
                return None;
            }
        }
        records
    };
    Some(RecognizedExercise {
        fulfillment,
        precommit,
        preimage,
        witnesses,
        closure: exercise.closure().to_vec(),
        external_commitment: e,
        records,
        bytes: bytes.to_vec(),
    })
}

/// An object naming the successor key `K^(attempt)` of `vault_id` at
/// `parent_root`: an exercise whose `F` names `(vault_id, attempt)` and
/// whose `P` names `(vault_id, parent_root)`. Anything else at the key is
/// nothing — neither a rival nor a winner, however early it arrived.
pub fn exercise_names_key(
    bytes: &[u8],
    vault_id: &D32,
    parent_root: &D32,
    attempt: u64,
) -> Option<RecognizedExercise> {
    let recognized = recognize_exercise(bytes)?;
    let names_attempt = recognized
        .fulfillment
        .body
        .attempts()
        .iter()
        .any(|a| a.vault_id == *vault_id && a.attempt == attempt);
    let names_parent = recognized
        .precommit
        .legs()
        .iter()
        .any(|l| l.vault_id == *vault_id && l.parent_root == *parent_root);
    (names_attempt && names_parent).then_some(recognized)
}

/// The successor key `K^(attempt)` of `vault_id` at `parent_root` as Core
/// derives it (Sections 7.2, 17.5): the key, and the route seeded by
/// `storage_seed(v, R_n)` over the set the vault state commits.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttemptCell {
    vault_id: D32,
    parent_root: D32,
    attempt: u64,
    /// The commitment of the proof accepted with the vault's state at
    /// `parent_root`, when the reader holds it ([`Self::extending`]).
    parent: Option<D32>,
    cell: RoutedCell,
}

impl AttemptCell {
    /// `members` must re-derive `committed_set_id`, the `storage_set_id` of
    /// the vault state at `parent_root`, which the caller validated.
    pub fn new(
        vault_id: &D32,
        parent_root: &D32,
        attempt: u64,
        members: &crate::ccb::StorageSetMembers,
        committed_set_id: &D32,
    ) -> Result<Self, CellError> {
        let cell = RoutedCell::new(
            crate::common::domain_tags::TAG_DSM_SOFI_SUCC_CELL_V2.source_bytes(),
            derive::successor_attempt_key(vault_id, parent_root, attempt),
            &derive::storage_seed(vault_id, parent_root),
            members,
            committed_set_id,
        )?;
        Ok(Self {
            vault_id: *vault_id,
            parent_root: *parent_root,
            attempt,
            parent: None,
            cell,
        })
    }

    /// This cell as its reader holds the vault at the parent root: with the
    /// commitment `parent` of the proof accepted there. A swap is recognized
    /// at the cell only when its own proof names that commitment as the
    /// proof it extends. A swap that extends any other proof, whatever root
    /// it reaches, is unrecognized bytes here: it holds no leader link and
    /// stands in no one's way.
    #[must_use]
    pub fn extending(mut self, parent: &D32) -> Self {
        self.parent = Some(*parent);
        self
    }

    pub fn routed(&self) -> &RoutedCell {
        &self.cell
    }

    /// What a reader keeps of a seat's log at this cell: the copies of
    /// exercises naming its key, the only ones its reading can count
    /// ([`crate::route_chain::recognized_copies`]).
    pub fn keeps(&self) -> impl Fn(&crate::route_chain::RouteEntry) -> bool + Sync + '_ {
        crate::route_chain::recognized_copies(&self.cell, move |bytes| {
            exercise_at(self)(bytes).is_some()
        })
    }
}

/// What the ladder reads at one attempt key (Section 23.1), bound to the key
/// it was read at: the storage fact — open, or which fulfillment's exercise
/// holds the cell and how far its chain has gone — and the exercise holding
/// it, with its exact bytes. Built by [`attempt_resolution`] over the seats'
/// reads and by nothing else, so a leg's cell fact is always one Core
/// evaluated at that very key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttemptCellRead {
    vault_id: D32,
    parent_root: D32,
    attempt: u64,
    fact: CellFact,
    held: Option<(RecognizedExercise, Vec<u8>)>,
}

impl AttemptCellRead {
    pub fn vault_id(&self) -> &D32 {
        &self.vault_id
    }

    pub fn parent_root(&self) -> &D32 {
        &self.parent_root
    }

    pub fn attempt(&self) -> u64 {
        self.attempt
    }

    /// The storage fact at the key.
    pub fn fact(&self) -> CellFact {
        self.fact
    }

    /// The exercise holding the key, if any.
    pub fn exercise(&self) -> Option<&RecognizedExercise> {
        self.held.as_ref().map(|(exercise, _)| exercise)
    }

    /// The exact bytes of the exercise holding the key, if any: what a relay
    /// carries. Never found again by the fulfillment, which names the exercise and not
    /// its bytes.
    pub fn value(&self) -> Option<&[u8]> {
        self.held.as_ref().map(|(_, value)| value.as_slice())
    }

    pub fn into_exercise(self) -> Option<RecognizedExercise> {
        self.held.map(|(exercise, _)| exercise)
    }
}

/// `SuccessorResolution(K)` (Section 23.1) as the ladder reads it: the
/// route-chain reading of an attempt cell over exercises naming its key.
/// What holds the cell is the recognized exercise, identified by the
/// fulfillment it carries (SoFi Amendment S51). A
/// cell whose leader holds no exercise naming the key is `Open`; evidence
/// that does not yet decide the cell is [`Missing`], a network status and
/// never an answer. No key is ever dead.
pub fn attempt_resolution(
    cell: &AttemptCell,
    evidence: &CellEvidence,
) -> Result<AttemptCellRead, Missing> {
    let reading = evaluate(&cell.cell, evidence, exercise_at(cell))?;
    let fact = reading.fact();
    let held = match reading {
        CellReading::Held { object, value, .. } => Some((object, value)),
        CellReading::Open => None,
    };
    Ok(AttemptCellRead {
        vault_id: cell.vault_id,
        parent_root: cell.parent_root,
        attempt: cell.attempt,
        fact,
        held,
    })
}

/// The recognizer of an attempt cell: exercises naming its key, identified
/// by the fulfillment each carries (SoFi Amendment S51). No attempt enters
/// `E`, so one trader can sign two fulfillments of one `P`; named by `E`, the
/// key one of them holds would count for the other.
fn exercise_at(cell: &AttemptCell) -> impl Fn(&[u8]) -> Option<(D32, RecognizedExercise)> + '_ {
    move |bytes| {
        exercise_names_key(bytes, &cell.vault_id, &cell.parent_root, cell.attempt)
            .filter(|x| extends_accepted(x, cell))
            .map(|x| (x.fulfillment_id(), x))
    }
}

/// Whether `exercise` extends the proof accepted at `cell`'s parent root:
/// its record of the vault names that proof's commitment. A reader that
/// holds no accepted proof at the parent root compares nothing.
fn extends_accepted(exercise: &RecognizedExercise, cell: &AttemptCell) -> bool {
    cell.parent
        .zip(exercise.record_of(&cell.vault_id))
        .is_none_or(|(parent, record)| *record.parent_commitment() == parent)
}

/// The completion proof of the exercise final at an attempt cell (storage
/// spec §9; SoFi Amendment S10), with the exercise; `None` while no chain of
/// the exercise holding the cell has three links.
pub fn attempt_completion(
    cell: &AttemptCell,
    evidence: &CellEvidence,
) -> Result<Option<(RecognizedExercise, CompletionProof)>, Missing> {
    completion_proof(&cell.cell, evidence, exercise_at(cell))
}

/// Check `slots`, the completion proof made for the exercise final at an
/// attempt cell, against the reads in `evidence` (storage spec §9): the
/// exercise it proves final there, or `None` when it proves none.
pub fn finalized_exercise(
    cell: &AttemptCell,
    evidence: &CellEvidence,
    slots: &[crate::route_chain::ChainSlot],
) -> Result<Option<RecognizedExercise>, Missing> {
    use crate::route_chain::{check_completion_proof, ProofRefusal};
    let Some(held) = attempt_resolution(cell, evidence)?.into_exercise() else {
        return Ok(None);
    };
    let proof = CompletionProof {
        value: held.bytes().to_vec(),
        slots: slots.to_vec(),
    };
    match check_completion_proof(&cell.cell, evidence, &proof, exercise_at(cell)) {
        Ok(exercise) => Ok(Some(exercise)),
        Err(ProofRefusal::Invalid(..)) => Ok(None),
        Err(ProofRefusal::Missing(missing)) => Err(missing),
    }
}

/// `P` and `F` of the trade a register claim's exact bytes hold; `None` for a
/// claim that is not a trade's.
pub fn trade_of_claim(claim: &[u8]) -> Option<(TraderPrecommitBody, TraderFulfillmentBody)> {
    let Ok(held) = crate::sofi::wire::AuthorizedSofiResolutionClaim::decode(claim) else {
        return None;
    };
    let Ok(precommit) = TraderPrecommitBody::decode(held.precommit()) else {
        return None;
    };
    let (_, fulfillment) = crate::sofi::publication::recognize_fulfillment(held.fulfillment())?;
    Some((precommit, fulfillment.body))
}

// ── the vault's header cell ────────────────────────────────────────────────

/// The header cell of `vault_id`'s chain from `genesis_root`: one cell at
/// `K_hdr(v, R_0)`, routed by `H(vault-header-seed ‖ v)` over the set. The
/// cell is where a reader finds the vault's newest settled operation, and
/// decides nothing: an operation is settled at its own keys, once. It is
/// written here only after it settled, the same bytes, proof record
/// included: by its trader once the realized trade is persisted, owed and
/// retried until the leader takes it (SoFi Amendment S41), or by a relay
/// once every key it names holds it at its leader. One put at the leader;
/// no route chain, read-back or quorum is checked here for a writer.
///
/// The cell is the DLV's (owner, 2026-12-05: "it shouldn't be able to write
/// unless it checks out"). A member keeps a write here only when it is an
/// exercise that recognizes, its signatures and every leg's proof verifying,
/// carrying a record of this vault whose chain starts at `genesis_root`
/// ([`header_write_occupying`]), and only when it extends the member's last
/// entry here: its record's proof extends that entry's proof, or it is a copy
/// of that entry's exercise ([`header_extends`]). So the leader's last entry is the vault's newest
/// state and its proof; a reader takes it and checks nothing further back.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeaderCell {
    vault_id: D32,
    genesis_root: D32,
    cell: RoutedCell,
}

impl HeaderCell {
    pub fn new(
        vault_id: &D32,
        genesis_root: &D32,
        members: &crate::ccb::StorageSetMembers,
        committed_set_id: &D32,
    ) -> Result<Self, CellError> {
        let cell = RoutedCell::new(
            crate::common::domain_tags::TAG_DSM_SOFI_VAULT_HEADER_CELL.source_bytes(),
            derive::vault_header_key(vault_id, genesis_root),
            &derive::vault_header_seed(vault_id),
            members,
            committed_set_id,
        )?;
        Ok(Self {
            vault_id: *vault_id,
            genesis_root: *genesis_root,
            cell,
        })
    }

    pub fn routed(&self) -> &RoutedCell {
        &self.cell
    }

    /// `entry`, the bytes a seat holds at this cell, as an operation of
    /// this vault's chain: a copy of this cell carrying a recognized
    /// exercise with a verified record of the vault from this genesis.
    pub fn operation(&self, entry: &[u8]) -> Option<RecognizedExercise> {
        let entry = crate::route_chain::RouteEntry::decode(entry)?;
        if entry.namespace != self.cell.namespace() || entry.key != *self.cell.key() {
            return None;
        }
        header_exercise(&entry.value, &self.vault_id, &self.genesis_root)
    }
}

/// What a reader read at a vault's header cell: the operations of the vault
/// among the leader's last entries, in the order they arrived there.
#[derive(Debug, Clone)]
pub struct HeaderRead {
    pub operations: Vec<RecognizedExercise>,
}

/// `bytes` as an entry of the header cell of `vault_id`'s chain from
/// `genesis_root`: a recognized exercise carrying a verified record of that
/// vault whose chain starts there.
fn header_exercise(bytes: &[u8], vault_id: &D32, genesis_root: &D32) -> Option<RecognizedExercise> {
    recognize_exercise(bytes).filter(|x| {
        x.record_of(vault_id)
            .is_some_and(|record| record.chain_start() == genesis_root)
    })
}

// ── the DLV's admission at its own cells ───────────────────────────────────

/// Why the DLV does not keep a write at one of its cells.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DlvWriteRefusal {
    /// The bytes are no exercise that recognizes: a signature or a leg's
    /// proof does not verify, or the objects are not bound to one another.
    NotAnExercise,
    /// The exercise names no leg whose cell is this key.
    NotThisCell,
    /// At the header's leader: the record's proof does not extend the proof
    /// of the leader's last entry.
    DoesNotExtend,
}

impl core::fmt::Display for DlvWriteRefusal {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::NotAnExercise => write!(f, "no exercise that recognizes"),
            Self::NotThisCell => write!(f, "the exercise names no leg at this cell"),
            Self::DoesNotExtend => write!(
                f,
                "the record does not extend the proof of the header's last entry"
            ),
        }
    }
}

/// The DLV's admission at a successor key `key`: `bytes` are an exercise
/// that recognizes (its signatures and every leg's proof verify) and one of
/// its legs is the attempt `a` of vault `v` at parent `R` with
/// `K^(a)(v, R) = key`.
pub fn attempt_write_occupying(
    bytes: &[u8],
    key: &D32,
) -> Result<RecognizedExercise, DlvWriteRefusal> {
    let x = recognize_exercise(bytes).ok_or(DlvWriteRefusal::NotAnExercise)?;
    let names = x.fulfillment.body.attempts().iter().any(|a| {
        x.precommit.legs().iter().any(|l| {
            l.vault_id == a.vault_id
                && derive::successor_attempt_key(&l.vault_id, &l.parent_root, a.attempt) == *key
        })
    });
    if names {
        Ok(x)
    } else {
        Err(DlvWriteRefusal::NotThisCell)
    }
}

/// The record of `x` whose header cell is `key`.
fn record_at_header<'x>(x: &'x RecognizedExercise, key: &D32) -> Option<&'x CheckedRecord> {
    x.records
        .iter()
        .find(|r| derive::vault_header_key(&r.header().vault_id, r.chain_start()) == *key)
}

/// The DLV's admission at a header key `key`: `bytes` are an exercise that
/// recognizes, carrying a record whose vault and chain start derive `key`.
pub fn header_write_occupying(
    bytes: &[u8],
    key: &D32,
) -> Result<RecognizedExercise, DlvWriteRefusal> {
    let x = recognize_exercise(bytes).ok_or(DlvWriteRefusal::NotAnExercise)?;
    if record_at_header(&x, key).is_some() {
        Ok(x)
    } else {
        Err(DlvWriteRefusal::NotThisCell)
    }
}

/// The header's order, checked where a member keeps an entry: the exercise
/// `bytes` at header key `key`, after `last`, the exercise of the last entry
/// this member holds at the key. An entry is kept when nothing is held yet,
/// when it is a copy of the last entry's exercise, or when its record's proof
/// extends the last entry's record's proof. The route position a copy names
/// is not read: a reader takes the leader's last entry whatever it names, so
/// every entry is ordered.
pub fn header_extends(bytes: &[u8], key: &D32, last: Option<&[u8]>) -> Result<(), DlvWriteRefusal> {
    let Some(last) = last else {
        return Ok(());
    };
    // Every entry the DLV kept at its header is an exercise of this cell.
    let last = header_write_occupying(last, key)?;
    let x = header_write_occupying(bytes, key)?;
    if x.external_commitment == last.external_commitment {
        return Ok(());
    }
    let (Some(record), Some(last_record)) =
        (record_at_header(&x, key), record_at_header(&last, key))
    else {
        return Err(DlvWriteRefusal::NotThisCell);
    };
    if record.parent_commitment() == last_record.commitment() {
        Ok(())
    } else {
        Err(DlvWriteRefusal::DoesNotExtend)
    }
}

/// Test fixtures shared with the facts tests: one operation as an exercise,
/// signed by the fixture trader.
#[cfg(test)]
#[allow(clippy::disallowed_methods)] // fixtures unwrap; a failure here is the signal
pub(crate) mod fixtures {
    use super::*;
    use crate::ccb::sigalg::SPHINCS_PLUS_SPX256F as ALG;
    use crate::sofi::conformance::derive_policy_fulfillments;
    use crate::sofi::derive::precommit_id;
    use crate::sofi::publication::Publication;
    use crate::sofi::proven_trader_tests::{market, swap_fixture_n, trader, Market};
    use crate::sofi::validation::fixtures::Fixture;
    use crate::sofi::wire::AttemptEntry;
    use std::collections::BTreeMap;
    use std::sync::{Mutex, OnceLock};

    /// The trader's key, as every fixture `P` commits it.
    pub(crate) fn key() -> &'static [u8] {
        &trader().pk
    }

    /// The trader's signature over `digest`.
    pub(crate) fn signed(digest: D32) -> Vec<u8> {
        trader().signs(&digest)
    }

    /// The record of each leg of the fixture's operation under `fb`, in
    /// `P`'s leg order, and the one proof of them all and of the trader's
    /// position, as the trader at `market` proves them. An operation is
    /// proven once and kept: the fixtures build the same one many times.
    pub(crate) fn records(market: &Market, f: &Fixture, fb: &TraderFulfillmentBody) -> LegRecords {
        static PROVEN: OnceLock<Mutex<BTreeMap<D32, LegRecords>>> = OnceLock::new();
        // One proof holds at most `ROUTE_MAX_LEGS` steps (SoFi Amendment
        // S45), so a route past the cap has no proof of its own: whoever
        // writes one can only carry another trade's. The fixture's is the
        // route's through its first `ROUTE_MAX_LEGS` vaults.
        if f.precommit.legs().len() > crate::sofi::wire::ROUTE_MAX_LEGS {
            let within = swap_fixture_n(crate::sofi::wire::ROUTE_MAX_LEGS);
            let x = exercise(&within, &[0; crate::sofi::wire::ROUTE_MAX_LEGS]).exercise;
            return LegRecords {
                records: x.records().to_vec(),
                proof: x.proof().to_vec(),
            };
        }
        let claim = crate::storage_cell::entry_digest(&held(&f.precommit, fb));
        let proven = PROVEN.get_or_init(|| Mutex::new(BTreeMap::new()));
        if let Some(records) = proven.lock().unwrap().get(&claim) {
            return records.clone();
        }
        let records = market.prove(f, fb).unwrap();
        proven.lock().unwrap().insert(claim, records.clone());
        records
    }

    /// `F` and `P` as `K_root(q)` holds them, `F` signed by the trader.
    pub(crate) fn held(p: &TraderPrecommitBody, f: &TraderFulfillmentBody) -> Vec<u8> {
        crate::sofi::validation::fixtures::held_claim_under(p, f, &trader().sk)
    }

    /// An exercise with the precommit and fulfillment body it carries.
    pub(crate) struct Built {
        pub(crate) exercise: SofiExercise,
        pub(crate) precommit: TraderPrecommitBody,
        pub(crate) fulfillment: TraderFulfillmentBody,
    }

    /// One operation as an exercise: F over `attempts`, the trader's signed
    /// `C_q` of `P` and `F`, the canonical witnesses over the shadows P(E)
    /// commits, and the parent claim its closure references.
    pub(crate) fn exercise(f: &Fixture, attempts: &[u64]) -> Built {
        exercise_by(market(), f, attempts)
    }

    /// [`exercise`], by the trader at `market`.
    pub(crate) fn exercise_by(market: &Market, f: &Fixture, attempts: &[u64]) -> Built {
        let p = &f.precommit;
        let canonical = derive::canonical_legs(&f.preimage).unwrap();
        let shadows: Vec<D32> = p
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
        let witnesses = derive_policy_fulfillments(p, &shadows).unwrap();
        let mut set: Vec<D32> = witnesses
            .iter()
            .map(derive::policy_fulfillment_id)
            .collect();
        set.sort();
        let fb = TraderFulfillmentBody::new(
            precommit_id(p),
            set,
            p.legs()
                .iter()
                .zip(attempts)
                .map(|(l, a)| AttemptEntry {
                    vault_id: l.vault_id,
                    attempt: *a,
                })
                .collect(),
            p.position() + 1,
            ALG,
            key(),
            trader().att_a,
        )
        .unwrap();
        let carried = records(market, f, &fb);
        let x = SofiExercise::new(
            Publication::Fulfillment {
                body: &fb,
                signature: &signed(derive::fulfillment_signing_digest(&fb)),
            }
            .object_bytes()
            .unwrap(),
            Publication::Precommit(p).object_bytes().unwrap(),
            f.preimage.encode().unwrap(),
            witnesses
                .iter()
                .map(DlvPolicyFulfillmentBody::encode)
                .collect(),
            // 𝒞_E^pre references the parent P names and the trader's
            // balances before the trade; the exercise carries them.
            f.closure_in_order(),
            carried.records,
            carried.proof,
        )
        .unwrap();
        Built {
            exercise: x,
            precommit: p.clone(),
            fulfillment: fb,
        }
    }
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)] // test asserts; a failure here is the signal
mod tests {
    use super::fixtures::*;
    use super::*;
    use crate::ccb::sigalg::SPHINCS_PLUS_SPX256F as ALG;
    use crate::crypto::sphincs::generate_sphincs_keypair;
    use crate::sofi::publication::Publication;
    use crate::sofi::registration::fulfillment_proves_the_device;
    use crate::sofi::proven_trader_tests::{market, swap_fixture_n, trader, Pays};
    use crate::route_chain::fixtures::{committed_set, committed_set_id, Cell};
    use crate::route_chain::{CellFact, ChainState, ROUTE_LEN};

    #[test]
    fn an_exercise_round_trips_and_rebuilds_into_bound_objects() {
        let f = swap_fixture_n(2);
        let Built {
            exercise: x,
            precommit: p,
            fulfillment: fb,
        } = exercise(&f, &[0, 1]);
        let bytes = x.encode();
        assert_eq!(SofiExercise::decode(&bytes).unwrap(), x);
        let r = recognize_exercise(&bytes).unwrap();
        assert_eq!(r.fulfillment.body, fb);
        assert_eq!(r.precommit, p);
        assert_eq!(r.preimage, f.preimage);
        assert_eq!(r.external_commitment, *p.external_commitment());
        assert_eq!(r.witnesses.len(), 2);
    }

    /// Bytes recognized once are recognized again as the same objects, and
    /// only those bytes: with the honest exercise already recognized, the
    /// same bytes with one byte changed, or cut short, are still nothing.
    #[test]
    fn bytes_recognized_before_are_the_same_exercise_and_changed_bytes_are_nothing() {
        let f = swap_fixture_n(2);
        let Built { exercise: x, .. } = exercise(&f, &[0, 1]);
        let bytes = x.encode();
        let first = recognize_exercise(&bytes).unwrap();
        assert_eq!(recognize_exercise(&bytes).unwrap(), first);
        for at in [0, bytes.len() / 4, bytes.len() / 2, bytes.len() - 1] {
            let mut changed = bytes.clone();
            changed[at] ^= 1;
            assert!(recognized_before(&changed).is_none());
            assert!(recognize_exercise(&changed).is_none(), "byte {at} changed");
        }
        let cut = &bytes[..bytes.len() - 1];
        assert!(recognized_before(cut).is_none());
        assert!(recognize_exercise(cut).is_none());
        // The honest bytes are still the exercise they were.
        assert_eq!(recognize_exercise(&bytes).unwrap(), first);
    }

    /// P1: an exercise names exactly the keys its F and P name. The same
    /// bytes count at `(v_0, R_0, 0)` and `(v_1, R_1, 1)` and nowhere else —
    /// not at another attempt of the same vault, not at another parent, not
    /// at a vault the route does not touch.
    #[test]
    fn an_exercise_names_exactly_the_keys_its_fulfillment_and_precommit_name() {
        let f = swap_fixture_n(2);
        let built = exercise(&f, &[0, 1]);
        let bytes = built.exercise.encode();
        let legs = built.precommit.legs();
        assert!(exercise_names_key(&bytes, &legs[0].vault_id, &legs[0].parent_root, 0).is_some());
        assert!(exercise_names_key(&bytes, &legs[1].vault_id, &legs[1].parent_root, 1).is_some());
        assert!(exercise_names_key(&bytes, &legs[0].vault_id, &legs[0].parent_root, 1).is_none());
        assert!(exercise_names_key(&bytes, &legs[1].vault_id, &legs[1].parent_root, 0).is_none());
        assert!(exercise_names_key(&bytes, &legs[0].vault_id, &[0x99; 32], 0).is_none());
        assert!(exercise_names_key(&bytes, &[0x98; 32], &legs[0].parent_root, 0).is_none());
        assert!(exercise_names_key(
            b"not an exercise",
            &legs[0].vault_id,
            &legs[0].parent_root,
            0
        )
        .is_none());
    }

    /// The objects inside are bound to one another by hashed preimages: an
    /// F of another P, a preimage that is not P(E), a witness set that is not
    /// the one F commits — none of these is an exercise.
    #[test]
    fn an_exercise_whose_parts_are_not_one_operations_is_nothing() {
        let f = swap_fixture_n(2);
        let x = exercise(&f, &[0, 1]).exercise;
        let other = swap_fixture_n(1);
        let ox = exercise(&other, &[0]).exercise;
        // F of another P.
        let bent = SofiExercise::new(
            ox.fulfillment().to_vec(),
            x.precommit().to_vec(),
            x.preimage().to_vec(),
            x.witnesses().to_vec(),
            x.closure().to_vec(),
            x.records().to_vec(),
            x.proof().to_vec(),
        )
        .unwrap();
        assert!(recognize_exercise(&bent.encode()).is_none());
        // A preimage that is not this P's.
        let bent = SofiExercise::new(
            x.fulfillment().to_vec(),
            x.precommit().to_vec(),
            other.preimage.encode().unwrap(),
            x.witnesses().to_vec(),
            x.closure().to_vec(),
            x.records().to_vec(),
            x.proof().to_vec(),
        )
        .unwrap();
        assert!(recognize_exercise(&bent.encode()).is_none());
        // One witness swapped for another leg's: its leg binding is wrong.
        let mut ws = x.witnesses().to_vec();
        ws.swap(0, 1);
        let bent = SofiExercise::new(
            x.fulfillment().to_vec(),
            x.precommit().to_vec(),
            x.preimage().to_vec(),
            ws,
            x.closure().to_vec(),
            x.records().to_vec(),
            x.proof().to_vec(),
        )
        .unwrap();
        assert!(recognize_exercise(&bent.encode()).is_none());
        // A witness bound to the right leg, P and E but claiming another
        // shadow: only the set F commits — the ids — catches it, because the
        // shadow is not in the leg binding. Mutation: drop the set check.
        let mut wrong_shadow = DlvPolicyFulfillmentBody::decode(&x.witnesses()[0]).unwrap();
        wrong_shadow.shadow_core = [0xEE; 32];
        let mut ws = x.witnesses().to_vec();
        ws[0] = wrong_shadow.encode();
        let bent = SofiExercise::new(
            x.fulfillment().to_vec(),
            x.precommit().to_vec(),
            x.preimage().to_vec(),
            ws,
            x.closure().to_vec(),
            x.records().to_vec(),
            x.proof().to_vec(),
        )
        .unwrap();
        assert!(recognize_exercise(&bent.encode()).is_none());
    }

    /// SoFi §17.5 and §9, and Amendment S40: an exercise counts only when
    /// `F` is signed — its envelope's signature verifies over its body under
    /// the key the body commits — and that key is the one `P` commits. `P`
    /// carries no signature of its own. Bytes shaped like an exercise whose
    /// signature does not verify are nothing, so written first at the leader
    /// they block nothing (storage spec §9 rule 3): the signed exercise that
    /// arrives after them holds the key.
    #[test]
    fn an_exercise_counts_only_when_f_is_signed_under_the_key_p_commits() {
        let f = swap_fixture_n(2);
        let honest = exercise(&f, &[0, 1]);
        let (p, fb) = (&honest.precommit, &honest.fulfillment);
        let with = |f_body: &TraderFulfillmentBody, f_sig: &[u8]| {
            SofiExercise::new(
                Publication::Fulfillment {
                    body: f_body,
                    signature: f_sig,
                }
                .object_bytes()
                .unwrap(),
                Publication::Precommit(p).object_bytes().unwrap(),
                honest.exercise.preimage().to_vec(),
                honest.exercise.witnesses().to_vec(),
                honest.exercise.closure().to_vec(),
                honest.exercise.records().to_vec(),
                honest.exercise.proof().to_vec(),
            )
            .unwrap()
            .encode()
        };
        let f_sig = signed(derive::fulfillment_signing_digest(fb));
        assert!(recognize_exercise(&with(fb, &f_sig)).is_some());

        // A signature that does not verify.
        let junk = [0x77u8; 8];
        assert!(recognize_exercise(&with(fb, &junk)).is_none());
        // The trader's real signature over another digest, P's id.
        assert!(recognize_exercise(&with(fb, &signed(derive::precommit_id(p)))).is_none());

        // F signed under a key other than the one P commits: it verifies
        // under its own key and is still not this P's exercise.
        let (other_pk, other_sk) = crate::crypto::sphincs::generate_sphincs_keypair().unwrap();
        let foreign = TraderFulfillmentBody::new(
            *fb.precommit_id(),
            fb.policy_fulfillment_set().to_vec(),
            fb.attempts().to_vec(),
            fb.position(),
            ALG,
            &other_pk,
            trader().att_a,
        )
        .unwrap();
        let foreign_sig = crate::crypto::sphincs::sphincs_sign(
            &other_sk,
            &derive::fulfillment_signing_digest(&foreign),
        )
        .unwrap();
        assert!(recognize_exercise(&with(&foreign, &foreign_sig)).is_none());

        // At the cell: the unsigned exercise first at the leader, the signed
        // one after it along the whole route — the signed one holds the key.
        let leg = &p.legs()[0];
        let at = AttemptCell::new(
            &leg.vault_id,
            &leg.parent_root,
            0,
            &committed_set(),
            &committed_set_id(),
        )
        .expect("the committed set");
        let mut cell = Cell::at(at.routed());
        cell.write(&with(fb, &junk), ROUTE_LEN - 1, &[]);
        cell.write(&with(fb, &f_sig), ROUTE_LEN - 1, &[]);
        assert_eq!(
            attempt_resolution(&at, &cell.evidence()).map(|r| r.fact()),
            Ok(CellFact::Held {
                id: derive::fulfillment_id(fb),
                state: ChainState::Final,
            })
        );
        let mut only_junk = Cell::at(at.routed());
        only_junk.write(&with(fb, &junk), ROUTE_LEN - 1, &[]);
        assert_eq!(
            attempt_resolution(&at, &only_junk.evidence()).map(|r| r.fact()),
            Ok(CellFact::Open)
        );
    }

    /// SoFi Amendment S40: the exercise carries exactly what `K_root(q)`
    /// holds, its own `F` and `P`, so a relayer registers `F` from the
    /// exercise's bytes alone. Read as `K_root(q)` reads it, that value is
    /// the claim `P` and `F` derive, and nothing else.
    #[test]
    fn an_exercise_carries_what_k_root_holds_for_its_own_p_and_f() {
        let f = swap_fixture_n(2);
        let honest = exercise(&f, &[0, 1]);
        let (p, fb) = (&honest.precommit, &honest.fulfillment);
        let x = &honest.exercise;
        let own = derive::resolution_claim(p, fb);
        assert!(
            recognize_exercise(&x.encode()).is_some(),
            "the exercise recognizes"
        );
        // The value a relayer carries is the exercise's own F and P.
        let held =
            AuthorizedSofiResolutionClaim::new(x.fulfillment().to_vec(), x.precommit().to_vec())
                .unwrap()
                .encode();
        let k_root = crate::economic::register::economic_root_register_key(
            &own.genesis,
            &own.device_id,
            own.position,
        );
        assert_eq!(
            crate::economic::register::root_claim_naming(&held, &k_root),
            Some(
                crate::economic::claim_envelope::RegisteredEconomicClaim::ConditionalSofi(
                    own,
                    crate::storage_cell::entry_digest(&held)
                )
            )
        );
        // Another fulfillment of this P is another claim: K_root(q) holds
        // one F, and its exercise is that F's.
        let other_f = exercise(&f, &[1, 0]).fulfillment;
        assert_ne!(derive::resolution_claim(p, &other_f), own);
    }

    /// SoFi Amendment S20: `F` proves `P`'s device from its own bytes, its key
    /// with the `AttA` it carries deriving the DevID `P` names. An `F` under
    /// the trader's key with another `AttA` verifies; but that `F` can never
    /// hold the trader's `K_ful(q)`, so an exercise carrying it must hold no
    /// vault key. The operation carries no proof here: a proof is of one `F`,
    /// so it would refuse this one too. Mutation: drop the device check.
    #[test]
    fn an_exercise_whose_fulfillment_does_not_prove_the_traders_device_is_nothing() {
        let f = swap_fixture_n(2);
        let honest = exercise(&f, &[0, 1]);
        let (p, fb) = (&honest.precommit, &honest.fulfillment);
        let x = &honest.exercise;
        let stray = TraderFulfillmentBody::new(
            *fb.precommit_id(),
            fb.policy_fulfillment_set().to_vec(),
            fb.attempts().to_vec(),
            fb.position(),
            ALG,
            key(),
            [0x5A; 32],
        )
        .unwrap();
        assert!(!fulfillment_proves_the_device(&stray, p.device_id()));
        let bent = SofiExercise::new(
            Publication::Fulfillment {
                body: &stray,
                signature: &signed(derive::fulfillment_signing_digest(&stray)),
            }
            .object_bytes()
            .unwrap(),
            x.precommit().to_vec(),
            x.preimage().to_vec(),
            x.witnesses().to_vec(),
            x.closure().to_vec(),
            Vec::new(),
            Vec::new(),
        )
        .unwrap();
        assert!(recognize_rebuilt(&bent.encode()).is_none());
    }

    /// An exercise final at its attempt cell has a completion proof built
    /// from the reads, and the proof checks against them.
    #[test]
    fn a_final_exercise_has_a_completion_proof_that_checks() {
        let f = swap_fixture_n(2);
        let built = exercise(&f, &[0, 1]);
        let bytes = built.exercise.encode();
        let leg = &built.precommit.legs()[0];
        let at = AttemptCell::new(
            &leg.vault_id,
            &leg.parent_root,
            0,
            &committed_set(),
            &committed_set_id(),
        )
        .expect("the committed set");
        let mut seats = Cell::at(at.routed());
        seats.write(&bytes, 1, &[]);
        assert!(matches!(
            attempt_completion(&at, &seats.evidence()),
            Ok(None)
        ));
        let mut seats = Cell::at(at.routed());
        seats.write(&bytes, ROUTE_LEN - 1, &[]);
        let Ok(Some((proven, proof))) = attempt_completion(&at, &seats.evidence()) else {
            panic!("a final exercise has a completion proof")
        };
        assert_eq!(
            proven.external_commitment,
            *built.precommit.external_commitment()
        );
        let checked = crate::route_chain::check_completion_proof(
            &at.cell,
            &seats.evidence(),
            &proof,
            exercise_at(&at),
        )
        .expect("the kept proof checks");
        assert_eq!(checked.fulfillment.body, built.fulfillment);
    }

    /// An attempt cell names what holds it by `E`, which is no digest of any
    /// bytes. The read carries the exact bytes of the exercise holding the
    /// key — not the bytes the leader took first, the same `F` and `P` under
    /// signatures that do not verify — so a relay carries them and never
    /// looks them up again by `E`.
    #[test]
    fn a_held_attempt_cell_carries_the_exact_bytes_that_hold_it() {
        let f = swap_fixture_n(2);
        let built = exercise(&f, &[0, 1]);
        let bytes = built.exercise.encode();
        let leg = &built.precommit.legs()[0];
        let f_id = derive::fulfillment_id(&built.fulfillment);
        let at = AttemptCell::new(
            &leg.vault_id,
            &leg.parent_root,
            0,
            &committed_set(),
            &committed_set_id(),
        )
        .expect("the committed set");
        let junk = [0x77u8; 8];
        let unsigned = SofiExercise::new(
            Publication::Fulfillment {
                body: &built.fulfillment,
                signature: &junk,
            }
            .object_bytes()
            .unwrap(),
            Publication::Precommit(&built.precommit)
                .object_bytes()
                .unwrap(),
            built.exercise.preimage().to_vec(),
            built.exercise.witnesses().to_vec(),
            built.exercise.closure().to_vec(),
            built.exercise.records().to_vec(),
            built.exercise.proof().to_vec(),
        )
        .unwrap()
        .encode();
        let mut seats = Cell::at(at.routed());
        seats.write(&unsigned, ROUTE_LEN - 1, &[]);
        seats.write(&bytes, ROUTE_LEN - 1, &[]);
        let read = attempt_resolution(&at, &seats.evidence()).expect("the leader is read");
        assert_eq!(
            read.fact(),
            CellFact::Held {
                id: f_id,
                state: ChainState::Final,
            }
        );
        assert_eq!(read.value(), Some(bytes.as_slice()));
        assert_ne!(
            f_id,
            crate::storage_cell::entry_digest(&bytes),
            "F names the exercise, not its bytes"
        );
    }

    /// The ladder's read of a successor key: the exercise that holds it,
    /// identified by its fulfillment, final or leader-held; a cell whose leader holds
    /// no exercise naming the key is open; an unread leader decides nothing.
    #[test]
    fn a_successor_key_resolves_to_the_fulfillment_of_the_exercise_that_names_it_or_stays_open() {
        let f = swap_fixture_n(2);
        let built = exercise(&f, &[0, 1]);
        let bytes = built.exercise.encode();
        let leg = &built.precommit.legs()[0];
        let f_id = derive::fulfillment_id(&built.fulfillment);
        let at = |attempt: u64| {
            AttemptCell::new(
                &leg.vault_id,
                &leg.parent_root,
                attempt,
                &committed_set(),
                &committed_set_id(),
            )
            .expect("the committed set")
        };
        let read = |seats: &Cell, attempt: u64| attempt_resolution(&at(attempt), &seats.evidence());
        let fact = |reading: &Result<AttemptCellRead, Missing>| match reading {
            Ok(held) => Ok(held.fact()),
            Err(missing) => Err(*missing),
        };
        for (last, state) in [
            (0, ChainState::LeaderHeld),
            (ROUTE_LEN - 1, ChainState::Final),
        ] {
            let mut cell = Cell::at(at(0).routed());
            cell.write(&bytes, last, &[]);
            let reading = read(&cell, 0);
            assert_eq!(fact(&reading), Ok(CellFact::Held { id: f_id, state }));
            let Ok(held) = reading else {
                panic!("the exercise holds the key")
            };
            // The read is bound to the key it was evaluated at.
            assert_eq!(
                (held.vault_id(), held.parent_root(), held.attempt()),
                (&leg.vault_id, &leg.parent_root, 0)
            );
            let object = held.exercise().expect("the exercise holds the key");
            assert_eq!(object.fulfillment.body, built.fulfillment);
        }
        let mut garbage = Cell::at(at(0).routed());
        garbage.write(b"garbage", ROUTE_LEN - 1, &[]);
        assert_eq!(fact(&read(&garbage, 0)), Ok(CellFact::Open));
        let mut other_attempt = Cell::at(at(7).routed());
        other_attempt.write(&bytes, ROUTE_LEN - 1, &[]);
        assert_eq!(
            fact(&read(&other_attempt, 7)),
            Ok(CellFact::Open),
            "the right bytes at another attempt's key name nothing there"
        );
        let mut written = Cell::at(at(0).routed());
        written.write(&bytes, ROUTE_LEN - 1, &[]);
        let mut unread = written.evidence();
        unread.seats[0].values = None;
        assert_eq!(
            fact(&attempt_resolution(&at(0), &unread)),
            Err(Missing::LeaderUnread)
        );
    }

    /// A reader that holds the proof accepted at the parent root recognizes
    /// a swap at the key only when the swap's own proof names that proof as
    /// the one it extends. A final swap that extends another proof is
    /// unrecognized bytes there: the key stays open, so it holds no leader
    /// link and the swap that extends the accepted proof is not obstructed.
    #[test]
    fn a_swap_that_extends_another_proof_is_nothing_at_the_key() {
        let f = swap_fixture_n(2);
        let built = exercise(&f, &[0, 1]);
        let bytes = built.exercise.encode();
        let leg = &built.precommit.legs()[0];
        let f_id = derive::fulfillment_id(&built.fulfillment);
        let carried = super::fixtures::records(market(), &f, &built.fulfillment);
        let record = crate::sofi::vault_proof::check_records(&carried.records, &carried.proof)
            .expect("the records")
            .records
            .into_iter()
            .find(|record| record.header().vault_id == leg.vault_id)
            .expect("the leg's record");
        let named = *record.parent_commitment();
        // The fixture swap starts its chain at the leg's parent root.
        assert_eq!(named, leg.parent_root);
        let at = |accepted: &D32| {
            AttemptCell::new(
                &leg.vault_id,
                &leg.parent_root,
                0,
                &committed_set(),
                &committed_set_id(),
            )
            .expect("the committed set")
            .extending(accepted)
        };
        let fact = |accepted: &D32, seats: &Cell| {
            attempt_resolution(&at(accepted), &seats.evidence()).map(|held| held.fact())
        };
        let mut cell = Cell::at(at(&named).routed());
        cell.write(&bytes, ROUTE_LEN - 1, &[]);
        assert_eq!(
            fact(&named, &cell),
            Ok(CellFact::Held {
                id: f_id,
                state: ChainState::Final
            })
        );
        // The same final bytes, read by one who holds another proof at that
        // root: the swap's own proof's commitment, which is not what it
        // names.
        let another = *record.commitment();
        assert_ne!(another, named);
        assert_eq!(fact(&another, &cell), Ok(CellFact::Open));
    }

    /// The DLV keeps at a successor key only an exercise that recognizes
    /// with a leg at exactly that key (owner, 2026-12-05: "it shouldn't be
    /// able to write unless it checks out").
    #[test]
    fn the_dlv_keeps_at_a_successor_key_only_an_exercise_with_a_leg_there() {
        let f = swap_fixture_n(2);
        let built = exercise(&f, &[0, 1]);
        let bytes = built.exercise.encode();
        let legs = built.precommit.legs();
        let at = |j: usize, a: u64| {
            derive::successor_attempt_key(&legs[j].vault_id, &legs[j].parent_root, a)
        };
        assert_eq!(attempt_write_occupying(&bytes, &at(0, 0)).map(drop), Ok(()));
        assert_eq!(attempt_write_occupying(&bytes, &at(1, 1)).map(drop), Ok(()));
        assert_eq!(
            attempt_write_occupying(&bytes, &at(0, 1)).map(drop),
            Err(DlvWriteRefusal::NotThisCell)
        );
        assert_eq!(
            attempt_write_occupying(b"not an exercise", &at(0, 0)).map(drop),
            Err(DlvWriteRefusal::NotAnExercise)
        );
        let mut forged = bytes.clone();
        let last = forged.len() - 1;
        forged[last] ^= 1;
        assert_eq!(
            attempt_write_occupying(&forged, &at(0, 0)).map(drop),
            Err(DlvWriteRefusal::NotAnExercise)
        );
    }

    /// The DLV's header keeps only an exercise carrying a record of the
    /// vault whose chain starts at the genesis root the header's key names,
    /// and only the extension of its last entry or a copy of it.
    #[test]
    fn the_dlv_header_keeps_only_an_extension_of_its_last_entry() {
        let two = swap_fixture_n(2);
        let first = exercise(&two, &[0, 0]).exercise.encode();
        let one = swap_fixture_n(1);
        let sibling = exercise(&one, &[0]).exercise.encode();
        let x = recognize_exercise(&first).expect("the exercise");
        // The one-hop swap trades the two-hop route's last vault, from the
        // same parent: a sibling of the two-hop swap at that vault.
        let record = recognize_exercise(&sibling).expect("the sibling").records()[0].clone();
        let v = record.header().vault_id;
        assert_eq!(
            x.record_of(&v).map(|r| *r.chain_start()),
            Some(*record.chain_start())
        );
        let key = derive::vault_header_key(&v, record.chain_start());
        assert_eq!(header_write_occupying(&first, &key).map(drop), Ok(()));
        assert_eq!(header_write_occupying(&sibling, &key).map(drop), Ok(()));
        assert_eq!(
            header_write_occupying(&first, &derive::vault_header_key(&v, &[0x77; 32])).map(drop),
            Err(DlvWriteRefusal::NotThisCell)
        );
        assert_eq!(
            header_write_occupying(b"junk", &key).map(drop),
            Err(DlvWriteRefusal::NotAnExercise)
        );
        // The first entry, and a copy of the last one.
        assert_eq!(header_extends(&first, &key, None), Ok(()));
        assert_eq!(header_extends(&first, &key, Some(&first)), Ok(()));
        // A trade from the same parent as the last entry does not extend it.
        assert_ne!(
            recognize_exercise(&sibling).unwrap().external_commitment,
            x.external_commitment
        );
        assert_eq!(
            header_extends(&sibling, &key, Some(&first)),
            Err(DlvWriteRefusal::DoesNotExtend)
        );
    }

    /// The leader of an attempt cell is the first member of the Fisher-Yates
    /// shuffle of the committed set under the vault's storage seed — nothing
    /// else enters (Part II §7.2).
    #[test]
    fn an_attempt_cells_leader_is_the_first_member_of_the_seeded_shuffle_over_s() {
        let (v, r) = ([0xA1; 32], [0xB2; 32]);
        let ids: Vec<Vec<u8>> = committed_set()
            .entries()
            .iter()
            .map(|e| e.member_id().to_vec())
            .collect();
        let expected = crate::sofi::fisher_yates::first_member(&derive::storage_seed(&v, &r), &ids)
            .expect("shuffle");
        for attempt in [0, 1, 7] {
            let cell = AttemptCell::new(&v, &r, attempt, &committed_set(), &committed_set_id())
                .expect("cell");
            assert_eq!(cell.routed().route().leader(), expected.as_slice());
        }
    }

    /// The seed consumes the vault and the parent root, so a writer cannot
    /// choose its leader: change either and the leader moves for some value.
    #[test]
    fn an_attempt_cells_leader_is_bound_to_the_vault_and_the_parent_root() {
        let leader = |v: [u8; 32], r: [u8; 32]| {
            AttemptCell::new(&v, &r, 0, &committed_set(), &committed_set_id())
                .expect("cell")
                .routed()
                .route()
                .leader()
                .to_vec()
        };
        let base = leader([0xA1; 32], [0xB2; 32]);
        assert!((0u8..32).any(|b| leader([0xA1; 32], [b; 32]) != base));
        assert!((0u8..32).any(|b| leader([b; 32], [0xB2; 32]) != base));
    }

    // ── G3: each recognition condition, corrupted alone ──────────────────

    /// The exercise of `p` and `fb`, with `F` signed by the trader, and the
    /// rest as given.
    fn assembled(
        p: &TraderPrecommitBody,
        fb: &TraderFulfillmentBody,
        preimage: Vec<u8>,
        witnesses: Vec<Vec<u8>>,
        closure: Vec<Vec<u8>>,
        records: Vec<Vec<u8>>,
        proof: Vec<u8>,
    ) -> Vec<u8> {
        SofiExercise::new(
            Publication::Fulfillment {
                body: fb,
                signature: &signed(derive::fulfillment_signing_digest(fb)),
            }
            .object_bytes()
            .unwrap(),
            Publication::Precommit(p).object_bytes().unwrap(),
            preimage,
            witnesses,
            closure,
            records,
            proof,
        )
        .unwrap()
        .encode()
    }

    /// `like` with another precommit id and witness set, under the trader's
    /// key and `AttA`.
    fn fulfillment_of(
        precommit_id: D32,
        set: Vec<D32>,
        like: &TraderFulfillmentBody,
    ) -> TraderFulfillmentBody {
        TraderFulfillmentBody::new(
            precommit_id,
            set,
            like.attempts().to_vec(),
            like.position(),
            ALG,
            key(),
            trader().att_a,
        )
        .unwrap()
    }

    /// The sorted ids of `witnesses`: the set an `F` over them commits.
    fn set_of(witnesses: &[DlvPolicyFulfillmentBody]) -> Vec<D32> {
        let mut set: Vec<D32> = witnesses
            .iter()
            .map(derive::policy_fulfillment_id)
            .collect();
        set.sort();
        set
    }

    /// An exercise carries its own trade's proof (owner, 2026-12-22: "Tie it
    /// into the vault proof"). A trade's records and proof, honest and
    /// verifying, beside the same trade exercised at another attempt, and
    /// beside another trade from the same position, are the proof of another
    /// position's claim, and neither exercise is recognized.
    ///
    /// MUTATION CONTROL: dropping the claim from the position's comparison
    /// turns this red.
    #[test]
    fn an_exercise_carrying_another_trades_proof_is_nothing() {
        let f = swap_fixture_n(1);
        let at_zero = exercise(&f, &[0]);
        let at_one = exercise(&f, &[1]);
        assert!(recognize_exercise(&at_one.exercise.encode()).is_some());
        let carrying = |own: &Built, of: &SofiExercise| {
            let x = &own.exercise;
            recognize_exercise(&assembled(
                &own.precommit,
                &own.fulfillment,
                x.preimage().to_vec(),
                x.witnesses().to_vec(),
                x.closure().to_vec(),
                of.records().to_vec(),
                of.proof().to_vec(),
            ))
        };
        assert!(carrying(&at_one, &at_one.exercise).is_some());
        assert!(carrying(&at_one, &at_zero.exercise).is_none());
        let smaller = market().swap(&[(0, Pays::First)], 500);
        let smaller = exercise(&smaller, &[0]);
        assert!(carrying(&smaller, &smaller.exercise).is_some());
        assert!(carrying(&smaller, &at_zero.exercise).is_none());
    }

    /// The carry an exercise yields is the trader's position the trade
    /// realizes: it verifies as a payer's carry at `q`, over `P`'s void root,
    /// with `P`'s realize root and the entry `K_root(q)` holds.
    #[test]
    fn a_recognized_exercise_yields_the_traders_realized_carry() {
        let f = swap_fixture_n(2);
        let built = exercise(&f, &[0, 1]);
        let (p, fb) = (&built.precommit, &built.fulfillment);
        let recognized = recognize_exercise(&built.exercise.encode()).unwrap();
        let carry = recognized.realized_carry().expect("the trade's proof");
        let state = crate::economic::payer_carry::verified_carry(
            &carry,
            p.genesis(),
            p.device_id(),
            fb.position(),
        )
        .expect("the carry verifies");
        assert_eq!(
            (state.root_prev, state.root, state.claim),
            (
                *p.void_root(),
                *p.realize_root(),
                crate::storage_cell::entry_digest(&held(p, fb))
            )
        );
    }

    /// MR-SOFI-0275 (G3), recognition condition: `F` names `PrecommitId(P)`.
    /// An `F` naming another precommit, signed by the trader, over P's own
    /// witnesses and their set, satisfies every other condition and is not
    /// an exercise. The operation carries no proof here: a proof is of one
    /// `F`, so it would refuse this one too.
    ///
    /// MUTATION CONTROL: dropping the precommit-id comparison
    /// (`g3_precommit_id`) turns this red.
    #[test]
    fn an_exercise_whose_fulfillment_names_another_precommit_is_nothing() {
        let f = swap_fixture_n(2);
        let honest = exercise(&f, &[0, 1]);
        let (p, fb, x) = (&honest.precommit, &honest.fulfillment, &honest.exercise);
        let parts = |fb: &TraderFulfillmentBody| {
            assembled(
                p,
                fb,
                x.preimage().to_vec(),
                x.witnesses().to_vec(),
                x.closure().to_vec(),
                Vec::new(),
                Vec::new(),
            )
        };
        assert!(
            recognize_rebuilt(&parts(fb)).is_some(),
            "the honest parts are an exercise"
        );
        let elsewhere = derive::precommit_id(&swap_fixture_n(1).precommit);
        assert_ne!(elsewhere, *fb.precommit_id());
        let stray = fulfillment_of(elsewhere, fb.policy_fulfillment_set().to_vec(), fb);
        assert!(recognize_rebuilt(&parts(&stray)).is_none());
    }

    /// MR-SOFI-0275 (G3), recognition condition: `F`'s key is the key `P`
    /// commits. A `P` naming the trader's device but committing another key,
    /// with the trader's `F` and witnesses built on it, satisfies every other
    /// condition (`F` names it and still proves the device) and is not an
    /// exercise: a setup is verified against `P`'s key (SoFi Amendment S40).
    /// The operation carries no proof here: a proof is of one `P`, so it would
    /// refuse this one too.
    ///
    /// MUTATION CONTROL: dropping the key comparison (`g3_same_key`) turns
    /// this red.
    #[test]
    fn an_exercise_whose_precommit_commits_another_key_is_nothing() {
        let f = swap_fixture_n(2);
        let honest = exercise(&f, &[0, 1]);
        let (p, fb, x) = (&honest.precommit, &honest.fulfillment, &honest.exercise);
        let (other_pk, _) = generate_sphincs_keypair().unwrap();
        let foreign = TraderPrecommitBody::new(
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
        let pid = derive::precommit_id(&foreign);
        let witnesses: Vec<DlvPolicyFulfillmentBody> = x
            .witnesses()
            .iter()
            .map(|w| DlvPolicyFulfillmentBody {
                precommit_id: pid,
                ..DlvPolicyFulfillmentBody::decode(w).unwrap()
            })
            .collect();
        let fb_on = fulfillment_of(pid, set_of(&witnesses), fb);
        assert!(fulfillment_proves_the_device(&fb_on, foreign.device_id()));
        let bytes = assembled(
            &foreign,
            &fb_on,
            x.preimage().to_vec(),
            witnesses
                .iter()
                .map(DlvPolicyFulfillmentBody::encode)
                .collect(),
            x.closure().to_vec(),
            Vec::new(),
            Vec::new(),
        );
        assert!(recognize_rebuilt(&bytes).is_none());
    }

    /// MR-SOFI-0275 (G3), recognition condition: the carried `P(E)`
    /// recomputes the `E` that `P` commits. Another operation's `P(E)` and
    /// closure, with P's witnesses bound to the `E` that preimage recomputes
    /// and the trader's `F` over them, satisfies every other condition and is
    /// not an exercise. The operation carries no proof here: a proof is of one
    /// `F`, so it would refuse this one too.
    ///
    /// MUTATION CONTROL: dropping the `E` comparison (`g3_e`) turns this red.
    #[test]
    fn an_exercise_whose_preimage_is_not_its_precommits_is_nothing() {
        let f = swap_fixture_n(2);
        let honest = exercise(&f, &[0, 1]);
        let (p, fb, x) = (&honest.precommit, &honest.fulfillment, &honest.exercise);
        let other = swap_fixture_n(1);
        let e = derive::recompute_e(&other.preimage).unwrap();
        assert_ne!(e, *p.external_commitment());
        let witnesses: Vec<DlvPolicyFulfillmentBody> = x
            .witnesses()
            .iter()
            .map(|w| DlvPolicyFulfillmentBody {
                external_commitment: e,
                ..DlvPolicyFulfillmentBody::decode(w).unwrap()
            })
            .collect();
        let fb_on = fulfillment_of(*fb.precommit_id(), set_of(&witnesses), fb);
        let bytes = assembled(
            p,
            &fb_on,
            other.preimage.encode().unwrap(),
            witnesses
                .iter()
                .map(DlvPolicyFulfillmentBody::encode)
                .collect(),
            other.closure_in_order(),
            Vec::new(),
            Vec::new(),
        );
        assert!(recognize_rebuilt(&bytes).is_none());
    }

    /// MR-SOFI-0275 (G3), recognition condition: one witness per leg. The
    /// honest exercise carrying one witness more, every leg's witness and
    /// everything else as carried, is not an exercise.
    ///
    /// MUTATION CONTROL: dropping the witness count (`g3_witness_count`)
    /// turns this red.
    #[test]
    fn an_exercise_carrying_a_witness_beyond_its_legs_is_nothing() {
        let f = swap_fixture_n(2);
        let honest = exercise(&f, &[0, 1]);
        let (p, fb, x) = (&honest.precommit, &honest.fulfillment, &honest.exercise);
        let mut witnesses = x.witnesses().to_vec();
        witnesses.push(witnesses[0].clone());
        let bytes = assembled(
            p,
            fb,
            x.preimage().to_vec(),
            witnesses,
            x.closure().to_vec(),
            x.records().to_vec(),
            x.proof().to_vec(),
        );
        assert!(recognize_exercise(&bytes).is_none());
    }

    /// MR-SOFI-0275 (G3), recognition condition: one closure object per
    /// `𝒞_E^pre` reference. The honest exercise carrying one closure object
    /// more, every referenced object and everything else as carried, is not
    /// an exercise.
    ///
    /// MUTATION CONTROL: dropping the closure count (`g3_closure_count`)
    /// turns this red.
    #[test]
    fn an_exercise_carrying_an_object_beyond_its_references_is_nothing() {
        let f = swap_fixture_n(2);
        let honest = exercise(&f, &[0, 1]);
        let (p, fb, x) = (&honest.precommit, &honest.fulfillment, &honest.exercise);
        let mut closure = x.closure().to_vec();
        assert_ne!(closure.len(), 0, "the fixture's closure names objects");
        closure.push(closure[0].clone());
        let bytes = assembled(
            p,
            fb,
            x.preimage().to_vec(),
            x.witnesses().to_vec(),
            closure,
            x.records().to_vec(),
            x.proof().to_vec(),
        );
        assert!(recognize_exercise(&bytes).is_none());
    }

    /// MR-SOFI-0275 (G3), recognition condition: each closure object is the
    /// one its reference names. The honest closure with one object's bytes
    /// changed, the count and everything else as carried, is not an
    /// exercise.
    ///
    /// MUTATION CONTROL: dropping the per-object check (`g3_closure_object`)
    /// turns this red.
    #[test]
    fn an_exercise_whose_closure_object_is_not_its_references_is_nothing() {
        let f = swap_fixture_n(2);
        let honest = exercise(&f, &[0, 1]);
        let (p, fb, x) = (&honest.precommit, &honest.fulfillment, &honest.exercise);
        let mut closure = x.closure().to_vec();
        let last = closure[0].len() - 1;
        closure[0][last] ^= 0x01;
        let bytes = assembled(
            p,
            fb,
            x.preimage().to_vec(),
            x.witnesses().to_vec(),
            closure,
            x.records().to_vec(),
            x.proof().to_vec(),
        );
        assert!(recognize_exercise(&bytes).is_none());
    }

    // ── model-to-code correspondence: tla/DSM_SofiSuccessorCells.tla ───────

    use crate::route_chain::{ChainSlot, RouteEntry};
    use crate::storage_cell::ArrivalRecord;

    /// The model's raw values at the attempt keys: the trader's exercise
    /// (naming attempt 0 of leg 0's parent, `AttemptT = 0`), a rival
    /// exercise naming the same key, and bytes no recognition rebuilds.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    enum CellValue {
        Xt,
        Xu,
        G,
    }

    const CELL_VALUES: [CellValue; 3] = [CellValue::Xt, CellValue::Xu, CellValue::G];

    /// The two attempt keys of leg 0's parent.
    const ATTEMPTS: [u64; 2] = [0, 1];

    /// The exercises, made once (SPHINCS+ is slow): the trader's from a
    /// two-hop swap and the rival's from a one-hop swap over the same first
    /// vault and parent, so both name attempt 0 of that parent.
    struct CellObjects {
        xt: Vec<u8>,
        xu: Vec<u8>,
        f_xt: D32,
        f_xu: D32,
        vault: D32,
        parent: D32,
    }

    fn cell_objects() -> &'static CellObjects {
        static OBJECTS: std::sync::OnceLock<CellObjects> = std::sync::OnceLock::new();
        OBJECTS.get_or_init(|| {
            // Every leg of the trader's swap names attempt 0, so whichever of
            // its legs trades the rival's vault names the key the rival names.
            let trader = exercise(&swap_fixture_n(2), &[0, 0]);
            let rival = exercise(&swap_fixture_n(1), &[0]);
            let shared = rival.precommit.legs()[0];
            let Some(leg) = trader
                .precommit
                .legs()
                .iter()
                .find(|l| (l.vault_id, l.parent_root) == (shared.vault_id, shared.parent_root))
                .cloned()
            else {
                panic!("the rival trades a vault of the trader's swap from the same parent");
            };
            CellObjects {
                xt: trader.exercise.encode(),
                xu: rival.exercise.encode(),
                f_xt: derive::fulfillment_id(&trader.fulfillment),
                f_xu: derive::fulfillment_id(&rival.fulfillment),
                vault: leg.vault_id,
                parent: leg.parent_root,
            }
        })
    }

    fn value_bytes(v: CellValue) -> Vec<u8> {
        match v {
            CellValue::Xt => cell_objects().xt.clone(),
            CellValue::Xu => cell_objects().xu.clone(),
            CellValue::G => b"bytes no recognition rebuilds".to_vec(),
        }
    }

    /// The model's `TrueNamesKey`: the object whose own fields name the key.
    fn names_key(attempt: u64, v: CellValue) -> bool {
        matches!(v, CellValue::Xt | CellValue::Xu) && attempt == 0
    }

    impl CellValue {
        fn index(self) -> usize {
            match self {
                CellValue::Xt => 0,
                CellValue::Xu => 1,
                CellValue::G => 2,
            }
        }
    }

    /// The model's state at the two attempt keys (every fault off): the
    /// leader's raw arrivals, the copies carrying a value's leader record,
    /// the copies of XT at K0 written before it held the leader, garbage
    /// copies, and whether T has signed F.
    #[derive(Debug, Clone, PartialEq, Eq)]
    struct CellsModel {
        leader: [Vec<CellValue>; 2],
        linked: [[u8; 3]; 2],
        early: u8,
        garbage: [u8; 2],
        signed_f: Option<()>,
    }

    impl CellsModel {
        fn occupant(&self, k: usize) -> Option<CellValue> {
            self.leader[k]
                .iter()
                .copied()
                .find(|v| names_key(ATTEMPTS[k], *v))
        }
        fn links(&self, k: usize, v: CellValue) -> u8 {
            self.linked[k][v.index()]
        }
        fn producible(&self, v: CellValue) -> bool {
            v != CellValue::Xt || self.signed_f.is_some()
        }
    }

    #[derive(Debug, Clone, Copy)]
    enum CellAction {
        PutRaw(usize, CellValue),
        PutCopy(usize, CellValue),
        EarlyCopy,
        PutGarbageCopy(usize),
        SignF,
    }

    fn cell_actions(m: &CellsModel) -> Vec<CellAction> {
        let mut out = Vec::new();
        for k in 0..2 {
            for v in CELL_VALUES {
                // RawAt: K1 receives XT and G (the rival's exercise names only K0).
                let raw_here = k == 0 || v != CellValue::Xu;
                if raw_here && m.producible(v) && !m.leader[k].contains(&v) {
                    out.push(CellAction::PutRaw(k, v));
                }
                if m.occupant(k) == Some(v) && m.producible(v) && m.links(k, v) < 2 {
                    out.push(CellAction::PutCopy(k, v));
                }
            }
            if m.garbage[k] < 2 {
                out.push(CellAction::PutGarbageCopy(k));
            }
        }
        if m.signed_f.is_some() && m.occupant(0) != Some(CellValue::Xt) && m.early < 2 {
            out.push(CellAction::EarlyCopy);
        }
        if m.signed_f.is_none() {
            out.push(CellAction::SignF);
        }
        out
    }

    /// The writes at the two attempt cells: the leader at route position 0;
    /// linked copies extend the occupant's one chain in route order from
    /// position 1; unlinked copies (early copies of XT, garbage) carry no
    /// leader record and sit at positions 3 and 4.
    struct CellWrites {
        cells: [AttemptCell; 2],
        seats: [Cell; 2],
        chain: [Vec<ChainSlot>; 2],
    }

    impl CellWrites {
        fn new() -> Self {
            let o = cell_objects();
            let cell = |attempt: u64| {
                AttemptCell::new(
                    &o.vault,
                    &o.parent,
                    attempt,
                    &committed_set(),
                    &committed_set_id(),
                )
                .expect("the committed set")
            };
            let cells = [cell(0), cell(1)];
            let seats = [Cell::at(cells[0].routed()), Cell::at(cells[1].routed())];
            Self {
                cells,
                seats,
                chain: [Vec::new(), Vec::new()],
            }
        }

        fn copy(
            &self,
            k: usize,
            v: CellValue,
            position: usize,
            chain: Vec<ChainSlot>,
        ) -> RouteEntry {
            RouteEntry {
                namespace: self.seats[k].namespace.clone(),
                key: self.seats[k].key,
                value: value_bytes(v),
                seat: self.seats[k].route.seats()[position].clone(),
                position,
                chain,
            }
        }

        fn leader_record(&self, k: usize, v: CellValue) -> ArrivalRecord {
            let index = self.seats[k].logs[0]
                .iter()
                .position(|b| RouteEntry::decode(b).is_some_and(|e| e.value == value_bytes(v)))
                .expect("the value reached the leader");
            self.seats[k].record_at(0, index + 1)
        }

        fn apply(&mut self, action: CellAction) {
            match action {
                CellAction::PutRaw(k, v) => {
                    let entry = self.copy(k, v, 0, Vec::new());
                    self.seats[k].put(0, entry.encode());
                }
                CellAction::PutCopy(k, v) => {
                    if self.chain[k].is_empty() {
                        self.chain[k].push(ChainSlot::Link(self.leader_record(k, v)));
                    }
                    let position = self.chain[k].len();
                    let entry = self.copy(k, v, position, self.chain[k].clone());
                    let record = self.seats[k].put(position, entry.encode());
                    self.chain[k].push(ChainSlot::Link(record));
                }
                CellAction::EarlyCopy => {
                    let entry = self.copy(0, CellValue::Xt, 3, vec![ChainSlot::NoResponse; 3]);
                    self.seats[0].put(3, entry.encode());
                }
                CellAction::PutGarbageCopy(k) => {
                    let entry = self.copy(k, CellValue::G, 4, vec![ChainSlot::NoResponse; 4]);
                    self.seats[k].put(4, entry.encode());
                }
                CellAction::SignF => {}
            }
        }

        /// Core's reading of each attempt key: the value holding it and its
        /// chain state.
        fn read(&self, k: usize) -> Option<(CellValue, ChainState)> {
            let read = attempt_resolution(&self.cells[k], &self.seats[k].evidence())
                .expect("every seat is read and committed");
            match read.fact() {
                CellFact::Open => None,
                CellFact::Held { id, state } => {
                    let o = cell_objects();
                    let v = if id == o.f_xt {
                        CellValue::Xt
                    } else if id == o.f_xu {
                        CellValue::Xu
                    } else {
                        panic!("the key is held by an object the model never wrote")
                    };
                    Some((v, state))
                }
            }
        }
    }

    /// MR-DSM-0267 (G3 ruling B9, owner 2026-10-28): Core's attempt cells
    /// refine the attempt-key half of `tla/DSM_SofiSuccessorCells.tla` along
    /// 120 seeded traces of its `Next` (every fault off, `AttemptT = 0`), each
    /// step made as real writes at the two attempt cells of one parent with
    /// real signed exercises: the trader's, a rival's over the same parent,
    /// and garbage. At every step the value Core reads as holding each key is
    /// the model's occupant, the first recognized object at the leader whose
    /// own fields name the key (`UnrecognizedBytesNeverOccupy`,
    /// `RecognizedAttemptNamesItsKey`: garbage never, an exercise only at the
    /// attempt it names), and Core reads it final exactly where the model does
    /// (`FinalRequiresChainLinks`; early copies and garbage count for
    /// nothing), never takes a final back (`FinalityIsPermanent`) and holds at
    /// most one final per key (`AtMostOneFinalPerCoordinate`). The model's
    /// consumption predicates are the fulfillment model's, checked there.
    /// MUTATION CONTROL: recognizing an exercise at an attempt it does not
    /// name turns this red. The chain reading under each cell is the route
    /// chain's `evaluate`, whose controls run in its own correspondence.
    #[test]
    fn the_attempt_cells_refine_the_successor_cell_model() {
        let mut finals = 0usize;
        for trace in 0..120u64 {
            let mut seed = trace.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
            let mut model = CellsModel {
                leader: [Vec::new(), Vec::new()],
                linked: [[0; 3]; 2],
                early: 0,
                garbage: [0, 0],
                signed_f: None,
            };
            let mut writes = CellWrites::new();
            let mut ever_final: [Option<CellValue>; 2] = [None, None];
            for _ in 0..14 {
                for (k, ever) in ever_final.iter_mut().enumerate() {
                    let core = writes.read(k);
                    let expected = model.occupant(k).map(|v| {
                        let links = 1 + usize::from(model.links(k, v));
                        (v, ChainState::of_links(links).expect("a leader link"))
                    });
                    assert_eq!(core, expected, "trace {trace}, key {k}: {model:?}");
                    if let Some((v, ChainState::Final)) = core {
                        finals += 1;
                        assert!(
                            ever.is_none() || *ever == Some(v),
                            "trace {trace}: two finals at one key"
                        );
                        *ever = Some(v);
                    }
                    if let Some(v) = *ever {
                        assert_eq!(
                            core.map(|(held, _)| held),
                            Some(v),
                            "trace {trace}: a final was taken back"
                        );
                    }
                }
                let actions = cell_actions(&model);
                if actions.is_empty() {
                    // Only the model's `Idle` remains: the trace has reached a
                    // state it can only stutter in.
                    break;
                }
                seed ^= seed << 13;
                seed ^= seed >> 7;
                seed ^= seed << 17;
                let action = actions[(seed % actions.len() as u64) as usize];
                writes.apply(action);
                match action {
                    CellAction::PutRaw(k, v) => model.leader[k].push(v),
                    CellAction::PutCopy(k, v) => model.linked[k][v.index()] += 1,
                    CellAction::EarlyCopy => model.early += 1,
                    CellAction::PutGarbageCopy(k) => model.garbage[k] += 1,
                    CellAction::SignF => model.signed_f = Some(()),
                }
            }
        }
        assert!(finals > 0, "no trace reached a final");
    }
}
