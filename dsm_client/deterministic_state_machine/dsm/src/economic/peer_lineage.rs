// SPDX-License-Identifier: Apache-2.0

//! The foreign step verifier (DSM Amendments A47 and A14).
//!
//! A receiver accepts a peer's step only through the peer's carry (DSM
//! Amendment A47, owner 2026-12-14): a proof of the economic engine that the
//! peer's register reached its state at that position by valid steps from its
//! activation, each final at its own position, owing nothing
//! ([`crate::economic::payer_carry`]). [`validate_peer_step`] reads no
//! position before the one asked about. It:
//!
//! 1. verifies a carry published for that position under the pinned engine
//!    and program, and holds it to the peer's genesis, device and position; a
//!    missing carry, or one that does not verify, is refused
//!    ([`PeerLineageFailure::CarryRefused`]);
//! 2. holds it to the state this receiver kept of the peer, if any: at the
//!    same position the same root and claim, one position on the kept root as
//!    the root before; further on, the recursion stands for the steps between;
//! 3. validates the step itself from the root before it the carry proves, as
//!    Amendment A14 states the step: the claim final at the cell routed from
//!    that root (Tripwire; none is `Incomplete`, two are a fork, `Invalid`),
//!    authenticated (manifest by content address, the AK its authority
//!    evidence proves, the committed network's register set), and validated
//!    with the SAME `advance_validated` any device runs;
//! 4. binds the carry to that exact step: its claim, its roots before and
//!    after, its register set, and for a debit the source fact recomputed from
//!    the debit's own terms; for a credit (a sender checking its payee's
//!    release) the credit statement recomputed from the credit's objects and
//!    the payer's debit, the one this check accepted through the payer's carry.
//!
//! The receiver then keeps the peer's new head, from the proof
//! (`Checked::kept_states`), and the carry it accepted
//! (`Checked::accepted_carries`).
//!
//! [`replay_own_lineage`] re-verifies a wallet's OWN register from its
//! activation root when it is restored from its phrase (DSM Amendment A40);
//! it reads no other peer's positions: each credit's source in it is accepted
//! through its payer's carry, as above.
//!
//! [`peer_root_at`], [`peer_claim_at`] and [`scan_offline_boundaries`] read one
//! named position without kept state: they read `K_root(position)` at every
//! member (discovery: nothing found there is authority), take each claim found
//! to the cell routed from the parent it names (for a single-root claim, the
//! root its own witness was built on), and validate that step from that
//! parent.
//!
//! ## Sources
//!
//! A credit's source, in a step checked through a carry or replayed at
//! restore, is accepted the same way, through its payer's carry. It is an
//! online transfer, a debit that names no source of its own.
//!
//! ## Conditional positions
//!
//! A conditional claim (`C_q`) selects no root by its bytes. Its parent is the
//! root it names as its predecessor's, its void root, read among the roots the
//! claims one position back commit (SA-95). The claim must be final at the
//! cell routed from it, and the
//! [`ConditionalPositionResolver`] derives the root it selected from SoFi's
//! public objects for that position alone (SoFi Amendment S15). Nothing two
//! positions back is read.
//!
//! ## Offline boundaries
//!
//! A boundary is validated in its own step. Its account continues the one the
//! previous boundary left where this receiver recorded that one, and nothing
//! behind the step is read to find it. A settlement is held to the payment the
//! payer's origin cells hold, final, from the account the payer's boundary at
//! the position it names left (DSM Amendment A39): the payer's later
//! steps are never needed.
//!
//! A receiver finds the boundaries a payer published with
//! [`scan_offline_boundaries`]: the payer's positions read in order by register
//! key, within a bound the caller names, and only the steps whose substrate is
//! an offline boundary validated, each one hop.

use crate::common::domain_tags::{
    TAG_DSM_ECONOMIC_ADMISSION_MANIFEST, TAG_DSM_ECONOMIC_AUTHORITY_EVIDENCE,
    TAG_DSM_ECONOMIC_OFFLINE_BOUNDARY_EVIDENCE, TAG_DSM_ECONOMIC_SUCCESSOR_EVIDENCE,
    TAG_DSM_ECONOMIC_TRANSITION_WITNESS_OBJ,
};
use crate::crypto::domain::TaggedHashDomain;
use crate::economic::authority_evidence::{
    verify_authority_evidence, AuthorityEvidenceError, AuthorityFacts,
};
use crate::economic::claim::{AdmissionSubstrate, EconomicAdmissionManifest};
use crate::economic::claim_envelope::{RegisteredEconomicClaim, VerifiedEconomicRootClaim};
use crate::economic::decode::decode_admission_manifest;
use crate::economic::lineage::{
    activate, advance_validated, AcceptedClaim, AcceptedSubstrate, EconomicActivationSnapshot,
    EconomicValidationError, ValidatedEconomicRoot,
};
use crate::economic::provenance::{
    PeerLineageFailure, PeerSubstrate, ProvenanceResolver, ReserveReleaseWin,
    ValidatedPeerTransition,
};
use crate::economic::register::{
    economic_root_register_key, read_root_cell, resolve_for_trader, resolve_root_register_profile,
    root_claim_naming, RegisteredEconomicRoot, RootCell, RootRegisterProfile,
};
use crate::economic::successor_evidence::verify_dsm_successor_evidence;
use crate::route_chain::{CellEvidence, CellReading, ChainState};
use crate::sofi::wire::{ParentClaimRef, SofiResolutionClaim};
use crate::utils::text_id::encode_base32_crockford;

/// I/O the verifier needs: raw reads of the register cells it names, and
/// immutable objects by address. The fetcher supplies bytes, never a verdict:
/// the verifier evaluates every cell's route chains itself and re-checks every
/// address.
pub trait PeerEvidenceFetcher {
    /// Every value any member of the register holds under `K_root(position)`
    /// of `(genesis, device_id)`, as the member stores it (a route entry),
    /// read at every member without a route. It is
    /// where to look, never what is final: each claim found there is checked
    /// at the cell routed from the parent it names (DSM Amendment A14).
    /// `Incomplete` when no member answered.
    fn register_key_values(
        &self,
        genesis: &[u8; 32],
        device_id: &[u8; 32],
        position: u64,
    ) -> Result<Vec<Vec<u8>>, PeerLineageFailure>;
    /// Every seat's reads of `cell` (storage spec §9): the values each seat
    /// holds, its committed state from a mirror, and each later seat's own
    /// mirror of the leader. The verifier evaluates them.
    fn register_cell(&self, cell: &RootCell) -> Result<CellEvidence, PeerLineageFailure>;
    /// Every seat's reads of the offline origin `cell` (DSM Amendment A39
    /// draft), as for a register cell. The verifier evaluates them.
    fn origin_cell(
        &self,
        cell: &crate::offline_origin::OriginCell,
    ) -> Result<CellEvidence, PeerLineageFailure>;
    /// The release that installed `generation` of the native reserve
    /// `reserve_id`, established final by a walk of the reserve lineage from
    /// its genesis state, with the state it succeeded. `Incomplete` while
    /// the lineage has not reached that generation.
    fn native_reserve_release(
        &self,
        reserve_id: &[u8; 32],
        generation: u64,
    ) -> Result<ReserveReleaseWin, PeerLineageFailure>;
    /// The network's root-register set as the local catalog resolves it —
    /// CANDIDATE entries the caller must re-derive and check, never authority.
    fn root_register_candidate_set(
        &self,
        network_id: &[u8],
    ) -> Result<crate::ccb::StorageSetMembers, PeerLineageFailure>;
    /// Exact immutable bytes at `addr` under `namespace`.
    fn immutable(
        &self,
        namespace: TaggedHashDomain<'static>,
        addr: &[u8; 32],
    ) -> Result<Vec<u8>, PeerLineageFailure>;
    /// The certified key of the EK step at `addr` in `signer`'s chain, when
    /// this verifier holds the step: it is a party to that relationship, or
    /// it verified the step and recorded it (SA-93).
    fn held_ek_step(
        &self,
        signer: &[u8; 32],
        addr: &[u8; 32],
    ) -> Result<Option<Vec<u8>>, PeerLineageFailure>;
    /// The canonical `TokenPolicyV3` bytes rooted under `policy_commit` —
    /// the verifier's own anchoring (local store or the authoritative
    /// content-addressed path). The verifier re-hashes against the commit;
    /// unavailable is `Incomplete`, never `Invalid`.
    fn anchored_policy_bytes(
        &self,
        policy_commit: &[u8; 32],
    ) -> Result<Vec<u8>, PeerLineageFailure>;
    /// Every carry record published for `(genesis, device_id)`'s step at
    /// `position` (DSM Amendment A47), exact bytes, as many as the fetcher
    /// reads under the payer's locator. Anyone may publish there, so these
    /// are candidates, never a verdict: the verifier verifies and binds each.
    /// Nothing published is an empty list. `Incomplete` when no member
    /// answered.
    fn payer_carries(
        &self,
        genesis: &[u8; 32],
        device_id: &[u8; 32],
        position: u64,
    ) -> Result<Vec<Vec<u8>>, PeerLineageFailure>;
}

/// What a receiver validated itself of a peer's offline account: the account
/// as one of the peer's offline boundaries (a load or an unload) left it, at
/// the economic position of the step that admitted the boundary (the owner's
/// receive rule, 2026-10-22: offline acceptance only trusts what the receiver
/// recorded from the peer's online history).
///
/// The account is named by its anchor bundle `B`, which commits the anchor's
/// identity and keys and the peer's online identity. The fields are private:
/// one is built only from a boundary this module verified, in a step that
/// passed, and the only constructor from outside rehydrates what the receiver
/// recorded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerOfflineAccount {
    genesis: [u8; 32],
    device_id: [u8; 32],
    economic_position: u64,
    bundle: [u8; 32],
    account_root: [u8; 32],
    funding_chain: [u8; 32],
}

impl PeerOfflineAccount {
    /// The account `boundary` left, validated in the step at `position`;
    /// `None` for a settlement, which moves no offline account.
    fn validated(
        genesis: [u8; 32],
        device_id: [u8; 32],
        position: u64,
        boundary: &crate::economic::offline_boundary::VerifiedOfflineBoundary,
    ) -> Option<Self> {
        Some(Self {
            genesis,
            device_id,
            economic_position: position,
            bundle: boundary.bundle(),
            account_root: boundary.post_account_root()?,
            funding_chain: boundary.operation_id(),
        })
    }

    /// An offline account this device recorded, read back from its own store.
    ///
    /// **Only the receiver's store may call this**, with exactly the fields of
    /// an account this module produced and the receiver recorded. Anything
    /// read from a network or taken from a peer is not a validated account,
    /// and feeding it here is the fabrication the private fields exist to
    /// prevent.
    pub fn rehydrate_recorded(
        genesis: [u8; 32],
        device_id: [u8; 32],
        economic_position: u64,
        bundle: [u8; 32],
        account_root: [u8; 32],
        funding_chain: [u8; 32],
    ) -> Self {
        Self {
            genesis,
            device_id,
            economic_position,
            bundle,
            account_root,
            funding_chain,
        }
    }

    pub fn genesis(&self) -> &[u8; 32] {
        &self.genesis
    }

    pub fn device_id(&self) -> &[u8; 32] {
        &self.device_id
    }

    /// The economic position of the step that admitted the boundary.
    pub fn economic_position(&self) -> u64 {
        self.economic_position
    }

    /// The anchor bundle `B` that names the account.
    pub fn bundle(&self) -> &[u8; 32] {
        &self.bundle
    }

    /// The account's root after the boundary.
    pub fn account_root(&self) -> &[u8; 32] {
        &self.account_root
    }

    /// The account's funding chain after the boundary: the boundary's id.
    pub fn funding_chain(&self) -> &[u8; 32] {
        &self.funding_chain
    }
}

/// What this receiver recorded of its peers' offline accounts.
pub trait OfflineRecords {
    /// The offline account under `bundle` of `(genesis, device_id)` as the
    /// latest boundary this receiver recorded strictly below `position` left
    /// it, or `None` when it recorded none there.
    fn offline_account_below(
        &self,
        genesis: &[u8; 32],
        device_id: &[u8; 32],
        bundle: &[u8; 32],
        position: u64,
    ) -> Result<Option<PeerOfflineAccount>, PeerLineageFailure>;
}

/// The head of a peer this receiver accepted and keeps (DSM Amendment A47;
/// specs/README.md): the root the peer's step at `economic_position`
/// installed and the claim accepted there, from the carry this receiver
/// verified and the step it validated natively from the root before it the
/// carry proves. A later carry of that peer is held to it: at the same
/// position the same root and claim, one position on this root as its root
/// before; nothing the peer states takes its place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeptPeerState {
    genesis: [u8; 32],
    device_id: [u8; 32],
    economic_position: u64,
    economic_root: [u8; 32],
    accepted: ParentClaimRef,
    carry: Option<KeptCarry>,
}

/// What a receiver keeps of the carry it accepted a peer's head through,
/// beside the root and claim: the history root and authority fact the
/// verified carry states (`payer_carry::CarriedState`), which a conditional
/// carry of that peer one position on names as its parent's (cells 20 and
/// 24). Data only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KeptCarry {
    pub history: [u8; 32],
    pub authority: [u8; 32],
}

impl KeptPeerState {
    /// A state this device kept, read back from its own store.
    ///
    /// **Only the receiver's store may call this**, with exactly the fields
    /// of a state this module produced and the receiver recorded.
    pub fn rehydrate_kept(
        genesis: [u8; 32],
        device_id: [u8; 32],
        economic_position: u64,
        economic_root: [u8; 32],
        accepted: ParentClaimRef,
    ) -> Self {
        Self {
            genesis,
            device_id,
            economic_position,
            economic_root,
            accepted,
            carry: None,
        }
    }

    /// A kept state with the carry it was accepted through, read back from
    /// the receiver's own store. **Only the receiver's store may call this**,
    /// as [`Self::rehydrate_kept`].
    pub fn with_kept_carry(mut self, carry: KeptCarry) -> Self {
        self.carry = Some(carry);
        self
    }

    pub fn genesis(&self) -> &[u8; 32] {
        &self.genesis
    }
    pub fn device_id(&self) -> &[u8; 32] {
        &self.device_id
    }
    pub fn economic_position(&self) -> u64 {
        self.economic_position
    }
    pub fn economic_root(&self) -> &[u8; 32] {
        &self.economic_root
    }
    /// The claim accepted at this state's position.
    pub fn accepted(&self) -> &ParentClaimRef {
        &self.accepted
    }
    /// The carry this state was accepted through, when it was accepted
    /// through one and the receiver kept it.
    pub fn kept_carry(&self) -> Option<&KeptCarry> {
        self.carry.as_ref()
    }
    /// This state as the parent carry of the peer's conditional carry one
    /// position on (`payer_carry::bind_to_conditional`), when it was kept
    /// with its carry and of a single-root claim: the claim the carry named
    /// was bound to the step's envelope when it was accepted, and the
    /// accepted claim is named by that envelope's digest. Data only.
    pub fn parent_carry(&self) -> Option<crate::economic::payer_carry::ParentCarry> {
        use crate::economic::payer_carry::{ParentCarriedClaim, ParentCarry};
        let carry = self.carry?;
        let ParentClaimRef::SingleRoot { claim_ref } = self.accepted else {
            return None;
        };
        Some(ParentCarry {
            position: self.economic_position,
            root: self.economic_root,
            history: carry.history,
            authority: carry.authority,
            claim: ParentCarriedClaim::SingleRoot { claim_ref },
        })
    }}

/// The heads of its peers this receiver accepted and kept.
pub trait KeptPeerStates {
    /// The state of `(genesis, device_id)` this receiver kept at the highest
    /// position strictly below `position`, or `None` when it kept none there.
    fn kept_below(
        &self,
        genesis: &[u8; 32],
        device_id: &[u8; 32],
        position: u64,
    ) -> Result<Option<KeptPeerState>, PeerLineageFailure>;
}

/// What a receiver recorded of its peers that a check holds a step to: their
/// offline accounts, and the heads of them it accepted and kept.
pub trait ReceiverRecords: OfflineRecords + KeptPeerStates {}

impl<T: OfflineRecords + KeptPeerStates> ReceiverRecords for T {}

/// An offline boundary continues the account its previous boundary left, where
/// this receiver recorded that one (the owner's funding ancestry). Where it
/// recorded none, nothing behind the step is read to find it (DSM Amendment
/// A14: first contact is not a special case).
pub fn continues_the_account(
    since: crate::economic::offline_boundary::BoundarySince,
    previous: Option<&PeerOfflineAccount>,
) -> Result<(), PeerLineageFailure> {
    use crate::economic::offline_boundary::BoundarySince;
    match (since, previous) {
        (_, None) => Ok(()),
        (BoundarySince::Previous { account_root }, Some(previous))
            if account_root == previous.account_root =>
        {
            Ok(())
        }
        (BoundarySince::Opened { .. } | BoundarySince::Previous { .. }, Some(_)) => Err(invalid(
            "an offline boundary that does not continue the account its previous boundary left",
        )),
    }
}

/// Derives the root a conditional SoFi position selected, from SoFi's public
/// objects for that position alone (SoFi Amendment S15).
pub trait ConditionalPositionResolver {
    /// `q = previous.economic_position() + 1`; `parent` is the claim accepted
    /// at `q − 1`, and `held` is the claim final at `K_root(q)`. Returns the
    /// root `q` selected and the claim accepted at `q`, or why it cannot:
    /// `Invalid` for a verified contradiction, `Incomplete` or `Unresolved`
    /// while the facts are not in hand or do not decide `q` yet.
    fn resolve(
        &self,
        previous: &ValidatedEconomicRoot,
        parent: &ParentClaimRef,
        held: &SofiResolutionClaim,
    ) -> Result<(ValidatedEconomicRoot, AcceptedClaim), PeerLineageFailure>;

    /// [`Self::resolve`], with what native resolution read of the position
    /// handed back beside its answer, as data: the same reads and the same
    /// answer (`sofi::resolve::Verifier::peer_position_read`). A conditional
    /// carry of the position is bound to these readings
    /// (`payer_carry::bind_to_conditional`). A resolver that hands back none
    /// answers `None`, and no conditional carry binds through it.
    fn resolve_read(
        &self,
        previous: &ValidatedEconomicRoot,
        parent: &ParentClaimRef,
        held: &SofiResolutionClaim,
    ) -> Result<
        (
            ValidatedEconomicRoot,
            AcceptedClaim,
            Option<crate::sofi::resolve::PositionReading>,
        ),
        PeerLineageFailure,
    > {
        let (root, claim) = self.resolve(previous, parent, held)?;
        Ok((root, claim, None))
    }

    /// The same position of a wallet's OWN lineage, replayed by that wallet
    /// restored from its phrase (DSM Amendment A40): what [`Self::resolve`]
    /// answers, with the leaves and vault states the resolution installed,
    /// derived from the same facts as the trader's device derived them.
    fn replay(
        &self,
        previous: &ValidatedEconomicRoot,
        parent: &ParentClaimRef,
        held: &SofiResolutionClaim,
    ) -> Result<crate::sofi::lineage::ResolvedAdvance, PeerLineageFailure>;
}

/// What one check of a peer cost, in lookup stages: one carry verified for
/// each candidate read under the payer's locator and one routed read for the
/// step it carries (DSM Amendment A47); one probe and one routed read for each
/// claim found at a position read without kept state; one position back for
/// each conditional claim's parent resolved; and one step for each credit's
/// source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StepCost {
    /// Unrouted reads of a register key at every member.
    pub register_probes: u32,
    /// Routed reads of a root cell.
    pub routed_reads: u32,
    /// Credit sources validated, one step each.
    pub source_steps: u32,
    /// Conditional claims whose parent was read one position back.
    pub conditional_hops: u32,
    /// Carry candidates read and checked.
    pub carries_checked: u32,
}

/// An answer about one step of a peer, with what checking it cost and what the
/// step left for this receiver to record.
#[derive(Debug)]
pub struct Checked<T> {
    answer: T,
    cost: StepCost,
    offline_accounts: Vec<PeerOfflineAccount>,
    ek_steps: Vec<crate::economic::peer_acceptance::VerifiedEkStep>,
    kept_states: Vec<KeptPeerState>,
    accepted_carries: Vec<crate::economic::payer_carry::AcceptedCarry>,
}

impl<T> Checked<T> {
    /// Every head of a peer this check accepted through its carry: what the
    /// receiver keeps, so its next check of that peer is held to it.
    pub fn kept_states(&self) -> &[KeptPeerState] {
        &self.kept_states
    }

    /// Every carry this check accepted a peer's step through, exact bytes.
    pub fn accepted_carries(&self) -> &[crate::economic::payer_carry::AcceptedCarry] {
        &self.accepted_carries
    }

    pub fn answer(&self) -> &T {
        &self.answer
    }

    pub fn cost(&self) -> StepCost {
        self.cost
    }

    /// Every EK step this check fetched and verified, each in a step that
    /// passed whole: the verifier records them, and a later check starts from
    /// them (SA-93).
    pub fn ek_steps(&self) -> &[crate::economic::peer_acceptance::VerifiedEkStep] {
        &self.ek_steps
    }

    /// Every offline account this check validated: what each offline boundary
    /// it passed left, each from a step that passed whole.
    pub fn offline_accounts(&self) -> &[PeerOfflineAccount] {
        &self.offline_accounts
    }

    pub fn into_answer(self) -> T {
        self.answer
    }
}

/// [`validate_peer_step`]'s answer when it accepts no transition: the
/// verdict, and what the check left to keep. Only an offered conditional SoFi
/// position bound through its conditional carry leaves anything: the verdict
/// stays `Unresolved` (a conditional position has no transition), and the
/// head at that position, with the carry it was bound through, is handed back
/// for the receiver to keep, so the peer's next step is held to it. Every
/// other verdict keeps nothing.
#[derive(Debug)]
pub struct NoTransition {
    failure: PeerLineageFailure,
    kept: Option<Checked<()>>,
}

impl NoTransition {
    pub fn failure(&self) -> &PeerLineageFailure {
        &self.failure
    }

    /// What the check left to keep: the bound conditional head, or nothing.
    pub fn kept(&self) -> Option<&Checked<()>> {
        self.kept.as_ref()
    }

    pub fn into_failure(self) -> PeerLineageFailure {
        self.failure
    }

    pub fn into_parts(self) -> (PeerLineageFailure, Option<Checked<()>>) {
        (self.failure, self.kept)
    }
}

impl From<PeerLineageFailure> for NoTransition {
    fn from(failure: PeerLineageFailure) -> Self {
        Self {
            failure,
            kept: None,
        }
    }
}

/// A peer's step at `target_position`, accepted through the peer's carry (DSM
/// Amendment A47, owner 2026-12-14): a carry published for that position,
/// verified under the pinned economic engine, owing nothing, of the peer's
/// genesis and device at that position; held to the head this receiver kept of
/// the peer; the step itself validated natively from the root before it the
/// carry proves (the claim final at the cell routed from that root, with the
/// predicate any device runs, as Amendment A14 states the step); and the carry
/// bound to that exact debit, its source fact recomputed from the debit's
/// terms. No position before the target is read. A missing carry, or one that
/// does not verify or bind, is [`PeerLineageFailure::CarryRefused`]: nothing
/// accepts the step without one. A step the carry does not cover (anything but
/// a transfer debit) is refused the same way. An offered conditional SoFi
/// position bound through its conditional carry is `Unresolved`, with the
/// head it bound handed back to keep ([`NoTransition::kept`]).
pub fn validate_peer_step(
    fetcher: &dyn PeerEvidenceFetcher,
    expected_network_id: &[u8],
    peer_genesis: &[u8; 32],
    peer_devid: &[u8; 32],
    target_position: u64,
    records: &dyn ReceiverRecords,
    conditional: &dyn ConditionalPositionResolver,
) -> Result<Checked<ValidatedPeerTransition>, NoTransition> {
    if target_position == 0 {
        return Err(invalid(
            "position 0 is the activation root; it has no transition to validate",
        )
        .into());
    }
    let verifier =
        Verifier::new(fetcher, expected_network_id, records, conditional)?.keeping(records);
    let step = verifier.step_at(peer_genesis, peer_devid, target_position, StepRole::Offered);
    verifier.offered_answer(peer_genesis, peer_devid, target_position, step)
}

/// Why a replay of a wallet's own register stopped.
#[derive(Debug)]
pub enum HeadStop {
    /// No claim holds the register's next cell: the replay reached its head.
    Head,
    /// A position is not decided yet. What the replay proved before it stands.
    Short(String),
}

/// How far a replay of a wallet's own register went.
struct OwnReplay {
    reached: u64,
    stop: HeadStop,
}

/// A wallet's own lineage as its register holds it, re-verified from the
/// activation root with the predicate any device runs for a peer (DSM
/// Amendment A14), and the leaves its validated steps installed, folded from
/// each step's witness. What a wallet restored from its phrase admits as its
/// own head: nothing it held locally is read.
#[derive(Debug)]
pub struct OwnLineage {
    reached: u64,
    admitted: Vec<crate::economic::lineage::AdmittedEconomicPosition>,
    rows: Vec<crate::economic::lineage::LeafRow>,
    balances: std::collections::BTreeMap<[u8; 32], u64>,
    vault_heads: Vec<crate::sofi::validation::VaultPostState>,
    stop: HeadStop,
}

impl OwnLineage {
    /// The state each vault a realized SoFi position of this lineage moved is
    /// in after it, in the order the positions were taken: what the wallet's
    /// device recorded when it admitted each one.
    pub fn vault_heads(&self) -> &[crate::sofi::validation::VaultPostState] {
        &self.vault_heads
    }

    /// The last position the replay proved; 0 when the wallet admitted nothing.
    pub fn reached(&self) -> u64 {
        self.reached
    }

    /// The admitted position at the head, `None` when the wallet admitted
    /// nothing.
    pub fn head(&self) -> Option<&crate::economic::lineage::AdmittedEconomicPosition> {
        self.admitted.last()
    }

    /// Every position the replay proved, from position 1 to the head, as the
    /// wallet's device admitted each: what a later step of its own names, and
    /// what a vault walk reads of this wallet at a position before its head.
    pub fn admitted(&self) -> &[crate::economic::lineage::AdmittedEconomicPosition] {
        &self.admitted
    }

    /// Every leaf the head root holds: `(leaf key, leaf value, state bytes)`.
    pub fn rows(&self) -> &[crate::economic::lineage::LeafRow] {
        &self.rows
    }

    /// Every balance the head root holds, by policy commit.
    pub fn balances(&self) -> &std::collections::BTreeMap<[u8; 32], u64> {
        &self.balances
    }

    /// Why the replay stopped: only `Head` is the wallet's whole lineage.
    pub fn stop(&self) -> &HeadStop {
        &self.stop
    }
}

/// The heads a receiver kept of every peer but one: a replay of that one's own
/// lineage holds nothing of it, and its credits' sources are held to the heads
/// kept of their payers.
struct KeptOfOthers<'a, R: ReceiverRecords + ?Sized> {
    records: &'a R,
    own: PeerKey,
}

impl<R: ReceiverRecords + ?Sized> KeptPeerStates for KeptOfOthers<'_, R> {
    fn kept_below(
        &self,
        genesis: &[u8; 32],
        device_id: &[u8; 32],
        position: u64,
    ) -> Result<Option<KeptPeerState>, PeerLineageFailure> {
        if (*genesis, *device_id) == self.own {
            return Ok(None);
        }
        self.records.kept_below(genesis, device_id, position)
    }
}

/// Re-verify the lineage of `(genesis, device_id)` from its activation root to
/// its head, and fold the leaves its steps installed. Each step is read at the
/// cell routed from the root proved before it and validated from that root,
/// its credits' sources each through its payer's carry; every leaf comes from a
/// validated witness, or, at a SoFi position that realized, from what its
/// resolution installed, derived from SoFi's public objects as the trader's
/// device derived it ([`ConditionalPositionResolver::replay`]). The folded
/// leaves must recompute every root the replay proved. A position nothing
/// decides yet ends the replay short.
pub fn replay_own_lineage<R: ReceiverRecords>(
    fetcher: &dyn PeerEvidenceFetcher,
    expected_network_id: &[u8],
    genesis: &[u8; 32],
    device_id: &[u8; 32],
    records: &R,
    conditional: &dyn ConditionalPositionResolver,
) -> Result<Checked<OwnLineage>, PeerLineageFailure> {
    let kept = KeptOfOthers {
        records,
        own: (*genesis, *device_id),
    };
    let verifier =
        Verifier::new(fetcher, expected_network_id, records, conditional)?.keeping(&kept);
    let replay = verifier.own_toward_head(genesis, device_id)?;
    let lineage = verifier.fold_own(genesis, device_id, replay)?;
    Ok(verifier.checked(lineage))
}

/// The root a peer selected AT `position`, and the reference a later `P`
/// names that position by (SoFi Amendment S15): the step there validated
/// from its own parent, or, when its claim is conditional, resolved through
/// `conditional` from the step one position back.
///
/// Position 0 is the activation root, where no claim was accepted for a `P`
/// to name, and is `Invalid`.
pub fn peer_root_at(
    fetcher: &dyn PeerEvidenceFetcher,
    expected_network_id: &[u8],
    peer_genesis: &[u8; 32],
    peer_devid: &[u8; 32],
    position: u64,
    records: &dyn OfflineRecords,
    conditional: &dyn ConditionalPositionResolver,
) -> Result<Checked<(ValidatedEconomicRoot, ParentClaimRef)>, PeerLineageFailure> {
    if position == 0 {
        return Err(invalid(
            "position 0 is the activation root: no claim was accepted there for a P to name as \
             its parent",
        ));
    }
    let verifier = Verifier::new(fetcher, expected_network_id, records, conditional)?;
    let at = verifier.located(peer_genesis, peer_devid, position, ConditionalAt::Resolve)?;
    let answer = match &at.claim {
        RegisteredEconomicClaim::SingleRoot(claim) => {
            let step = verifier.full_step(
                peer_genesis,
                peer_devid,
                position,
                &at.parent,
                claim,
                StepRole::Offered,
            )?;
            (
                *step.validated_root(),
                ParentClaimRef::SingleRoot {
                    claim_ref: step.accepted_claim().claim_ref(),
                },
            )
        }
        RegisteredEconomicClaim::ConditionalSofi(held) => {
            let (root, _) = verifier.resolve_conditional(
                peer_genesis,
                peer_devid,
                position,
                &at.parent,
                held,
            )?;
            (
                root,
                ParentClaimRef::Conditional {
                    fulfillment_id: held.fulfillment_id,
                },
            )
        }
    };
    Ok(verifier.checked(answer))
}

/// The claim a peer accepted AT `position` (SoFi Amendment S15,
/// MR-SOFI-0347): what a setup naming that position is checked against. The
/// step there is validated from its own parent, or, when its claim is
/// conditional, resolved from the step one position back, so a setup made
/// right after a SoFi position is checked against the claim that position's
/// resolution accepted.
pub fn peer_claim_at(
    fetcher: &dyn PeerEvidenceFetcher,
    expected_network_id: &[u8],
    peer_genesis: &[u8; 32],
    peer_devid: &[u8; 32],
    position: u64,
    records: &dyn OfflineRecords,
    conditional: &dyn ConditionalPositionResolver,
) -> Result<Checked<AcceptedClaim>, PeerLineageFailure> {
    if position == 0 {
        return Err(invalid(
            "position 0 is the activation root: no claim was accepted there",
        ));
    }
    let verifier = Verifier::new(fetcher, expected_network_id, records, conditional)?;
    let at = verifier.located(peer_genesis, peer_devid, position, ConditionalAt::Resolve)?;
    let answer = match &at.claim {
        RegisteredEconomicClaim::SingleRoot(claim) => *verifier
            .full_step(
                peer_genesis,
                peer_devid,
                position,
                &at.parent,
                claim,
                StepRole::Offered,
            )?
            .accepted_claim(),
        RegisteredEconomicClaim::ConditionalSofi(held) => {
            let (.., accepted) = verifier.resolve_conditional(
                peer_genesis,
                peer_devid,
                position,
                &at.parent,
                held,
            )?;
            accepted
        }
    };
    Ok(verifier.checked(answer))
}

/// How many positions of a payer one [`scan_offline_boundaries`] reads. The
/// scan keeps no record of the positions it passed, so a payer's next boundary
/// further than this past the start the caller names is not found.
pub const OFFLINE_SCAN_POSITIONS: u64 = 512;

/// How far a scan of a peer's offline boundaries read.
#[derive(Debug)]
pub struct OfflineScan {
    reached: u64,
    stop: ScanStop,
}

/// Why a scan of a peer's offline boundaries stopped.
#[derive(Debug)]
pub enum ScanStop {
    /// No member holds a claim of the peer at the next position.
    Head,
    /// The scan read the positions it was asked to.
    Bound,
    /// A read did not decide a position yet. What the scan validated before it
    /// stands.
    Short(String),
}

impl OfflineScan {
    /// The last position the scan read past; the position before its start
    /// when it read none.
    pub fn reached(&self) -> u64 {
        self.reached
    }

    /// Why the scan stopped.
    pub fn stop(&self) -> &ScanStop {
        &self.stop
    }
}

/// Read `positions` of a peer in order, by register key, and validate one hop only the steps whose substrate is an offline boundary, so
/// the receiver records the accounts they left and the payments they exposed.
/// No other step is validated and nothing is recorded of it. A boundary that
/// verifies as wrong is `Invalid`, and nothing of the scan is recorded.
pub fn scan_offline_boundaries(
    fetcher: &dyn PeerEvidenceFetcher,
    expected_network_id: &[u8],
    peer_genesis: &[u8; 32],
    peer_devid: &[u8; 32],
    positions: std::ops::Range<u64>,
    records: &dyn OfflineRecords,
    conditional: &dyn ConditionalPositionResolver,
) -> Result<Checked<OfflineScan>, PeerLineageFailure> {
    if positions.start == 0 {
        return Err(invalid(
            "position 0 is the activation root; it holds no offline boundary",
        ));
    }
    let verifier = Verifier::new(fetcher, expected_network_id, records, conditional)?;
    let answer = verifier.offline_boundaries(peer_genesis, peer_devid, positions)?;
    Ok(verifier.checked(answer))
}

/// A failure met inside a step, kept in its own class and located at the
/// position where it was met.
fn at_position(position: u64, failure: PeerLineageFailure) -> PeerLineageFailure {
    match failure {
        PeerLineageFailure::Incomplete(m) => {
            PeerLineageFailure::Incomplete(format!("at position {position}: {m}"))
        }
        PeerLineageFailure::Invalid(m) => {
            PeerLineageFailure::Invalid(format!("at position {position}: {m}"))
        }
        PeerLineageFailure::Quarantined(m) => {
            PeerLineageFailure::Quarantined(format!("at position {position}: {m}"))
        }
        PeerLineageFailure::Unresolved(m) => {
            PeerLineageFailure::Unresolved(format!("at position {position}: {m}"))
        }
        PeerLineageFailure::CarryRefused(refusal) => PeerLineageFailure::CarryRefused(refusal),
    }
}

/// The class of a step's validation failure. Evidence that verified as
/// wrong is `Invalid`; evidence that could not be established — a nested
/// peer's lineage, a reserve release, a token policy, acceptance evidence —
/// keeps the class it was established in, so an outage anywhere below a step
/// is retried and never read as a forgery (storage spec §4: a fact that is
/// not established is never read as its negation).
fn step_failure(position: u64, e: EconomicValidationError) -> PeerLineageFailure {
    use crate::economic::provenance::ProvenanceError as P;
    let invalid_at = |e: &dyn core::fmt::Display| invalid(format!("validation at {position}: {e}"));
    match e {
        EconomicValidationError::Provenance(p) => match p {
            P::GenesisReleasePolicy(failure)
            | P::PeerTransitionNotValidated { failure, .. }
            | P::AcceptanceEvidence(failure)
            | P::OwnerLineage(failure)
            | P::RegisterNotEstablished(failure)
            | P::ReleaseNotEstablished { failure, .. } => at_position(position, failure),
            P::GenesisReleaseInvalid(..)
            | P::PeerDebitIsNotAnOnlineTransfer
            | P::NotAnOfflineUnload
            | P::PeerDebitNotAddressedToConsumer
            | P::PeerDebitIndexIsNotTheOperationDebit
            | P::PeerWitnessDoesNotMatchValidatedRoot
            | P::SofiLineageNotEligible
            | P::PeerMutationIsNotADebit { .. }
            | P::AssetMismatch { .. }
            | P::AmountMismatch { .. }
            | P::IndexOutOfRange { .. }
            | P::NotACredit { .. }
            | P::DuplicateSourceId
            | P::SourceNotRecordedAsConsumed { .. }
            | P::ConsumedByAnotherOperation
            | P::NotTheCanonicalReserve { .. }
            | P::GenerationIsGenesis
            | P::ReleaseInvalid(..)
            | P::ReleaseParentNotOnTheReserve(..)
            | P::ReleaseNotTheSuccessor(..)
            | P::ReleaseIsNotTheEstablishedStep { .. }
            | P::ReleaseRecipientMismatch
            | P::ReleaseBindingMismatch
            | P::ReleaseEvidenceAddrMismatch
            | P::RegisterNotResolvable(..) => invalid_at(&p),
        },
        EconomicValidationError::PreRootIsNotThePredecessor { .. }
        | EconomicValidationError::PositionIsNotSuccessor { .. }
        | EconomicValidationError::RegisteredClaimNamesAnotherTrader
        | EconomicValidationError::SetupPositionIsNotThePredecessor { .. }
        | EconomicValidationError::SetupRootIsNotTheDerivedRoot { .. }
        | EconomicValidationError::RegisteredRootDiffersFromWitness { .. }
        | EconomicValidationError::Transition(..)
        | EconomicValidationError::OperationDigestMismatch { .. }
        | EconomicValidationError::EconomicOperationIdMismatch { .. }
        | EconomicValidationError::SubstrateKindMismatch
        | EconomicValidationError::SubstrateEvidenceMismatch { .. }
        | EconomicValidationError::OfflineBoundaryIdMismatch { .. }
        | EconomicValidationError::WriteSet(..)
        | EconomicValidationError::ManifestAddrMismatch { .. }
        | EconomicValidationError::Manifest(..) => invalid_at(&e),
    }
}

fn incomplete(m: impl Into<String>) -> PeerLineageFailure {
    PeerLineageFailure::Incomplete(m.into())
}

fn invalid(m: impl Into<String>) -> PeerLineageFailure {
    PeerLineageFailure::Invalid(m.into())
}

/// The network's root register, resolved once per verification: the pinned
/// profile, and the catalog's candidate set checked against it. Every root
/// cell of the verification is routed over this set. A catalog that offers
/// another set is this verifier's own fault, never the peer's, so it is not
/// `Invalid`.
struct Register {
    profile: RootRegisterProfile,
    set: crate::ccb::StorageSetMembers,
}

impl Register {
    fn resolve(
        fetcher: &dyn PeerEvidenceFetcher,
        expected_network_id: &[u8],
    ) -> Result<Self, PeerLineageFailure> {
        let profile = resolve_root_register_profile(expected_network_id)
            .map_err(|e| incomplete(format!("no root register for this network: {e}")))?;
        let set = fetcher.root_register_candidate_set(expected_network_id)?;
        profile.verify_candidate(&set).map_err(|e| {
            incomplete(format!(
                "the catalog's root register set is not the pinned one: {e}"
            ))
        })?;
        Ok(Self { profile, set })
    }
}

/// The parent a step is validated from: the root at the position before, and
/// the claim accepted there when it was read for a conditional claim to name
/// (`None` otherwise, and always at the activation root).
#[derive(Clone, Copy)]
struct ChainPoint {
    root: ValidatedEconomicRoot,
    accepted: Option<ParentClaimRef>,
}

/// A single-root claim authenticated at its position.
struct Authenticated {
    manifest: EconomicAdmissionManifest,
    manifest_addr: [u8; 32],
    facts: AuthorityFacts,
}

/// Why a step is being validated, which decides where its own provenance
/// questions go.
#[derive(Clone, Copy)]
enum StepRole {
    /// The step asked about: each of its credits' sources is validated as a
    /// source, one hop.
    Offered,
    /// A credit's source step: it must be an online transfer, a debit that
    /// names no source of its own.
    Source,
}

/// What a conditional claim found at a position means to the question asked
/// there.
#[derive(Clone, Copy)]
enum ConditionalAt {
    /// Its root is wanted: it is resolved from the step one position back.
    Resolve,
    /// A transition is wanted: a conditional position has none yet, and the
    /// peer is mid-route.
    Unresolved,
    /// A credit's source is wanted: a conditional position is not an online
    /// transfer.
    Invalid,
}

/// A claim of a peer final at its position, and the parent it was found
/// final from.
struct Located {
    parent: ChainPoint,
    claim: RegisteredEconomicClaim,
}

/// A peer, by its genesis and device id.
type PeerKey = ([u8; 32], [u8; 32]);

/// The states of each peer a check proved, by position.
type ProvedStates =
    std::collections::BTreeMap<PeerKey, std::collections::BTreeMap<u64, KeptPeerState>>;

struct Verifier<'a> {
    fetcher: &'a dyn PeerEvidenceFetcher,
    expected_network_id: &'a [u8],
    register: Register,
    records: &'a dyn OfflineRecords,
    conditional: &'a dyn ConditionalPositionResolver,
    /// What this check has cost so far, counted as it reads.
    cost: std::cell::Cell<StepCost>,
    /// Every offline account a step this check validated left: each boundary
    /// in a step that passed.
    offline_accounts: std::cell::RefCell<Vec<PeerOfflineAccount>>,
    /// Every EK step a step this check validated fetched and verified; a later
    /// step of the same check holds them.
    ek_steps: std::cell::RefCell<Vec<crate::economic::peer_acceptance::VerifiedEkStep>>,
    /// The heads this receiver kept of its peers, when the check accepts a
    /// peer's step through its carry (DSM Amendment A47). `None` for a check
    /// that reads one position alone.
    kept: Option<&'a dyn KeptPeerStates>,
    /// Every state of a peer this check proved, by peer and position.
    proved: std::cell::RefCell<ProvedStates>,
    /// Every carry this check accepted a peer's step through.
    accepted_carries: std::cell::RefCell<Vec<crate::economic::payer_carry::AcceptedCarry>>,
    /// Every debit this check accepted through its payer's carry, with the
    /// root before it the carry proved: what a credit funded by it is bound
    /// to.
    bound_debits: std::cell::RefCell<BoundDebits>,
    /// What each step this check validated changed: its witness, or the claim a
    /// conditional position's resolution accepted. A wallet restored from its
    /// phrase folds its own (`replay_own_lineage`).
    replayed: std::cell::RefCell<std::collections::BTreeMap<(PeerKey, u64), Replayed>>,
}

/// What one validated step changed, as a replay of the lineage folds it.
#[derive(Debug, Clone)]
enum Replayed {
    /// An ordinary step: its witness, validated against its parent.
    Witnessed(crate::economic::witness::EconomicTransitionWitness),
    /// A conditional SoFi position, by the claim its resolution accepted, and
    /// what it was resolved from: the root and claim proved before it and the
    /// claim final at its root cell.
    Resolved {
        claim_ref: [u8; 32],
        fulfillment_id: [u8; 32],
        previous: ValidatedEconomicRoot,
        parent: ParentClaimRef,
        held: SofiResolutionClaim,
    },
}

/// A claim's identity at its cell: the entry digest the register recognizes
/// it by (a single-root claim by its exact bytes, a conditional one by its
/// derived body `C_q`).
fn claim_identity(claim: &RegisteredEconomicClaim) -> [u8; 32] {
    match claim {
        RegisteredEconomicClaim::SingleRoot(c) => {
            crate::storage_cell::entry_digest(c.envelope_bytes())
        }
        RegisteredEconomicClaim::ConditionalSofi(c) => {
            crate::storage_cell::entry_digest(&c.encode())
        }
    }
}

impl<'a> Verifier<'a> {
    fn new(
        fetcher: &'a dyn PeerEvidenceFetcher,
        expected_network_id: &'a [u8],
        records: &'a dyn OfflineRecords,
        conditional: &'a dyn ConditionalPositionResolver,
    ) -> Result<Self, PeerLineageFailure> {
        Ok(Self {
            fetcher,
            expected_network_id,
            register: Register::resolve(fetcher, expected_network_id)?,
            records,
            conditional,
            cost: std::cell::Cell::new(StepCost {
                register_probes: 0,
                routed_reads: 0,
                source_steps: 0,
                conditional_hops: 0,
                carries_checked: 0,
            }),
            offline_accounts: std::cell::RefCell::new(Vec::new()),
            ek_steps: std::cell::RefCell::new(Vec::new()),
            kept: None,
            proved: std::cell::RefCell::new(std::collections::BTreeMap::new()),
            accepted_carries: std::cell::RefCell::new(Vec::new()),
            bound_debits: std::cell::RefCell::new(std::collections::BTreeMap::new()),
            replayed: std::cell::RefCell::new(std::collections::BTreeMap::new()),
        })
    }

    /// This check accepts every peer's step it validates through the peer's
    /// carry, held to the head this receiver kept of the peer.
    fn keeping(mut self, kept: &'a dyn KeptPeerStates) -> Self {
        self.kept = Some(kept);
        self
    }
}

impl Verifier<'_> {
    /// `answer`, with what this check cost and what it left to record.
    fn checked<T>(self, answer: T) -> Checked<T> {
        Checked {
            answer,
            cost: self.cost.get(),
            offline_accounts: self.offline_accounts.into_inner(),
            ek_steps: self.ek_steps.into_inner(),
            kept_states: self
                .proved
                .into_inner()
                .into_values()
                .flat_map(|states| states.into_values())
                .collect(),
            accepted_carries: self.accepted_carries.into_inner(),
        }
    }

    /// The answer at an offered `position`: the validated transition with
    /// what the check left to record, or the verdict. An `Unresolved` verdict
    /// at a conditional position this check bound through its conditional
    /// carry hands back that head, with its carry, and nothing else; every
    /// other verdict keeps nothing.
    fn offered_answer(
        self,
        genesis: &[u8; 32],
        device_id: &[u8; 32],
        position: u64,
        step: Result<ValidatedPeerTransition, PeerLineageFailure>,
    ) -> Result<Checked<ValidatedPeerTransition>, NoTransition> {
        let failure = match step {
            Ok(answer) => return Ok(self.checked(answer)),
            Err(failure) => failure,
        };
        if !matches!(failure, PeerLineageFailure::Unresolved(_)) {
            return Err(failure.into());
        }
        let bound = self
            .proved
            .borrow()
            .get(&(*genesis, *device_id))
            .and_then(|states| states.get(&position))
            .copied()
            .filter(|state| {
                matches!(state.accepted, ParentClaimRef::Conditional { .. })
                    && state.carry.is_some()
            });
        let Some(head) = bound else {
            return Err(failure.into());
        };
        Err(NoTransition {
            failure,
            kept: Some(Checked {
                answer: (),
                cost: self.cost.get(),
                offline_accounts: Vec::new(),
                ek_steps: Vec::new(),
                kept_states: vec![head],
                accepted_carries: Vec::new(),
            }),
        })
    }

    /// The key of the EK step at `addr` in `signer`'s chain, when this verifier
    /// holds it: one an earlier step of this check verified, or one the
    /// fetcher holds (its own relationships', and those it recorded).
    fn held_ek_step(
        &self,
        signer: &[u8; 32],
        addr: &[u8; 32],
    ) -> Result<Option<Vec<u8>>, PeerLineageFailure> {
        let verified = self
            .ek_steps
            .borrow()
            .iter()
            .find(|step| step.signer == *signer && step.addr == *addr)
            .map(|step| step.ek_pk.clone());
        match verified {
            Some(key) => Ok(Some(key)),
            None => self.fetcher.held_ek_step(signer, addr),
        }
    }

    fn count(&self, add: impl FnOnce(&mut StepCost)) {
        let mut cost = self.cost.get();
        add(&mut cost);
        self.cost.set(cost);
    }
    /// The claim final at `position`'s root cell, routed from the root
    /// authenticated at the position before. Only a claim naming
    /// `K_root(position)` is recognized there, and the key is a hash of
    /// `(G, DevID, position)`, so the claim that holds the cell is this
    /// peer's at this position; any other bytes count as nothing, however
    /// early they arrived.
    fn final_claim(
        &self,
        genesis: &[u8; 32],
        device_id: &[u8; 32],
        position: u64,
        previous: &ValidatedEconomicRoot,
    ) -> Result<RegisteredEconomicClaim, PeerLineageFailure> {
        Ok(self.final_claim_read(genesis, device_id, position, previous)?.0)
    }

    /// [`Self::final_claim`], with the exact bytes the cell holds: the same
    /// read.
    fn final_claim_read(
        &self,
        genesis: &[u8; 32],
        device_id: &[u8; 32],
        position: u64,
        previous: &ValidatedEconomicRoot,
    ) -> Result<(RegisteredEconomicClaim, Vec<u8>), PeerLineageFailure> {
        let cell = RootCell::new(
            genesis,
            device_id,
            position,
            &previous.economic_root(),
            &self.register.set,
            &self.register.profile.storage_set_id,
        )
        .map_err(|e| incomplete(format!("root cell at {position}: {e:?}")))?;
        let evidence = self.fetcher.register_cell(&cell)?;
        match read_root_cell(&cell, &evidence) {
            Ok(CellReading::Held {
                object,
                value,
                state: ChainState::Final,
                ..
            }) => Ok((object, value)),
            Ok(CellReading::Held {
                state: ChainState::LeaderHeld | ChainState::Preserved,
                ..
            }) => Err(incomplete(format!(
                "position {position}: the claim holding the root cell is not final yet"
            ))),
            Ok(CellReading::Open) => Err(incomplete(format!(
                "position {position}: no claim holds the root cell"
            ))),
            Err(missing) => Err(incomplete(format!(
                "position {position}: the root cell is not decided yet: {missing:?}"
            ))),
        }
    }

    /// Whether any claim holds `position`'s root cell routed from `previous`.
    /// An open cell is the peer's head; the claim's state is left to
    /// [`Self::final_claim`].
    fn cell_is_held(
        &self,
        genesis: &[u8; 32],
        device_id: &[u8; 32],
        position: u64,
        previous: &ValidatedEconomicRoot,
    ) -> Result<bool, PeerLineageFailure> {
        let cell = RootCell::new(
            genesis,
            device_id,
            position,
            &previous.economic_root(),
            &self.register.set,
            &self.register.profile.storage_set_id,
        )
        .map_err(|e| incomplete(format!("root cell at {position}: {e:?}")))?;
        let evidence = self.fetcher.register_cell(&cell)?;
        Ok(!matches!(
            read_root_cell(&cell, &evidence),
            Ok(CellReading::Open)
        ))
    }

    /// Authenticate a single-root claim: its manifest by content address,
    /// its key the AK the manifest's authority evidence proves (P0–P6), and
    /// its register set the canonical set of the peer's committed network,
    /// which must be the network being verified.
    fn authenticate(
        &self,
        genesis: &[u8; 32],
        device_id: &[u8; 32],
        position: u64,
        claim: &VerifiedEconomicRootClaim,
    ) -> Result<Authenticated, PeerLineageFailure> {
        let body = claim.body();
        let manifest_bytes = self.fetcher.immutable(
            TAG_DSM_ECONOMIC_ADMISSION_MANIFEST,
            &body.admission_manifest_addr,
        )?;
        let manifest = decode_admission_manifest(&manifest_bytes)
            .map_err(|e| invalid(format!("manifest at {position}: {e}")))?;
        let manifest_addr = manifest
            .addr()
            .map_err(|e| invalid(format!("manifest addr: {e}")))?;
        if manifest_addr != body.admission_manifest_addr {
            return Err(invalid("manifest bytes do not address-match the claim"));
        }
        let authority_bytes = self.fetcher.immutable(
            TAG_DSM_ECONOMIC_AUTHORITY_EVIDENCE,
            &manifest.authority_evidence_addr,
        )?;
        let facts = verify_authority_evidence(
            &authority_bytes,
            genesis,
            device_id,
            &manifest.authority_position,
        )
        .map_err(|e| match e {
            AuthorityEvidenceError::Incomplete(m) => incomplete(m),
            other => invalid(other.to_string()),
        })?;
        // The committed network must be the one being verified, and the
        // register set the claim binds must be that network's canonical set —
        // never sourced from transfer metadata or contacts. The pinned id
        // covers every `(member, incarnation)` pair, so a claim written under
        // a member's old incarnation does not name it.
        let trader_profile = resolve_for_trader(&facts.network_id, self.expected_network_id)
            .map_err(|e| invalid(format!("peer network refused: {e}")))?;
        if body.root_register_storage_set_id != trader_profile.storage_set_id {
            return Err(invalid(
                "claim binds a register set that is not the canonical set of the peer's \
                 committed network",
            ));
        }
        // The claim's key IS the proven AK — storage attribution is not the
        // cryptographic binding.
        if body.claimant_public_key != facts.proven_ak {
            return Err(invalid(
                "register claim is signed by a key that is not the P0–P6-proven AK",
            ));
        }
        Ok(Authenticated {
            manifest,
            manifest_addr,
            facts,
        })
    }

    /// The root a conditional position selected and the claim accepted
    /// there, as the resolver derives them, held to this position of this
    /// peer.
    fn resolve_conditional(
        &self,
        genesis: &[u8; 32],
        device_id: &[u8; 32],
        position: u64,
        point: &ChainPoint,
        held: &SofiResolutionClaim,
    ) -> Result<(ValidatedEconomicRoot, AcceptedClaim), PeerLineageFailure> {
        let parent = point.accepted.as_ref().ok_or_else(|| {
            invalid(format!(
                "position {position}: a conditional position cannot follow the activation root, \
                 where no claim was accepted for it to name as its parent"
            ))
        })?;
        let (root, accepted) = self
            .conditional
            .resolve(&point.root, parent, held)
            .map_err(|failure| at_position(position, failure))?;
        if root.economic_position() != position
            || accepted.economic_position() != position
            || accepted.genesis() != *genesis
            || accepted.device_id() != *device_id
        {
            return Err(invalid(format!(
                "position {position}: the conditional resolution answered for another coordinate \
                 (root at {}, claim of {}/{} at {})",
                root.economic_position(),
                encode_base32_crockford(&accepted.genesis()),
                encode_base32_crockford(&accepted.device_id()),
                accepted.economic_position()
            )));
        }
        Ok((root, accepted))
    }

    /// One step validated in full from its own evidence: the transition that
    /// produced the registered root, against its authenticated parent, with
    /// the SAME conjuncts any device runs.
    fn full_step(
        &self,
        genesis: &[u8; 32],
        device_id: &[u8; 32],
        position: u64,
        point: &ChainPoint,
        claim: &VerifiedEconomicRootClaim,
        role: StepRole,
    ) -> Result<ValidatedPeerTransition, PeerLineageFailure> {
        let Authenticated {
            manifest,
            manifest_addr,
            facts,
        } = self.authenticate(genesis, device_id, position, claim)?;
        let witness_bytes = self.fetcher.immutable(
            TAG_DSM_ECONOMIC_TRANSITION_WITNESS_OBJ,
            &manifest.transition_witness_addr,
        )?;
        let witness = crate::economic::decode::decode_transition_witness(&witness_bytes)
            .map_err(|e| invalid(format!("witness at {position}: {e}")))?;
        if let StepRole::Offered = role {
            self.replayed.borrow_mut().insert(
                ((*genesis, *device_id), position),
                Replayed::Witnessed(witness.clone()),
            );
        }
        let (accepted, substrate) = match &manifest.substrate {
            AdmissionSubstrate::DsmSuccessor {
                evidence_addr: successor_addr,
            } => {
                let successor_bytes = self
                    .fetcher
                    .immutable(TAG_DSM_ECONOMIC_SUCCESSOR_EVIDENCE, successor_addr)?;
                let verified = verify_dsm_successor_evidence(
                    &successor_bytes,
                    genesis,
                    device_id,
                    &facts.proven_ak,
                )
                .map_err(|e| invalid(format!("successor evidence at {position}: {e}")))?;
                if let StepRole::Source = role {
                    // A credit's source is a peer's online transfer, and only
                    // its own step is validated here. Its write set is a
                    // debit and names no credit source, so nothing behind it
                    // is asked for.
                    if !matches!(
                        verified.operation(),
                        crate::types::operations::Operation::Transfer {
                            authority_policy: None,
                            ..
                        }
                    ) {
                        return Err(invalid(format!(
                            "position {position}: the credit's source is not an online transfer"
                        )));
                    }
                }
                let peer = PeerSubstrate::Dsm {
                    c_dsm_plus: verified.c_dsm_plus(),
                    embedded_parent: verified.embedded_parent(),
                    verified_operation: verified.operation().clone(),
                };
                (
                    AcceptedSubstrate::from_verified_dsm_successor(verified),
                    peer,
                )
            }
            AdmissionSubstrate::OfflineBoundary { evidence_addr } => {
                if let StepRole::Source = role {
                    return Err(invalid(format!(
                        "position {position}: the credit's source is an offline boundary, not an \
                         online transfer"
                    )));
                }
                let body_bytes = self
                    .fetcher
                    .immutable(TAG_DSM_ECONOMIC_OFFLINE_BOUNDARY_EVIDENCE, evidence_addr)?;
                use crate::economic::offline_boundary::{offline_body_kind, OfflineBodyKind};
                let verified = match offline_body_kind(&body_bytes)
                    .map_err(|e| invalid(format!("offline body at {position}: {e}")))?
                {
                    // A settlement of value received offline: funded by the
                    // payer's spend its origin cells hold.
                    OfflineBodyKind::Settlement => self
                        .settlement(genesis, device_id, &body_bytes)
                        .map_err(|e| at_position(position, e))?,
                    OfflineBodyKind::Boundary => {
                        let (verified, _spends) =
                            crate::economic::offline_boundary::OfflineBoundaryBody::verify(
                                &body_bytes,
                                genesis,
                                device_id,
                                &facts.proven_ak,
                            )
                            .map_err(|e| invalid(format!("offline boundary at {position}: {e}")))?;
                        // The account the latest boundary strictly below this one
                        // left, as this check validated it, else as this receiver
                        // recorded it.
                        let previous = match self
                            .offline_accounts
                            .borrow()
                            .iter()
                            .filter(|a| {
                                a.genesis == *genesis
                                    && a.device_id == *device_id
                                    && a.bundle == verified.bundle()
                                    && a.economic_position < position
                            })
                            .max_by_key(|a| a.economic_position)
                            .cloned()
                        {
                            Some(earlier) => Some(earlier),
                            None => self.records.offline_account_below(
                                genesis,
                                device_id,
                                &verified.bundle(),
                                position,
                            )?,
                        };
                        let since = verified.since().ok_or_else(|| {
                            invalid(format!(
                                "offline boundary at {position}: it moves no account"
                            ))
                        })?;
                        continues_the_account(since, previous.as_ref())
                            .map_err(|e| at_position(position, e))?;
                        self.boundary_holds_its_cells(&body_bytes, &verified)
                            .map_err(|e| at_position(position, e))?;
                        verified
                    }
                };
                (
                    AcceptedSubstrate::from_verified_offline_boundary(verified, *evidence_addr),
                    PeerSubstrate::OfflineBoundary(verified),
                )
            }
        };
        let registered = RegisteredEconomicRoot::from_verified_single_root(claim);
        let ancestry = SourceAncestry { verifier: self };
        let no_sources = DebitHasNoSources { verifier: self };
        let provenance: &dyn ProvenanceResolver = match role {
            StepRole::Offered => &ancestry,
            StepRole::Source => &no_sources,
        };
        let advanced = advance_validated(
            &point.root,
            &registered,
            &manifest,
            &witness,
            &accepted,
            provenance,
            genesis,
            device_id,
            &facts.network_id,
            &facts.proven_ak,
        )
        .map_err(|e| step_failure(position, e))?;
        // The step passed whole: the EK steps its credits' acceptances verified
        // are this verifier's from here on.
        self.ek_steps
            .borrow_mut()
            .extend(advanced.ek_steps.iter().cloned());
        // The step passed whole: the offline account its boundary left is one
        // this receiver validated.
        if let PeerSubstrate::OfflineBoundary(boundary) = &substrate {
            self.offline_accounts
                .borrow_mut()
                .extend(PeerOfflineAccount::validated(
                    *genesis, *device_id, position, boundary,
                ));
        }
        Ok(ValidatedPeerTransition::single_root_from_walk(
            *genesis,
            *device_id,
            advanced.root,
            witness,
            facts.proven_ak,
            substrate,
            manifest_addr,
            advanced.claim,
        ))
    }

    /// A settlement of value received offline, verified (DSM Amendment A39
    /// draft): the payer's step at the position the settlement names validated
    /// one hop as a boundary of the payment's account, and the payer's origin
    /// cells read from the account it left through the cell the payment starts
    /// from, each final, holding the payment to this device.
    fn settlement(
        &self,
        genesis: &[u8; 32],
        device_id: &[u8; 32],
        body_bytes: &[u8],
    ) -> Result<crate::economic::offline_boundary::VerifiedOfflineBoundary, PeerLineageFailure>
    {
        use crate::economic::offline_boundary::OfflineSettlementBody;
        let body = OfflineSettlementBody::decode(body_bytes)
            .map_err(|e| invalid(format!("an offline settlement body: {e}")))?;
        if body.boundary_position == 0 {
            return Err(invalid(
                "a settlement names the payer's activation root, where no offline account opens",
            ));
        }
        self.step_at(
            &body.payer_genesis,
            &body.payer_device,
            body.boundary_position,
            StepRole::Offered,
        )?;
        let validated = self
            .offline_accounts
            .borrow()
            .iter()
            .find(|a| {
                a.genesis == body.payer_genesis
                    && a.device_id == body.payer_device
                    && a.bundle == body.bundle
                    && a.economic_position == body.boundary_position
            })
            .copied();
        let account = match validated {
            Some(account) => account,
            None => self
                .records
                .offline_account_below(
                    &body.payer_genesis,
                    &body.payer_device,
                    &body.bundle,
                    body.boundary_position.saturating_add(1),
                )?
                .filter(|a| a.economic_position == body.boundary_position)
                .ok_or_else(|| {
                    invalid(
                        "the payer's step at the settlement's position is no boundary of the \
                         payment's account",
                    )
                })?,
        };
        let reads = self.origin_path(&body.bundle, &account.account_root, &body.payment_root)?;
        OfflineSettlementBody::verify(
            body_bytes,
            genesis,
            device_id,
            &account.account_root,
            &reads,
        )
        .map_err(|e| invalid(format!("an offline settlement: {e}")))
    }

    /// That a boundary holds its origin cells (DSM Amendment A39):
    /// every step its board signed since the last boundary, final at the
    /// cell of the root it starts from, and the boundary's own departure, final
    /// at the cell of the root it leaves. A boundary whose root another step
    /// holds took back what that step moved, and is refused.
    fn boundary_holds_its_cells(
        &self,
        body_bytes: &[u8],
        verified: &crate::economic::offline_boundary::VerifiedOfflineBoundary,
    ) -> Result<(), PeerLineageFailure> {
        let body = crate::economic::offline_boundary::OfflineBoundaryBody::decode(body_bytes)
            .map_err(|e| invalid(format!("an offline boundary body: {e}")))?;
        for bytes in &body.ancestry.chain {
            let step = crate::types::offline_chain::AccountHop::from_bytes(bytes)
                .map_err(|e| invalid(format!("a step the boundary carries: {e}")))?;
            if let Some(message) = step.board_message() {
                self.held_final(&body.bundle, &step.starts_from(), &message)?;
            }
        }
        let departure = verified
            .departure()
            .ok_or_else(|| invalid("a boundary moves the account it departs"))?;
        self.held_final(&body.bundle, &body.pre_account_root, &departure)
    }

    /// That the origin cell of `root` of `bundle`'s account holds the step `M`
    /// final. Another step final there is a refusal; none final yet is not
    /// established.
    fn held_final(
        &self,
        bundle: &[u8; 32],
        root: &[u8; 32],
        message: &[u8; 32],
    ) -> Result<(), PeerLineageFailure> {
        let cell = crate::offline_origin::OriginCell::new(
            bundle,
            root,
            &self.register.set,
            &self.register.profile.storage_set_id,
        )
        .map_err(|e| incomplete(format!("origin cell: {e:?}")))?;
        let evidence = self.fetcher.origin_cell(&cell)?;
        let read = crate::offline_origin::resolution(&cell, &evidence)
            .map_err(|missing| incomplete(format!("origin cell not decided: {missing:?}")))?;
        match read.settled() {
            Some(step) if step.message == *message => Ok(()),
            Some(..) => Err(invalid(
                "another step holds the origin cell this boundary's history passes through",
            )),
            None => Err(incomplete(
                "a step of this boundary's history is not final at its origin cell yet",
            )),
        }
    }

    /// The payer's origin cells of `bundle`'s account read from `start`, each
    /// cell the one of the root the last final step left, through the cell of
    /// `payment_root`. A cell not final, or one this check could not read,
    /// ends the path: the settlement's own check says why it does not hold.
    fn origin_path(
        &self,
        bundle: &[u8; 32],
        start: &[u8; 32],
        payment_root: &[u8; 32],
    ) -> Result<Vec<crate::offline_origin::OriginRead>, PeerLineageFailure> {
        let mut at = *start;
        let mut reads = Vec::new();
        for _ in 0..crate::types::offline_chain::MAX_CHAIN_HOPS {
            let cell = crate::offline_origin::OriginCell::new(
                bundle,
                &at,
                &self.register.set,
                &self.register.profile.storage_set_id,
            )
            .map_err(|e| incomplete(format!("origin cell: {e:?}")))?;
            let evidence = self.fetcher.origin_cell(&cell)?;
            let read = crate::offline_origin::resolution(&cell, &evidence)
                .map_err(|missing| incomplete(format!("origin cell not decided: {missing:?}")))?;
            let next = read.settled().map(|step| step.after);
            reads.push(read);
            if at == *payment_root {
                break;
            }
            match next {
                Some(after) => at = after,
                None => break,
            }
        }
        Ok(reads)
    }

    /// The claim of `(genesis, device_id)` final at `position`, and the parent
    /// it is final from (DSM Amendment A14).
    ///
    /// Every claim of the peer any member holds under `K_root(position)` is a
    /// candidate, and each is taken to the cell routed from the parent it
    /// names. Only a candidate final there survives. Exactly one may: none
    /// is `Incomplete`, and two are a fork, `Invalid`, with both named. The
    /// unrouted read only says where to look.
    fn located(
        &self,
        genesis: &[u8; 32],
        device_id: &[u8; 32],
        position: u64,
        conditional_at: ConditionalAt,
    ) -> Result<Located, PeerLineageFailure> {
        let candidates = self.probed(genesis, device_id, position)?;
        self.located_among(candidates, genesis, device_id, position, conditional_at)
    }

    /// [`Self::located`], over the claims a probe of `position` already found.
    fn located_among(
        &self,
        candidates: Vec<RegisteredEconomicClaim>,
        genesis: &[u8; 32],
        device_id: &[u8; 32],
        position: u64,
        conditional_at: ConditionalAt,
    ) -> Result<Located, PeerLineageFailure> {
        let mut survivors: Vec<Located> = Vec::new();
        let mut waiting: Vec<String> = Vec::new();
        let mut unresolved: Vec<String> = Vec::new();
        let mut conditional: Option<String> = None;
        for candidate in candidates {
            let parents = match &candidate {
                RegisteredEconomicClaim::SingleRoot(claim) => self
                    .parent_named_by(position, claim)
                    .map(|parent| vec![parent]),
                RegisteredEconomicClaim::ConditionalSofi(held) => match conditional_at {
                    ConditionalAt::Resolve => {
                        self.parents_of_conditional(genesis, device_id, position, held)
                    }
                    ConditionalAt::Unresolved | ConditionalAt::Invalid => {
                        if let Err(why) = candidate.single_root() {
                            conditional = Some(why.to_string());
                        }
                        continue;
                    }
                },
            };
            let parents = match parents {
                Ok(parents) => parents,
                Err(PeerLineageFailure::Incomplete(m)) => {
                    waiting.push(m);
                    continue;
                }
                Err(PeerLineageFailure::Unresolved(m)) => {
                    unresolved.push(m);
                    continue;
                }
                Err(other) => return Err(other),
            };
            for parent in parents {
                self.count(|c| c.routed_reads += 1);
                match self.final_claim(genesis, device_id, position, &parent.root) {
                    Ok(final_there)
                        if claim_identity(&final_there) == claim_identity(&candidate) =>
                    {
                        survivors.push(Located {
                            parent,
                            claim: final_there,
                        })
                    }
                    // Another claim holds this route. If it is the peer's at
                    // this key, it is a candidate here of its own.
                    Ok(_) => waiting.push(format!(
                        "position {position}: a claim found at the register key is not the one \
                         final at the cell routed from its parent"
                    )),
                    Err(PeerLineageFailure::Incomplete(m)) => waiting.push(m),
                    Err(other) => return Err(other),
                }
            }
        }
        if survivors.len() > 1 {
            let named = survivors
                .iter()
                .map(|l| encode_base32_crockford(&claim_identity(&l.claim)))
                .collect::<Vec<_>>()
                .join(", ");
            return Err(invalid(format!(
                "position {position}: {} claims of this peer are each final at the cell routed \
                 from their own parent ({named}); a fork is refused, never one chosen",
                survivors.len()
            )));
        }
        if let Some(found) = survivors.pop() {
            return Ok(found);
        }
        if !waiting.is_empty() {
            return Err(incomplete(waiting.join("; ")));
        }
        if !unresolved.is_empty() {
            return Err(PeerLineageFailure::Unresolved(unresolved.join("; ")));
        }
        match (conditional, conditional_at) {
            (Some(_), ConditionalAt::Invalid) => Err(invalid(format!(
                "position {position}: the credit's source is a conditional SoFi position, not an \
                 online transfer"
            ))),
            (Some(why), _) => Err(PeerLineageFailure::Unresolved(format!(
                "peer {}/{} at position {position}: {why}",
                encode_base32_crockford(genesis),
                encode_base32_crockford(device_id)
            ))),
            (None, _) => Err(incomplete(format!(
                "position {position}: no claim of this peer is final at the cell routed from its \
                 parent"
            ))),
        }
    }

    /// The parent a single-root claim at `position` names: the activation
    /// root at position 1, else the root its own witness was built on. It is
    /// only where to look: the claim must then be final at the cell routed
    /// from it, and its step valid from it, where `advance_validated`
    /// refuses a witness built on any other root.
    fn parent_named_by(
        &self,
        position: u64,
        claim: &VerifiedEconomicRootClaim,
    ) -> Result<ChainPoint, PeerLineageFailure> {
        if position == 1 {
            return Ok(ChainPoint {
                root: activate(EconomicActivationSnapshot::fresh())
                    .map_err(|e| invalid(format!("activation shape: {e}")))?,
                accepted: None,
            });
        }
        let body = claim.body();
        let manifest_bytes = self.fetcher.immutable(
            TAG_DSM_ECONOMIC_ADMISSION_MANIFEST,
            &body.admission_manifest_addr,
        )?;
        let manifest = decode_admission_manifest(&manifest_bytes)
            .map_err(|e| invalid(format!("manifest at {position}: {e}")))?;
        let manifest_addr = manifest
            .addr()
            .map_err(|e| invalid(format!("manifest addr: {e}")))?;
        if manifest_addr != body.admission_manifest_addr {
            return Err(invalid("manifest bytes do not address-match the claim"));
        }
        let witness_bytes = self.fetcher.immutable(
            TAG_DSM_ECONOMIC_TRANSITION_WITNESS_OBJ,
            &manifest.transition_witness_addr,
        )?;
        let witness = crate::economic::decode::decode_transition_witness(&witness_bytes)
            .map_err(|e| invalid(format!("witness at {position}: {e}")))?;
        Ok(ChainPoint {
            root: authenticated_root(position - 1, witness.pre_economic_root),
            accepted: None,
        })
    }

    /// [`Self::held_claims`], where holding none is `Incomplete`: the claim
    /// this check needs is not there yet.
    fn probed(
        &self,
        genesis: &[u8; 32],
        device_id: &[u8; 32],
        position: u64,
    ) -> Result<Vec<RegisteredEconomicClaim>, PeerLineageFailure> {
        let candidates = self.held_claims(genesis, device_id, position)?;
        if candidates.is_empty() {
            return Err(incomplete(format!(
                "position {position}: no claim of this peer is held at its register key yet"
            )));
        }
        Ok(candidates)
    }

    /// Every claim of `(genesis, device_id)` any member holds under
    /// `K_root(position)`, each once. A member holds each value as a route
    /// entry, the copy written at one position of some route: the value
    /// inside is the candidate, whatever route it was written along.
    fn held_claims(
        &self,
        genesis: &[u8; 32],
        device_id: &[u8; 32],
        position: u64,
    ) -> Result<Vec<RegisteredEconomicClaim>, PeerLineageFailure> {
        let key = economic_root_register_key(genesis, device_id, position);
        self.count(|c| c.register_probes += 1);
        let held = self
            .fetcher
            .register_key_values(genesis, device_id, position)?;
        let namespace = crate::economic::register::economic_root_namespace();
        let mut seen = std::collections::BTreeSet::new();
        Ok(held
            .iter()
            .filter_map(|bytes| crate::route_chain::RouteEntry::decode(bytes))
            .filter(|entry| entry.namespace == namespace && entry.key == key)
            .filter_map(|entry| root_claim_naming(&entry.value, &key))
            .filter(|claim| seen.insert(claim_identity(claim)))
            .collect())
    }

    /// The parent a conditional claim at `position` was built on, read one
    /// position back and no further: the root a single-root claim there
    /// installed, with that claim; or, of the roots a conditional claim there
    /// commits, with its fulfillment, only the root `held` names as its
    /// predecessor's. That is its void root: `P` returns to the root it was
    /// built on, and a `P` built on any other is refused at resolution (P15-2).
    /// A conditional predecessor's other root is no parent: offering both had
    /// the claim, written also along the cell routed from the root it was not
    /// built on, read as two claims each final from its own parent, a fork
    /// (SA-95). Each is only where to look: the claim at `position` must be
    /// final at the cell routed from it, and the resolution of `position` is
    /// then derived from it (SoFi Amendment S15). Nothing two positions back
    /// is read.
    fn parents_of_conditional(
        &self,
        genesis: &[u8; 32],
        device_id: &[u8; 32],
        position: u64,
        held: &SofiResolutionClaim,
    ) -> Result<Vec<ChainPoint>, PeerLineageFailure> {
        if position <= 1 {
            return Err(invalid(format!(
                "position {position}: a conditional position cannot follow the activation root, \
                 where no claim was accepted for it to name as its parent"
            )));
        }
        self.count(|c| c.conditional_hops += 1);
        let back = position - 1;
        let named = held.void_root;
        let mut parents = Vec::new();
        for claim in self.probed(genesis, device_id, back)? {
            match claim {
                RegisteredEconomicClaim::SingleRoot(claim) => {
                    let registered = RegisteredEconomicRoot::from_verified_single_root(&claim);
                    if registered.post_economic_root() == named {
                        parents.push(ChainPoint {
                            root: authenticated_root(back, named),
                            accepted: Some(ParentClaimRef::SingleRoot {
                                claim_ref: registered.claim_ref(),
                            }),
                        });
                    }
                }
                RegisteredEconomicClaim::ConditionalSofi(before) => {
                    if before.realize_root == named || before.void_root == named {
                        parents.push(ChainPoint {
                            root: authenticated_root(back, named),
                            accepted: Some(ParentClaimRef::Conditional {
                                fulfillment_id: before.fulfillment_id,
                            }),
                        });
                    }
                }
            }
        }
        Ok(parents)
    }

    /// The single-root step at `position`, validated in `role`: through the
    /// peer's carry, held to the head this receiver kept of the peer, when
    /// this check keeps heads; otherwise from its own parent.
    fn step_at(
        &self,
        genesis: &[u8; 32],
        device_id: &[u8; 32],
        position: u64,
        role: StepRole,
    ) -> Result<ValidatedPeerTransition, PeerLineageFailure> {
        if let Some(kept) = self.kept {
            return self.carried_step(kept, genesis, device_id, position, role);
        }
        let conditional_at = match role {
            StepRole::Offered => ConditionalAt::Unresolved,
            StepRole::Source => ConditionalAt::Invalid,
        };
        let at = self.located(genesis, device_id, position, conditional_at)?;
        let claim = at.claim.single_root().map_err(|conditional| {
            PeerLineageFailure::Unresolved(format!(
                "peer {}/{} at position {position}: {conditional}",
                encode_base32_crockford(genesis),
                encode_base32_crockford(device_id)
            ))
        })?;
        self.full_step(genesis, device_id, position, &at.parent, claim, role)
    }

    /// The single-root step of `(genesis, device_id)` at `position`, accepted
    /// through the peer's carry (DSM Amendment A47). Each carry published for
    /// the position is verified under the pinned engine and held to the peer
    /// and position, then to the head this receiver kept of the peer; the
    /// claim final at the cell routed from the root before it the carry proves
    /// is the one it names; the carry is bound to that exact step (a debit's,
    /// a burn's, a token creation's or a single-root SoFi step's, a setup or
    /// a vault creation, before the step is validated; a
    /// credit's after, to the payer's debit its validation accepted through
    /// the payer's carry; a faucet claim's after, to the release its
    /// validation established final); and the step is validated natively from
    /// that root in `role`. The first carry
    /// that passes is the one the step is accepted through, and the peer's new
    /// head is kept from it. No position before `position` is read.
    fn carried_step(
        &self,
        kept: &dyn KeptPeerStates,
        genesis: &[u8; 32],
        device_id: &[u8; 32],
        position: u64,
        role: StepRole,
    ) -> Result<ValidatedPeerTransition, PeerLineageFailure> {
        use crate::economic::payer_carry::{self, CarryRefusal};
        payer_carry::engine_pinned().map_err(PeerLineageFailure::CarryRefused)?;
        let candidates = self.fetcher.payer_carries(genesis, device_id, position)?;
        if candidates.is_empty() {
            return Err(PeerLineageFailure::CarryRefused(CarryRefusal::Missing));
        }
        let kept_head = self.kept_head(kept, genesis, device_id, position)?;
        let mut refusals = Vec::new();
        for record in candidates {
            self.count(|c| c.carries_checked += 1);
            if record.starts_with(payer_carry::CONDITIONAL_CARRY_RECORD_MAGIC) {
                if let StepRole::Source = role {
                    // A credit's source is an online transfer, never a
                    // conditional position (`ConditionalAt::Invalid`).
                    return Err(invalid(format!(
                        "position {position}: the credit's source is a conditional SoFi position"
                    )));
                }
                match self.carried_conditional(kept, genesis, device_id, position, &record, kept_head.as_ref())? {
                    Ok(()) => {
                        // Accepted through its conditional carry: a
                        // conditional position has no transition of its own
                        // to answer with, as native resolution answers at an
                        // offered conditional position (the peer is
                        // mid-route); the payment after it is accepted
                        // through its own carry, whose recursion verifies
                        // this one as its conditional parent.
                        return Err(PeerLineageFailure::Unresolved(format!(
                            "peer {}/{} at position {position}: a conditional SoFi position, \
                             accepted through its conditional carry, has no transition",
                            encode_base32_crockford(genesis),
                            encode_base32_crockford(device_id)
                        )));
                    }
                    Err(refusal) => {
                        refusals.push(refusal);
                        continue;
                    }
                }
            }
            let carried = match payer_carry::verified_carry(&record, genesis, device_id, position)
                .and_then(|carried| continues_kept(&carried, kept_head.as_ref()).map(|()| carried))
            {
                Ok(carried) => carried,
                Err(refusal) => {
                    refusals.push(refusal);
                    continue;
                }
            };
            let parent = match carried_parent(&carried) {
                Ok(parent) => parent,
                Err(refusal) => {
                    refusals.push(refusal);
                    continue;
                }
            };
            self.count(|c| c.routed_reads += 1);
            let claim = match self.final_claim(genesis, device_id, position, &parent.root)? {
                RegisteredEconomicClaim::SingleRoot(claim) => claim,
                RegisteredEconomicClaim::ConditionalSofi(_) => {
                    refusals.push(CarryRefusal::NotACoveredDebit(format!(
                        "position {position} holds a conditional SoFi claim: its carry is a \
                         conditional carry"
                    )));
                    continue;
                }
            };
            let objects = match self.step_objects(&claim) {
                Ok(objects) => objects,
                Err(PeerLineageFailure::CarryRefused(refusal)) => {
                    refusals.push(refusal);
                    continue;
                }
                Err(other) => return Err(other),
            };
            // A debit's, a burn's, a creation's and a single-root SoFi
            // step's carry is bound before its step is validated: each
            // statement is its own objects'. A
            // credit's is bound once its step is: its source, the payer's
            // debit, is accepted through the payer's own carry as the step
            // validates, and the credit statement the carry gives names that
            // debit. A faucet claim's is bound once its step is: its
            // validation establishes the release final, and the faucet
            // statement the carry gives names that release.
            let kind = match carried_kind(&objects.witness, &objects.successor) {
                Ok(kind) => kind,
                Err(refusal) => {
                    refusals.push(refusal);
                    continue;
                }
            };
            let before = match kind {
                CarriedKind::Debit => payer_carry::bind_to_debit(
                    &carried,
                    &objects.as_objects(self.expected_network_id),
                ),
                CarriedKind::Creation => payer_carry::bind_to_creation(
                    &carried,
                    &objects.as_objects(self.expected_network_id),
                ),
                CarriedKind::Sofi => payer_carry::bind_to_sofi_step(
                    &carried,
                    &objects.as_objects(self.expected_network_id),
                )
                .map(|_| ()),
                CarriedKind::Credit(_) | CarriedKind::Faucet { .. } => Ok(()),
            };
            if let Err(refusal) = before {
                refusals.push(refusal);
                continue;
            }
            let step = self.full_step(genesis, device_id, position, &parent, &claim, role)?;
            if step.validated_root().economic_root() != carried.root {
                refusals.push(CarryRefusal::OtherRoot);
                continue;
            }
            if let CarriedKind::Faucet {
                reserve_id,
                generation,
            } = kind
            {
                let release = self.fetcher.native_reserve_release(&reserve_id, generation)?;
                if let Err(refusal) = payer_carry::bind_to_faucet(
                    &carried,
                    &objects.as_objects(self.expected_network_id),
                    &release.envelope_bytes,
                ) {
                    refusals.push(refusal);
                    continue;
                }
            }
            if let CarriedKind::Credit(source) = kind {
                let bound = self.bound_debits.borrow().get(&source).cloned();
                let Some((payer, payer_root_prev)) = bound else {
                    refusals.push(CarryRefusal::OtherSource);
                    continue;
                };
                if let Err(refusal) = payer_carry::bind_to_credit(
                    &carried,
                    &objects.as_objects(self.expected_network_id),
                    &payer.as_objects(self.expected_network_id),
                    &payer_root_prev,
                ) {
                    refusals.push(refusal);
                    continue;
                }
            }
            let accepted = ParentClaimRef::SingleRoot {
                claim_ref: step.accepted_claim().claim_ref(),
            };
            if let Some(head) = kept_head.filter(|head| head.economic_position == position) {
                if head.accepted != accepted {
                    refusals.push(CarryRefusal::NotTheKeptHead(format!(
                        "position {position} accepted another claim than the one kept there"
                    )));
                    continue;
                }
            }
            self.prove(
                genesis,
                device_id,
                position,
                &ChainPoint {
                    root: *step.validated_root(),
                    accepted: Some(accepted),
                },
            );
            self.keep_carry(
                genesis,
                device_id,
                position,
                KeptCarry {
                    history: carried.history,
                    authority: carried.authority,
                },
            );
            self.accepted_carries
                .borrow_mut()
                .push(payer_carry::AcceptedCarry {
                    genesis: *genesis,
                    device: *device_id,
                    position,
                    record,
                    claim: objects.claim.clone(),
                    carried: carried.clone(),
                });
            if kind == CarriedKind::Debit {
                self.bound_debits
                    .borrow_mut()
                    .insert((*genesis, *device_id, position), (objects, carried.root_prev));
            }
            return Ok(step.accepted_through_carry(carried.terms));
        }
        Err(PeerLineageFailure::CarryRefused(match refusals.len() {
            1 => refusals.remove(0),
            _ => CarryRefusal::NoneBinds(refusals),
        }))
    }

    /// A conditional SoFi position `q` of `(genesis, device_id)` taken
    /// through its conditional carry (the third program's mark 18; DSM
    /// Amendment A47), from `record`, published under the payer's locator at
    /// `q`:
    ///
    /// 1. the record is verified as a conditional carry owing nothing, of the
    ///    payer at `q`, under the pinned third program, and held to the head
    ///    this receiver kept (at `q` its root after, at `q - 1` its root
    ///    before);
    /// 2. the trader's parent carry at `q - 1` is one this check accepted, or
    ///    the head kept there with its carry; nothing is read for it, and with
    ///    neither the carry is refused;
    /// 3. the claim final at `K_root(q)`, routed from the carry's root
    ///    before, must be a conditional claim, named by the cell-entry id of
    ///    the exact bytes the cell holds;
    /// 4. the position is resolved natively from the parent's root and claim,
    ///    exactly as Amendment A14 states it (`ConditionalPositionResolver`,
    ///    the SoFi walk included and unchanged), and its readings handed back
    ///    as data; a failure of native resolution keeps its own class;
    /// 5. the carry is bound to those readings and to the parent carry
    ///    (`payer_carry::bind_to_conditional`).
    ///
    /// Then the head at `q` is kept: the root the resolution selected, the
    /// fulfillment its claim names, and the carry's history root and
    /// authority fact, for the carry one position on. The outer `Err` is a
    /// failure of a read or of native resolution; the inner one a refusal of
    /// this record.
    fn carried_conditional(
        &self,
        kept: &dyn KeptPeerStates,
        genesis: &[u8; 32],
        device_id: &[u8; 32],
        q: u64,
        record: &[u8],
        kept_head: Option<&KeptPeerState>,
    ) -> Result<Result<(), crate::economic::payer_carry::CarryRefusal>, PeerLineageFailure> {
        use crate::economic::payer_carry::{
            self, CarryRefusal, ConditionalReading, SignedLegReading,
        };
        let (s, witness) = match payer_carry::verified_conditional_carry(record, genesis, device_id, q) {
            Ok(verified) => verified,
            Err(refusal) => return Ok(Err(refusal)),
        };
        if let Some(head) = kept_head {
            let held = if head.economic_position == q {
                head.economic_root == s.root
            } else if head.economic_position.checked_add(1) == Some(q) {
                head.economic_root == s.root_prev
            } else {
                head.economic_position < q
            };
            if (head.genesis, head.device_id) != (*genesis, *device_id) || !held {
                return Ok(Err(CarryRefusal::NotTheKeptHead(format!(
                    "the conditional carry at {q} does not continue the head kept at {}",
                    head.economic_position
                ))));
            }
        }

        // The trader's parent carry at q - 1: accepted in this check, or kept
        // with its carry. Nothing is read for it.
        let Some(p) = q.checked_sub(1).filter(|p| *p > 0) else {
            return Ok(Err(CarryRefusal::ParentNotCarried(format!(
                "a conditional position at {q} follows the activation root"
            ))));
        };
        let accepted_here = self
            .accepted_carries
            .borrow()
            .iter()
            .rev()
            .find(|c| (c.genesis, c.device, c.position) == (*genesis, *device_id, p))
            .cloned();
        let (parent, parent_accepted) = match accepted_here {
            Some(carry) => match carry.parent_carry() {
                Ok(parent) => (
                    parent,
                    ParentClaimRef::SingleRoot {
                        claim_ref: crate::sofi::derive::claim_ref(&carry.claim),
                    },
                ),
                Err(refusal) => return Ok(Err(refusal)),
            },
            None => match self.kept_head(kept, genesis, device_id, p)? {
                Some(head) if head.economic_position == p => match head.parent_carry() {
                    Some(parent) => (parent, head.accepted),
                    None => {
                        return Ok(Err(CarryRefusal::ParentNotCarried(format!(
                            "the head kept at {p} was kept without its carry"
                        ))))
                    }
                },
                _ => {
                    return Ok(Err(CarryRefusal::ParentNotCarried(format!(
                        "no carry at {p} was accepted in this check or kept"
                    ))))
                }
            },
        };
        if parent.root != s.root_prev {
            return Ok(Err(CarryRefusal::OtherParentRoot));
        }

        // The claim final at K_root(q), routed from the root before.
        self.count(|c| c.routed_reads += 1);
        let parent_root = authenticated_root(p, parent.root);
        let (held, bytes) = match self.final_claim_read(genesis, device_id, q, &parent_root)? {
            (RegisteredEconomicClaim::ConditionalSofi(held), bytes) => (held, bytes),
            (RegisteredEconomicClaim::SingleRoot(_), _) => {
                return Ok(Err(CarryRefusal::NotAConditionalPosition))
            }
        };

        // Native resolution, A14 one hop, with its readings handed back.
        let (root, accepted, reading) = self
            .conditional
            .resolve_read(&parent_root, &parent_accepted, &held)
            .map_err(|failure| at_position(q, failure))?;
        if root.economic_position() != q
            || accepted.economic_position() != q
            || accepted.genesis() != *genesis
            || accepted.device_id() != *device_id
        {
            return Err(invalid(format!(
                "position {q}: the conditional resolution answered for another coordinate"
            )));
        }
        let Some(reading) = reading else {
            return Ok(Err(CarryRefusal::NoConditionalReading(format!(
                "position {q}: the resolver hands back no readings"
            ))));
        };
        let computed_escrow = reading
            .release
            .as_ref()
            .filter(|release| release.is_computed_escrow())
            .map(|release| release.vault_id);
        let mut creations = Vec::with_capacity(reading.creations.len());
        for (leg, t) in reading.creations.iter().enumerate() {
            match t {
                Some(t) => creations.push(*t),
                None => return Ok(Err(CarryRefusal::OtherCreation { leg: leg as u8 })),
            }
        }
        let n = ConditionalReading {
            genesis: *genesis,
            device: *device_id,
            position: q,
            held: &held,
            claim_entry: crate::storage_cell::entry_digest(&bytes),
            selected_root: root.economic_root(),
            exercise_entry: reading.exercise_entry,
            named_parent: reading.parent,
            computed_escrow,
            signed: reading.release.as_ref().and_then(SignedLegReading::of_release),
            pinned_set: self.register.profile.storage_set_id,
            creations: &creations,
        };
        if let Err(refusal) = payer_carry::bind_to_conditional(&s, &n, &parent, &witness) {
            return Ok(Err(refusal));
        }

        let accepted = ParentClaimRef::Conditional {
            fulfillment_id: held.fulfillment_id,
        };
        if let Some(head) = kept_head.filter(|head| head.economic_position == q) {
            if head.accepted != accepted {
                return Ok(Err(CarryRefusal::NotTheKeptHead(format!(
                    "position {q} accepted another claim than the one kept there"
                ))));
            }
        }
        self.keep_bound_conditional(
            genesis,
            device_id,
            q,
            root,
            accepted,
            KeptCarry {
                history: s.history,
                authority: s.authority,
            },
        );
        Ok(Ok(()))
    }

    /// Keep the head at a conditional position `q` bound through its
    /// conditional carry: the root its resolution selected, the claim it
    /// accepted, and the carry's history root and authority fact.
    fn keep_bound_conditional(
        &self,
        genesis: &[u8; 32],
        device_id: &[u8; 32],
        q: u64,
        root: ValidatedEconomicRoot,
        accepted: ParentClaimRef,
        carry: KeptCarry,
    ) {
        self.prove(
            genesis,
            device_id,
            q,
            &ChainPoint {
                root,
                accepted: Some(accepted),
            },
        );
        self.keep_carry(genesis, device_id, q, carry);
    }

    /// The head of `(genesis, device_id)` this receiver kept at the highest
    /// position at or below `position`: one this check accepted, or one the
    /// receiver kept.
    fn kept_head(
        &self,
        kept: &dyn KeptPeerStates,
        genesis: &[u8; 32],
        device_id: &[u8; 32],
        position: u64,
    ) -> Result<Option<KeptPeerState>, PeerLineageFailure> {
        let in_check = self
            .proved
            .borrow()
            .get(&(*genesis, *device_id))
            .and_then(|states| states.range(..=position).next_back().map(|(_, s)| *s));
        let above = position.saturating_add(1);
        let stored = kept.kept_below(genesis, device_id, above)?;
        if let Some(state) = stored {
            if state.genesis != *genesis
                || state.device_id != *device_id
                || state.economic_position >= above
            {
                return Err(incomplete(format!(
                    "the kept state store answered for another coordinate at or below position \
                     {position}"
                )));
            }
        }
        Ok(match (in_check, stored) {
            (Some(a), Some(b)) if b.economic_position > a.economic_position => Some(b),
            (Some(a), _) => Some(a),
            (None, b) => b,
        })
    }

    /// The step's objects, read by the addresses its claim and manifest name,
    /// for its carry to be bound to: a step that is not a successor step is
    /// [`PeerLineageFailure::CarryRefused`]; an object not read keeps the class
    /// its read failed in.
    fn step_objects(
        &self,
        claim: &VerifiedEconomicRootClaim,
    ) -> Result<StepObjects, PeerLineageFailure> {
        use crate::economic::payer_carry::CarryRefusal;
        let refused = |r: CarryRefusal| PeerLineageFailure::CarryRefused(r);
        let manifest_bytes = self.fetcher.immutable(
            TAG_DSM_ECONOMIC_ADMISSION_MANIFEST,
            &claim.body().admission_manifest_addr,
        )?;
        let manifest = decode_admission_manifest(&manifest_bytes).map_err(|e| {
            refused(CarryRefusal::NotACoveredDebit(format!("the manifest: {e}")))
        })?;
        let evidence_addr = match manifest.substrate {
            AdmissionSubstrate::DsmSuccessor { evidence_addr } => evidence_addr,
            AdmissionSubstrate::OfflineBoundary { .. } => {
                return Err(refused(CarryRefusal::NotACoveredDebit(
                    "the step's substrate is not a successor step".into(),
                )))
            }
        };
        let witness = self.fetcher.immutable(
            TAG_DSM_ECONOMIC_TRANSITION_WITNESS_OBJ,
            &manifest.transition_witness_addr,
        )?;
        let successor = self
            .fetcher
            .immutable(TAG_DSM_ECONOMIC_SUCCESSOR_EVIDENCE, &evidence_addr)?;
        let authority = self.fetcher.immutable(
            TAG_DSM_ECONOMIC_AUTHORITY_EVIDENCE,
            &manifest.authority_evidence_addr,
        )?;
        Ok(StepObjects {
            claim: claim.envelope_bytes().to_vec(),
            manifest: manifest_bytes,
            witness,
            successor,
            authority,
        })
    }

    /// Keep `point` as the state of `(genesis, device_id)` proved at `position`.
    fn prove(&self, genesis: &[u8; 32], device_id: &[u8; 32], position: u64, point: &ChainPoint) {
        let Some(accepted) = point.accepted else {
            return;
        };
        let state = KeptPeerState {
            genesis: *genesis,
            device_id: *device_id,
            economic_position: position,
            economic_root: point.root.economic_root(),
            accepted,
            carry: None,
        };
        // The same state proved again keeps the carry it was accepted
        // through; another state replaces it, as before.
        self.proved
            .borrow_mut()
            .entry((*genesis, *device_id))
            .or_default()
            .entry(position)
            .and_modify(|kept| {
                if (kept.economic_root, kept.accepted) != (state.economic_root, state.accepted) {
                    *kept = state;
                }
            })
            .or_insert(state);
    }

    /// Keep, beside the state proved at `position`, the carry it was accepted
    /// through. Data only.
    fn keep_carry(&self, genesis: &[u8; 32], device_id: &[u8; 32], position: u64, carry: KeptCarry) {
        if let Some(state) = self
            .proved
            .borrow_mut()
            .get_mut(&(*genesis, *device_id))
            .and_then(|states| states.get_mut(&position))
        {
            state.carry = Some(carry);
        }
    }

    /// The claim final at `position` at the cell routed from `point`'s root,
    /// counted as one routed read.
    fn claim_after(
        &self,
        genesis: &[u8; 32],
        device_id: &[u8; 32],
        position: u64,
        point: &ChainPoint,
    ) -> Result<RegisteredEconomicClaim, PeerLineageFailure> {
        self.count(|c| c.routed_reads += 1);
        self.final_claim(genesis, device_id, position, &point.root)
    }

    /// A wallet's own register replayed from its activation root toward its
    /// head, at restore (DSM Amendment A40; [`replay_own_lineage`]). Its own
    /// positions only; each credit's source in it is accepted through its
    /// payer's carry.
    fn own_toward_head(
        &self,
        genesis: &[u8; 32],
        device_id: &[u8; 32],
    ) -> Result<OwnReplay, PeerLineageFailure> {
        let mut point = ChainPoint {
            root: authenticated_root(0, crate::economic::tree::empty_economic_root()),
            accepted: None,
        };
        let mut reached = 0u64;
        loop {
            let position = reached.checked_add(1).ok_or_else(|| {
                invalid("the wallet's register is past every position")
            })?;
            let stepped = self
                .cell_is_held(genesis, device_id, position, &point.root)
                .and_then(|held| {
                    if !held {
                        return Ok(None);
                    }
                    self.own_step(genesis, device_id, position, &point).map(Some)
                });
            point = match stepped {
                Ok(Some(next)) => next,
                Ok(None) => {
                    return Ok(OwnReplay {
                        reached,
                        stop: HeadStop::Head,
                    })
                }
                Err(PeerLineageFailure::Incomplete(m) | PeerLineageFailure::Unresolved(m)) => {
                    return Ok(OwnReplay {
                        reached,
                        stop: HeadStop::Short(m),
                    })
                }
                Err(PeerLineageFailure::CarryRefused(r)) => {
                    return Ok(OwnReplay {
                        reached,
                        stop: HeadStop::Short(r.to_string()),
                    })
                }
                Err(other) => return Err(other),
            };
            self.prove(genesis, device_id, position, &point);
            reached = position;
        }
    }

    /// The leaves the steps of `(genesis, device_id)` this check validated
    /// installed, from its activation root through `replay.reached`, each step
    /// folded from its witness over the root the step before left.
    fn fold_own(
        &self,
        genesis: &[u8; 32],
        device_id: &[u8; 32],
        replay: OwnReplay,
    ) -> Result<OwnLineage, PeerLineageFailure> {
        use crate::economic::lineage::AdmittedEconomicPosition;
        let own = (*genesis, *device_id);
        let replayed = self.replayed.borrow();
        let proved = self.proved.borrow();
        // Each leaf the folded root holds: its value and its state's bytes.
        let mut leaves: std::collections::BTreeMap<[u8; 32], ([u8; 32], Vec<u8>)> =
            std::collections::BTreeMap::new();
        let mut root = crate::economic::tree::empty_economic_root();
        let mut admitted = Vec::new();
        let mut vault_heads = Vec::new();
        for position in 1..=replay.reached {
            let kept = proved
                .get(&own)
                .and_then(|states| states.get(&position))
                .ok_or_else(|| {
                    invalid(format!(
                        "own position {position}: the replay proved no state there"
                    ))
                })?;
            match replayed.get(&(own, position)) {
                Some(Replayed::Witnessed(witness)) => {
                    if witness.pre_economic_root != root {
                        return Err(invalid(format!(
                            "own position {position}: the witness is not built on the root the \
                             step before left"
                        )));
                    }
                    for mutation in &witness.mutations {
                        let key = mutation
                            .leaf_key(genesis, device_id)
                            .map_err(|e| invalid(format!("own position {position}: {e:?}")))?;
                        match &mutation.post_state {
                            Some(post) => {
                                let row = post
                                    .leaf_value()
                                    .and_then(|value| Ok((value, post.encode()?)))
                                    .map_err(|e| {
                                        invalid(format!(
                                            "own position {position}: a witnessed leaf has no \
                                             canonical bytes: {e:?}"
                                        ))
                                    })?;
                                leaves.insert(key, row);
                            }
                            None => {
                                leaves.remove(&key);
                            }
                        }
                    }
                    root = witness.post_economic_root;
                    let ParentClaimRef::SingleRoot { claim_ref } = kept.accepted else {
                        return Err(invalid(format!(
                            "own position {position}: a witnessed step accepted as conditional"
                        )));
                    };
                    admitted.push(AdmittedEconomicPosition::SingleRoot {
                        economic_position: position,
                        economic_root: root,
                        claim_ref,
                    });
                }
                Some(Replayed::Resolved {
                    claim_ref,
                    fulfillment_id,
                    previous,
                    parent,
                    held,
                }) => {
                    if kept.economic_root != root {
                        // A position that realized: the leaves it installed,
                        // derived from SoFi's public objects as the trader's
                        // device derived them, over the leaves the step before
                        // left, and refused unless they recompute the root the
                        // register holds.
                        let advanced = self
                            .conditional
                            .replay(previous, parent, held)
                            .map_err(|failure| at_position(position, failure))?;
                        if advanced.root.economic_position() != position
                            || advanced.root.economic_root() != kept.economic_root
                            || advanced.claim.claim_ref() != *claim_ref
                        {
                            return Err(invalid(format!(
                                "own position {position}: the replayed resolution is not the one \
                                 the replay accepted"
                            )));
                        }
                        let installed = advanced
                            .installed_leaves(
                                leaves
                                    .iter()
                                    .map(|(key, (value, ccb))| (*key, *value, ccb.clone()))
                                    .collect(),
                            )
                            .map_err(|e| {
                                invalid(format!(
                                    "own position {position}: the leaves the resolution \
                                     installed: {e}"
                                ))
                            })?;
                        leaves = installed
                            .rows()
                            .iter()
                            .map(|(key, value, ccb)| (*key, (*value, ccb.clone())))
                            .collect();
                        root = kept.economic_root;
                        vault_heads.extend(advanced.vault_generations().iter().cloned());
                    }
                    admitted.push(AdmittedEconomicPosition::ResolvedSofi {
                        economic_position: position,
                        selected_root: root,
                        fulfillment_id: *fulfillment_id,
                        claim_ref: *claim_ref,
                    });
                }
                None => {
                    return Err(invalid(format!(
                        "own position {position}: the replay validated nothing there"
                    )))
                }
            }
            if kept.economic_root != root {
                return Err(invalid(format!(
                    "own position {position}: the folded leaves do not reach the root the replay \
                     proved there"
                )));
            }
        }
        let rows: Vec<crate::economic::lineage::LeafRow> = leaves
            .into_iter()
            .map(|(key, (value, ccb))| (key, value, ccb))
            .collect();
        let balances = crate::economic::lineage::balances_of_rows(&rows, &root)
            .map_err(|e| invalid(format!("the folded leaves: {e}")))?;
        Ok(OwnLineage {
            reached: replay.reached,
            admitted,
            rows,
            balances,
            vault_heads,
            stop: replay.stop,
        })
    }

    /// The state a wallet's own step at `position` installed, validated from
    /// `point`, the state its replay proved before it; a conditional position
    /// is resolved from it. A wallet's own register at restore only (DSM
    /// Amendment A40), never a peer's.
    fn own_step(
        &self,
        genesis: &[u8; 32],
        device_id: &[u8; 32],
        position: u64,
        point: &ChainPoint,
    ) -> Result<ChainPoint, PeerLineageFailure> {
        Ok(
            match self.claim_after(genesis, device_id, position, point)? {
                RegisteredEconomicClaim::SingleRoot(claim) => {
                    let step = self.full_step(
                        genesis,
                        device_id,
                        position,
                        point,
                        &claim,
                        StepRole::Offered,
                    )?;
                    ChainPoint {
                        root: *step.validated_root(),
                        accepted: Some(ParentClaimRef::SingleRoot {
                            claim_ref: step.accepted_claim().claim_ref(),
                        }),
                    }
                }
                RegisteredEconomicClaim::ConditionalSofi(held) => {
                    self.count(|c| c.conditional_hops += 1);
                    let (root, accepted) =
                        self.resolve_conditional(genesis, device_id, position, point, &held)?;
                    if let Some(parent) = point.accepted {
                        self.replayed.borrow_mut().insert(
                            ((*genesis, *device_id), position),
                            Replayed::Resolved {
                                claim_ref: accepted.claim_ref(),
                                fulfillment_id: held.fulfillment_id,
                                previous: point.root,
                                parent,
                                held,
                            },
                        );
                    }
                    ChainPoint {
                        root,
                        accepted: Some(ParentClaimRef::Conditional {
                            fulfillment_id: held.fulfillment_id,
                        }),
                    }
                }
            },
        )
    }

    /// `positions` of a peer, each read by register key, with only its offline boundaries validated (the owner's receive rule,
    /// 2026-10-22). A position nothing decides yet ends the scan short.
    fn offline_boundaries(
        &self,
        genesis: &[u8; 32],
        device_id: &[u8; 32],
        positions: std::ops::Range<u64>,
    ) -> Result<OfflineScan, PeerLineageFailure> {
        let mut reached = positions.start.saturating_sub(1);
        for position in positions {
            let read = self
                .held_claims(genesis, device_id, position)
                .and_then(|candidates| {
                    if candidates.is_empty() {
                        return Ok(Some(ScanStop::Head));
                    }
                    self.boundary_at(candidates, genesis, device_id, position)?;
                    Ok(None)
                });
            let stop = match read {
                Ok(None) => {
                    reached = position;
                    continue;
                }
                Ok(Some(stop)) => stop,
                Err(PeerLineageFailure::Incomplete(m) | PeerLineageFailure::Unresolved(m)) => {
                    ScanStop::Short(m)
                }
                Err(other) => return Err(other),
            };
            return Ok(OfflineScan { reached, stop });
        }
        Ok(OfflineScan {
            reached,
            stop: ScanStop::Bound,
        })
    }

    /// The step at `position` validated one hop when its substrate is an
    /// offline boundary. A conditional position moves no offline account, nor
    /// does a settlement, which is funded by another's boundary and exposes
    /// nothing.
    fn boundary_at(
        &self,
        candidates: Vec<RegisteredEconomicClaim>,
        genesis: &[u8; 32],
        device_id: &[u8; 32],
        position: u64,
    ) -> Result<(), PeerLineageFailure> {
        let at = match self.located_among(
            candidates,
            genesis,
            device_id,
            position,
            ConditionalAt::Unresolved,
        ) {
            Ok(at) => at,
            Err(PeerLineageFailure::Unresolved(_)) => return Ok(()),
            Err(other) => return Err(other),
        };
        let Ok(claim) = at.claim.single_root() else {
            return Ok(());
        };
        let Some(body) = self.offline_body_of(position, claim)? else {
            return Ok(());
        };
        let kind = crate::economic::offline_boundary::offline_body_kind(&body)
            .map_err(|e| invalid(format!("offline body at {position}: {e}")))?;
        if matches!(
            kind,
            crate::economic::offline_boundary::OfflineBodyKind::Boundary
        ) {
            self.full_step(
                genesis,
                device_id,
                position,
                &at.parent,
                claim,
                StepRole::Offered,
            )?;
        }
        Ok(())
    }

    /// The offline body `claim`'s manifest names, read by content address;
    /// `None` when its substrate is not an offline boundary.
    fn offline_body_of(
        &self,
        position: u64,
        claim: &VerifiedEconomicRootClaim,
    ) -> Result<Option<Vec<u8>>, PeerLineageFailure> {
        let addr = claim.body().admission_manifest_addr;
        let manifest_bytes = self
            .fetcher
            .immutable(TAG_DSM_ECONOMIC_ADMISSION_MANIFEST, &addr)?;
        let manifest = decode_admission_manifest(&manifest_bytes)
            .map_err(|e| invalid(format!("manifest at {position}: {e}")))?;
        let manifest_addr = manifest
            .addr()
            .map_err(|e| invalid(format!("manifest addr: {e}")))?;
        if manifest_addr != addr {
            return Err(invalid("manifest bytes do not address-match the claim"));
        }
        match manifest.substrate {
            AdmissionSubstrate::DsmSuccessor { .. } => Ok(None),
            AdmissionSubstrate::OfflineBoundary { evidence_addr } => self
                .fetcher
                .immutable(TAG_DSM_ECONOMIC_OFFLINE_BOUNDARY_EVIDENCE, &evidence_addr)
                .map(Some),
        }
    }

    /// A credit's source: the source's own step at `position`, accepted
    /// through its payer's carry when this check keeps heads, and validated
    /// from its own parent otherwise. It is an online transfer, a debit that
    /// names no source of its own.
    fn source_step(
        &self,
        genesis: &[u8; 32],
        device_id: &[u8; 32],
        position: u64,
    ) -> Result<ValidatedPeerTransition, PeerLineageFailure> {
        if position == 0 {
            return Err(invalid(
                "position 0 is the activation root; it holds no debit to fund a credit",
            ));
        }
        self.count(|c| c.source_steps += 1);
        self.step_at(genesis, device_id, position, StepRole::Source)
    }
}

/// The root at `position` a step is validated from: the root of a state this
/// receiver proved and kept, the activation root, or, on a read without kept
/// state, the root a claim's own witness at `position + 1` was built on, taken
/// only because that claim is final at the cell routed from it and its step
/// is then validated from it. Never a root a peer merely states.
fn authenticated_root(position: u64, root: [u8; 32]) -> ValidatedEconomicRoot {
    ValidatedEconomicRoot::from_verifier_memo(position, root)
}

/// A step's claim and the four objects its manifest names, exact bytes.
#[derive(Clone)]
struct StepObjects {
    claim: Vec<u8>,
    manifest: Vec<u8>,
    witness: Vec<u8>,
    successor: Vec<u8>,
    authority: Vec<u8>,
}

impl StepObjects {
    fn as_objects<'s>(
        &'s self,
        network: &'s [u8],
    ) -> crate::economic::payer_carry::DebitObjects<'s> {
        crate::economic::payer_carry::DebitObjects {
            network,
            claim: &self.claim,
            manifest: &self.manifest,
            witness: &self.witness,
            successor: &self.successor,
            authority: &self.authority,
        }
    }
}

/// The debits a check accepted through their payers' carries, by payer and
/// position, with the root before each.
type BoundDebits = std::collections::BTreeMap<([u8; 32], [u8; 32], u64), (StepObjects, [u8; 32])>;

/// What a carried step is, from its witness's credit sources.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CarriedKind {
    /// No credit source: a transfer debit or a burn.
    Debit,
    /// A peer credit funded by the debit it names: the payer's genesis,
    /// device and position.
    Credit(([u8; 32], [u8; 32], u64)),
    /// A faucet claim funded by the native reserve's release at `generation`.
    Faucet { reserve_id: [u8; 32], generation: u64 },
    /// A token creation, its supply funded by its genesis release.
    Creation,
    /// A single-root SoFi step: a setup, a market vault creation or an
    /// escrow vault creation (no credit source; its successor evidence
    /// carries the SoFi operation).
    Sofi,
}

/// What a carried step is, from its witness, and for a step with no credit
/// source from its successor evidence's operation (a SoFi setup or vault
/// creation, else a debit or a burn). Any other step (more than one credit
/// source, an offline boundary's debit) is not one a carry covers.
fn carried_kind(
    witness: &[u8],
    successor: &[u8],
) -> Result<CarriedKind, crate::economic::payer_carry::CarryRefusal> {
    use crate::economic::payer_carry::CarryRefusal;
    use crate::economic::credit::CreditSource;
    let decoded = crate::economic::decode::decode_transition_witness(witness)
        .map_err(|e| CarryRefusal::NotACoveredDebit(format!("the witness: {e}")))?;
    match decoded.credit_sources.as_slice() {
        [] if crate::economic::payer_carry::carries_sofi_operation(successor) => {
            Ok(CarriedKind::Sofi)
        }
        [] => Ok(CarriedKind::Debit),
        [CreditSource::ValidatedPeerDebit(src)] => Ok(CarriedKind::Credit((
            src.peer_genesis,
            src.peer_devid,
            src.peer_economic_position,
        ))),
        [CreditSource::NativeReserveRelease(src)] => Ok(CarriedKind::Faucet {
            reserve_id: src.reserve_id,
            generation: src.generation,
        }),
        [CreditSource::GenesisRelease(_)] => Ok(CarriedKind::Creation),
        _ => Err(CarryRefusal::NotACoveredCredit(
            "a step whose credit sources are not one peer's debit, one reserve release or one \
             genesis release"
                .into(),
        )),
    }
}

/// The parent a carried step is validated from: the root before it the carry
/// proves (its recursion establishes that root as the register's state at the
/// position before, each step final at its own position); the activation root
/// at position 1, which the carry must name.
fn carried_parent(
    carried: &crate::economic::payer_carry::CarriedState,
) -> Result<ChainPoint, crate::economic::payer_carry::CarryRefusal> {
    use crate::economic::payer_carry::CarryRefusal;
    let before = carried
        .position
        .checked_sub(1)
        .ok_or_else(|| CarryRefusal::NotACoveredDebit("a carry at position 0".into()))?;
    if before == 0 {
        let activated = activate(EconomicActivationSnapshot::fresh()).map_err(|e| {
            CarryRefusal::NotACoveredDebit(format!("the activation shape: {e}"))
        })?;
        if activated.economic_root() != carried.root_prev {
            return Err(CarryRefusal::OtherRootBefore);
        }
        return Ok(ChainPoint {
            root: activated,
            accepted: None,
        });
    }
    Ok(ChainPoint {
        root: authenticated_root(before, carried.root_prev),
        accepted: None,
    })
}

/// A verified carry held to the head this receiver kept of the payer at or
/// below its position: at the kept position, the kept root; one position on,
/// the kept root as its root before; further on, the carry's recursion stands
/// for the steps between (owner, 2026-12-14: no running record of earlier
/// positions in any proof), so nothing more is asked of it. The claim at the
/// kept position is compared once the step is validated.
fn continues_kept(
    carried: &crate::economic::payer_carry::CarriedState,
    kept: Option<&KeptPeerState>,
) -> Result<(), crate::economic::payer_carry::CarryRefusal> {
    use crate::economic::payer_carry::CarryRefusal;
    let Some(kept) = kept else {
        return Ok(());
    };
    if kept.genesis != carried.genesis || kept.device_id != carried.device {
        return Err(CarryRefusal::NotTheKeptHead(
            "the kept head is of another register".into(),
        ));
    }
    if kept.economic_position == carried.position {
        if kept.economic_root != carried.root {
            return Err(CarryRefusal::NotTheKeptHead(format!(
                "position {} kept another root",
                kept.economic_position
            )));
        }
        return Ok(());
    }
    if kept.economic_position.checked_add(1) == Some(carried.position)
        && kept.economic_root != carried.root_prev
    {
        return Err(CarryRefusal::NotTheKeptHead(format!(
            "the root before position {} is not the one kept at {}",
            carried.position, kept.economic_position
        )));
    }
    if kept.economic_position > carried.position {
        return Err(CarryRefusal::NotTheKeptHead(format!(
            "the head kept at {} is past the carry's position {}",
            kept.economic_position, carried.position
        )));
    }
    Ok(())
}

struct SourceAncestry<'v, 'a> {
    verifier: &'v Verifier<'a>,
}

/// The provenance of a credit's source step. That step is an online transfer,
/// whose write set is a debit: it names no credit source, so a question about
/// one means the step claims a credit an online transfer does not carry.
struct DebitHasNoSources<'v, 'a> {
    verifier: &'v Verifier<'a>,
}

impl ProvenanceResolver for SourceAncestry<'_, '_> {
    fn validated_peer_transition(
        &self,
        peer_genesis: &[u8; 32],
        peer_devid: &[u8; 32],
        peer_economic_position: u64,
    ) -> Result<ValidatedPeerTransition, PeerLineageFailure> {
        self.verifier
            .source_step(peer_genesis, peer_devid, peer_economic_position)
    }

    fn native_reserve_release(
        &self,
        reserve_id: &[u8; 32],
        generation: u64,
    ) -> Result<ReserveReleaseWin, PeerLineageFailure> {
        self.verifier
            .fetcher
            .native_reserve_release(reserve_id, generation)
    }

    fn root_register_candidate_set(
        &self,
        network_id: &[u8],
    ) -> Result<crate::ccb::StorageSetMembers, PeerLineageFailure> {
        self.verifier
            .fetcher
            .root_register_candidate_set(network_id)
    }

    fn immutable_evidence(
        &self,
        namespace: TaggedHashDomain<'static>,
        addr: &[u8; 32],
    ) -> Result<Vec<u8>, PeerLineageFailure> {
        self.verifier.fetcher.immutable(namespace, addr)
    }

    fn held_ek_step(
        &self,
        signer: &[u8; 32],
        addr: &[u8; 32],
    ) -> Result<Option<Vec<u8>>, PeerLineageFailure> {
        self.verifier.held_ek_step(signer, addr)
    }

    fn anchored_policy_bytes(
        &self,
        policy_commit: &[u8; 32],
    ) -> Result<Vec<u8>, PeerLineageFailure> {
        self.verifier.fetcher.anchored_policy_bytes(policy_commit)
    }
}

impl ProvenanceResolver for DebitHasNoSources<'_, '_> {
    fn validated_peer_transition(
        &self,
        peer_genesis: &[u8; 32],
        peer_devid: &[u8; 32],
        peer_economic_position: u64,
    ) -> Result<ValidatedPeerTransition, PeerLineageFailure> {
        Err(invalid(format!(
            "an online transfer's step names a credit funded by {}/{} at position \
             {peer_economic_position}; its write set is a debit and carries no credit",
            encode_base32_crockford(peer_genesis),
            encode_base32_crockford(peer_devid),
        )))
    }

    fn native_reserve_release(
        &self,
        reserve_id: &[u8; 32],
        generation: u64,
    ) -> Result<ReserveReleaseWin, PeerLineageFailure> {
        Err(invalid(format!(
            "an online transfer's step names a credit from reserve {} at generation \
             {generation}; its write set is a debit and carries no credit",
            encode_base32_crockford(reserve_id),
        )))
    }

    fn root_register_candidate_set(
        &self,
        network_id: &[u8],
    ) -> Result<crate::ccb::StorageSetMembers, PeerLineageFailure> {
        self.verifier
            .fetcher
            .root_register_candidate_set(network_id)
    }

    fn immutable_evidence(
        &self,
        namespace: TaggedHashDomain<'static>,
        addr: &[u8; 32],
    ) -> Result<Vec<u8>, PeerLineageFailure> {
        self.verifier.fetcher.immutable(namespace, addr)
    }

    fn held_ek_step(
        &self,
        signer: &[u8; 32],
        addr: &[u8; 32],
    ) -> Result<Option<Vec<u8>>, PeerLineageFailure> {
        self.verifier.held_ek_step(signer, addr)
    }

    fn anchored_policy_bytes(
        &self,
        policy_commit: &[u8; 32],
    ) -> Result<Vec<u8>, PeerLineageFailure> {
        self.verifier.fetcher.anchored_policy_bytes(policy_commit)
    }
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)] // test asserts; a failure here is the signal
mod tests {
    use super::*;

    use crate::economic::claim_envelope::device_fixture::{device, signed_conditional, Device};

    const PEER_G: [u8; 32] = [0x11; 32];

    /// The peer device: its id is derived from its key and AttA, so the
    /// claims it signs name its own cells (DSM Amendment A10).
    fn peer() -> &'static Device {
        static PEER: std::sync::OnceLock<Device> = std::sync::OnceLock::new();
        PEER.get_or_init(|| device([0xA7; 32]).expect("the peer device"))
    }

    fn peer_d() -> [u8; 32] {
        peer().devid
    }

    /// `claim` as the peer's root cell holds it: signed by the peer device
    /// (SoFi Amendment S20).
    fn peer_c_q(claim: SofiResolutionClaim) -> Vec<u8> {
        signed_conditional(claim, peer()).expect("the peer signs its own C_q")
    }
    const NETWORK: &[u8] = b"dsm-testnet";

    /// A fetcher over the network's pinned register set whose members hold
    /// `writes` under the register key of each listed position, written along
    /// each cell's route in order through route position `last`. Every probe
    /// is recorded by position. Every other capability refuses, because none
    /// of them should be reached.
    struct CellsAt {
        held: Vec<(u64, Vec<Vec<u8>>)>,
        last: usize,
        probed: std::cell::RefCell<Vec<u64>>,
        /// The carry records published for the peer, at every position.
        carries: Vec<Vec<u8>>,
        /// Every position a carry was asked for.
        carry_asks: std::cell::RefCell<Vec<u64>>,
        /// Every position whose root cell was read.
        cells_read: std::cell::RefCell<Vec<u64>>,
    }

    impl CellsAt {
        fn new(held: Vec<(u64, Vec<Vec<u8>>)>) -> Self {
            Self {
                held,
                last: crate::route_chain::ROUTE_LEN - 1,
                probed: std::cell::RefCell::new(Vec::new()),
                carries: Vec::new(),
                carry_asks: std::cell::RefCell::new(Vec::new()),
                cells_read: std::cell::RefCell::new(Vec::new()),
            }
        }

        fn publishing(mut self, carries: Vec<Vec<u8>>) -> Self {
            self.carries = carries;
            self
        }

        fn writes_at(&self, position: u64) -> Vec<Vec<u8>> {
            self.held
                .iter()
                .filter(|(at, _)| *at == position)
                .flat_map(|(_, writes)| writes.clone())
                .collect()
        }
    }

    impl PeerEvidenceFetcher for CellsAt {
        /// What members hold under the key: each value as its leader copy
        /// along a route of the cell, which route does not matter to a probe.
        fn register_key_values(
            &self,
            genesis: &[u8; 32],
            device_id: &[u8; 32],
            position: u64,
        ) -> Result<Vec<Vec<u8>>, PeerLineageFailure> {
            self.probed.borrow_mut().push(position);
            let register = Register::resolve(self, NETWORK)?;
            let cell = RootCell::new(
                genesis,
                device_id,
                position,
                &[0x5E; 32],
                &register.set,
                &register.profile.storage_set_id,
            )
            .map_err(|e| PeerLineageFailure::Incomplete(format!("{e:?}")))?;
            let routed = cell.routed();
            Ok(self
                .writes_at(position)
                .into_iter()
                .map(|value| {
                    crate::route_chain::RouteEntry::at_leader(
                        routed.namespace().to_vec(),
                        *routed.key(),
                        value,
                        routed.route(),
                    )
                    .encode()
                })
                .collect())
        }
        fn register_cell(&self, cell: &RootCell) -> Result<CellEvidence, PeerLineageFailure> {
            self.cells_read.borrow_mut().push(cell.economic_position());
            let mut seats = crate::route_chain::fixtures::Cell::at(cell.routed());
            for value in self.writes_at(cell.economic_position()) {
                seats.write(&value, self.last, &[]);
            }
            Ok(seats.evidence())
        }
        /// This fixture's seats hold nothing at any origin cell.
        fn origin_cell(
            &self,
            cell: &crate::offline_origin::OriginCell,
        ) -> Result<CellEvidence, PeerLineageFailure> {
            Ok(crate::route_chain::fixtures::Cell::at(cell.routed()).evidence())
        }
        fn native_reserve_release(
            &self,
            reserve_id: &[u8; 32],
            generation: u64,
        ) -> Result<ReserveReleaseWin, PeerLineageFailure> {
            Err(PeerLineageFailure::Incomplete(format!(
                "no reserve release in this test: {} at {generation}",
                encode_base32_crockford(reserve_id)
            )))
        }
        fn root_register_candidate_set(
            &self,
            network_id: &[u8],
        ) -> Result<crate::ccb::StorageSetMembers, PeerLineageFailure> {
            let pinned = crate::economic::register::pinned_root_register_members(network_id)
                .map_err(|e| PeerLineageFailure::Incomplete(e.to_string()))?;
            crate::ccb::StorageSetMembers::new(pinned)
                .map_err(|e| PeerLineageFailure::Incomplete(format!("{e:?}")))
        }
        fn immutable(
            &self,
            namespace: TaggedHashDomain<'static>,
            addr: &[u8; 32],
        ) -> Result<Vec<u8>, PeerLineageFailure> {
            Err(PeerLineageFailure::Incomplete(format!(
                "no objects in this test: {} under {:?}",
                encode_base32_crockford(addr),
                namespace.source_bytes()
            )))
        }
        fn held_ek_step(
            &self,
            signer: &[u8; 32],
            addr: &[u8; 32],
        ) -> Result<Option<Vec<u8>>, PeerLineageFailure> {
            Err(PeerLineageFailure::Incomplete(format!(
                "no relationship in this test: {} step {}",
                encode_base32_crockford(signer),
                encode_base32_crockford(addr)
            )))
        }
        fn anchored_policy_bytes(
            &self,
            policy_commit: &[u8; 32],
        ) -> Result<Vec<u8>, PeerLineageFailure> {
            Err(PeerLineageFailure::Incomplete(format!(
                "no policies in this test: {}",
                encode_base32_crockford(policy_commit)
            )))
        }
        fn payer_carries(
            &self,
            _genesis: &[u8; 32],
            _device_id: &[u8; 32],
            position: u64,
        ) -> Result<Vec<Vec<u8>>, PeerLineageFailure> {
            self.carry_asks.borrow_mut().push(position);
            Ok(self.carries.clone())
        }
    }

    /// No conditional position is resolved in these tests: every one of them
    /// stops before a resolver would be reached.
    struct NoResolution;

    impl ConditionalPositionResolver for NoResolution {
        fn resolve(
            &self,
            previous: &ValidatedEconomicRoot,
            _parent: &ParentClaimRef,
            held: &SofiResolutionClaim,
        ) -> Result<(ValidatedEconomicRoot, AcceptedClaim), PeerLineageFailure> {
            Err(PeerLineageFailure::Incomplete(format!(
                "no conditional resolution in this test: position {} after {}",
                held.position,
                previous.economic_position()
            )))
        }

        fn replay(
            &self,
            previous: &ValidatedEconomicRoot,
            parent: &ParentClaimRef,
            held: &SofiResolutionClaim,
        ) -> Result<crate::sofi::lineage::ResolvedAdvance, PeerLineageFailure> {
            self.resolve(previous, parent, held)?;
            Err(PeerLineageFailure::Incomplete(
                "no conditional resolution in this test".to_string(),
            ))
        }
    }

    fn conditional_claim(position: u64) -> SofiResolutionClaim {
        SofiResolutionClaim {
            genesis: PEER_G,
            device_id: peer_d(),
            position,
            fulfillment_id: [0xF1; 32],
            realize_root: [0xA1; 32],
            void_root: [0xB1; 32],
        }
    }

    /// `peer_root_at` at position 0 is the activation root, where no claim was
    /// accepted: no `P` can name it as a parent, so it is `Invalid`, and no
    /// reference is made up for it.
    #[test]
    fn the_activation_root_names_no_parent() {
        let fetcher = CellsAt::new(Vec::new());
        match peer_root_at(
            &fetcher,
            NETWORK,
            &PEER_G,
            &peer_d(),
            0,
            &NoneRecorded,
            &NoResolution,
        ) {
            Err(PeerLineageFailure::Invalid(why)) => {
                assert!(why.contains("activation root"), "{why}")
            }
            other => panic!("position 0 is Invalid, not {other:?}"),
        }
        assert!(fetcher.probed.borrow().is_empty(), "nothing was read");
    }

    /// A CONDITIONAL PEER POSITION IS NEVER `Invalid`, AND NEVER ACCEPTED: the
    /// peer is mid-route, not forging, and no carry covers a conditional
    /// position (DSM Amendment A47), so its step is refused for want of one
    /// before anything of the register is read. The claim itself still
    /// selects no root: it is `Unresolved` where it is read.
    #[test]
    fn a_conditional_peer_position_is_refused_without_a_carry_and_never_invalid() {
        let position = 4;
        let fetcher = CellsAt::new(vec![(
            position,
            vec![peer_c_q(conditional_claim(position))],
        )]);
        let err = validate_peer_step(
            &fetcher,
            NETWORK,
            &PEER_G,
            &peer_d(),
            position,
            &KeptAt {
                position: position - 1,
                root: [0x30; 32],
            },
            &NoResolution,
        )
        .map_err(NoTransition::into_failure)
        .expect_err("a conditional position cannot produce a validated transition");
        assert_eq!(
            err,
            PeerLineageFailure::CarryRefused(crate::economic::payer_carry::CarryRefusal::Missing),
            "no carry, no step"
        );
        assert_eq!(*fetcher.carry_asks.borrow(), vec![position]);
        assert!(fetcher.probed.borrow().is_empty(), "no register key was probed");
        assert!(fetcher.cells_read.borrow().is_empty(), "no root cell was read");
        let held = RegisteredEconomicClaim::ConditionalSofi(conditional_claim(position));
        let why = held.single_root().expect_err("a conditional claim selects no root");
        assert!(
            why.to_string().contains("commits two roots and has selected neither"),
            "{why}"
        );
    }

    /// DSM Amendment A14, the conditional bound: a conditional claim on a
    /// conditional parent (two trades in a row) is resolved from the parent
    /// one position back, never two. The claim at 40 is final only along the
    /// cell routed from the realize root the claim at 39 commits, so that is
    /// its parent, and the resolver is asked from it; the claim at 38 is never
    /// read.
    #[test]
    fn a_conditional_claim_on_a_conditional_parent_reads_one_position_back_and_never_two() {
        let position = 40;
        let parent = SofiResolutionClaim {
            fulfillment_id: [0xF9; 32],
            realize_root: [0xA9; 32],
            void_root: [0xB9; 32],
            ..conditional_claim(position - 1)
        };
        // The parent's F, whose id its derived claim names (SoFi Amendment
        // S40).
        let parent_id =
            crate::economic::claim_envelope::device_fixture::conditional_claim(parent, peer())
                .expect("the parent's trade")
                .1
                .fulfillment_id;
        let held = peer_c_q(SofiResolutionClaim {
            void_root: [0xA9; 32],
            ..conditional_claim(position)
        });
        let fetcher = RoutedClaims {
            probed: vec![
                (position, held.clone()),
                (position - 1, peer_c_q(parent)),
                (position - 2, peer_c_q(conditional_claim(position - 2))),
            ],
            routed: vec![(position, [0xA9; 32], held)],
            objects: std::collections::BTreeMap::new(),
            asked: std::cell::RefCell::new(Vec::new()),
            last: crate::route_chain::ROUTE_LEN - 1,
            carries: Vec::new(),
        };
        let verifier = Verifier::new(&fetcher, NETWORK, &NoneRecorded, &NoResolution)
            .expect("the network's register");
        let at = verifier
            .located(&PEER_G, &peer_d(), position, ConditionalAt::Resolve)
            .expect("the claim is final along its parent's realize root alone");
        assert_eq!(at.parent.root.economic_root(), [0xA9; 32]);
        assert_eq!(at.parent.root.economic_position(), position - 1);
        assert_eq!(
            at.parent.accepted,
            Some(ParentClaimRef::Conditional {
                fulfillment_id: parent_id
            })
        );
        assert_eq!(
            *fetcher.asked.borrow(),
            vec![position, position - 1],
            "only the position and the one before it were read"
        );
        let cost = verifier.cost.get();
        assert_eq!(
            (
                cost.register_probes,
                cost.routed_reads,
                cost.conditional_hops
            ),
            (2, 1, 1)
        );
        match peer_claim_at(
            &fetcher,
            NETWORK,
            &PEER_G,
            &peer_d(),
            position,
            &NoneRecorded,
            &NoResolution,
        ) {
            Err(PeerLineageFailure::Incomplete(why)) => assert!(
                why.contains("position 40 after 39"),
                "the resolver is asked from the parent at 39: {why}"
            ),
            other => panic!("the resolver answers here, not {other:?}"),
        }
    }

    /// SA-95. A conditional claim on a conditional parent is located from the
    /// root it names as its predecessor's alone. Written also along the cell
    /// routed from the parent's other root, where anyone may copy it, it is
    /// still one claim with one parent, never a fork.
    /// MUTATION CONTROL: offering both roots of the conditional parent, as
    /// the lookup did, finds the claim final from each and turns this red.
    #[test]
    fn a_conditional_claim_copied_along_its_parents_other_root_is_no_fork() {
        let position = 40;
        let parent = SofiResolutionClaim {
            fulfillment_id: [0xF9; 32],
            realize_root: [0xA9; 32],
            void_root: [0xB9; 32],
            ..conditional_claim(position - 1)
        };
        // The parent's F, whose id its derived claim names (SoFi Amendment
        // S40).
        let parent_id =
            crate::economic::claim_envelope::device_fixture::conditional_claim(parent, peer())
                .expect("the parent's trade")
                .1
                .fulfillment_id;
        let held = peer_c_q(SofiResolutionClaim {
            void_root: [0xA9; 32],
            ..conditional_claim(position)
        });
        let fetcher = RoutedClaims {
            probed: vec![(position, held.clone()), (position - 1, peer_c_q(parent))],
            routed: vec![
                (position, [0xA9; 32], held.clone()),
                (position, [0xB9; 32], held),
            ],
            objects: std::collections::BTreeMap::new(),
            asked: std::cell::RefCell::new(Vec::new()),
            last: crate::route_chain::ROUTE_LEN - 1,
            carries: Vec::new(),
        };
        let verifier = Verifier::new(&fetcher, NETWORK, &NoneRecorded, &NoResolution)
            .expect("the network's register");
        let at = verifier
            .located(&PEER_G, &peer_d(), position, ConditionalAt::Resolve)
            .expect("one claim, one parent");
        assert_eq!(at.parent.root.economic_root(), [0xA9; 32]);
        assert_eq!(
            at.parent.accepted,
            Some(ParentClaimRef::Conditional {
                fulfillment_id: parent_id
            })
        );
    }

    /// A conditional claim whose one-back parent holds nothing yet waits for
    /// it; the resolver is not asked.
    #[test]
    fn a_conditional_claim_waits_for_its_parent_one_position_back() {
        let position = 4;
        let fetcher = CellsAt::new(vec![(
            position,
            vec![peer_c_q(conditional_claim(position))],
        )]);
        match peer_claim_at(
            &fetcher,
            NETWORK,
            &PEER_G,
            &peer_d(),
            position,
            &NoneRecorded,
            &NoResolution,
        ) {
            Err(PeerLineageFailure::Incomplete(why)) => {
                assert!(why.contains("position 3: no claim"), "{why}")
            }
            other => panic!("the parent is not there yet, not {other:?}"),
        }
    }

    /// A claim naming other coordinates is never a candidate at this peer's
    /// key: a key holding only foreign claims holds nothing of this peer.
    #[test]
    fn a_claim_naming_other_coordinates_is_never_a_candidate() {
        let position = 3;
        let other = device([0x5A; 32]).expect("another device");
        let foreign = SofiResolutionClaim {
            genesis: [0x99; 32],
            device_id: other.devid,
            position,
            fulfillment_id: [0xF1; 32],
            realize_root: [0xA1; 32],
            void_root: [0xB1; 32],
        };
        let ours = SofiResolutionClaim {
            genesis: PEER_G,
            device_id: peer_d(),
            ..foreign
        };
        // The cell a carried step is read at: routed from the root before it
        // the carry proves (`carried_step`'s `final_claim`).
        let check = |writes: Vec<Vec<u8>>| {
            let fetcher = CellsAt::new(vec![(position, writes)]);
            let verifier = Verifier::new(&fetcher, NETWORK, &NoneRecorded, &NoResolution)
                .expect("the network's register");
            verifier.final_claim(
                &PEER_G,
                &peer_d(),
                position,
                &authenticated_root(position - 1, [0x30; 32]),
            )
        };
        assert!(
            matches!(
                check(vec![signed_conditional(foreign, &other).expect("its own C_q")]),
                Err(PeerLineageFailure::Incomplete(ref m)) if m.contains("no claim holds the root cell")
            ),
            "a key holding only a foreign claim holds nothing of this peer"
        );
        match check(vec![
            signed_conditional(foreign, &other).expect("its own C_q"),
            peer_c_q(ours),
        ]) {
            Ok(RegisteredEconomicClaim::ConditionalSofi(held)) => assert_eq!(
                (held.genesis, held.device_id, held.position, held.realize_root, held.void_root),
                (ours.genesis, ours.device_id, ours.position, ours.realize_root, ours.void_root),
                "the foreign claim does not hide this peer's own"
            ),
            other => panic!("this peer's own claim holds its cell, not {other:?}"),
        }
    }

    /// A credit's source at a conditional position is not an online transfer:
    /// `Invalid`, and nothing behind it is read.
    #[test]
    fn a_source_at_a_conditional_position_is_invalid() {
        let position = 7;
        let fetcher = CellsAt::new(vec![(
            position,
            vec![peer_c_q(conditional_claim(position))],
        )]);
        let verifier = Verifier::new(&fetcher, NETWORK, &NoneRecorded, &NoResolution)
            .expect("the network's register");
        match verifier.source_step(&PEER_G, &peer_d(), position) {
            Err(PeerLineageFailure::Invalid(why)) => {
                assert!(why.contains("not an online transfer"), "{why}")
            }
            other => panic!("a conditional source is Invalid, not {other:?}"),
        }
        assert_eq!(*fetcher.probed.borrow(), vec![position]);
        assert_eq!(verifier.cost.get().source_steps, 1);
    }

    /// A failure met below a step keeps its class: evidence that could not
    /// be established is retried, and only evidence that verified as wrong is
    /// `Invalid` (storage spec §4).
    #[test]
    fn a_step_failure_keeps_the_class_it_was_established_in() {
        use crate::economic::provenance::ProvenanceError as P;
        let unavailable = |m: &str| PeerLineageFailure::Incomplete(m.to_string());
        let provenance = |p: P| EconomicValidationError::Provenance(p);
        assert!(matches!(
            step_failure(
                3,
                provenance(P::ReleaseNotEstablished {
                    generation: 1,
                    failure: unavailable("the reserve lineage has not reached generation 1"),
                })
            ),
            PeerLineageFailure::Incomplete(_)
        ));
        assert!(matches!(
            step_failure(
                3,
                provenance(P::PeerTransitionNotValidated {
                    peer_economic_position: 2,
                    failure: PeerLineageFailure::Unresolved("mid-route".into()),
                })
            ),
            PeerLineageFailure::Unresolved(_)
        ));
        assert!(matches!(
            step_failure(
                3,
                provenance(P::OwnerLineage(unavailable("no member answered")))
            ),
            PeerLineageFailure::Incomplete(_)
        ));
        assert!(matches!(
            step_failure(
                3,
                provenance(P::RegisterNotEstablished(unavailable(
                    "the catalog could not be read"
                )))
            ),
            PeerLineageFailure::Incomplete(_)
        ));
        assert!(matches!(
            step_failure(
                3,
                provenance(P::AmountMismatch {
                    source: 1,
                    credit: 2
                })
            ),
            PeerLineageFailure::Invalid(_)
        ));
        assert!(matches!(
            step_failure(
                3,
                EconomicValidationError::RegisteredClaimNamesAnotherTrader
            ),
            PeerLineageFailure::Invalid(_)
        ));
    }

    /// NO PATH from a conditional cell to a validated root: neither branch of
    /// an unresolved `C_q` is minted, and neither appears in the refusal.
    #[test]
    fn no_validated_root_is_minted_from_either_branch_of_an_unresolved_claim() {
        let position = 2;
        let claim = conditional_claim(position);
        let fetcher = CellsAt::new(vec![(position, vec![peer_c_q(claim)])]);
        let err = validate_peer_step(
            &fetcher,
            NETWORK,
            &PEER_G,
            &peer_d(),
            position,
            &NoneRecorded,
            &NoResolution,
        )
        .map_err(NoTransition::into_failure)
        .expect_err("no validated transition");
        assert!(
            matches!(err, PeerLineageFailure::CarryRefused(_)),
            "a conditional position is accepted through no carry: {err:?}"
        );
        let rendered = err.to_string();
        for (name, root) in [
            ("realize_root", claim.realize_root),
            ("void_root", claim.void_root),
        ] {
            let b32 = crate::utils::text_id::encode_base32_crockford(&root);
            assert!(
                !rendered.contains(&b32),
                "{name} leaked into the refusal: {rendered}"
            );
        }
    }

    /// No claim is accepted at the activation root, so nothing can name it
    /// as a parent: a conditional position right after it is `Invalid`, and
    /// the resolver is never asked (SoFi S9, every leg follows a setup the
    /// trader registered).
    #[test]
    fn a_conditional_position_right_after_the_activation_root_is_invalid() {
        let fetcher = CellsAt::new(vec![(1, vec![peer_c_q(conditional_claim(1))])]);
        let outcome = peer_root_at(
            &fetcher,
            NETWORK,
            &PEER_G,
            &peer_d(),
            1,
            &NoneRecorded,
            &NoResolution,
        );
        assert!(
            matches!(outcome, Err(PeerLineageFailure::Invalid(ref m)) if m.contains("cannot follow the activation root")),
            "{outcome:?}"
        );
    }

    /// Claims of the peer at one position, each written only along the cell
    /// routed from the parent its own witness names, with the manifests and
    /// witnesses they name; every member's probe of the key returns
    /// `probed`, in that order.
    struct RoutedClaims {
        probed: Vec<(u64, Vec<u8>)>,
        routed: Vec<(u64, [u8; 32], Vec<u8>)>,
        objects: std::collections::BTreeMap<[u8; 32], Vec<u8>>,
        asked: std::cell::RefCell<Vec<u64>>,
        last: usize,
        /// The carry records published for the peer, at every position.
        carries: Vec<Vec<u8>>,
    }

    impl PeerEvidenceFetcher for RoutedClaims {
        fn register_key_values(
            &self,
            genesis: &[u8; 32],
            device_id: &[u8; 32],
            position: u64,
        ) -> Result<Vec<Vec<u8>>, PeerLineageFailure> {
            let register = Register::resolve(self, NETWORK)?;
            let cell = RootCell::new(
                genesis,
                device_id,
                position,
                &[0x5E; 32],
                &register.set,
                &register.profile.storage_set_id,
            )
            .map_err(|e| PeerLineageFailure::Incomplete(format!("{e:?}")))?;
            let routed = cell.routed();
            self.asked.borrow_mut().push(position);
            Ok(self
                .probed
                .iter()
                .filter(|(at, _)| *at == position)
                .map(|(_, value)| {
                    crate::route_chain::RouteEntry::at_leader(
                        routed.namespace().to_vec(),
                        *routed.key(),
                        value.clone(),
                        routed.route(),
                    )
                    .encode()
                })
                .collect())
        }
        fn register_cell(&self, cell: &RootCell) -> Result<CellEvidence, PeerLineageFailure> {
            let register = Register::resolve(self, NETWORK)?;
            let mut seats = crate::route_chain::fixtures::Cell::at(cell.routed());
            for (at, parent, value) in &self.routed {
                let from = RootCell::new(
                    &PEER_G,
                    &peer_d(),
                    *at,
                    parent,
                    &register.set,
                    &register.profile.storage_set_id,
                )
                .map_err(|e| PeerLineageFailure::Incomplete(format!("{e:?}")))?;
                if from.routed().seed() == cell.routed().seed() {
                    seats.write(value, self.last, &[]);
                }
            }
            Ok(seats.evidence())
        }
        /// This fixture's seats hold nothing at any origin cell.
        fn origin_cell(
            &self,
            cell: &crate::offline_origin::OriginCell,
        ) -> Result<CellEvidence, PeerLineageFailure> {
            Ok(crate::route_chain::fixtures::Cell::at(cell.routed()).evidence())
        }
        fn native_reserve_release(
            &self,
            reserve_id: &[u8; 32],
            generation: u64,
        ) -> Result<ReserveReleaseWin, PeerLineageFailure> {
            Err(PeerLineageFailure::Incomplete(format!(
                "no reserve release in this test: {} at {generation}",
                encode_base32_crockford(reserve_id)
            )))
        }
        fn root_register_candidate_set(
            &self,
            network_id: &[u8],
        ) -> Result<crate::ccb::StorageSetMembers, PeerLineageFailure> {
            let pinned = crate::economic::register::pinned_root_register_members(network_id)
                .map_err(|e| PeerLineageFailure::Incomplete(e.to_string()))?;
            crate::ccb::StorageSetMembers::new(pinned)
                .map_err(|e| PeerLineageFailure::Incomplete(format!("{e:?}")))
        }
        fn immutable(
            &self,
            _namespace: TaggedHashDomain<'static>,
            addr: &[u8; 32],
        ) -> Result<Vec<u8>, PeerLineageFailure> {
            self.objects.get(addr).cloned().ok_or_else(|| {
                PeerLineageFailure::Incomplete(format!(
                    "no object {} in this test",
                    encode_base32_crockford(addr)
                ))
            })
        }
        fn held_ek_step(
            &self,
            signer: &[u8; 32],
            addr: &[u8; 32],
        ) -> Result<Option<Vec<u8>>, PeerLineageFailure> {
            Err(PeerLineageFailure::Incomplete(format!(
                "no relationship in this test: {} step {}",
                encode_base32_crockford(signer),
                encode_base32_crockford(addr)
            )))
        }
        fn anchored_policy_bytes(
            &self,
            policy_commit: &[u8; 32],
        ) -> Result<Vec<u8>, PeerLineageFailure> {
            Err(PeerLineageFailure::Incomplete(format!(
                "no policies in this test: {}",
                encode_base32_crockford(policy_commit)
            )))
        }
        fn payer_carries(
            &self,
            _genesis: &[u8; 32],
            _device_id: &[u8; 32],
            _position: u64,
        ) -> Result<Vec<Vec<u8>>, PeerLineageFailure> {
            Ok(self.carries.clone())
        }
    }

    /// The peer's claim at `position` whose witness was built on `parent`,
    /// signed by the peer, and the manifest and witness it names, by address.
    fn claim_built_on(
        position: u64,
        parent: [u8; 32],
        post: [u8; 32],
        objects: &mut std::collections::BTreeMap<[u8; 32], Vec<u8>>,
    ) -> Vec<u8> {
        use crate::economic::state::{EconomicBalanceState, EconomicLeafState};
        // A debit: it needs no credit source.
        let mutation = crate::economic::mutation::EconomicLeafMutation::new(
            Some(EconomicLeafState::Balance(
                EconomicBalanceState::new([0x3C; 32], 10).expect("a balance"),
            )),
            Some(EconomicLeafState::Balance(
                EconomicBalanceState::new([0x3C; 32], 3).expect("a balance"),
            )),
            vec![[0x5B; 32]; crate::economic::tree::ECONOMIC_SMT_HEIGHT],
        )
        .expect("a mutation");
        let witness = crate::economic::witness::EconomicTransitionWitness::new(
            parent,
            post,
            [0x31; 32],
            [0x32; 32],
            vec![mutation],
            Vec::new(),
        )
        .expect("a witness")
        .encode()
        .expect("witness bytes");
        let witness_addr = crate::crypto::blake3::domain_hash_bytes(
            TAG_DSM_ECONOMIC_TRANSITION_WITNESS_OBJ,
            &witness,
        );
        objects.insert(witness_addr, witness);
        let manifest = EconomicAdmissionManifest::new(
            [0x21; 32],
            witness_addr,
            [0x22; 32],
            AdmissionSubstrate::DsmSuccessor {
                evidence_addr: [0x23; 32],
            },
            Vec::new(),
        )
        .expect("a manifest");
        let manifest_addr = manifest.addr().expect("its address");
        objects.insert(manifest_addr, manifest.encode().expect("manifest bytes"));
        let profile = resolve_root_register_profile(NETWORK).expect("the register profile");
        let body = crate::economic::claim::EconomicRootClaimBody::new(
            PEER_G,
            peer_d(),
            position,
            post,
            manifest_addr,
            profile.storage_set_id,
            crate::ccb::genesis::sigalg::SPHINCS_PLUS_SPX256F,
            &peer().pk,
            peer().att_a,
        )
        .expect("a claim body");
        crate::economic::claim_envelope::sign_economic_root_claim(&body, &peer().sk)
            .expect("the peer signs its claim")
    }

    fn identity_of(bytes: &[u8]) -> [u8; 32] {
        claim_identity(
            &crate::economic::claim_envelope::decode_registered_economic_claim(bytes)
                .expect("a claim"),
        )
    }

    /// DSM Amendment A14: the unrouted probe is discovery only. Two claims of
    /// the peer sit under the key, and only the one listed second is final at
    /// the cell routed from the parent its own witness names; the first is
    /// final nowhere. The located claim is the final one, never the first
    /// the probe returned.
    #[test]
    fn only_the_claim_final_at_its_own_route_is_located() {
        let position = 5;
        let mut objects = std::collections::BTreeMap::new();
        let unfinal = claim_built_on(position, [0x42; 32], [0x62; 32], &mut objects);
        let finalized = claim_built_on(position, [0x41; 32], [0x61; 32], &mut objects);
        let fetcher = RoutedClaims {
            probed: vec![(position, unfinal), (position, finalized.clone())],
            routed: vec![(position, [0x41; 32], finalized.clone())],
            objects,
            asked: std::cell::RefCell::new(Vec::new()),
            last: crate::route_chain::ROUTE_LEN - 1,
            carries: Vec::new(),
        };
        let verifier = Verifier::new(&fetcher, NETWORK, &NoneRecorded, &NoResolution)
            .expect("the network's register");
        let at = verifier
            .located(&PEER_G, &peer_d(), position, ConditionalAt::Unresolved)
            .expect("one claim is final at its own route");
        assert_eq!(claim_identity(&at.claim), identity_of(&finalized));
        assert_eq!(at.parent.root.economic_root(), [0x41; 32]);
        assert_eq!(at.parent.root.economic_position(), position - 1);
    }

    /// DSM Amendment A14: two claims of the peer at one position, each final
    /// at the cell routed from its own witness's parent, are a fork, refused
    /// with both named, never one chosen.
    #[test]
    fn two_claims_final_at_their_own_routes_are_a_fork_and_refused() {
        let position = 5;
        let mut objects = std::collections::BTreeMap::new();
        let first = claim_built_on(position, [0x41; 32], [0x61; 32], &mut objects);
        let second = claim_built_on(position, [0x42; 32], [0x62; 32], &mut objects);
        let fetcher = RoutedClaims {
            probed: vec![(position, first.clone()), (position, second.clone())],
            routed: vec![
                (position, [0x41; 32], first.clone()),
                (position, [0x42; 32], second.clone()),
            ],
            objects,
            asked: std::cell::RefCell::new(Vec::new()),
            last: crate::route_chain::ROUTE_LEN - 1,
            carries: Vec::new(),
        };
        let verifier = Verifier::new(&fetcher, NETWORK, &NoneRecorded, &NoResolution)
            .expect("the network's register");
        match verifier.located(&PEER_G, &peer_d(), position, ConditionalAt::Unresolved) {
            Err(PeerLineageFailure::Invalid(why)) => {
                assert!(why.contains("a fork is refused"), "{why}");
                for claim in [&first, &second] {
                    let named = encode_base32_crockford(&identity_of(claim));
                    assert!(why.contains(&named), "both claims are named: {why}");
                }
            }
            Err(other) => panic!("two final claims are a fork, Invalid, not {other:?}"),
            Ok(at) => panic!(
                "a fork located one claim: {}",
                encode_base32_crockford(&claim_identity(&at.claim))
            ),
        }
    }

    /// A receiver that has recorded nothing of this peer.
    struct NoneRecorded;

    impl KeptPeerStates for NoneRecorded {
        fn kept_below(
            &self,
            _genesis: &[u8; 32],
            _device_id: &[u8; 32],
            _position: u64,
        ) -> Result<Option<KeptPeerState>, PeerLineageFailure> {
            Ok(None)
        }
    }

    /// A receiver that kept the peer's state at `position`, with `root`: a
    /// check of a later step starts there, and reads only that step.
    struct KeptAt {
        position: u64,
        root: [u8; 32],
    }

    impl OfflineRecords for KeptAt {
        fn offline_account_below(
            &self,
            _genesis: &[u8; 32],
            _device_id: &[u8; 32],
            _bundle: &[u8; 32],
            _position: u64,
        ) -> Result<Option<PeerOfflineAccount>, PeerLineageFailure> {
            Ok(None)
        }
    }

    impl KeptPeerStates for KeptAt {
        fn kept_below(
            &self,
            genesis: &[u8; 32],
            device_id: &[u8; 32],
            position: u64,
        ) -> Result<Option<KeptPeerState>, PeerLineageFailure> {
            Ok(
                (position > self.position).then_some(KeptPeerState::rehydrate_kept(
                    *genesis,
                    *device_id,
                    self.position,
                    self.root,
                    ParentClaimRef::SingleRoot {
                        claim_ref: [0xC0; 32],
                    },
                )),
            )
        }
    }

    impl OfflineRecords for NoneRecorded {
        fn offline_account_below(
            &self,
            _genesis: &[u8; 32],
            _device_id: &[u8; 32],
            _bundle: &[u8; 32],
            _position: u64,
        ) -> Result<Option<PeerOfflineAccount>, PeerLineageFailure> {
            Ok(None)
        }
    }

    /// The owner's funding ancestry, as a verifier holds a peer's offline
    /// account to it: a later boundary continues exactly the account the
    /// previous one left, where this receiver recorded that one; one from
    /// another account is invalid. Where it recorded none, nothing behind the
    /// step is read to find it (DSM Amendment A14), so the boundary stands on
    /// its own step.
    /// MUTATION CONTROL: taking a boundary from an account other than the one
    /// recorded turns this red.
    #[test]
    fn an_offline_boundary_continues_the_account_its_previous_boundary_left() {
        use crate::economic::offline_boundary::BoundarySince;
        let previous = PeerOfflineAccount::rehydrate_recorded(
            [0x01; 32], [0x02; 32], 3, [0x03; 32], [0x04; 32], [0x05; 32],
        );
        continues_the_account(
            BoundarySince::Opened {
                frontier: [0x06; 32],
                counter: 0,
            },
            None,
        )
        .expect("an account's first boundary, none recorded before it");
        continues_the_account(
            BoundarySince::Previous {
                account_root: [0x04; 32],
            },
            Some(&previous),
        )
        .expect("a later boundary from the account the previous one left");
        assert!(matches!(
            continues_the_account(
                BoundarySince::Previous {
                    account_root: [0x07; 32]
                },
                Some(&previous)
            ),
            Err(PeerLineageFailure::Invalid(_))
        ));
        assert!(matches!(
            continues_the_account(
                BoundarySince::Opened {
                    frontier: [0x06; 32],
                    counter: 0
                },
                Some(&previous)
            ),
            Err(PeerLineageFailure::Invalid(_))
        ));
        continues_the_account(
            BoundarySince::Previous {
                account_root: [0x04; 32],
            },
            None,
        )
        .expect("a later boundary at first contact stands on its own step");
    }

    /// A claim that is not final decides nothing yet (storage spec §9
    /// finality 3): written with fewer than two links past the leader, the
    /// claim is `Incomplete`, never `Invalid`.
    #[test]
    fn a_claim_that_is_not_final_decides_nothing_yet() {
        let position = 5;
        for last in [0, 1] {
            let mut objects = std::collections::BTreeMap::new();
            let claim = claim_built_on(position, [0x41; 32], [0x61; 32], &mut objects);
            let fetcher = RoutedClaims {
                probed: vec![(position, claim.clone())],
                routed: vec![(position, [0x41; 32], claim)],
                objects,
                asked: std::cell::RefCell::new(Vec::new()),
                last,
                carries: Vec::new(),
            };
            // The cell a carried step is read at, routed from the root before
            // it the carry proves.
            let verifier = Verifier::new(&fetcher, NETWORK, &NoneRecorded, &NoResolution)
                .expect("the network's register");
            let outcome = verifier.final_claim(
                &PEER_G,
                &peer_d(),
                position,
                &authenticated_root(position - 1, [0x41; 32]),
            );
            assert!(
                matches!(outcome, Err(PeerLineageFailure::Incomplete(ref m)) if m.contains("not final yet")),
                "through route position {last}: {outcome:?}"
            );
        }
    }

    /// A resolver whose answer names the coordinates it holds.
    #[derive(Clone, Copy)]
    struct AnswersFor {
        root_position: u64,
        claim_position: u64,
        genesis: [u8; 32],
        device_id: [u8; 32],
    }

    impl ConditionalPositionResolver for AnswersFor {
        fn resolve(
            &self,
            _previous: &ValidatedEconomicRoot,
            _parent: &ParentClaimRef,
            held: &SofiResolutionClaim,
        ) -> Result<(ValidatedEconomicRoot, AcceptedClaim), PeerLineageFailure> {
            Ok((
                authenticated_root(self.root_position, held.realize_root),
                AcceptedClaim::at_coordinate_for_test(
                    self.genesis,
                    self.device_id,
                    self.claim_position,
                    [0xC1; 32],
                ),
            ))
        }

        fn replay(
            &self,
            _previous: &ValidatedEconomicRoot,
            _parent: &ParentClaimRef,
            held: &SofiResolutionClaim,
        ) -> Result<crate::sofi::lineage::ResolvedAdvance, PeerLineageFailure> {
            Err(PeerLineageFailure::Incomplete(format!(
                "these tests check the coordinates a resolution answers for, and replay none \
                 (position {})",
                held.position
            )))
        }
    }

    /// MR-DSM-0276: what a resolver answers for a conditional position is
    /// held to that position of that peer. The answer for the coordinate
    /// asked about is taken; one whose root stands at another position, or
    /// whose accepted claim is another position's, another genesis's or
    /// another device's, is `Invalid`, however it was derived.
    ///
    /// MUTATION CONTROL: dropping the coordinate comparison in
    /// `resolve_conditional` (`cond_coordinate`) turns this red.
    #[test]
    fn a_resolution_answered_for_another_coordinate_is_invalid() {
        let position = 4;
        let parent = SofiResolutionClaim {
            fulfillment_id: [0xF9; 32],
            realize_root: [0xA9; 32],
            void_root: [0xB9; 32],
            ..conditional_claim(position - 1)
        };
        let held = peer_c_q(SofiResolutionClaim {
            void_root: [0xA9; 32],
            ..conditional_claim(position)
        });
        let fetcher = RoutedClaims {
            probed: vec![(position, held.clone()), (position - 1, peer_c_q(parent))],
            routed: vec![(position, [0xA9; 32], held)],
            objects: std::collections::BTreeMap::new(),
            asked: std::cell::RefCell::new(Vec::new()),
            last: crate::route_chain::ROUTE_LEN - 1,
            carries: Vec::new(),
        };
        let ask = |resolver: &AnswersFor| {
            peer_claim_at(
                &fetcher,
                NETWORK,
                &PEER_G,
                &peer_d(),
                position,
                &NoneRecorded,
                resolver,
            )
        };
        let honest = AnswersFor {
            root_position: position,
            claim_position: position,
            genesis: PEER_G,
            device_id: peer_d(),
        };
        if let Err(e) = ask(&honest) {
            panic!("the answer for the coordinate asked about is taken: {e:?}");
        }
        let elsewhere = [
            AnswersFor {
                root_position: position + 1,
                ..honest
            },
            AnswersFor {
                claim_position: position - 1,
                ..honest
            },
            AnswersFor {
                genesis: [0x99; 32],
                ..honest
            },
            AnswersFor {
                device_id: [0x98; 32],
                ..honest
            },
        ];
        for shifted in &elsewhere {
            match ask(shifted) {
                Err(PeerLineageFailure::Invalid(why)) => {
                    assert!(why.contains("answered for another coordinate"), "{why}")
                }
                other => panic!("an answer for another coordinate is Invalid, not {other:?}"),
            }
        }
    }

    /// A scan stops at the first position no member holds a claim at, reads
    /// nothing past it, and validates nothing at a conditional position.
    #[test]
    fn a_scan_stops_where_the_register_holds_nothing() {
        let fetcher = CellsAt::new(vec![
            (1, vec![peer_c_q(conditional_claim(1))]),
            (2, vec![peer_c_q(conditional_claim(2))]),
        ]);
        let scan = scan_offline_boundaries(
            &fetcher,
            NETWORK,
            &PEER_G,
            &peer_d(),
            1..1 + OFFLINE_SCAN_POSITIONS,
            &NoneRecorded,
            &NoResolution,
        )
        .expect("the scan");
        assert!(matches!(scan.answer().stop(), ScanStop::Head));
        assert_eq!(scan.answer().reached(), 2);
        assert!(scan.offline_accounts().is_empty());
        assert_eq!(*fetcher.probed.borrow(), vec![1, 2, 3]);
    }

    /// A scan reads the positions it is asked to and no further.
    #[test]
    fn a_scan_stops_at_its_bound_and_reads_nothing_past_it() {
        let fetcher = CellsAt::new(vec![
            (5, vec![peer_c_q(conditional_claim(5))]),
            (6, vec![peer_c_q(conditional_claim(6))]),
            (7, vec![peer_c_q(conditional_claim(7))]),
        ]);
        let scan = scan_offline_boundaries(
            &fetcher,
            NETWORK,
            &PEER_G,
            &peer_d(),
            5..7,
            &NoneRecorded,
            &NoResolution,
        )
        .expect("the scan");
        assert!(matches!(scan.answer().stop(), ScanStop::Bound));
        assert_eq!(scan.answer().reached(), 6);
        assert_eq!(*fetcher.probed.borrow(), vec![5, 6]);
    }

    /// A position nothing decides yet ends a scan short, as a status, never as
    /// a verdict on the peer: a single-root claim whose step cannot be read
    /// stops there, and the position before it is the last it read past.
    #[test]
    fn a_scan_stops_short_on_a_position_not_decided_yet() {
        let position = 3;
        let mut objects = std::collections::BTreeMap::new();
        let claim = claim_built_on(position, [0x41; 32], [0x61; 32], &mut objects);
        let fetcher = RoutedClaims {
            probed: vec![(position, claim.clone())],
            routed: vec![(position, [0x41; 32], claim)],
            objects,
            asked: std::cell::RefCell::new(Vec::new()),
            last: 0,
            carries: Vec::new(),
        };
        let scan = scan_offline_boundaries(
            &fetcher,
            NETWORK,
            &PEER_G,
            &peer_d(),
            position..position + 2,
            &NoneRecorded,
            &NoResolution,
        )
        .expect("the scan");
        assert!(matches!(scan.answer().stop(), ScanStop::Short(_)));
        assert_eq!(scan.answer().reached(), position - 1);
    }

    /// Position 0 is the activation root: nothing there to scan.
    #[test]
    fn a_scan_from_the_activation_root_is_invalid() {
        let fetcher = CellsAt::new(Vec::new());
        let outcome = scan_offline_boundaries(
            &fetcher,
            NETWORK,
            &PEER_G,
            &peer_d(),
            0..1,
            &NoneRecorded,
            &NoResolution,
        );
        assert!(matches!(outcome, Err(PeerLineageFailure::Invalid(_))));
        assert!(fetcher.probed.borrow().is_empty());
    }

    // ── DSM Amendment A47: a peer's step only through its carry ─────────────

    /// A carry record of `claims` and `proof`, as a payer publishes one.
    fn carry_record(claims: &[u8], proof: &[u8]) -> Vec<u8> {
        let put = |out: &mut Vec<u8>, field: &[u8]| {
            let len = u32::try_from(field.len()).expect("a field under 4 GiB");
            out.extend_from_slice(&len.to_be_bytes());
            out.extend_from_slice(field);
        };
        let mut node = Vec::new();
        put(&mut node, claims);
        put(&mut node, proof);
        let mut record = crate::economic::payer_carry::CARRY_RECORD_MAGIC.to_vec();
        put(&mut record, &node);
        record
    }

    /// The peer's single-root claim at `position`, final at the cell routed
    /// from `parent`, with its objects: a step the walk would have read.
    fn routed_claim(position: u64, parent: [u8; 32]) -> CellsAt {
        let mut objects = std::collections::BTreeMap::new();
        let claim = claim_built_on(position, parent, [0x62; 32], &mut objects);
        CellsAt::new(vec![(position, vec![claim])])
    }

    /// NO CARRY, NO STEP: a payer's step with nothing published under its
    /// locator is refused, typed, and nothing of the payer's register is read,
    /// neither its key nor any root cell, whatever this receiver kept of it.
    /// MUTATION CONTROL: accepting the step on its own validation, or reading
    /// back toward the kept head, turns this red.
    #[test]
    fn a_peer_step_without_a_carry_is_refused_and_nothing_of_its_register_is_read() {
        use crate::economic::payer_carry::CarryRefusal;
        let position = 6;
        for kept in [None, Some(position - 1), Some(1)] {
            let fetcher = routed_claim(position, [0x41; 32]);
            let outcome = match kept {
                None => validate_peer_step(
                    &fetcher,
                    NETWORK,
                    &PEER_G,
                    &peer_d(),
                    position,
                    &NoneRecorded,
                    &NoResolution,
                )
        .map_err(NoTransition::into_failure),
                Some(at) => validate_peer_step(
                    &fetcher,
                    NETWORK,
                    &PEER_G,
                    &peer_d(),
                    position,
                    &KeptAt {
                        position: at,
                        root: [0x41; 32],
                    },
                    &NoResolution,
                )
        .map_err(NoTransition::into_failure),
            };
            assert_eq!(
                outcome.expect_err("no carry is published"),
                PeerLineageFailure::CarryRefused(CarryRefusal::Missing),
                "kept {kept:?}"
            );
            assert_eq!(*fetcher.carry_asks.borrow(), vec![position]);
            assert!(fetcher.probed.borrow().is_empty(), "kept {kept:?}: a key was probed");
            assert!(
                fetcher.cells_read.borrow().is_empty(),
                "kept {kept:?}: a root cell was read"
            );
        }
    }

    /// Bytes that are no carry record are refused, each candidate for its own
    /// reason, and the step is not accepted; nothing of the register is read.
    #[test]
    fn bytes_that_are_no_carry_record_are_refused() {
        use crate::economic::payer_carry::{CarryRefusal, CARRY_RECORD_MAGIC};
        let position = 6;
        let mut cut_short = CARRY_RECORD_MAGIC.to_vec();
        cut_short.extend_from_slice(&[0, 0, 1, 0, 7]);
        let fetcher = routed_claim(position, [0x41; 32])
            .publishing(vec![b"not a carry".to_vec(), cut_short]);
        let outcome = validate_peer_step(
            &fetcher,
            NETWORK,
            &PEER_G,
            &peer_d(),
            position,
            &NoneRecorded,
            &NoResolution,
        )
        .map_err(NoTransition::into_failure);
        match outcome {
            Err(PeerLineageFailure::CarryRefused(CarryRefusal::NoneBinds(each))) => {
                assert_eq!(each.len(), 2, "{each:?}");
                for refusal in each {
                    assert!(
                        matches!(refusal, CarryRefusal::NotACarryRecord(_)),
                        "{refusal:?}"
                    );
                }
            }
            other => panic!("no carry record binds, not {other:?}"),
        }
        assert!(fetcher.cells_read.borrow().is_empty(), "a root cell was read");
    }

    /// A CARRY FROM THE VAULT ENGINE IS REFUSED: a proof beta's vault engine
    /// (leanvm-b3) made, published as the payer's carry, is no carry of the
    /// economic engine, whichever way it is presented: with the vault claims
    /// it proves, and with economic claims forged to name the payer at the
    /// position as a carry owing nothing, which the proof does not verify.
    /// MUTATION CONTROL: verifying a carry with the vault engine, or taking a
    /// carry's statement without verifying it, turns this red.
    #[test]
    fn a_carry_from_the_vault_engine_is_refused() {
        use crate::economic::payer_carry::CarryRefusal;
        use leanvm_isa::Prover as _;
        static INIT: std::sync::Once = std::sync::Once::new();
        INIT.call_once(leanvm_prover::StableProver::init);
        let position = 6;
        let f = &vault_step::fixture::chain(11, 1)[0];
        let (vault_claims, vault_proof, _) =
            aggregation::aggregate_with_vault::<leanvm_prover::StableProver>(
                &[],
                Vec::new(),
                Vec::new(),
                None,
                aggregation::OutputClaims::All,
                1,
                &[aggregation::VaultStep {
                    witness: f.witness.clone(),
                    r_prev: f.r_prev,
                }],
            )
            .expect("the vault engine proves a vault step");
        assert!(vault_proof.verify(&vault_claims), "the vault engine accepts its own proof");
        let proof = vault_proof.to_bytes();

        // As it is: the vault claims it proves.
        let as_is = carry_record(&vault_claims.to_bytes(), &proof);
        let fetcher = routed_claim(position, [0x41; 32]).publishing(vec![as_is]);
        match validate_peer_step(
            &fetcher,
            NETWORK,
            &PEER_G,
            &peer_d(),
            position,
            &NoneRecorded,
            &NoResolution,
        )
        .map_err(NoTransition::into_failure) {
            Err(PeerLineageFailure::CarryRefused(
                CarryRefusal::NotACarryRecord(_) | CarryRefusal::NotACarry(_),
            )) => {}
            other => panic!("a vault proof is no carry, not {other:?}"),
        }
        assert!(fetcher.cells_read.borrow().is_empty(), "a root cell was read");

        // Forged: economic claims naming the payer at the position, as a carry
        // owing nothing, over the vault proof.
        let claims = econ_aggregation::AggregateClaims::from_bytes(&vault_claims.to_bytes())
            .expect("the vault claims decode for the economic engine");
        let forged = econ_aggregation::EconomicClaims {
            claims,
            economic: Some(econ_aggregation::EconomicStatement {
                kind: econ_aggregation::EconomicKind::Carry,
                genesis: PEER_G,
                device: peer_d(),
                position,
                ..Default::default()
            }),
        };
        let forged = carry_record(&forged.to_bytes(), &proof);
        // The economic program's proofs (feat/sofi-proofs 31bdcd276) carry
        // the point of their cross claim on the third program's bytecode, so
        // the vault engine's proof does not even decode as one.
        let no_carry_proof = CarryRefusal::NotACarryRecord("the carry's proof does not decode".into());
        assert_eq!(
            crate::economic::payer_carry::verified_carry(&forged, &PEER_G, &peer_d(), position)
                .expect_err("the vault proof is taken as no carry"),
            no_carry_proof
        );
        let fetcher = routed_claim(position, [0x41; 32]).publishing(vec![forged]);
        assert_eq!(
            validate_peer_step(
                &fetcher,
                NETWORK,
                &PEER_G,
                &peer_d(),
                position,
                &NoneRecorded,
                &NoResolution,
            )
        .map_err(NoTransition::into_failure)
            .expect_err("the vault proof does not verify as a carry"),
            PeerLineageFailure::CarryRefused(no_carry_proof)
        );
        assert!(fetcher.cells_read.borrow().is_empty(), "a root cell was read");
    }

    /// The economic engine Core verifies with is the pinned one, and beta's
    /// vault engine is pinned apart from it.
    #[test]
    fn the_economic_engine_is_pinned_apart_from_the_vault_engine() {
        crate::economic::payer_carry::engine_pinned().expect("the pinned economic engine");
        assert_eq!(econ_verifier::TAG, crate::economic::payer_carry::ECON_ENGINE_TAG);
        assert_eq!(econ_verifier::TAG, b"leanvm-e1");
        assert_ne!(econ_verifier::TAG, b"leanvm-b3");
        assert_eq!(
            crate::economic::payer_carry::econ_program_iv(),
            crate::economic::payer_carry::ECON_PROGRAM_IV
        );
    }

    /// The third program (SoFi conditional carries) is pinned beside the
    /// second, and apart from it and from the economic engine's first.
    #[test]
    fn the_third_program_is_pinned_beside_the_second() {
        use crate::economic::payer_carry::{
            econ_program_iv, sofi_engine_pinned, sofi_program_iv, ECON_PROGRAM_IV, SOFI_PROGRAM_IV,
        };
        sofi_engine_pinned().expect("the pinned third program");
        assert_eq!(sofi_program_iv(), SOFI_PROGRAM_IV);
        assert_eq!(
            SOFI_PROGRAM_IV,
            "ca4b912961f29b070bba9e2bcce3761d2eacc3b4bf76f4d46d7d4cbda9c7e09c"
        );
        assert_eq!(econ_program_iv(), ECON_PROGRAM_IV);
        assert_ne!(SOFI_PROGRAM_IV, ECON_PROGRAM_IV);
        let first: String = econ_aggregation::guest_of(econ_aggregation::GuestVersion::V1)
            .bytecode()
            .fiat_shamir_iv()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(first, "7f489e0e997e500b879cb88c0ceebf2ca13c7951c1f3a2aa1ac798b4f21b38d6");
    }

    /// What a carry states, for the kept-head checks.
    fn carried(position: u64, root_prev: [u8; 32], root: [u8; 32]) -> crate::economic::payer_carry::CarriedState {
        crate::economic::payer_carry::CarriedState {
            register_set: [0x5E; 32],
            genesis: PEER_G,
            device: peer_d(),
            position,
            root_prev,
            root,
            claim_prev: [0x0C; 32],
            claim: [0x0D; 32],
            terms: [0x0E; 32],
            history: [0x0F; 32],
            authority: [0x10; 32],
        }
    }

    /// Source correspondence for `research/leanvm/formal/core_acceptance`
    /// (`NativeChecks`, `rootPrev`): a receiver that kept nothing of the
    /// payer takes the predecessor root a verified carry states. Past
    /// position 1, `carried_parent` checks nothing of it natively and
    /// `continues_kept` holds; at position 1 it must be the activation root.
    /// Its validity is what the carry's recursion supplies, and only that.
    #[test]
    fn with_nothing_kept_the_predecessor_root_is_the_carrys() {
        let stated = [0xEE; 32];
        let past_one = carried(5, stated, [0xAB; 32]);
        assert_eq!(continues_kept(&past_one, None), Ok(()));
        let parent = carried_parent(&past_one).expect("a parent point");
        assert_eq!(parent.root.economic_position(), 4);
        assert_eq!(parent.root.economic_root(), stated);
        let at_one = carried(1, stated, [0xAB; 32]);
        assert_eq!(
            carried_parent(&at_one).map(|_| ()),
            Err(crate::economic::payer_carry::CarryRefusal::OtherRootBefore)
        );
    }

    fn kept_head(position: u64, root: [u8; 32]) -> KeptPeerState {
        KeptPeerState::rehydrate_kept(
            PEER_G,
            peer_d(),
            position,
            root,
            ParentClaimRef::SingleRoot {
                claim_ref: [0xC0; 32],
            },
        )
    }

    /// A payment after a resolved SoFi position continues the conditional
    /// head kept at q as a payment continues a single-root head: its root
    /// before is the root q selected; another root, a head kept past it, or
    /// another register's head is refused (`sofi_after_resolved.bin`: T's
    /// payments, from the state Core kept at q and at P).
    #[test]
    fn a_payment_after_a_resolved_position_continues_the_conditional_head_kept() {
        use crate::economic::payer_carry::CarryRefusal;
        let f = econ_vault_step::econ::vector_fields(include_bytes!(
            "../../../../../research/leanvm_econ/vectors/sofi_after_resolved.bin"
        ))
        .expect("Core's vector");
        let d32 = |b: &[u8]| -> [u8; 32] { b.try_into().expect("32 bytes") };
        let at = |b: &[u8]| u64::from_be_bytes(b.try_into().expect("a position"));
        for row in ["k_route_pay", "r_a_wins_pay", "s_a_win_pay"] {
            let get = |k: &str| f[format!("{row}_{k}").as_str()];
            let (g, d) = (d32(get("genesis")), d32(get("device")));
            let q = at(get("position_prev"));
            let root_q = d32(get("root_prev"));
            let mut carried = carried(q + 1, root_q, d32(get("root")));
            carried.genesis = g;
            carried.device = d;
            let head = |position, root| {
                KeptPeerState::rehydrate_kept(
                    g,
                    d,
                    position,
                    root,
                    ParentClaimRef::Conditional {
                        fulfillment_id: [0xF0; 32],
                    },
                )
            };
            let at_p = KeptPeerState::rehydrate_kept(
                g,
                d,
                at(get("kept_position")),
                d32(get("kept_root")),
                ParentClaimRef::SingleRoot {
                    claim_ref: [0xC0; 32],
                },
            );
            assert_eq!(at(get("kept_position")) + 1, q, "{row}: P is one before q");
            let got = [
                continues_kept(&carried, Some(&head(q, root_q))),
                continues_kept(&carried, Some(&at_p)),
                continues_kept(&carried, None),
            ];
            assert_eq!(got, [Ok(()), Ok(()), Ok(())], "{row}");
            assert_eq!(
                continues_kept(&carried, Some(&head(q, [0xEE; 32]))),
                Err(CarryRefusal::NotTheKeptHead(format!(
                    "the root before position {} is not the one kept at {q}",
                    q + 1
                ))),
                "{row}"
            );
            assert_eq!(
                continues_kept(&carried, Some(&head(q + 2, root_q))),
                Err(CarryRefusal::NotTheKeptHead(format!(
                    "the head kept at {} is past the carry's position {}",
                    q + 2,
                    q + 1
                ))),
                "{row}"
            );
            let other = KeptPeerState::rehydrate_kept(
                [0x77; 32],
                d,
                q,
                root_q,
                ParentClaimRef::Conditional {
                    fulfillment_id: [0xF0; 32],
                },
            );
            assert_eq!(
                continues_kept(&carried, Some(&other)),
                Err(CarryRefusal::NotTheKeptHead(
                    "the kept head is of another register".into()
                )),
                "{row}"
            );
        }
    }

    /// A CONDITIONAL HEAD BOUND THROUGH ITS CARRY IS HANDED BACK TO KEEP: at
    /// an offered conditional position whose conditional carry bound, the
    /// verdict stays `Unresolved` (a conditional position has no transition)
    /// and the head the binding kept, with its carry, is handed back, and
    /// nothing else of the check. Any other verdict, or a head that is not
    /// that conditional head at that position, hands back nothing.
    ///
    /// `verified_conditional_carry` verifies a V3 proof, which Core cannot
    /// make, so this starts from the binding's own keep
    /// (`keep_bound_conditional`, what `carried_conditional` calls once
    /// `bind_to_conditional` passes) and runs `validate_peer_step`'s answer
    /// from there. The head is the ladder's s_a_win at q 6 as Core resolved
    /// it (payer_carry `conditional_tests`: trader, fulfillment, selected
    /// root); the carry's history and authority are the test's own.
    /// MUTATION CONTROL: the answer dropping the bound head on `Unresolved`,
    /// changing the verdict, or handing back a head for another verdict or
    /// position, turns this red.
    #[test]
    fn a_conditional_head_bound_through_its_carry_is_handed_back_to_keep() {
        let h = |hex: &str| -> [u8; 32] {
            let v: Vec<u8> = (0..32)
                .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).expect("hex"))
                .collect();
            v.try_into().expect("32 bytes")
        };
        let g = h("1111111111111111111111111111111111111111111111111111111111111111");
        let d = h("96e4fcf3a93cf1b147a31212819465e48ea48b937cad4768e1377a7109d21780");
        let q = 6;
        let fulfillment_id = h("f858da692a3534ccff61606eca200400370b2bddb59896bb1f963b6fbdc98f2b");
        let selected = h("556f3e3b1313af79a304f0c822fe095aaea192686ac1c15341559582d8b8103d");
        let carry = KeptCarry {
            history: [0x20; 32],
            authority: [0x24; 32],
        };
        let accepted = ParentClaimRef::Conditional { fulfillment_id };
        let records = KeptAt {
            position: q - 1,
            root: [0x05; 32],
        };
        let fetcher = CellsAt::new(Vec::new());
        let unresolved = || {
            PeerLineageFailure::Unresolved(format!(
                "peer at position {q}: a conditional SoFi position has no transition"
            ))
        };
        let bound = || {
            let verifier = Verifier::new(&fetcher, NETWORK, &records, &NoResolution)
                .expect("the register")
                .keeping(&records);
            verifier.keep_bound_conditional(
                &g,
                &d,
                q,
                ValidatedEconomicRoot::from_resolved_sofi_position(q, selected),
                accepted,
                carry,
            );
            verifier
        };

        let none = bound()
            .offered_answer(&g, &d, q, Err(unresolved()))
            .expect_err("a conditional position has no transition");
        assert_eq!(none.failure(), &unresolved(), "the verdict is unchanged");
        let kept = none.kept().expect("the bound head is handed back");
        assert_eq!(
            kept.kept_states(),
            &[KeptPeerState::rehydrate_kept(g, d, q, selected, accepted).with_kept_carry(carry)]
        );
        assert!(kept.accepted_carries().is_empty());
        assert!(kept.ek_steps().is_empty());
        assert!(kept.offline_accounts().is_empty());
        let (failure, kept) = none.into_parts();
        assert_eq!(failure, unresolved());
        assert_eq!(kept.map(|k| k.kept_states().len()), Some(1));

        // Every other verdict, with the same head kept in the check, keeps
        // nothing.
        for failure in [
            PeerLineageFailure::CarryRefused(crate::economic::payer_carry::CarryRefusal::Missing),
            PeerLineageFailure::Incomplete("a read".into()),
            PeerLineageFailure::Invalid("a forgery".into()),
            PeerLineageFailure::Quarantined("quarantined".into()),
        ] {
            let none = bound()
                .offered_answer(&g, &d, q, Err(failure.clone()))
                .expect_err("no transition");
            assert_eq!(none.failure(), &failure);
            assert!(none.kept().is_none(), "{failure:?} keeps nothing");
        }
        // Unresolved at another position, or of another peer, keeps nothing.
        for (g2, d2, at) in [(g, d, q + 1), (g, d, q - 1), ([0x77; 32], d, q), (g, [0x78; 32], q)] {
            let none = bound()
                .offered_answer(&g2, &d2, at, Err(unresolved()))
                .expect_err("no transition");
            assert!(none.kept().is_none(), "{at}");
        }
        // Unresolved with no conditional head bound in the check, with a
        // single-root head at q, or with the conditional head kept without
        // its carry, keeps nothing.
        let plain = || {
            Verifier::new(&fetcher, NETWORK, &records, &NoResolution)
                .expect("the register")
                .keeping(&records)
        };
        let unbound = plain();
        assert!(unbound
            .offered_answer(&g, &d, q, Err(unresolved()))
            .expect_err("no transition")
            .kept()
            .is_none());
        let single = plain();
        single.keep_bound_conditional(
            &g,
            &d,
            q,
            ValidatedEconomicRoot::from_resolved_sofi_position(q, selected),
            ParentClaimRef::SingleRoot {
                claim_ref: [0xC6; 32],
            },
            carry,
        );
        assert!(single
            .offered_answer(&g, &d, q, Err(unresolved()))
            .expect_err("no transition")
            .kept()
            .is_none());
        let carryless = plain();
        carryless.prove(
            &g,
            &d,
            q,
            &ChainPoint {
                root: ValidatedEconomicRoot::from_resolved_sofi_position(q, selected),
                accepted: Some(accepted),
            },
        );
        assert!(carryless
            .offered_answer(&g, &d, q, Err(unresolved()))
            .expect_err("no transition")
            .kept()
            .is_none());
    }

    /// A REFUSED CONDITIONAL CARRY KEEPS NOTHING: an offered conditional
    /// position whose conditional carry records are each refused is refused
    /// by name, end to end through `validate_peer_step`, and the check hands
    /// back no head; nothing of the register is read.
    #[test]
    fn a_refused_conditional_carry_keeps_nothing() {
        use crate::economic::payer_carry::{CarryRefusal, CONDITIONAL_CARRY_RECORD_MAGIC};
        let q = 6;
        let field = |b: &[u8]| {
            let mut out = (b.len() as u32).to_be_bytes().to_vec();
            out.extend_from_slice(b);
            out
        };
        let mut node = field(b"claims");
        node.extend(field(b"proof"));
        let mut undecodable = CONDITIONAL_CARRY_RECORD_MAGIC.to_vec();
        undecodable.extend(field(&node));
        undecodable.extend(field(&[0; 96]));
        let cut_short = CONDITIONAL_CARRY_RECORD_MAGIC.to_vec();
        let fetcher = CellsAt::new(vec![(q, vec![peer_c_q(conditional_claim(q))])])
            .publishing(vec![cut_short, undecodable]);
        let none = validate_peer_step(
            &fetcher,
            NETWORK,
            &PEER_G,
            &peer_d(),
            q,
            &KeptAt {
                position: q - 1,
                root: [0x05; 32],
            },
            &NoResolution,
        )
        .expect_err("no conditional carry binds");
        assert_eq!(
            none.failure(),
            &PeerLineageFailure::CarryRefused(CarryRefusal::NoneBinds(vec![
                CarryRefusal::NotACarryRecord("the record is cut short".into()),
                CarryRefusal::NotACarryRecord("the carry's claims do not decode".into()),
            ]))
        );
        assert!(none.kept().is_none(), "a refused binding keeps nothing");
        assert!(fetcher.cells_read.borrow().is_empty(), "a root cell was read");
    }

    /// A resolver that hands back no readings of a position (the trait's
    /// default) answers none, so no conditional carry binds through it.
    #[test]
    fn a_resolver_without_readings_hands_back_none() {
        struct Plain;
        impl ConditionalPositionResolver for Plain {
            fn resolve(
                &self,
                _previous: &ValidatedEconomicRoot,
                _parent: &ParentClaimRef,
                _held: &SofiResolutionClaim,
            ) -> Result<(ValidatedEconomicRoot, AcceptedClaim), PeerLineageFailure> {
                Ok((
                    ValidatedEconomicRoot::from_resolved_sofi_position(5, [0x05; 32]),
                    AcceptedClaim::from_resolved_sofi_position(PEER_G, peer_d(), 5, [0xC5; 32]),
                ))
            }
            fn replay(
                &self,
                _previous: &ValidatedEconomicRoot,
                _parent: &ParentClaimRef,
                _held: &SofiResolutionClaim,
            ) -> Result<crate::sofi::lineage::ResolvedAdvance, PeerLineageFailure> {
                Err(PeerLineageFailure::Unresolved("not decided".into()))
            }
        }
        let previous = authenticated_root(4, [0x04; 32]);
        let parent = ParentClaimRef::SingleRoot {
            claim_ref: [0xC0; 32],
        };
        let (root, claim, reading) = Plain
            .resolve_read(&previous, &parent, &conditional_claim(5))
            .expect("the resolver's own answer");
        assert_eq!((root.economic_position(), root.economic_root()), (5, [0x05; 32]));
        assert_eq!(claim.economic_position(), 5);
        assert_eq!(reading, None);
    }

    /// A carry is held to the head this receiver kept of the payer: at the
    /// kept position its root, one position on the kept root as its root
    /// before; across a gap, the carry's recursion stands for the steps
    /// between and nothing more is asked (owner, 2026-12-14); a head kept past
    /// the carry, or of another register, is refused.
    /// MUTATION CONTROL: dropping either comparison turns this red.
    #[test]
    fn a_carry_is_held_to_the_head_kept_of_the_payer() {
        use crate::economic::payer_carry::CarryRefusal;
        let refused = |r: Result<(), CarryRefusal>| {
            matches!(r, Err(CarryRefusal::NotTheKeptHead(_)))
        };
        continues_kept(&carried(9, [0x08; 32], [0x09; 32]), None).expect("nothing kept");
        continues_kept(
            &carried(9, [0x08; 32], [0x09; 32]),
            Some(&kept_head(9, [0x09; 32])),
        )
        .expect("the kept head itself");
        assert!(refused(continues_kept(
            &carried(9, [0x08; 32], [0x09; 32]),
            Some(&kept_head(9, [0x99; 32])),
        )));
        continues_kept(
            &carried(9, [0x08; 32], [0x09; 32]),
            Some(&kept_head(8, [0x08; 32])),
        )
        .expect("one position past the kept head, from it");
        assert!(refused(continues_kept(
            &carried(9, [0x08; 32], [0x09; 32]),
            Some(&kept_head(8, [0x88; 32])),
        )));
        continues_kept(
            &carried(9, [0x08; 32], [0x09; 32]),
            Some(&kept_head(3, [0x33; 32])),
        )
        .expect("across a gap, through the recursion");
        assert!(refused(continues_kept(
            &carried(9, [0x08; 32], [0x09; 32]),
            Some(&kept_head(10, [0x10; 32])),
        )));
        let other = KeptPeerState::rehydrate_kept(
            [0x77; 32],
            peer_d(),
            8,
            [0x08; 32],
            ParentClaimRef::SingleRoot {
                claim_ref: [0xC0; 32],
            },
        );
        assert!(refused(continues_kept(&carried(9, [0x08; 32], [0x09; 32]), Some(&other))));
    }

    /// A kept head is a conditional carry's parent carry only with the carry
    /// it was accepted through, and only of a single-root claim: its
    /// position, root, the carry's history and authority, and the claim it
    /// accepted, as kept.
    #[test]
    fn a_kept_head_is_a_parent_carry_only_with_its_carry() {
        use crate::economic::payer_carry::{ParentCarriedClaim, ParentCarry};
        let carry = KeptCarry {
            history: [0x20; 32],
            authority: [0x24; 32],
        };
        assert_eq!(kept_head(8, [0x08; 32]).parent_carry(), None);
        let kept = kept_head(8, [0x08; 32]).with_kept_carry(carry);
        assert_eq!(kept.kept_carry(), Some(&carry));
        assert_eq!(
            kept.parent_carry(),
            Some(ParentCarry {
                position: 8,
                root: [0x08; 32],
                history: [0x20; 32],
                authority: [0x24; 32],
                claim: ParentCarriedClaim::SingleRoot {
                    claim_ref: [0xC0; 32]
                },
            })
        );
        let conditional = KeptPeerState::rehydrate_kept(
            PEER_G,
            peer_d(),
            8,
            [0x08; 32],
            ParentClaimRef::Conditional {
                fulfillment_id: [0xF0; 32],
            },
        )
        .with_kept_carry(carry);
        assert_eq!(conditional.parent_carry(), None);
        // The carry decides nothing of the kept-head checks.
        continues_kept(&carried(9, [0x08; 32], [0x09; 32]), Some(&kept))
            .expect("one position past the kept head, from it");
    }

    /// A carry at the register's first position must name the activation
    /// root as its root before.
    #[test]
    fn a_first_position_carry_starts_at_the_activation_root() {
        use crate::economic::payer_carry::CarryRefusal;
        let activation = activate(EconomicActivationSnapshot::fresh())
            .expect("the activation root")
            .economic_root();
        let point = carried_parent(&carried(1, activation, [0x09; 32]))
            .expect("the activation root");
        assert_eq!(point.root.economic_root(), activation);
        assert_eq!(point.root.economic_position(), 0);
        assert_eq!(
            carried_parent(&carried(1, [0x08; 32], [0x09; 32])).map(|p| p.root.economic_root()),
            Err(CarryRefusal::OtherRootBefore)
        );
        let point = carried_parent(&carried(5, [0x08; 32], [0x09; 32])).expect("a later root");
        assert_eq!((point.root.economic_position(), point.root.economic_root()), (4, [0x08; 32]));
    }
}
