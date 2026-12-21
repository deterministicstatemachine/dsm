// SPDX-License-Identifier: Apache-2.0

//! The two step refusals the SDK node tests
//! `a_claim_whose_witness_names_another_parent_is_never_accepted` and
//! `a_claim_repeating_the_paying_step_at_the_next_position_is_never_accepted`
//! asserted before 5e9f4486e. On the node path a payer's step is now refused
//! for want of its carry before the step itself is validated (DSM Amendment
//! A47), so these restore that coverage where the step is validated: the
//! economic validator `advance_validated` (DSM Amendment A14), called with
//! objects Core's own producers build and Core's own verifiers accept. Only
//! the coverage that existed before; no further case.

use crate::economic::claim::{AdmissionSubstrate, EconomicAdmissionManifest};
use crate::economic::claim_envelope::device_fixture::{device, Device};
use crate::economic::lineage::{
    activate, advance_validated, AcceptedSubstrate, AdmittedEconomicPosition,
    EconomicActivationSnapshot, EconomicValidationError, ValidatedEconomicRoot,
};
use crate::economic::provenance::{PeerLineageFailure, ProvenanceResolver};
use crate::economic::register::RegisteredEconomicRoot;
use crate::economic::witness::EconomicTransitionWitness;

const NETWORK: &[u8] = b"dsm-testnet";
const GENESIS: [u8; 32] = [0x11; 32];

/// The paying device: its id is derived from its key and AttA (DSM Amendment
/// A10), so the claims and evidence it signs are its own.
fn payer() -> &'static Device {
    static PAYER: std::sync::OnceLock<Device> = std::sync::OnceLock::new();
    PAYER.get_or_init(|| device([0xA9; 32]).expect("the paying device"))
}

/// The validator's provenance resolver. The refusals here come before any
/// provenance is asked for, so every question answers `Incomplete`.
struct NothingAsked;

fn not_asked(what: &str) -> PeerLineageFailure {
    PeerLineageFailure::Incomplete(format!("{what} is not asked before the predecessor check"))
}

impl ProvenanceResolver for NothingAsked {
    fn validated_peer_transition(
        &self,
        _peer_genesis: &[u8; 32],
        _peer_devid: &[u8; 32],
        _peer_economic_position: u64,
    ) -> Result<crate::economic::provenance::ValidatedPeerTransition, PeerLineageFailure> {
        Err(not_asked("a peer transition"))
    }

    fn native_reserve_release(
        &self,
        _reserve_id: &[u8; 32],
        _generation: u64,
    ) -> Result<crate::economic::provenance::ReserveReleaseWin, PeerLineageFailure> {
        Err(not_asked("a reserve release"))
    }

    fn root_register_candidate_set(
        &self,
        _network_id: &[u8],
    ) -> Result<crate::ccb::StorageSetMembers, PeerLineageFailure> {
        Err(not_asked("the register set"))
    }

    fn immutable_evidence(
        &self,
        _namespace: crate::crypto::domain::TaggedHashDomain<'static>,
        _addr: &[u8; 32],
    ) -> Result<Vec<u8>, PeerLineageFailure> {
        Err(not_asked("immutable evidence"))
    }

    fn held_ek_step(
        &self,
        _signer: &[u8; 32],
        _addr: &[u8; 32],
    ) -> Result<Option<Vec<u8>>, PeerLineageFailure> {
        Err(not_asked("an EK step"))
    }

    fn anchored_policy_bytes(
        &self,
        _policy_commit: &[u8; 32],
    ) -> Result<Vec<u8>, PeerLineageFailure> {
        Err(not_asked("a policy"))
    }
}

/// One step of the payer at `position`: its witness from `pre` to `post`, the
/// manifest naming it and the successor evidence the payer signed, and the
/// payer's signed claim, each verified by Core's own verifier.
struct Step {
    registered: RegisteredEconomicRoot,
    manifest: EconomicAdmissionManifest,
    witness: EconomicTransitionWitness,
    accepted: AcceptedSubstrate,
}

fn step(position: u64, pre: [u8; 32], post: [u8; 32]) -> Step {
    use crate::economic::state::{EconomicBalanceState, EconomicLeafState};
    let d = payer();
    let operation = crate::types::operations::Operation::Noop.to_bytes();
    let evidence = crate::economic::successor_evidence::sign_dsm_successor_evidence(
        &[0x51; 32],
        &[0x52; 32],
        &[0x53; 32],
        &operation,
        &[0x54; 32],
        None,
        &GENESIS,
        &d.devid,
        &d.sk,
    )
    .expect("the payer signs its successor evidence");
    let verified = crate::economic::successor_evidence::verify_dsm_successor_evidence(
        &evidence, &GENESIS, &d.devid, &d.pk,
    )
    .expect("the successor evidence verifies under the payer's key");
    let operation_digest = verified.operation_digest();
    let evidence_addr = verified.evidence_addr();
    let accepted = AcceptedSubstrate::from_verified_dsm_successor(verified);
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
    let witness = EconomicTransitionWitness::new(
        pre,
        post,
        [0x31; 32],
        operation_digest,
        vec![mutation],
        Vec::new(),
    )
    .expect("a witness");
    let witness_addr = crate::crypto::blake3::domain_hash_bytes(
        crate::common::domain_tags::TAG_DSM_ECONOMIC_TRANSITION_WITNESS_OBJ,
        &witness.encode().expect("witness bytes"),
    );
    let manifest = EconomicAdmissionManifest::new(
        [0x21; 32],
        witness_addr,
        [0x22; 32],
        AdmissionSubstrate::DsmSuccessor { evidence_addr },
        Vec::new(),
    )
    .expect("a manifest");
    let profile = crate::economic::register::resolve_root_register_profile(NETWORK)
        .expect("the register profile");
    let body = crate::economic::claim::EconomicRootClaimBody::new(
        GENESIS,
        d.devid,
        position,
        post,
        manifest.addr().expect("the manifest's address"),
        profile.storage_set_id,
        crate::ccb::genesis::sigalg::SPHINCS_PLUS_SPX256F,
        &d.pk,
        d.att_a,
        crate::economic::lineage::activation_parent(),
    )
    .expect("a claim body");
    let claim = crate::economic::claim_envelope::sign_economic_root_claim(&body, &d.sk)
        .expect("the payer signs its claim");
    let verified_claim =
        crate::economic::claim_envelope::decode_and_verify_economic_root_claim(&claim)
            .expect("the claim verifies");
    Step {
        registered: RegisteredEconomicRoot::from_verified_single_root(&verified_claim),
        manifest,
        witness,
        accepted,
    }
}

/// `step` validated from `previous`, as any device validates a step.
fn validated(
    previous: &ValidatedEconomicRoot,
    s: &Step,
) -> Result<crate::economic::lineage::ValidatedAdvance, EconomicValidationError> {
    advance_validated(
        previous,
        &s.registered,
        &s.manifest,
        &s.witness,
        &s.accepted,
        &NothingAsked,
        &GENESIS,
        &payer().devid,
        NETWORK,
        &payer().pk,
    )
}

/// Replaces the SDK node test
/// `a_claim_whose_witness_names_another_parent_is_never_accepted`, whose
/// refusal the node path no longer reaches. A claim whose own witness was built
/// on another root than the one validated before it is never accepted (DSM
/// Amendment A14): the payer's claim at position 1 names a witness built on a
/// root no position of the payer holds, while the root validated before it is
/// the activation root.
#[test]
fn a_claim_whose_witness_names_another_parent_is_never_accepted() {
    let activation = activate(EconomicActivationSnapshot::fresh()).expect("the activation root");
    let another_parent = [0x41; 32];
    assert_ne!(activation.economic_root(), another_parent);
    let s = step(1, another_parent, [0x61; 32]);
    match validated(&activation, &s) {
        Err(EconomicValidationError::PreRootIsNotThePredecessor {
            predecessor,
            witness_pre,
        }) => assert_eq!(
            (predecessor, witness_pre),
            (activation.economic_root(), another_parent),
            "the witness's pre-root is not the validated predecessor"
        ),
        other => panic!("a witness built on another parent is never accepted: {other:?}"),
    }
}

/// Replaces the SDK node test
/// `a_claim_repeating_the_paying_step_at_the_next_position_is_never_accepted`,
/// whose refusal the node path no longer reaches. The payer's paying step at 2
/// went from its root at 1 to its root at 2. A claim at 3 that is that paying
/// step again (its witness from the root at 1 to the root at 2) is never
/// accepted from the root at 2 (DSM Amendment A14). The payer's position 2 is
/// the one its admitted store records.
#[test]
fn a_claim_repeating_the_paying_step_at_the_next_position_is_never_accepted() {
    let (root_1, root_2) = ([0x71; 32], [0x72; 32]);
    let paid = ValidatedEconomicRoot::rehydrate_from_admitted_store(
        AdmittedEconomicPosition::SingleRoot {
            economic_position: 2,
            economic_root: root_2,
            claim_ref: [0xC2; 32],
            claim_entry: crate::economic::lineage::activation_parent(),
        },
    )
    .expect("the payer's paying position");
    let again = step(3, root_1, root_2);
    match validated(&paid, &again) {
        Err(EconomicValidationError::PreRootIsNotThePredecessor {
            predecessor,
            witness_pre,
        }) => assert_eq!(
            (predecessor, witness_pre),
            (root_2, root_1),
            "the repeated step starts from the root before the payment, not from the paying root"
        ),
        other => {
            panic!("the paying step repeated at the next position is never accepted: {other:?}")
        }
    }
}
