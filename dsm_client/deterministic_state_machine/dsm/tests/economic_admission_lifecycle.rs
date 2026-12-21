// SPDX-License-Identifier: Apache-2.0

//! The pending fence and the validated successor.
//!
//! The fence exists because both naive orderings are wrong: registering first
//! burns a write-once position on something that may never validate, and
//! accepting locally first advances value nothing may yet treat as economic
//! ancestry. These tests are about the window between.

#![allow(clippy::disallowed_methods)]

use dsm::economic::admission::{
    fence_allows, EconomicAdmissionState, FenceBlock, PendingAdmissionKind,
    PendingEconomicAdmission,
};
use dsm::economic::claim::{AdmissionSubstrate, EconomicAdmissionManifest};
use dsm::economic::classifier::EconomicEffect;
use dsm::economic::credit::CreditSource;
use dsm::economic::lineage::{
    activate, advance_validated, AcceptedSubstrate, EconomicActivationSnapshot,
    EconomicValidationError,
};
use dsm::economic::mutation::EconomicLeafMutation;
use dsm::economic::successor_evidence::{
    sign_dsm_successor_evidence, successor_evidence_addr, verify_dsm_successor_evidence,
};
use dsm::types::device_state::relationship_chain_tip_v2;
use dsm::economic::register::RegisteredEconomicRoot;
use dsm::economic::provenance::{
    PeerLineageFailure, ProvenanceResolver, ReserveReleaseWin, ValidatedPeerTransition,
};
use dsm::economic::state::{EconomicBalanceState, EconomicConsumedSourceState, EconomicLeafState};
use dsm::economic::tree::EconomicSmt;
use dsm::economic::witness::EconomicTransitionWitness;
use dsm::types::operations::{Operation, TransactionMode};
use dsm::types::token_types::Balance;

mod identity;
const ERA: [u8; 32] = [0xAA; 32];

const SOFI: [u8; 32] = [0xBB; 32];

/// The trader's one key pair, and its `AttA`: the device id a faucet release
/// names is the one they derive (`DevID = H(AK ‖ AttA)`), because the reserve
/// cell recognizes a release only when its signer is the device it credits.
fn trader() -> &'static (Vec<u8>, Vec<u8>) {
    static KEYS: std::sync::OnceLock<(Vec<u8>, Vec<u8>)> = std::sync::OnceLock::new();
    KEYS.get_or_init(|| {
        (
            holder().ak_public_key.clone(),
            holder().ak_secret_key.clone(),
        )
    })
}

/// The trader: a real identity, with its own signed directory entry (SA-63).
fn holder() -> &'static identity::Identity {
    static HOLDER: std::sync::OnceLock<identity::Identity> = std::sync::OnceLock::new();
    HOLDER.get_or_init(|| identity::identity(0x72))
}

/// The trader's genesis.
fn g() -> [u8; 32] {
    holder().genesis
}

/// The trader's `AttA`.
fn atta() -> [u8; 32] {
    holder().att_a
}

/// The trader's device id, derived from its key and `AttA`.
fn dev() -> &'static [u8; 32] {
    static DEVID: std::sync::OnceLock<[u8; 32]> = std::sync::OnceLock::new();
    DEVID.get_or_init(|| holder().devid)
}

fn pending(kind: PendingAdmissionKind, state: EconomicAdmissionState) -> PendingEconomicAdmission {
    let prepared = PendingEconomicAdmission::prepared(kind, 4, [1; 32], [3; 32]);
    if state == EconomicAdmissionState::Prepared {
        return prepared;
    }
    prepared
        .into_locally_accepted(dsm::economic::admission::AcceptedAdmissionCoords {
            post_economic_root: [2; 32],
            accepted_substrate_addr: [4; 32],
            admission_manifest_addr: [5; 32],
            substrate: match kind {
                PendingAdmissionKind::OfflineLoad { .. }
                | PendingAdmissionKind::OfflineUnload { .. } => {
                    dsm::economic::admission::AcceptedSubstrateCoords::OfflineBoundary
                }
                _ => dsm::economic::admission::AcceptedSubstrateCoords::Successor {
                    embedded_parent: [0x5E; 32],
                    c_dsm_plus: [6; 32],
                },
            },
        })
        .expect("prepared -> accepted")
        .advanced_to(state)
        .expect("forward")
}

fn bearer_transfer(policy_commit: [u8; 32]) -> Operation {
    Operation::Transfer {
        to_device_id: vec![1; 32],
        to_genesis: [0x6E; 32],
        amount: Balance::amount(5),
        policy_commit,
        token_policy: Vec::new(),
        terms_commitment: dsm::types::operations::TransferTerms {
            token_id: b"ERA".to_vec(),
            nonce: vec![0; 8],
            mode: TransactionMode::Bilateral,
            memo: String::new(),
            salt: vec![0x5A; 32],
        }
        .commitment(),
        signature: Vec::new(),
        authority_policy: None,
    }
}

// ── The fence predicate ────────────────────────────────────────────────────

/// Activity that touches no economic leaf: a token adoption commits a policy
/// leaf and moves no value.
fn ordinary_activity() -> Operation {
    Operation::AdoptToken {
        policy_commit: ERA,
        signature: Vec::new(),
    }
}

#[test]
fn the_fence_blocks_economic_writes_and_allows_ordinary_activity() {
    let p = pending(
        PendingAdmissionKind::DsmBacked,
        EconomicAdmissionState::LocalAcceptedPendingEcon,
    );
    let op = ordinary_activity();

    // A publication delay must not look like a device fault: activity that
    // touches no economic leaf continues throughout.
    assert!(fence_allows(&p, EconomicEffect::None, &op).is_ok());

    assert!(matches!(
        fence_allows(&p, EconomicEffect::ClosedWriteSet, &op),
        Err(FenceBlock::EconomicWriteWhilePending { position: 4 })
    ));
    assert!(matches!(
        fence_allows(&p, EconomicEffect::UnsupportedValueTransition, &op),
        Err(FenceBlock::UnsupportedValueWhilePending { position: 4 })
    ));
}

#[test]
fn the_fence_engages_only_while_actually_pending() {
    let op = ordinary_activity();
    // Before local acceptance nothing durable changed, and after admission the
    // protection has served its purpose. Fencing in either state would stall
    // the device for no benefit.
    for state in [
        EconomicAdmissionState::Prepared,
        EconomicAdmissionState::Admitted,
    ] {
        let p = pending(PendingAdmissionKind::DsmBacked, state);
        assert!(
            fence_allows(&p, EconomicEffect::ClosedWriteSet, &op).is_ok(),
            "{state:?} must not fence"
        );
    }
    for state in [
        EconomicAdmissionState::LocalAcceptedPendingEcon,
        EconomicAdmissionState::EvidencePublished,
        EconomicAdmissionState::Registered,
    ] {
        let p = pending(PendingAdmissionKind::DsmBacked, state);
        assert!(
            fence_allows(&p, EconomicEffect::ClosedWriteSet, &op).is_err(),
            "{state:?} must fence"
        );
    }
}

#[test]
fn offline_bearer_activity_is_judged_against_the_pending_substrate() {
    // NOT blanket-allowed. Which answer is right depends on what is pending.
    let dsm_backed = pending(
        PendingAdmissionKind::DsmBacked,
        EconomicAdmissionState::LocalAcceptedPendingEcon,
    );
    // A DSM-backed admission does not touch the offline regime at all, so
    // unrelated bearer activity neither consumes nor mutates R_econ.
    assert!(fence_allows(
        &dsm_backed,
        EconomicEffect::OfflineAccountOnly,
        &bearer_transfer(ERA)
    )
    .is_ok());

    let load = pending(
        PendingAdmissionKind::OfflineLoad {
            asset_policy_commit: ERA,
        },
        EconomicAdmissionState::LocalAcceptedPendingEcon,
    );
    // The very allocation the boundary is moving is not yet admitted.
    assert!(matches!(
        fence_allows(
            &load,
            EconomicEffect::OfflineAccountOnly,
            &bearer_transfer(ERA)
        ),
        Err(FenceBlock::BearerUseOfPendingAllocation { .. })
    ));
    // A different asset's allocation is untouched by this boundary.
    assert!(fence_allows(
        &load,
        EconomicEffect::OfflineAccountOnly,
        &bearer_transfer(SOFI)
    )
    .is_ok());

    let unload = pending(
        PendingAdmissionKind::OfflineUnload {
            asset_policy_commit: ERA,
        },
        EconomicAdmissionState::LocalAcceptedPendingEcon,
    );
    assert!(fence_allows(
        &unload,
        EconomicEffect::OfflineAccountOnly,
        &bearer_transfer(ERA)
    )
    .is_err());
}

#[test]
fn an_unidentifiable_bearer_operation_fails_closed_during_a_boundary_fence() {
    // Classified OfflineAccountOnly but naming no asset: it cannot be SHOWN to
    // be unrelated to the pending allocation, and "cannot be shown unrelated"
    // is not "is unrelated".
    let load = pending(
        PendingAdmissionKind::OfflineLoad {
            asset_policy_commit: ERA,
        },
        EconomicAdmissionState::LocalAcceptedPendingEcon,
    );
    assert!(matches!(
        fence_allows(
            &load,
            EconomicEffect::OfflineAccountOnly,
            &ordinary_activity()
        ),
        Err(FenceBlock::BearerUseOfPendingAllocation { .. })
    ));
}

// ── The validated successor ────────────────────────────────────────────────

fn bal(pc: [u8; 32], amount: u64) -> EconomicLeafState {
    EconomicLeafState::Balance(EconomicBalanceState::new(pc, amount).expect("nonzero"))
}

// ── The base valid transition: a faucet claim, built the honest way ────────
//
// Under the operation↔write-set conjunct, a transition validates only when
// its mutations are the EXACT semantic effect of the accepted operation. The
// only operation that can enter value at position 1 (the empty root) is a
// faucet claim, so it is the base fixture for every structural clause here.

const C_DSM_PLUS: [u8; 32] = [0xCD; 32];
const EMBEDDED_PARENT: [u8; 32] = [0xCE; 32];
const SUBSTRATE_ADDR: [u8; 32] = [0xA4; 32];
const REL_KEY: [u8; 32] = [0xC1; 32];
const COUNTERPARTY: [u8; 32] = [0xC2; 32];
const ENTROPY: [u8; 32] = [0xC3; 32];

/// The successor evidence the trader signs for `op`, as an admission freezes it.
fn successor_evidence(op: &Operation, entropy: &[u8]) -> Vec<u8> {
    sign_dsm_successor_evidence(
        &REL_KEY,
        &EMBEDDED_PARENT,
        &COUNTERPARTY,
        &op.to_bytes(),
        entropy,
        None,
        &g(),
        dev(),
        &holder().ak_secret_key,
    )
    .expect("the trader signs its successor")
}

/// The `C_dsm+` that evidence commits.
fn c_dsm_plus(op: &Operation) -> [u8; 32] {
    relationship_chain_tip_v2(
        &REL_KEY,
        &EMBEDDED_PARENT,
        &COUNTERPARTY,
        &op.to_bytes(),
        &ENTROPY,
        None,
    )
}

fn canonical_set_id() -> [u8; 32] {
    dsm::economic::register::resolve_root_register_profile(b"dsm-testnet")
        .expect("beta profile")
        .storage_set_id
}

struct FaucetFixture {
    op: Operation,
    witness: EconomicTransitionWitness,
    envelope: Vec<u8>,
    pk: Vec<u8>,
    post_root: [u8; 32],
}

/// The reserve state the fixture's release succeeds: `R_0`.
fn reserve_genesis() -> dsm::economic::native_reserve::NativeReserveState {
    dsm::economic::native_reserve::NativeReserveState::genesis(b"dsm-testnet", canonical_set_id())
        .expect("R_0")
}

fn faucet_fixture(position: u64) -> FaucetFixture {
    use dsm::economic::admission::{dsm_economic_operation_id, dsm_operation_digest};
    use dsm::economic::credit::CreditSourceNativeReserveRelease;
    use dsm::economic::native_reserve::{
        release_evidence_addr, sign_release, NativeReserveReleaseBody, ReleaseSource,
        ERA_FAUCET_PAYOUT,
    };
    let (pk, sk) = trader().clone();
    let parent = reserve_genesis();
    let reserve_id = *parent.reserve_id();
    let generation = 1u64;
    let op = Operation::FaucetClaim {
        reserve_id,
        generation,
    };
    let op_digest = dsm_operation_digest(&op.to_bytes());
    let envelope = sign_release(
        &NativeReserveReleaseBody {
            reserve_id,
            parent_root: parent.root(),
            generation,
            amount: ERA_FAUCET_PAYOUT,
            recipient_genesis: g(),
            recipient_devid: *dev(),
            recipient_economic_position: position,
            recipient_operation_digest: op_digest,
            storage_set_id: canonical_set_id(),
            source: ReleaseSource::FaucetClaimant {
                claimant_public_key: pk.clone(),
                claimant_att_a: atta(),
                claimant_directory_entry: holder().directory_entry.clone(),
            },
        },
        &sk,
    )
    .expect("signable");

    let era = dsm::core::token::token_state_manager::era_policy_commit();
    let mut tree = EconomicSmt::new();
    let pre_root = tree.root();
    let credit = bal(era, ERA_FAUCET_PAYOUT);
    let key = credit.leaf_key(&g(), dev());
    let siblings = tree.siblings(&key).to_vec();
    let mutation =
        EconomicLeafMutation::new(None, Some(credit.clone()), siblings).expect("well-formed");
    tree.insert(key, credit.leaf_value().expect("encodable"));
    let post_root = tree.root();

    let witness = EconomicTransitionWitness::new(
        pre_root,
        post_root,
        dsm_economic_operation_id(&g(), dev(), &c_dsm_plus(&op)),
        op_digest,
        vec![mutation],
        vec![CreditSource::NativeReserveRelease(
            CreditSourceNativeReserveRelease {
                credit_mutation_index: 0,
                reserve_id,
                generation,
                release_evidence_addr: release_evidence_addr(&envelope),
            },
        )],
    )
    .expect("valid witness");
    FaucetFixture {
        op,
        witness,
        envelope,
        pk,
        post_root,
    }
}

/// A resolver whose walk established exactly one final release, at
/// generation 1 of `R_0`.
struct OneTicket {
    envelope: Vec<u8>,
}
impl ProvenanceResolver for OneTicket {
    fn root_register_candidate_set(
        &self,
        network_id: &[u8],
    ) -> Result<dsm::ccb::StorageSetMembers, dsm::economic::provenance::PeerLineageFailure> {
        if network_id != dsm::economic::register::BETA_NETWORK_ID {
            return Err(PeerLineageFailure::Incomplete(format!(
                "no register set for network {network_id:?} in this fixture"
            )));
        }
        Ok(crate::beta_candidate_set())
    }

    fn validated_peer_transition(
        &self,
        genesis: &[u8; 32],
        device_id: &[u8; 32],
        position: u64,
    ) -> Result<ValidatedPeerTransition, PeerLineageFailure> {
        Err(PeerLineageFailure::Incomplete(format!(
            "no peer store in this fixture: {genesis:?}/{device_id:?} at {position}"
        )))
    }
    fn native_reserve_release(
        &self,
        reserve_id: &[u8; 32],
        generation: u64,
    ) -> Result<ReserveReleaseWin, PeerLineageFailure> {
        let parent = reserve_genesis();
        if reserve_id != parent.reserve_id() || generation != 1 {
            return Err(PeerLineageFailure::Incomplete(format!(
                "this fixture's walk reached generation 1 only, not {generation} of {reserve_id:?}"
            )));
        }
        // The reader's heads around the release: the genesis, and this
        // release established on it by Core as generation 1.
        let mut lineage = dsm::economic::native_reserve::ReserveLineage::from_genesis(&parent)
            .map_err(|e| PeerLineageFailure::Incomplete(e.to_string()))?;
        let before = lineage.chain().head();
        lineage
            .establish(&self.envelope)
            .map_err(|e| PeerLineageFailure::Incomplete(e.to_string()))?;
        Ok(ReserveReleaseWin {
            envelope_bytes: self.envelope.clone(),
            parent: before,
            parent_step: *parent.predecessor(),
            child: lineage.chain().head(),
        })
    }

    fn immutable_evidence(
        &self,
        namespace: dsm::crypto::domain::TaggedHashDomain<'static>,
        addr: &[u8; 32],
    ) -> Result<Vec<u8>, PeerLineageFailure> {
        Err(PeerLineageFailure::Incomplete(format!(
            "no evidence store in this fixture: {addr:?} under {:?}",
            namespace.source_bytes()
        )))
    }

    fn held_ek_step(
        &self,
        signer: &[u8; 32],
        addr: &[u8; 32],
    ) -> Result<Option<Vec<u8>>, PeerLineageFailure> {
        Err(PeerLineageFailure::Incomplete(format!(
            "no relationship in this fixture: {signer:?} step {addr:?}"
        )))
    }

    fn anchored_policy_bytes(
        &self,
        policy_commit: &[u8; 32],
    ) -> Result<Vec<u8>, PeerLineageFailure> {
        Err(PeerLineageFailure::Incomplete(format!(
            "this fixture roots no token anchors: {policy_commit:?}"
        )))
    }
}

/// [`OneTicket`] whose catalog could not be read: the network's register
/// set is not established.
struct NoRegisterSet(OneTicket);
impl ProvenanceResolver for NoRegisterSet {
    fn root_register_candidate_set(
        &self,
        _network_id: &[u8],
    ) -> Result<dsm::ccb::StorageSetMembers, PeerLineageFailure> {
        Err(PeerLineageFailure::Incomplete(
            "the local catalog could not be read".to_string(),
        ))
    }
    fn validated_peer_transition(
        &self,
        genesis: &[u8; 32],
        device_id: &[u8; 32],
        position: u64,
    ) -> Result<ValidatedPeerTransition, PeerLineageFailure> {
        self.0
            .validated_peer_transition(genesis, device_id, position)
    }
    fn native_reserve_release(
        &self,
        reserve_id: &[u8; 32],
        generation: u64,
    ) -> Result<ReserveReleaseWin, PeerLineageFailure> {
        self.0.native_reserve_release(reserve_id, generation)
    }
    fn immutable_evidence(
        &self,
        namespace: dsm::crypto::domain::TaggedHashDomain<'static>,
        addr: &[u8; 32],
    ) -> Result<Vec<u8>, PeerLineageFailure> {
        self.0.immutable_evidence(namespace, addr)
    }

    fn held_ek_step(
        &self,
        signer: &[u8; 32],
        addr: &[u8; 32],
    ) -> Result<Option<Vec<u8>>, PeerLineageFailure> {
        self.0.held_ek_step(signer, addr)
    }
    fn anchored_policy_bytes(
        &self,
        policy_commit: &[u8; 32],
    ) -> Result<Vec<u8>, PeerLineageFailure> {
        self.0.anchored_policy_bytes(policy_commit)
    }
}

/// What the verifier establishes over `evidence`, the one way to an
/// [`AcceptedSubstrate`].
fn accepted_over(evidence: &[u8]) -> AcceptedSubstrate {
    AcceptedSubstrate::from_verified_dsm_successor(
        verify_dsm_successor_evidence(evidence, &g(), dev(), &holder().ak_public_key)
            .expect("the trader's evidence verifies"),
    )
}

fn accepted_for(op: &Operation) -> AcceptedSubstrate {
    accepted_over(&successor_evidence(op, &ENTROPY))
}

fn manifest_for(op: &Operation, witness: &EconomicTransitionWitness) -> EconomicAdmissionManifest {
    manifest_naming(
        witness,
        successor_evidence_addr(&successor_evidence(op, &ENTROPY)),
    )
}

fn manifest_naming(
    witness: &EconomicTransitionWitness,
    evidence_addr: [u8; 32],
) -> EconomicAdmissionManifest {
    EconomicAdmissionManifest::new(
        [0xA1; 32],
        [0xA2; 32],
        [0xA3; 32],
        AdmissionSubstrate::DsmSuccessor { evidence_addr },
        witness.derived_provenance_index(),
    )
    .expect("valid manifest")
}

fn registered_for(
    manifest: &EconomicAdmissionManifest,
    position: u64,
    post_root: [u8; 32],
) -> RegisteredEconomicRoot {
    registered_naming(position, post_root, manifest.addr().expect("addressable"))
}

/// A registered root, built the ONLY way there is: sign a claim and project
/// the verified result.
///
/// The fields are private now, so a test cannot poke one afterwards to
/// manufacture a mismatch — it has to register a claim that genuinely says
/// the wrong thing, which is what a hostile trader would have to do too.
fn registered_naming(
    position: u64,
    post_root: [u8; 32],
    manifest_addr: [u8; 32],
) -> RegisteredEconomicRoot {
    registered_naming_parent(
        position,
        post_root,
        manifest_addr,
        dsm::economic::lineage::activation_parent(),
    )
}

/// A registered root whose signed claim names `parent` as the claim before it.
fn registered_naming_parent(
    position: u64,
    post_root: [u8; 32],
    manifest_addr: [u8; 32],
    parent: [u8; 32],
) -> RegisteredEconomicRoot {
    registered_for_trader(
        g(),
        trader(),
        atta(),
        position,
        post_root,
        manifest_addr,
        parent,
    )
}

/// A registered root of the trader `(genesis, derive_devid(pk, att_a))`,
/// signed by that device (DSM Amendment A10).
fn registered_for_trader(
    genesis: [u8; 32],
    signer: &(Vec<u8>, Vec<u8>),
    att_a: [u8; 32],
    position: u64,
    post_root: [u8; 32],
    manifest_addr: [u8; 32],
    parent: [u8; 32],
) -> RegisteredEconomicRoot {
    let (pk, sk) = signer;
    let body = dsm::economic::claim::EconomicRootClaimBody::new(
        genesis,
        dsm::core::identity::genesis_v2::derive_devid(pk, &att_a),
        position,
        post_root,
        manifest_addr,
        canonical_set_id(),
        dsm::ccb::genesis::sigalg::SPHINCS_PLUS_SPX256F,
        pk,
        att_a,
        parent,
    )
    .expect("a claim body");
    let envelope =
        dsm::economic::claim_envelope::sign_economic_root_claim(&body, sk).expect("sign");
    RegisteredEconomicRoot::from_verified_single_root(
        dsm::economic::claim_envelope::decode_registered_economic_claim(&envelope)
            .expect("decodes")
            .single_root()
            .expect("a single-root claim"),
    )
}

#[allow(clippy::too_many_arguments)]
fn run(
    fx: &FaucetFixture,
    registered: &RegisteredEconomicRoot,
    manifest: &EconomicAdmissionManifest,
    witness: &EconomicTransitionWitness,
    accepted: &AcceptedSubstrate,
) -> Result<dsm::economic::lineage::ValidatedAdvance, EconomicValidationError> {
    let zero = activate(EconomicActivationSnapshot::fresh()).expect("fresh");
    advance_validated(
        &zero,
        registered,
        manifest,
        witness,
        accepted,
        &OneTicket {
            envelope: fx.envelope.clone(),
        },
        &g(),
        dev(),
        b"dsm-testnet",
        &fx.pk,
    )
}

#[test]
fn a_faucet_claim_transition_advances_the_validated_lineage() {
    let fx = faucet_fixture(1);
    let manifest = manifest_for(&fx.op, &fx.witness);
    let registered = registered_for(&manifest, 1, fx.post_root);
    let accepted = accepted_for(&fx.op);
    let advanced = run(&fx, &registered, &manifest, &fx.witness, &accepted).expect("validates");
    assert_eq!(advanced.root.economic_position(), 1);
    assert_eq!(advanced.funded.len(), 1);
    // The claim accepted at the position is the registered one, of this
    // trader.
    assert_eq!(
        (
            advanced.claim.genesis(),
            advanced.claim.device_id(),
            advanced.claim.economic_position(),
            advanced.claim.claim_ref()
        ),
        (g(), *dev(), 1, registered.claim_ref())
    );
}

/// Storage spec §4: the verifier's register set not established is not a
/// verdict about the claimant. The resolver's own class survives into the
/// error — an unreadable catalog stays `Incomplete`, never Invalid; the same
/// transition validates once the set is established.
#[test]
fn a_register_set_not_established_is_not_a_verdict_about_the_claimant() {
    let fx = faucet_fixture(1);
    let manifest = manifest_for(&fx.op, &fx.witness);
    let registered = registered_for(&manifest, 1, fx.post_root);
    let accepted = accepted_for(&fx.op);
    let zero = activate(EconomicActivationSnapshot::fresh()).expect("fresh");
    let refused = advance_validated(
        &zero,
        &registered,
        &manifest,
        &fx.witness,
        &accepted,
        &NoRegisterSet(OneTicket {
            envelope: fx.envelope.clone(),
        }),
        &g(),
        dev(),
        b"dsm-testnet",
        &fx.pk,
    );
    assert!(
        matches!(
            refused,
            Err(EconomicValidationError::Provenance(
                dsm::economic::provenance::ProvenanceError::RegisterNotEstablished(
                    PeerLineageFailure::Incomplete(_)
                )
            ))
        ),
        "{refused:?}"
    );
    run(&fx, &registered, &manifest, &fx.witness, &accepted).expect("validates once established");
}

/// A registered claim of another trader is not a registration of this
/// lineage, whatever root it names.
#[test]
fn a_registered_claim_of_another_trader_is_refused() {
    let fx = faucet_fixture(1);
    let manifest = manifest_for(&fx.op, &fx.witness);
    let accepted = accepted_for(&fx.op);
    let addr = manifest.addr().expect("addressable");
    static OTHER: std::sync::OnceLock<(Vec<u8>, Vec<u8>)> = std::sync::OnceLock::new();
    let other = OTHER.get_or_init(|| {
        dsm::crypto::sphincs::generate_sphincs_keypair().expect("another trader's keypair")
    });
    for (genesis, signer, att_a) in [([0x99; 32], trader(), atta()), (g(), other, [0x98; 32])] {
        let foreign = registered_for_trader(
            genesis,
            signer,
            att_a,
            1,
            fx.post_root,
            addr,
            dsm::economic::lineage::activation_parent(),
        );
        assert!(matches!(
            run(&fx, &foreign, &manifest, &fx.witness, &accepted),
            Err(EconomicValidationError::RegisteredClaimNamesAnotherTrader)
        ));
    }
}

#[test]
fn a_witness_that_is_not_the_operations_exact_effect_is_refused() {
    // THE write-set forgery control. The operation is genuinely accepted and
    // the witness is internally consistent AND fully funded-or-fundless — a
    // bare record insertion has no credit to fund, so every pre-existing
    // clause passes. Only the operation↔write-set conjunct can refuse it:
    // remove `verify_operation_write_set` from `advance_validated` and this
    // goes green while validating a write set the operation never performed.
    let fx = faucet_fixture(1);
    let mut tree = EconomicSmt::new();
    let pre_root = tree.root();
    let record = EconomicLeafState::ConsumedSource(EconomicConsumedSourceState {
        source_id: [0x5C; 32],
        consumer_economic_operation_id: [0x0E; 32],
    });
    let key = record.leaf_key(&g(), dev());
    let siblings = tree.siblings(&key).to_vec();
    let mutation =
        EconomicLeafMutation::new(None, Some(record.clone()), siblings).expect("well-formed");
    tree.insert(key, record.leaf_value().expect("encodable"));
    let forged = EconomicTransitionWitness::new(
        pre_root,
        tree.root(),
        dsm::economic::admission::dsm_economic_operation_id(&g(), dev(), &c_dsm_plus(&fx.op)),
        fx.witness.operation_digest,
        vec![mutation],
        Vec::new(),
    )
    .expect("internally valid");
    let manifest = manifest_for(&fx.op, &forged);
    let registered = registered_for(&manifest, 1, tree.root());
    let accepted = accepted_for(&fx.op);
    match run(&fx, &registered, &manifest, &forged, &accepted) {
        Err(EconomicValidationError::WriteSet(_)) => {}
        other => panic!("a forged write set must be refused by the write-set conjunct: {other:?}"),
    }
}

#[test]
fn a_successor_paired_with_a_different_operation_is_refused() {
    // THE clause that is easiest to omit and most costly to omit. Both
    // objects are individually valid; together they describe two different
    // operations.
    let fx = faucet_fixture(1);
    let manifest = manifest_for(&fx.op, &fx.witness);
    let registered = registered_for(&manifest, 1, fx.post_root);
    let other_op = Operation::FaucetClaim {
        reserve_id: dsm::economic::native_reserve::era_reserve_id(b"dsm-testnet"),
        generation: 43,
    };
    let wrong = accepted_for(&other_op);
    match run(&fx, &registered, &manifest, &fx.witness, &wrong) {
        Err(EconomicValidationError::OperationDigestMismatch { .. }) => {}
        other => panic!("a mismatched operation digest must be refused, got {other:?}"),
    }
}

#[test]
fn a_witness_naming_a_different_successor_is_refused() {
    // v2 identity conjunct: the witness must name THIS successor (C_dsm+),
    // not merely this operation. Same operation bytes, different successor
    // commitment ⇒ refused.
    let fx = faucet_fixture(1);
    // Other entropy: a different accepted successor of the same operation, and
    // the manifest names that evidence, so only the identity conjunct is left.
    let other = successor_evidence(&fx.op, &[0xDD; 32]);
    let manifest = manifest_naming(&fx.witness, successor_evidence_addr(&other));
    let registered = registered_for(&manifest, 1, fx.post_root);
    let accepted = accepted_over(&other);
    match run(&fx, &registered, &manifest, &fx.witness, &accepted) {
        Err(EconomicValidationError::EconomicOperationIdMismatch { .. }) => {}
        other => panic!("a witness naming another successor must be refused, got {other:?}"),
    }
}

#[test]
fn the_manifest_must_name_the_substrate_evidence_actually_used() {
    // Correction-10 controls: same kind but different evidence ⇒ refused;
    // different KIND ⇒ refused.
    let fx = faucet_fixture(1);
    let wrong_evidence = EconomicAdmissionManifest::new(
        [0xA1; 32],
        [0xA2; 32],
        [0xA3; 32],
        AdmissionSubstrate::DsmSuccessor {
            evidence_addr: [0xA5; 32],
        },
        fx.witness.derived_provenance_index(),
    )
    .expect("valid manifest");
    let registered = registered_for(&wrong_evidence, 1, fx.post_root);
    let accepted = accepted_for(&fx.op);
    match run(&fx, &registered, &wrong_evidence, &fx.witness, &accepted) {
        Err(EconomicValidationError::SubstrateEvidenceMismatch { .. }) => {}
        other => panic!("manifest naming other evidence must be refused, got {other:?}"),
    }

    let wrong_kind = EconomicAdmissionManifest::new(
        [0xA1; 32],
        [0xA2; 32],
        [0xA3; 32],
        AdmissionSubstrate::OfflineBoundary {
            evidence_addr: SUBSTRATE_ADDR,
        },
        fx.witness.derived_provenance_index(),
    )
    .expect("valid manifest");
    let registered = registered_for(&wrong_kind, 1, fx.post_root);
    match run(&fx, &registered, &wrong_kind, &fx.witness, &accepted) {
        Err(EconomicValidationError::SubstrateKindMismatch) => {}
        other => panic!("a substrate kind mismatch must be refused, got {other:?}"),
    }
}

/// The rolling commitment (claim schema 3): a claim whose signed body names
/// any parent other than the exact claim holding the predecessor's root cell
/// is refused, here at position 1, whose parent is the activation root's
/// [`activation_parent`](dsm::economic::lineage::activation_parent). An
/// earlier real claim substituted for it is refused as any other digest is.
#[test]
fn a_claim_naming_another_parent_is_refused() {
    let fx = faucet_fixture(1);
    let manifest = manifest_for(&fx.op, &fx.witness);
    let accepted = accepted_for(&fx.op);
    let addr = manifest.addr().expect("addressable");
    let another_claim = registered_naming(1, [0x5B; 32], [0x5C; 32]).claim_entry();
    for (why, named) in [
        ("an arbitrary digest", [0x5A; 32]),
        ("another real claim", another_claim),
    ] {
        let registered = registered_naming_parent(1, fx.post_root, addr, named);
        assert_eq!(registered.parent_claim_ref(), named);
        match run(&fx, &registered, &manifest, &fx.witness, &accepted) {
            Err(EconomicValidationError::ParentClaimIsNotThePredecessors {
                predecessor,
                named: refused,
            }) => {
                assert_eq!(
                    predecessor,
                    dsm::economic::lineage::activation_parent(),
                    "{why}"
                );
                assert_eq!(refused, named, "{why}");
            }
            other => panic!("a claim naming {why} as its parent must be refused, got {other:?}"),
        }
    }
    // The honest parent validates, and the claim at position 1 is what the
    // next claim must name.
    let registered = registered_naming_parent(
        1,
        fx.post_root,
        addr,
        dsm::economic::lineage::activation_parent(),
    );
    let advanced = run(&fx, &registered, &manifest, &fx.witness, &accepted).expect("validates");
    assert_eq!(advanced.root.claim_entry(), registered.claim_entry());
}

/// A claim body without its parent field is no schema-3 claim: it does not
/// decode.
#[test]
fn a_claim_body_without_its_parent_does_not_decode() {
    let registered_body = dsm::economic::claim::EconomicRootClaimBody::new(
        g(),
        *dev(),
        1,
        [0x5D; 32],
        [0x5E; 32],
        canonical_set_id(),
        dsm::ccb::genesis::sigalg::SPHINCS_PLUS_SPX256F,
        &trader().0,
        atta(),
        dsm::economic::lineage::activation_parent(),
    )
    .expect("a claim body");
    let bytes = registered_body.encode().expect("encodable");
    assert_eq!(
        dsm::economic::claim_envelope::decode_economic_root_claim_body(&bytes)
            .expect("the whole body decodes"),
        registered_body
    );
    match dsm::economic::claim_envelope::decode_economic_root_claim_body(&bytes[..bytes.len() - 32])
    {
        Err(dsm::ccb::decode::DecodeError::Truncated) => {}
        other => panic!("a body without field 10 must be refused as truncated, got {other:?}"),
    }
}

#[test]
fn a_registration_at_the_wrong_position_is_refused() {
    let fx = faucet_fixture(1);
    let manifest = manifest_for(&fx.op, &fx.witness);
    let registered = registered_for(&manifest, 5, fx.post_root); // not 0 + 1
    let accepted = accepted_for(&fx.op);
    assert!(matches!(
        run(&fx, &registered, &manifest, &fx.witness, &accepted),
        Err(EconomicValidationError::PositionIsNotSuccessor {
            previous: 0,
            registered: 5
        })
    ));
}

#[test]
fn a_registration_naming_another_manifest_is_refused() {
    let fx = faucet_fixture(1);
    let manifest = manifest_for(&fx.op, &fx.witness);
    let registered = registered_naming(1, fx.post_root, [0xFF; 32]);
    let accepted = accepted_for(&fx.op);
    assert!(matches!(
        run(&fx, &registered, &manifest, &fx.witness, &accepted),
        Err(EconomicValidationError::ManifestAddrMismatch { .. })
    ));
}

#[test]
fn a_registered_root_disagreeing_with_the_witness_is_refused() {
    let fx = faucet_fixture(1);
    let manifest = manifest_for(&fx.op, &fx.witness);
    let registered = registered_for(&manifest, 1, [0xEE; 32]); // invented root
    let accepted = accepted_for(&fx.op);
    assert!(matches!(
        run(&fx, &registered, &manifest, &fx.witness, &accepted),
        Err(EconomicValidationError::RegisteredRootDiffersFromWitness { .. })
    ));
}

// ─── The market-leg token-policy conjunct (SoFi Def 4.1 / Req 4.4 / 4.6) ────
//
// `advance_validated` binds every DLV successor's legs to the applicable
// token policy, resolved through the VERIFIER'S OWN anchoring — these tests
// drive the full validation stack with a real `DlvFund` witness, so the
// conjunct's reachability is proven, not assumed.

/// The beta fleet as a catalog resolves it: the network's canonical member
/// ids paired with the register incarnations those members are serving.
///
/// A set id is a function of `(member_id, register_incarnation_id)` pairs, so
/// a fixture cannot state one as a constant — it derives it the same way
/// production does, from candidate entries the profile then checks.
fn beta_candidate_set() -> dsm::ccb::StorageSetMembers {
    // Built from the network's PINNED pairs, so a fixture resolves to the
    // real committed register rather than to values a fixture chose.
    let pinned = dsm::economic::register::pinned_root_register_members(b"dsm-testnet")
        .expect("the beta network is known");
    dsm::ccb::StorageSetMembers::new(pinned).expect("pinned beta set")
}

// ── F1: `p` and `R_T^setup` are established by the ordinary transition ──────

/// THE TWO SETUP CONJUNCTS ARE REACHABLE, and they refuse.
///
/// `R_T^setup` had zero readers before this: a correctly signed first setup
/// could put ANY 32 bytes there, and the `(g(), DevID, v)` index would then pin
/// a `ρ` committing them forever — the uniqueness rule holding over a field
/// nothing had checked. `p` was equally unbound.
///
/// Both are established HERE, by the ordinary transition, without waiting for
/// E2: `advance_validated` already holds the predecessor and the root derived
/// from the verified mutation sequence, which is exactly the normative
/// relation. (`ClaimRef_p` still needs the parent envelope, so it stays E2's.)
///
/// The body that passes both is Core's own producer's
/// (`sofi::lineage::setup_body`, SoFi §2.1): the root it derives on the
/// predecessor's tree is the root the verifier derives from the transition.
/// MUTATION CONTROL: the setup-root check removed turns this red.
#[test]
fn a_setup_transition_binds_its_position_and_its_derived_root() {
    use dsm::economic::tree::EconomicSmt;

    let vault_id = dsm::sofi::derive::vault_id(&g(), dev(), 7);
    // The predecessor is the activation root at position 0, so `p` is 0.
    let zero = activate(EconomicActivationSnapshot::fresh()).expect("fresh");
    let pre_tree = EconomicSmt::new();
    let pre_root = pre_tree.root();
    let produced = dsm::sofi::lineage::setup_body(
        &zero,
        &pre_tree,
        &dsm::sofi::lineage::SetupNames {
            genesis: g(),
            device_id: *dev(),
            vault_id,
            claim_ref: [0x66; 32],
            signature_alg: dsm::ccb::genesis::sigalg::SPHINCS_PLUS_SPX256F,
            claimant_public_key: &[0x01; 64],
        },
    )
    .expect("Core builds the setup body on the activation root");
    let derived_root = *produced.setup_root();

    // The producer's body, and two that are wrong in exactly one way each.
    let body = |position: u64, setup_root: [u8; 32]| {
        dsm::sofi::wire::SofiSetupBody::new(
            g(),
            *dev(),
            position,
            vault_id,
            [0x66; 32],
            setup_root,
            dsm::ccb::genesis::sigalg::SPHINCS_PLUS_SPX256F,
            &[0x01; 64],
        )
        .expect("a setup body")
    };
    let op_for = |b: &dsm::sofi::wire::SofiSetupBody| Operation::SofiSetup {
        setup_body: b.encode(),
        signature: vec![0xA1; 8],
    };

    // ONE WITNESS PER OPERATION. `advance_validated` binds the accepted
    // substrate's operation digest to the witness's before it reaches the
    // setup conjuncts, so reusing a witness across bodies would be refused by
    // that check and prove nothing about these two.
    let fx = faucet_fixture(1);
    let go = |b: &dsm::sofi::wire::SofiSetupBody| {
        let op = op_for(b);
        let mut build_tree = EconomicSmt::new();
        let built = dsm::economic::write_set::build_write_set(
            &op,
            &g(),
            dev(),
            &dsm::economic::admission::dsm_economic_operation_id(&g(), dev(), &c_dsm_plus(&op)),
            &dsm::economic::write_set::EconomicPreState::new(&std::collections::BTreeMap::new(), 0),
            &mut build_tree,
            &dsm::economic::write_set::CreditSourceFacts::None,
        )
        .expect("a setup builds");
        // NOT asserted equal to `derived_root` here: `h⁰` is derived from the
        // BODY's own position, so a body naming another `p` produces a
        // self-consistent write set with a DIFFERENT root. That is precisely
        // why the position conjunct is needed — self-consistency is not a
        // binding to the real predecessor.
        let witness = EconomicTransitionWitness::new(
            pre_root,
            built.post_root,
            dsm::economic::admission::dsm_economic_operation_id(&g(), dev(), &c_dsm_plus(&op)),
            dsm::economic::admission::dsm_operation_digest(&op.to_bytes()),
            built.mutations,
            built.credit_sources,
        )
        .expect("a witness");
        let manifest = manifest_for(&op, &witness);
        let registered = registered_for(&manifest, 1, witness.post_economic_root);
        advance_validated(
            &zero,
            &registered,
            &manifest,
            &witness,
            &accepted_for(&op),
            &OneTicket {
                envelope: fx.envelope.clone(),
            },
            &g(),
            dev(),
            b"dsm-testnet",
            &fx.pk,
        )
        .map(|_| ())
    };

    // A body naming another predecessor position.
    assert!(
        matches!(
            go(&body(zero.economic_position() + 5, derived_root)),
            Err(EconomicValidationError::SetupPositionIsNotThePredecessor { .. })
        ),
        "p is the position the parent claim names"
    );

    // A body asserting a root its own transition does not produce — the case
    // the field's whole job is to make impossible.
    assert!(
        matches!(
            go(&body(zero.economic_position(), [0xEE; 32])),
            Err(EconomicValidationError::SetupRootIsNotTheDerivedRoot { .. })
        ),
        "R_T^setup is derived, never asserted"
    );

    // And the producer's body reaches the conjuncts and passes them. It may
    // be refused further down for faucet-fixture reasons; what this asserts
    // is that it is NOT refused by either setup conjunct, which is what makes
    // the two refusals above meaningful rather than unreachable.
    assert_eq!(produced.position(), zero.economic_position());
    let outcome = go(&produced);
    assert!(
        !matches!(
            outcome,
            Err(EconomicValidationError::SetupPositionIsNotThePredecessor { .. })
                | Err(EconomicValidationError::SetupRootIsNotTheDerivedRoot { .. })
        ),
        "the derived body must pass both setup conjuncts, got {outcome:?}"
    );
}

// ── The activation point of a held first admission ─────────────────────────
//
// The advance and the pending admission commit together, so a first admission
// held at any later step leaves its own credit on the head. The activation
// point is the head less exactly that credit: the admission resumes on the
// activation root, and anything else the head holds is still value held
// before position 0.

/// The first faucet claim's admission, locally accepted for `fx`'s witness at
/// `position` on the activation root, naming `operation`.
fn held_first_claim(
    fx: &FaucetFixture,
    kind: PendingAdmissionKind,
    position: u64,
    operation: &Operation,
) -> PendingEconomicAdmission {
    PendingEconomicAdmission::prepared(
        kind,
        position,
        dsm::economic::tree::empty_economic_root(),
        dsm::economic::admission::dsm_operation_digest(&operation.to_bytes()),
    )
    .into_locally_accepted(dsm::economic::admission::AcceptedAdmissionCoords {
        post_economic_root: fx.post_root,
        accepted_substrate_addr: SUBSTRATE_ADDR,
        admission_manifest_addr: manifest_for(&fx.op, &fx.witness)
            .addr()
            .expect("addressable"),
        substrate: match kind {
            PendingAdmissionKind::OfflineLoad { .. }
            | PendingAdmissionKind::OfflineUnload { .. } => {
                dsm::economic::admission::AcceptedSubstrateCoords::OfflineBoundary
            }
            _ => dsm::economic::admission::AcceptedSubstrateCoords::Successor {
                c_dsm_plus: C_DSM_PLUS,
                embedded_parent: EMBEDDED_PARENT,
            },
        },
    })
    .expect("prepared -> accepted")
}

/// The trader's head as it reloads: `balances`, `allocations`, and the
/// admission in flight. `restore` takes the root the device persisted with the
/// fields; it is computed here, independently, over the leaves those fields
/// hold: the device's own relationship at `h_0` and, with allocations, the
/// one offline account a load leaves.
fn head_of(
    genesis: [u8; 32],
    fx: &FaucetFixture,
    balances: &[([u8; 32], u64)],
    allocations: &[([u8; 32], u64)],
    pending: Option<PendingEconomicAdmission>,
) -> dsm::types::device_state::RealizedHead {
    use dsm::core::bilateral_transaction_manager::{compute_smt_key, initial_chain_tip_from_device_ids};
    let accounts: std::collections::BTreeMap<
        [u8; 32],
        dsm::types::offline_account::OfflineAccount,
    > = Some(allocations)
        .filter(|held| !held.is_empty())
        .map(|held| {
            (
                [0xB0; 32],
                dsm::types::offline_account::OfflineAccount::restore(
                    held.iter().copied().collect(),
                    // Nothing received offline.
                    std::collections::BTreeMap::new(),
                    0,
                    [0x01; 32],
                    Some([0x0F; 32]),
                ),
            )
        })
        .into_iter()
        .collect();
    let stored_root = *dsm::merkle::sparse_merkle_tree::SparseMerkleTree::from_leaves(
        std::iter::once((
            compute_smt_key(dev(), dev()),
            initial_chain_tip_from_device_ids(dev(), dev()),
        ))
        .chain(accounts.iter().map(|(bundle, account)| {
            (
                dsm::types::offline_account::offline_account_leaf_key(bundle),
                account.root(),
            )
        })),
    )
    .root();
    dsm::types::device_state::DeviceState::restore(
        genesis,
        *dev(),
        fx.pk.clone(),
        None,
        balances.iter().copied().collect(),
        Vec::new(),
        std::collections::BTreeMap::new(),
        accounts,
        pending,
        stored_root,
    )
    .expect("the head reloads")
}

fn era_payout() -> ([u8; 32], u64) {
    (
        dsm::core::token::token_state_manager::era_policy_commit(),
        dsm::economic::native_reserve::ERA_FAUCET_PAYOUT,
    )
}

/// A first claim held after its advance: the head holds the claim's own
/// credit and nothing else. Read off the head as it stands, that credit is
/// value held before position 0 and activation refuses; at the activation
/// point the device held nothing, and the admission resumes on the activation
/// root.
#[test]
fn a_held_first_admission_resumes_on_the_activation_root() {
    let fx = faucet_fixture(1);
    let pending = held_first_claim(&fx, PendingAdmissionKind::DsmBacked, 1, &fx.op);
    let head = head_of(g(), &fx, &[era_payout()], &[], Some(pending));

    let as_it_stands = EconomicActivationSnapshot {
        online_balances_empty: head.balances_snapshot().is_empty(),
        outstanding_offline_allocation: head.holds_offline_value(),
    };
    activate(as_it_stands).expect_err("the head as it stands carries the held credit");

    let snapshot = EconomicActivationSnapshot::before_first_admission(&head, &fx.witness)
        .expect("the activation point is readable");
    assert_eq!(snapshot, EconomicActivationSnapshot::fresh());
    let root = activate(snapshot).expect("nothing was held at the activation point");
    assert_eq!(root.economic_position(), 0);
    assert_eq!(
        root.economic_root(),
        dsm::economic::tree::empty_economic_root()
    );
}

/// No self-rooting through a held first admission: whatever the head holds
/// that the first admission did not credit — more of the same asset, another
/// asset, an outstanding allocation — was held at the activation point, and
/// activation refuses it exactly as it refuses a device with nothing pending.
#[test]
fn value_the_first_admission_did_not_credit_still_blocks_activation() {
    let fx = faucet_fixture(1);
    let (era, payout) = era_payout();
    type Holdings = (&'static str, Vec<([u8; 32], u64)>, Vec<([u8; 32], u64)>);
    let cases: [Holdings; 3] = [
        (
            "more of the credited asset",
            vec![(era, payout + 1)],
            vec![],
        ),
        (
            "another asset",
            vec![(era, payout), ([0x7A; 32], 7)],
            vec![],
        ),
        (
            "an outstanding allocation",
            vec![(era, payout)],
            vec![([0x7B; 32], 5)],
        ),
    ];
    for (name, balances, allocations) in cases {
        let pending = held_first_claim(&fx, PendingAdmissionKind::DsmBacked, 1, &fx.op);
        let head = head_of(g(), &fx, &balances, &allocations, Some(pending));
        let snapshot = match EconomicActivationSnapshot::before_first_admission(&head, &fx.witness)
        {
            Ok(snapshot) => snapshot,
            Err(e) => panic!("{name}: the activation point is readable: {e}"),
        };
        assert_ne!(
            snapshot,
            EconomicActivationSnapshot::fresh(),
            "{name}: held at the activation point"
        );
        let refused =
            activate(snapshot).expect_err("value held at the activation point blocks activation");
        assert_eq!(refused.snapshot, snapshot, "{name}");
    }
}

/// The activation point is read only through the pending first admission's
/// own witness, from the head that carries it.
#[test]
fn the_activation_point_is_read_only_through_the_first_admissions_own_witness() {
    use dsm::economic::lineage::ActivationPointUnreadable;
    let fx = faucet_fixture(1);
    let (era, _) = era_payout();
    let read = |head: &dsm::types::device_state::DeviceState| {
        EconomicActivationSnapshot::before_first_admission(head, &fx.witness)
    };

    // Nothing pending: the head is its own activation point.
    assert_eq!(
        read(&head_of(g(), &fx, &[era_payout()], &[], None)),
        Err(ActivationPointUnreadable::NothingPending)
    );

    // Not a first admission: a later position, or a kind no first admission has.
    for (kind, position) in [
        (PendingAdmissionKind::DsmBacked, 2),
        (
            PendingAdmissionKind::OfflineLoad {
                asset_policy_commit: era,
            },
            1,
        ),
    ] {
        let pending = held_first_claim(&fx, kind, position, &fx.op);
        assert_eq!(
            read(&head_of(g(), &fx, &[era_payout()], &[], Some(pending))),
            Err(ActivationPointUnreadable::NotAFirstAdmission {
                economic_position: position
            })
        );
    }

    // The witness of another operation than the one pending.
    let other = Operation::FaucetClaim {
        reserve_id: *reserve_genesis().reserve_id(),
        generation: 2,
    };
    let pending = held_first_claim(&fx, PendingAdmissionKind::DsmBacked, 1, &other);
    assert_eq!(
        read(&head_of(g(), &fx, &[era_payout()], &[], Some(pending))),
        Err(ActivationPointUnreadable::WitnessOfAnotherTransition)
    );

    // Another identity's head: the witness's leaves are keyed to this
    // trader's genesis, so they do not verify under another's.
    let pending = held_first_claim(&fx, PendingAdmissionKind::DsmBacked, 1, &fx.op);
    assert!(matches!(
        read(&head_of(
            [0x12; 32],
            &fx,
            &[era_payout()],
            &[],
            Some(pending)
        )),
        Err(ActivationPointUnreadable::WitnessDoesNotVerify(..))
    ));

    // A head that does not hold the credit its pending admission made.
    let pending = held_first_claim(&fx, PendingAdmissionKind::DsmBacked, 1, &fx.op);
    assert_eq!(
        read(&head_of(g(), &fx, &[], &[], Some(pending))),
        Err(ActivationPointUnreadable::CreditNotOnHead { policy_commit: era })
    );
}

// ── Offline boundaries: a load and an unload, admitted ────────────────────

/// One boundary taken by the device head and admitted after `previous`: its
/// body, its write set against the economic tree, and the registration that
/// names them.
struct AdmittedBoundary {
    outcome: dsm::types::device_state::OfflineBoundaryOutcome,
    verified: dsm::economic::offline_boundary::VerifiedOfflineBoundary,
    evidence_addr: [u8; 32],
    witness: EconomicTransitionWitness,
}

/// The trader's board in software: the anchor-core appliance on a chip with a
/// resident Ed25519 key and the SPHINCS+ partition key, born for the trader, so
/// each load and unload is the board's signed advance (DSM Amendment A39).
mod soft_board {
    use anchor_core::tropic::{PartitionError, PartitionSig, Tropic, TropicError};
    use ed25519_dalek::{Signer, SigningKey};
    use std::cell::Cell;
    use std::rc::Rc;

    pub const H0: u32 = 32;

    pub struct Chip {
        pub counter: Rc<Cell<u32>>,
        pub resident: SigningKey,
    }

    impl Tropic for Chip {
        fn counter_get(&mut self) -> Result<u32, TropicError> {
            Ok(self.counter.get())
        }
        fn counter_update(&mut self) -> Result<(), TropicError> {
            let h = self.counter.get();
            self.counter
                .set(h.checked_sub(1).ok_or(TropicError::CounterExhausted)?);
            Ok(())
        }
        fn chip_sign(&mut self, message: &[u8; 32]) -> Result<Vec<u8>, TropicError> {
            Ok(self.resident.sign(message).to_bytes().to_vec())
        }
        fn chip_signature_holds(
            &self,
            pk_chip: &[u8],
            message: &[u8; 32],
            signature: &[u8],
        ) -> bool {
            matches!(
                (<[u8; 32]>::try_from(pk_chip), <[u8; 64]>::try_from(signature)),
                (Ok(key), Ok(signature)) if matches!(
                    ed25519_dalek::VerifyingKey::from_bytes(&key).and_then(|key| key
                        .verify_strict(message, &ed25519_dalek::Signature::from_bytes(&signature))),
                    Ok(())
                )
            )
        }
        fn close_birth(&mut self) -> Result<(), TropicError> {
            Ok(())
        }
        fn set_counter_back(&mut self) -> Result<(), TropicError> {
            self.counter.set(H0);
            Ok(())
        }
        fn rehearse_birth(&mut self) -> Vec<anchor_core::try_run::TryStep> {
            vec![anchor_core::try_run::TryStep::new(
                "this software chip's counter reads",
                self.counter_get().map(|_| ()).map_err(|e| format!("{e:?}")),
            )]
        }
        fn challenge_entropy(
            &mut self,
        ) -> Result<anchor_core::tropic::ChallengeEntropy, TropicError> {
            let draw = || {
                <[u8; 32]>::try_from(dsm::crypto::rng::random_bytes(32).as_slice())
                    .map_err(|_short| TropicError::NoEntropy)
            };
            Ok(anchor_core::tropic::ChallengeEntropy {
                board: draw()?,
                chip: draw()?,
            })
        }
    }

    pub struct Partition;

    fn spx(variant: dsm::crypto::sphincs::SphincsVariant, seed: &[u8; 32]) -> (Vec<u8>, Vec<u8>) {
        let kp =
            dsm::crypto::sphincs::generate_keypair_from_seed(variant, seed).expect("a keypair");
        (kp.secret_key.clone(), kp.public_key.clone())
    }

    impl PartitionSig for Partition {
        fn part_keygen(seed: &[u8; 32]) -> Result<(Vec<u8>, Vec<u8>), PartitionError> {
            Ok(spx(dsm::crypto::sphincs::SphincsVariant::SPX128f, seed))
        }
        fn part_sign(sk: &[u8], digest: &[u8; 32]) -> Result<Vec<u8>, PartitionError> {
            Ok(dsm::crypto::sphincs::sign(
                dsm::crypto::sphincs::SphincsVariant::SPX128f,
                sk,
                digest,
            )
            .expect("the partition signs"))
        }
        fn part_verify(pk: &[u8], digest: &[u8; 32], sig: &[u8]) -> bool {
            matches!(
                dsm::crypto::sphincs::verify(dsm::crypto::sphincs::SphincsVariant::SPX128f, pk, digest, sig),
                Ok(valid) if valid
            )
        }
        fn owner_verify(pk_on: &[u8], digest: &[u8; 32], sig: &[u8]) -> bool {
            matches!(
                dsm::crypto::sphincs::verify(dsm::crypto::sphincs::SphincsVariant::SPX256f, pk_on, digest, sig),
                Ok(valid) if valid
            )
        }
        fn owner_keygen(seed: &[u8; 32]) -> Result<(Vec<u8>, Vec<u8>), PartitionError> {
            Ok(spx(dsm::crypto::sphincs::SphincsVariant::SPX256f, seed))
        }
        fn owner_sign(sk: &[u8], digest: &[u8; 32]) -> Result<Vec<u8>, PartitionError> {
            Ok(dsm::crypto::sphincs::sign(
                dsm::crypto::sphincs::SphincsVariant::SPX256f,
                sk,
                digest,
            )
            .expect("the owner signs"))
        }
        /// Releases here are checked by the economic lineage, never by a receiving board.
        fn stamp_keys() -> &'static [anchor_core::stamp::StampKey] {
            &[]
        }
    }
}

/// The trader's board, born for the trader's online key and device.
struct Board {
    app: anchor_core::appliance::Appliance<soft_board::Chip, soft_board::Partition>,
    bundle: [u8; 32],
    anchor: dsm::economic::offline_boundary::BoundaryAnchor,
    /// The frontier the board was born at, where the trader's account opens.
    origin: [u8; 32],
}

impl Board {
    fn born() -> Self {
        let seed =
            |label: &str| blake3::derive_key(&format!("DSM lifecycle board {label}"), &[0x4C; 32]);
        let resident = ed25519_dalek::SigningKey::from_bytes(&seed("resident key"));
        let chip_pk = resident.verifying_key().to_bytes().to_vec();
        let anchor_id = seed("anchor id");
        let born = anchor_core::enrollment::birth::<soft_board::Partition>(
            &anchor_core::enrollment::BirthInputs {
                birth_entropy: &seed("birth entropy"),
                chip_birth_witness: &seed("chip birth witness"),
                host_nonce: &seed("host nonce"),
                device_id: dev(),
                policy_hash: &dsm::types::operations::canonical_offline_bearer_policy().policy_id,
                partition_device_id: &seed("partition device id"),
                anchor_id: &anchor_id,
                chip_pk: &chip_pk,
                online_id_pk: &trader().0,
                partition_key_seed: &seed("partition key seed"),
                enrolled_counter: soft_board::H0,
                genesis_root: &g(),
            },
        )
        .expect("the board is born");
        let anchor = dsm::economic::offline_boundary::BoundaryAnchor {
            anchor_id,
            pk_chip: chip_pk,
            pk_host: born.partition_pk.clone(),
            enrolled_counter: u64::from(soft_board::H0),
            birth_commitment: born.birth_commitment,
        };
        let bundle = born.bundle;
        let origin = born.genesis_frontier;
        let app = anchor_core::appliance::Appliance::new(
            soft_board::Chip {
                counter: std::rc::Rc::new(std::cell::Cell::new(soft_board::H0)),
                resident,
            },
            soft_board::H0,
            anchor_id,
            seed("partition device id"),
            born,
            anchor_core::enrollment::Install::ForGood,
            trader().0.clone(),
        );
        Self {
            app,
            bundle,
            anchor,
            origin,
        }
    }
}

fn boundary(
    board: &mut Board,
    head: &dsm::types::device_state::RealizedHead,
    (kind, amount): (dsm::types::device_state::OfflineBoundaryKind, u64),
    pre_root: [u8; 32],
    tree: &mut EconomicSmt,
    balances: &std::collections::BTreeMap<[u8; 32], u64>,
    position: u64,
) -> AdmittedBoundary {
    use dsm::economic::offline_boundary::{offline_boundary_evidence_addr, OfflineBoundaryBody};
    let era = dsm::core::token::token_state_manager::era_policy_commit();
    // The board signs the boundary at its next counter, as the wallet has it signed.
    let (id, counter, frontier) = head
        .offline_boundary_start(&board.bundle, kind, &era, amount)
        .expect("the boundary's start");
    let (t, challenge) =
        dsm::types::offline_chain::boundary_transition(kind, dev(), &id, &frontier, counter)
            .expect("the boundary's transition");
    let outcome = head
        .cross_offline_boundary(&board.bundle, kind, &era, amount, t.next_root)
        .expect("the head takes the boundary");
    let nonce = board.app.draw_authorization_nonce().expect("a nonce");
    let authorization = anchor_core::appliance::owner_authorization_digest(
        &board.bundle,
        &frontier,
        counter,
        &anchor_core::root_advance::transition_digest(&t.as_transition(), &challenge),
        &outcome.pre_device_root,
        &outcome.post_device_root,
        &nonce,
    );
    let signature = dsm::crypto::sphincs::sign(
        dsm::crypto::sphincs::SphincsVariant::SPX256f,
        &trader().1,
        &authorization,
    )
    .expect("the trader signs");
    board
        .app
        .authorize(&authorization, &signature)
        .expect("authorized");
    board
        .app
        .prepare(
            &t.as_transition(),
            &challenge,
            &outcome.pre_device_root,
            &outcome.post_device_root,
        )
        .expect("the board signs the boundary");
    board.app.commit().expect("committed");
    let mut release = board.app.emit().expect("emitted").clone();
    release.offline_state_proof_before = outcome.offline_state_proofs.parent.clone();
    release.offline_state_proof_after = outcome.offline_state_proofs.child.clone();
    board.app.finalize().expect("finalized");
    let release = anchor_core::proto::encode_release(&release.to_pb());
    // No spends here: the boundary starts from the account as it stands,
    // which is the account its previous boundary left, or the one opened.
    let account = head
        .offline_account(&board.bundle)
        .expect("the account is open");
    let since = match account.funding_chain() {
        None => dsm::economic::offline_boundary::BoundarySince::Opened {
            frontier: account.frontier(),
            counter: account.counter(),
        },
        Some(_) => dsm::economic::offline_boundary::BoundarySince::Previous {
            account_root: account.root(),
        },
    };
    let bytes = OfflineBoundaryBody::of(
        &outcome,
        kind,
        board.bundle,
        era,
        amount,
        dsm::economic::offline_boundary::BoundaryAncestry {
            anchor: board.anchor.clone(),
            since,
            chain: Vec::new(),
        },
        release,
    )
    .expect("body")
    .encode()
    .expect("encode");
    let (verified, exposed) =
        OfflineBoundaryBody::verify(&bytes, &g(), dev(), &trader().0).expect("the body verifies");
    assert!(exposed.is_empty(), "no spends, no exposure");
    let built = dsm::economic::write_set::build_boundary_write_set(
        &dsm::economic::write_set::BoundaryEffect {
            kind,
            asset: era,
            amount,
            boundary_id: outcome.operation_id,
        },
        &g(),
        dev(),
        &dsm::economic::write_set::EconomicPreState::new(balances, position),
        tree,
    )
    .expect("the boundary's write set");
    let witness = EconomicTransitionWitness::new(
        pre_root,
        built.post_root,
        verified.operation_id(),
        verified.operation_digest(),
        built.mutations,
        built.credit_sources,
    )
    .expect("a witness");
    AdmittedBoundary {
        outcome,
        verified,
        evidence_addr: offline_boundary_evidence_addr(&bytes),
        witness,
    }
}

fn validate_boundary(
    fx: &FaucetFixture,
    previous: &dsm::economic::lineage::ValidatedEconomicRoot,
    position: u64,
    b: &AdmittedBoundary,
    witness: &EconomicTransitionWitness,
) -> Result<dsm::economic::lineage::ValidatedAdvance, EconomicValidationError> {
    let manifest = EconomicAdmissionManifest::new(
        [0xA1; 32],
        [0xA2; 32],
        [0xA3; 32],
        AdmissionSubstrate::OfflineBoundary {
            evidence_addr: b.evidence_addr,
        },
        witness.derived_provenance_index(),
    )
    .expect("valid manifest");
    let registered = registered_naming_parent(
        position,
        witness.post_economic_root,
        manifest.addr().expect("addressable"),
        previous.claim_entry(),
    );
    advance_validated(
        previous,
        &registered,
        &manifest,
        witness,
        &AcceptedSubstrate::from_verified_offline_boundary(b.verified, b.evidence_addr),
        &OneTicket {
            envelope: fx.envelope.clone(),
        },
        &g(),
        dev(),
        b"dsm-testnet",
        &fx.pk,
    )
}

/// A load debits the online balance it moves into the offline account; an
/// unload credits it back, funded by exactly the account debit its body
/// proves, and consumes that debit: the same unload cannot fund a second
/// credit, and no other amount, asset or boundary validates.
#[test]
fn an_offline_load_and_unload_advance_the_lineage_and_an_unload_funds_once() {
    use dsm::types::device_state::OfflineBoundaryKind::{Load, Unload};
    use dsm::economic::native_reserve::ERA_FAUCET_PAYOUT;
    let era = dsm::core::token::token_state_manager::era_policy_commit();
    let fx = faucet_fixture(1);
    let manifest = manifest_for(&fx.op, &fx.witness);
    let at_one = run(
        &fx,
        &registered_for(&manifest, 1, fx.post_root),
        &manifest,
        &fx.witness,
        &accepted_for(&fx.op),
    )
    .expect("the faucet claim validates")
    .root;

    let mut tree = EconomicSmt::new();
    let credit = bal(era, ERA_FAUCET_PAYOUT);
    tree.insert(
        credit.leaf_key(&g(), dev()),
        credit.leaf_value().expect("encodable"),
    );
    assert_eq!(tree.root(), at_one.economic_root());
    let mut board = Board::born();
    let head = head_of(g(), &fx, &[(era, ERA_FAUCET_PAYOUT)], &[], None)
        .open_offline_account(&board.bundle, board.origin, 0)
        .expect("the account opens");

    // ── position 2: load 300 ──
    let online = std::collections::BTreeMap::from([(era, ERA_FAUCET_PAYOUT)]);
    let load = boundary(
        &mut board,
        &head,
        (Load, 300),
        at_one.economic_root(),
        &mut tree,
        &online,
        2,
    );
    let at_two = validate_boundary(&fx, &at_one, 2, &load, &load.witness)
        .expect("the load validates")
        .root;
    assert_eq!(
        load.outcome
            .new_device_state
            .offline_allocation(&board.bundle, &era),
        Some(300)
    );

    // ── position 3: unload 100 ──
    let online = std::collections::BTreeMap::from([(era, ERA_FAUCET_PAYOUT - 300)]);
    let after_load = tree.clone();
    let unload = boundary(
        &mut board,
        &load.outcome.new_device_state,
        (Unload, 100),
        at_two.economic_root(),
        &mut tree,
        &online,
        3,
    );
    let at_three =
        validate_boundary(&fx, &at_two, 3, &unload, &unload.witness).expect("the unload validates");
    assert_eq!(at_three.funded.len(), 1, "the unload's credit is funded");
    assert_eq!(at_three.funded[0].amount(), 100);

    // The same unload cannot fund a second credit: its source is consumed.
    let again = dsm::economic::write_set::build_boundary_write_set(
        &dsm::economic::write_set::BoundaryEffect {
            kind: Unload,
            asset: era,
            amount: 100,
            boundary_id: unload.outcome.operation_id,
        },
        &g(),
        dev(),
        &dsm::economic::write_set::EconomicPreState::new(
            &std::collections::BTreeMap::from([(era, ERA_FAUCET_PAYOUT - 200)]),
            4,
        ),
        &mut tree,
    )
    .expect_err("a consumed offline debit funds nothing more");
    assert_eq!(
        again,
        dsm::economic::write_set::WriteSetError::SourceAlreadyConsumed
    );

    // A credit larger than the account debit the body proves is refused.
    let inflated = dsm::economic::write_set::build_boundary_write_set(
        &dsm::economic::write_set::BoundaryEffect {
            kind: Unload,
            asset: era,
            amount: 101,
            boundary_id: unload.outcome.operation_id,
        },
        &g(),
        dev(),
        &dsm::economic::write_set::EconomicPreState::new(&online, 3),
        &mut after_load.clone(),
    )
    .expect("a write set for 101");
    let witness = EconomicTransitionWitness::new(
        at_two.economic_root(),
        inflated.post_root,
        unload.verified.operation_id(),
        unload.verified.operation_digest(),
        inflated.mutations,
        inflated.credit_sources,
    )
    .expect("a witness");
    let refused = validate_boundary(&fx, &at_two, 3, &unload, &witness)
        .expect_err("a credit the offline debit does not fund");
    assert!(
        refused
            .to_string()
            .contains("not exactly the amount it unloads"),
        "{refused}"
    );

    // An unload's write set presented on a load's body is refused.
    let refused = validate_boundary(
        &fx,
        &at_two,
        3,
        &AdmittedBoundary {
            outcome: unload.outcome.clone(),
            verified: load.verified,
            evidence_addr: load.evidence_addr,
            witness: unload.witness.clone(),
        },
        &unload.witness,
    )
    .expect_err("another boundary's body");
    assert!(
        matches!(
            refused,
            EconomicValidationError::OperationDigestMismatch { .. }
        ),
        "{refused}"
    );

    // A witness that names another boundary's identity is refused.
    let renamed = EconomicTransitionWitness::new(
        unload.witness.pre_economic_root,
        unload.witness.post_economic_root,
        load.verified.operation_id(),
        unload.witness.operation_digest,
        unload.witness.mutations.clone(),
        unload.witness.credit_sources.clone(),
    )
    .expect("a witness");
    let refused = validate_boundary(&fx, &at_two, 3, &unload, &renamed)
        .expect_err("another boundary's identity");
    assert!(
        matches!(
            refused,
            EconomicValidationError::OfflineBoundaryIdMismatch { .. }
        ),
        "{refused}"
    );
}

/// The `0x0075` arm on its own, beside the write-set check that stands in
/// front of it: it funds a credit only on an unload's admission, and only
/// with its source recorded as consumed in the same witness.
#[test]
fn an_offline_debit_funds_only_an_unload_and_only_once_recorded() {
    use dsm::economic::provenance::{verify_transition_provenance, ProvenanceContext, ProvenanceError};
    use dsm::types::device_state::OfflineBoundaryKind::{Load, Unload};
    let era = dsm::core::token::token_state_manager::era_policy_commit();
    let fx = faucet_fixture(1);
    let online = std::collections::BTreeMap::from([(era, 500)]);
    let mut board = Board::born();
    let head = head_of(g(), &fx, &[(era, 500)], &[], None)
        .open_offline_account(&board.bundle, board.origin, 0)
        .expect("the account opens");
    let mut tree = EconomicSmt::new();
    let held = bal(era, 500);
    tree.insert(
        held.leaf_key(&g(), dev()),
        held.leaf_value().expect("encodable"),
    );
    let pre_root = tree.root();
    let load = boundary(
        &mut board,
        &head,
        (Load, 300),
        pre_root,
        &mut tree.clone(),
        &online,
        2,
    );
    let after_load = std::collections::BTreeMap::from([(era, 200)]);
    let mut loaded_tree = tree.clone();
    let built = dsm::economic::write_set::build_boundary_write_set(
        &dsm::economic::write_set::BoundaryEffect {
            kind: Load,
            asset: era,
            amount: 300,
            boundary_id: load.outcome.operation_id,
        },
        &g(),
        dev(),
        &dsm::economic::write_set::EconomicPreState::new(&online, 2),
        &mut loaded_tree,
    )
    .expect("the load's write set");
    assert_eq!(built.post_root, load.witness.post_economic_root);
    let unload = boundary(
        &mut board,
        &load.outcome.new_device_state,
        (Unload, 100),
        loaded_tree.root(),
        &mut loaded_tree.clone(),
        &after_load,
        3,
    );
    let ctx = |offline_boundary| ProvenanceContext {
        genesis: &holder().genesis,
        device_id: dev(),
        economic_position: 3,
        network_id: b"dsm-testnet",
        proven_ak: &fx.pk,
        canonical_storage_set_id: canonical_set_id(),
        substrate_b_pair: None,
        verified_operation: None,
        offline_boundary,
    };
    let resolver = OneTicket {
        envelope: fx.envelope.clone(),
    };
    verify_transition_provenance(&unload.witness, &resolver, &ctx(Some(&unload.verified)))
        .expect("the unload's own debit funds its credit");
    // On a load's substrate the same credit has no offline debit to fund it.
    assert_eq!(
        verify_transition_provenance(&unload.witness, &resolver, &ctx(Some(&load.verified))),
        Err(ProvenanceError::NotAnOfflineUnload)
    );
    assert_eq!(
        verify_transition_provenance(&unload.witness, &resolver, &ctx(None)),
        Err(ProvenanceError::NotAnOfflineUnload)
    );
    // The credit without the consumption of its source is not funded once.
    let credit_only: Vec<EconomicLeafMutation> = unload
        .witness
        .mutations
        .iter()
        .filter(|m| matches!(m.post_state, Some(EconomicLeafState::Balance(_))))
        .cloned()
        .collect();
    let witness = EconomicTransitionWitness::new(
        unload.witness.pre_economic_root,
        unload.witness.post_economic_root,
        unload.witness.economic_operation_id,
        unload.witness.operation_digest,
        credit_only,
        vec![CreditSource::OfflineBoundaryDebit(
            dsm::economic::credit::CreditSourceOfflineBoundaryDebit {
                credit_mutation_index: 0,
            },
        )],
    )
    .expect("a witness");
    assert!(matches!(
        verify_transition_provenance(&witness, &resolver, &ctx(Some(&unload.verified))),
        Err(ProvenanceError::SourceNotRecordedAsConsumed { .. })
    ));
}

// ── Amendment A46: one payer step, a transfer debit, as fixed bytes ─────────
//
// The proof of a register step (research/leanvm, `vault_step::econ`) states
// what this file's `advance_validated` and the constructors before it check.
// Its reference is pinned to the bytes below: a faucet claim at position 1
// (its fields prefixed `first_`, with the reserve release that funds it),
// then signed transfers at positions 2 and 3 (the second's fields prefixed
// `next_`), each object as a peer reads it, and every digest Core derives on
// the way. Keys come from a seed and signing is
// deterministic, so the bytes do not change unless an encoding does.

const DEBIT_STEP_VECTOR: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/vectors/economic_debit_step.bin"
);

/// The vector's container: each field its name's length, its name, its length
/// as four big-endian bytes, its bytes.
fn put(out: &mut Vec<u8>, name: &str, bytes: &[u8]) {
    out.push(u8::try_from(name.len()).expect("a short name"));
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(&u32::try_from(bytes.len()).expect("fits").to_be_bytes());
    out.extend_from_slice(bytes);
}

fn debit_step_vector() -> Vec<u8> {
    register_vector(3)
}

const ONLINE_CHECKED_VECTOR: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/vectors/economic_debit_online_checked.bin"
);

/// The authority policy an online transfer may declare: `OnlineChecked`, which Core's classifier takes as an online
/// transfer with a debit write set (its tail is 74 bytes after the signature, the cleared operation 287 bytes).
fn online_checked_policy() -> dsm::types::operations::AuthorityPolicy {
    dsm::types::operations::AuthorityPolicy {
        mode: dsm::types::operations::AuthorityMode::OnlineChecked,
        policy_id: [0x51; 32],
        anchor_set_id: [0x52; 32],
    }
}

/// The faucet claim at 1, then at 2 a transfer declaring the `OnlineChecked` authority policy: a valid debit step
/// (`DebitOnly`), which no peer credit can consume (a funding source has no authority policy).
fn online_checked_vector() -> Vec<u8> {
    register_vector_with(2, Some(online_checked_policy()))
}

/// The debit vector's register through position `last`: the faucet claim at 1, the two pinned transfers at 2 and 3,
/// and from 4 on a transfer of 1 a position, its fields prefixed `p{q}_`. Through 3 it is the pinned vector.
fn register_vector(last: u64) -> Vec<u8> {
    register_vector_with(last, None)
}

/// As [`register_vector`], the transfer at position 2 declaring `policy_2`.
fn register_vector_with(
    last: u64,
    policy_2: Option<dsm::types::operations::AuthorityPolicy>,
) -> Vec<u8> {
    use dsm::common::domain_tags::TAG_DSM_ECONOMIC_TRANSITION_WITNESS_OBJ;
    use dsm::core::identity::directory::DirectoryEntry;
    use dsm::economic::admission::{dsm_economic_operation_id, dsm_operation_digest};
    use dsm::economic::authority_evidence::{authority_evidence_addr, verify_authority_evidence};
    use dsm::economic::claim::EconomicRootClaimBody;
    use dsm::economic::claim_envelope::{decode_registered_economic_claim, sign_economic_root_claim};
    use dsm::economic::decode::{decode_admission_manifest, decode_transition_witness};
    use dsm::economic::native_reserve::ERA_FAUCET_PAYOUT;
    use dsm::economic::successor_evidence::substrate_signing_digest;
    use dsm::storage_object::immutable_inner;

    let (pk, sk) = trader().clone();
    let era = dsm::core::token::token_state_manager::era_policy_commit();

    let fx = faucet_fixture(1);
    let ticket = OneTicket {
        envelope: fx.envelope.clone(),
    };
    let entry = DirectoryEntry::decode(&holder().directory_entry).expect("the directory entry");
    let authority = entry.body.authority_evidence.clone();
    let authority_position = entry.body.authority_position;
    let facts = verify_authority_evidence(&authority, &g(), dev(), &authority_position)
        .expect("the authority evidence proves the key");
    assert_eq!(facts.proven_ak, pk);
    assert_eq!(facts.network_id, b"dsm-testnet");

    // Position 1: the faucet claim, every object as the claimant's software
    // makes it, validated from the activation root.
    let first_successor = successor_evidence(&fx.op, &ENTROPY);
    let first_c_plus = c_dsm_plus(&fx.op);
    let first_witness_bytes = fx.witness.encode().expect("encodable");
    let first_witness_addr = immutable_inner(
        TAG_DSM_ECONOMIC_TRANSITION_WITNESS_OBJ,
        &first_witness_bytes,
    );
    let first_manifest = EconomicAdmissionManifest::new(
        authority_position,
        first_witness_addr,
        authority_evidence_addr(&authority),
        AdmissionSubstrate::DsmSuccessor {
            evidence_addr: successor_evidence_addr(&first_successor),
        },
        fx.witness.derived_provenance_index(),
    )
    .expect("a manifest");
    let first_manifest_bytes = first_manifest.encode().expect("encodable");
    let first_body = EconomicRootClaimBody::new(
        g(),
        *dev(),
        1,
        fx.post_root,
        first_manifest.addr().expect("addressable"),
        canonical_set_id(),
        dsm::ccb::genesis::sigalg::SPHINCS_PLUS_SPX256F,
        &pk,
        atta(),
        dsm::economic::lineage::activation_parent(),
    )
    .expect("a claim body");
    let first_claim = sign_economic_root_claim(&first_body, &sk).expect("sign");
    let first_registered = RegisteredEconomicRoot::from_verified_single_root(
        decode_registered_economic_claim(&first_claim)
            .expect("decodes")
            .single_root()
            .expect("a single-root claim"),
    );
    assert_eq!(
        decode_admission_manifest(&first_manifest_bytes).expect("decodes"),
        first_manifest
    );
    let first = advance_validated(
        &activate(EconomicActivationSnapshot::fresh()).expect("fresh"),
        &first_registered,
        &first_manifest,
        &decode_transition_witness(&first_witness_bytes).expect("decodes"),
        &accepted_over(&first_successor),
        &ticket,
        &g(),
        dev(),
        b"dsm-testnet",
        &facts.proven_ak,
    )
    .expect("position 1 validates");
    assert_eq!(first.root.economic_position(), 1);
    assert_eq!(first.root.economic_root(), fx.post_root);
    assert_eq!(first.funded.len(), 1);
    // The reserve the release succeeds, and the state it installs.
    let mut reserve =
        dsm::economic::native_reserve::ReserveLineage::from_genesis(&reserve_genesis())
            .expect("R_0");
    let reserve_root = reserve
        .establish(&fx.envelope)
        .expect("generation 1 succeeds R_0")
        .state()
        .root();

    // Positions 2 and 3: transfers the trader signs, as a sender's software
    // does, each validated from the state the one before it left.
    let mut tree = EconomicSmt::new();
    let key = bal(era, ERA_FAUCET_PAYOUT).leaf_key(&g(), dev());
    tree.insert(
        key,
        bal(era, ERA_FAUCET_PAYOUT).leaf_value().expect("encodable"),
    );
    assert_eq!(tree.root(), fx.post_root);

    let mut out = Vec::new();
    put(&mut out, "network", b"dsm-testnet");
    put(&mut out, "genesis", &g());
    put(&mut out, "device", dev());
    put(&mut out, "storage_set_id", &canonical_set_id());
    put(&mut out, "position_prev", &1u64.to_be_bytes());
    put(&mut out, "root_prev", &fx.post_root);
    put(&mut out, "authority", &authority);
    {
        let mut put = |name: &str, bytes: &[u8]| put(&mut out, &format!("first_{name}"), bytes);
        put("claim", &first_claim);
        put("manifest", &first_manifest_bytes);
        put("witness", &first_witness_bytes);
        put("successor", &first_successor);
        put("release", &fx.envelope);
        put("root", &fx.post_root);
        put("claim_ref", &first_registered.claim_ref());
        put(
            "claim_entry_digest",
            &dsm::storage_cell::entry_digest(&first_claim),
        );
        put(
            "claim_sign_digest",
            &first_body.signing_digest().expect("signable"),
        );
        put(
            "manifest_addr",
            &first_manifest.addr().expect("addressable"),
        );
        put("witness_addr", &first_witness_addr);
        put("successor_addr", &successor_evidence_addr(&first_successor));
        put("operation", &fx.op.to_bytes());
        put("operation_digest", &dsm_operation_digest(&fx.op.to_bytes()));
        put("c_dsm_plus", &first_c_plus);
        put(
            "operation_id",
            &dsm_economic_operation_id(&g(), dev(), &first_c_plus),
        );
        put(
            "substrate_sign_digest",
            &substrate_signing_digest(
                &g(),
                dev(),
                &first_c_plus,
                &dsm_operation_digest(&fx.op.to_bytes()),
            ),
        );
        put(
            "release_addr",
            &dsm::economic::native_reserve::release_evidence_addr(&fx.envelope),
        );
        put("reserve_id", reserve_genesis().reserve_id());
        put("reserve_root_prev", &reserve_genesis().root());
        put("reserve_root", &reserve_root);
        put("amount", &ERA_FAUCET_PAYOUT.to_be_bytes());
    }

    let mut previous = first.root;
    let mut balance = ERA_FAUCET_PAYOUT;
    // The second step's fields carry the prefix `next_`.
    let mut steps: Vec<(u64, String, u64, u8, Vec<u8>)> = vec![
        (2, String::new(), 0x0A0B, 0x33, vec![7; 32]),
        (3, "next_".to_string(), 0x0105, 0x44, vec![8; 32]),
    ];
    for q in 4..=last {
        steps.push((
            q,
            format!("p{q}_"),
            1,
            0x44,
            [[0x4E; 24].as_slice(), &q.to_be_bytes()].concat(),
        ));
    }
    steps.truncate(usize::try_from(last.saturating_sub(1)).expect("a position count"));
    for (position, prefix, sent, to, nonce) in steps {
        let unsigned = Operation::Transfer {
            to_device_id: vec![to; 32],
            to_genesis: [0x6E; 32],
            amount: Balance::amount(sent),
            policy_commit: era,
            token_policy: dsm::core::token::era_policy::era_policy_bytes().to_vec(),
            terms_commitment: dsm::types::operations::TransferTerms {
                token_id: b"ERA".to_vec(),
                nonce,
                mode: TransactionMode::Unilateral,
                memo: String::new(),
                salt: vec![0x5A; 32],
            }
            .commitment(),
            signature: Vec::new(),
            authority_policy: if position == 2 {
                policy_2.clone()
            } else {
                None
            },
        };
        let canonical = unsigned.to_bytes();
        let op = Operation::decode_and_bind_signed(
            &canonical,
            &dsm::crypto::sphincs::sphincs_sign(&sk, &canonical).expect("signs"),
            &pk,
        )
        .expect("the signature binds");
        let op_bytes = op.to_bytes();

        let root_before = tree.root();
        let before = bal(era, balance);
        let after = bal(era, balance - sent);
        let mutation = EconomicLeafMutation::new(
            Some(before),
            Some(after.clone()),
            tree.siblings(&key).to_vec(),
        )
        .expect("well-formed");
        tree.insert(key, after.leaf_value().expect("encodable"));
        let post_root = tree.root();
        balance -= sent;

        let successor = successor_evidence(&op, &ENTROPY);
        let c_plus = c_dsm_plus(&op);
        let operation_id = dsm_economic_operation_id(&g(), dev(), &c_plus);
        let operation_digest = dsm_operation_digest(&op_bytes);
        let witness = EconomicTransitionWitness::new(
            root_before,
            post_root,
            operation_id,
            operation_digest,
            vec![mutation],
            Vec::new(),
        )
        .expect("a witness");
        let witness_bytes = witness.encode().expect("encodable");
        let witness_addr = immutable_inner(TAG_DSM_ECONOMIC_TRANSITION_WITNESS_OBJ, &witness_bytes);
        let manifest = EconomicAdmissionManifest::new(
            authority_position,
            witness_addr,
            authority_evidence_addr(&authority),
            AdmissionSubstrate::DsmSuccessor {
                evidence_addr: successor_evidence_addr(&successor),
            },
            witness.derived_provenance_index(),
        )
        .expect("a manifest");
        let manifest_bytes = manifest.encode().expect("encodable");
        let body = EconomicRootClaimBody::new(
            g(),
            *dev(),
            position,
            post_root,
            manifest.addr().expect("addressable"),
            canonical_set_id(),
            dsm::ccb::genesis::sigalg::SPHINCS_PLUS_SPX256F,
            &pk,
            atta(),
            previous.claim_entry(),
        )
        .expect("a claim body");
        let claim = sign_economic_root_claim(&body, &sk).expect("sign");

        // What a peer does with these bytes, then the step itself.
        let verified = decode_registered_economic_claim(&claim).expect("decodes");
        let registered = RegisteredEconomicRoot::from_verified_single_root(
            verified.single_root().expect("a single-root claim"),
        );
        assert_eq!(
            decode_admission_manifest(&manifest_bytes).expect("decodes"),
            manifest
        );
        let read_witness = decode_transition_witness(&witness_bytes).expect("decodes");
        if position == 3 {
            // The claim two back, a real signed claim of this device, named
            // as the parent: refused.
            let stale_body = EconomicRootClaimBody::new(
                g(),
                *dev(),
                position,
                post_root,
                manifest.addr().expect("addressable"),
                canonical_set_id(),
                dsm::ccb::genesis::sigalg::SPHINCS_PLUS_SPX256F,
                &pk,
                atta(),
                first_registered.claim_entry(),
            )
            .expect("a claim body");
            let stale = RegisteredEconomicRoot::from_verified_single_root(
                decode_registered_economic_claim(
                    &sign_economic_root_claim(&stale_body, &sk).expect("sign"),
                )
                .expect("decodes")
                .single_root()
                .expect("a single-root claim"),
            );
            assert!(matches!(
                advance_validated(
                    &previous,
                    &stale,
                    &manifest,
                    &read_witness,
                    &accepted_over(&successor),
                    &ticket,
                    &g(),
                    dev(),
                    b"dsm-testnet",
                    &facts.proven_ak,
                ),
                Err(EconomicValidationError::ParentClaimIsNotThePredecessors { .. })
            ));
        }
        let advanced = advance_validated(
            &previous,
            &registered,
            &manifest,
            &read_witness,
            &accepted_over(&successor),
            &ticket,
            &g(),
            dev(),
            b"dsm-testnet",
            &facts.proven_ak,
        )
        .expect("the step validates");
        assert_eq!(advanced.root.economic_position(), position);
        assert_eq!(advanced.root.economic_root(), post_root);
        assert!(advanced.funded.is_empty());
        previous = advanced.root;

        let field = |name: &str| format!("{prefix}{name}");
        let mut put = |name: &str, bytes: &[u8]| put(&mut out, &field(name), bytes);
        put("claim", &claim);
        put("manifest", &manifest_bytes);
        put("witness", &witness_bytes);
        put("successor", &successor);
        // What Core derived from them.
        put("root", &post_root);
        put("claim_ref", &registered.claim_ref());
        put(
            "claim_entry_digest",
            &dsm::storage_cell::entry_digest(&claim),
        );
        put(
            "claim_sign_digest",
            &body.signing_digest().expect("signable"),
        );
        put("manifest_addr", &manifest.addr().expect("addressable"));
        put("witness_addr", &witness_addr);
        put("authority_addr", &authority_evidence_addr(&authority));
        put("authority_position", &authority_position);
        put("successor_addr", &successor_evidence_addr(&successor));
        put("operation_digest", &operation_digest);
        put(
            "cleared_operation_digest",
            &dsm_operation_digest(&op.with_cleared_signature().to_bytes()),
        );
        put("c_dsm_plus", &c_plus);
        put("operation_id", &operation_id);
        put(
            "substrate_sign_digest",
            &substrate_signing_digest(&g(), dev(), &c_plus, &operation_digest),
        );
        put("ak", &pk);
        put("policy_commit", &era);
        put("amount", &sent.to_be_bytes());
        put("to_device", &[to; 32]);
        put("to_genesis", &[0x6E; 32]);
    }
    out
}

/// A longer register is the pinned vector and more: its first bytes are the pinned vector's. With
/// `DSM_REGISTER_POSITIONS=n` set, the register through position `n` is written beside the build's other test output,
/// for the research benchmark; it is never kept in the tree.
#[test]
fn a_longer_register_extends_the_pinned_vector() {
    let pinned = debit_step_vector();
    let longer = register_vector(5);
    assert_eq!(
        &longer[..pinned.len()],
        pinned.as_slice(),
        "positions 1 to 3 as pinned"
    );
    assert!(longer.len() > pinned.len(), "positions 4 and 5 follow");
    if let Ok(n) = std::env::var("DSM_REGISTER_POSITIONS") {
        let n: u64 = n.parse().expect("DSM_REGISTER_POSITIONS is a position");
        let path = format!("{}/economic_register_{n}.bin", env!("CARGO_TARGET_TMPDIR"));
        std::fs::write(&path, register_vector(n)).expect("the build's test directory is writable");
        eprintln!("the register through position {n} is in {path}");
    }
}

#[test]
fn an_online_checked_transfer_debit_is_the_vector_the_step_proof_is_pinned_to() {
    let made = online_checked_vector();
    // The same register as the pinned debit vector up to the transfer at 2, which carries the policy's tail.
    let fields = |v: &[u8]| -> Vec<(String, Vec<u8>)> {
        let mut out = Vec::new();
        let mut at = 0;
        while at < v.len() {
            let n = usize::from(v[at]);
            let name = String::from_utf8(v[at + 1..at + 1 + n].to_vec()).expect("a name");
            let len = u32::from_be_bytes(v[at + 1 + n..at + 5 + n].try_into().expect("four bytes"))
                as usize;
            out.push((name, v[at + 5 + n..at + 5 + n + len].to_vec()));
            at += 5 + n + len;
        }
        out
    };
    let pinned = fields(&debit_step_vector());
    let online = fields(&made);
    let first = |f: &[(String, Vec<u8>)]| {
        f.iter()
            .filter(|(n, _)| n.starts_with("first_"))
            .cloned()
            .collect::<Vec<_>>()
    };
    assert_eq!(
        first(&online),
        first(&pinned),
        "the faucet claim at 1 as pinned"
    );
    let cleared = &online
        .iter()
        .find(|(n, _)| n == "cleared_operation_digest")
        .expect("the step at 2")
        .1;
    let pinned_cleared = &pinned
        .iter()
        .find(|(n, _)| n == "cleared_operation_digest")
        .expect("the step at 2")
        .1;
    assert_ne!(
        cleared, pinned_cleared,
        "the policy's tail is in the cleared operation"
    );
    let found = match std::fs::read(ONLINE_CHECKED_VECTOR) {
        Ok(kept) if kept == made => return,
        Ok(kept) => format!("holds {} other bytes", kept.len()),
        Err(e) => format!("cannot be read ({e})"),
    };
    let fresh = concat!(
        env!("CARGO_TARGET_TMPDIR"),
        "/economic_debit_online_checked.bin"
    );
    std::fs::write(fresh, &made).expect("the build's test directory is writable");
    panic!(
        "tests/vectors/economic_debit_online_checked.bin {found}: an encoding or a derivation moved. This build's {} \
         bytes are in {fresh}",
        made.len()
    );
}

#[test]
fn a_transfer_debit_step_is_the_vector_the_step_proof_is_pinned_to() {
    let made = debit_step_vector();
    let found = match std::fs::read(DEBIT_STEP_VECTOR) {
        Ok(kept) if kept == made => return,
        Ok(kept) => format!("holds {} other bytes", kept.len()),
        Err(e) => format!("cannot be read ({e})"),
    };
    // The bytes as this build makes them, beside the build's other test
    // output, for whoever changed an encoding to compare and to keep.
    let fresh = concat!(env!("CARGO_TARGET_TMPDIR"), "/economic_debit_step.bin");
    std::fs::write(fresh, &made).expect("the build's test directory is writable");
    panic!(
        "tests/vectors/economic_debit_step.bin {found}: an encoding or a derivation \
         moved, and the step proof's reference (research/leanvm, vault_step::econ) \
         moves with it. This build's {} bytes are in {fresh}",
        made.len()
    );
}
