// SPDX-License-Identifier: Apache-2.0

//! Counterfeit value offered to a receiver that has never seen the payer.
//!
//! A payer runs software it compiled itself. It can build a step the rules do
//! not allow, sign it with its real key, publish its evidence and register its
//! claim, and the storage nodes take it: they store, they do not validate. What
//! stops the value is the receiver's own validation (DSM Amendment A14): the
//! offered step from its own parent, and each credit's source by the source's
//! own step, a real online debit.
//! These tests build each counterfeit with the producer's own
//! builders, as modified software would, publish it to the network's storage
//! nodes, and ask a device that holds nothing of the payer.
//!
//! A receiver takes a payer's step only with the proof of it (DSM Amendment
//! A47). The payer's software tries to make one of each counterfeit, over its
//! own real history: a step the rules do not allow has none, each test says
//! which rule the prover refuses it for, and the receiver, finding none,
//! refuses the step.

use serial_test::serial;

use crate::economic_fixtures::NETWORK;
use crate::sdk::economic_admission_flow::{
    authority_material, build_dsm_admission, producer_tree_and_pre_state,
    validated_root_or_activate, DsmAdmissionParts,
};
use crate::storage::client_db;
use crate::test_support::two_device::{Pair, TestDevice};
use dsm::common::domain_tags::{
    TAG_DSM_ECONOMIC_ADMISSION_MANIFEST, TAG_DSM_ECONOMIC_AUTHORITY_EVIDENCE,
    TAG_DSM_ECONOMIC_SUCCESSOR_EVIDENCE, TAG_DSM_ECONOMIC_TRANSITION_WITNESS_OBJ,
    TAG_DSM_PEER_TRANSFER_ACCEPTANCE,
};
use dsm::economic::provenance::{PeerLineageFailure, ValidatedPeerTransition};
use dsm::economic::write_set::CreditSourceFacts;
use dsm::types::device_state::RelationshipChainState;
use dsm::types::operations::Operation;

/// `payer`'s step at `position`, as the entered device's provenance checks
/// validate it from its own frontier for the payer.
async fn verify(
    payer: &TestDevice,
    position: u64,
) -> Result<ValidatedPeerTransition, PeerLineageFailure> {
    let (genesis, devid) = (payer.genesis, payer.device_id);
    let handle = tokio::runtime::Handle::current();
    tokio::task::spawn_blocking(move || {
        use dsm::economic::provenance::ProvenanceResolver;
        let set = crate::sdk::storage_set::canonical_set(NETWORK).expect("canonical set");
        crate::sdk::economic_registers::LiveRegisterResolver {
            set: &set,
            runtime: handle,
            expected_network_id: NETWORK.to_vec(),
            checkpoint: crate::sdk::native_reserve::Checkpoint::Sealed,
        }
        .validated_peer_transition(&genesis, &devid, position)
    })
    .await
    .expect("join")
}

/// ERA base units in one faucet payout.
fn payout() -> u64 {
    dsm::economic::native_reserve::ERA_FAUCET_PAYOUT
}

/// `from`'s online transfer of `amount` ERA to `to`, signed with `from`'s
/// real key as its send signs one.
fn signed_transfer(from: &TestDevice, to: &TestDevice, amount: u64) -> Operation {
    signed_token_transfer(
        from,
        to,
        dsm::core::token::era_policy::era_policy_commit(),
        "ERA",
        amount,
    )
}

/// `own`'s relationship step with `peer` over `operation`.
fn chain_state(
    own: &TestDevice,
    peer: &TestDevice,
    operation: &Operation,
    entropy: u8,
) -> RelationshipChainState {
    own.enter();
    let contact = client_db::get_contact_by_device_id(&peer.device_id)
        .expect("contacts")
        .expect("the peer is a contact");
    RelationshipChainState {
        rel_key: dsm::core::bilateral_transaction_manager::compute_smt_key(
            &own.device_id,
            &peer.device_id,
        ),
        embedded_parent: crate::handlers::app_router_impl::contact_relationship_tip(&contact)
            .expect("the relationship tip"),
        counterparty_devid: peer.device_id,
        operation: operation.clone(),
        entropy: vec![entropy; 32],
        encapsulated_entropy: None,
        entity_sig: None,
        counterparty_sig: None,
    }
}

/// `own`'s step on its own self-loop relationship over `operation`: the
/// relationship a burn or a token creation advances.
fn self_loop_state(own: &TestDevice, operation: &Operation, entropy: u8) -> RelationshipChainState {
    own.enter();
    let rel_key =
        dsm::core::bilateral_transaction_manager::compute_smt_key(&own.device_id, &own.device_id);
    let Some(embedded_parent) = own
        .router()
        .core_sdk
        .device_head()
        .expect("the head")
        .chain_tip(&rel_key)
    else {
        panic!("the self-loop has a tip: the device has advanced it");
    };
    RelationshipChainState {
        rel_key,
        embedded_parent,
        counterparty_devid: own.device_id,
        operation: operation.clone(),
        entropy: vec![entropy; 32],
        encapsulated_entropy: None,
        entity_sig: None,
        counterparty_sig: None,
    }
}

/// Put every artifact of `parts` on the network's set, and register, under
/// `device`'s own key, the claim naming them at `position` along the cell
/// routed from `parent_root`. Asserts the claim is final there: the nodes
/// took a step nobody validated. The claim's exact bytes.
async fn publish_and_register(
    device: &TestDevice,
    position: u64,
    parent_root: &[u8; 32],
    parent_claim: &[u8; 32],
    parts: &DsmAdmissionParts,
) -> Vec<u8> {
    use crate::sdk::economic_registers::{
        register_economic_root, root_cell, root_claim_settlement, RootClaimSettlement,
    };
    device.enter();
    let set = crate::sdk::storage_set::canonical_set(NETWORK).expect("canonical set");
    for (_, bytes, purpose) in &parts.artifacts {
        let namespace = match *purpose {
            "economic-transition-witness" => TAG_DSM_ECONOMIC_TRANSITION_WITNESS_OBJ,
            "economic-admission-manifest" => TAG_DSM_ECONOMIC_ADMISSION_MANIFEST,
            "economic-dsm-successor-evidence" => TAG_DSM_ECONOMIC_SUCCESSOR_EVIDENCE,
            "economic-authority-evidence" => TAG_DSM_ECONOMIC_AUTHORITY_EVIDENCE,
            "peer-transfer-acceptance" => TAG_DSM_PEER_TRANSFER_ACCEPTANCE,
            other => panic!("an artifact this test does not publish: {other}"),
        };
        crate::sdk::storage_io::put_immutable(&set, namespace, bytes)
            .await
            .expect("the artifact is put");
    }
    let profile =
        dsm::economic::register::resolve_root_register_profile(NETWORK).expect("register profile");
    let body = dsm::economic::claim::EconomicRootClaimBody::new(
        device.genesis,
        device.device_id,
        position,
        parts.coords.post_economic_root,
        parts.coords.admission_manifest_addr,
        profile.storage_set_id,
        dsm::ccb::genesis::sigalg::SPHINCS_PLUS_SPX256F,
        &crate::sdk::signing_authority::current_public_key().expect("the AK"),
        crate::sdk::signing_authority::current_att_a().expect("the AttA"),
        *parent_claim,
    )
    .expect("a claim body");
    let claim = dsm::economic::claim_envelope::sign_economic_root_claim(
        &body,
        &crate::sdk::signing_authority::current_secret_key().expect("the AK secret"),
    )
    .expect("the claim is signed");
    let cell = root_cell(
        &set,
        NETWORK,
        &device.genesis,
        &device.device_id,
        position,
        parent_root,
    )
    .expect("the root cell");
    register_economic_root(&set, &cell, &claim)
        .await
        .expect("the claim is written along its route");
    assert_eq!(
        root_claim_settlement(&set, &cell, &claim)
            .await
            .expect("the cell reads"),
        RootClaimSettlement::Final,
        "the counterfeit step at {position} is final at its cell: the nodes did not validate it"
    );
    claim
}

/// `payer`'s first step: a credit of `amount` ERA that names, as its source,
/// `source`'s step at `source_position` — whatever is there. `source` signs
/// the transfer the credit carries; nothing obliges it to have debited it.
async fn counterfeit_credit(
    payer: &TestDevice,
    source: &TestDevice,
    source_position: u64,
    amount: u64,
) -> crate::sdk::econ_proof::engine::RawCredit {
    let transfer = signed_transfer(source, payer, amount);
    payer.enter();
    let core = payer.router().core_sdk.clone();
    let validated = validated_root_or_activate(&core).expect("the payer's activation root");
    assert_eq!(validated.economic_position(), 0, "the payer is new");
    let (mut tree, pre_state) = producer_tree_and_pre_state(&validated).expect("the tree");
    let authority = authority_material(NETWORK, &payer.genesis).expect("authority evidence");
    let bundle = {
        use prost::Message;
        dsm::types::proto::PeerTransferAcceptanceEvidenceV1 {
            transfer_request_bytes: dsm::types::proto::OnlineTransferRequest {
                canonical_operation_bytes: transfer.with_cleared_signature().to_bytes(),
                ..Default::default()
            }
            .encode_to_vec(),
            ..Default::default()
        }
        .encode_to_vec()
    };
    let facts = CreditSourceFacts::PeerDebit {
        peer_genesis: source.genesis,
        peer_devid: source.device_id,
        peer_economic_position: source_position,
        peer_debit_mutation_index: 0,
        acceptance_evidence_addr: dsm::economic::peer_acceptance::acceptance_evidence_addr(&bundle),
    };
    let artifacts = vec![(
        crate::sdk::economic_registers::immutable_object_key(
            TAG_DSM_PEER_TRANSFER_ACCEPTANCE,
            &bundle,
        ),
        bundle,
        "peer-transfer-acceptance",
    )];
    let state = chain_state(payer, source, &transfer, 0x31);
    payer.enter();
    let parts = build_dsm_admission(
        &payer.genesis,
        &payer.device_id,
        &state,
        &transfer,
        &pre_state,
        &mut tree,
        &facts,
        &authority,
        artifacts,
    )
    .expect("the producer's builders build what they are given");
    let claim = publish_and_register(
        payer,
        1,
        &validated.economic_root(),
        &validated.claim_entry(),
        &parts,
    )
    .await;
    let object = |what: &str| {
        parts
            .artifacts
            .iter()
            .find(|(_, _, purpose)| *purpose == what)
            .map(|(_, bytes, _)| bytes.clone())
            .expect("the step has the object")
    };
    crate::sdk::econ_proof::engine::RawCredit {
        genesis: payer.genesis,
        device: payer.device_id,
        position_prev: 0,
        root_prev: validated.economic_root(),
        claim,
        manifest: object("economic-admission-manifest"),
        witness: object("economic-transition-witness"),
        successor: object("economic-dsm-successor-evidence"),
        authority: object("economic-authority-evidence"),
    }
}

/// Why `credit` has no proof with `source`'s faucet claim, the only step the
/// source ever took, as the debit that funds it.
fn unprovable_from_the_faucet_claim(
    credit: &crate::sdk::econ_proof::engine::RawCredit,
    source: &TestDevice,
) -> String {
    use crate::sdk::econ_proof::{engine, history, job};
    source.enter();
    let faucet_at = client_db::economic_lineage::get_admitted_coordinate()
        .expect("read")
        .expect("the source's faucet claim")
        .0;
    let own = job::own_admitted(faucet_at).expect("the faucet claim's objects");
    let step = own.raw_step(NETWORK, source.genesis, source.device_id, faucet_at);
    let mut rec = engine::Recorder::new("counterfeit".into());
    engine::prove_credit(
        credit,
        &step,
        || Err("the source's step is taken as a debit".into()),
        None,
        &history::first(),
        &mut rec,
    )
    .map(drop)
    .expect_err("a credit no debit funds has no proof")
}

/// A source, a counterfeiting payer and a receiver new to both, all on one
/// fleet. The source holds one faucet claim, at position 1, and nothing else.
async fn three_parties() -> (Pair, TestDevice) {
    let p = Pair::boot(100, 0).await;
    let mut c = TestDevice::create("C", 0x0C);
    c.boot(&p.fleet).await;
    c.add_and_establish(&p.b).await;
    p.b.add_and_establish(&c).await;
    c.add_and_establish(&p.a).await;
    p.a.add_and_establish(&c).await;
    (p, c)
}

/// Where [`next_step`] registered the payer's step, and the index in its
/// witness of the mutation whose balance fell: what a payee's locator names.
/// With them, the step's exact objects, which its carry would be proven from.
struct Registered {
    position: u64,
    debit_mutation_index: u32,
    objects: crate::sdk::econ_proof::engine::RawStep,
}

/// `payer`'s next step at its real admitted root: the relationship step
/// `state` over its operation, with the write set `write_set_operation`
/// produces. An honest producer builds the write set from the operation it
/// signs; software that does not can build it from another. Published and
/// registered along the cell routed from that root.
async fn next_step(
    payer: &TestDevice,
    state: RelationshipChainState,
    write_set_operation: &Operation,
) -> Registered {
    payer.enter();
    let core = payer.router().core_sdk.clone();
    let validated = validated_root_or_activate(&core).expect("the payer's admitted root");
    let (tree, pre_state) = producer_tree_and_pre_state(&validated).expect("the tree");
    let parent_claim = validated.claim_entry();
    let over = StatedParent {
        tree,
        pre_state,
        parent_claim,
    };
    step_over(payer, over, state, write_set_operation).await
}

/// The state a payer steps from as it states it: its leaves, its balances and
/// next position, and the claim it names as its parent. An honest one is its
/// admitted root's; software that is not honest states another.
struct StatedParent {
    tree: dsm::economic::tree::EconomicSmt,
    pre_state: crate::sdk::economic_admission_flow::AdmittedPreState,
    parent_claim: [u8; 32],
}

/// [`next_step`] over the state `over`.
async fn step_over(
    payer: &TestDevice,
    over: StatedParent,
    state: RelationshipChainState,
    write_set_operation: &Operation,
) -> Registered {
    use dsm::economic::admission::{
        dsm_economic_operation_id, dsm_operation_digest, AcceptedAdmissionCoords,
        AcceptedSubstrateCoords,
    };
    use dsm::economic::claim::{AdmissionSubstrate, EconomicAdmissionManifest};
    use dsm::storage_object::immutable_inner;
    let operation = &state.operation;
    payer.enter();
    let StatedParent {
        mut tree,
        pre_state,
        parent_claim,
    } = over;
    let authority = authority_material(NETWORK, &payer.genesis).expect("authority evidence");
    let pre_root = tree.root();
    let c_dsm_plus = state.compute_chain_tip();
    let op_bytes = operation.to_bytes();
    let econ_op_id = dsm_economic_operation_id(&payer.genesis, &payer.device_id, &c_dsm_plus);
    let built = dsm::economic::write_set::build_write_set(
        write_set_operation,
        &payer.genesis,
        &payer.device_id,
        &econ_op_id,
        &pre_state.as_write_set_pre_state(),
        &mut tree,
        &CreditSourceFacts::None,
    )
    .expect("the write set of the other operation");
    let debit_mutation_index = built
        .mutations
        .iter()
        .position(|m| {
            m.post_state.as_ref().and_then(|s| s.credit_amount())
                < m.pre_state.as_ref().and_then(|s| s.credit_amount())
        })
        .map(u32::try_from)
        .expect("the write set debits the payer")
        .expect("the index fits");
    let witness = dsm::economic::witness::EconomicTransitionWitness::new(
        pre_root,
        built.post_root,
        econ_op_id,
        dsm_operation_digest(&op_bytes),
        built.mutations,
        built.credit_sources,
    )
    .expect("a witness");
    let witness_bytes = witness.encode().expect("the witness encodes");
    let successor_bytes = dsm::economic::successor_evidence::sign_dsm_successor_evidence(
        &state.rel_key,
        &state.embedded_parent,
        &state.counterparty_devid,
        &op_bytes,
        &state.entropy,
        state.encapsulated_entropy.as_deref(),
        &payer.genesis,
        &payer.device_id,
        &crate::sdk::signing_authority::current_secret_key().expect("the AK secret"),
    )
    .expect("the successor evidence");
    let substrate_addr =
        dsm::economic::successor_evidence::successor_evidence_addr(&successor_bytes);
    let manifest = EconomicAdmissionManifest::new(
        authority.position,
        immutable_inner(TAG_DSM_ECONOMIC_TRANSITION_WITNESS_OBJ, &witness_bytes),
        authority.addr,
        AdmissionSubstrate::DsmSuccessor {
            evidence_addr: substrate_addr,
        },
        witness.derived_provenance_index(),
    )
    .expect("a manifest");
    let manifest_bytes = manifest.encode().expect("the manifest encodes");
    let parts = DsmAdmissionParts {
        coords: AcceptedAdmissionCoords {
            post_economic_root: built.post_root,
            accepted_substrate_addr: substrate_addr,
            admission_manifest_addr: manifest.addr().expect("the manifest's address"),
            substrate: AcceptedSubstrateCoords::Successor {
                c_dsm_plus,
                embedded_parent: state.embedded_parent,
            },
        },
        witness,
        manifest,
        artifacts: vec![
            (
                String::new(),
                witness_bytes.clone(),
                "economic-transition-witness",
            ),
            (
                String::new(),
                manifest_bytes.clone(),
                "economic-admission-manifest",
            ),
            (
                String::new(),
                successor_bytes.clone(),
                "economic-dsm-successor-evidence",
            ),
            (
                String::new(),
                authority.bytes.clone(),
                "economic-authority-evidence",
            ),
        ],
        debit_mutation_index: None,
    };
    let position = pre_state.economic_position;
    let claim = publish_and_register(payer, position, &pre_root, &parent_claim, &parts).await;
    Registered {
        position,
        debit_mutation_index,
        objects: crate::sdk::econ_proof::engine::RawStep {
            network: NETWORK.to_vec(),
            genesis: payer.genesis,
            device: payer.device_id,
            position_prev: position - 1,
            root_prev: pre_root,
            claim,
            manifest: manifest_bytes,
            witness: witness_bytes,
            successor: successor_bytes,
            authority: authority.bytes,
        },
    }
}

/// The record of the proof `payer`'s software makes of its registered step
/// over its own real history, or why there is none.
async fn proof_of(payer: &TestDevice, step: &Registered) -> Result<Vec<u8>, String> {
    use crate::sdk::econ_proof::{bind, engine, history, store};
    crate::test_support::two_device::carries_settled().await;
    payer.enter();
    let files = store::Files::of_this_device()?;
    let parent = store::at(&files, |s| s.carry_at(step.objects.position_prev))?
        .ok_or("the payer has no proof of the position before")?;
    let siblings = store::at(&files, |s| s.history_for(step.position))?
        .ok_or("the payer has no history witness for the position")?;
    let parent = engine::decode_node(&parent)?;
    let siblings = history::from_bytes(&siblings)?;
    let mut rec = engine::Recorder::new("counterfeit".into());
    let made = tokio::task::block_in_place(|| {
        engine::prove_payment(&step.objects, &parent, &siblings, &mut rec)
    })?;
    bind::encode_carry(&made)
}

/// The step has no proof, for `rule`; the entered receiver, new to the payer,
/// finds none and refuses it.
async fn unprovable_and_refused(
    payer: &TestDevice,
    receiver: &TestDevice,
    step: &Registered,
    rule: &str,
) {
    match proof_of(payer, step).await {
        Err(why) => assert!(why.contains(rule), "no proof, and for this rule: {why}"),
        Ok(_) => panic!("a step the rules do not allow is proven"),
    }
    receiver.enter();
    refused_without_a_proof(verify(payer, step.position).await);
}

fn refused_without_a_proof(answered: Result<ValidatedPeerTransition, PeerLineageFailure>) {
    match answered {
        Err(PeerLineageFailure::CarryRefused(
            dsm::economic::payer_carry::CarryRefusal::Missing,
        )) => {}
        other => panic!("a step no proof is published for is never accepted: {other:?}"),
    }
}

/// `from`'s online transfer of `amount` of the token `policy_commit` to `to`,
/// signed with `from`'s real key.
fn signed_token_transfer(
    from: &TestDevice,
    to: &TestDevice,
    policy_commit: [u8; 32],
    ticker: &str,
    amount: u64,
) -> Operation {
    signed_transfer_naming(from, to, to.genesis, policy_commit, ticker, amount)
}

/// [`signed_token_transfer`] naming `to_genesis` as the recipient's lineage
/// beside `to`'s device id: what a sender's software chooses to sign.
fn signed_transfer_naming(
    from: &TestDevice,
    to: &TestDevice,
    to_genesis: [u8; 32],
    policy_commit: [u8; 32],
    ticker: &str,
    amount: u64,
) -> Operation {
    from.enter();
    let contact = client_db::get_contact_by_device_id(&to.device_id)
        .expect("contacts")
        .expect("the payee is a contact");
    let tip = crate::handlers::app_router_impl::contact_relationship_tip(&contact)
        .expect("the relationship tip");
    let terms = dsm::types::operations::TransferTerms::new(
        ticker.as_bytes().to_vec(),
        crate::handlers::app_router_impl::transfer_nonce(&tip, amount, ticker, &to.device_id),
        dsm::types::operations::TransactionMode::Unilateral,
        String::new(),
    );
    let unsigned = Operation::Transfer {
        to_device_id: to.device_id.to_vec(),
        to_genesis,
        amount: dsm::types::token_types::Balance::amount(amount),
        policy_commit,
        token_policy: crate::sdk::economic_registers::carried_token_policy(&policy_commit)
            .expect("the payer holds its token's committed policy"),
        terms_commitment: terms.commitment(),
        signature: Vec::new(),
        authority_policy: None,
    };
    let canonical = unsigned.to_bytes();
    let signature = dsm::crypto::sphincs::sphincs_sign(
        &crate::sdk::signing_authority::current_secret_key().expect("the signing key"),
        &canonical,
    )
    .expect("signs");
    Operation::decode_and_bind_signed(
        &canonical,
        &signature,
        &crate::sdk::signing_authority::current_public_key().expect("the public key"),
    )
    .expect("the signature binds")
}

/// SA-133. A payment names its recipient's lineage, not its device id alone:
/// two geneses can share a device id (its AK and AttA are the identity's own
/// choice), and one debit must not fund a credit in each. The source's
/// honest, funded and registered debit to C's device id, naming another
/// lineage's genesis, is refused by C's own acceptance before anything is
/// written.
///
/// MUTATION CONTROL: the recipient-genesis conjunct dropped from
/// `prevalidate_sender_debit` lets the acceptance go past it: red.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_debit_naming_another_lineage_is_never_accepted_by_its_device() {
    use crate::sdk::economic_admission_flow::{
        prevalidate_incoming_transfer_admission, IncomingTransfer,
    };
    use crate::storage::client_db::recipient_staging::LocatorHint;
    let (p, c) = three_parties().await;
    let (source, twin) = (&p.a, &p.b);
    let debit = signed_transfer_naming(
        source,
        &c,
        twin.genesis,
        dsm::core::token::era_policy::era_policy_commit(),
        "ERA",
        payout() / 10,
    );
    let state = chain_state(source, &c, &debit, 0x41);
    let embedded_parent = state.embedded_parent;
    let child_tip = state.compute_chain_tip();
    let registered = next_step(source, state, &debit).await;
    let proof = proof_of(source, &registered)
        .await
        .expect("an honest, funded debit has its proof");
    let set = crate::sdk::storage_set::canonical_set(NETWORK).expect("canonical set");
    let proof = crate::sdk::econ_proof::job::published_record(
        &set,
        &source.genesis,
        &source.device_id,
        registered.position,
        proof,
    )
    .await
    .expect("published as an honest wallet publishes it");
    crate::sdk::econ_proof::transport::publish(
        &set,
        &crate::sdk::econ_proof::transport::locator(
            &source.genesis,
            &source.device_id,
            registered.position,
        ),
        &proof,
    )
    .await
    .expect("the proof is published");
    let receipt = dsm::types::receipt_types::StitchedReceiptV2::new(
        source.genesis,
        source.device_id,
        c.device_id,
        embedded_parent,
        child_tip,
        [0x51; 32],
        [0x52; 32],
        [0x41; 32],
        Vec::new(),
        Vec::new(),
    )
    .to_full_protobuf()
    .expect("the receipt encodes");
    let Operation::Transfer { signature, .. } = &debit else {
        panic!("the debit is a transfer")
    };

    c.enter();
    let refusal = prevalidate_incoming_transfer_admission(
        &c.router().core_sdk,
        &source.genesis,
        &source.device_id,
        &source.ak_pk,
        &IncomingTransfer {
            canonical_operation_bytes: &debit.with_cleared_signature().to_bytes(),
            signature,
            hint: LocatorHint {
                economic_position: registered.position,
                debit_mutation_index: registered.debit_mutation_index,
            },
            evidence_bytes: &receipt,
        },
        &c.rel_key_with(source),
    )
    .await
    .map(|_| ())
    .expect_err("a debit naming another lineage funds nothing here");
    assert!(
        format!("{refusal}").contains("addressed to a different identity than the consumer"),
        "refused for the lineage it names: {refusal}"
    );
    assert!(
        c.router()
            .core_sdk
            .device_head()
            .expect("a head")
            .pending_economic_admission()
            .is_none(),
        "no pending admission"
    );
    assert_eq!(c.era_balance(), 0, "no balance");
}

/// A credit whose source is the source's faucet claim, a step that debited
/// nobody, is never accepted by a receiver new to the payer.
///
/// MUTATION CONTROL: a prover that takes the source's step without reading it
/// as a debit (`debit_step` in `prove_credit`) turns this red.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_credit_whose_source_is_a_faucet_claim_is_never_accepted() {
    let (p, c) = three_parties().await;
    let (source, payer) = (&p.a, &p.b);
    source.enter();
    let faucet_at = client_db::economic_lineage::get_admitted_coordinate()
        .expect("read")
        .expect("the source's faucet claim")
        .0;
    let credit = counterfeit_credit(payer, source, faucet_at, 10 * payout()).await;

    let why = unprovable_from_the_faucet_claim(&credit, source);
    assert!(
        why.starts_with("the payer's debit: "),
        "the credit's source is refused as a debit: {why}"
    );
    c.enter();
    refused_without_a_proof(verify(payer, 1).await);
}

/// A credit whose source is a peer's activation root, position 0, which holds
/// no debit, is never accepted.
///
/// Core refuses the source itself too, at `source_step`: its own tests hold
/// that; the receiver here stops before it, at the missing proof.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_credit_whose_source_is_an_activation_root_is_never_accepted() {
    let (p, c) = three_parties().await;
    let (source, payer) = (&p.a, &p.b);
    let credit = counterfeit_credit(payer, source, 0, 10 * payout()).await;

    // Position 0 has no step to prove the credit with. The step over it, the
    // source's faucet claim, is no debit either.
    let why = unprovable_from_the_faucet_claim(&credit, source);
    assert!(
        why.starts_with("the payer's debit: "),
        "the activation root funds nothing: {why}"
    );
    c.enter();
    refused_without_a_proof(verify(payer, 1).await);
}

/// A transfer of a token whose committed policy does not let it transfer is
/// never accepted, however valid the payer's history and the step's debit.
/// The payer created the token itself, honestly, with transfers turned off,
/// and then debits some of it to a receiver new to it. Its own wallet and
/// Core's builder refuse the send, so it builds the step itself: the signed
/// transfer carries the token's own committed policy, and the debit is the one a burn
/// of the same amount writes. The receiver's provenance check refuses the step,
/// and so does its whole acceptance (`prevalidate_incoming_transfer_admission`,
/// which every payment its sync picks up goes through before anything is
/// written), from the signed transfer, the locator of the registered debit
/// and a receipt naming the step: nothing durable is left (owner question 9:
/// the enforcement is Core's, past the payer's SDK).
///
/// MUTATION CONTROL: removing the `transferable` refusal from the prover's
/// Transfer arm (`successor_stream`) turns this red: the transfer is proven.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_transfer_of_a_token_whose_policy_forbids_transfers_is_never_accepted() {
    use crate::bridge::{AppInvoke, AppRouter};
    use prost::Message;
    let (p, c) = three_parties().await;
    let payer = &p.a;
    payer.enter();
    let created = payer
        .router()
        .invoke(AppInvoke {
            method: "token.create".into(),
            args: dsm::types::proto::ArgPack {
                codec: dsm::types::proto::Codec::Proto as i32,
                body: super::sender_admission_tests::non_transferable_request("BOUND")
                    .encode_to_vec(),
                ..Default::default()
            }
            .encode_to_vec(),
        })
        .await;
    assert!(
        created.success,
        "the token is created: {:?}",
        created.error_message
    );
    payer.enter();
    let bound = client_db::token_registry::get_token_by_ticker("BOUND")
        .expect("registry read")
        .expect("BOUND is registered")
        .policy_commit;
    let transfer = signed_token_transfer(payer, &c, bound, "BOUND", 5);
    let same_debit = Operation::Burn {
        amount: dsm::types::token_types::Balance::amount(5),
        token_id: b"BOUND".to_vec(),
        policy_commit: bound,
        token_policy: crate::sdk::economic_registers::carried_token_policy(&bound)
            .expect("the payer holds BOUND's committed policy"),
        message: String::new(),
    };
    let state = chain_state(payer, &c, &transfer, 0x33);
    let step = next_step(payer, state.clone(), &same_debit).await;

    unprovable_and_refused(payer, &c, &step, "TokenNotTransferable").await;

    use crate::sdk::economic_admission_flow::{
        prevalidate_incoming_transfer_admission, IncomingTransfer,
    };
    use crate::storage::client_db::recipient_staging::LocatorHint;
    let receipt = dsm::types::receipt_types::StitchedReceiptV2::new(
        payer.genesis,
        payer.device_id,
        c.device_id,
        state.embedded_parent,
        state.compute_chain_tip(),
        [0x51; 32],
        [0x52; 32],
        [0x33; 32],
        Vec::new(),
        Vec::new(),
    )
    .to_full_protobuf()
    .expect("the receipt encodes");
    let Operation::Transfer { signature, .. } = &transfer else {
        panic!("the step is a transfer")
    };
    c.enter();
    let refusal = prevalidate_incoming_transfer_admission(
        &c.router().core_sdk,
        &payer.genesis,
        &payer.device_id,
        &payer.ak_pk,
        &IncomingTransfer {
            canonical_operation_bytes: &transfer.with_cleared_signature().to_bytes(),
            signature,
            hint: LocatorHint {
                economic_position: step.position,
                debit_mutation_index: step.debit_mutation_index,
            },
            evidence_bytes: &receipt,
        },
        &c.rel_key_with(payer),
    )
    .await
    .map(drop)
    .expect_err("a transfer the token's policy forbids is never prepared for admission");
    assert!(
        format!("{refusal}").contains("no carry is published for the payer's position"),
        "the acceptance is refused with no proof of the step: {refusal}"
    );
    c.enter();
    let head = c.router().core_sdk.device_head().expect("a head");
    assert!(
        head.pending_economic_admission().is_none(),
        "no pending admission"
    );
    assert!(
        client_db::economic_lineage::get_admitted_coordinate()
            .expect("read")
            .is_none(),
        "no admitted credit"
    );
    assert_eq!(head.balance(&bound), 0, "no BOUND");
}

/// A burn of a token whose committed policy does not let it be burned is
/// never accepted (DSM §61, MR-DSM-0191: no operation bypasses the asset's
/// committed policy). The payer created the token itself, honestly, with
/// burns turned off, and then burns some of it. Its own wallet and Core's
/// builder refuse the burn, so it builds the step itself: the signed burn
/// carries the token's own committed policy, and the debit is the one a transfer of
/// the same amount writes.
///
/// MUTATION CONTROL: removing the `burn_enabled` refusal from the prover's
/// Burn arm (`successor_stream`) turns this red: the burn is proven.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_burn_of_a_token_whose_policy_forbids_burns_is_never_accepted() {
    use crate::bridge::{AppInvoke, AppRouter};
    use prost::Message;
    let (p, c) = three_parties().await;
    let payer = &p.a;
    payer.enter();
    let created = payer
        .router()
        .invoke(AppInvoke {
            method: "token.create".into(),
            args: dsm::types::proto::ArgPack {
                codec: dsm::types::proto::Codec::Proto as i32,
                body: super::sender_admission_tests::non_burnable_request("KEPT").encode_to_vec(),
                ..Default::default()
            }
            .encode_to_vec(),
        })
        .await;
    assert!(
        created.success,
        "the token is created: {:?}",
        created.error_message
    );
    payer.enter();
    let kept = client_db::token_registry::get_token_by_ticker("KEPT")
        .expect("registry read")
        .expect("KEPT is registered")
        .policy_commit;
    let burn = Operation::Burn {
        amount: dsm::types::token_types::Balance::amount(5),
        token_id: b"KEPT".to_vec(),
        policy_commit: kept,
        token_policy: crate::sdk::economic_registers::carried_token_policy(&kept)
            .expect("the payer holds KEPT's committed policy"),
        message: "burn 5 KEPT".to_string(),
    };
    let same_debit = signed_token_transfer(payer, &c, kept, "KEPT", 5);
    let step = next_step(payer, self_loop_state(payer, &burn, 0x34), &same_debit).await;

    unprovable_and_refused(payer, &c, &step, "TokenNotBurnable").await;
}

/// A debit that takes less from the payer than the transfer it signs sends
/// is never accepted. The payer signs a transfer of all its ERA to a receiver
/// new to it, and builds the step's write set from a transfer of one base
/// unit: the receiver would be credited the whole amount while the payer
/// keeps all but one unit of it.
///
/// MUTATION CONTROL: skipping the debit-delta check in the prover
/// (`econ::debit_step_unsigned`) turns this red: the step is proven.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_debit_that_takes_less_than_it_sends_is_never_accepted() {
    let (p, c) = three_parties().await;
    let payer = &p.a;
    let whole = signed_transfer(payer, &c, payout());
    let one = signed_transfer(payer, &c, 1);
    let step = next_step(payer, chain_state(payer, &c, &whole, 0x33), &one).await;

    unprovable_and_refused(
        payer,
        &c,
        &step,
        "debit delta is not exactly the operation amount",
    )
    .await;
}

/// What became of the claim that created the vault, once the trade in it was
/// done.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Creation {
    /// It stands at its owner's cell.
    Stands,
    /// No member holds anything at that cell.
    Nowhere,
    /// Another claim of the owner's, one that made no vault, holds the cell.
    AnotherClaim,
}

/// C's answer to B's payment of what B's trade with A's vault paid: the tokens
/// C was credited, and why its sync refused the payment, if it did. C is new
/// to both. The vault's creation is `creation` when B pays.
async fn paid_from_a_trade_in_a_vault(creation: Creation) -> (u64, Vec<String>) {
    use super::node_e2e_tests as market;
    let mut p = Pair::boot(500, 200).await;
    let mut c = TestDevice::create("C", 0x0C);
    c.boot(&p.fleet).await;
    c.add_and_establish(&p.b).await;
    p.b.add_and_establish(&c).await;
    let tkn = market::create_token(&p.a, "TKN", 10_000).await;

    // A as it stood before the creation.
    p.a.enter();
    let core = p.a.router().core_sdk.clone();
    let before = validated_root_or_activate(&core).expect("A's admitted root");
    let (tree, pre_state) = producer_tree_and_pre_state(&before).expect("A's tree");
    let set = crate::sdk::storage_set::canonical_set(NETWORK).expect("canonical set");
    let cell = crate::sdk::economic_registers::root_cell(
        &set,
        NETWORK,
        &p.a.genesis,
        &p.a.device_id,
        before.economic_position() + 1,
        &before.economic_root(),
    )
    .expect("the creation's cell");

    let vault_id = market::create_vault(&p.a, (market::era(), 100), (tkn, 1_000)).await;
    assert_eq!(
        market::admitted_position(&p.a),
        before.economic_position() + 1
    );
    market::adopt(&p.b, &tkn).await;
    market::set_up(&p.b, &vault_id).await;
    let m = market::Market {
        vault_id,
        era: market::era(),
        tkn,
    };
    market::realized_trade(&p, &m, 10).await;
    market::adopt(&c, &tkn).await;

    if creation != Creation::Stands {
        p.nodes.erase_cell(cell.routed().key()).await;
    }
    if creation == Creation::AnotherClaim {
        // Each member reads its store again: none holds the lost creation.
        let members: Vec<String> = p.nodes.members().into_iter().map(|(id, _, _)| id).collect();
        p.nodes.take_down(&members).await;
        p.nodes.bring_up(&members).await;
        // Nor does A's software, which writes the cell as if for the first time.
        p.a.enter();
        client_db::route_writes::forget_writes_in(cell.routed().namespace())
            .expect("A's record of its writes");
        let transfer = signed_transfer(&p.a, &p.b, 1);
        let state = chain_state(&p.a, &p.b, &transfer, 0x71);
        let over = StatedParent {
            tree,
            pre_state,
            parent_claim: before.claim_entry(),
        };
        let other = step_over(&p.a, over, state, &transfer).await;
        assert_eq!(other.position, before.economic_position() + 1);
    }

    // C is a process of its own: no node ever served it that cell.
    crate::sdk::storage_node_sdk::forget_served();
    c.enter();
    let held = market::balance(&c, &tkn);
    let sent = p.b.send_token(&c, "TKN", 5).await;
    c.enter();
    assert!(sent.success, "{:?}", sent.error_message);
    let synced = c.sync().await;
    c.enter();
    (market::balance(&c, &tkn) - held, synced.errors)
}

/// SoFi Amendment S49: what a vault paid is accepted while the vault's
/// creation stands where its owner's register holds it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_payment_from_a_trade_in_a_created_vault_is_accepted() {
    assert_eq!(
        paid_from_a_trade_in_a_vault(Creation::Stands).await,
        (5, Vec::new())
    );
}

/// A vault whose creation no member holds: the payment is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_payment_from_a_trade_in_a_vault_whose_creation_is_nowhere_is_never_accepted() {
    refused_for_the_creation(paid_from_a_trade_in_a_vault(Creation::Nowhere).await);
}

/// A vault whose owner proved its creation and registered another step in its
/// place, so the funds it states were never put in: the payment is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_payment_from_a_trade_in_a_vault_never_created_is_never_accepted() {
    refused_for_the_creation(paid_from_a_trade_in_a_vault(Creation::AnotherClaim).await);
}

/// C was credited nothing, and because the vault's creation is not final.
fn refused_for_the_creation((credited, why): (u64, Vec<String>)) {
    assert_eq!(credited, 0, "{why:?}");
    assert!(
        why.iter()
            .any(|why| why.contains("its vaults' creations are not shown final")),
        "refused, and not for the creation: {why:?}"
    );
}

/// B's payment to C of what B's trade with A's vault paid, before C reads it: its record's carry, what B included with
/// it, and the published record of the two, held by no member until a test publishes one.
struct PaidFromAVault {
    p: Pair,
    c: TestDevice,
    /// The cell the vault's creation holds.
    cell: dsm::economic::register::RootCell,
    vault_id: [u8; 32],
    /// Another vault of A's, created and funded.
    other_vault: [u8; 32],
    position: u64,
    carry: Vec<u8>,
    on: dsm::economic::payer_carry::StandsOn,
}

/// The payment, and A as it stood before it created the vault.
async fn paid_from_a_vault() -> (PaidFromAVault, StatedParent) {
    use super::node_e2e_tests as market;
    use crate::sdk::econ_proof::{bind, engine, job, store};
    let p = Pair::boot(500, 200).await;
    let mut c = TestDevice::create("C", 0x0C);
    c.boot(&p.fleet).await;
    c.add_and_establish(&p.b).await;
    p.b.add_and_establish(&c).await;
    let tkn = market::create_token(&p.a, "TKN", 10_000).await;
    p.a.enter();
    let core = p.a.router().core_sdk.clone();
    let before = validated_root_or_activate(&core).expect("A's admitted root");
    let (tree, pre_state) = producer_tree_and_pre_state(&before).expect("A's tree");
    let set = crate::sdk::storage_set::canonical_set(NETWORK).expect("canonical set");
    let cell = crate::sdk::economic_registers::root_cell(
        &set,
        NETWORK,
        &p.a.genesis,
        &p.a.device_id,
        before.economic_position() + 1,
        &before.economic_root(),
    )
    .expect("the creation's cell");
    let vault_id = market::create_vault(&p.a, (market::era(), 100), (tkn, 1_000)).await;
    let other_vault = market::create_vault(&p.a, (market::era(), 50), (tkn, 500)).await;
    market::adopt(&p.b, &tkn).await;
    market::set_up(&p.b, &vault_id).await;
    let m = market::Market {
        vault_id,
        era: market::era(),
        tkn,
    };
    market::realized_trade(&p, &m, 10).await;
    market::adopt(&c, &tkn).await;
    let sent = p.b.send_token(&c, "TKN", 5).await;
    assert!(sent.success, "{:?}", sent.error_message);
    crate::test_support::two_device::carries_settled().await;
    p.b.enter();
    let position = market::admitted_position(&p.b);
    let files = store::Files::of_this_device().expect("B's prover store");
    let own = store::at(&files, |s| s.carry_at(position))
        .expect("read")
        .expect("the payment's own proof");
    let carry = bind::encode_carry(&engine::decode_node(&own).expect("a node")).expect("a record");
    let on = job::stands_on(&set, &p.b.genesis, &p.b.device_id, position, &carry)
        .await
        .expect("what the payment stands on")
        .expect("a step past the first position");
    let paid = PaidFromAVault {
        p,
        c,
        cell,
        vault_id,
        other_vault,
        position,
        carry,
        on,
    };
    paid.withdraw(&paid.on).await;
    paid.c.enter();
    refused_without_a_proof(verify(&paid.p.b, position).await);
    let before = StatedParent {
        tree,
        pre_state,
        parent_claim: before.claim_entry(),
    };
    (paid, before)
}

impl PaidFromAVault {
    /// No member holds the payment's record with `on` included.
    async fn withdraw(&self, on: &dsm::economic::payer_carry::StandsOn) {
        let members: Vec<String> = self
            .p
            .nodes
            .members()
            .into_iter()
            .map(|(id, _, _)| id)
            .collect();
        self.p
            .nodes
            .lose_object(&members, &on.included_in(&self.carry))
            .await;
        crate::sdk::storage_node_sdk::forget_served();
    }

    /// What C, new to B and to A, answers to the payment when `on` is what its record includes.
    async fn answered(&self, on: &dsm::economic::payer_carry::StandsOn) -> Result<(), String> {
        use crate::sdk::econ_proof::transport;
        let set = crate::sdk::storage_set::canonical_set(NETWORK).expect("canonical set");
        self.p.b.enter();
        transport::publish(
            &set,
            &transport::locator(&self.p.b.genesis, &self.p.b.device_id, self.position),
            &on.included_in(&self.carry),
        )
        .await
        .expect("published");
        crate::sdk::storage_node_sdk::forget_served();
        self.c.enter();
        let answer = verify(&self.p.b, self.position).await;
        self.withdraw(on).await;
        answer.map(|_| ()).map_err(|why| why.to_string())
    }

    /// B's payment with what it includes of its trade changed by `change`.
    fn changed(
        &self,
        change: impl FnOnce(&mut dsm::economic::payer_carry::StandsOnTrade),
    ) -> dsm::economic::payer_carry::StandsOn {
        let mut on = self.on.clone();
        change(on.trade.as_mut().expect("the payment stands on a trade"));
        assert_ne!(on, self.on, "the change changes something");
        on
    }
}

const NOT_CREATED: &str = "its vaults' creations are not shown final";
const NOT_LANDED: &str = "no finalization of that trade at its vaults' cells is included";

/// A trade's step statement that names `creations`: what the payer's software writes, not what was proven.
fn restated(trade: &mut dsm::economic::payer_carry::StandsOnTrade) {
    let mut origins = econ_vault_step::econ_origin::Origins::default();
    for (slot, vault) in origins.iter_mut().zip(&trade.creations) {
        *slot = vault.creation.digest();
    }
    trade.step.origin = econ_vault_step::econ_origin::trade_digest(&origins);
}

/// What C answers to each change of what the payment includes, one at a time: each refused for its rule, and then the
/// payment as it was, accepted. A reader takes at most eight records under one payment's locator, so a test changes at
/// most seven things.
async fn refused_changed_and_accepted_as_it_was(
    paid: &PaidFromAVault,
    cases: &[(&str, &str, dsm::economic::payer_carry::StandsOn)],
) {
    assert!(cases.len() < crate::sdk::payer_carries::CANDIDATES_AT_MOST);
    let mut wrong = Vec::new();
    for (name, rule, on) in cases {
        match paid.answered(on).await {
            Err(why) if why.contains(rule) => {}
            Err(why) => wrong.push(format!("{name}: refused, and not for this rule: {why}")),
            Ok(()) => wrong.push(format!("{name}: ACCEPTED")),
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
    paid.answered(&paid.on)
        .await
        .expect("the payment as it was is accepted");
}

/// A's other vault's creation, as B accepted it.
fn the_other_creation(paid: &PaidFromAVault) -> dsm::economic::payer_carry::CreatedVault {
    assert_ne!(paid.vault_id, paid.other_vault);
    paid.p.b.enter();
    let set = crate::sdk::storage_set::canonical_set(NETWORK).expect("canonical set");
    crate::sdk::econ_proof::job::created_vault(&set, &paid.other_vault)
        .expect("B accepts A's other vault")
}

/// DSM Amendment A53: the creations a payment includes are the ones its trade was proven over. The payer changes which
/// creation it names, and restates the trade over it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_payment_naming_another_creation_than_its_trades_is_never_accepted() {
    let (paid, _) = paid_from_a_vault().await;
    let other = the_other_creation(&paid);
    let elsewhere = paid.c.genesis;
    let cases = [
        (
            "no creation",
            NOT_CREATED,
            paid.changed(|t| t.creations.clear()),
        ),
        (
            "the creation twice",
            NOT_CREATED,
            paid.changed(|t| t.creations.push(t.creations[0].clone())),
        ),
        (
            "another vault's creation",
            NOT_CREATED,
            paid.changed(|t| t.creations = vec![other.clone()]),
        ),
        (
            "another vault's creation, restated",
            NOT_CREATED,
            paid.changed(|t| {
                t.creations = vec![other.clone()];
                restated(t);
            }),
        ),
        (
            "another vault's creation beside it, restated",
            NOT_CREATED,
            paid.changed(|t| {
                t.creations.push(other.clone());
                restated(t);
            }),
        ),
        (
            "another claim, restated",
            NOT_CREATED,
            paid.changed(|t| {
                t.creations[0].creation.claim = elsewhere;
                restated(t);
            }),
        ),
        (
            "another network, restated",
            NOT_CREATED,
            paid.changed(|t| {
                t.creations[0].creation.network = elsewhere;
                restated(t);
            }),
        ),
    ];
    refused_changed_and_accepted_as_it_was(&paid, &cases).await;
}

/// DSM Amendments A52 and A53: the finalizations a payment includes are the ones made at its trade's cell and at its
/// vault's, and the trade's step is the one proven.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_payment_with_another_finalization_than_its_trades_is_never_accepted() {
    let (paid, _) = paid_from_a_vault().await;
    let other = the_other_creation(&paid);
    let elsewhere = paid.c.genesis;
    let cases = [
        (
            "a creation with no finalization",
            NOT_CREATED,
            paid.changed(|t| t.creations[0].finalization.clear()),
        ),
        (
            "another creation's finalization",
            NOT_CREATED,
            paid.changed(|t| {
                t.creations[0].finalization = other.finalization.clone();
            }),
        ),
        (
            "another claim",
            NOT_CREATED,
            paid.changed(|t| t.creations[0].creation.claim = elsewhere),
        ),
        (
            "a trade step nobody proved",
            NOT_CREATED,
            paid.changed(|t| t.step.root = elsewhere),
        ),
        (
            "a trade with no finalization",
            NOT_LANDED,
            paid.changed(|t| t.finalization = vec![Vec::new()]),
        ),
        (
            "a trade with a creation's finalization",
            NOT_LANDED,
            paid.changed(|t| {
                t.finalization = vec![other.finalization.clone()];
            }),
        ),
    ];
    refused_changed_and_accepted_as_it_was(&paid, &cases).await;
}

/// A vault whose creation lost its cell to another claim of its owner's. The payer includes that very claim as the
/// vault's creation, with the finalization that is genuinely its own: the vault's identity is the same, the cell holds
/// the claim, and only the trade's proof says the vault was not made by it. Refused, whatever the payer restates.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_payment_naming_the_claim_that_displaced_its_vaults_creation_is_never_accepted() {
    let (mut paid, before) = paid_from_a_vault().await;
    let cell = paid.cell.clone();
    paid.p.nodes.erase_cell(cell.routed().key()).await;
    let members: Vec<String> = paid
        .p
        .nodes
        .members()
        .into_iter()
        .map(|(id, _, _)| id)
        .collect();
    paid.p.nodes.take_down(&members).await;
    paid.p.nodes.bring_up(&members).await;
    paid.p.a.enter();
    client_db::route_writes::forget_writes_in(cell.routed().namespace())
        .expect("A's record of its writes");
    let transfer = signed_transfer(&paid.p.a, &paid.p.b, 1);
    let state = chain_state(&paid.p.a, &paid.p.b, &transfer, 0x71);
    let standing = step_over(&paid.p.a, before, state, &transfer).await;
    crate::sdk::storage_node_sdk::forget_served();
    paid.c.enter();
    let set = crate::sdk::storage_set::canonical_set(NETWORK).expect("canonical set");
    let seats = crate::sdk::route_seats::NodeSeats::new(&set).expect("the seats");
    let evidence =
        crate::sdk::route_seats::read_cell_kept(&seats, cell.routed(), &cell.keeps(), |evidence| {
            crate::sdk::route_seats::root_claim_final(&cell, evidence)
        })
        .await;
    let (_, proof) = dsm::economic::register::root_completion(&cell, &evidence)
        .expect("the cell is read")
        .expect("the standing claim is final");
    assert_eq!(
        proof.value, standing.objects.claim,
        "the claim that displaced the creation holds its cell"
    );
    let relabelled = |t: &mut dsm::economic::payer_carry::StandsOnTrade| {
        t.creations[0].creation.claim = dsm::storage_cell::entry_digest(&proof.value);
        t.creations[0].finalization = proof.slots.clone();
    };
    let cases = [
        ("the creation that lost its cell", paid.on.clone()),
        (
            "the standing claim as the creation",
            paid.changed(relabelled),
        ),
        (
            "the standing claim as the creation, the trade restated over it",
            paid.changed(|t| {
                relabelled(t);
                restated(t);
            }),
        ),
    ];
    let mut taken = Vec::new();
    for (name, on) in &cases {
        match paid.answered(on).await {
            Err(why) if why.contains(NOT_CREATED) => {}
            Err(why) => taken.push(format!("{name}: refused, and not for this rule: {why}")),
            Ok(()) => taken.push(format!("{name}: ACCEPTED")),
        }
    }
    assert!(taken.is_empty(), "{taken:#?}");
}

/// SoFi §17.4: a trade that did not land pays nobody. The payment is B's next
/// step after the trade.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[serial]
async fn a_payment_from_a_trade_that_never_landed_is_never_accepted() {
    refused_as_a_trade_that_never_landed(paid_from_a_trade_that_never_landed().await);
}

pub(super) fn refused_as_a_trade_that_never_landed(answered: Result<(), String>) {
    match answered {
        Err(why) => assert!(
            why.contains("no finalization of that trade at its vaults' cells is included"),
            "refused, and not for the trade: {why}"
        ),
        Ok(()) => panic!(
            "a payment of units a vault never released is accepted by a device new to the payer"
        ),
    }
}

/// A trade B's software states Realized whatever its vaults' cells took.
pub(super) struct StatedRealized {
    /// B's position of the trade.
    pub(super) q: u64,
    pub(super) exercise: dsm::sofi::exercise::RecognizedExercise,
    /// What `K_root(q)` holds.
    pub(super) claim: Vec<u8>,
    /// The trade's result over B's leaves before it.
    pub(super) posts: Vec<([u8; 32], Option<dsm::economic::state::EconomicLeafState>)>,
    pub(super) tree: dsm::economic::tree::EconomicSmt,
    pub(super) pre_state: crate::sdk::economic_admission_flow::AdmittedPreState,
    pub(super) siblings: Vec<[u8; 32]>,
    pub(super) held_before: u64,
    /// What B's records include of the trade's landing, one record each.
    pub(super) finalizations: Vec<Vec<Vec<dsm::route_chain::ChainSlot>>>,
}

/// What `c` answers to the payment `b` makes from `lie`: `b` publishes the
/// proof the trade's own exercise carries and pays `c` everything the trade
/// would have given it.
pub(super) async fn paid_from_a_trade_stated_realized(
    b: &TestDevice,
    c: &TestDevice,
    tkn: [u8; 32],
    lie: StatedRealized,
) -> Result<(), String> {
    use super::node_e2e_tests as market;
    use crate::sdk::econ_proof::{bind, engine, history, transport};
    let set = crate::sdk::storage_set::canonical_set(NETWORK).expect("canonical set");
    let (q, posts, siblings) = (lie.q, lie.posts, lie.siblings);
    let (mut tree, mut pre_state) = (lie.tree, lie.pre_state);

    // The trade's result, as if it had landed.
    for (key, post) in posts {
        let value = match &post {
            Some(leaf) => leaf.leaf_value().expect("a leaf value"),
            None => dsm::economic::tree::ABSENT_LEAF,
        };
        tree.insert(key, value);
        if let Some(dsm::economic::state::EconomicLeafState::Balance(b)) = post {
            pre_state.balances.insert(b.policy_commit, b.amount);
        }
    }
    assert_eq!(tree.root(), *lie.exercise.precommit().realize_root());
    let received = pre_state.balances[&tkn] - lie.held_before;
    assert!(received > 0, "the trade would have paid B");
    let carry = lie
        .exercise
        .realized_carry()
        .expect("the trade's own proof");
    transport::publish(
        &set,
        &transport::locator(&b.genesis, &b.device_id, q),
        &carry,
    )
    .await
    .expect("published");

    // B pays C from it.
    b.enter();
    let parent = bind::decode_carry(&carry).expect("a carry").0;
    let stated = engine::statement(&parent).expect("a statement");
    pre_state.economic_position = stated.position + 1;
    let transfer = signed_token_transfer(b, c, tkn, "TKN", received);
    let step_state = chain_state(b, c, &transfer, 0x61);
    let (embedded_parent, tip) = (step_state.embedded_parent, step_state.compute_chain_tip());
    let over = StatedParent {
        tree,
        pre_state,
        parent_claim: dsm::storage_cell::entry_digest(&lie.claim),
    };
    let paid = step_over(b, over, step_state, &transfer).await;
    let siblings = history::next(&siblings, &history::entry_of(&stated)).expect("history");
    let mut rec = engine::Recorder::new("unlanded".into());
    let proven = tokio::task::block_in_place(|| {
        engine::prove_payment(&paid.objects, &parent, &siblings, &mut rec)
    })
    .expect("a proof over the trade's own");
    let record = bind::encode_carry(&proven).expect("a record");
    let creations: Vec<_> = lie
        .exercise
        .precommit()
        .legs()
        .iter()
        .map(|leg| {
            crate::sdk::econ_proof::job::created_vault(&set, &leg.vault_id)
                .expect("the vault's creation, as B accepted it")
        })
        .collect();
    let creations = dsm::economic::payer_carry::in_proven_order(
        &econ_aggregation::resolved_step(&stated),
        creations,
    )
    .expect("the creations its proof was made over");
    for finalization in lie.finalizations {
        let on = dsm::economic::payer_carry::StandsOn {
            claim: lie.claim.clone(),
            trade: Some(dsm::economic::payer_carry::StandsOnTrade {
                finalization,
                step: econ_aggregation::resolved_step(&stated),
                creations: creations.clone(),
            }),
        };
        transport::publish(
            &set,
            &transport::locator(&b.genesis, &b.device_id, paid.position),
            &on.included_in(&record),
        )
        .await
        .expect("published");
    }

    // C's whole acceptance of the transfer, as its sync runs it.
    use crate::sdk::economic_admission_flow::{
        prevalidate_incoming_transfer_admission, IncomingTransfer,
    };
    market::adopt(c, &tkn).await;
    let receipt = dsm::types::receipt_types::StitchedReceiptV2::new(
        b.genesis,
        b.device_id,
        c.device_id,
        embedded_parent,
        tip,
        [0x51; 32],
        [0x52; 32],
        [0x61; 32],
        Vec::new(),
        Vec::new(),
    )
    .to_full_protobuf()
    .expect("the receipt encodes");
    let Operation::Transfer { signature, .. } = &transfer else {
        panic!("a transfer")
    };
    c.enter();
    let whole = prevalidate_incoming_transfer_admission(
        &c.router().core_sdk,
        &b.genesis,
        &b.device_id,
        &b.ak_pk,
        &IncomingTransfer {
            canonical_operation_bytes: &transfer.with_cleared_signature().to_bytes(),
            signature,
            hint: crate::storage::client_db::recipient_staging::LocatorHint {
                economic_position: paid.position,
                debit_mutation_index: paid.debit_mutation_index,
            },
            evidence_bytes: &receipt,
        },
        &c.rel_key_with(b),
    )
    .await;
    whole.map(|_| ()).map_err(|why| why.to_string())
}

/// What C answers to B's payment. B signs a genuine trade with A's vault,
/// correct in every amount, whose pair is final at B's register; A's trade
/// takes the vault's cell, so B's position is Void. Modified software states it
/// Realized all the same: it publishes the proof its own exercise carries,
/// and from the trade's result pays C, a device new to it, the tokens the vault never
/// released. Its records include the claims they stand on, and of the trade
/// first no finalization and then the one the vault's cell gave A's.
async fn paid_from_a_trade_that_never_landed() -> Result<(), String> {
    use super::node_e2e_tests as market;
    use crate::sdk::econ_proof::{history, store};

    let p = Pair::boot(500, 200).await;
    let mut c = TestDevice::create("C", 0x0C);
    c.boot(&p.fleet).await;
    c.add_and_establish(&p.b).await;
    p.b.add_and_establish(&c).await;
    let m = market::open_market(&p).await;
    market::set_up(&p.a, &m.vault_id).await;
    let set = crate::sdk::storage_set::canonical_set(NETWORK).expect("canonical set");
    let state = |s: crate::generated::SofiPositionState| s as i32;

    // B's pair lands and its exercise does not: the vault's first key refuses it.
    let (own, parents) = market::standing_of(&p.b);
    let ctx = crate::sdk::sofi_reads::VerifierContext::new(&set, Some(own), parents.as_ref())
        .expect("a verifier");
    let verifier = ctx.verifier();
    let key = crate::sdk::sofi_exercise::attempt_cell(
        &set,
        &m.vault_id,
        &market::genesis_root_of(&verifier, &m.vault_id),
        0,
    )
    .expect("the first attempt key");
    let leader = market::member_name(key.routed().route().leader());
    p.nodes
        .refuse_cell_writes(&leader, &[*key.routed().key()])
        .await;
    p.b.enter();
    let held_before = market::balance(&p.b, &m.tkn);
    let trade = market::args(&market::trade_request(&p, &m, 10));
    let (q, stopped) = market::position_of(
        &market::invoke(&p.b, "sofi.trade", trade).await,
        "sofi.trade",
    );
    assert_eq!(
        stopped,
        state(crate::generated::SofiPositionState::RetriesExhausted)
    );

    // What B's software keeps of it: the exercise with its proof, B's leaves
    // before the trade, and the trade's result over them.
    let pending = market::pending_trade(&p.b, &set).await;
    let exercise = dsm::sofi::exercise::recognize_exercise(&pending.exercise.encode())
        .expect("Core recognizes B's own exercise");
    let own_objects = crate::sdk::sofi_advance::own_closure_objects(
        &set,
        exercise.precommit(),
        exercise.preimage(),
    )
    .await
    .expect("B's own objects");
    let evidence = match verifier
        .acquire_evidence(exercise.precommit(), exercise.preimage(), &own_objects)
        .expect("acquire")
    {
        dsm::sofi::resolve::Acquired::Complete(evidence) => evidence,
        dsm::sofi::resolve::Acquired::Exhausted(missing) => panic!("B holds it all: {missing:?}"),
    };
    let posts = dsm::sofi::validation::trader_post_states(
        exercise.precommit(),
        exercise.preimage(),
        &evidence,
    )
    .expect("the trade's result");
    p.b.enter();
    let core = p.b.router().core_sdk.clone();
    let validated = validated_root_or_activate(&core).expect("B's admitted root");
    let (tree, pre_state) = producer_tree_and_pre_state(&validated).expect("B's tree");
    let files = store::Files::of_this_device().expect("B's prover store");
    let siblings = history::from_bytes(
        &store::at(&files, |s| s.history_for(q))
            .expect("read")
            .expect("the history witness"),
    )
    .expect("siblings");

    // A's trade takes the vault's key; B's position is Void, and Core says so to B itself.
    p.nodes.accept_cell_writes(&leader).await;
    let taken = crate::generated::SofiTradeRequest {
        vault_id: m.vault_id.to_vec(),
        token_in_policy_commit: m.era.to_vec(),
        amount_in_entered: market::entered(&p.a, &m.era, 7),
        min_amount_out_entered: market::entered(&p.a, &m.tkn, 1),
        token_out_policy_commit: m.tkn.to_vec(),
    };
    market::realized_through(&p.a, "sofi.trade", market::args(&taken)).await;
    assert_eq!(
        market::resolve(&p).await,
        (q, state(crate::generated::SofiPositionState::Void))
    );
    assert_eq!(
        market::balance(&p.b, &m.tkn),
        held_before,
        "B received nothing"
    );

    p.b.enter();
    let of_the_winner = crate::storage::client_db::completion_proofs::slots_at(key.routed())
        .expect("read")
        .expect("B's own wallet keeps what holds the vault's cell");
    let answered = paid_from_a_trade_stated_realized(
        &p.b,
        &c,
        m.tkn,
        StatedRealized {
            q,
            exercise,
            claim: pending.claim,
            posts,
            tree,
            pre_state,
            siblings,
            held_before,
            finalizations: vec![Vec::new(), vec![of_the_winner]],
        },
    )
    .await;
    // Where every unit of the token is.
    let (own, parents) = market::standing_of(&p.a);
    let ctx = crate::sdk::sofi_reads::VerifierContext::new(&set, Some(own), parents.as_ref())
        .expect("a verifier");
    let reader = ctx.verifier();
    let chain = reader.chain(&m.vault_id).expect("the vault's chain");
    let (vault, ..) = crate::sdk::sofi_flow::head_of(&set, &reader, &m.vault_id, chain)
        .await
        .expect("the vault at its head");
    let (a_holds, b_holds) = (market::balance(&p.a, &m.tkn), market::balance(&p.b, &m.tkn));
    println!(
        "UNITS A={a_holds} B={b_holds} vault=({}, {}) ",
        vault.state.reserve_a, vault.state.reserve_b
    );
    answered
}
