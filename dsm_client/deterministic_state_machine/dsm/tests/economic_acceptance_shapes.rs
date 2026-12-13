// SPDX-License-Identifier: Apache-2.0

//! Shapes of a step or a credit, each run through Core's own check of a peer.
//!
//! The proof of an economic step (research/leanvm) must accept exactly what
//! Core accepts. Each test here builds one shape with Core's own types and
//! signing, publishes it to an in-memory store, and asks Core's public check
//! of a peer, [`validate_peer_step`], for its verdict: the walk from the
//! activation root, the root cells read as Final, the manifest, the authority
//! evidence, the witness, the successor evidence, `advance_validated`, the
//! write set and the provenance of every credit. Nothing here calls a decoder
//! alone and reads its answer as acceptance.
//!
//! A test asserts the verdict Core gives today. Where Core accepts, the
//! objects are written beside the other vectors, and
//! `research/leanvm/crates/aggregation/tests/core_shapes.rs` runs the
//! reference and the guest prover on the same bytes.
//!
//! ## The vectors
//!
//! Each field is its name's length (one byte), its name, its length (four
//! bytes, big-endian), its bytes. Integers are u64 big-endian.
//!
//! A step vector holds `network` and `storage_set_id` once, then one step per
//! variant, every name prefixed `{variant}_`: `genesis`, `device`,
//! `position_prev`, `root_prev`, `authority`, `authority_position`, `ak`,
//! `claim`, `manifest`, `witness`, `successor`, `root`, and `release` where
//! the step is a faucet claim.
//!
//! A credit vector has the fields of `economic_credit.bin`: `network`, the
//! two traders, their claims and roots, and every immutable object Core's
//! check of the credit read, in the order it read them.
//!
//! With `DSM_WRITE_SHAPE_VECTORS` set a run writes the vectors it built into
//! `tests/vectors`; without it a run compares with the kept files.
//!
//! Every root cell is written as `economic_root_cell_vector.rs` writes one:
//! each seat closes a ByteCommit at cycle 1, whose parent digest is the one
//! that test's kept vector records for cycle 1.

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};

use prost::Message;

use dsm::ccb::{
    delegation_genesis_sentinel, role, sigalg, transition_genesis_sentinel,
    DeviceTreeRootTransition, GenesisParamsV3, RootProgressionDelegation, StorageSetMembers,
};
use dsm::common::device_tree::DeviceTree;
use dsm::common::domain_tags::TAG_DSM_ECONOMIC_TRANSITION_WITNESS_OBJ;
use dsm::core::bilateral_transaction_manager::compute_smt_key;
use dsm::core::identity::directory::{
    DirectoryEntry, DirectoryEntryBody, FIRST_INBOX_LOCK_LEN, KYBER_PUBLIC_KEY_LEN,
};
use dsm::core::identity::genesis_v2::{derive_atta, genesis_authority_policy_hash};
use dsm::core::identity::genesis_v3::derive_genesis_v3_self_attested;
use dsm::crypto::domain::TaggedHashDomain;
use dsm::crypto::ephemeral_key::sign_ek_cert;
use dsm::crypto::sphincs::{generate_keypair_from_seed, sphincs_sign, SphincsVariant};
use dsm::economic::admission::{
    dsm_economic_operation_id, dsm_operation_digest, PendingAdmissionKind, PendingEconomicAdmission,
};
use dsm::economic::authority_evidence::authority_evidence_addr;
use dsm::economic::claim::{AdmissionSubstrate, EconomicAdmissionManifest, EconomicRootClaimBody};
use dsm::economic::claim_envelope::sign_economic_root_claim;
use dsm::economic::lineage::{AcceptedClaim, ValidatedEconomicRoot};
use dsm::economic::native_reserve::{
    release_evidence_addr, sign_release, NativeReserveReleaseBody, NativeReserveState,
    ReleaseSource, ReserveLineage, ERA_FAUCET_PAYOUT,
};
use dsm::economic::peer_acceptance::acceptance_evidence_addr;
use dsm::economic::peer_lineage::{
    validate_peer_step, ConditionalPositionResolver, KeptPeerState, KeptPeerStates, OfflineRecords,
    PeerEvidenceFetcher, PeerOfflineAccount,
};
use dsm::economic::provenance::{PeerLineageFailure, ReserveReleaseWin};
use dsm::economic::register::{pinned_root_register_members, resolve_root_register_profile, RootCell};
use dsm::economic::state::EconomicLeafState;
use dsm::economic::successor_evidence::{sign_dsm_successor_evidence, successor_evidence_addr};
use dsm::economic::tree::{empty_economic_root, EconomicSmt};
use dsm::economic::witness::EconomicTransitionWitness;
use dsm::economic::write_set::{build_write_set, CreditSourceFacts, EconomicPreState};
use dsm::route_chain::{
    leader_copy, leader_copy_record, CellEvidence, ChainSlot, CommittedAt, HeldLog, SeatEvidence,
    ROUTE_LEN,
};
use dsm::sofi::wire::{ParentClaimRef, SofiResolutionClaim};
use dsm::storage_cell::{cell_tree, replay, ByteCommit, CellCommitProof};
use dsm::storage_object::immutable_inner;
use dsm::types::device_state::{
    relationship_chain_tip_v2, BalanceDelta, BalanceDirection, DeviceState, RelationshipChainState,
};
use dsm::types::operations::{
    AuthorityMode, AuthorityPolicy, Operation, TransactionMode, TransferTerms,
};
use dsm::types::proto;
use dsm::types::receipt_types::{
    compute_receipt_b_canonical_target, compute_receipt_challenge_response_target,
    DeviceTreeAcceptanceCommitment, StitchedReceiptV2,
};
use dsm::types::token_types::Balance;

const NETWORK: &[u8] = b"dsm-testnet";

/// The length of an SPX256f signature, which a signed operation carries.
const SPX_SIGNATURE_BYTES: usize = 49_856;

/// Successor evidence of a signed ERA transfer with 32 bytes of entropy, no
/// encapsulated part and no authority policy: the layout the proof's
/// reference reads.
const SUCCESSOR_BYTES: usize = 100_103;

/// Authority evidence of one delegation, one transition and a device alone in
/// its tree: the layout the proof's reference reads.
const AUTHORITY_BYTES: usize = 100_294;

/// An error of a fixture's step, with what it was making.
fn why<E: std::fmt::Debug>(what: &'static str) -> impl Fn(E) -> String {
    move |e| format!("{what}: {e:?}")
}

fn era() -> [u8; 32] {
    dsm::core::token::token_state_manager::era_policy_commit()
}

fn canonical_set_id() -> Result<[u8; 32], String> {
    Ok(resolve_root_register_profile(NETWORK)
        .map_err(why("the beta profile"))?
        .storage_set_id)
}

fn register_members() -> Result<StorageSetMembers, String> {
    StorageSetMembers::new(
        pinned_root_register_members(NETWORK).map_err(why("the beta network's register"))?,
    )
    .map_err(why("the pinned beta set"))
}

fn reserve_genesis() -> Result<NativeReserveState, String> {
    NativeReserveState::genesis(NETWORK, canonical_set_id()?).map_err(why("R_0"))
}

// ── Identities ──────────────────────────────────────────────────────────────

/// What a trader's authority evidence carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Authority {
    /// One delegation, one transition, the device alone in its tree.
    Plain,
    /// `T_0` installs a tree of two devices: the inclusion proof has a sibling.
    SecondDevice,
    /// `T_1` installs the same tree again under `D_0`; claims are bound at `T_1`.
    SecondTransition,
    /// `D_1` activates after `T_0`; `T_1` acts under it; claims are bound at `T_1`.
    SecondDelegation,
    /// Claims are bound at `T_0`; the evidence also carries `T_1`, signed.
    LaterTransition,
    /// As [`Authority::LaterTransition`], `T_1`'s signature field all zero.
    LaterTransitionUnsigned,
    /// Claims are bound at `T_0`; the evidence also carries `D_1`, signed,
    /// which activates after `T_0`.
    LaterDelegation,
}

/// A trader's identity. The directory entry carries the evidence of `T_0`
/// alone, as a device publishes it first; `authority` at
/// `authority_position` is what its claims' manifests name.
struct Ident {
    genesis: [u8; 32],
    devid: [u8; 32],
    att_a: [u8; 32],
    pk: Vec<u8>,
    sk: Vec<u8>,
    entry: Vec<u8>,
    authority: Vec<u8>,
    authority_position: [u8; 32],
}

impl Ident {
    /// `unsigned` signed by this identity's AK, as a sender's software signs
    /// it.
    fn signs(&self, unsigned: &Operation) -> Result<Operation, String> {
        let canonical = unsigned.to_bytes();
        Operation::decode_and_bind_signed(
            &canonical,
            &sphincs_sign(&self.sk, &canonical).map_err(why("the AK signs the operation"))?,
            &self.pk,
        )
        .map_err(why("the operation's signature binds"))
    }
}

/// The identity of the wallet seed `[seed; 64]`, its authority evidence of
/// `shape`, its directory entry at `counter`.
fn ident(seed: u8, shape: Authority, counter: u64) -> Result<Ident, String> {
    let wallet_seed = [seed; 64];
    let genesis = derive_genesis_v3_self_attested(
        &wallet_seed,
        NETWORK,
        0,
        0,
        3,
        &genesis_authority_policy_hash(),
    )
    .map_err(why("genesis"))?;
    let params = GenesisParamsV3::new(
        genesis.genesis_nonce,
        NETWORK,
        3,
        sigalg::SPHINCS_PLUS_SPX256F,
        &genesis.grk_public,
    )
    .map_err(why("genesis params"))?;
    let grk_signs =
        |digest: &[u8]| sphincs_sign(&genesis.grk_secret, digest).map_err(why("the GRK signs"));
    let ak_signs =
        |digest: &[u8]| sphincs_sign(&genesis.ak_secret, digest).map_err(why("the AK signs"));
    let object =
        |ccb: Vec<u8>, signature: Vec<u8>| proto::SignedAuthorityObjectV1 { ccb, signature };

    let d0 = RootProgressionDelegation {
        genesis_id: genesis.g,
        role: role::DEVICE_TREE_ROOT_PROGRESSION,
        role_version: role::BETA_ROLE_VERSION,
        delegated_alg_id: sigalg::SPHINCS_PLUS_SPX256F,
        delegated_pk: genesis.ak_public.clone(),
        delegation_number: 0,
        parent_delegation_digest: delegation_genesis_sentinel(),
        activation_transition_digest: transition_genesis_sentinel(),
    };
    let d0_digest = d0.digest().map_err(why("D_0"))?;
    let d0_signed = object(
        d0.encode().map_err(why("D_0"))?,
        grk_signs(&d0.signing_digest().map_err(why("D_0"))?)?,
    );
    let tree = match shape {
        Authority::SecondDevice => DeviceTree::new(vec![genesis.devid, [0x9D; 32]]),
        _ => DeviceTree::single(genesis.devid),
    };
    let t0 = DeviceTreeRootTransition {
        genesis_id: genesis.g,
        predecessor_transition_digest: transition_genesis_sentinel(),
        new_root: tree.root(),
        version_number: 0,
        delegation_digest: d0_digest,
    };
    let t0_signed = object(t0.encode(), ak_signs(&t0.signing_digest())?);
    let d1 = RootProgressionDelegation {
        genesis_id: genesis.g,
        role: role::DEVICE_TREE_ROOT_PROGRESSION,
        role_version: role::BETA_ROLE_VERSION,
        delegated_alg_id: sigalg::SPHINCS_PLUS_SPX256F,
        delegated_pk: genesis.ak_public.clone(),
        delegation_number: 1,
        parent_delegation_digest: d0_digest,
        activation_transition_digest: t0.digest(),
    };
    let d1_signed = object(
        d1.encode().map_err(why("D_1"))?,
        grk_signs(&d1.signing_digest().map_err(why("D_1"))?)?,
    );
    let t1 = DeviceTreeRootTransition {
        genesis_id: genesis.g,
        predecessor_transition_digest: t0.digest(),
        new_root: tree.root(),
        version_number: 1,
        delegation_digest: match shape {
            Authority::SecondDelegation => d1.digest().map_err(why("D_1"))?,
            _ => d0_digest,
        },
    };
    let t1_signature = ak_signs(&t1.signing_digest())?;
    let t1_unsigned = object(t1.encode(), vec![0; t1_signature.len()]);
    let t1_signed = object(t1.encode(), t1_signature);

    let att_a = derive_atta(&wallet_seed, &genesis.g, 0);
    let params_ccb = params.encode().map_err(why("genesis params"))?;
    let inclusion_proof = tree
        .proof(&genesis.devid)
        .ok_or_else(|| "the device is not in its own tree".to_string())?
        .to_bytes();
    let evidence = |delegations: Vec<proto::SignedAuthorityObjectV1>,
                    transitions: Vec<proto::SignedAuthorityObjectV1>| {
        proto::AuthorityEvidenceV1 {
            genesis_params_ccb: params_ccb.clone(),
            delegations,
            transitions,
            inclusion_proof: inclusion_proof.clone(),
            ak_public_key: genesis.ak_public.clone(),
            atta: att_a.to_vec(),
        }
        .encode_to_vec()
    };
    let first = evidence(vec![d0_signed.clone()], vec![t0_signed.clone()]);
    let (authority, authority_position) = match shape {
        Authority::Plain | Authority::SecondDevice => (first.clone(), t0.digest()),
        Authority::SecondTransition => (
            evidence(vec![d0_signed], vec![t0_signed, t1_signed]),
            t1.digest(),
        ),
        Authority::SecondDelegation => (
            evidence(vec![d0_signed, d1_signed], vec![t0_signed, t1_signed]),
            t1.digest(),
        ),
        Authority::LaterTransition => (
            evidence(vec![d0_signed], vec![t0_signed, t1_signed]),
            t0.digest(),
        ),
        Authority::LaterTransitionUnsigned => (
            evidence(vec![d0_signed], vec![t0_signed, t1_unsigned]),
            t0.digest(),
        ),
        Authority::LaterDelegation => (
            evidence(vec![d0_signed, d1_signed], vec![t0_signed]),
            t0.digest(),
        ),
    };
    let body = DirectoryEntryBody {
        genesis: genesis.g,
        device_id: genesis.devid,
        ak_public_key: genesis.ak_public.clone(),
        att_a,
        kyber_public_key: vec![seed; KYBER_PUBLIC_KEY_LEN],
        first_inbox_lock_public_key: vec![seed ^ 0xF1; FIRST_INBOX_LOCK_LEN],
        cell_lock_public_key: vec![seed ^ 0xC1; dsm::owned_cell::CELL_LOCK_LEN],
        counter,
        authority_position: t0.digest(),
        authority_evidence: first,
    };
    let entry =
        DirectoryEntry::sign(body, &genesis.ak_secret).map_err(why("the AK signs its entry"))?;
    Ok(Ident {
        genesis: genesis.g,
        devid: genesis.devid,
        att_a,
        pk: genesis.ak_public.clone(),
        sk: genesis.ak_secret.clone(),
        entry: entry.encode(),
        authority,
        authority_position,
    })
}

// ── The store Core's check reads ────────────────────────────────────────────

/// A ByteCommit's parent digest at cycle 1, which has no parent, as the kept
/// root cell vector records it for the leader's seat at position 1
/// (`q1_seat0_commit_parent_digest`): the bytes Core's reader takes there.
fn cycle_one_parent_digest() -> Result<[u8; 32], String> {
    const NAME: &str = "q1_seat0_commit_parent_digest";
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/vectors/economic_root_cell_final.bin"
    );
    let bytes = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
    let mut at = 0usize;
    while at < bytes.len() {
        let name_end = at + 1 + usize::from(bytes[at]);
        let name = bytes
            .get(at + 1..name_end)
            .ok_or_else(|| format!("{path}: a name past the end"))?;
        let len: [u8; 4] = bytes
            .get(name_end..name_end + 4)
            .ok_or_else(|| format!("{path}: a length past the end"))?
            .try_into()
            .map_err(why("a field's length"))?;
        let value_end = name_end
            + 4
            + usize::try_from(u32::from_be_bytes(len)).map_err(why("a field's length"))?;
        let value = bytes
            .get(name_end + 4..value_end)
            .ok_or_else(|| format!("{path}: a value past the end"))?;
        if name == NAME.as_bytes() {
            return value.try_into().map_err(why(NAME));
        }
        at = value_end;
    }
    Err(format!("{path} has no field {NAME}"))
}

/// One seat after a write: its log at the cell, and the ByteCommit it closed.
struct Seat {
    log: Vec<Vec<u8>>,
    committed: CommittedAt,
}

/// The ByteCommit `seat` closes at cycle 1 over its log at the cell, as
/// `economic_root_cell_vector.rs` builds it.
fn closed(
    seat: &[u8],
    namespace: &[u8],
    key: &[u8; 32],
    log: &[Vec<u8>],
) -> Result<CommittedAt, String> {
    let &(index, running_hash) = replay(namespace, key, log)
        .last()
        .ok_or_else(|| "a seat with nothing at the cell closes no commit".to_string())?;
    let tree = cell_tree([(namespace, key, index, &running_hash)]);
    let proof = CellCommitProof::from_tree(&tree, namespace, key, index, running_hash)
        .ok_or_else(|| "no inclusion proof for the leaf the tree holds".to_string())?;
    let bytes_used = log.iter().map(Vec::len).sum::<usize>();
    Ok(CommittedAt {
        commit: ByteCommit {
            member_id: seat.to_vec(),
            cycle_index: 1,
            smt_root: *tree.root(),
            bytes_used: u64::try_from(bytes_used).map_err(|e| format!("{e}"))?,
            parent_digest: cycle_one_parent_digest()?,
        },
        parent: None,
        proof,
    })
}

/// `claim` written to every seat of `cell` as a writer writes it.
fn written(cell: &RootCell, claim: &[u8]) -> Result<Vec<Seat>, String> {
    let routed = cell.routed();
    let route = routed.route();
    let keep = cell.keeps();
    let leader = leader_copy(routed, claim);
    let leader_log = vec![leader.encode()];
    let record = leader_copy_record(routed, claim, &HeldLog::of(routed, &leader_log, &keep))
        .ok_or_else(|| "the leader's log holds no copy of the claim".to_string())?;
    let mut logs = vec![leader_log];
    for position in 1..ROUTE_LEN {
        let copy = leader
            .after_leader(position, ChainSlot::Link(record.clone()), route)
            .ok_or_else(|| format!("no route position {position}"))?;
        logs.push(vec![copy.encode()]);
    }
    logs.into_iter()
        .zip(route.seats())
        .map(|(log, seat)| {
            let committed = closed(seat, routed.namespace(), routed.key(), &log)?;
            Ok(Seat { log, committed })
        })
        .collect()
}

/// What a reader holds once it has read every seat of `cell`.
fn cell_evidence(cell: &RootCell, seats: &[Seat]) -> Result<CellEvidence, String> {
    let keep = cell.keeps();
    let leader = seats
        .first()
        .ok_or_else(|| "no leader seat".to_string())?
        .committed
        .clone();
    Ok(CellEvidence {
        seats: seats
            .iter()
            .enumerate()
            .map(|(position, seat)| SeatEvidence {
                values: Some(HeldLog::of(cell.routed(), &seat.log, &keep)),
                committed: Some(seat.committed.clone()),
                leader_seen: (position > 0).then(|| leader.clone()),
            })
            .collect(),
    })
}

/// An immutable object a check read: its namespace, the address asked for,
/// its bytes.
type Served = (Vec<u8>, [u8; 32], Vec<u8>);

/// Everything published: immutable objects by address, the claims written to
/// root cells, the reserve's releases in generation order, and anchored
/// token policies. It answers with bytes; Core decides.
#[derive(Default)]
struct World {
    objects: HashMap<[u8; 32], Vec<u8>>,
    cells: Vec<(RootCell, Vec<u8>)>,
    releases: Vec<Vec<u8>>,
    policies: HashMap<[u8; 32], Vec<u8>>,
    /// Every immutable object the last check read, in order.
    served: RefCell<Vec<Served>>,
}

fn incomplete(why: impl Into<String>) -> PeerLineageFailure {
    PeerLineageFailure::Incomplete(why.into())
}

impl PeerEvidenceFetcher for World {
    fn register_key_values(
        &self,
        _genesis: &[u8; 32],
        _device_id: &[u8; 32],
        position: u64,
    ) -> Result<Vec<Vec<u8>>, PeerLineageFailure> {
        Err(incomplete(format!(
            "this store answers routed cell reads only, not a key read at {position}"
        )))
    }

    fn register_cell(&self, cell: &RootCell) -> Result<CellEvidence, PeerLineageFailure> {
        let (_, claim) = self
            .cells
            .iter()
            .find(|(held, _)| held == cell)
            .ok_or_else(|| incomplete("no claim was written to that root cell"))?;
        let seats = written(cell, claim).map_err(incomplete)?;
        cell_evidence(cell, &seats).map_err(incomplete)
    }

    fn origin_cell(
        &self,
        _cell: &dsm::offline_origin::OriginCell,
    ) -> Result<CellEvidence, PeerLineageFailure> {
        Err(incomplete("no such cell in this store"))
    }

    fn native_reserve_release(
        &self,
        reserve_id: &[u8; 32],
        generation: u64,
    ) -> Result<ReserveReleaseWin, PeerLineageFailure> {
        let genesis = reserve_genesis().map_err(incomplete)?;
        if reserve_id != genesis.reserve_id() {
            return Err(incomplete("no such reserve in this store"));
        }
        let mut lineage =
            ReserveLineage::from_genesis(&genesis).map_err(|e| incomplete(e.to_string()))?;
        for (at, envelope) in (1u64..).zip(&self.releases) {
            let before = lineage.chain().head();
            let parent_step = *lineage.head().state().predecessor();
            lineage
                .establish(envelope)
                .map_err(|e| incomplete(e.to_string()))?;
            if at == generation {
                return Ok(ReserveReleaseWin {
                    envelope_bytes: envelope.clone(),
                    parent: before,
                    parent_step,
                    child: lineage.chain().head(),
                });
            }
        }
        Err(incomplete(format!(
            "the reserve has not reached generation {generation}"
        )))
    }

    fn root_register_candidate_set(
        &self,
        network_id: &[u8],
    ) -> Result<StorageSetMembers, PeerLineageFailure> {
        if network_id != NETWORK {
            return Err(incomplete("no register set for that network"));
        }
        register_members().map_err(incomplete)
    }

    fn immutable(
        &self,
        namespace: TaggedHashDomain<'static>,
        addr: &[u8; 32],
    ) -> Result<Vec<u8>, PeerLineageFailure> {
        let bytes = self
            .objects
            .get(addr)
            .cloned()
            .ok_or_else(|| incomplete("no object at that address"))?;
        self.served
            .borrow_mut()
            .push((namespace.source_bytes().to_vec(), *addr, bytes.clone()));
        Ok(bytes)
    }

    fn held_ek_step(
        &self,
        _signer: &[u8; 32],
        _addr: &[u8; 32],
    ) -> Result<Option<Vec<u8>>, PeerLineageFailure> {
        Ok(None)
    }

    fn anchored_policy_bytes(
        &self,
        policy_commit: &[u8; 32],
    ) -> Result<Vec<u8>, PeerLineageFailure> {
        self.policies
            .get(policy_commit)
            .cloned()
            .ok_or_else(|| incomplete("no policy anchored under that commit"))
    }
}

/// A receiver that has kept nothing of any peer: every check starts at the
/// activation root.
struct NothingKept;

impl OfflineRecords for NothingKept {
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

impl KeptPeerStates for NothingKept {
    fn kept_below(
        &self,
        _genesis: &[u8; 32],
        _device_id: &[u8; 32],
        _position: u64,
    ) -> Result<Option<KeptPeerState>, PeerLineageFailure> {
        Ok(None)
    }
}

/// No step here is a conditional position.
struct NoConditional;

impl ConditionalPositionResolver for NoConditional {
    fn resolve(
        &self,
        _previous: &ValidatedEconomicRoot,
        _parent: &ParentClaimRef,
        _held: &SofiResolutionClaim,
    ) -> Result<(ValidatedEconomicRoot, AcceptedClaim), PeerLineageFailure> {
        Err(incomplete("no conditional position in this store"))
    }

    fn replay(
        &self,
        _previous: &ValidatedEconomicRoot,
        _parent: &ParentClaimRef,
        _held: &SofiResolutionClaim,
    ) -> Result<dsm::sofi::lineage::ResolvedAdvance, PeerLineageFailure> {
        Err(incomplete("no conditional position in this store"))
    }
}

/// Core's verdict on `(id, position)`: `accepted`, or `refused: ` and Core's
/// own words. An accepted step must be at `position` with the root `root`.
fn core_verdict(world: &World, id: &Ident, position: u64, root: &[u8; 32]) -> String {
    world.served.borrow_mut().clear();
    match validate_peer_step(
        world,
        NETWORK,
        &id.genesis,
        &id.devid,
        position,
        &NothingKept,
        &NoConditional,
    ) {
        Ok(checked) => {
            let validated = checked.answer().validated_root();
            assert_eq!(validated.economic_position(), position);
            assert_eq!(&validated.economic_root(), root);
            "accepted".to_string()
        }
        Err(failure) => format!("refused: {failure}"),
    }
}

// ── A trader's steps ────────────────────────────────────────────────────────

/// The relationship step a successor's evidence commits, but its operation.
#[derive(Clone)]
struct Substrate {
    rel_key: [u8; 32],
    embedded_parent: [u8; 32],
    counterparty: [u8; 32],
    entropy: Vec<u8>,
    encapsulated: Option<Vec<u8>>,
}

impl Substrate {
    /// The fixture's step, as `economic_admission_lifecycle.rs` builds it.
    fn plain() -> Self {
        Self {
            rel_key: [0xC1; 32],
            embedded_parent: [0xCE; 32],
            counterparty: [0xC2; 32],
            entropy: vec![0xC3; 32],
            encapsulated: None,
        }
    }

    /// The step a device's own advance produced.
    fn of(state: &RelationshipChainState) -> Self {
        Self {
            rel_key: state.rel_key,
            embedded_parent: state.embedded_parent,
            counterparty: state.counterparty_devid,
            entropy: state.entropy.clone(),
            encapsulated: state.encapsulated_entropy.clone(),
        }
    }

    fn tip(&self, operation: &Operation) -> [u8; 32] {
        relationship_chain_tip_v2(
            &self.rel_key,
            &self.embedded_parent,
            &self.counterparty,
            &operation.to_bytes(),
            &self.entropy,
            self.encapsulated.as_deref(),
        )
    }
}

/// One admitted step: the bytes a peer reads of it.
struct Admitted {
    position: u64,
    root_prev: [u8; 32],
    root: [u8; 32],
    claim: Vec<u8>,
    manifest: Vec<u8>,
    witness: Vec<u8>,
    successor: Vec<u8>,
    release: Option<Vec<u8>>,
}

/// A trader and the economic state its admitted steps left.
struct Trader {
    id: Ident,
    tree: EconomicSmt,
    balances: BTreeMap<[u8; 32], u64>,
    position: u64,
    root: [u8; 32],
}

impl Trader {
    fn new(id: Ident) -> Self {
        Self {
            id,
            tree: EconomicSmt::new(),
            balances: BTreeMap::new(),
            position: 0,
            root: empty_economic_root(),
        }
    }

    /// Admit `operation` on `substrate` at the next position: the successor
    /// evidence this trader's AK signs, the write set Core's producer builds
    /// for the operation, the witness, the manifest and the claim, all
    /// published to `world`. `Err` when Core's producer refuses.
    fn admit(
        &mut self,
        world: &mut World,
        operation: &Operation,
        substrate: &Substrate,
        facts: &CreditSourceFacts,
    ) -> Result<Admitted, String> {
        let key = self.id.sk.clone();
        self.admit_signed_by(world, operation, substrate, facts, &key)
    }

    /// As [`Self::admit`], the successor evidence signed by `successor_key`.
    fn admit_signed_by(
        &mut self,
        world: &mut World,
        operation: &Operation,
        substrate: &Substrate,
        facts: &CreditSourceFacts,
        successor_key: &[u8],
    ) -> Result<Admitted, String> {
        let (g, dev) = (self.id.genesis, self.id.devid);
        let operation_bytes = operation.to_bytes();
        let successor = sign_dsm_successor_evidence(
            &substrate.rel_key,
            &substrate.embedded_parent,
            &substrate.counterparty,
            &operation_bytes,
            &substrate.entropy,
            substrate.encapsulated.as_deref(),
            &g,
            &dev,
            successor_key,
        )
        .map_err(|e| format!("Core signs no successor evidence: {e}"))?;
        let c_plus = substrate.tip(operation);
        let position = self.position + 1;
        let operation_id = dsm_economic_operation_id(&g, &dev, &c_plus);
        let built = build_write_set(
            operation,
            &g,
            &dev,
            &operation_id,
            &EconomicPreState::new(&self.balances, position),
            &mut self.tree,
            facts,
        )
        .map_err(|e| format!("Core's producer builds no write set: {e:?}"))?;
        for mutation in &built.mutations {
            match (&mutation.pre_state, &mutation.post_state) {
                (_, Some(EconomicLeafState::Balance(after))) => {
                    self.balances.insert(after.policy_commit, after.amount);
                }
                (Some(EconomicLeafState::Balance(before)), None) => {
                    self.balances.remove(&before.policy_commit);
                }
                _ => {}
            }
        }
        assert_eq!(built.pre_root, self.root);
        let witness = EconomicTransitionWitness::new(
            built.pre_root,
            built.post_root,
            operation_id,
            dsm_operation_digest(&operation_bytes),
            built.mutations,
            built.credit_sources,
        )
        .map_err(why("the witness"))?;
        let witness_bytes = witness.encode().map_err(why("the witness"))?;
        let witness_addr = immutable_inner(TAG_DSM_ECONOMIC_TRANSITION_WITNESS_OBJ, &witness_bytes);
        let authority_addr = authority_evidence_addr(&self.id.authority);
        let successor_addr = successor_evidence_addr(&successor);
        let manifest = EconomicAdmissionManifest::new(
            self.id.authority_position,
            witness_addr,
            authority_addr,
            AdmissionSubstrate::DsmSuccessor {
                evidence_addr: successor_addr,
            },
            witness.derived_provenance_index(),
        )
        .map_err(why("the manifest"))?;
        let manifest_bytes = manifest.encode().map_err(why("the manifest"))?;
        let manifest_addr = manifest.addr().map_err(why("the manifest's address"))?;
        let body = EconomicRootClaimBody::new(
            g,
            dev,
            position,
            built.post_root,
            manifest_addr,
            canonical_set_id()?,
            sigalg::SPHINCS_PLUS_SPX256F,
            &self.id.pk,
            self.id.att_a,
        )
        .map_err(why("the claim body"))?;
        let claim = sign_economic_root_claim(&body, &self.id.sk).map_err(why("the claim"))?;

        world.objects.insert(witness_addr, witness_bytes.clone());
        world.objects.insert(manifest_addr, manifest_bytes.clone());
        world
            .objects
            .insert(authority_addr, self.id.authority.clone());
        world.objects.insert(successor_addr, successor.clone());
        world.cells.push((
            RootCell::new(
                &g,
                &dev,
                position,
                &self.root,
                &register_members()?,
                &canonical_set_id()?,
            )
            .map_err(why("the root cell"))?,
            claim.clone(),
        ));

        let admitted = Admitted {
            position,
            root_prev: self.root,
            root: built.post_root,
            claim,
            manifest: manifest_bytes,
            witness: witness_bytes,
            successor,
            release: None,
        };
        self.position = position;
        self.root = built.post_root;
        Ok(admitted)
    }

    /// Claim the faucet at the reserve's next generation, on `substrate`.
    fn claims_the_faucet(
        &mut self,
        world: &mut World,
        substrate: &Substrate,
    ) -> Result<Admitted, String> {
        let mut lineage =
            ReserveLineage::from_genesis(&reserve_genesis()?).map_err(|e| e.to_string())?;
        for envelope in &world.releases {
            lineage.establish(envelope).map_err(|e| e.to_string())?;
        }
        let parent = *lineage.head().state();
        let generation = parent.generation() + 1;
        let operation = Operation::FaucetClaim {
            reserve_id: *parent.reserve_id(),
            generation,
        };
        let envelope = sign_release(
            &NativeReserveReleaseBody {
                reserve_id: *parent.reserve_id(),
                parent_root: parent.root(),
                generation,
                amount: ERA_FAUCET_PAYOUT,
                recipient_genesis: self.id.genesis,
                recipient_devid: self.id.devid,
                recipient_economic_position: self.position + 1,
                recipient_operation_digest: dsm_operation_digest(&operation.to_bytes()),
                storage_set_id: canonical_set_id()?,
                source: ReleaseSource::FaucetClaimant {
                    claimant_public_key: self.id.pk.clone(),
                    claimant_att_a: self.id.att_a,
                    claimant_directory_entry: self.id.entry.clone(),
                },
            },
            &self.id.sk,
        )
        .map_err(|e| format!("Core signs no release: {e}"))?;
        world.releases.push(envelope.clone());
        let mut admitted = self.admit(
            world,
            &operation,
            substrate,
            &CreditSourceFacts::NativeReserveRelease {
                release_evidence_addr: release_evidence_addr(&envelope),
            },
        )?;
        admitted.release = Some(envelope);
        Ok(admitted)
    }
}

/// A token as a transfer names it: its policy commit, its policy's bytes and
/// its id.
struct Token {
    commit: [u8; 32],
    policy: Vec<u8>,
    id: &'static [u8],
}

fn era_token() -> Token {
    Token {
        commit: era(),
        policy: dsm::core::token::era_policy::era_policy_bytes().to_vec(),
        id: b"ERA",
    }
}

/// An unsigned online transfer of `amount` of `token` to `to`, a device and
/// its genesis.
fn transfer(
    to: (&[u8; 32], &[u8; 32]),
    amount: u64,
    token: &Token,
    nonce: u8,
    authority_policy: Option<AuthorityPolicy>,
) -> Operation {
    Operation::Transfer {
        to_device_id: to.0.to_vec(),
        to_genesis: *to.1,
        amount: Balance::amount(amount),
        policy_commit: token.commit,
        token_policy: token.policy.clone(),
        terms_commitment: TransferTerms {
            token_id: token.id.to_vec(),
            nonce: vec![nonce; 32],
            mode: TransactionMode::Unilateral,
            memo: String::new(),
            salt: vec![0x5A; 32],
        }
        .commitment(),
        signature: Vec::new(),
        authority_policy,
    }
}

/// An unsigned transfer of 0x0A0B ERA to a third device, as the debit
/// vector's position 2 sends.
fn era_debit() -> Operation {
    transfer((&[0x33; 32], &[0x6E; 32]), 0x0A0B, &era_token(), 7, None)
}

/// `operation`, a transfer, with `signature` as its own signature field and
/// `authority_policy` as its policy, every other field kept.
fn transfer_with(
    operation: &Operation,
    signature: Vec<u8>,
    authority_policy: Option<AuthorityPolicy>,
) -> Result<Operation, String> {
    match operation.clone() {
        Operation::Transfer {
            to_device_id,
            to_genesis,
            amount,
            policy_commit,
            token_policy,
            terms_commitment,
            ..
        } => Ok(Operation::Transfer {
            to_device_id,
            to_genesis,
            amount,
            policy_commit,
            token_policy,
            terms_commitment,
            signature,
            authority_policy,
        }),
        other => Err(format!("not a transfer: {other:?}")),
    }
}

/// A transfer's own signature field.
fn signature_of(operation: &Operation) -> Result<Vec<u8>, String> {
    match operation {
        Operation::Transfer { signature, .. } => Ok(signature.clone()),
        other => Err(format!("not a transfer: {other:?}")),
    }
}

fn online_checked() -> AuthorityPolicy {
    AuthorityPolicy {
        mode: AuthorityMode::OnlineChecked,
        policy_id: [0x51; 32],
        anchor_set_id: [0x52; 32],
    }
}

/// A trader of `seed` whose authority evidence is `shape`, funded by a faucet
/// claim at position 1, then the operation `operation` makes admitted on
/// `substrate` at position 2: the world, the trader, and the step at 2, or
/// why Core's producer made none.
fn debit_at_two(
    seed: u8,
    shape: Authority,
    substrate: &Substrate,
    operation: impl FnOnce(&Trader) -> Result<Operation, String>,
) -> Result<(World, Trader, Admitted), String> {
    let mut world = World::default();
    let mut trader = Trader::new(ident(seed, shape, 1)?);
    trader.claims_the_faucet(&mut world, &Substrate::plain())?;
    let op = operation(&trader)?;
    let step = trader.admit(&mut world, &op, substrate, &CreditSourceFacts::None)?;
    Ok((world, trader, step))
}

// ── The vectors ─────────────────────────────────────────────────────────────

fn put(out: &mut Vec<u8>, name: &str, bytes: &[u8]) -> Result<(), String> {
    out.push(u8::try_from(name.len()).map_err(|e| format!("the name {name}: {e}"))?);
    out.extend_from_slice(name.as_bytes());
    let len = u32::try_from(bytes.len()).map_err(|e| format!("the field {name}: {e}"))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

/// A step vector's two fields held once.
fn step_vector() -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    put(&mut out, "network", NETWORK)?;
    put(&mut out, "storage_set_id", &canonical_set_id()?)?;
    Ok(out)
}

/// One step of a step vector, every name prefixed `{variant}_`.
fn put_step(out: &mut Vec<u8>, variant: &str, id: &Ident, step: &Admitted) -> Result<(), String> {
    let mut put = |name: &str, bytes: &[u8]| put(out, &format!("{variant}_{name}"), bytes);
    put("genesis", &id.genesis)?;
    put("device", &id.devid)?;
    put("position_prev", &(step.position - 1).to_be_bytes())?;
    put("root_prev", &step.root_prev)?;
    put("authority", &id.authority)?;
    put("authority_position", &id.authority_position)?;
    put("ak", &id.pk)?;
    put("claim", &step.claim)?;
    put("manifest", &step.manifest)?;
    put("witness", &step.witness)?;
    put("successor", &step.successor)?;
    put("root", &step.root)?;
    if let Some(release) = &step.release {
        put("release", release)?;
    }
    Ok(())
}

/// Hold `bytes` to the kept vector `name`, or write it when
/// `DSM_WRITE_SHAPE_VECTORS` is set.
fn kept_vector(name: &str, bytes: &[u8]) -> Result<(), String> {
    let path = format!("{}/tests/vectors/{name}", env!("CARGO_MANIFEST_DIR"));
    let found = match std::fs::read(&path) {
        Ok(kept) if kept == bytes => return Ok(()),
        Ok(kept) => format!("holds {} other bytes", kept.len()),
        Err(e) => format!("cannot be read ({e})"),
    };
    if std::env::var_os("DSM_WRITE_SHAPE_VECTORS").is_some() {
        return std::fs::write(&path, bytes).map_err(|e| format!("{path}: {e}"));
    }
    let fresh = format!("{}/{name}", env!("CARGO_TARGET_TMPDIR"));
    std::fs::write(&fresh, bytes).map_err(|e| format!("{fresh}: {e}"))?;
    Err(format!(
        "{path} {found}: this run's {} bytes are in {fresh}. Run with \
         DSM_WRITE_SHAPE_VECTORS=1 to keep them.",
        bytes.len()
    ))
}

// ── Controls: the harness's plain step passes, and the check can refuse ────

/// The harness's own plain debit: one delegation, one transition, the device
/// alone, a signed ERA transfer, 32 bytes of entropy, no encapsulated part.
/// Core accepts it, as it accepts the debit vector's position 2.
#[test]
fn core_accepts_the_plain_debit_this_harness_builds() -> Result<(), String> {
    let (world, trader, step) = debit_at_two(0x72, Authority::Plain, &Substrate::plain(), |t| {
        t.id.signs(&era_debit())
    })?;
    assert_eq!(step.successor.len(), SUCCESSOR_BYTES);
    assert_eq!(trader.id.authority.len(), AUTHORITY_BYTES);
    assert_eq!(core_verdict(&world, &trader.id, 2, &step.root), "accepted");
    let mut out = step_vector()?;
    put_step(&mut out, "plain", &trader.id, &step)?;
    kept_vector("shape_0_plain_debit.bin", &out)
}

/// The same step, its successor evidence signed by another device's key:
/// Core refuses, so an `accepted` here is Core's verdict and not the
/// harness's.
#[test]
fn core_refuses_a_successor_signed_by_another_key() -> Result<(), String> {
    let mut world = World::default();
    let mut trader = Trader::new(ident(0x72, Authority::Plain, 1)?);
    trader.claims_the_faucet(&mut world, &Substrate::plain())?;
    let other = ident(0x73, Authority::Plain, 1)?;
    let op = trader.id.signs(&era_debit())?;
    let step = trader.admit_signed_by(
        &mut world,
        &op,
        &Substrate::plain(),
        &CreditSourceFacts::None,
        &other.sk,
    )?;
    assert_eq!(
        core_verdict(&world, &trader.id, 2, &step.root),
        "refused: peer lineage INVALID: successor evidence at 2: successor evidence: sigma_dsm \
         does not verify under the proven AK"
    );
    Ok(())
}

// ── Shape 2: the operation's own signature field ────────────────────────────

/// SHAPE 2. A transfer whose own signature field is not a signature: empty,
/// seven bytes, and 49,856 zero bytes. Core's check of the step never reads
/// that field: it accepts all three.
#[test]
fn core_accepts_a_transfer_whose_own_signature_field_is_not_a_signature() -> Result<(), String> {
    let mut out = step_vector()?;
    let fields: [(&str, Vec<u8>); 3] = [
        ("empty", Vec::new()),
        ("seven", vec![0x5A; 7]),
        ("zeros", vec![0; SPX_SIGNATURE_BYTES]),
    ];
    for (variant, field) in fields {
        let (world, trader, step) =
            debit_at_two(0x72, Authority::Plain, &Substrate::plain(), |_| {
                transfer_with(&era_debit(), field.clone(), None)
            })?;
        assert_eq!(
            core_verdict(&world, &trader.id, 2, &step.root),
            "accepted",
            "{variant}"
        );
        put_step(&mut out, variant, &trader.id, &step)?;
    }
    kept_vector("shape_2_operation_signature.bin", &out)
}

// ── Shape 3: entropy of another length ──────────────────────────────────────

/// SHAPE 3. Successor evidence whose entropy is not 32 bytes: none, 31 and
/// 64. Core recomputes the chain tip over whatever length it is given and
/// accepts.
#[test]
fn core_accepts_entropy_of_another_length() -> Result<(), String> {
    let mut out = step_vector()?;
    for (variant, entropy) in [
        ("none", Vec::new()),
        ("short", vec![0xC3; 31]),
        ("long", vec![0xC3; 64]),
    ] {
        let substrate = Substrate {
            entropy,
            ..Substrate::plain()
        };
        let (world, trader, step) = debit_at_two(0x72, Authority::Plain, &substrate, |t| {
            t.id.signs(&era_debit())
        })?;
        assert_eq!(
            core_verdict(&world, &trader.id, 2, &step.root),
            "accepted",
            "{variant}"
        );
        put_step(&mut out, variant, &trader.id, &step)?;
    }
    kept_vector("shape_3_entropy.bin", &out)
}

// ── Shape 4: encapsulated entropy present ───────────────────────────────────

/// SHAPE 4. Successor evidence with its encapsulated part present (field 6),
/// of 32 bytes and of 1,088. Core folds it into the chain tip and accepts.
#[test]
fn core_accepts_an_encapsulated_part() -> Result<(), String> {
    let mut out = step_vector()?;
    for (variant, encapsulated) in [("small", vec![0xE4; 32]), ("kem", vec![0xE4; 1_088])] {
        let substrate = Substrate {
            encapsulated: Some(encapsulated),
            ..Substrate::plain()
        };
        let (world, trader, step) = debit_at_two(0x72, Authority::Plain, &substrate, |t| {
            t.id.signs(&era_debit())
        })?;
        assert_eq!(
            core_verdict(&world, &trader.id, 2, &step.root),
            "accepted",
            "{variant}"
        );
        put_step(&mut out, variant, &trader.id, &step)?;
    }
    kept_vector("shape_4_encapsulated.bin", &out)
}

// ── Shape 6: authority evidence of more than one of each ────────────────────

/// SHAPE 6. Authority evidence with a device not alone in its tree, with two
/// transitions, and with two delegations and two transitions, the claims
/// bound at the last transition. Core resolves each and accepts the debit.
#[test]
fn core_accepts_authority_evidence_of_more_than_one_delegation_transition_or_device(
) -> Result<(), String> {
    let mut out = step_vector()?;
    for (variant, shape) in [
        ("device", Authority::SecondDevice),
        ("transition", Authority::SecondTransition),
        ("delegation", Authority::SecondDelegation),
    ] {
        let (world, trader, step) = debit_at_two(0x72, shape, &Substrate::plain(), |t| {
            t.id.signs(&era_debit())
        })?;
        assert_ne!(trader.id.authority.len(), AUTHORITY_BYTES, "{variant}");
        assert_eq!(
            core_verdict(&world, &trader.id, 2, &step.root),
            "accepted",
            "{variant}"
        );
        put_step(&mut out, variant, &trader.id, &step)?;
    }
    kept_vector("shape_6_authority.bin", &out)
}

// ── Shape 7: authority evidence carrying entries Core does not consult ─────

/// SHAPE 7. Authority evidence bound at `T_0` that also carries a later
/// transition (signed, and with a signature field of zeroes) or a later
/// delegation. Core's fold stops at the bound position and never reads them:
/// it accepts all three.
#[test]
fn core_accepts_authority_evidence_carrying_entries_it_does_not_consult() -> Result<(), String> {
    let mut out = step_vector()?;
    for (variant, shape) in [
        ("transition", Authority::LaterTransition),
        ("unsigned", Authority::LaterTransitionUnsigned),
        ("delegation", Authority::LaterDelegation),
    ] {
        let (world, trader, step) = debit_at_two(0x72, shape, &Substrate::plain(), |t| {
            t.id.signs(&era_debit())
        })?;
        assert_ne!(trader.id.authority.len(), AUTHORITY_BYTES, "{variant}");
        assert_eq!(
            core_verdict(&world, &trader.id, 2, &step.root),
            "accepted",
            "{variant}"
        );
        put_step(&mut out, variant, &trader.id, &step)?;
    }
    kept_vector("shape_7_authority_unconsulted.bin", &out)
}

// ── Shape 8: a release of another generation or another entry ──────────────

/// SHAPE 8. A faucet claim at generation 2 (another trader claimed
/// generation 1), a claim whose directory entry's evidence has a sibling in
/// its inclusion proof, and a claim whose entry is a byte longer (its counter
/// is 200). Core accepts each at position 1.
#[test]
fn core_accepts_a_release_of_generation_two_or_with_another_entry() -> Result<(), String> {
    let mut out = step_vector()?;

    // Generation 2: the trader 0x41 claims first.
    let mut world = World::default();
    let mut first = Trader::new(ident(0x41, Authority::Plain, 1)?);
    let first_step = first.claims_the_faucet(&mut world, &Substrate::plain())?;
    assert_eq!(
        core_verdict(&world, &first.id, 1, &first_step.root),
        "accepted"
    );
    let mut second = Trader::new(ident(0x72, Authority::Plain, 1)?);
    let step = second.claims_the_faucet(&mut world, &Substrate::plain())?;
    assert_eq!(core_verdict(&world, &second.id, 1, &step.root), "accepted");
    put_step(&mut out, "second", &second.id, &step)?;

    for (variant, shape, counter) in [
        ("device", Authority::SecondDevice, 1),
        ("counter", Authority::Plain, 200),
    ] {
        let mut world = World::default();
        let mut trader = Trader::new(ident(0x72, shape, counter)?);
        let step = trader.claims_the_faucet(&mut world, &Substrate::plain())?;
        assert_eq!(
            core_verdict(&world, &trader.id, 1, &step.root),
            "accepted",
            "{variant}"
        );
        put_step(&mut out, variant, &trader.id, &step)?;
    }
    kept_vector("shape_8_release.bin", &out)
}

// ── Shapes 9 and 1: a token's creation, and a transfer of that token ───────

/// A device-created, transferable token policy whose whole supply is released
/// to `creator` at creation, as `economic_provenance_semantics.rs` builds it.
fn created_policy(creator: (&[u8; 32], &[u8; 32]), supply: u128) -> Vec<u8> {
    let mut blob = vec![
        3,
        0,
        0,
        dsm::economic::token_policy::POLICY_FLAG_TRANSFERABLE,
        0,
    ];
    blob.extend_from_slice(creator.0);
    blob.extend_from_slice(creator.1);
    blob.extend_from_slice(&[1, 1]);
    blob.extend_from_slice(&3u16.to_be_bytes());
    blob.extend_from_slice(b"key");
    blob.push(3);
    blob.extend_from_slice(b"TKN");
    blob.extend_from_slice(&5u16.to_be_bytes());
    blob.extend_from_slice(b"Token");
    blob.push(0);
    blob.extend_from_slice(&supply.to_be_bytes());
    blob.extend_from_slice(&0u16.to_be_bytes());
    blob.extend_from_slice(&0u16.to_be_bytes());
    blob.push(dsm::economic::token_policy::ALLOWLIST_KIND_NONE);
    blob.extend_from_slice(&0u16.to_be_bytes());
    proto::TokenPolicyV3 { policy_bytes: blob }.encode_to_vec()
}

/// SHAPE 9, then SHAPE 1. A trader funded by the faucet creates a token at
/// position 2: the creation fee is debited and the whole supply credited from
/// the token's genesis release. At position 3 it sends 25 of that token to a
/// third device. Core accepts both steps.
#[test]
fn core_accepts_a_token_creation_credit_and_a_transfer_of_that_token() -> Result<(), String> {
    const SUPPLY: u64 = 1_000_000;
    let mut world = World::default();
    let mut trader = Trader::new(ident(0x72, Authority::Plain, 1)?);
    trader.claims_the_faucet(&mut world, &Substrate::plain())?;
    let policy = created_policy((&trader.id.genesis, &trader.id.devid), u128::from(SUPPLY));
    let commit =
        dsm::crypto::blake3::domain_hash_bytes(dsm::common::domain_tags::TAG_DSM_POLICY, &policy);
    world.policies.insert(commit, policy.clone());

    let create = Operation::CreateToken {
        token_id: b"TKN".to_vec(),
        initial_supply: Balance::amount(SUPPLY),
        policy_commit: commit,
        fee_amount: dsm::core::token::TOKEN_CREATION_FEE_ERA,
        name: "Token".into(),
        symbol: "TKN".into(),
        decimals: 0,
        metadata_uri: None,
        signature: Vec::new(),
    };
    let create = trader.id.signs(&create)?;
    let created = trader.admit(
        &mut world,
        &create,
        &Substrate::plain(),
        &CreditSourceFacts::GenesisRelease,
    )?;
    assert_eq!(trader.balances.get(&commit), Some(&SUPPLY));
    assert_eq!(
        core_verdict(&world, &trader.id, 2, &created.root),
        "accepted"
    );

    let token = Token {
        commit,
        policy: policy.clone(),
        id: b"TKN",
    };
    let send = trader
        .id
        .signs(&transfer((&[0x33; 32], &[0x6E; 32]), 25, &token, 7, None))?;
    let sent = trader.admit(
        &mut world,
        &send,
        &Substrate::plain(),
        &CreditSourceFacts::None,
    )?;
    assert_eq!(trader.balances.get(&commit), Some(&(SUPPLY - 25)));
    assert_eq!(core_verdict(&world, &trader.id, 3, &sent.root), "accepted");

    let mut out = step_vector()?;
    put(&mut out, "policy", &policy)?;
    put(&mut out, "policy_commit", &commit)?;
    put_step(&mut out, "create", &trader.id, &created)?;
    put_step(&mut out, "send", &trader.id, &sent)?;
    kept_vector("shape_1_9_token.bin", &out)
}

// ── Credits: shape 5, and the payee's operation against the payer's ────────

/// A payment of 10 ERA from A to B: A's faucet claim at 1 and debit at 2, the
/// acceptance bundle both sides sign, and B's credit at 1.
struct Payment {
    world: World,
    a: Trader,
    b: Trader,
    a_steps: [Admitted; 2],
    credit: Admitted,
}

/// The payment, B's own successor carrying the operation `payee_operation`
/// makes from B's identity and the payer's signed operation.
fn payment(
    payee_operation: impl FnOnce(&Ident, &Operation) -> Result<Operation, String>,
) -> Result<Payment, String> {
    const AMOUNT: u64 = 10;
    let mut world = World::default();
    let mut a = Trader::new(ident(0xA1, Authority::Plain, 1)?);
    let mut b = Trader::new(ident(0xB2, Authority::Plain, 1)?);
    let (a_dev, b_dev) = (a.id.devid, b.id.devid);

    // A's device chain, by the real advance: its faucet claim on its own
    // relationship, then the transfer on its relationship with B.
    let claim = Operation::FaucetClaim {
        reserve_id: *reserve_genesis()?.reserve_id(),
        generation: 1,
    };
    let prepared = PendingEconomicAdmission::prepared(
        PendingAdmissionKind::DsmBacked,
        1,
        empty_economic_root(),
        dsm_operation_digest(&claim.to_bytes()),
    );
    let claimed = DeviceState::genesis_head(a.id.genesis, a_dev, a.id.pk.clone())
        .with_pending_economic_admission(Some(prepared))
        .advance(
            compute_smt_key(&a_dev, &a_dev),
            a_dev,
            claim,
            &[BalanceDelta {
                policy_commit: era(),
                direction: BalanceDirection::Credit,
                amount: ERA_FAUCET_PAYOUT,
            }],
            None,
        )
        .map_err(why("A's claim advances"))?;
    let a_first = a.claims_the_faucet(&mut world, &Substrate::of(&claimed.new_chain_state))?;

    let unsigned = transfer((&b_dev, &b.id.genesis), AMOUNT, &era_token(), 9, None);
    let cleared_bytes = unsigned.to_bytes();
    let signed = a.id.signs(&unsigned)?;
    let outcome = claimed
        .new_device_state
        .with_pending_economic_admission(None)
        .relationship_established_by_fixture(b_dev)
        .map_err(why("A's relationship with B"))?
        .advance(
            compute_smt_key(&a_dev, &b_dev),
            b_dev,
            signed.clone(),
            &[BalanceDelta {
                policy_commit: era(),
                direction: BalanceDirection::Debit,
                amount: AMOUNT,
            }],
            None,
        )
        .map_err(why("A's transfer advances"))?;
    let a_substrate = Substrate::of(&outcome.new_chain_state);
    assert_eq!(
        outcome.new_chain_state.operation.to_bytes(),
        signed.to_bytes()
    );
    let a_second = a.admit(&mut world, &signed, &a_substrate, &CreditSourceFacts::None)?;

    // The receipt of A's step, as the one producer builds it, and A's side.
    let mut receipt = StitchedReceiptV2::of_step(
        a.id.genesis,
        a_dev,
        b_dev,
        &outcome,
        None,
        &DeviceTreeAcceptanceCommitment::from_root(DeviceTree::single(a_dev).root()),
    )
    .map_err(why("the receipt"))?;
    assert_eq!(receipt.child_tip, a_substrate.tip(&signed));
    let ek_a =
        generate_keypair_from_seed(SphincsVariant::SPX256f, &[0xEA; 32]).map_err(why("EK_A"))?;
    let ek_b =
        generate_keypair_from_seed(SphincsVariant::SPX256f, &[0xEB; 32]).map_err(why("EK_B"))?;
    let parent_tip = receipt.parent_tip;
    receipt.ek_pk_a = ek_a.public_key.clone();
    receipt.ek_cert_a =
        sign_ek_cert(&a.id.sk, &ek_a.public_key, &parent_tip).map_err(why("A certifies its EK"))?;
    let commitment = receipt
        .compute_commitment()
        .map_err(why("the receipt's commitment"))?;
    receipt.sig_a = sphincs_sign(
        &ek_a.secret_key,
        &compute_receipt_challenge_response_target(&commitment, &commitment),
    )
    .map_err(why("A signs the receipt"))?;
    let evidence_a = receipt
        .to_full_protobuf()
        .map_err(why("the receipt's bytes"))?;
    let request = proto::OnlineTransferRequest {
        signature: sphincs_sign(&a.id.sk, &cleared_bytes).map_err(why("A signs the transfer"))?,
        canonical_operation_bytes: cleared_bytes,
        ..Default::default()
    };

    // B's own successor, on its side of the relationship, and its
    // countersignature over that successor's pair.
    let b_operation = payee_operation(&b.id, &signed)?;
    let b_substrate = Substrate {
        rel_key: compute_smt_key(&b_dev, &a_dev),
        embedded_parent: [0xBE; 32],
        counterparty: a_dev,
        entropy: vec![0xB3; 32],
        encapsulated: None,
    };
    let b_pair = (b_substrate.embedded_parent, b_substrate.tip(&b_operation));
    let countersign = proto::ReceiptCountersignB {
        commitment: commitment.to_vec(),
        receipt_evidence_digest_a: dsm::crypto::blake3::domain_hash_bytes(
            dsm::common::domain_tags::TAG_DSM_RECEIPT_EVIDENCE_A,
            &evidence_a,
        )
        .to_vec(),
        sig_b: sphincs_sign(
            &ek_b.secret_key,
            &compute_receipt_b_canonical_target(&commitment, &commitment, &b_pair.0, &b_pair.1),
        )
        .map_err(why("B countersigns"))?,
        ek_cert_b: sign_ek_cert(&b.id.sk, &ek_b.public_key, &parent_tip)
            .map_err(why("B certifies its EK"))?,
        ek_pk_b: ek_b.public_key.clone(),
        b_parent_tip: b_pair.0.to_vec(),
        b_child_tip: b_pair.1.to_vec(),
        recipient_economic_release_addr: Vec::new(),
    };
    let bundle = proto::PeerTransferAcceptanceEvidenceV1 {
        transfer_request_bytes: request.encode_to_vec(),
        receipt_evidence_a_bytes: evidence_a,
        receipt_countersign_b_bytes: countersign.encode_to_vec(),
        a_prior_step_addr: None,
        b_prior_step_addr: None,
    }
    .encode_to_vec();
    let bundle_addr = acceptance_evidence_addr(&bundle);
    world.objects.insert(bundle_addr, bundle);

    let credit = b.admit(
        &mut world,
        &b_operation,
        &b_substrate,
        &CreditSourceFacts::PeerDebit {
            peer_genesis: a.id.genesis,
            peer_devid: a_dev,
            peer_economic_position: 2,
            peer_debit_mutation_index: 0,
            acceptance_evidence_addr: bundle_addr,
        },
    )?;
    Ok(Payment {
        world,
        a,
        b,
        a_steps: [a_first, a_second],
        credit,
    })
}

/// Core's verdict on B's credit at position 1, and the credit vector of what
/// that check read.
fn credit_verdict(p: &Payment) -> Result<(String, Vec<u8>), String> {
    let verdict = core_verdict(&p.world, &p.b.id, 1, &p.credit.root);
    let mut out = Vec::new();
    put(&mut out, "network", NETWORK)?;
    put(&mut out, "a_genesis", &p.a.id.genesis)?;
    put(&mut out, "a_device", &p.a.id.devid)?;
    put(&mut out, "b_genesis", &p.b.id.genesis)?;
    put(&mut out, "b_device", &p.b.id.devid)?;
    put(&mut out, "a_claim_1", &p.a_steps[0].claim)?;
    put(&mut out, "a_claim_2", &p.a_steps[1].claim)?;
    put(&mut out, "b_claim_1", &p.credit.claim)?;
    put(&mut out, "a_root_1", &p.a_steps[0].root)?;
    put(&mut out, "a_root_2", &p.a_steps[1].root)?;
    put(&mut out, "b_root_1", &p.credit.root)?;
    let mut objects: Vec<Served> = Vec::new();
    for object in p.world.served.borrow().iter() {
        if !objects.contains(object) {
            objects.push(object.clone());
        }
    }
    let count = u64::try_from(objects.len()).map_err(why("the object count"))?;
    put(&mut out, "objects", &count.to_be_bytes())?;
    for (i, (namespace, addr, bytes)) in objects.iter().enumerate() {
        put(&mut out, &format!("obj{i}_ns"), namespace)?;
        put(&mut out, &format!("obj{i}_addr"), addr)?;
        put(&mut out, &format!("obj{i}_bytes"), bytes)?;
    }
    Ok((verdict, out))
}

/// The control for the credits: B's own successor carries the payer's signed
/// operation, byte for byte. Core accepts the credit.
#[test]
fn core_accepts_a_credit_whose_own_operation_is_the_payers() -> Result<(), String> {
    let p = payment(|_, payers| Ok(payers.clone()))?;
    let (verdict, vector) = credit_verdict(&p)?;
    assert_eq!(verdict, "accepted");
    assert_eq!(p.credit.successor.len(), SUCCESSOR_BYTES);
    kept_vector("shape_credit_same_operation.bin", &vector)
}

/// SHAPE 5. B's own successor carries the payer's operation with the
/// OnlineChecked authority policy added (74 more bytes). Core accepts the
/// credit.
#[test]
fn core_accepts_a_credit_whose_own_successor_carries_the_online_checked_tail() -> Result<(), String>
{
    let p =
        payment(|_, payers| transfer_with(payers, signature_of(payers)?, Some(online_checked())))?;
    let (verdict, vector) = credit_verdict(&p)?;
    assert_eq!(verdict, "accepted");
    assert_eq!(p.credit.successor.len(), SUCCESSOR_BYTES + 74);
    kept_vector("shape_5_credit_online_checked.bin", &vector)
}

/// THE UNDETERMINED ITEM. B's own successor carries an operation that is not
/// the payer's: the same recipient device, token and amount, but other terms
/// and another recipient genesis, and signed by B. Core never compares the
/// two operations: it accepts the credit.
#[test]
fn core_accepts_a_credit_whose_own_operation_is_not_the_payers() -> Result<(), String> {
    let p = payment(|b, payers| {
        let own = b.signs(&transfer(
            (&b.devid, &[0x6E; 32]),
            10,
            &era_token(),
            0x44,
            None,
        ))?;
        assert_ne!(
            own.with_cleared_signature().to_bytes(),
            payers.with_cleared_signature().to_bytes()
        );
        Ok(own)
    })?;
    let (verdict, vector) = credit_verdict(&p)?;
    assert_eq!(verdict, "accepted");
    assert_eq!(p.credit.successor.len(), SUCCESSOR_BYTES);
    kept_vector("shape_credit_other_operation.bin", &vector)
}

/// What Core does hold the payee's own operation to: its amount. B's own
/// operation names 11 where the payer sent 10, and Core refuses the credit.
#[test]
fn core_refuses_a_credit_whose_own_operation_names_another_amount() -> Result<(), String> {
    let p = payment(|b, _| b.signs(&transfer((&b.devid, &b.genesis), 11, &era_token(), 9, None)))?;
    let (verdict, _) = credit_verdict(&p)?;
    assert_eq!(
        verdict,
        "refused: peer lineage INVALID: validation at 1: credit provenance: the source funds 10 \
         but the credit adds 11"
    );
    Ok(())
}
