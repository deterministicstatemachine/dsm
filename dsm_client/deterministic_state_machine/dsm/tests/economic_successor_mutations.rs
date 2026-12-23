// SPDX-License-Identifier: Apache-2.0

//! Mutated successor evidence, each run through Core's own check of a peer.
//!
//! The proof of an economic step (research/leanvm) must accept exactly what
//! Core accepts. `economic_acceptance_shapes.rs` records shapes of a whole
//! step; this file varies one object of a step, its successor evidence, and
//! records Core's verdict on every variant, the refused ones too. A trader is
//! funded by a faucet claim at position 1; each variant is a step at position
//! 2 whose manifest names the variant's evidence bytes, published with the
//! other objects of the step to an in-memory store, every claim naming its
//! parent claim (DSM Amendment A48), and Core's one-hop check of a peer's
//! step, [`peer_root_at`], gives the verdict: the step validated from its own
//! parent (Amendment A14). Nothing here calls a decoder alone and reads its
//! answer as acceptance.
//!
//! A variant Core's producer would not build (bytes that are not the
//! canonical encoding, an operation `build_write_set` refuses) is assembled
//! by hand: the evidence's fields are written field by field, the device's
//! signature is the trader's key's over `substrate_signing_digest` of the
//! commitment and operation digest the bytes carry, and the witness is the
//! producer's write set for the plain transfer of the same amount with the
//! variant's own operation digest and operation id. So where Core refuses,
//! it refuses the variant's evidence or operation, not a missing object.
//!
//! The second test records Core's `parse_token_policy` on policy bytes:
//! what `moved_token_policy` asks of the policy a transfer carries.
//!
//! ## The vectors
//!
//! Each field is its name's length (one byte), its name, its length (four
//! bytes, big-endian), its bytes.
//!
//! `shape_successor_mutations.bin` holds `network`, `genesis`, `device` and
//! `ak` once (one trader makes every variant), `variants` (a u64 big-endian
//! count), then for variant i: `v{i}_name`, `v{i}_successor`, `v{i}_verdict`
//! (`accepted`, or `refused: ` and Core's own words).
//!
//! `shape_token_policies.bin` holds `policies` (a count), then for policy i:
//! `p{i}_name`, `p{i}_bytes`, `p{i}_verdict` (`parses: transferable`,
//! `parses: not transferable`, or `refused: ` and Core's words) and, of a
//! policy that parses, `p{i}_burn` (`burn enabled` or `burn not enabled`).
//!
//! With `DSM_WRITE_SHAPE_VECTORS` set a run writes the vectors it built into
//! `tests/vectors`; without it a run compares with the kept files. Run as
//! `economic_acceptance_shapes.rs` is run, from
//! `dsm_client/deterministic_state_machine`:
//! `cargo test --release -p dsm --test economic_successor_mutations`.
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
use dsm::common::domain_tags::{TAG_DSM_ECONOMIC_TRANSITION_WITNESS_OBJ, TAG_DSM_POLICY};
use dsm::core::identity::directory::{
    DirectoryEntry, DirectoryEntryBody, FIRST_INBOX_LOCK_LEN, KYBER_PUBLIC_KEY_LEN,
};
use dsm::core::identity::genesis_v2::{derive_atta, genesis_authority_policy_hash};
use dsm::core::identity::genesis_v3::derive_genesis_v3_self_attested;
use dsm::crypto::blake3::domain_hash_bytes;
use dsm::crypto::domain::TaggedHashDomain;
use dsm::crypto::sphincs::sphincs_sign;
use dsm::economic::admission::{dsm_economic_operation_id, dsm_operation_digest};
use dsm::economic::authority_evidence::authority_evidence_addr;
use dsm::economic::claim::{AdmissionSubstrate, EconomicAdmissionManifest, EconomicRootClaimBody};
use dsm::economic::claim_envelope::sign_economic_root_claim;
use dsm::economic::lineage::{AcceptedClaim, ValidatedEconomicRoot};
use dsm::economic::native_reserve::{
    release_evidence_addr, sign_release, NativeReserveReleaseBody, NativeReserveState,
    ReleaseSource, ReserveLineage, ERA_FAUCET_PAYOUT,
};
use dsm::economic::peer_lineage::{
    peer_root_at, ConditionalPositionResolver, OfflineRecords, PeerEvidenceFetcher,
    PeerOfflineAccount,
};
use dsm::economic::provenance::{PeerLineageFailure, ReserveReleaseWin};
use dsm::economic::register::{pinned_root_register_members, resolve_root_register_profile, RootCell};
use dsm::economic::state::EconomicLeafState;
use dsm::economic::successor_evidence::{
    sign_dsm_successor_evidence, substrate_signing_digest, successor_evidence_addr,
};
use dsm::economic::token_policy::{
    parse_token_policy, ALLOWLIST_KIND_INLINE, ALLOWLIST_KIND_NONE, POLICY_FLAG_ALLOWLIST,
    POLICY_FLAG_BURN, POLICY_FLAG_TRANSFERABLE,
};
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
use dsm::types::device_state::relationship_chain_tip_v2;
use dsm::types::operations::{
    AuthorityMode, AuthorityPolicy, Operation, TransactionMode, TransferTerms,
};
use dsm::types::proto;
use dsm::types::token_types::Balance;

const NETWORK: &[u8] = b"dsm-testnet";

/// The length of an SPX256f signature.
const SPX_SIGNATURE_BYTES: usize = 49_856;

/// Successor evidence of a signed ERA transfer with 32 bytes of entropy, no
/// encapsulated part and no authority policy: the layout the proof's
/// reference read before it read a stream.
const SUCCESSOR_BYTES: usize = 100_103;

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

// ── The trader's identity ───────────────────────────────────────────────────

/// A trader's identity: one delegation, one transition, the device alone in
/// its tree, as `economic_acceptance_shapes.rs` builds its plain one.
#[derive(Clone)]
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

/// The identity of the wallet seed `[seed; 64]`.
fn ident(seed: u8) -> Result<Ident, String> {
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
    let d0_signed = proto::SignedAuthorityObjectV1 {
        ccb: d0.encode().map_err(why("D_0"))?,
        signature: sphincs_sign(
            &genesis.grk_secret,
            &d0.signing_digest().map_err(why("D_0"))?,
        )
        .map_err(why("the GRK signs"))?,
    };
    let tree = DeviceTree::single(genesis.devid);
    let t0 = DeviceTreeRootTransition {
        genesis_id: genesis.g,
        predecessor_transition_digest: transition_genesis_sentinel(),
        new_root: tree.root(),
        version_number: 0,
        delegation_digest: d0.digest().map_err(why("D_0"))?,
    };
    let t0_signed = proto::SignedAuthorityObjectV1 {
        ccb: t0.encode(),
        signature: sphincs_sign(&genesis.ak_secret, &t0.signing_digest())
            .map_err(why("the AK signs"))?,
    };
    let att_a = derive_atta(&wallet_seed, &genesis.g, 0);
    let authority = proto::AuthorityEvidenceV1 {
        genesis_params_ccb: params.encode().map_err(why("genesis params"))?,
        delegations: vec![d0_signed],
        transitions: vec![t0_signed],
        inclusion_proof: tree
            .proof(&genesis.devid)
            .ok_or_else(|| "the device is not in its own tree".to_string())?
            .to_bytes(),
        ak_public_key: genesis.ak_public.clone(),
        atta: att_a.to_vec(),
    }
    .encode_to_vec();
    let body = DirectoryEntryBody {
        genesis: genesis.g,
        device_id: genesis.devid,
        ak_public_key: genesis.ak_public.clone(),
        att_a,
        kyber_public_key: vec![seed; KYBER_PUBLIC_KEY_LEN],
        first_inbox_lock_public_key: vec![seed ^ 0xF1; FIRST_INBOX_LOCK_LEN],
        cell_lock_public_key: vec![seed ^ 0xC1; dsm::owned_cell::CELL_LOCK_LEN],
        counter: 1,
        authority_position: t0.digest(),
        authority_evidence: authority.clone(),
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
        authority_position: t0.digest(),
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
#[derive(Default, Clone)]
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
        genesis: &[u8; 32],
        device_id: &[u8; 32],
        position: u64,
    ) -> Result<Vec<Vec<u8>>, PeerLineageFailure> {
        // Every claim written at `position` of the register, as a member holds it: a route entry under the
        // register's key (where to look; Core then reads the cell routed from the parent each names).
        Ok(self
            .cells
            .iter()
            .filter(|(cell, _)| {
                cell.genesis() == genesis
                    && cell.device_id() == device_id
                    && cell.economic_position() == position
            })
            .map(|(cell, claim)| {
                let routed = cell.routed();
                dsm::route_chain::RouteEntry::at_leader(
                    routed.namespace().to_vec(),
                    *routed.key(),
                    claim.clone(),
                    routed.route(),
                )
                .encode()
            })
            .collect())
    }

    fn payer_carries(
        &self,
        _genesis: &[u8; 32],
        _device_id: &[u8; 32],
        position: u64,
    ) -> Result<Vec<Vec<u8>>, PeerLineageFailure> {
        // Core's one-hop check of a step (`peer_root_at`) reads no carry; this store publishes none.
        Err(incomplete(format!(
            "no carry is published in this store, at position {position}"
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

    fn finalized_at(
        &self,
        leg: &dsm::sofi::wire::PrecommitLeg,
        attempt: u64,
        _included: &[dsm::route_chain::ChainSlot],
    ) -> Result<Option<[u8; 32]>, PeerLineageFailure> {
        Err(PeerLineageFailure::Incomplete(format!(
            "no vault's cell in this test: attempt {attempt} at {:?}",
            leg.vault_id
        )))
    }

    fn created_at(
        &self,
        creation: &dsm::economic::payer_carry::Creation,
        _included: &[dsm::route_chain::ChainSlot],
    ) -> Result<Option<[u8; 32]>, PeerLineageFailure> {
        Err(PeerLineageFailure::Incomplete(format!(
            "no owner's cell in this test: position {}",
            creation.position
        )))
    }
}

/// Core's verdict on `(id, position)`: `accepted`, or `refused: ` and Core's
/// own words. An accepted step must be at `position` with the root `root`.
fn core_verdict(world: &World, id: &Ident, position: u64, root: &[u8; 32]) -> String {
    world.served.borrow_mut().clear();
    match peer_root_at(
        world,
        NETWORK,
        &id.genesis,
        &id.devid,
        position,
        &NothingKept,
        &NoConditional,
    ) {
        Ok(checked) => {
            let (validated, _) = checked.answer();
            assert_eq!(validated.economic_position(), position);
            assert_eq!(&validated.economic_root(), root);
            "accepted".to_string()
        }
        Err(failure) => format!("refused: {failure}"),
    }
}
// ── The trader ──────────────────────────────────────────────────────────────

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
    /// The fixture's step, as `economic_acceptance_shapes.rs` builds it.
    fn plain() -> Self {
        Self {
            rel_key: [0xC1; 32],
            embedded_parent: [0xCE; 32],
            counterparty: [0xC2; 32],
            entropy: vec![0xC3; 32],
            encapsulated: None,
        }
    }

    fn tip(&self, operation_bytes: &[u8]) -> [u8; 32] {
        relationship_chain_tip_v2(
            &self.rel_key,
            &self.embedded_parent,
            &self.counterparty,
            operation_bytes,
            &self.entropy,
            self.encapsulated.as_deref(),
        )
    }
}

/// A step's successor evidence as its manifest names it, and what its
/// witness and operation id take from it.
struct Evidence {
    bytes: Vec<u8>,
    operation_digest: [u8; 32],
    c_plus: [u8; 32],
}

/// One admitted step: its position and the root it left.
struct Admitted {
    root: [u8; 32],
}

/// A trader and the economic state its admitted steps left.
#[derive(Clone)]
struct Trader {
    id: Ident,
    tree: EconomicSmt,
    balances: BTreeMap<[u8; 32], u64>,
    position: u64,
    root: [u8; 32],
    /// The claim this trader's last step registered: what its next claim names as its parent (DSM Amendment A48).
    claim: Option<Vec<u8>>,
}

impl Trader {
    fn new(id: Ident) -> Self {
        Self {
            id,
            tree: EconomicSmt::new(),
            balances: BTreeMap::new(),
            position: 0,
            root: empty_economic_root(),
            claim: None,
        }
    }

    /// Admit a step at the next position whose successor evidence is
    /// `evidence`: the write set Core's producer builds for `write_set_of`,
    /// the witness carrying that write set with the evidence's own operation
    /// digest and operation id, the manifest naming the evidence's address,
    /// and the claim, all published to `world`. `Err` when Core's producer
    /// refuses `write_set_of`.
    fn admit(
        &mut self,
        world: &mut World,
        write_set_of: &Operation,
        evidence: &Evidence,
        facts: &CreditSourceFacts,
    ) -> Result<Admitted, String> {
        let (g, dev) = (self.id.genesis, self.id.devid);
        let position = self.position + 1;
        let operation_id = dsm_economic_operation_id(&g, &dev, &evidence.c_plus);
        let built = build_write_set(
            write_set_of,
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
            evidence.operation_digest,
            built.mutations,
            built.credit_sources,
        )
        .map_err(why("the witness"))?;
        let witness_bytes = witness.encode().map_err(why("the witness"))?;
        let witness_addr = immutable_inner(TAG_DSM_ECONOMIC_TRANSITION_WITNESS_OBJ, &witness_bytes);
        let authority_addr = authority_evidence_addr(&self.id.authority);
        let successor_addr = successor_evidence_addr(&evidence.bytes);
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
            match &self.claim {
                None => dsm::economic::lineage::activation_parent(),
                Some(parent) => dsm::storage_cell::entry_digest(parent),
            },
        )
        .map_err(why("the claim body"))?;
        let claim = sign_economic_root_claim(&body, &self.id.sk).map_err(why("the claim"))?;
        let claim_kept = claim.clone();

        world.objects.insert(witness_addr, witness_bytes);
        world.objects.insert(manifest_addr, manifest_bytes);
        world
            .objects
            .insert(authority_addr, self.id.authority.clone());
        world.objects.insert(successor_addr, evidence.bytes.clone());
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
            claim,
        ));
        self.position = position;
        self.root = built.post_root;
        self.claim = Some(claim_kept);
        Ok(Admitted {
            root: built.post_root,
        })
    }

    /// Claim the faucet at generation 1, on the fixture's step.
    fn claims_the_faucet(&mut self, world: &mut World) -> Result<Admitted, String> {
        let lineage =
            ReserveLineage::from_genesis(&reserve_genesis()?).map_err(|e| e.to_string())?;
        let parent = *lineage.head().state();
        let generation = parent.generation() + 1;
        let operation = Operation::FaucetClaim {
            reserve_id: *parent.reserve_id(),
            generation,
        };
        let operation_bytes = operation.to_bytes();
        let envelope = sign_release(
            &NativeReserveReleaseBody {
                reserve_id: *parent.reserve_id(),
                parent_root: parent.root(),
                generation,
                amount: ERA_FAUCET_PAYOUT,
                recipient_genesis: self.id.genesis,
                recipient_devid: self.id.devid,
                recipient_economic_position: self.position + 1,
                recipient_operation_digest: dsm_operation_digest(&operation_bytes),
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
        let substrate = Substrate::plain();
        let fields = Fields::signed(&self.id, &substrate, &operation_bytes)?;
        let evidence = Evidence {
            bytes: fields.canonical(),
            operation_digest: dsm_operation_digest(&operation_bytes),
            c_plus: substrate.tip(&operation_bytes),
        };
        self.admit(
            world,
            &operation,
            &evidence,
            &CreditSourceFacts::NativeReserveRelease {
                release_evidence_addr: release_evidence_addr(&envelope),
            },
        )
    }
}

// ── Successor evidence, field by field ──────────────────────────────────────

/// A length as prost writes one.
fn varint(mut n: usize) -> Vec<u8> {
    let mut out = Vec::new();
    while n >= 0x80 {
        out.push((n & 0x7F) as u8 | 0x80);
        n >>= 7;
    }
    out.push(n as u8);
    out
}

/// A `bytes` field as prost writes one: its key, its length, its bytes.
fn field(number: u8, bytes: &[u8]) -> Vec<u8> {
    let mut out = vec![number << 3 | 2];
    out.extend(varint(bytes.len()));
    out.extend_from_slice(bytes);
    out
}

/// The same field with its length in one byte more than it needs: the last
/// length byte marked as continued, and a zero byte after it.
fn field_with_a_longer_length(number: u8, bytes: &[u8]) -> Vec<u8> {
    let mut length = varint(bytes.len());
    if let Some(last) = length.last_mut() {
        *last |= 0x80;
    }
    length.push(0);
    let mut out = vec![number << 3 | 2];
    out.extend(length);
    out.extend_from_slice(bytes);
    out
}

/// The eight fields of `DsmSuccessorEvidenceV1`, each as the bytes it holds.
#[derive(Clone)]
struct Fields {
    rel_key: Vec<u8>,
    embedded_parent: Vec<u8>,
    counterparty: Vec<u8>,
    operation: Vec<u8>,
    entropy: Vec<u8>,
    encapsulated: Option<Vec<u8>>,
    c: Vec<u8>,
    sigma: Vec<u8>,
}

impl Fields {
    /// The evidence of `operation` on `substrate` as the device `id` signs
    /// it: the commitment `relationship_chain_tip_v2` gives, and the AK's
    /// signature over `substrate_signing_digest` of it and the operation's
    /// digest, which is what `sign_dsm_successor_evidence` computes.
    fn signed(id: &Ident, substrate: &Substrate, operation: &[u8]) -> Result<Self, String> {
        let c = substrate.tip(operation);
        let digest =
            substrate_signing_digest(&id.genesis, &id.devid, &c, &dsm_operation_digest(operation));
        Ok(Self {
            rel_key: substrate.rel_key.to_vec(),
            embedded_parent: substrate.embedded_parent.to_vec(),
            counterparty: substrate.counterparty.to_vec(),
            operation: operation.to_vec(),
            entropy: substrate.entropy.clone(),
            encapsulated: substrate.encapsulated.clone(),
            c: c.to_vec(),
            sigma: sphincs_sign(&id.sk, &digest).map_err(why("the AK signs the successor"))?,
        })
    }

    /// Core's own encoding of these fields.
    fn canonical(&self) -> Vec<u8> {
        proto::DsmSuccessorEvidenceV1 {
            rel_key: self.rel_key.clone(),
            embedded_parent: self.embedded_parent.clone(),
            counterparty_devid: self.counterparty.clone(),
            operation_bytes: self.operation.clone(),
            entropy: self.entropy.clone(),
            encapsulated_entropy: self.encapsulated.clone(),
            c_dsm_plus: self.c.clone(),
            sigma_dsm: self.sigma.clone(),
        }
        .encode_to_vec()
    }

    /// The fields prost writes of these, in its order, each with its number
    /// and its own bytes: a field that is not optional is left out when
    /// empty, the optional one is written whenever it is present.
    fn written(&self) -> Vec<(u8, Vec<u8>)> {
        let mut out = Vec::new();
        let mut put = |number: u8, bytes: &[u8]| {
            if !bytes.is_empty() {
                out.push((number, field(number, bytes)));
            }
        };
        put(1, &self.rel_key);
        put(2, &self.embedded_parent);
        put(3, &self.counterparty);
        put(4, &self.operation);
        put(5, &self.entropy);
        if let Some(encapsulated) = &self.encapsulated {
            out.push((6, field(6, encapsulated)));
        }
        let mut put = |number: u8, bytes: &[u8]| {
            if !bytes.is_empty() {
                out.push((number, field(number, bytes)));
            }
        };
        put(7, &self.c);
        put(8, &self.sigma);
        out
    }
}

fn joined(fields: &[(u8, Vec<u8>)]) -> Vec<u8> {
    fields.iter().flat_map(|(_, bytes)| bytes.clone()).collect()
}

/// Where the field `number` is among written fields.
fn index_of(fields: &[(u8, Vec<u8>)], number: u8) -> Result<usize, String> {
    fields
        .iter()
        .position(|(n, _)| *n == number)
        .ok_or_else(|| format!("the evidence has no field {number}"))
}

// ── Operations ──────────────────────────────────────────────────────────────

fn era_policy() -> Vec<u8> {
    dsm::core::token::era_policy::era_policy_bytes().to_vec()
}

/// The terms commitment of the fixture's transfer.
fn terms() -> [u8; 32] {
    TransferTerms {
        token_id: b"ERA".to_vec(),
        nonce: vec![7; 32],
        mode: TransactionMode::Unilateral,
        memo: String::new(),
        salt: vec![0x5A; 32],
    }
    .commitment()
}

const AMOUNT: u64 = 0x0A0B;

/// An unsigned transfer of 0x0A0B ERA to a third device, as the debit
/// vector's position 2 sends, with `signature` as its own signature field
/// and `authority_policy` as its policy.
fn era_debit(signature: Vec<u8>, authority_policy: Option<AuthorityPolicy>) -> Operation {
    Operation::Transfer {
        to_device_id: vec![0x33; 32],
        to_genesis: [0x6E; 32],
        amount: Balance::amount(AMOUNT),
        policy_commit: era(),
        token_policy: era_policy(),
        terms_commitment: terms(),
        signature,
        authority_policy,
    }
}

/// A transfer's fields, each as the bytes `Operation::to_bytes` writes
/// behind a length, and the bytes after the last of them.
#[derive(Clone)]
struct TransferFields {
    to_device: Vec<u8>,
    to_genesis: Vec<u8>,
    amount: Vec<u8>,
    policy_commit: Vec<u8>,
    terms_commitment: Vec<u8>,
    token_policy: Vec<u8>,
    signature: Vec<u8>,
    tail: Vec<u8>,
}

impl TransferFields {
    /// The fixture's unsigned transfer.
    fn plain() -> Self {
        Self {
            to_device: vec![0x33; 32],
            to_genesis: vec![0x6E; 32],
            amount: amount_bytes(0),
            policy_commit: era().to_vec(),
            terms_commitment: terms().to_vec(),
            token_policy: era_policy(),
            signature: Vec::new(),
            tail: Vec::new(),
        }
    }

    /// `Operation::to_bytes` of a transfer, field by field: tag 39, seven
    /// fields each behind its length as four little-endian bytes, the tail.
    fn bytes(&self) -> Result<Vec<u8>, String> {
        let mut out = vec![39u8];
        for bytes in [
            &self.to_device,
            &self.to_genesis,
            &self.amount,
            &self.policy_commit,
            &self.terms_commitment,
            &self.token_policy,
            &self.signature,
        ] {
            let len = u32::try_from(bytes.len()).map_err(why("a field's length"))?;
            out.extend_from_slice(&len.to_le_bytes());
            out.extend_from_slice(bytes);
        }
        out.extend_from_slice(&self.tail);
        Ok(out)
    }

    /// The plain transfer with one thing changed.
    fn with(change: impl FnOnce(&mut Self)) -> Result<Vec<u8>, String> {
        let mut fields = Self::plain();
        change(&mut fields);
        fields.bytes()
    }
}

/// The fixture's transfer's amount bytes: its value, then its locked half.
fn amount_bytes(locked: u64) -> Vec<u8> {
    let mut out = AMOUNT.to_le_bytes().to_vec();
    out.extend_from_slice(&locked.to_le_bytes());
    out
}

/// An authority policy's 74 bytes with `mode` as its mode byte.
fn tail_bytes(mode: u8) -> Vec<u8> {
    let mut out = vec![1u8, mode];
    for id in [[0x51u8; 32], [0x52; 32]] {
        out.extend_from_slice(&32u32.to_le_bytes());
        out.extend_from_slice(&id);
    }
    out
}

fn authority_policy(mode: AuthorityMode) -> AuthorityPolicy {
    AuthorityPolicy {
        mode,
        policy_id: [0x51; 32],
        anchor_set_id: [0x52; 32],
    }
}

// ── The variants ────────────────────────────────────────────────────────────

/// One variant: its evidence bytes, and what its step's witness and
/// operation id take from it.
struct Variant {
    name: &'static str,
    successor: Vec<u8>,
    operation_digest: [u8; 32],
    c_plus: [u8; 32],
}

impl Variant {
    /// Core's own encoding of `fields`, standing for `operation` on
    /// `substrate`.
    fn canonical(
        name: &'static str,
        fields: &Fields,
        substrate: &Substrate,
        operation: &[u8],
    ) -> Self {
        Self::of_bytes(name, fields.canonical(), substrate, operation)
    }

    /// `bytes` standing for `operation` on `substrate`: the step's witness
    /// carries that operation's digest, and its operation id is of the
    /// commitment `substrate` gives that operation.
    fn of_bytes(
        name: &'static str,
        bytes: Vec<u8>,
        substrate: &Substrate,
        operation: &[u8],
    ) -> Self {
        Self {
            name,
            successor: bytes,
            operation_digest: dsm_operation_digest(operation),
            c_plus: substrate.tip(operation),
        }
    }
}

/// A trader funded by a faucet claim at position 1, and the store holding
/// that step.
fn funded() -> Result<(World, Trader), String> {
    let mut world = World::default();
    let mut trader = Trader::new(ident(0x72)?);
    let first = trader.claims_the_faucet(&mut world)?;
    assert_eq!(core_verdict(&world, &trader.id, 1, &first.root), "accepted");
    Ok((world, trader))
}

/// Core's verdict on a step at position 2 of the funded trader whose
/// successor evidence is `variant`'s.
fn verdict_on(world: &World, trader: &Trader, variant: &Variant) -> Result<String, String> {
    let mut world = world.clone();
    let mut trader = trader.clone();
    let step = trader.admit(
        &mut world,
        &era_debit(Vec::new(), None),
        &Evidence {
            bytes: variant.successor.clone(),
            operation_digest: variant.operation_digest,
            c_plus: variant.c_plus,
        },
        &CreditSourceFacts::None,
    )?;
    Ok(core_verdict(&world, &trader.id, 2, &step.root))
}

/// A device-created policy blob: `flags`, one signer, the ticker `TKN`, the
/// alias `Token`, no allowlist. Wrapped as `TokenPolicyV3`.
fn created_policy(flags: u8) -> Vec<u8> {
    let mut blob = vec![3, 0, 0, flags, 0];
    blob.extend_from_slice(&[0x11; 32]);
    blob.extend_from_slice(&[0x22; 32]);
    blob.extend_from_slice(&[1, 1]);
    blob.extend_from_slice(&3u16.to_be_bytes());
    blob.extend_from_slice(b"key");
    blob.extend_from_slice(&tail_of_a_policy());
    wrapped(&blob)
}

/// A policy blob from its ticker on: `TKN`, `Token`, no decimals, a supply
/// of a million, no description, no icon, no allowlist.
fn tail_of_a_policy() -> Vec<u8> {
    let mut tail = vec![3];
    tail.extend_from_slice(b"TKN");
    tail.extend_from_slice(&5u16.to_be_bytes());
    tail.extend_from_slice(b"Token");
    tail.push(0);
    tail.extend_from_slice(&1_000_000u128.to_be_bytes());
    tail.extend_from_slice(&0u16.to_be_bytes());
    tail.extend_from_slice(&0u16.to_be_bytes());
    tail.push(ALLOWLIST_KIND_NONE);
    tail.extend_from_slice(&0u16.to_be_bytes());
    tail
}

fn wrapped(blob: &[u8]) -> Vec<u8> {
    proto::TokenPolicyV3 {
        policy_bytes: blob.to_vec(),
    }
    .encode_to_vec()
}

/// How Core's verdict on the `offline_bearer_required` variant begins. Its
/// words go on to list which parts of the economic state changed; the vector
/// keeps them whole. The variant's witness carries the write set of the same
/// transfer without that policy (Core's producer builds none for it), so the
/// refusal is of a balance change under an operation Core classifies as
/// changing none.
const OFFLINE_BEARER_BEGINS: &str = "refused: peer lineage INVALID: validation at 2: economic validation: economic tripwire: operation classified OfflineAccountOnly but economic state changed";

/// Every variant, and the verdict Core gives it today.
fn variants(id: &Ident) -> Result<Vec<(Variant, &'static str)>, String> {
    const ACCEPTED: &str = "accepted";
    const NOT_CANONICAL: &str = "refused: peer lineage INVALID: successor evidence at 2: successor evidence malformed: non-canonical encoding (re-encode mismatch)";
    let mut out: Vec<(Variant, &'static str)> = Vec::new();
    let plain = Substrate::plain();
    let unsigned = era_debit(Vec::new(), None).to_bytes();

    // The fixture's transfer written field by field is Core's encoding of it.
    assert_eq!(TransferFields::plain().bytes()?, unsigned);

    // The plain step: a signed transfer, as a sender's software signs it,
    // and its evidence as Core's own producer writes it.
    let signed = Operation::decode_and_bind_signed(
        &unsigned,
        &sphincs_sign(&id.sk, &unsigned).map_err(why("the AK signs the operation"))?,
        &id.pk,
    )
    .map_err(why("the operation's signature binds"))?
    .to_bytes();
    let fields = Fields::signed(id, &plain, &signed)?;
    assert_eq!(fields.canonical().len(), SUCCESSOR_BYTES);
    assert_eq!(joined(&fields.written()), fields.canonical());
    assert_eq!(
        fields.canonical(),
        sign_dsm_successor_evidence(
            &plain.rel_key,
            &plain.embedded_parent,
            &plain.counterparty,
            &signed,
            &plain.entropy,
            None,
            &id.genesis,
            &id.devid,
            &id.sk,
        )
        .map_err(|e| format!("Core signs no successor evidence: {e}"))?
    );
    out.push((
        Variant::canonical("plain", &fields, &plain, &signed),
        ACCEPTED,
    ));

    // The operation's own signature field at other lengths.
    for (name, signature) in [
        ("signature_empty", Vec::new()),
        ("signature_seven", vec![0x5A; 7]),
        ("signature_200000", vec![0x5A; 200_000]),
    ] {
        let operation = era_debit(signature, None).to_bytes();
        let fields = Fields::signed(id, &plain, &operation)?;
        out.push((
            Variant::canonical(name, &fields, &plain, &operation),
            ACCEPTED,
        ));
    }

    // Entropy and the encapsulated part at other lengths, absent and present.
    let enc = |encapsulated: Option<Vec<u8>>| Substrate {
        encapsulated,
        ..Substrate::plain()
    };
    let entropy = |entropy: Vec<u8>, encapsulated: Option<Vec<u8>>| Substrate {
        entropy,
        encapsulated,
        ..Substrate::plain()
    };
    for (name, substrate) in [
        ("entropy_none", entropy(Vec::new(), None)),
        ("entropy_31", entropy(vec![0xC3; 31], None)),
        ("entropy_64", entropy(vec![0xC3; 64], None)),
        ("entropy_70000", entropy(vec![0xC3; 70_000], None)),
        ("encapsulated_empty", enc(Some(Vec::new()))),
        ("encapsulated_32", enc(Some(vec![0xE4; 32]))),
        (
            "entropy_none_encapsulated_32",
            entropy(Vec::new(), Some(vec![0xE4; 32])),
        ),
        (
            "entropy_none_encapsulated_empty",
            entropy(Vec::new(), Some(Vec::new())),
        ),
    ] {
        let fields = Fields::signed(id, &substrate, &unsigned)?;
        assert_eq!(joined(&fields.written()), fields.canonical());
        out.push((
            Variant::canonical(name, &fields, &substrate, &unsigned),
            ACCEPTED,
        ));
    }

    // The authority policy: OnlineChecked, OfflineBearerRequired, and a mode
    // byte that is neither.
    let online = era_debit(
        Vec::new(),
        Some(authority_policy(AuthorityMode::OnlineChecked)),
    );
    assert_eq!(
        online.to_bytes(),
        [unsigned.clone(), tail_bytes(0)].concat()
    );
    let offline = era_debit(
        Vec::new(),
        Some(authority_policy(AuthorityMode::OfflineBearerRequired)),
    );
    assert_eq!(
        offline.to_bytes(),
        [unsigned.clone(), tail_bytes(1)].concat()
    );
    let operations: Vec<(&'static str, Vec<u8>, &'static str)> = vec![
        ("online_checked", online.to_bytes(), ACCEPTED),
        (
            "offline_bearer_required",
            offline.to_bytes(),
            OFFLINE_BEARER_BEGINS,
        ),
        (
            "authority_mode_2",
            [unsigned.clone(), tail_bytes(2)].concat(),
            "refused: peer lineage INVALID: successor evidence at 2: successor evidence malformed: operation: Invalid operation: bad authority_policy mode",
        ),
        (
            "authority_policy_73_bytes",
            {
                let mut bytes = [unsigned.clone(), tail_bytes(0)].concat();
                bytes.pop();
                bytes
            },
            "refused: peer lineage INVALID: successor evidence at 2: successor evidence malformed: operation: Serialization error [bytes]: operation.decode - details: short input",
        ),
        // The amount's locked half is carried and not read.
        (
            "amount_locked_half",
            TransferFields::with(|t| t.amount = amount_bytes(5).to_vec())?,
            ACCEPTED,
        ),
        (
            "amount_15_bytes",
            TransferFields::with(|t| t.amount = amount_bytes(0)[..15].to_vec())?,
            "refused: peer lineage INVALID: successor evidence at 2: successor evidence malformed: operation: Serialization error: an operation amount is 16 bytes, got 15",
        ),
        (
            "recipient_31_bytes",
            TransferFields::with(|t| t.to_device = vec![0x33; 31])?,
            "refused: peer lineage INVALID: validation at 2: economic validation: transfer recipient is not a 32-byte device id",
        ),
        (
            "recipient_genesis_31_bytes",
            TransferFields::with(|t| t.to_genesis = vec![0x6E; 31])?,
            "refused: peer lineage INVALID: successor evidence at 2: successor evidence malformed: operation: Invalid operation: expected a 32-byte field",
        ),
        // The carried policy: ERA's with one byte changed under ERA's commit;
        // bytes that are no policy under their own commit; a policy that
        // parses and does not let its token move, under its own commit.
        (
            "policy_not_its_commit",
            {
                let mut policy = era_policy();
                policy[10] ^= 1;
                TransferFields::with(|t| t.token_policy = policy.clone())?
            },
            "refused: peer lineage INVALID: validation at 2: economic validation: the policy bytes carried are not the committed policy of token NNG176RZ6ACTWCDPRNYHXZK2DCZ72SPA9Q6XWGRGQ9JGKZYTESG0",
        ),
        (
            "policy_does_not_parse",
            {
                let policy = b"not a policy".to_vec();
                TransferFields::with(|t| {
                    t.policy_commit = domain_hash_bytes(TAG_DSM_POLICY, &policy).to_vec();
                    t.token_policy = policy.clone();
                })?
            },
            "refused: peer lineage INVALID: validation at 2: economic validation: the committed policy of token 5BM0EZQ9T7YT2GK9Z16JV2DR3K8K128EHM22693NKMQ5A9YH6VEG does not parse: policy proto does not decode",
        ),
        (
            "policy_not_transferable",
            {
                let policy = created_policy(POLICY_FLAG_BURN);
                TransferFields::with(|t| {
                    t.policy_commit = domain_hash_bytes(TAG_DSM_POLICY, &policy).to_vec();
                    t.token_policy = policy.clone();
                })?
            },
            "refused: peer lineage INVALID: validation at 2: economic validation: token DSW8J8386XNMX1RTQRESV268S7SEG3RRXEGZJY2DV64BTB3NA2J0's committed policy does not let it move between holders",
        ),
        (
            "operation_trailing_byte",
            [unsigned.clone(), vec![0]].concat(),
            "refused: peer lineage INVALID: successor evidence at 2: successor evidence malformed: operation: Invalid operation: unknown authority_policy tag",
        ),
        (
            "operation_cut_short",
            unsigned[..unsigned.len() - 1].to_vec(),
            "refused: peer lineage INVALID: successor evidence at 2: successor evidence malformed: operation: Serialization error [bytes]: operation.decode - details: short input",
        ),
        ("operation_tag_unknown", {
            let mut bytes = unsigned.clone();
            bytes[0] = 99;
            bytes
        }, "refused: peer lineage INVALID: successor evidence at 2: successor evidence malformed: operation: Invalid operation: unknown op tag"),
    ];
    for (name, operation, verdict) in operations {
        let fields = Fields::signed(id, &plain, &operation)?;
        out.push((
            Variant::canonical(name, &fields, &plain, &operation),
            verdict,
        ));
    }

    // Bytes that are not Core's encoding of their fields. Each stands for the
    // unsigned transfer on the fixture's step, signed as that step is.
    let fields = Fields::signed(id, &plain, &unsigned)?;
    let written = fields.written();
    assert_eq!(joined(&written), fields.canonical());
    let of = |name: &'static str, bytes: Vec<u8>| Variant::of_bytes(name, bytes, &plain, &unsigned);
    let with = |number: u8, bytes: Vec<u8>| -> Result<Vec<u8>, String> {
        let mut w = written.clone();
        let at = index_of(&w, number)?;
        w[at].1 = bytes;
        Ok(joined(&w))
    };
    out.push((
        of(
            "entropy_length_not_minimal",
            with(5, field_with_a_longer_length(5, &fields.entropy))?,
        ),
        "refused: peer lineage INVALID: successor evidence at 2: successor evidence malformed: non-canonical encoding (re-encode mismatch)",
    ));
    out.push((
        of(
            "operation_length_not_minimal",
            with(4, field_with_a_longer_length(4, &fields.operation))?,
        ),
        "refused: peer lineage INVALID: successor evidence at 2: successor evidence malformed: non-canonical encoding (re-encode mismatch)",
    ));
    out.push((
        of(
            "rel_key_length_not_minimal",
            with(1, field_with_a_longer_length(1, &fields.rel_key))?,
        ),
        "refused: peer lineage INVALID: successor evidence at 2: successor evidence malformed: non-canonical encoding (re-encode mismatch)",
    ));
    for (name, a, b) in [
        ("fields_1_and_2_swapped", 1u8, 2u8),
        ("entropy_before_operation", 4, 5),
        ("commitment_after_signature", 7, 8),
    ] {
        let mut w = written.clone();
        let (at_a, at_b) = (index_of(&w, a)?, index_of(&w, b)?);
        w.swap(at_a, at_b);
        out.push((of(name, joined(&w)), NOT_CANONICAL));
    }
    out.push((
        of("trailing_byte", [fields.canonical(), vec![0]].concat()),
        "refused: peer lineage INVALID: successor evidence at 2: successor evidence malformed: decode: failed to decode Protobuf message: invalid tag value: 0",
    ));
    out.push((
        of(
            "unknown_field_after",
            [fields.canonical(), field(9, &[0])].concat(),
        ),
        "refused: peer lineage INVALID: successor evidence at 2: successor evidence malformed: non-canonical encoding (re-encode mismatch)",
    ));
    out.push((
        of("entropy_twice", {
            let mut w = written.clone();
            let at = index_of(&w, 5)?;
            w.insert(at, w[at].clone());
            joined(&w)
        }),
        "refused: peer lineage INVALID: successor evidence at 2: successor evidence malformed: non-canonical encoding (re-encode mismatch)",
    ));
    out.push((
        of("key_in_two_bytes", {
            // Field 1's key as a varint of two bytes: 0x8a 0x00.
            let mut bytes = fields.canonical();
            bytes[0] |= 0x80;
            bytes.insert(1, 0);
            bytes
        }),
        "refused: peer lineage INVALID: successor evidence at 2: successor evidence malformed: non-canonical encoding (re-encode mismatch)",
    ));

    // Fields of other lengths than Core holds them to. The commitment is the
    // one the fields hash to where Core can hash them.
    let signature_of_length = |n: usize| {
        let mut f = fields.clone();
        f.sigma.resize(n, 0);
        f
    };
    out.push((
        Variant::canonical(
            "device_signature_49855",
            &signature_of_length(SPX_SIGNATURE_BYTES - 1),
            &plain,
            &unsigned,
        ),
        "refused: peer lineage INVALID: successor evidence at 2: successor evidence: sigma_dsm does not verify under the proven AK",
    ));
    out.push((
        Variant::canonical(
            "device_signature_49857",
            &signature_of_length(SPX_SIGNATURE_BYTES + 1),
            &plain,
            &unsigned,
        ),
        "refused: peer lineage INVALID: successor evidence at 2: successor evidence: sigma_dsm does not verify under the proven AK",
    ));
    out.push((
        Variant::canonical(
            "device_signature_absent",
            &signature_of_length(0),
            &plain,
            &unsigned,
        ),
        "refused: peer lineage INVALID: successor evidence at 2: successor evidence: sigma_dsm does not verify under the proven AK",
    ));
    out.push((
        Variant::canonical("device_signature_changed", &{
            let mut f = fields.clone();
            f.sigma[40_000] ^= 1;
            f
        }, &plain, &unsigned),
        "refused: peer lineage INVALID: successor evidence at 2: successor evidence: sigma_dsm does not verify under the proven AK",
    ));
    out.push((
        Variant::canonical("commitment_changed", &{
            let mut f = fields.clone();
            f.c[0] ^= 1;
            f
        }, &plain, &unsigned),
        "refused: peer lineage INVALID: successor evidence at 2: successor evidence: carried C_dsm+ does not recompute from its own preimage",
    ));
    out.push((
        Variant::canonical("rel_key_31_bytes", &{
            let mut f = fields.clone();
            f.rel_key.pop();
            f
        }, &plain, &unsigned),
        "refused: peer lineage INVALID: successor evidence at 2: successor evidence malformed: rel_key is not 32 bytes",
    ));
    out.push((
        Variant::canonical("commitment_33_bytes", &{
            let mut f = fields.clone();
            f.c.push(0);
            f
        }, &plain, &unsigned),
        "refused: peer lineage INVALID: successor evidence at 2: successor evidence malformed: c_dsm_plus is not 32 bytes",
    ));

    // Entropy written though empty: the commitment is the one empty entropy
    // gives, and the bytes carry `2a 00` where prost writes nothing.
    let none = Substrate {
        entropy: Vec::new(),
        ..Substrate::plain()
    };
    let no_entropy = Fields::signed(id, &none, &unsigned)?;
    out.push((
        Variant::of_bytes("entropy_empty_and_written", {
            let mut w = no_entropy.written();
            let at = index_of(&w, 7)?;
            w.insert(at, (5, vec![0x2a, 0]));
            joined(&w)
        }, &none, &unsigned),
        "refused: peer lineage INVALID: successor evidence at 2: successor evidence malformed: non-canonical encoding (re-encode mismatch)",
    ));
    // No operation at all: the commitment is the one an empty operation
    // gives, and prost writes no field 4.
    let no_operation = Fields::signed(id, &plain, &[])?;
    out.push((
        Variant::canonical("operation_absent", &no_operation, &plain, &[]),
        "refused: peer lineage INVALID: successor evidence at 2: successor evidence malformed: operation: Serialization error [bytes]: operation.decode - details: short input",
    ));
    Ok(out)
}

/// Core's verdict on every variant of the successor evidence, kept beside
/// the evidence's bytes.
#[test]
fn core_gives_each_mutated_successor_evidence_its_verdict() -> Result<(), String> {
    let (world, trader) = funded()?;
    let list = variants(&trader.id)?;
    let mut out = Vec::new();
    put(&mut out, "network", NETWORK)?;
    put(&mut out, "genesis", &trader.id.genesis)?;
    put(&mut out, "device", &trader.id.devid)?;
    put(&mut out, "ak", &trader.id.pk)?;
    let count = u64::try_from(list.len()).map_err(why("the variant count"))?;
    put(&mut out, "variants", &count.to_be_bytes())?;
    let mut differing = Vec::new();
    for (i, (variant, expected)) in list.iter().enumerate() {
        let verdict = verdict_on(&world, &trader, variant)?;
        println!(
            "{:36} {:7} bytes  {verdict}",
            variant.name,
            variant.successor.len()
        );
        let as_recorded = match variant.name {
            "offline_bearer_required" => verdict.starts_with(expected),
            _ => verdict == *expected,
        };
        if !as_recorded {
            differing.push(format!("{}: {verdict}", variant.name));
        }
        put(&mut out, &format!("v{i}_name"), variant.name.as_bytes())?;
        put(&mut out, &format!("v{i}_successor"), &variant.successor)?;
        put(&mut out, &format!("v{i}_verdict"), verdict.as_bytes())?;
    }
    assert!(
        differing.is_empty(),
        "Core's verdict is not the one this test records for:\n{}",
        differing.join("\n")
    );
    kept_vector("shape_successor_mutations.bin", &out)
}

// ── Token policies ──────────────────────────────────────────────────────────

/// A device-created blob: `flags`, `threshold` over `signers`, then `tail`.
fn created_blob(flags: u8, threshold: u8, signers: &[Vec<u8>], tail: &[u8]) -> Vec<u8> {
    let mut blob = vec![3, 0, 0, flags, 0];
    blob.extend_from_slice(&[0x11; 32]);
    blob.extend_from_slice(&[0x22; 32]);
    blob.push(threshold);
    blob.push(signers.len() as u8);
    for key in signers {
        blob.extend_from_slice(&(key.len() as u16).to_be_bytes());
        blob.extend_from_slice(key);
    }
    blob.extend_from_slice(tail);
    blob
}

/// A blob's fields from its ticker on.
struct Tail {
    ticker: Vec<u8>,
    alias: Vec<u8>,
    decimals: u8,
    supply: u128,
    description: Vec<u8>,
    icon: Vec<u8>,
    allowlist_kind: u8,
    allowlist_count: u16,
    allowlist: Vec<[u8; 32]>,
}

impl Tail {
    fn plain() -> Self {
        Self {
            ticker: b"TKN".to_vec(),
            alias: b"Token".to_vec(),
            decimals: 0,
            supply: 1_000_000,
            description: Vec::new(),
            icon: Vec::new(),
            allowlist_kind: ALLOWLIST_KIND_NONE,
            allowlist_count: 0,
            allowlist: Vec::new(),
        }
    }

    fn bytes(&self) -> Vec<u8> {
        let mut out = vec![self.ticker.len() as u8];
        out.extend_from_slice(&self.ticker);
        out.extend_from_slice(&(self.alias.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.alias);
        out.push(self.decimals);
        out.extend_from_slice(&self.supply.to_be_bytes());
        out.extend_from_slice(&(self.description.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.description);
        out.extend_from_slice(&(self.icon.len() as u16).to_be_bytes());
        out.extend_from_slice(&self.icon);
        out.push(self.allowlist_kind);
        out.extend_from_slice(&self.allowlist_count.to_be_bytes());
        for id in &self.allowlist {
            out.extend_from_slice(id);
        }
        out
    }
}

/// Policy bytes, each with a name.
fn policies() -> Vec<(&'static str, Vec<u8>)> {
    const T: u8 = POLICY_FLAG_TRANSFERABLE;
    let key = || vec![b"key".to_vec()];
    let plain = Tail::plain().bytes();
    let created = |flags: u8, tail: &Tail| wrapped(&created_blob(flags, 1, &key(), &tail.bytes()));
    let tail = |change: &dyn Fn(&mut Tail)| {
        let mut t = Tail::plain();
        change(&mut t);
        t
    };
    let header = |at: usize, value: u8| {
        let mut blob = created_blob(T, 1, &key(), &plain);
        blob[at] = value;
        wrapped(&blob)
    };
    let sixteen: Vec<Vec<u8>> = (0u8..16).map(|i| vec![b'k', i]).collect();
    let seventeen: Vec<Vec<u8>> = (0u8..17).map(|i| vec![b'k', i]).collect();
    let good = created_blob(T, 1, &key(), &plain);
    let mut list: Vec<(&'static str, Vec<u8>)> = vec![
        ("era", era_policy()),
        ("created_transferable", created(T, &Tail::plain())),
        (
            "created_burn_only",
            created(POLICY_FLAG_BURN, &Tail::plain()),
        ),
        ("created_no_flags", created(0, &Tail::plain())),
        (
            "created_burn_and_transferable",
            created(POLICY_FLAG_BURN | T, &Tail::plain()),
        ),
        ("flag_bit_8", created(T | 8, &Tail::plain())),
        ("flag_bit_128", created(T | 0x80, &Tail::plain())),
        ("version_2", header(0, 2)),
        ("version_4", header(0, 4)),
        ("kind_1", header(1, 1)),
        ("supply_class_1", header(2, 1)),
        ("supply_class_2", header(2, 2)),
        ("release_rule_2", header(4, 2)),
        // A faucet policy names no creator: the ticker follows the rule byte.
        ("faucet_rule_plain_tail", {
            let mut blob = vec![3, 0, 0, T, 1];
            blob.extend_from_slice(&plain);
            wrapped(&blob)
        }),
        ("faucet_rule_with_creator", header(4, 1)),
        ("signers_none", wrapped(&created_blob(T, 1, &[], &plain))),
        (
            "signers_16",
            wrapped(&created_blob(T, 16, &sixteen, &plain)),
        ),
        (
            "signers_17",
            wrapped(&created_blob(T, 1, &seventeen, &plain)),
        ),
        ("threshold_0", wrapped(&created_blob(T, 0, &key(), &plain))),
        (
            "threshold_2_of_1",
            wrapped(&created_blob(T, 2, &key(), &plain)),
        ),
        (
            "signer_key_empty",
            wrapped(&created_blob(T, 1, &[Vec::new()], &plain)),
        ),
        (
            "signer_twice",
            wrapped(&created_blob(
                T,
                1,
                &[b"key".to_vec(), b"key".to_vec()],
                &plain,
            )),
        ),
        (
            "signers_two",
            wrapped(&created_blob(
                T,
                2,
                &[b"key".to_vec(), b"kez".to_vec()],
                &plain,
            )),
        ),
        (
            "ticker_1_char",
            created(T, &tail(&|t| t.ticker = b"T".to_vec())),
        ),
        (
            "ticker_2_chars",
            created(T, &tail(&|t| t.ticker = b"TK".to_vec())),
        ),
        (
            "ticker_8_chars",
            created(T, &tail(&|t| t.ticker = b"TKNTKNTK".to_vec())),
        ),
        (
            "ticker_9_chars",
            created(T, &tail(&|t| t.ticker = b"TKNTKNTKN".to_vec())),
        ),
        // Characters, not bytes: two of two bytes each, eight of three bytes
        // each, one of four bytes.
        (
            "ticker_2_chars_4_bytes",
            created(T, &tail(&|t| t.ticker = "éé".as_bytes().to_vec())),
        ),
        (
            "ticker_8_chars_24_bytes",
            created(T, &tail(&|t| t.ticker = "€€€€€€€€".as_bytes().to_vec())),
        ),
        (
            "ticker_1_char_4_bytes",
            created(T, &tail(&|t| t.ticker = "𝄞".as_bytes().to_vec())),
        ),
        (
            "ticker_not_utf8",
            created(T, &tail(&|t| t.ticker = vec![b'T', 0xFF, b'K'])),
        ),
        (
            "ticker_overlong_utf8",
            created(T, &tail(&|t| t.ticker = vec![0xC0, 0x80, b'K', b'N'])),
        ),
        ("alias_empty", created(T, &tail(&|t| t.alias = Vec::new()))),
        (
            "alias_spaces",
            created(T, &tail(&|t| t.alias = b"   ".to_vec())),
        ),
        (
            "alias_em_space",
            created(T, &tail(&|t| t.alias = "\u{2003}".as_bytes().to_vec())),
        ),
        (
            "alias_no_break_space",
            created(T, &tail(&|t| t.alias = "\u{00A0}".as_bytes().to_vec())),
        ),
        (
            "alias_zero_width_space",
            created(T, &tail(&|t| t.alias = "\u{200B}".as_bytes().to_vec())),
        ),
        (
            "alias_space_then_letter",
            created(T, &tail(&|t| t.alias = b" a".to_vec())),
        ),
        (
            "alias_not_utf8",
            created(T, &tail(&|t| t.alias = vec![b'a', 0x80])),
        ),
        ("decimals_18", created(T, &tail(&|t| t.decimals = 18))),
        ("decimals_19", created(T, &tail(&|t| t.decimals = 19))),
        ("supply_zero", created(T, &tail(&|t| t.supply = 0))),
        ("supply_max", created(T, &tail(&|t| t.supply = u128::MAX))),
        (
            "description_text",
            created(T, &tail(&|t| t.description = b"a token".to_vec())),
        ),
        (
            "description_not_utf8",
            created(T, &tail(&|t| t.description = vec![0xFF])),
        ),
        (
            "icon_text",
            created(T, &tail(&|t| t.icon = b"https://x.example/i.png".to_vec())),
        ),
        ("icon_not_utf8", created(T, &tail(&|t| t.icon = vec![0xFF]))),
        (
            "allowlist_inline_one",
            created(
                T | POLICY_FLAG_ALLOWLIST,
                &tail(&|t| {
                    t.allowlist_kind = ALLOWLIST_KIND_INLINE;
                    t.allowlist_count = 1;
                    t.allowlist = vec![[0x33; 32]];
                }),
            ),
        ),
        (
            "allowlist_inline_two",
            created(
                T | POLICY_FLAG_ALLOWLIST,
                &tail(&|t| {
                    t.allowlist_kind = ALLOWLIST_KIND_INLINE;
                    t.allowlist_count = 2;
                    t.allowlist = vec![[0x33; 32], [0x34; 32]];
                }),
            ),
        ),
        (
            "allowlist_inline_without_flag",
            created(
                T,
                &tail(&|t| {
                    t.allowlist_kind = ALLOWLIST_KIND_INLINE;
                    t.allowlist_count = 1;
                    t.allowlist = vec![[0x33; 32]];
                }),
            ),
        ),
        (
            "allowlist_flag_without_list",
            created(T | POLICY_FLAG_ALLOWLIST, &Tail::plain()),
        ),
        (
            "allowlist_none_with_count",
            created(
                T,
                &tail(&|t| {
                    t.allowlist_count = 1;
                    t.allowlist = vec![[0x33; 32]];
                }),
            ),
        ),
        (
            "allowlist_inline_count_zero",
            created(
                T | POLICY_FLAG_ALLOWLIST,
                &tail(&|t| t.allowlist_kind = ALLOWLIST_KIND_INLINE),
            ),
        ),
        (
            "allowlist_kind_2",
            created(T, &tail(&|t| t.allowlist_kind = 2)),
        ),
        (
            "allowlist_count_past_the_list",
            created(
                T | POLICY_FLAG_ALLOWLIST,
                &tail(&|t| {
                    t.allowlist_kind = ALLOWLIST_KIND_INLINE;
                    t.allowlist_count = 2;
                    t.allowlist = vec![[0x33; 32]];
                }),
            ),
        ),
        (
            "blob_trailing_byte",
            wrapped(&[good.clone(), vec![0]].concat()),
        ),
        ("blob_cut_short", wrapped(&good[..good.len() - 1])),
        ("blob_one_byte", wrapped(&[3])),
        // The wrapper: bytes that are not the canonical `TokenPolicyV3`.
        ("wrapper_empty", Vec::new()),
        ("wrapper_field_written_empty", vec![0x0a, 0]),
        (
            "wrapper_length_not_minimal",
            field_with_a_longer_length(1, &good),
        ),
        (
            "wrapper_unknown_field_after",
            [wrapped(&good), field(2, &[0])].concat(),
        ),
        ("wrapper_field_2", field(2, &good)),
        (
            "wrapper_field_twice",
            [wrapped(&good), wrapped(&good)].concat(),
        ),
        ("wrapper_trailing_byte", [wrapped(&good), vec![0]].concat()),
        ("wrapper_length_past_the_end", {
            let mut bytes = wrapped(&good);
            bytes.pop();
            bytes
        }),
        ("not_a_policy", b"not a policy".to_vec()),
    ];
    // A blob as long as its two-byte lengths allow in a description.
    list.push((
        "description_65535_bytes",
        created(T, &tail(&|t| t.description = vec![b'd'; 65_535])),
    ));
    list.extend(more_policies());
    list
}

/// Every code point Rust's `char::is_whitespace` holds (the Unicode
/// White_Space property): an alias of any one of them alone is blank.
const WHITE_SPACE: [(&str, char); 25] = [
    ("alias_white_space_0009", '\u{0009}'),
    ("alias_white_space_000a", '\u{000A}'),
    ("alias_white_space_000b", '\u{000B}'),
    ("alias_white_space_000c", '\u{000C}'),
    ("alias_white_space_000d", '\u{000D}'),
    ("alias_white_space_0020", '\u{0020}'),
    ("alias_white_space_0085", '\u{0085}'),
    ("alias_white_space_00a0", '\u{00A0}'),
    ("alias_white_space_1680", '\u{1680}'),
    ("alias_white_space_2000", '\u{2000}'),
    ("alias_white_space_2001", '\u{2001}'),
    ("alias_white_space_2002", '\u{2002}'),
    ("alias_white_space_2003", '\u{2003}'),
    ("alias_white_space_2004", '\u{2004}'),
    ("alias_white_space_2005", '\u{2005}'),
    ("alias_white_space_2006", '\u{2006}'),
    ("alias_white_space_2007", '\u{2007}'),
    ("alias_white_space_2008", '\u{2008}'),
    ("alias_white_space_2009", '\u{2009}'),
    ("alias_white_space_200a", '\u{200A}'),
    ("alias_white_space_2028", '\u{2028}'),
    ("alias_white_space_2029", '\u{2029}'),
    ("alias_white_space_202f", '\u{202F}'),
    ("alias_white_space_205f", '\u{205F}'),
    ("alias_white_space_3000", '\u{3000}'),
];

/// Code points beside those, in value or in the bytes of their encoding,
/// that are not white space: an alias of any one of them alone is not blank.
const NOT_WHITE_SPACE: [(&str, char); 30] = [
    ("alias_not_white_space_0000", '\u{0000}'),
    ("alias_not_white_space_0008", '\u{0008}'),
    ("alias_not_white_space_000e", '\u{000E}'),
    ("alias_not_white_space_001c", '\u{001C}'),
    ("alias_not_white_space_001f", '\u{001F}'),
    ("alias_not_white_space_0021", '\u{0021}'),
    ("alias_not_white_space_007f", '\u{007F}'),
    ("alias_not_white_space_0080", '\u{0080}'),
    ("alias_not_white_space_0084", '\u{0084}'),
    ("alias_not_white_space_0086", '\u{0086}'),
    ("alias_not_white_space_009f", '\u{009F}'),
    ("alias_not_white_space_00a1", '\u{00A1}'),
    ("alias_not_white_space_0120", '\u{0120}'),
    ("alias_not_white_space_167f", '\u{167F}'),
    ("alias_not_white_space_1681", '\u{1681}'),
    ("alias_not_white_space_16c0", '\u{16C0}'),
    ("alias_not_white_space_180e", '\u{180E}'),
    ("alias_not_white_space_1fff", '\u{1FFF}'),
    ("alias_not_white_space_200c", '\u{200C}'),
    ("alias_not_white_space_2027", '\u{2027}'),
    ("alias_not_white_space_202a", '\u{202A}'),
    ("alias_not_white_space_202e", '\u{202E}'),
    ("alias_not_white_space_2030", '\u{2030}'),
    ("alias_not_white_space_205e", '\u{205E}'),
    ("alias_not_white_space_2060", '\u{2060}'),
    ("alias_not_white_space_2080", '\u{2080}'),
    ("alias_not_white_space_3001", '\u{3001}'),
    ("alias_not_white_space_3040", '\u{3040}'),
    ("alias_not_white_space_feff", '\u{FEFF}'),
    ("alias_not_white_space_1f600", '\u{1F600}'),
];

/// Byte strings `String::from_utf8` refuses, each as a description: forms
/// longer than the shortest, surrogates, code points past U+10FFFF, bytes
/// that begin no character, and characters cut short.
const NOT_UTF8: [(&str, &[u8]); 20] = [
    ("description_overlong_c0_80", &[0xC0, 0x80]),
    ("description_overlong_c1_bf", &[0xC1, 0xBF]),
    ("description_overlong_e0_9f_bf", &[0xE0, 0x9F, 0xBF]),
    (
        "description_overlong_f0_8f_bf_bf",
        &[0xF0, 0x8F, 0xBF, 0xBF],
    ),
    ("description_surrogate_d800", &[0xED, 0xA0, 0x80]),
    ("description_surrogate_dfff", &[0xED, 0xBF, 0xBF]),
    ("description_past_10ffff", &[0xF4, 0x90, 0x80, 0x80]),
    ("description_lead_f5", &[0xF5, 0x80, 0x80, 0x80]),
    ("description_lead_f8", &[0xF8, 0x88, 0x80, 0x80, 0x80]),
    ("description_byte_fe", &[b'a', 0xFE]),
    ("description_continuation_alone", &[b'a', 0x80, b'b']),
    ("description_continuation_bf_first", &[0xBF]),
    ("description_two_bytes_cut", &[b'a', 0xC3]),
    ("description_three_bytes_cut", &[0xE2, 0x82]),
    ("description_four_bytes_cut", &[0xF0, 0x9F, 0x98]),
    ("description_second_byte_ascii", &[0xC3, b'A']),
    ("description_third_byte_ascii", &[0xE2, 0x82, b'A']),
    ("description_fourth_byte_ascii", &[0xF0, 0x9F, 0x98, b'A']),
    ("description_second_byte_a_lead", &[0xE2, 0xC3, 0xA9]),
    ("description_one_continuation_more", &[0xC3, 0xA9, 0xA9]),
];

/// More policies, after the first sixty-eight: text in every form the
/// parser's UTF-8, character and white-space rules tell apart, signer sets
/// and allowlists of every size class, every field at its longest, and a
/// policy at and one byte past the longest storage object (1,048,576 bytes),
/// which is where a transfer carries one.
fn more_policies() -> Vec<(&'static str, Vec<u8>)> {
    const T: u8 = POLICY_FLAG_TRANSFERABLE;
    let key = || vec![b"key".to_vec()];
    let plain = Tail::plain().bytes();
    let created = |flags: u8, tail: &Tail| wrapped(&created_blob(flags, 1, &key(), &tail.bytes()));
    let signed =
        |threshold: u8, signers: &[Vec<u8>]| wrapped(&created_blob(T, threshold, signers, &plain));
    let tail = |change: &dyn Fn(&mut Tail)| {
        let mut t = Tail::plain();
        change(&mut t);
        t
    };
    let faucet = |flags: u8| {
        let mut blob = vec![3, 0, 0, flags, 1];
        blob.extend_from_slice(&plain);
        wrapped(&blob)
    };
    let ids = |n: usize| -> Vec<[u8; 32]> {
        (0..n)
            .map(|i| {
                let mut id = [0x33; 32];
                id[..8].copy_from_slice(&(i as u64).to_be_bytes());
                id
            })
            .collect()
    };
    let keys = |n: u8, len: usize| -> Vec<Vec<u8>> {
        (0..n)
            .map(|i| {
                let mut k = vec![0x5A; len];
                k[0] = i;
                k
            })
            .collect()
    };
    let mut list: Vec<(&'static str, Vec<u8>)> = Vec::new();

    // The alias: blank is every character white space, as `str::trim` holds it.
    for (name, c) in WHITE_SPACE {
        assert!(c.is_whitespace(), "{name}");
        list.push((
            name,
            created(T, &tail(&|t| t.alias = c.to_string().into_bytes())),
        ));
    }
    for (name, c) in NOT_WHITE_SPACE {
        assert!(!c.is_whitespace(), "{name}");
        list.push((
            name,
            created(T, &tail(&|t| t.alias = c.to_string().into_bytes())),
        ));
    }
    let every_white_space: String = WHITE_SPACE.iter().map(|(_, c)| *c).collect();
    list.push((
        "alias_every_white_space",
        created(
            T,
            &tail(&|t| t.alias = every_white_space.clone().into_bytes()),
        ),
    ));
    list.push((
        "alias_every_white_space_then_letter",
        created(
            T,
            &tail(&|t| t.alias = format!("{every_white_space}\u{00E9}").into_bytes()),
        ),
    ));
    list.push((
        "alias_letter_then_white_space",
        created(
            T,
            &tail(&|t| t.alias = "\u{00E9}\u{3000}".as_bytes().to_vec()),
        ),
    ));
    list.push((
        "alias_65535_spaces",
        created(T, &tail(&|t| t.alias = vec![b' '; 65_535])),
    ));
    list.push((
        "alias_65535_bytes_of_3",
        created(
            T,
            &tail(&|t| t.alias = "\u{20AC}".repeat(21_845).into_bytes()),
        ),
    ));
    list.push((
        "alias_65534_spaces_then_letter",
        created(
            T,
            &tail(&|t| {
                t.alias = vec![b' '; 65_534];
                t.alias.push(b'a');
            }),
        ),
    ));

    // The ticker: 2 to 8 characters, whatever their bytes.
    list.push((
        "ticker_empty",
        created(T, &tail(&|t| t.ticker = Vec::new())),
    ));
    list.push((
        "ticker_1_char_2_bytes",
        created(T, &tail(&|t| t.ticker = "\u{00E9}".as_bytes().to_vec())),
    ));
    list.push((
        "ticker_2_chars_8_bytes",
        created(T, &tail(&|t| t.ticker = "\u{1D11E}".repeat(2).into_bytes())),
    ));
    list.push((
        "ticker_8_chars_32_bytes",
        created(T, &tail(&|t| t.ticker = "\u{1D11E}".repeat(8).into_bytes())),
    ));
    list.push((
        "ticker_8_chars_of_1_2_3_4_bytes",
        created(
            T,
            &tail(&|t| {
                t.ticker = "a\u{00E9}\u{20AC}\u{1D11E}\u{1D11E}\u{20AC}\u{00E9}a"
                    .as_bytes()
                    .to_vec()
            }),
        ),
    ));
    list.push((
        "ticker_9_chars_18_bytes",
        created(T, &tail(&|t| t.ticker = "\u{00E9}".repeat(9).into_bytes())),
    ));
    list.push((
        "ticker_9_chars_36_bytes",
        created(T, &tail(&|t| t.ticker = "\u{1D11E}".repeat(9).into_bytes())),
    ));
    list.push((
        "ticker_255_bytes",
        created(T, &tail(&|t| t.ticker = vec![b'T'; 255])),
    ));
    list.push((
        "ticker_surrogate",
        created(T, &tail(&|t| t.ticker = vec![b'T', 0xED, 0xA0, 0x80])),
    ));
    list.push((
        "ticker_cut_in_a_character",
        created(T, &tail(&|t| t.ticker = vec![b'T', b'K', 0xE2, 0x82])),
    ));
    list.push((
        "ticker_white_space",
        created(T, &tail(&|t| t.ticker = b"  ".to_vec())),
    ));

    // Text that is not UTF-8, and text at the ends of each form's range.
    for (name, bytes) in NOT_UTF8 {
        list.push((name, created(T, &tail(&|t| t.description = bytes.to_vec()))));
    }
    let ends = "\u{0000}\u{007F}\u{0080}\u{07FF}\u{0800}\u{0FFF}\u{1000}\u{CFFF}\u{D000}\u{D7FF}\u{E000}\u{FFFF}\u{10000}\u{3FFFF}\u{40000}\u{FFFFF}\u{100000}\u{10FFFF}";
    list.push((
        "description_ends_of_every_form",
        created(T, &tail(&|t| t.description = ends.as_bytes().to_vec())),
    ));
    list.push((
        "icon_ends_of_every_form",
        created(T, &tail(&|t| t.icon = ends.as_bytes().to_vec())),
    ));
    list.push((
        "icon_surrogate",
        created(T, &tail(&|t| t.icon = vec![0xED, 0xA0, 0x80])),
    ));
    list.push((
        "alias_overlong",
        created(T, &tail(&|t| t.alias = vec![b'a', 0xE0, 0x80, 0x80])),
    ));
    list.push((
        "description_65535_bytes_of_4_and_3",
        created(
            T,
            &tail(&|t| {
                t.description = "\u{1D11E}".repeat(16_383).into_bytes();
                t.description.extend_from_slice("\u{20AC}".as_bytes());
            }),
        ),
    ));
    list.push((
        "description_65535_bytes_last_cut",
        created(
            T,
            &tail(&|t| {
                t.description = vec![b'd'; 65_533];
                t.description.extend_from_slice(&[0xE2, 0x82]);
            }),
        ),
    ));
    list.push((
        "icon_65535_bytes_of_2_and_1",
        created(
            T,
            &tail(&|t| {
                t.icon = "\u{00E9}".repeat(32_767).into_bytes();
                t.icon.push(b'i');
            }),
        ),
    ));
    list.push((
        "description_past_the_blob",
        wrapped(&{
            let mut blob = created_blob(T, 1, &key(), &plain);
            let at = blob.len() - 7;
            blob[at] = 0xFF;
            blob
        }),
    ));

    // The fixed fields.
    list.push(("decimals_255", created(T, &tail(&|t| t.decimals = 255))));
    list.push(("supply_one", created(T, &tail(&|t| t.supply = 1))));
    list.push((
        "supply_top_byte_only",
        created(T, &tail(&|t| t.supply = 1 << 120)),
    ));
    list.push(("faucet_rule_no_flags", faucet(0)));
    list.push(("faucet_rule_burn_only", faucet(POLICY_FLAG_BURN)));
    list.push((
        "faucet_rule_burn_and_transferable",
        faucet(POLICY_FLAG_BURN | T),
    ));
    list.push(("faucet_rule_flag_bit_64", faucet(T | 0x40)));

    // The signer set: 1 to 16 keys of 1 to 65,535 bytes, none twice.
    list.push(("signers_16_of_64_bytes", signed(9, &keys(16, 64))));
    list.push(("signers_17_of_64_bytes", signed(1, &keys(17, 64))));
    list.push(("threshold_17_of_16", signed(17, &keys(16, 2))));
    list.push(("signer_key_1_byte", signed(1, &[vec![0]])));
    list.push(("signer_key_65535_bytes", signed(1, &keys(1, 65_535))));
    list.push(("signers_16_of_2000_bytes", signed(16, &keys(16, 2_000))));
    list.push((
        "signer_twice_of_200_bytes",
        signed(1, &[keys(1, 200), keys(1, 200)].concat()),
    ));
    list.push(("signers_differ_in_the_last_byte_of_200", {
        let mut other = keys(1, 200);
        other[0][199] ^= 1;
        signed(2, &[keys(1, 200), other].concat())
    }));
    list.push((
        "signers_one_begins_the_other",
        signed(2, &[b"key".to_vec(), b"keyy".to_vec(), b"ke".to_vec()]),
    ));
    list.push((
        "signer_twice_apart",
        signed(
            2,
            &[
                b"k0".to_vec(),
                b"k1".to_vec(),
                b"k2".to_vec(),
                b"k0".to_vec(),
            ],
        ),
    ));
    list.push(("signer_twice_first_and_last_of_16", {
        let mut set = keys(16, 64);
        set[15] = set[0].clone();
        signed(1, &set)
    }));
    list.push(("signer_twice_last_two_of_16", {
        let mut set = keys(16, 64);
        set[15] = set[14].clone();
        signed(1, &set)
    }));
    list.push((
        "signer_key_past_the_blob",
        wrapped(&{
            let mut blob = vec![3, 0, 0, T, 0];
            blob.extend_from_slice(&[0x11; 32]);
            blob.extend_from_slice(&[0x22; 32]);
            blob.extend_from_slice(&[1, 1, 0xFF, 0xFF]);
            blob.extend_from_slice(b"key");
            blob.extend_from_slice(&plain);
            blob
        }),
    ));
    list.push((
        "creator_cut_short",
        wrapped(&created_blob(T, 1, &key(), &plain)[..60]),
    ));

    // The allowlist: its flag, its kind and its count agree.
    let listed = |flags: u8, n: usize| {
        created(
            flags,
            &tail(&|t| {
                t.allowlist_kind = ALLOWLIST_KIND_INLINE;
                t.allowlist_count = n as u16;
                t.allowlist = ids(n);
            }),
        )
    };
    list.push((
        "allowlist_inline_1000",
        listed(T | POLICY_FLAG_ALLOWLIST, 1_000),
    ));
    list.push((
        "allowlist_inline_all_flags",
        listed(T | POLICY_FLAG_BURN | POLICY_FLAG_ALLOWLIST, 3),
    ));
    list.push((
        "allowlist_inline_burn_only",
        listed(POLICY_FLAG_BURN | POLICY_FLAG_ALLOWLIST, 3),
    ));
    list.push((
        "allowlist_inline_no_other_flag",
        listed(POLICY_FLAG_ALLOWLIST, 1),
    ));
    list.push((
        "allowlist_id_cut_short",
        wrapped(&{
            let mut blob = created_blob(
                T | POLICY_FLAG_ALLOWLIST,
                1,
                &key(),
                &tail(&|t| {
                    t.allowlist_kind = ALLOWLIST_KIND_INLINE;
                    t.allowlist_count = 2;
                    t.allowlist = ids(2);
                })
                .bytes(),
            );
            blob.pop();
            blob
        }),
    ));
    list.push((
        "allowlist_one_id_more",
        created(
            T | POLICY_FLAG_ALLOWLIST,
            &tail(&|t| {
                t.allowlist_kind = ALLOWLIST_KIND_INLINE;
                t.allowlist_count = 2;
                t.allowlist = ids(3);
            }),
        ),
    ));

    // Every field at its longest but the allowlist, which fills the policy to
    // the longest storage object, 1,048,576 bytes; and the same policy one
    // byte longer. Core's parse bounds neither.
    let longest = |description: usize| {
        let t = Tail {
            ticker: "\u{1D11E}".repeat(8).into_bytes(),
            alias: "\u{20AC}".repeat(21_845).into_bytes(),
            decimals: 18,
            supply: u128::MAX,
            description: vec![b'd'; description],
            icon: "\u{00E9}\u{3000}\u{1D11E}".repeat(7_281).into_bytes(),
            allowlist_kind: ALLOWLIST_KIND_INLINE,
            allowlist_count: 26_588,
            allowlist: ids(26_588),
        };
        wrapped(&created_blob(
            T | POLICY_FLAG_BURN | POLICY_FLAG_ALLOWLIST,
            16,
            &keys(16, 64),
            &t.bytes(),
        ))
    };
    let at_the_cap = longest(65_506);
    assert_eq!(at_the_cap.len(), 1_048_576);
    list.push(("policy_of_1048576_bytes", at_the_cap));
    let past_the_cap = longest(65_507);
    assert_eq!(past_the_cap.len(), 1_048_577);
    list.push(("policy_of_1048577_bytes", past_the_cap));
    list
}

/// Core's `parse_token_policy` on each policy, kept beside its bytes: what
/// `moved_token_policy` asks of the policy a transfer carries, after it has
/// hashed the bytes to the transfer's commit.
#[test]
fn core_gives_each_token_policy_its_verdict() -> Result<(), String> {
    let list = policies();
    let mut out = Vec::new();
    let count = u64::try_from(list.len()).map_err(why("the policy count"))?;
    put(&mut out, "policies", &count.to_be_bytes())?;
    let (mut transferable, mut not, mut refused) = (0, 0, 0);
    let mut verdicts: BTreeMap<&str, String> = BTreeMap::new();
    for (i, (name, bytes)) in list.iter().enumerate() {
        let parsed = parse_token_policy(bytes);
        let verdict = match &parsed {
            Ok(policy) if policy.transferable => {
                transferable += 1;
                "parses: transferable".to_string()
            }
            Ok(_) => {
                not += 1;
                "parses: not transferable".to_string()
            }
            Err(reason) => {
                refused += 1;
                format!("refused: {reason}")
            }
        };
        println!("{name:40} {:7} bytes  {verdict}", bytes.len());
        put(&mut out, &format!("p{i}_name"), name.as_bytes())?;
        put(&mut out, &format!("p{i}_bytes"), bytes)?;
        put(&mut out, &format!("p{i}_verdict"), verdict.as_bytes())?;
        if let Ok(policy) = &parsed {
            let burn = if policy.burn_enabled {
                "burn enabled"
            } else {
                "burn not enabled"
            };
            put(&mut out, &format!("p{i}_burn"), burn.as_bytes())?;
        }
        if let Some(other) = verdicts.insert(*name, verdict) {
            return Err(format!("{name} names two policies, one with {other}"));
        }
    }
    // The three tables say what they hold: Core's verdict on each entry is
    // the one its table is named for.
    let held = |names: &[&str], verdict: &str| -> Result<(), String> {
        for name in names {
            match verdicts.get(name) {
                Some(v) if v == verdict => {}
                other => return Err(format!("{name}: {other:?}, not {verdict}")),
            }
        }
        Ok(())
    };
    held(
        &WHITE_SPACE.map(|(name, _)| name),
        "refused: policy blob alias is blank",
    )?;
    held(
        &NOT_WHITE_SPACE.map(|(name, _)| name),
        "parses: transferable",
    )?;
    held(
        &NOT_UTF8.map(|(name, _)| name),
        "refused: policy blob text is not UTF-8",
    )?;
    println!("{transferable} transferable, {not} not transferable, {refused} refused");
    // ERA's own policy lets ERA move: the one policy every plain transfer carries.
    assert!(
        parse_token_policy(&era_policy())
            .map_err(|e| e.to_string())?
            .transferable
    );
    assert_eq!(domain_hash_bytes(TAG_DSM_POLICY, &era_policy()), era());
    kept_vector("shape_token_policies.bin", &out)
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
