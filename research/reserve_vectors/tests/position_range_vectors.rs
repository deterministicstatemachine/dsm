// SPDX-License-Identifier: Apache-2.0

//! Steps at economic positions across Core's position type, built with DSM Core's public producers and given Core's
//! verdict.
//!
//! Core's economic position is a `u64` (`economic/register.rs`, `claim_envelope.rs`: `c.u64()`), and Core's check of
//! a peer's step names no bound below `u64::MAX`: `advance_validated` requires the registered position to be the
//! state before's plus one (`lineage.rs`, `saturating_add(1)`), and the walk validates each target from the state
//! proved strictly below it (`peer_lineage.rs` `proved_below`, `economic_position >= position` refused). So a step at
//! 2^32 or at 2^64 - 1 is as valid as one at 2: what the research proofs must cover.
//!
//! A register cannot be walked to 2^32 here. Each row is checked as a receiver checks a payer, from the state it kept
//! (`KeptPeerState::rehydrate_kept`, what a receiver's store reads back; the owner's lock of 2026-11-15: "A receiver
//! keeps each payer's last proven state and checks the payer's steps from that state forward"). The first state of
//! each run is a record at a far position with the root Core's own check of the register's faucet claim left at
//! position 1; every later one is the state Core's check of the step before returned (`Checked::kept_states`).
//!
//! The harness is `long_successor_vectors.rs`'s (an in-memory store Core's check of a peer reads), copied, with a
//! receiver's kept-state store in place of none.
//!
//! ## The vector (`vectors/position_range.bin`)
//!
//! Each field is its name's length (one byte), its name, its length (four bytes, big-endian), its bytes. `network`,
//! `storage_set_id` and `rows` (the row names, comma separated) once, then for each row, every field prefixed
//! `{row}_`: the step's fields as the shape vectors write them (`genesis`, `device`, `position_prev`, `root_prev`,
//! `authority`, `authority_position`, `ak`, `claim`, `manifest`, `witness`, `successor`, `root`, and `release` for a
//! faucet claim), `kind` (`debit` or `faucet`), and `verdict`, Core's check of a peer (`validate_peer_step`) on the
//! step from the receiver's kept state at `position_prev`.
//!
//! - `q32m1`, `q32`, `q32p1`: the register of seed 0x72, funded by its faucet claim at position 1, kept at 2^32 - 2,
//!   paying 0x0A0B ERA at 2^32 - 1, 2^32 and 2^32 + 1, each from the state Core's check of the one before kept.
//! - `q63`: the same register, kept at 2^63 - 1, paying at 2^63.
//! - `qmax`: kept at 2^64 - 2, paying at 2^64 - 1, the last position a `u64` holds.
//! - `f32`: kept at 2^32 - 1, its faucet claim of the reserve's second generation at 2^32.
//!
//! A verdict is `accepted`, or `refused: ` and Core's words.
//!
//! With `DSM_WRITE_RESERVE_VECTORS` set a run writes the vector; without it a run compares with the kept file.

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};

use prost::Message;

use dsm::ccb::{
    delegation_genesis_sentinel, role, sigalg, transition_genesis_sentinel,
    DeviceTreeRootTransition, GenesisParamsV3, RootProgressionDelegation, StorageSetMembers,
};
use dsm::common::device_tree::DeviceTree;
use dsm::common::domain_tags::TAG_DSM_ECONOMIC_TRANSITION_WITNESS_OBJ;
use dsm::core::identity::directory::{
    DirectoryEntry, DirectoryEntryBody, FIRST_INBOX_LOCK_LEN, KYBER_PUBLIC_KEY_LEN,
};
use dsm::core::identity::genesis_v2::{derive_atta, genesis_authority_policy_hash};
use dsm::core::identity::genesis_v3::derive_genesis_v3_self_attested;
use dsm::crypto::domain::TaggedHashDomain;
use dsm::crypto::sphincs::sphincs_sign;
use dsm::economic::admission::{dsm_economic_operation_id, dsm_operation_digest};
use dsm::economic::authority_evidence::authority_evidence_addr;
use dsm::economic::claim::{AdmissionSubstrate, EconomicAdmissionManifest, EconomicRootClaimBody};
use dsm::economic::claim_envelope::sign_economic_root_claim;
use dsm::economic::lineage::{AcceptedClaim, ValidatedEconomicRoot};
use dsm::economic::native_reserve::{
    release_evidence_addr, sign_release, NativeReserveReleaseBody, NativeReserveState, ReleaseSource,
    ReserveLineage, ERA_FAUCET_PAYOUT,
};
use dsm::economic::peer_lineage::{
    validate_peer_step, ConditionalPositionResolver, KeptPeerState, KeptPeerStates, OfflineRecords,
    PeerEvidenceFetcher, PeerOfflineAccount,
};
use dsm::economic::provenance::{PeerLineageFailure, ReserveReleaseWin};
use dsm::economic::register::{pinned_root_register_members, resolve_root_register_profile, RootCell};
use dsm::economic::state::EconomicLeafState;
use dsm::economic::successor_evidence::{
    sign_dsm_successor_evidence, successor_evidence_addr,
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
use dsm::types::operations::{Operation, TransactionMode, TransferTerms};
use dsm::types::token_types::Balance;
use dsm::types::proto;

const NETWORK: &[u8] = b"dsm-testnet";

fn why<E: std::fmt::Debug>(what: &'static str) -> impl Fn(E) -> String {
    move |e| format!("{what}: {e:?}")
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

// ── Identities (the shape harness's, its plain authority) ──────────────────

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

/// The identity of the wallet seed `[seed; 64]`: one delegation, one transition, the device alone in its tree; its
/// directory entry carries that evidence at counter 1.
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
    let tree = DeviceTree::single(genesis.devid);
    let t0 = DeviceTreeRootTransition {
        genesis_id: genesis.g,
        predecessor_transition_digest: transition_genesis_sentinel(),
        new_root: tree.root(),
        version_number: 0,
        delegation_digest: d0_digest,
    };
    let t0_signed = object(t0.encode(), ak_signs(&t0.signing_digest())?);
    let att_a = derive_atta(&wallet_seed, &genesis.g, 0);
    let inclusion_proof = tree
        .proof(&genesis.devid)
        .ok_or_else(|| "the device is not in its own tree".to_string())?
        .to_bytes();
    let first = proto::AuthorityEvidenceV1 {
        genesis_params_ccb: params.encode().map_err(why("genesis params"))?,
        delegations: vec![d0_signed],
        transitions: vec![t0_signed],
        inclusion_proof,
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
        authority_evidence: first.clone(),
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
        authority: first,
        authority_position: t0.digest(),
    })
}

// ── The store Core's check reads (the shape harness's) ─────────────────────

/// A ByteCommit's parent digest at cycle 1, as Core's kept root cell vector records it (read from Core's vectors,
/// never written).
fn cycle_one_parent_digest() -> Result<[u8; 32], String> {
    const NAME: &str = "q1_seat0_commit_parent_digest";
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../dsm_client/deterministic_state_machine/dsm/tests/vectors/economic_root_cell_final.bin"
    );
    let bytes = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
    let fields = fields_of(&bytes)?;
    fields
        .get(NAME)
        .ok_or_else(|| format!("{path} has no field {NAME}"))?
        .as_slice()
        .try_into()
        .map_err(why(NAME))
}

fn fields_of(bytes: &[u8]) -> Result<BTreeMap<String, Vec<u8>>, String> {
    let mut out = BTreeMap::new();
    let mut at = 0usize;
    while at < bytes.len() {
        let name_end = at + 1 + usize::from(bytes[at]);
        let name = bytes.get(at + 1..name_end).ok_or("a name past the end")?;
        let len: [u8; 4] = bytes
            .get(name_end..name_end + 4)
            .ok_or("a length past the end")?
            .try_into()
            .map_err(why("a field's length"))?;
        let value_end = name_end + 4 + u32::from_be_bytes(len) as usize;
        let value = bytes.get(name_end + 4..value_end).ok_or("a value past the end")?;
        out.insert(String::from_utf8_lossy(name).into_owned(), value.to_vec());
        at = value_end;
    }
    Ok(out)
}

struct Seat {
    log: Vec<Vec<u8>>,
    committed: CommittedAt,
}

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

#[derive(Default)]
struct World {
    objects: HashMap<[u8; 32], Vec<u8>>,
    cells: Vec<(RootCell, Vec<u8>)>,
    releases: Vec<Vec<u8>>,
    served: RefCell<Vec<[u8; 32]>>,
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
        _namespace: TaggedHashDomain<'static>,
        addr: &[u8; 32],
    ) -> Result<Vec<u8>, PeerLineageFailure> {
        let bytes = self
            .objects
            .get(addr)
            .cloned()
            .ok_or_else(|| incomplete("no object at that address"))?;
        self.served.borrow_mut().push(*addr);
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
        _policy_commit: &[u8; 32],
    ) -> Result<Vec<u8>, PeerLineageFailure> {
        Err(incomplete("no policy anchored in this store"))
    }
}

/// The receiver's store: the states it kept of each peer, the highest strictly below a position answered.
#[derive(Default)]
struct Kept(Vec<KeptPeerState>);

impl OfflineRecords for Kept {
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

impl KeptPeerStates for Kept {
    fn kept_below(
        &self,
        genesis: &[u8; 32],
        device_id: &[u8; 32],
        position: u64,
    ) -> Result<Option<KeptPeerState>, PeerLineageFailure> {
        Ok(self
            .0
            .iter()
            .filter(|k| k.genesis() == genesis && k.device_id() == device_id && k.economic_position() < position)
            .max_by_key(|k| k.economic_position())
            .copied())
    }
}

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

/// Core's verdict on `(id, position)` from what `kept` holds: `accepted` and the state Core's check kept, or
/// `refused: ` and Core's own words.
fn core_verdict(world: &World, id: &Ident, position: u64, root: &[u8; 32], kept: &Kept) -> (String, Option<KeptPeerState>) {
    world.served.borrow_mut().clear();
    match validate_peer_step(world, NETWORK, &id.genesis, &id.devid, position, kept, &NoConditional) {
        Ok(checked) => {
            let validated = checked.answer().validated_root();
            assert_eq!(validated.economic_position(), position);
            assert_eq!(&validated.economic_root(), root);
            let state = checked.kept_states().iter().find(|k| k.economic_position() == position).copied();
            ("accepted".to_string(), state)
        }
        Err(failure) => (format!("refused: {failure}"), None),
    }
}

// ── A trader's steps ────────────────────────────────────────────────────────

const AMOUNT: u64 = 0x0A0B;

fn era() -> [u8; 32] {
    dsm::core::token::token_state_manager::era_policy_commit()
}

fn era_policy() -> Vec<u8> {
    dsm::core::token::era_policy::era_policy_bytes().to_vec()
}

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

/// A transfer of 0x0A0B ERA to `(to_genesis, to_device)` with `signature` as its own signature field and no
/// authority policy.
fn era_transfer(to_genesis: [u8; 32], to_device: [u8; 32], signature: Vec<u8>) -> Operation {
    Operation::Transfer {
        to_device_id: to_device.to_vec(),
        to_genesis,
        amount: Balance::amount(AMOUNT),
        policy_commit: era(),
        token_policy: era_policy(),
        terms_commitment: terms(),
        signature,
        authority_policy: None,
    }
}

#[derive(Clone)]
struct Substrate {
    rel_key: [u8; 32],
    embedded_parent: [u8; 32],
    counterparty: [u8; 32],
    entropy: Vec<u8>,
}

impl Substrate {
    /// The shape harness's plain step.
    fn plain() -> Self {
        Self {
            rel_key: [0xC1; 32],
            embedded_parent: [0xCE; 32],
            counterparty: [0xC2; 32],
            entropy: vec![0xC3; 32],
        }
    }

    /// The evidence Core's producer signs for `operation` on this substrate, by `id`.
    fn signed(&self, id: &Ident, operation: &Operation) -> Result<Vec<u8>, String> {
        sign_dsm_successor_evidence(
            &self.rel_key,
            &self.embedded_parent,
            &self.counterparty,
            &operation.to_bytes(),
            &self.entropy,
            None,
            &id.genesis,
            &id.devid,
            &id.sk,
        )
        .map_err(|e| format!("Core signs no successor evidence: {e}"))
    }
}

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

    /// The step at the next position carrying `operation` on `substrate`: the evidence Core's producer signs, the
    /// write set Core's producer builds with `facts`, the witness, the manifest and the claim, all published.
    fn admit(
        &mut self,
        world: &mut World,
        operation: &Operation,
        substrate: &Substrate,
        facts: &CreditSourceFacts,
        release: Option<Vec<u8>>,
    ) -> Result<Admitted, String> {
        let (g, dev) = (self.id.genesis, self.id.devid);
        let operation_bytes = operation.to_bytes();
        let successor = substrate.signed(&self.id, operation)?;
        let c_plus = dsm::types::device_state::relationship_chain_tip_v2(
            &substrate.rel_key,
            &substrate.embedded_parent,
            &substrate.counterparty,
            &operation_bytes,
            &substrate.entropy,
            None,
        );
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
        world.objects.insert(authority_addr, self.id.authority.clone());
        world.objects.insert(successor_addr, successor.clone());
        world.cells.push((
            RootCell::new(&g, &dev, position, &self.root, &register_members()?, &canonical_set_id()?)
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
            release,
        };
        self.position = position;
        self.root = built.post_root;
        Ok(admitted)
    }

    /// The faucet claimed at the reserve's next generation over `world`'s releases, at this trader's next position,
    /// on `substrate`: the release signed once, the step admitted, both published.
    fn claims_the_faucet(&mut self, world: &mut World, substrate: &Substrate) -> Result<Admitted, String> {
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
        let envelope = release_by(
            &self.id,
            &parent.root(),
            generation,
            self.position + 1,
            &dsm_operation_digest(&operation.to_bytes()),
            &canonical_set_id()?,
        )?;
        world.releases.push(envelope.clone());
        let facts = CreditSourceFacts::NativeReserveRelease {
            release_evidence_addr: release_evidence_addr(&envelope),
        };
        self.admit(world, &operation, substrate, &facts, Some(envelope))
    }
}

/// A faucet claimant's release of the payout, signed by `id`'s AK, with the fields given.
fn release_by(
    id: &Ident,
    parent_root: &[u8; 32],
    generation: u64,
    position: u64,
    operation_digest: &[u8; 32],
    storage_set_id: &[u8; 32],
) -> Result<Vec<u8>, String> {
    let genesis = reserve_genesis()?;
    sign_release(
        &NativeReserveReleaseBody {
            reserve_id: *genesis.reserve_id(),
            parent_root: *parent_root,
            generation,
            amount: ERA_FAUCET_PAYOUT,
            recipient_genesis: id.genesis,
            recipient_devid: id.devid,
            recipient_economic_position: position,
            recipient_operation_digest: *operation_digest,
            storage_set_id: *storage_set_id,
            source: ReleaseSource::FaucetClaimant {
                claimant_public_key: id.pk.clone(),
                claimant_att_a: id.att_a,
                claimant_directory_entry: id.entry.clone(),
            },
        },
        &id.sk,
    )
    .map_err(|e| format!("Core signs no release: {e}"))
}

// ── The vector ──────────────────────────────────────────────────────────────

fn put(out: &mut Vec<u8>, name: &str, bytes: &[u8]) -> Result<(), String> {
    out.push(u8::try_from(name.len()).map_err(|e| format!("the name {name}: {e}"))?);
    out.extend_from_slice(name.as_bytes());
    let len = u32::try_from(bytes.len()).map_err(|e| format!("the field {name}: {e}"))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

/// A step row: the step's fields as the shape vectors write them, and Core's verdict on it.
fn put_step(out: &mut Vec<u8>, row: &str, id: &Ident, step: &Admitted, verdict: &str) -> Result<(), String> {
    let mut put = |name: &str, bytes: &[u8]| put(out, &format!("{row}_{name}"), bytes);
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
    put("verdict", verdict.as_bytes())?;
    Ok(())
}

fn kept_vector(name: &str, bytes: &[u8]) -> Result<(), String> {
    let path = format!("{}/vectors/{name}", env!("CARGO_MANIFEST_DIR"));
    let found = match std::fs::read(&path) {
        Ok(kept) if kept == bytes => return Ok(()),
        Ok(kept) => format!("holds {} other bytes", kept.len()),
        Err(e) => format!("cannot be read ({e})"),
    };
    if std::env::var_os("DSM_WRITE_RESERVE_VECTORS").is_some() {
        return std::fs::write(&path, bytes).map_err(|e| format!("{path}: {e}"));
    }
    Err(format!(
        "{path} {found}: run with DSM_WRITE_RESERVE_VECTORS=1 to keep this run's {} bytes",
        bytes.len()
    ))
}


/// One run of steps from a far position: the register of seed 0x72 funded at position 1 by its faucet claim (Core's
/// check of it kept), the receiver's record of it at `from` with that state's root and claim, then each step of
/// `steps` at the next position, every one checked by Core from the state kept before it and written as a row.
fn run_from(out: &mut Vec<u8>, names: &mut Vec<String>, from: u64, steps: &[(&str, &str)]) -> Result<(), String> {
    let mut world = World::default();
    let mut trader = Trader::new(ident(0x72)?);
    let first = trader.claims_the_faucet(&mut world, &Substrate::plain())?;
    let (verdict, at_one) = core_verdict(&world, &trader.id, 1, &first.root, &Kept::default());
    assert_eq!(verdict, "accepted", "the faucet claim at position 1");
    let at_one = at_one.ok_or("Core kept no state at position 1")?;
    let mut kept = Kept(vec![KeptPeerState::rehydrate_kept(
        trader.id.genesis,
        trader.id.devid,
        from,
        *at_one.economic_root(),
        *at_one.accepted(),
    )]);
    trader.position = from;
    for (row, kind) in steps {
        let step = match *kind {
            "debit" => {
                let operation = era_transfer([0x6E; 32], [0x33; 32], Vec::new());
                trader.admit(&mut world, &operation, &Substrate::plain(), &CreditSourceFacts::None, None)?
            }
            "faucet" => trader.claims_the_faucet(&mut world, &Substrate::plain())?,
            other => return Err(format!("no step of kind {other}")),
        };
        let (verdict, state) = core_verdict(&world, &trader.id, step.position, &step.root, &kept);
        assert_eq!(verdict, "accepted", "{row} at {}", step.position);
        kept.0.push(state.ok_or_else(|| format!("Core kept no state at {}", step.position))?);
        put_step(out, row, &trader.id, &step, &verdict)?;
        put(out, &format!("{row}_kind"), kind.as_bytes())?;
        names.push(row.to_string());
    }
    Ok(())
}

/// Steps at 2^32 - 1, 2^32, 2^32 + 1, 2^63 and 2^64 - 1, and a faucet claim at 2^32: Core accepts each from the state
/// a receiver kept at the position before.
#[test]
fn core_accepts_steps_across_the_position_type() -> Result<(), String> {
    let mut rows = Vec::new();
    let mut names = Vec::new();
    let q32 = 1u64 << 32;
    run_from(&mut rows, &mut names, q32 - 2, &[("q32m1", "debit"), ("q32", "debit"), ("q32p1", "debit")])?;
    run_from(&mut rows, &mut names, (1u64 << 63) - 1, &[("q63", "debit")])?;
    run_from(&mut rows, &mut names, u64::MAX - 1, &[("qmax", "debit")])?;
    run_from(&mut rows, &mut names, q32 - 1, &[("f32", "faucet")])?;
    let mut out = Vec::new();
    put(&mut out, "network", NETWORK)?;
    put(&mut out, "storage_set_id", &canonical_set_id()?)?;
    put(&mut out, "rows", names.join(",").as_bytes())?;
    out.extend(rows);
    kept_vector("position_range.bin", &out)
}
