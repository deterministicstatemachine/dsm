// SPDX-License-Identifier: Apache-2.0

//! Successor evidence at the store's cap, built with DSM Core's public producers and given Core's verdict.
//!
//! Core's `verify_dsm_successor_evidence` bounds no field of successor evidence. The one bound is the store's,
//! `storage_object::MAX_IMMUTABLE_PAYLOAD_BYTES` (1,048,576 bytes): a member refuses a longer put and a reader a
//! longer answer, and a payload of exactly that length is taken. Each row here is evidence of exactly that length.
//!
//! Nothing here is under Core: the harness is `reserve_lineage_vectors.rs`'s (an in-memory store Core's check of a
//! peer reads, `peer_root_at`: the step from the parent its claim names), copied, with a transfer added to its trader.
//!
//! ## The vector (`vectors/long_successor.bin`)
//!
//! Each field is its name's length (one byte), its name, its length (four bytes, big-endian), its bytes. `network`
//! and `storage_set_id` once, then three rows, every field prefixed `{row}_`:
//!
//! - `faucet`: the faucet claim of the register of seed 0x72 at position 1, its entropy filling the evidence to the
//!   cap. The step's fields as the shape vectors write them (`genesis`, `device`, `position_prev`, `root_prev`,
//!   `authority`, `authority_position`, `ak`, `claim`, `manifest`, `witness`, `successor`, `root`, `release`) and
//!   `verdict`, Core's check of the step from the parent its claim names (`peer_root_at`).
//! - `debit`: the same register, funded by the plain faucet claim at position 1, paying 0x0A0B ERA at position 2 by
//!   a transfer whose own signature field fills the evidence to the cap (the field the evidence hashes most: the
//!   address, the chain tip and the operation digest each take it). The step's fields and `verdict` as above.
//! - `credit`: the payee's own successor evidence of a credit: the register of seed 0xB2 accepting a transfer of
//!   0x0A0B ERA to itself, the transfer's own signature field filling the evidence to the cap, signed by Core's
//!   producer (`sign_dsm_successor_evidence`). `genesis`, `device`, `ak`, `successor`, and `verdict`: Core's
//!   `verify_dsm_successor_evidence` under the payee's key, and of the operation it verified what Core's credit
//!   holds a payee's own operation to (a transfer to the payee's device, of the native token, with no authority
//!   policy). It is not a whole credit step: the credit's acceptance bundle is the SDK's route.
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
    peer_root_at, ConditionalPositionResolver, OfflineRecords, PeerEvidenceFetcher, PeerOfflineAccount,
};
use dsm::economic::provenance::{PeerLineageFailure, ReserveReleaseWin};
use dsm::economic::register::{pinned_root_register_members, resolve_root_register_profile, RootCell};
use dsm::economic::state::EconomicLeafState;
use dsm::economic::successor_evidence::{
    sign_dsm_successor_evidence, successor_evidence_addr, verify_dsm_successor_evidence,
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
    /// What every member holds under `K_root(position)`: the leader's copy of each claim written to a root cell of
    /// that key, where Core's check looks for the claim it then reads final at the cell routed from the parent the
    /// claim names (DSM Amendment A14).
    fn register_key_values(
        &self,
        genesis: &[u8; 32],
        device_id: &[u8; 32],
        position: u64,
    ) -> Result<Vec<Vec<u8>>, PeerLineageFailure> {
        let key = dsm::economic::register::economic_root_register_key(genesis, device_id, position);
        Ok(self
            .cells
            .iter()
            .filter(|(cell, _)| cell.routed().key() == &key)
            .map(|(cell, claim)| leader_copy(cell.routed(), claim).encode())
            .collect())
    }

    /// No carry is published in this store: Core's check of one position from its own parent (`peer_root_at`) reads
    /// none.
    fn payer_carries(
        &self,
        _genesis: &[u8; 32],
        _device_id: &[u8; 32],
        _position: u64,
    ) -> Result<Vec<Vec<u8>>, PeerLineageFailure> {
        Ok(Vec::new())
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

/// Core's verdict on `(id, position)`: Core's check of the step there from the parent its claim names (DSM Amendment
/// A14, `peer_root_at`), nothing of the peer kept: `accepted`, or `refused: ` and Core's own words.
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

// ── A trader's steps ────────────────────────────────────────────────────────

const MAX_EVIDENCE_BYTES: usize = dsm::storage_object::MAX_IMMUTABLE_PAYLOAD_BYTES;

/// The length of an SPX256f signature.
const SPX_SIGNATURE_BYTES: usize = 49_856;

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

    /// The length of the evidence Core's producer writes for an operation of `operation_len` bytes on this substrate:
    /// prost's encoding, with a signature of SPX256f's length.
    fn evidence_len(&self, operation_len: usize) -> usize {
        proto::DsmSuccessorEvidenceV1 {
            rel_key: self.rel_key.to_vec(),
            embedded_parent: self.embedded_parent.to_vec(),
            counterparty_devid: self.counterparty.to_vec(),
            operation_bytes: vec![0; operation_len],
            entropy: self.entropy.clone(),
            encapsulated_entropy: None,
            c_dsm_plus: vec![0; 32],
            sigma_dsm: vec![0; SPX_SIGNATURE_BYTES],
        }
        .encoded_len()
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

/// A length that makes `len(n)` exactly `target`, from a first guess: `len` grows by one with `n` except where a
/// varint widens, so a few corrections settle it.
fn fill(target: usize, len: impl Fn(usize) -> usize) -> Result<usize, String> {
    let mut n = target.saturating_sub(len(0));
    for _ in 0..8 {
        let at = len(n);
        if at == target {
            return Ok(n);
        }
        n = if at < target { n + (target - at) } else { n - (at - target) };
    }
    Err(format!("no length fills the evidence to {target}"))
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
    /// The entry digest of the exact claim at `position` (`activation_parent()` at the activation root): what the
    /// claim at the next position names as its `parent_claim_ref`.
    claim_entry: [u8; 32],
}

impl Trader {
    fn new(id: Ident) -> Self {
        Self {
            id,
            tree: EconomicSmt::new(),
            balances: BTreeMap::new(),
            position: 0,
            root: empty_economic_root(),
            claim_entry: dsm::economic::lineage::activation_parent(),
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
            self.claim_entry,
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
        self.claim_entry = dsm::storage_cell::entry_digest(&admitted.claim);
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

/// Core's verdict on the payee's own successor evidence of a credit: `verify_dsm_successor_evidence` under the
/// payee's key, then what Core's credit holds the payee's own operation to.
fn payee_verdict(evidence: &[u8], id: &Ident) -> String {
    match verify_dsm_successor_evidence(evidence, &id.genesis, &id.devid, &id.pk) {
        Err(e) => format!("refused: {e}"),
        Ok(verified) => match verified.operation() {
            Operation::Transfer {
                to_device_id,
                policy_commit,
                authority_policy: None,
                ..
            } if to_device_id.as_slice() == id.devid && *policy_commit == era() => "accepted".to_string(),
            _ => "refused: not a transfer of the native token to the payee".to_string(),
        },
    }
}

/// Successor evidence of exactly 1,048,576 bytes, of each kind a facts node reads, with Core's verdict.
///
/// - The faucet claim at position 1, its entropy filling the evidence: Core accepts the step.
/// - The transfer at position 2 after the plain faucet claim, its own signature field filling the evidence: Core
///   accepts the step.
/// - The payee's own evidence of a transfer to it, its signature field filling the evidence: Core's verifier
///   accepts it under the payee's key, a transfer of ERA to the payee.
/// - One byte more is past the store's cap: what a storage member refuses to hold (not asked of Core here).
#[test]
fn core_accepts_successor_evidence_at_the_store_cap() -> Result<(), String> {
    let mut out = Vec::new();
    put(&mut out, "network", NETWORK)?;
    put(&mut out, "storage_set_id", &canonical_set_id()?)?;
    let faucet_operation_len = Operation::FaucetClaim {
        reserve_id: *reserve_genesis()?.reserve_id(),
        generation: 1,
    }
    .to_bytes()
    .len();

    // The faucet claim at the cap.
    {
        let mut world = World::default();
        let mut trader = Trader::new(ident(0x72)?);
        let mut substrate = Substrate::plain();
        let n = fill(MAX_EVIDENCE_BYTES, |n| {
            Substrate { entropy: vec![0; n], ..substrate.clone() }.evidence_len(faucet_operation_len)
        })?;
        substrate.entropy = (0..n).map(|i| (i * 7 + 3) as u8).collect();
        let step = trader.claims_the_faucet(&mut world, &substrate)?;
        assert_eq!(step.successor.len(), MAX_EVIDENCE_BYTES);
        let verdict = core_verdict(&world, &trader.id, 1, &step.root);
        assert_eq!(verdict, "accepted", "the faucet claim at the cap");
        put_step(&mut out, "faucet", &trader.id, &step, &verdict)?;
    }

    // The transfer at the cap, at position 2.
    {
        let mut world = World::default();
        let mut trader = Trader::new(ident(0x72)?);
        let first = trader.claims_the_faucet(&mut world, &Substrate::plain())?;
        assert_eq!(core_verdict(&world, &trader.id, 1, &first.root), "accepted");
        let substrate = Substrate::plain();
        let operation_len =
            |n: usize| era_transfer([0x6E; 32], [0x33; 32], vec![0; n]).to_bytes().len();
        let n = fill(MAX_EVIDENCE_BYTES, |n| substrate.evidence_len(operation_len(n)))?;
        let signature: Vec<u8> = (0..n).map(|i| (i * 13 + 5) as u8).collect();
        let operation = era_transfer([0x6E; 32], [0x33; 32], signature);
        let step = trader.admit(&mut world, &operation, &substrate, &CreditSourceFacts::None, None)?;
        assert_eq!(step.successor.len(), MAX_EVIDENCE_BYTES);
        let verdict = core_verdict(&world, &trader.id, 2, &step.root);
        assert_eq!(verdict, "accepted", "the transfer at the cap");
        put_step(&mut out, "debit", &trader.id, &step, &verdict)?;
    }

    // The payee's own evidence at the cap.
    {
        let payee = ident(0xB2)?;
        let substrate = Substrate {
            rel_key: [0xB1; 32],
            embedded_parent: [0xBE; 32],
            counterparty: [0xA2; 32],
            entropy: vec![0xB3; 32],
        };
        let operation_len =
            |n: usize| era_transfer(payee.genesis, payee.devid, vec![0; n]).to_bytes().len();
        let n = fill(MAX_EVIDENCE_BYTES, |n| substrate.evidence_len(operation_len(n)))?;
        let signature: Vec<u8> = (0..n).map(|i| (i * 11 + 1) as u8).collect();
        let operation = era_transfer(payee.genesis, payee.devid, signature);
        let evidence = substrate.signed(&payee, &operation)?;
        assert_eq!(evidence.len(), MAX_EVIDENCE_BYTES);
        let verdict = payee_verdict(&evidence, &payee);
        assert_eq!(verdict, "accepted", "the payee's own evidence at the cap");
        let mut put = |name: &str, bytes: &[u8]| put(&mut out, &format!("credit_{name}"), bytes);
        put("genesis", &payee.genesis)?;
        put("device", &payee.devid)?;
        put("ak", &payee.pk)?;
        put("successor", &evidence)?;
        put("verdict", verdict.as_bytes())?;
    }
    kept_vector("long_successor.bin", &out)
}
