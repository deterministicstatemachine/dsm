// SPDX-License-Identifier: Apache-2.0

//! The faucet reserve's lineage, each row built with DSM Core's public API and given Core's verdict.
//!
//! Nothing here is under Core: the harness is the one `dsm/tests/economic_acceptance_shapes.rs` uses (an in-memory
//! store Core's check of a peer reads, `peer_root_at`), copied, with the reserve's rows added. Core's verdict on
//! a release is `ReserveLineage::establish` from the lineage before it (decode, both signatures, the entry's own
//! verification, `release_constructible`); on a claim, `peer_root_at` (the step from the parent its claim names, DSM
//! Amendment A14); on a release far down the lineage,
//! `release_constructible` from the state `NativeReserveState::at_generation` gives.
//!
//! ## The vector (`vectors/reserve_lineage.bin`)
//!
//! Each field is its name's length (one byte), its name, its length (four bytes, big-endian), its bytes. Integers are
//! u64 big-endian. `network`, `storage_set_id`, `x0` (R_0's root) and `d0` (the genesis's generation digest) once;
//! then a row per name, every field prefixed `{row}_`:
//!
//! - a claim row (`g1`, `g2`, `g3`, `g3c`): the step's fields as the shape vectors write them (`genesis`, `device`,
//!   `position_prev`, `root_prev`, `authority`, `authority_position`, `ak`, `claim`, `manifest`, `witness`,
//!   `successor`, `root`, `release`), Core's verdict on the claim (`claim_verdict`) and on the release
//!   (`verdict`), the parent's generation and predecessor (`parent_generation`, `parent_predecessor`), the parent's
//!   generation digest (`d_parent`), and where Core established the release the child's root and generation digest
//!   (`x`, `d`);
//! - a release row (`other_parent`, `skip`, `other_set`, `at_800m`, `past_800m`): `release`, `verdict`,
//!   `parent_generation`, `parent_predecessor`, and `x` where Core builds the child.
//!
//! A verdict is `accepted`, or `refused: ` and Core's refusal as Rust's `Debug` writes it.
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
    decode_and_verify_release, release_constructible, release_evidence_addr, sign_release,
    NativeReserveReleaseBody, NativeReserveState, ReleaseSource, ReserveLineage, ERA_FAUCET_PAYOUT,
};
use dsm::economic::peer_lineage::{
    peer_root_at, ConditionalPositionResolver, OfflineRecords, PeerEvidenceFetcher, PeerOfflineAccount,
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
use dsm::types::operations::Operation;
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

#[derive(Clone)]
struct Substrate {
    rel_key: [u8; 32],
    embedded_parent: [u8; 32],
    counterparty: [u8; 32],
    entropy: Vec<u8>,
}

impl Substrate {
    /// The shape harness's plain step, its relationship key varied so that two steps of one trader differ.
    fn plain(rel: u8) -> Self {
        Self {
            rel_key: [rel; 32],
            embedded_parent: [0xCE; 32],
            counterparty: [0xC2; 32],
            entropy: vec![0xC3; 32],
        }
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
    release: Vec<u8>,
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

    /// The faucet claimed at the reserve's next generation over `world`'s releases, at this trader's next position:
    /// the release signed once, the step admitted as the shape harness admits one, both published.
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
        let (g, dev) = (self.id.genesis, self.id.devid);
        let operation_bytes = operation.to_bytes();
        let successor = sign_dsm_successor_evidence(
            &substrate.rel_key,
            &substrate.embedded_parent,
            &substrate.counterparty,
            &operation_bytes,
            &substrate.entropy,
            None,
            &g,
            &dev,
            &self.id.sk,
        )
        .map_err(|e| format!("Core signs no successor evidence: {e}"))?;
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
            &operation,
            &g,
            &dev,
            &operation_id,
            &EconomicPreState::new(&self.balances, position),
            &mut self.tree,
            &CreditSourceFacts::NativeReserveRelease {
                release_evidence_addr: release_evidence_addr(&envelope),
            },
        )
        .map_err(|e| format!("Core's producer builds no write set: {e:?}"))?;
        for mutation in &built.mutations {
            if let (_, Some(EconomicLeafState::Balance(after))) =
                (&mutation.pre_state, &mutation.post_state)
            {
                self.balances.insert(after.policy_commit, after.amount);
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
            release: envelope,
        };
        self.position = position;
        self.root = built.post_root;
        self.claim_entry = dsm::storage_cell::entry_digest(&admitted.claim);
        Ok(admitted)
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

/// Core's verdict on `envelope` as the next release of `lineage`: `accepted` (the lineage extended), or `refused: `
/// and Core's refusal.
fn establish(lineage: &mut ReserveLineage, envelope: &[u8]) -> String {
    match lineage.establish(envelope) {
        Ok(_) => "accepted".into(),
        Err(e) => format!("refused: {e:?}"),
    }
}

/// A claim row: the step, Core's verdict on the claim and on its release from the lineage before it.
fn put_claim(
    out: &mut Vec<u8>,
    row: &str,
    id: &Ident,
    step: &Admitted,
    claim_verdict: &str,
    before: &ReserveLineage,
) -> Result<(), String> {
    let mut after = before.clone();
    let verdict = establish(&mut after, &step.release);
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
    put("release", &step.release)?;
    put("claim_verdict", claim_verdict.as_bytes())?;
    put("verdict", verdict.as_bytes())?;
    put("parent_generation", &before.head().state().generation().to_be_bytes())?;
    put("parent_predecessor", before.head().state().predecessor())?;
    put("d_parent", before.head().head().generation_digest())?;
    if verdict == "accepted" {
        put("x", &after.head().state().root())?;
        put("d", after.head().head().generation_digest())?;
    }
    Ok(())
}

/// A release row: Core's verdict on `envelope` from `parent`, a state `at_generation` gives. Its child's root where
/// Core builds one.
fn put_release(
    out: &mut Vec<u8>,
    row: &str,
    envelope: &[u8],
    parent: &NativeReserveState,
    verdict: String,
    child: Option<[u8; 32]>,
) -> Result<(), String> {
    let mut put = |name: &str, bytes: &[u8]| put(out, &format!("{row}_{name}"), bytes);
    put("release", envelope)?;
    put("verdict", verdict.as_bytes())?;
    put("parent_generation", &parent.generation().to_be_bytes())?;
    put("parent_predecessor", parent.predecessor())?;
    if let Some(x) = child {
        put("x", &x)?;
    }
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

/// The reserve's lineage, Core's verdict on every row.
///
/// - Three releases in a row by two registers: A (seed 0x41) at generation 1 from position 0, B (0x72) at 2, A at 3
///   from position 2 with its balance present. Core establishes each from the lineage before it, and accepts each
///   claim at its position.
/// - C (0x53) at generation 3 from position 1, the other release of R_2 (another world, the same R_2): Core
///   accepts it there.
/// - Releases Core refuses as the successor of R_2: one naming R_1's root as its parent, one at generation 4, one
///   under another set.
/// - `release_constructible` from the states at generations 799,999,999 and 800,000,000: Core builds the child at
///   generation 800,000,000 (nothing remains after it) and refuses one at 800,000,001.
#[test]
fn core_gives_its_verdict_on_every_row_of_the_reserve_lineage() -> Result<(), String> {
    let genesis = reserve_genesis()?;
    let set = canonical_set_id()?;
    let mut out = Vec::new();
    put(&mut out, "network", NETWORK)?;
    put(&mut out, "storage_set_id", &set)?;
    put(&mut out, "x0", &genesis.root())?;
    let at_0 = ReserveLineage::from_genesis(&genesis).map_err(|e| e.to_string())?;
    put(&mut out, "d0", at_0.head().head().generation_digest())?;

    let mut world = World::default();
    let mut a = Trader::new(ident(0x41)?);
    let mut b = Trader::new(ident(0x72)?);
    let mut c = Trader::new(ident(0x53)?);

    let g1 = a.claims_the_faucet(&mut world, &Substrate::plain(0xC1))?;
    let v1 = core_verdict(&world, &a.id, 1, &g1.root);
    assert_eq!(v1, "accepted");
    put_claim(&mut out, "g1", &a.id, &g1, &v1, &at_0)?;
    let mut at_1 = at_0.clone();
    assert_eq!(establish(&mut at_1, &g1.release), "accepted");

    let g2 = b.claims_the_faucet(&mut world, &Substrate::plain(0xC1))?;
    let v2 = core_verdict(&world, &b.id, 1, &g2.root);
    assert_eq!(v2, "accepted");
    put_claim(&mut out, "g2", &b.id, &g2, &v2, &at_1)?;
    let mut at_2 = at_1.clone();
    assert_eq!(establish(&mut at_2, &g2.release), "accepted");

    // C's claim at generation 3 in a world with the same first two releases.
    let mut other = World {
        objects: world.objects.clone(),
        cells: world.cells.clone(),
        releases: world.releases.clone(),
        served: RefCell::default(),
    };
    let g3c = c.claims_the_faucet(&mut other, &Substrate::plain(0xC1))?;
    let v3c = core_verdict(&other, &c.id, 1, &g3c.root);
    assert_eq!(v3c, "accepted");
    put_claim(&mut out, "g3c", &c.id, &g3c, &v3c, &at_2)?;

    let g3 = a.claims_the_faucet(&mut world, &Substrate::plain(0xC5))?;
    assert_eq!(g3.position, 2);
    let v3 = core_verdict(&world, &a.id, 2, &g3.root);
    assert_eq!(v3, "accepted");
    put_claim(&mut out, "g3", &a.id, &g3, &v3, &at_2)?;

    // Releases that do not succeed R_2.
    let op = |generation| {
        dsm_operation_digest(
            &Operation::FaucetClaim { reserve_id: *genesis.reserve_id(), generation }.to_bytes(),
        )
    };
    let r2 = *at_2.head().state();
    let x1 = at_1.head().state().root();
    for (row, parent_root, generation, row_set) in [
        ("other_parent", x1, 3, set),
        ("skip", r2.root(), 4, set),
        ("other_set", r2.root(), 3, [0x5E; 32]),
    ] {
        let envelope = release_by(&c.id, &parent_root, generation, 2, &op(generation), &row_set)?;
        let mut lineage = at_2.clone();
        let verdict = establish(&mut lineage, &envelope);
        assert!(verdict.starts_with("refused: "), "{row}: {verdict}");
        put_release(&mut out, row, &envelope, &r2, verdict, None)?;
    }

    // The end of the supply.
    for (row, parent_generation, predecessor) in [
        ("at_800m", 799_999_999u64, [0x77; 32]),
        ("past_800m", 800_000_000u64, [0x78; 32]),
    ] {
        let parent = genesis.at_generation(parent_generation, predecessor).map_err(why("the state"))?;
        let generation = parent_generation + 1;
        let envelope = release_by(&c.id, &parent.root(), generation, 2, &op(generation), &set)?;
        let release = decode_and_verify_release(&envelope).map_err(why("the release verifies"))?;
        let (verdict, child) = match release_constructible(&parent, &release) {
            Ok(child) => ("accepted".to_string(), Some(child.root())),
            Err(e) => (format!("refused: {e:?}"), None),
        };
        put_release(&mut out, row, &envelope, &parent, verdict, child)?;
    }
    kept_vector("reserve_lineage.bin", &out)
}

/// Research build: a long lineage for the release leaf's multi-byte widths, written outside the repository (about
/// 200 KB a release). One register (seed 0x41) claims every generation from 1 to `DSM_LONG_LINEAGE_N` (300 when
/// unset) at position g, so both the generation and the recipient position cross from one varint byte to two at 128.
/// Core establishes each release from the lineage before it, and the row keeps Core's X_g and d_g. The file goes to
/// `DSM_LONG_LINEAGE_OUT`; run with `--ignored`.
#[test]
#[ignore = "writes a long lineage outside the repository for aggregation's long-chain test"]
fn core_establishes_a_long_lineage() -> Result<(), String> {
    let out_path = std::env::var("DSM_LONG_LINEAGE_OUT").map_err(|_| "DSM_LONG_LINEAGE_OUT names no file".to_string())?;
    let n: u64 = match std::env::var("DSM_LONG_LINEAGE_N") {
        Ok(v) => v.parse().map_err(|e| format!("DSM_LONG_LINEAGE_N: {e}"))?,
        Err(_) => 300,
    };
    let genesis = reserve_genesis()?;
    let set = canonical_set_id()?;
    let id = ident(0x41)?;
    let mut lineage = ReserveLineage::from_genesis(&genesis).map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    put(&mut out, "n", &n.to_be_bytes())?;
    for g in 1..=n {
        let parent = *lineage.head().state();
        assert_eq!(parent.generation() + 1, g, "the lineage's next generation");
        let op = dsm_operation_digest(&Operation::FaucetClaim { reserve_id: *genesis.reserve_id(), generation: g }.to_bytes());
        let envelope = release_by(&id, &parent.root(), g, g, &op, &set)?;
        let verdict = establish(&mut lineage, &envelope);
        assert_eq!(verdict, "accepted", "generation {g}");
        let row = format!("g{g}");
        put(&mut out, &format!("{row}_release"), &envelope)?;
        put(&mut out, &format!("{row}_x"), &lineage.head().state().root())?;
        put(&mut out, &format!("{row}_d"), lineage.head().head().generation_digest())?;
    }
    std::fs::write(&out_path, &out).map_err(|e| format!("{out_path}: {e}"))
}
