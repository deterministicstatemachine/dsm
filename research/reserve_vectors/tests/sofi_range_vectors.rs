// SPDX-License-Identifier: Apache-2.0

//! SoFi's single-root register steps (a trader's setup, a market vault's creation, an escrow vault's creation),
//! built with DSM Core's public API and given Core's verdict from a receiver's kept state.
//!
//! Core validates each of the three in a payer's lineage as it validates any single-root step: the successor
//! evidence's operation decides the write set (`write_set.rs` `semantic_write_set`, the `SofiSetup`,
//! `SofiVaultCreate` and `EscrowVaultCreate` arms, and `escrow_creation_write_set`), the witness's mutations are held
//! to it (`check_write_set`), and a setup's body is held to the predecessor position and to the root its insertion
//! yields (`lineage.rs` `advance_validated`). None of the three names a credit source (`CreditSourceFacts::None`), so
//! no object beyond the step's own is read.
//!
//! Each row is checked as a receiver checks a payer, from the state it kept (`KeptPeerState`, the owner's lock of
//! 2026-11-15: "A receiver keeps each payer's last proven state and checks the payer's steps from that state
//! forward"), with `token_range_vectors.rs`'s harness (an in-memory store Core's check of a peer reads, a receiver's
//! kept-state store, signed operations, Core's producer of the write set).
//!
//! ## The vector (`vectors/sofi_range.bin`)
//!
//! Each field is its name's length (one byte), its name, its length (four bytes, big-endian), its bytes. `network`,
//! `storage_set_id` and `rows` (the row names, comma separated) once, then for each row, every field prefixed
//! `{row}_`: `kind` (`faucet`, `create`, `vault`, `escrow` or `setup`), `verdict` (`accepted`, or `refused: ` and
//! Core's words: Core's check of a peer, `validate_peer_step`, on the step from the receiver's kept state at
//! `position_prev`), and the step's fields as the shape vectors write them (`genesis`, `device`, `position_prev`,
//! `root_prev`, `authority`, `authority_position`, `ak`, `claim`, `manifest`, `witness`, `successor`, `root`, and
//! `release` for a faucet claim). An accepted token creation also has `policy` and `policy_commit`; an accepted
//! vault or escrow creation `vault_id` and `genesis_root` (Core's derivations from the preimage); an accepted setup
//! `vault_id`.
//!
//! A refused row is a well-formed step in which only the named check fails: its witness is the write set the
//! operation would have, signed and published like any other. Where Core's producer refuses to build that write set,
//! it is built here by the producer's rule (key order, progressive siblings).
//!
//! ### Accepted rows
//!
//! - `a1`: register A (seed 0xA1) claims the faucet at 1. `a2`: A creates token T (burn | transferable, supply
//!   1,000,000).
//! - `a3`: A creates a market vault of ERA and T (the beta constant-product policy, a 30 bps fee policy, the beta
//!   release policy), funded 2,000 ERA and 50,000 T, T's policy carried.
//! - `a4`: A creates an escrow vault holding 1,000 ERA, its signed terms one outcome `yes` signed by B and paid to B.
//! - `a5`: A creates an escrow vault holding 5,000 T, T's policy carried.
//! - `a6`: A's setup of its relationship with its own market vault.
//! - `a7`: A creates token NT (burn only, not transferable), for a refused creation.
//! - `b1`: register B (seed 0xB2) claims the faucet. `b2`, `b3`: B's setups with A's market vault and with A's ERA
//!   escrow vault.
//!
//! ### Refused rows (each from A's state kept at 7)
//!
//! - `r_setup_twice`: a second setup of the market vault, its new `h⁰` written over the leaf `a6` inserted.
//! - `r_setup_foreign`: a body naming B's genesis and device in A's register.
//! - `r_setup_position`: a body naming the position before the predecessor.
//! - `r_setup_root`: a body naming the root before as `R_T^setup`.
//! - `r_vault_root`: a creation record stating a genesis root the state does not derive.
//! - `r_vault_amounts`: a record funding one more ERA than the genesis reserve (and debiting it).
//! - `r_vault_position`: a preimage naming A's current position, not the one the step lands at.
//! - `r_vault_policy`: carried market policy bytes of another pair than the one the state commits.
//! - `r_vault_pair`: funding commits that are not the pair the market policy authorizes.
//! - `r_vault_owner`: a preimage naming B as owner.
//! - `r_vault_funding`: T's policy not carried.
//! - `r_vault_unordered`: the market policy's pair in the wrong order (its bytes laid out by hand: Core's encoder
//!   refuses it), the state naming their address.
//! - `r_vault_nontransferable`: a market of ERA and NT.
//! - `r_escrow_reserve_b`: an escrow genesis holding one unit in `reserve_b`.
//! - `r_escrow_terms`: an escrow genesis whose fee slot names a fee policy, not the terms.
//! - `r_escrow_token`: the stake debited in T where the terms hold ERA.
//!
//! ### Rows whose verdict is recorded whatever it is
//!
//! - `x_setup_sig`: a setup whose signature is over another body's `m_setup`.
//! - `x_vault_sig`: a market creation whose signature is over other operation bytes.
//!
//! Core verifies these signatures when a device advances its own chain (`device_state.rs`,
//! `sofi::signature::verify_operation`); these rows record what Core's check of a peer gives.
//!
//! ### One owner's two tokens in one vault (`vectors/sofi_shared_signer.bin`, the same layout)
//!
//! - `s1`: register S (seed 0xA4) claims the faucet. `s2`, `s3`: S creates two tokens whose policies name S's own key
//!   as their one signer. `s4`: a market vault of the two, both policies carried (Core parses each on its own).
//! - `r_shared_dup`: the same creation with a third token, whose policy names S's key twice, in the second's place.
//!
//! With `DSM_WRITE_RESERVE_VECTORS` set a run writes the vector; without it a run compares with the kept file.

use std::cell::RefCell;
use std::collections::{BTreeMap, HashMap};

use prost::Message;

use dsm::ccb::decode::policy_object_address;
use dsm::ccb::{
    class, delegation_genesis_sentinel, role, sigalg, transition_genesis_sentinel, DeviceTreeRootTransition, FeePolicy,
    GenesisParamsV3, MarketPolicy, ReleasePolicy, RootProgressionDelegation, StorageSetMembers,
};
use dsm::common::device_tree::DeviceTree;
use dsm::common::domain_tags::{TAG_DSM_ECONOMIC_TRANSITION_WITNESS_OBJ, TAG_DSM_POLICY};
use dsm::core::identity::directory::{DirectoryEntry, DirectoryEntryBody, FIRST_INBOX_LOCK_LEN, KYBER_PUBLIC_KEY_LEN};
use dsm::core::identity::genesis_v2::{derive_atta, genesis_authority_policy_hash};
use dsm::core::identity::genesis_v3::derive_genesis_v3_self_attested;
use dsm::crypto::blake3::domain_hash_bytes;
use dsm::crypto::domain::TaggedHashDomain;
use dsm::crypto::sphincs::sphincs_sign;
use dsm::economic::admission::{dsm_economic_operation_id, dsm_operation_digest};
use dsm::economic::authority_evidence::authority_evidence_addr;
use dsm::economic::claim::{AdmissionSubstrate, EconomicAdmissionManifest, EconomicRootClaimBody};
use dsm::economic::claim_envelope::sign_economic_root_claim;
use dsm::economic::credit::CreditSource;
use dsm::economic::lineage::{AcceptedClaim, ValidatedEconomicRoot};
use dsm::economic::mutation::EconomicLeafMutation;
use dsm::economic::native_reserve::{
    release_evidence_addr, sign_release, NativeReserveReleaseBody, NativeReserveState, ReleaseSource, ReserveLineage,
    ERA_FAUCET_PAYOUT,
};
use dsm::economic::peer_lineage::{
    validate_peer_step, ConditionalPositionResolver, KeptPeerState, KeptPeerStates, OfflineRecords,
    PeerEvidenceFetcher, PeerOfflineAccount,
};
use dsm::economic::provenance::{PeerLineageFailure, ReserveReleaseWin};
use dsm::economic::register::{pinned_root_register_members, resolve_root_register_profile, RootCell};
use dsm::economic::state::{EconomicBalanceState, EconomicLeafState};
use dsm::economic::successor_evidence::{sign_dsm_successor_evidence, successor_evidence_addr};
use dsm::economic::token_policy::{
    ALLOWLIST_KIND_INLINE, ALLOWLIST_KIND_NONE, POLICY_FLAG_BURN, POLICY_FLAG_TRANSFERABLE,
};
use dsm::economic::tree::{empty_economic_root, EconomicSmt};
use dsm::economic::witness::EconomicTransitionWitness;
use dsm::economic::write_set::{build_write_set, CreditSourceFacts, EconomicPreState};
use dsm::route_chain::{
    leader_copy, leader_copy_record, CellEvidence, ChainSlot, CommittedAt, HeldLog, SeatEvidence, ROUTE_LEN,
};
use dsm::sofi::derive;
use dsm::sofi::escrow::terms_address_of;
use dsm::sofi::wire::{
    EscrowBranch, EscrowOutcome, EscrowSigner, EscrowTerms, ParentClaimRef, SofiResolutionClaim, SofiSetupBody,
    TraderRelationshipLeaf, VaultCreation, VaultGenesisPreimage, VaultStateLeaf, VAULT_STATUS_ACTIVE,
};
use dsm::storage_cell::{cell_tree, replay, ByteCommit, CellCommitProof};
use dsm::storage_object::immutable_inner;
use dsm::types::device_state::relationship_chain_tip_v2;
use dsm::types::operations::Operation;
use dsm::types::proto;
use dsm::types::token_types::Balance;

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
    StorageSetMembers::new(pinned_root_register_members(NETWORK).map_err(why("the beta network's register"))?)
        .map_err(why("the pinned beta set"))
}

fn reserve_genesis() -> Result<NativeReserveState, String> {
    NativeReserveState::genesis(NETWORK, canonical_set_id()?).map_err(why("R_0"))
}

fn era() -> [u8; 32] {
    dsm::core::token::token_state_manager::era_policy_commit()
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

impl Ident {
    /// `unsigned` signed by this identity's AK, as a sender's software signs it.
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

/// The identity of the wallet seed `[seed; 64]`: one delegation, one transition, the device alone in its tree; its
/// directory entry carries that evidence at counter 1.
fn ident(seed: u8) -> Result<Ident, String> {
    let wallet_seed = [seed; 64];
    let genesis = derive_genesis_v3_self_attested(&wallet_seed, NETWORK, 0, 0, 3, &genesis_authority_policy_hash())
        .map_err(why("genesis"))?;
    let params = GenesisParamsV3::new(
        genesis.genesis_nonce,
        NETWORK,
        3,
        sigalg::SPHINCS_PLUS_SPX256F,
        &genesis.grk_public,
    )
    .map_err(why("genesis params"))?;
    let grk_signs = |digest: &[u8]| sphincs_sign(&genesis.grk_secret, digest).map_err(why("the GRK signs"));
    let ak_signs = |digest: &[u8]| sphincs_sign(&genesis.ak_secret, digest).map_err(why("the AK signs"));
    let object = |ccb: Vec<u8>, signature: Vec<u8>| proto::SignedAuthorityObjectV1 { ccb, signature };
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
    let entry = DirectoryEntry::sign(body, &genesis.ak_secret).map_err(why("the AK signs its entry"))?;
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

fn closed(seat: &[u8], namespace: &[u8], key: &[u8; 32], log: &[Vec<u8>]) -> Result<CommittedAt, String> {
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

/// An immutable object a check read: its namespace, the address asked for, its bytes.
type Served = (Vec<u8>, [u8; 32], Vec<u8>);

/// Everything published: immutable objects by address, the claims written to root cells, the reserve's releases in
/// generation order, and anchored token policies. It answers with bytes; Core decides.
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

    fn origin_cell(&self, _cell: &dsm::offline_origin::OriginCell) -> Result<CellEvidence, PeerLineageFailure> {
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
        let mut lineage = ReserveLineage::from_genesis(&genesis).map_err(|e| incomplete(e.to_string()))?;
        for (at, envelope) in (1u64..).zip(&self.releases) {
            let before = lineage.chain().head();
            let parent_step = *lineage.head().state().predecessor();
            lineage.establish(envelope).map_err(|e| incomplete(e.to_string()))?;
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

    fn root_register_candidate_set(&self, network_id: &[u8]) -> Result<StorageSetMembers, PeerLineageFailure> {
        if network_id != NETWORK {
            return Err(incomplete("no register set for that network"));
        }
        register_members().map_err(incomplete)
    }

    fn immutable(&self, namespace: TaggedHashDomain<'static>, addr: &[u8; 32]) -> Result<Vec<u8>, PeerLineageFailure> {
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

    fn held_ek_step(&self, _signer: &[u8; 32], _addr: &[u8; 32]) -> Result<Option<Vec<u8>>, PeerLineageFailure> {
        Ok(None)
    }

    fn anchored_policy_bytes(&self, policy_commit: &[u8; 32]) -> Result<Vec<u8>, PeerLineageFailure> {
        self.policies
            .get(policy_commit)
            .cloned()
            .ok_or_else(|| incomplete("no policy anchored under that commit"))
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
fn core_verdict(
    world: &World,
    id: &Ident,
    position: u64,
    root: &[u8; 32],
    kept: &Kept,
) -> (String, Option<KeptPeerState>) {
    world.served.borrow_mut().clear();
    match validate_peer_step(world, NETWORK, &id.genesis, &id.devid, position, kept, &NoConditional) {
        Ok(checked) => {
            let validated = checked.answer().validated_root();
            assert_eq!(validated.economic_position(), position);
            assert_eq!(&validated.economic_root(), root);
            let state = checked
                .kept_states()
                .iter()
                .find(|k| k.economic_position() == position)
                .copied();
            ("accepted".to_string(), state)
        }
        Err(failure) => (format!("refused: {failure}"), None),
    }
}

// ── Token policies ──────────────────────────────────────────────────────────

/// A token policy blob, field by field as `token_policy.rs` lays it out, every text field as raw bytes so a row can
/// carry bytes that are not UTF-8.
#[derive(Clone)]
struct Spec {
    flags: u8,
    creator: ([u8; 32], [u8; 32]),
    threshold: u8,
    signers: Vec<Vec<u8>>,
    ticker: Vec<u8>,
    alias: Vec<u8>,
    decimals: u8,
    supply: u128,
    description: Vec<u8>,
    icon: Vec<u8>,
    /// `None`: kind NONE, count 0. `Some(ids)`: kind INLINE with those ids.
    allowlist: Option<Vec<[u8; 32]>>,
    trailing: Vec<u8>,
}

impl Spec {
    /// A device-created policy releasing `supply` to `creator` at creation, with `flags`, one signer, ticker
    /// `ticker`, alias "Token", no description, icon or allowlist.
    fn plain(creator: &Ident, flags: u8, ticker: &str, supply: u128) -> Self {
        Self {
            flags,
            creator: (creator.genesis, creator.devid),
            threshold: 1,
            signers: vec![b"key".to_vec()],
            ticker: ticker.as_bytes().to_vec(),
            alias: b"Token".to_vec(),
            decimals: 0,
            supply,
            description: Vec::new(),
            icon: Vec::new(),
            allowlist: None,
            trailing: Vec::new(),
        }
    }

    fn blob(&self) -> Result<Vec<u8>, String> {
        let u16_of = |n: usize, what: &str| {
            u16::try_from(n)
                .map(u16::to_be_bytes)
                .map_err(|e| format!("{what}: {e}"))
        };
        let mut b = vec![3, 0, 0, self.flags, 0];
        b.extend_from_slice(&self.creator.0);
        b.extend_from_slice(&self.creator.1);
        b.push(self.threshold);
        b.push(u8::try_from(self.signers.len()).map_err(why("the signer count"))?);
        for key in &self.signers {
            b.extend_from_slice(&u16_of(key.len(), "a signer key's length")?);
            b.extend_from_slice(key);
        }
        b.push(u8::try_from(self.ticker.len()).map_err(why("the ticker's length"))?);
        b.extend_from_slice(&self.ticker);
        b.extend_from_slice(&u16_of(self.alias.len(), "the alias's length")?);
        b.extend_from_slice(&self.alias);
        b.push(self.decimals);
        b.extend_from_slice(&self.supply.to_be_bytes());
        b.extend_from_slice(&u16_of(self.description.len(), "the description's length")?);
        b.extend_from_slice(&self.description);
        b.extend_from_slice(&u16_of(self.icon.len(), "the icon's length")?);
        b.extend_from_slice(&self.icon);
        match &self.allowlist {
            None => {
                b.push(ALLOWLIST_KIND_NONE);
                b.extend_from_slice(&0u16.to_be_bytes());
            }
            Some(ids) => {
                b.push(ALLOWLIST_KIND_INLINE);
                b.extend_from_slice(&u16_of(ids.len(), "the allowlist's count")?);
                for id in ids {
                    b.extend_from_slice(id);
                }
            }
        }
        b.extend_from_slice(&self.trailing);
        Ok(b)
    }

    /// The `TokenPolicyV3` bytes: the canonical wrapper of the blob.
    fn policy(&self) -> Result<Vec<u8>, String> {
        Ok(proto::TokenPolicyV3 {
            policy_bytes: self.blob()?,
        }
        .encode_to_vec())
    }
}

/// A token as an operation names it: its policy commit and the policy bytes it carries.
#[derive(Clone)]
struct Token {
    commit: [u8; 32],
    policy: Vec<u8>,
}

impl Token {
    /// The token whose policy is `policy`, its commit the policy's hash.
    fn of(policy: Vec<u8>) -> Self {
        Self {
            commit: domain_hash_bytes(TAG_DSM_POLICY, &policy),
            policy,
        }
    }
}

/// An unsigned creation of `supply` of the token under `commit`, paying `fee`.
fn create(token_id: &str, supply: u64, commit: [u8; 32], fee: u64) -> Operation {
    Operation::CreateToken {
        token_id: token_id.as_bytes().to_vec(),
        initial_supply: Balance::amount(supply),
        policy_commit: commit,
        fee_amount: fee,
        name: "Token".into(),
        symbol: token_id.into(),
        decimals: 0,
        metadata_uri: None,
        signature: Vec::new(),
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
    /// The shape harness's plain step.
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

/// One leaf a write set moves: its key and its states before and after. No SoFi step names a credit source.
struct Leaf {
    key: [u8; 32],
    pre: Option<EconomicLeafState>,
    post: Option<EconomicLeafState>,
}

fn balance(policy_commit: [u8; 32], amount: u64) -> Result<Option<EconomicLeafState>, String> {
    if amount == 0 {
        return Ok(None);
    }
    Ok(Some(EconomicLeafState::Balance(
        EconomicBalanceState::new(policy_commit, amount).map_err(why("a balance leaf"))?,
    )))
}

/// The write set of `leaves` by the producer's rule (`write_set.rs` `build_write_set`): key order, each mutation's
/// siblings from the tree with the ones before it applied, no credit source.
fn by_the_producers_rule(
    tree: &mut EconomicSmt,
    mut leaves: Vec<Leaf>,
) -> Result<(Vec<EconomicLeafMutation>, Vec<CreditSource>, [u8; 32], [u8; 32]), String> {
    let pre_root = tree.root();
    leaves.sort_by_key(|l| l.key);
    let mut mutations = Vec::new();
    for leaf in leaves {
        let siblings = tree.siblings(&leaf.key).to_vec();
        let mutation = EconomicLeafMutation::new(leaf.pre, leaf.post.clone(), siblings).map_err(why("a mutation"))?;
        match &leaf.post {
            Some(state) => tree.insert(leaf.key, state.leaf_value().map_err(why("a leaf value"))?),
            None => tree.remove(&leaf.key),
        }
        mutations.push(mutation);
    }
    Ok((mutations, Vec::new(), pre_root, tree.root()))
}

/// How a step's write set is made: by Core's producer for an operation (which may differ from the bytes the step
/// carries only where those bytes cannot be an `Operation`), or by the producer's rule from given leaves.
enum Plan<'a> {
    Producer(&'a Operation, CreditSourceFacts),
    Hand(Vec<Leaf>),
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

/// A trader's economic state, kept aside while a refused step is tried on it.
struct Saved {
    tree: EconomicSmt,
    balances: BTreeMap<[u8; 32], u64>,
    position: u64,
    root: [u8; 32],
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

    fn save(&self) -> Saved {
        Saved {
            tree: self.tree.clone(),
            balances: self.balances.clone(),
            position: self.position,
            root: self.root,
        }
    }

    fn restore(&mut self, saved: Saved) {
        self.tree = saved.tree;
        self.balances = saved.balances;
        self.position = saved.position;
        self.root = saved.root;
    }

    /// The leaf of a debit of `amount` under `policy_commit` from this trader's balance.
    fn debit_leaf(&self, policy_commit: [u8; 32], amount: u64) -> Result<Leaf, String> {
        let have = self.balances.get(&policy_commit).copied().unwrap_or(0);
        let after = have.checked_sub(amount).ok_or("a debit past the balance")?;
        let pre = balance(policy_commit, have)?;
        let key = pre
            .as_ref()
            .ok_or("a debit from an absent balance")?
            .leaf_key(&self.id.genesis, &self.id.devid);
        Ok(Leaf {
            key,
            pre,
            post: balance(policy_commit, after)?,
        })
    }

    /// The step at the next position carrying `operation_bytes` on `substrate`: the evidence Core's producer signs,
    /// the write set `plan` makes, the witness, the manifest and the claim, all published.
    fn admit(
        &mut self,
        world: &mut World,
        operation_bytes: &[u8],
        plan: Plan<'_>,
        substrate: &Substrate,
    ) -> Result<Admitted, String> {
        let (g, dev) = (self.id.genesis, self.id.devid);
        let successor = sign_dsm_successor_evidence(
            &substrate.rel_key,
            &substrate.embedded_parent,
            &substrate.counterparty,
            operation_bytes,
            &substrate.entropy,
            substrate.encapsulated.as_deref(),
            &g,
            &dev,
            &self.id.sk,
        )
        .map_err(|e| format!("Core signs no successor evidence: {e}"))?;
        let c_plus = substrate.tip(operation_bytes);
        let position = self.position + 1;
        let operation_id = dsm_economic_operation_id(&g, &dev, &c_plus);
        let (mutations, credit_sources, pre_root, post_root) = match plan {
            Plan::Producer(operation, facts) => {
                let built = build_write_set(
                    operation,
                    &g,
                    &dev,
                    &operation_id,
                    &EconomicPreState::new(&self.balances, position),
                    &mut self.tree,
                    &facts,
                )
                .map_err(|e| format!("Core's producer builds no write set: {e:?}"))?;
                (built.mutations, built.credit_sources, built.pre_root, built.post_root)
            }
            Plan::Hand(leaves) => by_the_producers_rule(&mut self.tree, leaves)?,
        };
        for mutation in &mutations {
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
        if pre_root != self.root {
            return Err("the write set does not start at the trader's root".into());
        }
        let witness = EconomicTransitionWitness::new(
            pre_root,
            post_root,
            operation_id,
            dsm_operation_digest(operation_bytes),
            mutations,
            credit_sources,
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
            post_root,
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
            root: post_root,
            claim,
            manifest: manifest_bytes,
            witness: witness_bytes,
            successor,
            release: None,
        };
        self.position = position;
        self.root = post_root;
        Ok(admitted)
    }

    /// `operation` admitted with Core's producer.
    fn admit_op(
        &mut self,
        world: &mut World,
        operation: &Operation,
        facts: CreditSourceFacts,
        substrate: &Substrate,
    ) -> Result<Admitted, String> {
        self.admit(
            world,
            &operation.to_bytes(),
            Plan::Producer(operation, facts),
            substrate,
        )
    }

    /// `operation` claimed at the reserve's next generation over `world`'s releases, at this trader's next position,
    /// on `substrate`: the release signed once, the step admitted, both published.
    fn claims_the_faucet(
        &mut self,
        world: &mut World,
        operation: &Operation,
        substrate: &Substrate,
    ) -> Result<Admitted, String> {
        let mut lineage = ReserveLineage::from_genesis(&reserve_genesis()?).map_err(|e| e.to_string())?;
        for envelope in &world.releases {
            lineage.establish(envelope).map_err(|e| e.to_string())?;
        }
        let parent = *lineage.head().state();
        let envelope = sign_release(
            &NativeReserveReleaseBody {
                reserve_id: *parent.reserve_id(),
                parent_root: parent.root(),
                generation: parent.generation() + 1,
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
        let facts = CreditSourceFacts::NativeReserveRelease {
            release_evidence_addr: release_evidence_addr(&envelope),
        };
        let mut admitted = self.admit_op(world, operation, facts, substrate)?;
        admitted.release = Some(envelope);
        Ok(admitted)
    }
}

/// The faucet claim of the reserve's next generation over `world`'s releases.
fn next_faucet_claim(world: &World) -> Result<Operation, String> {
    let mut lineage = ReserveLineage::from_genesis(&reserve_genesis()?).map_err(|e| e.to_string())?;
    for envelope in &world.releases {
        lineage.establish(envelope).map_err(|e| e.to_string())?;
    }
    let parent = *lineage.head().state();
    Ok(Operation::FaucetClaim {
        reserve_id: *parent.reserve_id(),
        generation: parent.generation() + 1,
    })
}

/// The acceptance bundle of `a`'s transfer `signed` (its cleared bytes `unsigned`) to `b`, as `outcome` advanced
/// `a`'s device: the receipt of A's step as the one producer builds it, signed by A's per-step EK, and B's
// ── The vector ──────────────────────────────────────────────────────────────

fn put(out: &mut Vec<u8>, name: &str, bytes: &[u8]) -> Result<(), String> {
    out.push(u8::try_from(name.len()).map_err(|e| format!("the name {name}: {e}"))?);
    out.extend_from_slice(name.as_bytes());
    let len = u32::try_from(bytes.len()).map_err(|e| format!("the field {name}: {e}"))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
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

/// The rows written so far, the receiver's store, and the published world.
#[derive(Default)]
struct Book {
    world: World,
    kept: Kept,
    out: Vec<u8>,
    names: Vec<String>,
    /// One line per row: its name, kind, verdict and sizes, for the run's output (no key material).
    summary: Vec<String>,
    /// Refused rows whose words are not the refusal the row names.
    mismatches: Vec<String>,
}

// ── SoFi objects ────────────────────────────────────────────────────────────

/// The address of a fee policy of `bps` basis points, as a vault state names it.
fn fee_policy_addr(bps: u32) -> Result<[u8; 32], String> {
    let bytes = FeePolicy::new(bps).map_err(why("the fee policy"))?.encode();
    policy_object_address(class::FEE_POLICY, &bytes).ok_or_else(|| "no address for a fee policy".to_string())
}

/// The address of the beta release policy, as a vault state names it.
fn release_policy_addr() -> Result<[u8; 32], String> {
    let bytes = ReleasePolicy::beta_owner_local_full_close().encode();
    policy_object_address(class::RELEASE_POLICY, &bytes).ok_or_else(|| "no address for a release policy".to_string())
}

/// The market policy of the ordered pair `(a, b)`, its canonical bytes.
fn market_policy(a: [u8; 32], b: [u8; 32]) -> Result<Vec<u8>, String> {
    Ok(MarketPolicy::beta_constant_product(a, b)
        .map_err(why("the market policy"))?
        .encode())
}

/// A vault's genesis as its owner `owner` writes it at `p_create`: the state, its preimage, the derived id and root.
struct Genesis {
    preimage: VaultGenesisPreimage,
    vault_id: [u8; 32],
    root: [u8; 32],
}

impl Genesis {
    fn of(owner: &Ident, p_create: u64, slots: [[u8; 32]; 3], reserves: (u64, u64)) -> Result<Self, String> {
        let state = VaultStateLeaf {
            owner_genesis: owner.genesis,
            owner_device_id: owner.devid,
            create_position: p_create,
            market_policy: slots[0],
            fee_policy: slots[1],
            release_policy: slots[2],
            storage_set_id: canonical_set_id()?,
            generation: 0,
            reserve_a: reserves.0,
            reserve_b: reserves.1,
            status: VAULT_STATUS_ACTIVE,
        };
        let preimage = VaultGenesisPreimage {
            owner_genesis: owner.genesis,
            owner_device_id: owner.devid,
            create_position: p_create,
            state,
        };
        let vault_id = preimage.vault_id();
        let root = dsm::sofi::lineage::genesis_root(&vault_id, &preimage.state).map_err(why("R_0"))?;
        Ok(Self {
            preimage,
            vault_id,
            root,
        })
    }

    /// The creation record funding exactly the genesis reserves.
    fn creation(&self) -> VaultCreation {
        VaultCreation {
            vault_id: self.vault_id,
            genesis_root: self.root,
            amount_a: self.preimage.state.reserve_a,
            amount_b: self.preimage.state.reserve_b,
        }
    }
}

/// An unsigned market vault creation.
fn vault_create(
    genesis: &VaultGenesisPreimage,
    creation: &VaultCreation,
    market: &[u8],
    funding: ([u8; 32], [u8; 32]),
    funding_policies: Vec<Vec<u8>>,
) -> Result<Operation, String> {
    Ok(Operation::SofiVaultCreate {
        genesis_preimage: genesis.encode().map_err(why("the genesis preimage"))?,
        creation: creation.encode(),
        market_policy_preimage: market.to_vec(),
        funding_a_policy_commit: funding.0,
        funding_b_policy_commit: funding.1,
        funding_policies,
        signature: Vec::new(),
    })
}

/// An unsigned escrow vault creation.
fn escrow_create(
    genesis: &VaultGenesisPreimage,
    creation: &VaultCreation,
    terms: &[u8],
    funding_policies: Vec<Vec<u8>>,
) -> Result<Operation, String> {
    Ok(Operation::EscrowVaultCreate {
        genesis_preimage: genesis.encode().map_err(why("the genesis preimage"))?,
        creation: creation.encode(),
        terms: terms.to_vec(),
        funding_policies,
        signature: Vec::new(),
    })
}

/// Signed escrow terms holding `token`, one outcome `yes` signed by `signer`, paid to `recipient`.
fn escrow_terms(token: [u8; 32], signer: &Ident, recipient: &Ident) -> Result<Vec<u8>, String> {
    let outcome = EscrowOutcome::new(
        b"yes",
        vec![EscrowSigner::new(sigalg::SPHINCS_PLUS_SPX256F, &signer.pk).map_err(why("the outcome's signer"))?],
    )
    .map_err(why("the outcome"))?;
    let branch = EscrowBranch::new(outcome, recipient.genesis, recipient.devid);
    Ok(EscrowTerms::new(token, ESCROW_EXTERNAL_COMMITMENT, vec![branch])
        .map_err(why("the terms"))?
        .encode())
}

/// The external commitment the escrow rows' terms name: the event they settle on.
const ESCROW_EXTERNAL_COMMITMENT: [u8; 32] = [0xEC; 32];

/// A setup of `trader`'s relationship with `vault_id` at the trader's next position, its body as Core lays it out:
/// `p` the position before, `ClaimRef_p` the claim the trader's register holds there, `R_T^setup` the root the
/// insertion of `h⁰` yields; `leaf` that insertion.
struct Setup {
    body: SofiSetupBody,
    leaf: Leaf,
}

impl Trader {
    /// The relationship leaf a setup of `vault_id` at position `p` inserts into this trader's tree.
    fn setup_leaf(&self, coordinates: (&[u8; 32], &[u8; 32]), p: u64, vault_id: &[u8; 32]) -> Leaf {
        let setup_id = derive::setup_id(coordinates.0, coordinates.1, p, vault_id);
        let state = EconomicLeafState::Relationship(TraderRelationshipLeaf {
            vault_id: *vault_id,
            leaf: derive::relationship_leaf_genesis(&setup_id),
        });
        let key = state.leaf_key(&self.id.genesis, &self.id.devid);
        Leaf {
            key,
            pre: None,
            post: Some(state),
        }
    }

    /// The root the insertion of `leaf` yields from this trader's tree.
    fn root_with(&self, leaf: &Leaf) -> Result<[u8; 32], String> {
        let mut tree = self.tree.clone();
        match &leaf.post {
            Some(state) => tree.insert(leaf.key, state.leaf_value().map_err(why("a leaf value"))?),
            None => tree.remove(&leaf.key),
        }
        Ok(tree.root())
    }

    /// The setup of `vault_id` this trader's next step carries, with `claim` the claim its register holds at its
    /// current position.
    fn setup(&self, vault_id: &[u8; 32], claim: &[u8]) -> Result<Setup, String> {
        let p = self.position;
        let leaf = self.setup_leaf((&self.id.genesis, &self.id.devid), p, vault_id);
        let root = self.root_with(&leaf)?;
        let body = SofiSetupBody::new(
            self.id.genesis,
            self.id.devid,
            p,
            *vault_id,
            derive::claim_ref(claim),
            root,
            sigalg::SPHINCS_PLUS_SPX256F,
            &self.id.pk,
        )
        .map_err(why("the setup body"))?;
        Ok(Setup { body, leaf })
    }

    /// `body` as a setup operation, its signature over `m_setup` of `signed` (the body itself, or another one for a
    /// row whose signature is not the body's).
    fn setup_op(&self, body: &SofiSetupBody, signed: &SofiSetupBody) -> Result<Operation, String> {
        Ok(Operation::SofiSetup {
            setup_body: body.encode(),
            signature: sphincs_sign(&self.id.sk, &derive::setup_signing_digest(signed))
                .map_err(why("the AK signs m_setup"))?,
        })
    }
}

impl Book {
    /// Core's verdict on `step` of `id` from the kept state below it; an accepted step's state kept.
    fn check(&mut self, id: &Ident, step: &Admitted) -> String {
        let (verdict, state) = core_verdict(&self.world, id, step.position, &step.root, &self.kept);
        if let Some(state) = state {
            self.kept.0.push(state);
        }
        verdict
    }

    /// Row `row` of `kind`: the step's fields, Core's verdict, and `extra` fields.
    fn row(
        &mut self,
        row: &str,
        kind: &str,
        id: &Ident,
        step: &Admitted,
        verdict: &str,
        extra: &[(&str, &[u8])],
    ) -> Result<(), String> {
        let out = &mut self.out;
        let mut put = |name: &str, bytes: &[u8]| put(out, &format!("{row}_{name}"), bytes);
        put("kind", kind.as_bytes())?;
        put("verdict", verdict.as_bytes())?;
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
        for (name, bytes) in extra {
            put(name, bytes)?;
        }
        self.names.push(row.to_string());
        self.summary.push(format!(
            "{row:<22} {kind:<7} at {:>2}  successor {:>7}  witness {:>6}  {verdict}",
            step.position,
            step.successor.len(),
            step.witness.len(),
        ));
        Ok(())
    }

    /// An accepted step: checked, asserted accepted, written.
    fn accepted(
        &mut self,
        row: &str,
        kind: &str,
        id: &Ident,
        step: &Admitted,
        extra: &[(&str, &[u8])],
    ) -> Result<(), String> {
        let verdict = self.check(id, step);
        if verdict != "accepted" {
            return Err(format!("{row}: Core gives {verdict}"));
        }
        self.row(row, kind, id, step, &verdict, extra)
    }

    /// A refused step: checked from the state kept before it, which stays the trader's, its claim taken off the
    /// root cell so the next refused step at that position is the one the cell holds; refused with words holding
    /// `expect`.
    fn refused(
        &mut self,
        row: &str,
        kind: &str,
        trader: &mut Trader,
        saved: Saved,
        step: &Admitted,
        expect: &str,
    ) -> Result<(), String> {
        let verdict = self.check(&trader.id, step);
        self.world.cells.pop();
        trader.restore(saved);
        if !verdict.starts_with("refused: ") || !verdict.contains(expect) {
            self.mismatches
                .push(format!("{row}: Core gives {verdict}, not a refusal for {expect:?}"));
        }
        self.row(row, kind, &trader.id, step, &verdict, &[])
    }

    /// A step whose verdict is recorded whatever it is: checked from the state kept before it, which stays the
    /// trader's whatever the verdict, its claim taken off the root cell and any state Core kept for it dropped.
    fn recorded(
        &mut self,
        row: &str,
        kind: &str,
        trader: &mut Trader,
        saved: Saved,
        step: &Admitted,
    ) -> Result<(), String> {
        let (verdict, _) = core_verdict(&self.world, &trader.id, step.position, &step.root, &self.kept);
        self.world.cells.pop();
        trader.restore(saved);
        self.row(row, kind, &trader.id, step, &verdict, &[])
    }

    /// A register's faucet claim on a plain substrate, accepted and written as `row`.
    fn faucet(&mut self, row: &str, trader: &mut Trader) -> Result<Admitted, String> {
        let claim = next_faucet_claim(&self.world)?;
        let step = trader.claims_the_faucet(&mut self.world, &claim, &Substrate::plain())?;
        self.accepted(row, "faucet", &trader.id, &step, &[])?;
        Ok(step)
    }

    /// `trader` creates the token of `policy`, anchored, with Core's producer: accepted and written as `row`.
    fn creates(
        &mut self,
        row: &str,
        trader: &mut Trader,
        policy: &[u8],
        ticker: &str,
        supply: u64,
    ) -> Result<(Token, Admitted), String> {
        let token = Token::of(policy.to_vec());
        self.world.policies.insert(token.commit, token.policy.clone());
        let op = trader.id.signs(&create(
            ticker,
            supply,
            token.commit,
            dsm::core::token::TOKEN_CREATION_FEE_ERA,
        ))?;
        let step = trader.admit_op(
            &mut self.world,
            &op,
            CreditSourceFacts::GenesisRelease,
            &Substrate::plain(),
        )?;
        self.accepted(
            row,
            "create",
            &trader.id,
            &step,
            &[("policy", policy), ("policy_commit", &token.commit)],
        )?;
        Ok((token, step))
    }
}

/// The two funded tokens of a market in Core's order (`a < b`), with the amounts that go with each.
fn ordered(x: ([u8; 32], u64), y: ([u8; 32], u64)) -> (([u8; 32], u64), ([u8; 32], u64)) {
    if x.0 < y.0 {
        (x, y)
    } else {
        (y, x)
    }
}

/// Every SoFi step and refusal named in the module doc, each with Core's verdict from the receiver's kept state.
#[test]
fn core_gives_its_verdicts_on_sofi_steps() -> Result<(), String> {
    const T_SUPPLY: u64 = 1_000_000;
    let mut book = Book::default();
    let mut a = Trader::new(ident(0xA1)?);
    let mut b = Trader::new(ident(0xB2)?);
    let fee = fee_policy_addr(30)?;
    let release = release_policy_addr()?;

    // a1, a2: ERA from the faucet, and token T.
    book.faucet("a1", &mut a)?;
    let t_policy = Spec::plain(
        &a.id,
        POLICY_FLAG_BURN | POLICY_FLAG_TRANSFERABLE,
        "TKN",
        u128::from(T_SUPPLY),
    )
    .policy()?;
    let (t, _) = book.creates("a2", &mut a, &t_policy, "TKN", T_SUPPLY)?;

    // a3: a market vault of ERA and T, funded 2,000 and 50,000.
    let ((ta, amount_a), (tb, amount_b)) = ordered((era(), 2_000), (t.commit, 50_000));
    let market = market_policy(ta, tb)?;
    let market_addr = policy_object_address(class::MARKET_POLICY, &market).ok_or("no market address")?;
    let mv = Genesis::of(&a.id, a.position + 1, [market_addr, fee, release], (amount_a, amount_b))?;
    let op = a.id.signs(&vault_create(
        &mv.preimage,
        &mv.creation(),
        &market,
        (ta, tb),
        vec![t.policy.clone()],
    )?)?;
    let a3 = a.admit_op(&mut book.world, &op, CreditSourceFacts::None, &Substrate::plain())?;
    book.accepted(
        "a3",
        "vault",
        &a.id,
        &a3,
        &[("vault_id", &mv.vault_id), ("genesis_root", &mv.root)],
    )?;

    // a4: an escrow vault holding 1,000 ERA, its outcome signed by B and paid to B.
    let terms = escrow_terms(era(), &b.id, &b.id)?;
    let terms_addr = terms_address_of(&terms);
    let ev = Genesis::of(&a.id, a.position + 1, [terms_addr; 3], (1_000, 0))?;
    let op =
        a.id.signs(&escrow_create(&ev.preimage, &ev.creation(), &terms, Vec::new())?)?;
    let a4 = a.admit_op(&mut book.world, &op, CreditSourceFacts::None, &Substrate::plain())?;
    book.accepted(
        "a4",
        "escrow",
        &a.id,
        &a4,
        &[("vault_id", &ev.vault_id), ("genesis_root", &ev.root)],
    )?;

    // a5: an escrow vault holding 5,000 T, T's policy carried.
    let t_terms = escrow_terms(t.commit, &b.id, &b.id)?;
    let tv = Genesis::of(&a.id, a.position + 1, [terms_address_of(&t_terms); 3], (5_000, 0))?;
    let op = a.id.signs(&escrow_create(
        &tv.preimage,
        &tv.creation(),
        &t_terms,
        vec![t.policy.clone()],
    )?)?;
    let a5 = a.admit_op(&mut book.world, &op, CreditSourceFacts::None, &Substrate::plain())?;
    book.accepted(
        "a5",
        "escrow",
        &a.id,
        &a5,
        &[("vault_id", &tv.vault_id), ("genesis_root", &tv.root)],
    )?;

    // a6: A's own relationship with its market vault.
    let setup = a.setup(&mv.vault_id, &a5.claim)?;
    let op = a.setup_op(&setup.body, &setup.body)?;
    let a6 = a.admit_op(&mut book.world, &op, CreditSourceFacts::None, &Substrate::plain())?;
    book.accepted("a6", "setup", &a.id, &a6, &[("vault_id", &mv.vault_id)])?;

    // a7: token NT, burnable and not transferable, for the refused creation below.
    let nt_policy = Spec::plain(&a.id, POLICY_FLAG_BURN, "NTR", 1_000).policy()?;
    let (nt, a7) = book.creates("a7", &mut a, &nt_policy, "NTR", 1_000)?;

    // b1, b2, b3: B's ERA, and B's relationships with A's market vault and A's ERA escrow vault.
    let b1 = book.faucet("b1", &mut b)?;
    let setup = b.setup(&mv.vault_id, &b1.claim)?;
    let op = b.setup_op(&setup.body, &setup.body)?;
    let b2 = b.admit_op(&mut book.world, &op, CreditSourceFacts::None, &Substrate::plain())?;
    book.accepted("b2", "setup", &b.id, &b2, &[("vault_id", &mv.vault_id)])?;
    let setup = b.setup(&ev.vault_id, &b2.claim)?;
    let op = b.setup_op(&setup.body, &setup.body)?;
    let b3 = b.admit_op(&mut book.world, &op, CreditSourceFacts::None, &Substrate::plain())?;
    book.accepted("b3", "setup", &b.id, &b3, &[("vault_id", &ev.vault_id)])?;

    // ── Refused setups, each from A's state kept at 7 ──
    let substrate = Substrate::plain();

    // r_setup_twice: a second setup of the market vault, its h⁰ written over the leaf a6 inserted.
    let saved = a.save();
    let again = a.setup(&mv.vault_id, &a7.claim)?;
    let pre = *a
        .tree
        .get(&again.leaf.key)
        .ok_or("A holds no leaf for its market vault")?;
    let held = EconomicLeafState::Relationship(TraderRelationshipLeaf {
        vault_id: mv.vault_id,
        leaf: derive::relationship_leaf_genesis(&derive::setup_id(
            &a.id.genesis,
            &a.id.devid,
            a6.position - 1,
            &mv.vault_id,
        )),
    });
    if held.leaf_value().map_err(why("a leaf value"))? != pre {
        return Err("the leaf A holds is not a6's".into());
    }
    let leaf = Leaf {
        pre: Some(held),
        ..again.leaf
    };
    let root = a.root_with(&leaf)?;
    let body = SofiSetupBody::new(
        a.id.genesis,
        a.id.devid,
        a.position,
        mv.vault_id,
        derive::claim_ref(&a7.claim),
        root,
        sigalg::SPHINCS_PLUS_SPX256F,
        &a.id.pk,
    )
    .map_err(why("the setup body"))?;
    let op = a.setup_op(&body, &body)?;
    let step = a.admit(&mut book.world, &op.to_bytes(), Plan::Hand(vec![leaf]), &substrate)?;
    book.refused(
        "r_setup_twice",
        "setup",
        &mut a,
        saved,
        &step,
        "a setup inserts a relationship leaf from zero",
    )?;

    // r_setup_foreign: a body naming B's coordinates, its h⁰ (B's setup id) written at A's key.
    let saved = a.save();
    let leaf = a.setup_leaf((&b.id.genesis, &b.id.devid), a.position, &tv.vault_id);
    let root = a.root_with(&leaf)?;
    let body = SofiSetupBody::new(
        b.id.genesis,
        b.id.devid,
        a.position,
        tv.vault_id,
        derive::claim_ref(&a7.claim),
        root,
        sigalg::SPHINCS_PLUS_SPX256F,
        &a.id.pk,
    )
    .map_err(why("the setup body"))?;
    let op = a.setup_op(&body, &body)?;
    let step = a.admit(&mut book.world, &op.to_bytes(), Plan::Hand(vec![leaf]), &substrate)?;
    book.refused(
        "r_setup_foreign",
        "setup",
        &mut a,
        saved,
        &step,
        "its own identity's tree",
    )?;

    // r_setup_position: a body naming the position before the predecessor.
    let saved = a.save();
    let leaf = a.setup_leaf((&a.id.genesis, &a.id.devid), a.position - 1, &tv.vault_id);
    let root = a.root_with(&leaf)?;
    let body = SofiSetupBody::new(
        a.id.genesis,
        a.id.devid,
        a.position - 1,
        tv.vault_id,
        derive::claim_ref(&a7.claim),
        root,
        sigalg::SPHINCS_PLUS_SPX256F,
        &a.id.pk,
    )
    .map_err(why("the setup body"))?;
    let op = a.setup_op(&body, &body)?;
    let step = a.admit_op(&mut book.world, &op, CreditSourceFacts::None, &substrate)?;
    book.refused(
        "r_setup_position",
        "setup",
        &mut a,
        saved,
        &step,
        "setup names predecessor position",
    )?;

    // r_setup_root: a body naming the root before as R_T^setup.
    let saved = a.save();
    let body = SofiSetupBody::new(
        a.id.genesis,
        a.id.devid,
        a.position,
        tv.vault_id,
        derive::claim_ref(&a7.claim),
        a.root,
        sigalg::SPHINCS_PLUS_SPX256F,
        &a.id.pk,
    )
    .map_err(why("the setup body"))?;
    let op = a.setup_op(&body, &body)?;
    let step = a.admit_op(&mut book.world, &op, CreditSourceFacts::None, &substrate)?;
    book.refused(
        "r_setup_root",
        "setup",
        &mut a,
        saved,
        &step,
        "the setup's R_T^setup is not the root its own transition produces",
    )?;

    // x_setup_sig: a setup whose signature is over another body's m_setup; its verdict is recorded whatever it is.
    let saved = a.save();
    let setup = a.setup(&tv.vault_id, &a7.claim)?;
    let other = a.setup(&ev.vault_id, &a7.claim)?;
    let op = a.setup_op(&setup.body, &other.body)?;
    let step = a.admit_op(&mut book.world, &op, CreditSourceFacts::None, &substrate)?;
    book.recorded("x_setup_sig", "setup", &mut a, saved, &step)?;

    // ── Refused market vault creations, each from A's state kept at 7 ──
    let p = a.position + 1;
    let ((ta, amount_a), (tb, amount_b)) = ordered((era(), 1_000), (t.commit, 10_000));
    let debits = |a: &Trader, x: ([u8; 32], u64), y: ([u8; 32], u64)| -> Result<Vec<Leaf>, String> {
        Ok(vec![a.debit_leaf(x.0, x.1)?, a.debit_leaf(y.0, y.1)?])
    };
    let record_leaf = |a: &Trader, creation: &VaultCreation| {
        let state = EconomicLeafState::VaultCreation(creation.clone());
        Leaf {
            key: state.leaf_key(&a.id.genesis, &a.id.devid),
            pre: None,
            post: Some(state),
        }
    };
    let vault_rows: Vec<(&str, &str)> = vec![
        ("r_vault_root", "states a genesis root the state does not derive"),
        ("r_vault_amounts", "the funded amounts are not the genesis reserves"),
        ("r_vault_position", "a position other than the one it lands at"),
        (
            "r_vault_policy",
            "the carried market policy is not the one the genesis state commits",
        ),
        (
            "r_vault_pair",
            "the funded assets are not the pair the market policy authorizes",
        ),
        ("r_vault_owner", "a creation debits its own owner's balances"),
        (
            "r_vault_funding",
            "carries exactly the committed policy of each funded token that is not pre-rooted",
        ),
        ("r_vault_unordered", "a market policy that is not canonical"),
    ];
    for (row, expect) in vault_rows {
        let saved = a.save();
        let mut g = Genesis::of(&a.id, p, [market_addr, fee, release], (amount_a, amount_b))?;
        let mut creation = g.creation();
        let mut market_bytes = market_policy(ta, tb)?;
        let mut funding = (ta, tb);
        let mut policies = vec![t.policy.clone()];
        let mut debited = (amount_a, amount_b);
        match row {
            "r_vault_root" => creation.genesis_root = a.root,
            "r_vault_amounts" => {
                creation.amount_a = amount_a + 1;
                debited.0 = amount_a + 1;
            }
            "r_vault_position" => {
                g = Genesis::of(&a.id, a.position, [market_addr, fee, release], (amount_a, amount_b))?;
                creation = g.creation();
            }
            "r_vault_policy" => {
                let ((x, _), (y, _)) = ordered((era(), 0), (nt.commit, 0));
                market_bytes = market_policy(x, y)?;
            }
            "r_vault_pair" => funding = (ta, nt.commit),
            "r_vault_owner" => {
                g = Genesis::of(&b.id, p, [market_addr, fee, release], (amount_a, amount_b))?;
                creation = g.creation();
            }
            "r_vault_funding" => policies = Vec::new(),
            "r_vault_unordered" => {
                // The pair's bytes in the wrong order: Core's encoder refuses it, so the bytes are its layout with
                // the two commits exchanged, and the state names their address.
                let ordered = market_policy(ta, tb)?;
                let tail = ordered
                    .len()
                    .checked_sub(64)
                    .ok_or("a market policy shorter than its pair")?;
                market_bytes = [&ordered[..tail], &tb[..], &ta[..]].concat();
                let ga = policy_object_address(class::MARKET_POLICY, &market_bytes).ok_or("no market address")?;
                g = Genesis::of(&a.id, p, [ga, fee, release], (amount_a, amount_b))?;
                creation = g.creation();
            }
            other => return Err(format!("no rule for {other}")),
        }
        let op =
            a.id.signs(&vault_create(&g.preimage, &creation, &market_bytes, funding, policies)?)?;
        let mut leaves = debits(&a, (ta, debited.0), (tb, debited.1))?;
        leaves.push(record_leaf(&a, &creation));
        let step = a.admit(&mut book.world, &op.to_bytes(), Plan::Hand(leaves), &substrate)?;
        book.refused(row, "vault", &mut a, saved, &step, expect)?;
    }

    // r_vault_nontransferable: a market of ERA and NT, whose policy lacks transferable.
    let saved = a.save();
    let ((na, n_a), (nb, n_b)) = ordered((era(), 1_000), (nt.commit, 100));
    let nm = market_policy(na, nb)?;
    let nm_addr = policy_object_address(class::MARKET_POLICY, &nm).ok_or("no market address")?;
    let g = Genesis::of(&a.id, p, [nm_addr, fee, release], (n_a, n_b))?;
    let op = a.id.signs(&vault_create(
        &g.preimage,
        &g.creation(),
        &nm,
        (na, nb),
        vec![nt.policy.clone()],
    )?)?;
    let mut leaves = debits(&a, (na, n_a), (nb, n_b))?;
    leaves.push(record_leaf(&a, &g.creation()));
    let step = a.admit(&mut book.world, &op.to_bytes(), Plan::Hand(leaves), &substrate)?;
    book.refused(
        "r_vault_nontransferable",
        "vault",
        &mut a,
        saved,
        &step,
        "the committed policy marks the asset non-transferable",
    )?;

    // x_vault_sig: a creation signed over other bytes; its verdict is recorded whatever it is.
    let saved = a.save();
    let g = Genesis::of(&a.id, p, [market_addr, fee, release], (amount_a, amount_b))?;
    let unsigned = vault_create(&g.preimage, &g.creation(), &market, (ta, tb), vec![t.policy.clone()])?;
    let other = vault_create(
        &g.preimage,
        &g.creation(),
        &market,
        (ta, tb),
        vec![t.policy.clone(), Vec::new()],
    )?;
    let op = unsigned.with_signature(sphincs_sign(&a.id.sk, &other.signing_bytes()).map_err(why("the AK signs"))?);
    let step = a.admit_op(&mut book.world, &op, CreditSourceFacts::None, &substrate)?;
    book.recorded("x_vault_sig", "vault", &mut a, saved, &step)?;

    // ── Refused escrow vault creations, each from A's state kept at 7 ──
    let escrow_rows: Vec<(&str, &str)> = vec![
        (
            "r_escrow_reserve_b",
            "funds a non-zero stake in reserve_a and nothing else",
        ),
        (
            "r_escrow_terms",
            "the carried terms are not the object all three of the genesis state's slots name",
        ),
        ("r_escrow_token", "missing the balance mutation for a signed leg"),
    ];
    for (row, expect) in escrow_rows {
        let saved = a.save();
        let (g, debit) = match row {
            "r_escrow_reserve_b" => {
                let g = Genesis::of(&a.id, p, [terms_addr; 3], (500, 1))?;
                (g, vec![a.debit_leaf(era(), 500)?, a.debit_leaf(t.commit, 1)?])
            }
            "r_escrow_terms" => (
                Genesis::of(&a.id, p, [terms_addr, fee, terms_addr], (500, 0))?,
                vec![a.debit_leaf(era(), 500)?],
            ),
            "r_escrow_token" => (
                Genesis::of(&a.id, p, [terms_addr; 3], (500, 0))?,
                vec![a.debit_leaf(t.commit, 500)?],
            ),
            other => return Err(format!("no rule for {other}")),
        };
        let op =
            a.id.signs(&escrow_create(&g.preimage, &g.creation(), &terms, Vec::new())?)?;
        let mut leaves = debit;
        leaves.push(record_leaf(&a, &g.creation()));
        let step = a.admit(&mut book.world, &op.to_bytes(), Plan::Hand(leaves), &substrate)?;
        book.refused(row, "escrow", &mut a, saved, &step, expect)?;
    }

    for line in &book.summary {
        println!("{line}");
    }
    if !book.mismatches.is_empty() {
        return Err(book.mismatches.join("\n"));
    }
    let mut out = Vec::new();
    put(&mut out, "network", NETWORK)?;
    put(&mut out, "storage_set_id", &canonical_set_id()?)?;
    put(&mut out, "rows", book.names.join(",").as_bytes())?;
    out.extend(book.out);
    println!("sofi_range.bin: {} bytes, {} rows", out.len(), book.names.len());
    kept_vector("sofi_range.bin", &out)
}

/// A keyed owner's register for the conditional carry's routes (`vectors/sofi_route_owner.bin`, the same layout as
/// `sofi_range.bin`): register O (seed 0xA3) claims the faucet (`o1`), creates two tokens, burn | transferable, supply
/// 1,000,000 each, their tickers the first whose commits fall either side of ERA's (`o2`, `o3`), and two market vaults
/// of the pairs (token, ERA) and (ERA, token) in Core's order, each funded 2,000 and 3,000 with its one token's policy
/// carried (`o4`, `o5`): the vaults the routes producer (`sofi_resolution_vectors.rs`,
/// `sofi_routes_keyed_owner_with_cores_verdicts`) trades through. Each vault row also has `head` (the unsigned
/// operation's bytes, `Operation::to_bytes`) and `genesis_preimage`; the vector names the tokens' policies
/// (`token_policy{k}`, Core's order) once.
///
/// ERA sits between the two tokens so each vault carries one funding policy (when this vector was made, the successor
/// read kept the signer keys' fingerprints across both policies and refused a second policy naming the same key; it
/// now begins each policy's parse afresh, and `sofi_shared_signer.bin` has a creation carrying both).
#[test]
fn sofi_route_owner_with_cores_verdicts() -> Result<(), String> {
    let (book, _o, tokens) = route_owner_book()?;
    for line in &book.summary {
        println!("{line}");
    }
    let mut out = Vec::new();
    put(&mut out, "network", NETWORK)?;
    put(&mut out, "storage_set_id", &canonical_set_id()?)?;
    put(&mut out, "rows", book.names.join(",").as_bytes())?;
    for (k, t) in tokens.iter().enumerate() {
        put(&mut out, &format!("token_policy{k}"), &t.policy)?;
    }
    out.extend(book.out);
    println!("sofi_route_owner.bin: {} bytes, {} rows", out.len(), book.names.len());
    kept_vector("sofi_route_owner.bin", &out)
}

/// Register O's rows `o1`..`o5` of `sofi_route_owner.bin`, built with Core's producer: the book, O after `o5`, and its
/// two tokens in creation order.
fn route_owner_book() -> Result<(Book, Trader, Vec<Token>), String> {
    const SUPPLY: u64 = 1_000_000;
    let mut book = Book::default();
    let mut o = Trader::new(ident(0xA3)?);
    let fee = fee_policy_addr(30)?;
    let release = release_policy_addr()?;
    book.faucet("o1", &mut o)?;
    let flags = POLICY_FLAG_BURN | POLICY_FLAG_TRANSFERABLE;
    let policy_of = |id: &Ident, ticker: &str| Spec::plain(id, flags, ticker, u128::from(SUPPLY)).policy();
    let (mut below, mut above) = (None, None);
    for i in 0..64u32 {
        let ticker = format!("R{i:02}");
        let commit = Token::of(policy_of(&o.id, &ticker)?).commit;
        if commit < era() && below.is_none() {
            below = Some(ticker);
        } else if commit > era() && above.is_none() {
            above = Some(ticker);
        }
    }
    let tickers = [below.ok_or("no ticker below ERA")?, above.ok_or("no ticker above ERA")?];
    let mut tokens = Vec::new();
    for (i, ticker) in tickers.iter().enumerate() {
        let policy = policy_of(&o.id, ticker)?;
        let (token, _) = book.creates(&format!("o{}", i + 2), &mut o, &policy, ticker, SUPPLY)?;
        tokens.push(token);
    }
    let pairs = [((tokens[0].commit, Some(&tokens[0])), (era(), None)), ((era(), None), (tokens[1].commit, Some(&tokens[1])))];
    for (j, ((ta, pa), (tb, pb))) in pairs.into_iter().enumerate() {
        let market = market_policy(ta, tb)?;
        let market_addr = policy_object_address(class::MARKET_POLICY, &market).ok_or("no market address")?;
        let g = Genesis::of(&o.id, o.position + 1, [market_addr, fee, release], (2_000, 3_000))?;
        let carried: Vec<Vec<u8>> = [pa, pb].into_iter().flatten().map(|t: &Token| t.policy.clone()).collect();
        let unsigned = vault_create(&g.preimage, &g.creation(), &market, (ta, tb), carried)?;
        let op = o.id.signs(&unsigned)?;
        let step = o.admit_op(&mut book.world, &op, CreditSourceFacts::None, &Substrate::plain())?;
        let preimage = g.preimage.encode().map_err(why("the genesis preimage"))?;
        book.accepted(
            &format!("o{}", j + 4),
            "vault",
            &o.id,
            &step,
            &[("vault_id", &g.vault_id), ("genesis_root", &g.root), ("head", &unsigned.to_bytes()), ("genesis_preimage", &preimage)],
        )?;
    }
    Ok((book, o, tokens))
}

/// The release recipient of the computed escrow vault `o6`: the routes producer's trader (`sofi_resolution_vectors.rs`
/// `trader(0xA1)` at its fixed genesis `[0x11; 32]`), its DevID derived as that producer derives it.
fn release_recipient() -> Result<([u8; 32], [u8; 32]), String> {
    use dsm::core::identity::genesis_v2::derive_devid;
    use dsm::crypto::sphincs::{generate_keypair_from_seed, SphincsVariant};
    let kp = generate_keypair_from_seed(SphincsVariant::SPX256f, &[0xA1; 32]).map_err(why("a key pair"))?;
    Ok(([0x11; 32], derive_devid(&kp.public_key, &[0xA1 ^ 0x5a; 32])))
}

/// Register O's computed escrow vault (`vectors/sofi_route_owner_computed.bin`, `sofi_range.bin`'s layout): O's rows
/// `o1`..`o5` exactly as `sofi_route_owner.bin` holds them (checked byte for byte), then `o6`, O's computed escrow vault
/// (`EscrowVaultCreate`, terms class 00 67 00 02) holding 1,000 ERA, at O's position 6: Y and the table the base game's Start carries
/// (`sofi_duel_start.bin` `s_base`), so its start and match cells are the duel vectors' (K_match depends on Y and the
/// table alone); wildstate-duel's three labels, each branch paying the routes producer's trader
/// ([`release_recipient`]). Then `o7`, the same at the Y whose match cell `sofi_duel.bin`'s `x_cell` row names
/// (d(0x59, 999), `sofi_duel_route.bin`'s vault `x`): no duel occupant holds its cells. Core accepts both. Each row
/// also has `head`, `genesis_preimage` and `terms` (the terms' bytes); the release routes producer
/// (`sofi_resolution_vectors.rs`, `sofi_release_routes_with_cores_verdicts`) releases them.
#[test]
fn sofi_route_owner_computed_with_cores_verdicts() -> Result<(), String> {
    use dsm::sofi::wire::{ComputedBranch, ComputedEscrowTerms, ComputedTable};
    let (mut book, mut o, tokens) = route_owner_book()?;
    let kept = std::fs::read(format!("{}/vectors/sofi_route_owner.bin", env!("CARGO_MANIFEST_DIR"))).map_err(why("sofi_route_owner.bin"))?;
    if !kept.ends_with(&book.out) {
        return Err("o1..o5 are not sofi_route_owner.bin's rows".into());
    }
    let start = fields_of(include_bytes!("../vectors/sofi_duel_start.bin"))?;
    let s_base = start.get("s_base_bytes").ok_or("sofi_duel_start.bin has no s_base")?;
    // The base game's Start: class 00 6B 00 02, Y, the 268-byte table, the kind.
    let d32 = |b: &[u8]| -> Result<[u8; 32], String> { b.try_into().map_err(why("32 bytes")) };
    let y = d32(&s_base[4..36])?;
    let table = &s_base[36..304];
    let table = ComputedTable::new(
        d32(&table[0..32])?,
        d32(&table[32..64])?,
        EscrowSigner::new(u16::from_be_bytes([table[64], table[65]]), &table[70..134]).map_err(why("signer a"))?,
        EscrowSigner::new(u16::from_be_bytes([table[134], table[135]]), &table[140..204]).map_err(why("signer b"))?,
        d32(&table[204..236])?,
        d32(&table[236..268])?,
    )
    .map_err(why("the base game's table"))?;
    let (rg, rd) = release_recipient()?;
    // o6 at the base game's Y; o7 at the Y whose match cell `sofi_duel.bin`'s x_cell names (d(0x59, 999)).
    let mut y_x = [0x59u8; 32];
    y_x[28..].copy_from_slice(&999u32.to_be_bytes());
    for (row, y) in [("o6", y), ("o7", y_x)] {
        let branches = [&b"a-wins"[..], b"b-wins", b"void"].into_iter().map(|l| ComputedBranch::new(l, rg, rd)).collect();
        let terms = ComputedEscrowTerms::new(era(), y, table.clone(), branches).map_err(why("computed terms"))?.encode();
        let addr = terms_address_of(&terms);
        let g = Genesis::of(&o.id, o.position + 1, [addr; 3], (1_000, 0))?;
        let unsigned = escrow_create(&g.preimage, &g.creation(), &terms, Vec::new())?;
        let op = o.id.signs(&unsigned)?;
        let step = o.admit_op(&mut book.world, &op, CreditSourceFacts::None, &Substrate::plain())?;
        let preimage = g.preimage.encode().map_err(why("the genesis preimage"))?;
        book.accepted(
            row,
            "escrow",
            &o.id,
            &step,
            &[
                ("vault_id", &g.vault_id),
                ("genesis_root", &g.root),
                ("head", &unsigned.to_bytes()),
                ("genesis_preimage", &preimage),
                ("terms", &terms),
            ],
        )?;
    }
    for line in &book.summary {
        println!("{line}");
    }
    let mut out = Vec::new();
    put(&mut out, "network", NETWORK)?;
    put(&mut out, "storage_set_id", &canonical_set_id()?)?;
    put(&mut out, "rows", book.names.join(",").as_bytes())?;
    for (k, t) in tokens.iter().enumerate() {
        put(&mut out, &format!("token_policy{k}"), &t.policy)?;
    }
    out.extend(book.out);
    println!("sofi_route_owner_computed.bin: {} bytes, {} rows", out.len(), book.names.len());
    kept_vector("sofi_route_owner_computed.bin", &out)
}

/// A signer of the signed escrow vaults `o6`, `o7` of `sofi_route_owner_signed.bin`: an SPX256f key pair from a fixed
/// seed (the signed release producer derives the same pair to sign the verdict).
fn verdict_signer(seed: u8) -> Result<EscrowSigner, String> {
    use dsm::crypto::sphincs::{generate_keypair_from_seed, SphincsVariant};
    let kp = generate_keypair_from_seed(SphincsVariant::SPX256f, &[seed; 32]).map_err(why("a key pair"))?;
    EscrowSigner::new(sigalg::SPHINCS_PLUS_SPX256F, &kp.public_key).map_err(why("a signer"))
}

/// Register O's signed escrow vaults (`vectors/sofi_route_owner_signed.bin`, `sofi_range.bin`'s layout): O's rows
/// `o1`..`o5` exactly as `sofi_route_owner.bin` holds them (checked byte for byte), then `o6`, O's signed escrow vault
/// (`EscrowVaultCreate`, terms class 00 63 00 01) holding 1,000 ERA, at O's position 6: Y = [0x5B; 32], two outcomes,
/// `a-win` decided by signer 0xE1 and `b-win` by signer 0xE2 (SPX256f keys from those seeds, [`verdict_signer`]), each
/// branch paying the routes producer's trader ([`release_recipient`]). Then `o7`, the same but `a-win` decided by
/// signer 0xE3: another vault's terms, another table, so another address and K_verdict. Core accepts both. Each row
/// also has `head`, `genesis_preimage` and `terms` (the terms' bytes); the signed release producer
/// (`sofi_resolution_vectors.rs`, `sofi_signed_release_routes_with_cores_verdicts`) releases o6.
#[test]
fn sofi_route_owner_signed_with_cores_verdicts() -> Result<(), String> {
    use dsm::sofi::wire::{EscrowBranch, EscrowOutcome, EscrowTerms};
    let (mut book, mut o, tokens) = route_owner_book()?;
    let kept = std::fs::read(format!("{}/vectors/sofi_route_owner.bin", env!("CARGO_MANIFEST_DIR"))).map_err(why("sofi_route_owner.bin"))?;
    if !kept.ends_with(&book.out) {
        return Err("o1..o5 are not sofi_route_owner.bin's rows".into());
    }
    let (rg, rd) = release_recipient()?;
    for (row, a_signer) in [("o6", 0xE1u8), ("o7", 0xE3)] {
        let mut branches = Vec::new();
        for (label, seed) in [(&b"a-win"[..], a_signer), (b"b-win", 0xE2)] {
            let outcome = EscrowOutcome::new(label, vec![verdict_signer(seed)?]).map_err(why("an outcome"))?;
            branches.push(EscrowBranch::new(outcome, rg, rd));
        }
        let terms = EscrowTerms::new(era(), [0x5B; 32], branches).map_err(why("signed terms"))?.encode();
        let addr = terms_address_of(&terms);
        let g = Genesis::of(&o.id, o.position + 1, [addr; 3], (1_000, 0))?;
        let unsigned = escrow_create(&g.preimage, &g.creation(), &terms, Vec::new())?;
        let op = o.id.signs(&unsigned)?;
        let step = o.admit_op(&mut book.world, &op, CreditSourceFacts::None, &Substrate::plain())?;
        let preimage = g.preimage.encode().map_err(why("the genesis preimage"))?;
        book.accepted(
            row,
            "escrow",
            &o.id,
            &step,
            &[
                ("vault_id", &g.vault_id),
                ("genesis_root", &g.root),
                ("head", &unsigned.to_bytes()),
                ("genesis_preimage", &preimage),
                ("terms", &terms),
            ],
        )?;
    }
    for line in &book.summary {
        println!("{line}");
    }
    if !book.mismatches.is_empty() {
        return Err(book.mismatches.join("\n"));
    }
    let mut out = Vec::new();
    put(&mut out, "network", NETWORK)?;
    put(&mut out, "storage_set_id", &canonical_set_id()?)?;
    put(&mut out, "rows", book.names.join(",").as_bytes())?;
    for (k, t) in tokens.iter().enumerate() {
        put(&mut out, &format!("token_policy{k}"), &t.policy)?;
    }
    out.extend(book.out);
    println!("sofi_route_owner_signed.bin: {} bytes, {} rows", out.len(), book.names.len());
    kept_vector("sofi_route_owner_signed.bin", &out)
}

/// One owner's two tokens funding one market vault (`vectors/sofi_shared_signer.bin`, `sofi_range.bin`'s layout):
/// register S (seed 0xA4) claims the faucet (`s1`), creates two tokens whose policies name the same signer key, S's own
/// (burn | transferable, supply 1,000,000 each, tickers `SHA` and `SHB`: `s2`, `s3`), and a market vault of the pair in
/// Core's order, funded 2,000 and 3,000 with both policies carried (`s4`, with `head` and `genesis_preimage`). Core
/// accepts each step: it parses each carried policy on its own (`write_set.rs` `funded_tokens_permitted`,
/// `parse_token_policy` per policy), so a signer key is distinct within its own policy's signer set
/// (`token_policy.rs` `creator_and_signers`) and two policies may name one key.
///
/// Refused, from S's state kept at 3: `r_shared_dup`, a market vault of `SHA` and a third token whose policy names S's
/// key twice, both policies carried (S holds a balance of it by hand: no creation of it can be accepted). Core
/// refuses the second policy ("names a signer twice"). The vector names the tokens' policies (`token_policy{k}`, in
/// creation order) once.
#[test]
fn sofi_shared_signer_with_cores_verdicts() -> Result<(), String> {
    const SUPPLY: u64 = 1_000_000;
    let mut book = Book::default();
    let mut s = Trader::new(ident(0xA4)?);
    let fee = fee_policy_addr(30)?;
    let release = release_policy_addr()?;
    book.faucet("s1", &mut s)?;
    let flags = POLICY_FLAG_BURN | POLICY_FLAG_TRANSFERABLE;
    let key = s.id.pk.clone();
    let policy_of = |id: &Ident, ticker: &str, signers: Vec<Vec<u8>>| {
        Spec { signers, ..Spec::plain(id, flags, ticker, u128::from(SUPPLY)) }.policy()
    };
    let mut tokens = Vec::new();
    for (i, ticker) in ["SHA", "SHB"].iter().enumerate() {
        let policy = policy_of(&s.id, ticker, vec![key.clone()])?;
        let (token, _) = book.creates(&format!("s{}", i + 2), &mut s, &policy, ticker, SUPPLY)?;
        tokens.push(token);
    }
    let p = s.position + 1;
    let vault = |s: &Trader, x: &Token, y: &Token| -> Result<(Genesis, Operation, Vec<u8>), String> {
        let ((ta, amount_a), (tb, amount_b)) = ordered((x.commit, 2_000), (y.commit, 3_000));
        let carried = if ta == x.commit { vec![x.policy.clone(), y.policy.clone()] } else { vec![y.policy.clone(), x.policy.clone()] };
        let market = market_policy(ta, tb)?;
        let market_addr = policy_object_address(class::MARKET_POLICY, &market).ok_or("no market address")?;
        let g = Genesis::of(&s.id, p, [market_addr, fee, release], (amount_a, amount_b))?;
        let unsigned = vault_create(&g.preimage, &g.creation(), &market, (ta, tb), carried)?;
        Ok((g, unsigned, market))
    };

    // r_shared_dup first, from S's state kept at 3 (refused rows restore it).
    let saved = s.save();
    let dup = Token::of(policy_of(&s.id, "SHD", vec![key.clone(), key.clone()])?);
    s.balances.insert(dup.commit, 3_000);
    let (g, unsigned, _) = vault(&s, &tokens[0], &dup)?;
    let op = s.id.signs(&unsigned)?;
    let creation = g.creation();
    let state = EconomicLeafState::VaultCreation(creation.clone());
    let record = Leaf { key: state.leaf_key(&s.id.genesis, &s.id.devid), pre: None, post: Some(state) };
    let funded = ordered((tokens[0].commit, 2_000), (dup.commit, 3_000));
    let leaves = vec![s.debit_leaf(funded.0 .0, funded.0 .1)?, s.debit_leaf(funded.1 .0, funded.1 .1)?, record];
    let step = s.admit(&mut book.world, &op.to_bytes(), Plan::Hand(leaves), &Substrate::plain())?;
    book.refused("r_shared_dup", "vault", &mut s, saved, &step, "names a signer twice")?;

    let (g, unsigned, _) = vault(&s, &tokens[0], &tokens[1])?;
    let op = s.id.signs(&unsigned)?;
    let step = s.admit_op(&mut book.world, &op, CreditSourceFacts::None, &Substrate::plain())?;
    let preimage = g.preimage.encode().map_err(why("the genesis preimage"))?;
    book.accepted(
        "s4",
        "vault",
        &s.id,
        &step,
        &[("vault_id", &g.vault_id), ("genesis_root", &g.root), ("head", &unsigned.to_bytes()), ("genesis_preimage", &preimage)],
    )?;
    for line in &book.summary {
        println!("{line}");
    }
    if !book.mismatches.is_empty() {
        return Err(book.mismatches.join("\n"));
    }
    let mut out = Vec::new();
    put(&mut out, "network", NETWORK)?;
    put(&mut out, "storage_set_id", &canonical_set_id()?)?;
    put(&mut out, "rows", book.names.join(",").as_bytes())?;
    for (k, t) in tokens.iter().enumerate() {
        put(&mut out, &format!("token_policy{k}"), &t.policy)?;
    }
    out.extend(book.out);
    println!("sofi_shared_signer.bin: {} bytes, {} rows", out.len(), book.names.len());
    kept_vector("sofi_shared_signer.bin", &out)
}

// ── The routes' trader with a register Core admits (`vectors/sofi_route_trader.bin`) ──

/// The step a device's own advance produced.
fn substrate_of(state: &dsm::types::device_state::RelationshipChainState) -> Substrate {
    Substrate {
        rel_key: state.rel_key,
        embedded_parent: state.embedded_parent,
        counterparty: state.counterparty_devid,
        entropy: state.entropy.clone(),
        encapsulated: state.encapsulated_entropy.clone(),
    }
}

/// The acceptance bundle of `a`'s transfer `signed` (its cleared bytes `unsigned`) to `b`, as `outcome` advanced
/// `a`'s device: the receipt of A's step as the one producer builds it, signed by A's per-step EK, and B's
/// countersignature over the pair of B's own successor on `b_substrate`, which carries `signed`
/// (`token_range_vectors.rs` `acceptance_bundle`, the same construction).
fn acceptance_bundle(
    a: &Ident,
    b: &Ident,
    outcome: &dsm::types::device_state::AdvanceOutcome,
    signed: &Operation,
    unsigned: &Operation,
    b_substrate: &Substrate,
    ek_seeds: (u8, u8),
) -> Result<Vec<u8>, String> {
    use dsm::crypto::ephemeral_key::sign_ek_cert;
    use dsm::crypto::sphincs::{generate_keypair_from_seed, SphincsVariant};
    use dsm::types::receipt_types::{
        compute_receipt_b_canonical_target, compute_receipt_challenge_response_target,
        DeviceTreeAcceptanceCommitment, StitchedReceiptV2,
    };
    let mut receipt = StitchedReceiptV2::of_step(
        a.genesis,
        a.devid,
        b.devid,
        outcome,
        None,
        &DeviceTreeAcceptanceCommitment::from_root(DeviceTree::single(a.devid).root()),
    )
    .map_err(why("the receipt"))?;
    if receipt.child_tip != substrate_of(&outcome.new_chain_state).tip(&signed.to_bytes()) {
        return Err("the receipt is not of the step admitted".into());
    }
    let ek_a = generate_keypair_from_seed(SphincsVariant::SPX256f, &[ek_seeds.0; 32]).map_err(why("EK_A"))?;
    let ek_b = generate_keypair_from_seed(SphincsVariant::SPX256f, &[ek_seeds.1; 32]).map_err(why("EK_B"))?;
    let parent_tip = receipt.parent_tip;
    receipt.ek_pk_a = ek_a.public_key.clone();
    receipt.ek_cert_a = sign_ek_cert(&a.sk, &ek_a.public_key, &parent_tip).map_err(why("A certifies its EK"))?;
    let commitment = receipt.compute_commitment().map_err(why("the receipt's commitment"))?;
    receipt.sig_a = sphincs_sign(&ek_a.secret_key, &compute_receipt_challenge_response_target(&commitment, &commitment))
        .map_err(why("A signs the receipt"))?;
    let evidence_a = receipt.to_full_protobuf().map_err(why("the receipt's bytes"))?;
    let cleared = unsigned.to_bytes();
    let request = proto::OnlineTransferRequest {
        signature: sphincs_sign(&a.sk, &cleared).map_err(why("A signs the transfer"))?,
        canonical_operation_bytes: cleared,
        ..Default::default()
    };
    let b_pair = (b_substrate.embedded_parent, b_substrate.tip(&signed.to_bytes()));
    let countersign = proto::ReceiptCountersignB {
        commitment: commitment.to_vec(),
        receipt_evidence_digest_a: domain_hash_bytes(dsm::common::domain_tags::TAG_DSM_RECEIPT_EVIDENCE_A, &evidence_a)
            .to_vec(),
        sig_b: sphincs_sign(
            &ek_b.secret_key,
            &compute_receipt_b_canonical_target(&commitment, &commitment, &b_pair.0, &b_pair.1),
        )
        .map_err(why("B countersigns"))?,
        ek_cert_b: sign_ek_cert(&b.sk, &ek_b.public_key, &parent_tip).map_err(why("B certifies its EK"))?,
        ek_pk_b: ek_b.public_key.clone(),
        b_parent_tip: b_pair.0.to_vec(),
        b_child_tip: b_pair.1.to_vec(),
        recipient_economic_release_addr: Vec::new(),
    };
    Ok(proto::PeerTransferAcceptanceEvidenceV1 {
        transfer_request_bytes: request.encode_to_vec(),
        receipt_evidence_a_bytes: evidence_a,
        receipt_countersign_b_bytes: countersign.encode_to_vec(),
        a_prior_step_addr: None,
        b_prior_step_addr: None,
    }
    .encode_to_vec())
}

/// The seed of the routes' trader T, whose register Core admits.
const ROUTE_TRADER_SEED: u8 = 0xA6;
/// What O sends T of its token below ERA, the token the routes spend (`sofi_resolution_vectors.rs` `HELD`).
const ROUTE_TRADER_HELD: u64 = 50_000;

/// The routes' trader with a register Core admits (`vectors/sofi_route_trader.bin`, `sofi_route_owner.bin`'s layout):
/// O's rows `o1`..`o5` exactly as `sofi_route_owner.bin` holds them (checked byte for byte), then `o6`, O's online
/// transfer of 50,000 of its token below ERA (the token the routes spend) to T, on O's relationship with T (O's
/// device's own advance, `DeviceState::advance`). Register T (seed 0xA6) claims the faucet (`t1`, the reserve's
/// generation 2), credits `o6` (`t2`, its source O's debit at 6 and the acceptance bundle of it), and sets up its
/// relationship with O's vault `o4` (`t3`, naming `t2`'s claim) then with `o5` (`t4`, naming `t3`'s claim). Core accepts
/// every step from the receiver's kept state. `o6` and `t2` also have `policy` and `policy_commit` (the token's);
/// `t2` has `payer` (`o6`) and `acceptance` (the bundle); `t3` and `t4` have `vault_id`, `setup_body` and
/// `setup_signature` (the setup's envelope is Publication::Setup of these). The routes producer
/// (`sofi_resolution_vectors.rs`, `sofi_routes_keyed_trader_with_cores_verdicts`) trades T through `o4` and `o5`
/// from its state after `t4`.
#[test]
fn sofi_route_trader_with_cores_verdicts() -> Result<(), String> {
    let (book, _o, _t, tokens, _claim) = route_trader_book()?;
    for line in &book.summary {
        println!("{line}");
    }
    let mut out = Vec::new();
    put(&mut out, "network", NETWORK)?;
    put(&mut out, "storage_set_id", &canonical_set_id()?)?;
    put(&mut out, "rows", book.names.join(",").as_bytes())?;
    for (k, tk) in tokens.iter().enumerate() {
        put(&mut out, &format!("token_policy{k}"), &tk.policy)?;
    }
    out.extend(book.out);
    println!("sofi_route_trader.bin: {} bytes, {} rows", out.len(), book.names.len());
    kept_vector("sofi_route_trader.bin", &out)
}

/// The rows of `sofi_route_trader.bin` built with Core's producer: the book, O after `o6`, T after `t4`, O's two
/// tokens in creation order, and the claim T's register holds at `t4`.
fn route_trader_book() -> Result<(Book, Trader, Trader, Vec<Token>, Vec<u8>), String> {
    let (book, o, t, tokens, claim, _) = route_trader_book_with_device()?;
    Ok((book, o, t, tokens, claim))
}

/// [`route_trader_book`], and O's device after its transfer to T (`o6`): the state its next transfer advances.
fn route_trader_book_with_device() -> Result<(Book, Trader, Trader, Vec<Token>, Vec<u8>, dsm::types::device_state::RealizedHead), String> {
    use dsm::core::bilateral_transaction_manager::compute_smt_key;
    use dsm::economic::peer_acceptance::acceptance_evidence_addr;
    use dsm::types::device_state::{BalanceDelta, BalanceDirection, DeviceState};
    use dsm::types::operations::{TransactionMode, TransferTerms};
    let (mut book, mut o, tokens) = route_owner_book()?;
    let kept = std::fs::read(format!("{}/vectors/sofi_route_owner.bin", env!("CARGO_MANIFEST_DIR"))).map_err(why("sofi_route_owner.bin"))?;
    if !kept.ends_with(&book.out) {
        return Err("o1..o5 are not sofi_route_owner.bin's rows".into());
    }
    let mut t = Trader::new(ident(ROUTE_TRADER_SEED)?);
    let (o_dev, t_dev) = (o.id.devid, t.id.devid);
    // The ticker O's token below ERA was created under (`route_owner_book`'s rule).
    let below = tokens[0].clone();
    if below.commit >= era() {
        return Err("O's first token is not below ERA".into());
    }
    let ticker = (0..64u32)
        .map(|i| format!("R{i:02}"))
        .find(|tk| {
            Spec::plain(&o.id, POLICY_FLAG_BURN | POLICY_FLAG_TRANSFERABLE, tk, 1_000_000)
                .policy()
                .is_ok_and(|p| Token::of(p).commit == below.commit)
        })
        .ok_or("no ticker of O's first token")?;

    // o6: O sends T 50,000 of its token below ERA, on O's own relationship with T.
    let unsigned = Operation::Transfer {
        to_device_id: t_dev.to_vec(),
        to_genesis: t.id.genesis,
        amount: Balance::amount(ROUTE_TRADER_HELD),
        policy_commit: below.commit,
        token_policy: below.policy.clone(),
        terms_commitment: TransferTerms {
            token_id: ticker.as_bytes().to_vec(),
            nonce: vec![0x06; 32],
            mode: TransactionMode::Unilateral,
            memo: String::new(),
            salt: vec![0x5A; 32],
        }
        .commitment(),
        signature: Vec::new(),
        authority_policy: None,
    };
    let signed = o.id.signs(&unsigned)?;
    let o_to_t = compute_smt_key(&o_dev, &t_dev);
    // O's device holds the token by its own advances (the device checks a debit against its balance): its faucet
    // claim (the reserve's generation 1, o1's) and its creation of the token (o2's operation), on its own relationship.
    let delta = |policy_commit: [u8; 32], direction: BalanceDirection, amount: u64| BalanceDelta { policy_commit, direction, amount };
    let o_self = compute_smt_key(&o_dev, &o_dev);
    let claim1 = Operation::FaucetClaim { reserve_id: *reserve_genesis()?.reserve_id(), generation: 1 };
    let prepared = dsm::economic::admission::PendingEconomicAdmission::prepared(
        dsm::economic::admission::PendingAdmissionKind::DsmBacked,
        1,
        empty_economic_root(),
        dsm_operation_digest(&claim1.to_bytes()),
    );
    let fee = dsm::core::token::TOKEN_CREATION_FEE_ERA;
    let created = DeviceState::genesis_head(o.id.genesis, o_dev, o.id.pk.clone())
        .with_pending_economic_admission(Some(prepared))
        .advance(o_self, o_dev, claim1, &[delta(era(), BalanceDirection::Credit, ERA_FAUCET_PAYOUT)], None)
        .map_err(why("O's claim advances"))?
        .new_device_state
        .with_pending_economic_admission(None)
        .advance(
            o_self,
            o_dev,
            o.id.signs(&create(&ticker, 1_000_000, below.commit, fee))?,
            &[delta(era(), BalanceDirection::Debit, fee), delta(below.commit, BalanceDirection::Credit, 1_000_000)],
            None,
        )
        .map_err(why("O's creation advances"))?;
    let sent = created
        .new_device_state
        .relationship_established_by_fixture(t_dev)
        .map_err(why("O's relationship with T"))?
        .advance(
            o_to_t,
            t_dev,
            signed.clone(),
            &[delta(below.commit, BalanceDirection::Debit, ROUTE_TRADER_HELD)],
            None,
        )
        .map_err(why("O's transfer advances"))?;
    let o6 = o.admit_op(&mut book.world, &signed, CreditSourceFacts::None, &substrate_of(&sent.new_chain_state))?;
    book.accepted("o6", "debit", &o.id, &o6, &[("policy", &below.policy), ("policy_commit", &below.commit)])?;

    // t1, then T's credit of o6.
    let t1 = book.faucet("t1", &mut t)?;
    let t_side = Substrate {
        rel_key: compute_smt_key(&t_dev, &o_dev),
        embedded_parent: [0xBE; 32],
        counterparty: o_dev,
        entropy: vec![0xB6; 32],
        encapsulated: None,
    };
    let bundle = acceptance_bundle(&o.id, &t.id, &sent, &signed, &unsigned, &t_side, (0xE6, 0xE7))?;
    book.world.objects.insert(acceptance_evidence_addr(&bundle), bundle.clone());
    let facts = CreditSourceFacts::PeerDebit {
        peer_genesis: o.id.genesis,
        peer_devid: o_dev,
        peer_economic_position: o6.position,
        peer_debit_mutation_index: 0,
        acceptance_evidence_addr: acceptance_evidence_addr(&bundle),
    };
    let t2 = t.admit_op(&mut book.world, &signed, facts, &t_side)?;
    book.accepted(
        "t2",
        "credit",
        &t.id,
        &t2,
        &[("policy", &below.policy), ("policy_commit", &below.commit), ("payer", b"o6"), ("acceptance", &bundle)],
    )?;
    if t.balances.get(&below.commit) != Some(&ROUTE_TRADER_HELD) {
        return Err("T does not hold what O sent".into());
    }

    // t3, t4: T's relationships with O's vaults o4 and o5, each setup naming the claim T's register holds before it.
    let fields = fields_of(&book.out)?;
    let mut claim = t2.claim.clone();
    for (row, vault_row) in [("t3", "o4"), ("t4", "o5")] {
        let vault_id: [u8; 32] = fields
            .get(&format!("{vault_row}_vault_id"))
            .ok_or("an owner's vault")?
            .as_slice()
            .try_into()
            .map_err(why("a vault id"))?;
        let setup = t.setup(&vault_id, &claim)?;
        let op = t.setup_op(&setup.body, &setup.body)?;
        let Operation::SofiSetup { signature, .. } = &op else {
            return Err("a setup that is not one".into());
        };
        let signature = signature.clone();
        let step = t.admit_op(&mut book.world, &op, CreditSourceFacts::None, &Substrate::plain())?;
        book.accepted(
            row,
            "setup",
            &t.id,
            &step,
            &[("vault_id", &vault_id), ("setup_body", &setup.body.encode()), ("setup_signature", &signature)],
        )?;
        claim = step.claim.clone();
    }
    let _ = t1;
    Ok((book, o, t, tokens, claim, sent.new_device_state))
}

// ── The routes' trader T as the recipient of O's escrow vaults (`vectors/sofi_route_trader_escrow.bin`) ──

/// The base game's Y and table (`sofi_duel_start.bin` `s_base`: class 00 6B 00 02, Y, the 268-byte table, the kind).
fn base_game() -> Result<([u8; 32], dsm::sofi::wire::ComputedTable), String> {
    use dsm::sofi::wire::ComputedTable;
    let start = fields_of(include_bytes!("../vectors/sofi_duel_start.bin"))?;
    let s_base = start.get("s_base_bytes").ok_or("sofi_duel_start.bin has no s_base")?;
    let d32 = |b: &[u8]| -> Result<[u8; 32], String> { b.try_into().map_err(why("32 bytes")) };
    let table = &s_base[36..304];
    let table = ComputedTable::new(
        d32(&table[0..32])?,
        d32(&table[32..64])?,
        EscrowSigner::new(u16::from_be_bytes([table[64], table[65]]), &table[70..134]).map_err(why("signer a"))?,
        EscrowSigner::new(u16::from_be_bytes([table[134], table[135]]), &table[140..204]).map_err(why("signer b"))?,
        d32(&table[204..236])?,
        d32(&table[236..268])?,
    )
    .map_err(why("the base game's table"))?;
    Ok((d32(&s_base[4..36])?, table))
}

/// The routes' trader T as the recipient of O's escrow vaults (`vectors/sofi_route_trader_escrow.bin`,
/// `sofi_route_trader.bin`'s layout): that vector's rows `o1`..`o6`, `t1`..`t4` exactly as it holds them (checked
/// byte for byte), then O's escrow vaults, every branch paying T (its genesis and DevID), each funded in ERA from what
/// O holds after its two vaults (3,000):
/// - `o7`: computed terms (class 00 67 00 02) at the base game's Y and table (`sofi_duel_start.bin` `s_base`, so its
///   start and match cells are the duel vectors'), wildstate-duel's three labels, 1,000 ERA;
/// - `o8`: signed terms (class 00 63 00 01), Y = [0x5B; 32], `a-win` decided by signer 0xE1, `b-win` by 0xE2, 1,000 ERA;
/// - `o9`: computed terms at the Y whose match cell `sofi_duel.bin`'s `x_cell` names (d(0x59, 999)), 500 ERA: no duel
///   occupant holds its cells;
/// - `o10`: signed terms as o8's but `a-win` decided by 0xE3 (another vault's terms, another K_verdict), 500 ERA.
/// Then T's relationships with `o7`, `o8` and `o9` (`t5`, `t6`, `t7`), each setup naming the claim T's register holds
/// before it (T continues from `t4`; its register has one step at each position). Core accepts every step. Escrow
/// rows also have `vault_id`, `genesis_root`, `head`, `genesis_preimage` and `terms`; setup rows `vault_id`,
/// `setup_body` and `setup_signature`. The release producer (`sofi_resolution_vectors.rs`,
/// `sofi_release_trader_routes_with_cores_verdicts`) releases o7, o8 and o9 to T over T's real register.
#[test]
fn sofi_route_trader_escrow_with_cores_verdicts() -> Result<(), String> {
    let (book, _o, _t, tokens, _claim, _dev) = route_trader_escrow_book()?;
    for line in &book.summary {
        println!("{line}");
    }
    if !book.mismatches.is_empty() {
        return Err(book.mismatches.join("\n"));
    }
    let mut out = Vec::new();
    put(&mut out, "network", NETWORK)?;
    put(&mut out, "storage_set_id", &canonical_set_id()?)?;
    put(&mut out, "rows", book.names.join(",").as_bytes())?;
    for (k, tk) in tokens.iter().enumerate() {
        put(&mut out, &format!("token_policy{k}"), &tk.policy)?;
    }
    out.extend(book.out);
    println!("sofi_route_trader_escrow.bin: {} bytes, {} rows", out.len(), book.names.len());
    kept_vector("sofi_route_trader_escrow.bin", &out)
}

/// The rows of `sofi_route_trader_escrow.bin` built with Core's producer: the book, O after `o10`, T after `t7`, O's
/// two tokens in creation order, the claim T's register holds at `t7`, and O's device after its transfer to T.
fn route_trader_escrow_book() -> Result<(Book, Trader, Trader, Vec<Token>, Vec<u8>, dsm::types::device_state::RealizedHead), String> {
    use dsm::sofi::wire::{ComputedBranch, ComputedEscrowTerms, EscrowBranch, EscrowOutcome};
    let (mut book, mut o, mut t, tokens, mut claim, o_device) = route_trader_book_with_device()?;
    let kept = std::fs::read(format!("{}/vectors/sofi_route_trader.bin", env!("CARGO_MANIFEST_DIR"))).map_err(why("sofi_route_trader.bin"))?;
    if !kept.ends_with(&book.out) {
        return Err("o1..o6, t1..t4 are not sofi_route_trader.bin's rows".into());
    }
    let (rg, rd) = (t.id.genesis, t.id.devid);
    let (y, table) = base_game()?;
    let mut y_x = [0x59u8; 32];
    y_x[28..].copy_from_slice(&999u32.to_be_bytes());
    let computed = |y: [u8; 32]| -> Result<Vec<u8>, String> {
        let branches = [&b"a-wins"[..], b"b-wins", b"void"].into_iter().map(|l| ComputedBranch::new(l, rg, rd)).collect();
        Ok(ComputedEscrowTerms::new(era(), y, table.clone(), branches).map_err(why("computed terms"))?.encode())
    };
    let signed = |a_signer: u8| -> Result<Vec<u8>, String> {
        let mut branches = Vec::new();
        for (label, seed) in [(&b"a-win"[..], a_signer), (b"b-win", 0xE2)] {
            let outcome = EscrowOutcome::new(label, vec![verdict_signer(seed)?]).map_err(why("an outcome"))?;
            branches.push(EscrowBranch::new(outcome, rg, rd));
        }
        Ok(EscrowTerms::new(era(), [0x5B; 32], branches).map_err(why("signed terms"))?.encode())
    };
    for (row, terms, stake) in [("o7", computed(y)?, 1_000u64), ("o8", signed(0xE1)?, 1_000), ("o9", computed(y_x)?, 500), ("o10", signed(0xE3)?, 500)] {
        let addr = terms_address_of(&terms);
        let g = Genesis::of(&o.id, o.position + 1, [addr; 3], (stake, 0))?;
        let unsigned = escrow_create(&g.preimage, &g.creation(), &terms, Vec::new())?;
        let op = o.id.signs(&unsigned)?;
        let step = o.admit_op(&mut book.world, &op, CreditSourceFacts::None, &Substrate::plain())?;
        let preimage = g.preimage.encode().map_err(why("the genesis preimage"))?;
        book.accepted(
            row,
            "escrow",
            &o.id,
            &step,
            &[
                ("vault_id", &g.vault_id),
                ("genesis_root", &g.root),
                ("head", &unsigned.to_bytes()),
                ("genesis_preimage", &preimage),
                ("terms", &terms),
            ],
        )?;
    }
    let fields = fields_of(&book.out)?;
    for (row, vault_row) in [("t5", "o7"), ("t6", "o8"), ("t7", "o9")] {
        let vault_id: [u8; 32] = fields
            .get(&format!("{vault_row}_vault_id"))
            .ok_or("an escrow vault")?
            .as_slice()
            .try_into()
            .map_err(why("a vault id"))?;
        let setup = t.setup(&vault_id, &claim)?;
        let op = t.setup_op(&setup.body, &setup.body)?;
        let Operation::SofiSetup { signature, .. } = &op else {
            return Err("a setup that is not one".into());
        };
        let signature = signature.clone();
        let step = t.admit_op(&mut book.world, &op, CreditSourceFacts::None, &Substrate::plain())?;
        book.accepted(
            row,
            "setup",
            &t.id,
            &step,
            &[("vault_id", &vault_id), ("setup_body", &setup.body.encode()), ("setup_signature", &signature)],
        )?;
        claim = step.claim.clone();
    }
    Ok((book, o, t, tokens, claim, o_device))
}

// ── A second trader U with a register Core admits (`vectors/sofi_route_trader_u.bin`) ──

/// The seed of the second trader U, whose register Core admits.
const ROUTE_TRADER_U_SEED: u8 = 0xA7;

/// A second trader U with a register Core admits (`vectors/sofi_route_trader_u.bin`, `sofi_route_trader.bin`'s
/// layout): `sofi_route_trader_escrow.bin`'s rows `o1`..`o10`, `t1`..`t7` exactly as it holds them (checked byte for
/// byte), then `o11`, O's online transfer of 50,000 of its token below ERA to U, on O's own relationship with U (O's
/// device advanced from its transfer to T, `o6`). Register U (seed 0xA7) is built as T is: it claims the faucet (`u1`,
/// the reserve's generation 3), credits `o11` (`u2`, its source O's debit at 11 and the acceptance bundle of it), and
/// sets up its relationship with O's vault `o4` (`u3`, naming `u2`'s claim) then with `o5` (`u4`, naming `u3`'s claim).
/// Core accepts every step from the receiver's kept state. Fields as `sofi_route_trader.bin`'s (`o11` as `o6`, `u2` as
/// `t2`, `u3` and `u4` as `t3` and `t4`). The routes producer (`sofi_resolution_vectors.rs`,
/// `sofi_routes_keyed_trader_u_with_cores_verdicts`) trades U through `o4` and `o5` from its state after `u4`.
#[test]
fn sofi_route_trader_u_with_cores_verdicts() -> Result<(), String> {
    use dsm::core::bilateral_transaction_manager::compute_smt_key;
    use dsm::economic::peer_acceptance::acceptance_evidence_addr;
    use dsm::types::device_state::{BalanceDelta, BalanceDirection};
    use dsm::types::operations::{TransactionMode, TransferTerms};
    let (mut book, mut o, _t, tokens, _claim, o_device) = route_trader_escrow_book()?;
    let kept = std::fs::read(format!("{}/vectors/sofi_route_trader_escrow.bin", env!("CARGO_MANIFEST_DIR"))).map_err(why("sofi_route_trader_escrow.bin"))?;
    if !kept.ends_with(&book.out) {
        return Err("o1..o10, t1..t7 are not sofi_route_trader_escrow.bin's rows".into());
    }
    let mut u = Trader::new(ident(ROUTE_TRADER_U_SEED)?);
    let (o_dev, u_dev) = (o.id.devid, u.id.devid);
    let below = tokens[0].clone();
    if below.commit >= era() {
        return Err("O's first token is not below ERA".into());
    }
    let ticker = (0..64u32)
        .map(|i| format!("R{i:02}"))
        .find(|tk| {
            Spec::plain(&o.id, POLICY_FLAG_BURN | POLICY_FLAG_TRANSFERABLE, tk, 1_000_000)
                .policy()
                .is_ok_and(|p| Token::of(p).commit == below.commit)
        })
        .ok_or("no ticker of O's first token")?;

    // o11: O sends U 50,000 of its token below ERA, on O's own relationship with U.
    let unsigned = Operation::Transfer {
        to_device_id: u_dev.to_vec(),
        to_genesis: u.id.genesis,
        amount: Balance::amount(ROUTE_TRADER_HELD),
        policy_commit: below.commit,
        token_policy: below.policy.clone(),
        terms_commitment: TransferTerms {
            token_id: ticker.as_bytes().to_vec(),
            nonce: vec![0x0B; 32],
            mode: TransactionMode::Unilateral,
            memo: String::new(),
            salt: vec![0x5C; 32],
        }
        .commitment(),
        signature: Vec::new(),
        authority_policy: None,
    };
    let signed = o.id.signs(&unsigned)?;
    let sent = o_device
        .relationship_established_by_fixture(u_dev)
        .map_err(why("O's relationship with U"))?
        .advance(
            compute_smt_key(&o_dev, &u_dev),
            u_dev,
            signed.clone(),
            &[BalanceDelta { policy_commit: below.commit, direction: BalanceDirection::Debit, amount: ROUTE_TRADER_HELD }],
            None,
        )
        .map_err(why("O's transfer to U advances"))?;
    let o11 = o.admit_op(&mut book.world, &signed, CreditSourceFacts::None, &substrate_of(&sent.new_chain_state))?;
    book.accepted("o11", "debit", &o.id, &o11, &[("policy", &below.policy), ("policy_commit", &below.commit)])?;

    // u1, then U's credit of o11.
    book.faucet("u1", &mut u)?;
    let u_side = Substrate {
        rel_key: compute_smt_key(&u_dev, &o_dev),
        embedded_parent: [0xBF; 32],
        counterparty: o_dev,
        entropy: vec![0xB7; 32],
        encapsulated: None,
    };
    let bundle = acceptance_bundle(&o.id, &u.id, &sent, &signed, &unsigned, &u_side, (0xEA, 0xEB))?;
    book.world.objects.insert(acceptance_evidence_addr(&bundle), bundle.clone());
    let facts = CreditSourceFacts::PeerDebit {
        peer_genesis: o.id.genesis,
        peer_devid: o_dev,
        peer_economic_position: o11.position,
        peer_debit_mutation_index: 0,
        acceptance_evidence_addr: acceptance_evidence_addr(&bundle),
    };
    let u2 = u.admit_op(&mut book.world, &signed, facts, &u_side)?;
    book.accepted(
        "u2",
        "credit",
        &u.id,
        &u2,
        &[("policy", &below.policy), ("policy_commit", &below.commit), ("payer", b"o11"), ("acceptance", &bundle)],
    )?;
    if u.balances.get(&below.commit) != Some(&ROUTE_TRADER_HELD) {
        return Err("U does not hold what O sent".into());
    }

    // u3, u4: U's relationships with O's vaults o4 and o5, each setup naming the claim U's register holds before it.
    let fields = fields_of(&book.out)?;
    let mut claim = u2.claim.clone();
    for (row, vault_row) in [("u3", "o4"), ("u4", "o5")] {
        let vault_id: [u8; 32] = fields
            .get(&format!("{vault_row}_vault_id"))
            .ok_or("an owner's vault")?
            .as_slice()
            .try_into()
            .map_err(why("a vault id"))?;
        let setup = u.setup(&vault_id, &claim)?;
        let op = u.setup_op(&setup.body, &setup.body)?;
        let Operation::SofiSetup { signature, .. } = &op else {
            return Err("a setup that is not one".into());
        };
        let signature = signature.clone();
        let step = u.admit_op(&mut book.world, &op, CreditSourceFacts::None, &Substrate::plain())?;
        book.accepted(
            row,
            "setup",
            &u.id,
            &step,
            &[("vault_id", &vault_id), ("setup_body", &setup.body.encode()), ("setup_signature", &signature)],
        )?;
        claim = step.claim.clone();
    }
    for line in &book.summary {
        println!("{line}");
    }
    if !book.mismatches.is_empty() {
        return Err(book.mismatches.join("\n"));
    }
    let mut out = Vec::new();
    put(&mut out, "network", NETWORK)?;
    put(&mut out, "storage_set_id", &canonical_set_id()?)?;
    put(&mut out, "rows", book.names.join(",").as_bytes())?;
    for (k, tk) in tokens.iter().enumerate() {
        put(&mut out, &format!("token_policy{k}"), &tk.policy)?;
    }
    out.extend(book.out);
    println!("sofi_route_trader_u.bin: {} bytes, {} rows", out.len(), book.names.len());
    kept_vector("sofi_route_trader_u.bin", &out)
}
