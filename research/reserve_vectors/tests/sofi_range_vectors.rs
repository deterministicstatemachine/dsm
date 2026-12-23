// SPDX-License-Identifier: Apache-2.0

//! SoFi's single-root register steps (a trader's setup, a market vault's creation, an escrow vault's creation),
//! built with DSM Core's public API and given Core's verdict from the parent each step's claim names.
//!
//! Core validates each of the three in a payer's lineage as it validates any single-root step: the successor
//! evidence's operation decides the write set (`write_set.rs` `semantic_write_set`, the `SofiSetup`,
//! `SofiVaultCreate` and `EscrowVaultCreate` arms, and `escrow_creation_write_set`), the witness's mutations are held
//! to it (`check_write_set`), and a setup's body is held to the predecessor position and to the root its insertion
//! yields (`lineage.rs` `advance_validated`). None of the three names a credit source (`CreditSourceFacts::None`), so
//! no object beyond the step's own is read.
//!
//! Each row is checked by Core from the parent its claim names (DSM Amendment A14, `peer_root_at`): the root its
//! witness was built on and the claim before it (`parent_claim_ref`, the entry digest of that claim's exact envelope),
//! its claim final at the cell routed from that root. Nothing of a peer is kept. The harness is
//! `token_range_vectors.rs`'s (an in-memory store Core's check of a peer reads, signed operations, Core's producer of
//! the write set).
//!
//! ## The vector (`vectors/sofi_range.bin`)
//!
//! Each field is its name's length (one byte), its name, its length (four bytes, big-endian), its bytes. `network`,
//! `storage_set_id` and `rows` (the row names, comma separated) once, then for each row, every field prefixed
//! `{row}_`: `kind` (`faucet`, `create`, `vault`, `escrow` or `setup`), `verdict` (`accepted`, or `refused: ` and
//! Core's words: Core's check of the step from the parent its claim names at `position_prev`, `peer_root_at`), and the step's fields as the shape vectors write them (`genesis`, `device`, `position_prev`,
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
//! ### Refused rows (each on A's state at 7)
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
use dsm::economic::lineage::{AcceptedClaim, AdmittedEconomicPosition, ValidatedEconomicRoot};
use dsm::economic::mutation::EconomicLeafMutation;
use dsm::economic::native_reserve::{
    release_evidence_addr, sign_release, NativeReserveReleaseBody, NativeReserveState, ReleaseSource, ReserveLineage,
    ERA_FAUCET_PAYOUT,
};
use dsm::economic::peer_lineage::{
    peer_root_at, ConditionalPositionResolver, OfflineRecords, PeerEvidenceFetcher, PeerOfflineAccount,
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
    TraderPrecommitBody, TraderRelationshipLeaf, VaultCreation, VaultGenesisPreimage, VaultStateLeaf, VAULT_STATUS_ACTIVE,
};
use dsm::storage_cell::{cell_tree, replay, ByteCommit, CellCommitProof};
use dsm::storage_object::immutable_inner;
use dsm::types::device_state::relationship_chain_tip_v2;
use dsm::types::operations::{Operation, TransactionMode, TransferTerms};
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

/// The receiver's records: no offline account of any peer, and nothing kept of a peer's state.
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
    fn finalized_at(
        &self,
        leg: &dsm::sofi::wire::PrecommitLeg,
        attempt: u64,
        _included: &[dsm::route_chain::ChainSlot],
    ) -> Result<Option<[u8; 32]>, PeerLineageFailure> {
        Err(incomplete(&format!("no vault's cell in this store: attempt {attempt} at {:?}", leg.vault_id)))
    }

    fn created_at(
        &self,
        creation: &dsm::economic::payer_carry::Creation,
        _included: &[dsm::route_chain::ChainSlot],
    ) -> Result<Option<[u8; 32]>, PeerLineageFailure> {
        Err(incomplete(&format!("no owner's cell in this store: position {}", creation.position)))
    }

    fn resolve(
        &self,
        _previous: &ValidatedEconomicRoot,
        _parent: &ParentClaimRef,
        _held: &SofiResolutionClaim,
    ) -> Result<(ValidatedEconomicRoot, AcceptedClaim), PeerLineageFailure> {
        Err(incomplete("no conditional position in this store"))
    }
}

/// Core's verdict on `(id, position)`: Core's check of the step there from the parent its claim names (DSM Amendment
/// A14, `peer_root_at`), nothing of the peer kept: `accepted`, or `refused: ` and Core's own words.
fn core_verdict(world: &World, id: &Ident, position: u64, root: &[u8; 32]) -> String {
    world.served.borrow_mut().clear();
    match peer_root_at(world, NETWORK, &id.genesis, &id.devid, position, &NothingKept, &NoConditional) {
        Ok(checked) => {
            let (validated, _) = checked.answer();
            assert_eq!(validated.economic_position(), position);
            assert_eq!(&validated.economic_root(), root);
            "accepted".to_string()
        }
        Err(failure) => format!("refused: {failure}"),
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
    claim_entry: [u8; 32],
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

    fn save(&self) -> Saved {
        Saved {
            tree: self.tree.clone(),
            balances: self.balances.clone(),
            position: self.position,
            root: self.root,
            claim_entry: self.claim_entry,
        }
    }

    fn restore(&mut self, saved: Saved) {
        self.tree = saved.tree;
        self.balances = saved.balances;
        self.position = saved.position;
        self.root = saved.root;
        self.claim_entry = saved.claim_entry;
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
            self.claim_entry,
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
        self.claim_entry = dsm::storage_cell::entry_digest(&admitted.claim);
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

/// The rows written so far and the published world.
#[derive(Default)]
struct Book {
    world: World,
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
    Ok(escrow_terms_of(token, signer, recipient)?.encode())
}

/// The terms [`escrow_terms`] encodes.
fn escrow_terms_of(token: [u8; 32], signer: &Ident, recipient: &Ident) -> Result<EscrowTerms, String> {
    let outcome = EscrowOutcome::new(
        b"yes",
        vec![EscrowSigner::new(sigalg::SPHINCS_PLUS_SPX256F, &signer.pk).map_err(why("the outcome's signer"))?],
    )
    .map_err(why("the outcome"))?;
    let branch = EscrowBranch::new(outcome, recipient.genesis, recipient.devid);
    EscrowTerms::new(token, ESCROW_EXTERNAL_COMMITMENT, vec![branch]).map_err(why("the terms"))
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
    /// Core's verdict on `step` of `id`, from the parent its claim names.
    fn check(&mut self, id: &Ident, step: &Admitted) -> String {
        core_verdict(&self.world, id, step.position, &step.root)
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

    /// A refused step: checked from the parent its claim names, which stays the trader's state, its claim taken off
    /// the root cell so the next refused step at that position is the one the cell holds; refused with words
    /// holding `expect`.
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

    /// A step whose verdict is recorded whatever it is: checked from the parent its claim names, which stays the
    /// trader's state whatever the verdict, its claim taken off the root cell.
    fn recorded(
        &mut self,
        row: &str,
        kind: &str,
        trader: &mut Trader,
        saved: Saved,
        step: &Admitted,
    ) -> Result<(), String> {
        let verdict = core_verdict(&self.world, &trader.id, step.position, &step.root);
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

/// Every SoFi step and refusal named in the module doc, each with Core's verdict from the parent its claim names.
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
    let a_market = Leg::of(&a.id, &setup, &op, &a6, &a5.claim)?;

    // a7: token NT, burnable and not transferable, for the refused creation below.
    let nt_policy = Spec::plain(&a.id, POLICY_FLAG_BURN, "NTR", 1_000).policy()?;
    let (nt, a7) = book.creates("a7", &mut a, &nt_policy, "NTR", 1_000)?;

    // b1, b2, b3: B's ERA, and B's relationships with A's market vault and A's ERA escrow vault.
    let b1 = book.faucet("b1", &mut b)?;
    let setup = b.setup(&mv.vault_id, &b1.claim)?;
    let op = b.setup_op(&setup.body, &setup.body)?;
    let b2 = b.admit_op(&mut book.world, &op, CreditSourceFacts::None, &Substrate::plain())?;
    book.accepted("b2", "setup", &b.id, &b2, &[("vault_id", &mv.vault_id)])?;
    let b_market = Leg::of(&b.id, &setup, &op, &b2, &b1.claim)?;
    let setup = b.setup(&ev.vault_id, &b2.claim)?;
    let op = b.setup_op(&setup.body, &setup.body)?;
    let b3 = b.admit_op(&mut book.world, &op, CreditSourceFacts::None, &Substrate::plain())?;
    book.accepted("b3", "setup", &b.id, &b3, &[("vault_id", &ev.vault_id)])?;
    let b_escrow = Leg::of(&b.id, &setup, &op, &b3, &b2.claim)?;
    // B's resolved positions after b3 and A's close (`sofi_resolved.bin`), on a copy of B: the rows below do not see
    // them. A's close reads A as it stands at 7 and changes nothing of it.
    let saved = b.save();
    let mut shelf = Shelf::default();
    shelf.market_objects(&market, 30)?;
    shelf.token_policies.insert(t.commit, t.policy.clone());
    shelf.objects.insert(terms_addr, terms.clone());
    let made = ResolvedWorld {
        market: VaultSide::at_genesis(&mv, Terms::Market { token_a: ta, token_b: tb, fee_bps: 30 })?,
        b_market,
        escrow: VaultSide::at_genesis(&ev, Terms::Escrow(escrow_terms_of(era(), &b.id, &b.id)?))?,
        b_escrow,
        token: &t,
        owner: &a,
        owner_claim: &a7.claim,
        owner_market: a_market,
        shelf,
    };
    let resolved = resolved_book(&mut b, &mut book.world, &b3.claim, made)?;
    b.restore(saved);
    kept_vector("sofi_resolved.bin", &resolved)?;

    // ── Refused setups, each on A's state at 7 ──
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

    // ── Refused market vault creations, each on A's state at 7 ──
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

    // ── Refused escrow vault creations, each on A's state at 7 ──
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

/// A signer of the signed escrow vaults `o6`, `o7` of `sofi_route_owner_signed.bin`: an SPX256f key pair from a fixed
/// seed (the signed release producer derives the same pair to sign the verdict).
fn verdict_signer(seed: u8) -> Result<EscrowSigner, String> {
    use dsm::crypto::sphincs::{generate_keypair_from_seed, SphincsVariant};
    let kp = generate_keypair_from_seed(SphincsVariant::SPX256f, &[seed; 32]).map_err(why("a key pair"))?;
    EscrowSigner::new(sigalg::SPHINCS_PLUS_SPX256F, &kp.public_key).map_err(why("a signer"))
}

/// One owner's two tokens funding one market vault (`vectors/sofi_shared_signer.bin`, `sofi_range.bin`'s layout):
/// register S (seed 0xA4) claims the faucet (`s1`), creates two tokens whose policies name the same signer key, S's own
/// (burn | transferable, supply 1,000,000 each, tickers `SHA` and `SHB`: `s2`, `s3`), and a market vault of the pair in
/// Core's order, funded 2,000 and 3,000 with both policies carried (`s4`, with `head` and `genesis_preimage`). Core
/// accepts each step: it parses each carried policy on its own (`write_set.rs` `funded_tokens_permitted`,
/// `parse_token_policy` per policy), so a signer key is distinct within its own policy's signer set
/// (`token_policy.rs` `creator_and_signers`) and two policies may name one key.
///
/// Refused, on S's state at 3: `r_shared_dup`, a market vault of `SHA` and a third token whose policy names S's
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

    // r_shared_dup first, on S's state at 3 (refused rows restore it).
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

// ── Resolved SoFi positions (`vectors/sofi_resolved.bin`) ───────────────────

/// One resolved operation of a trader at its next position, built with Core's public API: `T°` over the trader's
/// tree, `B°`, each leg's `V°` over its vault's own tree, `E` by `recompute_e`, `R_realize` by `realize_root`, `P`,
/// `F` signed by the trader's AK, and `C_q`'s cell value `(F, P)`.
struct Trade {
    precommit: TraderPrecommitBody,
    held: Vec<u8>,
    /// The canonical bytes of `P(E)`.
    preimage: Vec<u8>,
    /// Each token the operation moves and the trader's balance of it before: 32 bytes, then a big-endian u64.
    balances: Vec<u8>,
    /// Each leg's vault as the operation reads it, in hop order.
    legs: Vec<LegFields>,
    /// The tree after a realized operation, and its balances.
    realized: (EconomicSmt, BTreeMap<[u8; 32], u64>),
    /// Each leg's vault after a realized operation, in hop order.
    vaults: Vec<VaultSide>,
    /// Core's `realize_root(T°, E)`.
    core_realize: [u8; 32],
    /// Core's `validation::validate` over `P`, `P(E)` and the evidence.
    core_valid: Result<(), String>,
}

/// What a row states of one leg's vault: the vault step's inputs that `P(E)` does not carry.
struct LegFields {
    state: Vec<u8>,
    token_a: [u8; 32],
    token_b: [u8; 32],
    fee_bps: u32,
    /// Whether the vault's tree held the trader's relationship leaf before the operation.
    present: bool,
    attempt: u64,
    /// An escrow's terms, its verdict cell and the outcome released on.
    escrow: Option<(Vec<u8>, [u8; 32], Vec<u8>)>,
}

/// A vault as it stands: its state leaf, and its tree (that leaf, and the relationship leaf of each trader that has
/// traded in it).
#[derive(Clone)]
struct VaultSide {
    id: [u8; 32],
    state: VaultStateLeaf,
    tree: EconomicSmt,
    terms: Terms,
}

#[derive(Clone)]
enum Terms {
    Market { token_a: [u8; 32], token_b: [u8; 32], fee_bps: u32 },
    Escrow(EscrowTerms),
}

impl VaultSide {
    /// The vault `genesis` creates, its tree the one state leaf.
    fn at_genesis(genesis: &Genesis, terms: Terms) -> Result<Self, String> {
        let state = genesis.preimage.state.clone();
        let mut tree = EconomicSmt::new();
        tree.insert(
            derive::vault_state_key(&genesis.vault_id),
            derive::vault_state_leaf_value(&state).map_err(why("a vault state leaf"))?,
        );
        if tree.root() != genesis.root {
            return Err("the vault's tree is not at its genesis root".into());
        }
        Ok(Self { id: genesis.vault_id, state, tree, terms })
    }
}

/// The objects a vault's state names, by address, and the token policies by commit.
#[derive(Clone, Default)]
struct Shelf {
    objects: BTreeMap<[u8; 32], Vec<u8>>,
    token_policies: BTreeMap<[u8; 32], Vec<u8>>,
}

impl Shelf {
    /// The three policy objects of a market of `market` at `fee_bps`.
    fn market_objects(&mut self, market: &[u8], fee_bps: u32) -> Result<(), String> {
        let address = policy_object_address(class::MARKET_POLICY, market).ok_or("no market address")?;
        self.objects.insert(address, market.to_vec());
        self.objects
            .insert(fee_policy_addr(fee_bps)?, FeePolicy::new(fee_bps).map_err(why("the fee policy"))?.encode());
        self.objects
            .insert(release_policy_addr()?, ReleasePolicy::beta_owner_local_full_close().encode());
        Ok(())
    }
}

/// A trader's relationship with one vault: the setup that opened it, the claim that setup names, and the leaf the
/// trader holds now.
#[derive(Clone)]
struct Leg {
    vault: [u8; 32],
    setup_ref: [u8; 32],
    /// The setup's exact signed envelope.
    envelope: Vec<u8>,
    /// The claim the trader's register holds at the setup's position.
    accepted: AcceptedClaim,
    base: [u8; 32],
}

impl Leg {
    /// The relationship `op` (the setup `setup`) opened in the step `step` of `id`, over `claim`.
    fn of(id: &Ident, setup: &Setup, op: &Operation, step: &Admitted, claim: &[u8]) -> Result<Self, String> {
        let Operation::SofiSetup { signature, .. } = op else {
            return Err("a relationship is opened by a setup".into());
        };
        let Some(EconomicLeafState::Relationship(held)) = &setup.leaf.post else {
            return Err("a setup inserts a relationship leaf".into());
        };
        let accepted = AcceptedClaim::rehydrate_from_admitted_store(
            id.genesis,
            id.devid,
            AdmittedEconomicPosition::SingleRoot {
                economic_position: step.position - 1,
                economic_root: step.root_prev,
                claim_ref: derive::claim_ref(claim),
                claim_entry: dsm::storage_cell::entry_digest(claim),
            },
        )
        .map_err(why("the setup's claim"))?;
        Ok(Self {
            vault: held.vault_id,
            setup_ref: derive::setup_ref(&setup.body),
            envelope: dsm::sofi::publication::Publication::Setup { body: &setup.body, signature }
                .object_bytes()
                .map_err(why("the setup's envelope"))?,
            accepted,
            base: held.leaf,
        })
    }
}

/// One leg of an operation: the trader's relationship, the vault as it stands, and the attempt `F` fixes there.
struct Through<'a> {
    leg: &'a Leg,
    vault: &'a VaultSide,
    attempt: u64,
}

/// The settlement of a resolved operation (`B°`'s branch), over the legs it names in order. Every amount but a
/// swap's input is the vaults' own.
enum Settle {
    /// A chain: `amount_in` of `token_in` into the first leg, each hop paying the token at its place, which the next
    /// takes whole.
    Swap { token_in: [u8; 32], amount_in: u64, pays: Vec<[u8; 32]> },
    /// The owner's close of the one leg's vault, its two reserves paid to the owner.
    Close,
    /// An escrow vault's whole amount to its branch's recipient (SoFi Amendment S21).
    Release { outcome: Vec<u8> },
}

fn absent_or(state: Option<EconomicLeafState>) -> Result<[u8; 32], String> {
    match state {
        Some(s) => s.leaf_value().map_err(why("a leaf value")),
        None => Ok(dsm::economic::tree::ABSENT_LEAF),
    }
}

fn held_balance(b: &Trader, commit: &[u8; 32]) -> u64 {
    match b.balances.get(commit) {
        Some(amount) => *amount,
        None => 0,
    }
}

/// A market's reserves as a trader of `token_in` for `token_out` meets them: `(in, out)`.
fn reserves_of(vault: &VaultSide, token_in: &[u8; 32], token_out: &[u8; 32]) -> Result<(u64, u64, u32), String> {
    match &vault.terms {
        Terms::Market { token_a, token_b, fee_bps } if (token_in, token_out) == (token_a, token_b) => {
            Ok((vault.state.reserve_a, vault.state.reserve_b, *fee_bps))
        }
        Terms::Market { token_a, token_b, fee_bps } if (token_in, token_out) == (token_b, token_a) => {
            Ok((vault.state.reserve_b, vault.state.reserve_a, *fee_bps))
        }
        Terms::Market { .. } | Terms::Escrow(_) => Err("the hop's tokens are not the vault's pair".into()),
    }
}

/// `b`'s operation `settle` through `legs` from its current position, naming `parent`, over the objects of `shelf`.
fn trade(
    b: &Trader,
    parent: ParentClaimRef,
    legs: &[Through<'_>],
    settle: Settle,
    shelf: &Shelf,
) -> Result<Trade, String> {
    use dsm::sofi::validation::{
        retire_vault_post, swap_vault_post, validate, vault_leaves_from_core, Evidence, Policies, SetupLineage,
    };
    use dsm::sofi::wire::{
        AttemptEntry, CoreEntry, DlvCore, OwnerAuthority, PrecommitLeg, PreEClosureIndex, SettlementBody,
        SettlementPreimage, SwapHop, TraderCore, TraderFulfillmentBody, TraderPreBalance, TraderPrecommitBody,
        ValidationRef, VaultRelationshipLeaf,
    };
    let (g, d) = (b.id.genesis, b.id.devid);
    let (p, q) = (b.position, b.position + 1);
    let one = legs.first().ok_or("an operation of no leg")?;
    let objects_alone = Evidence::acquired(
        shelf.objects.clone(),
        BTreeMap::new(),
        BTreeMap::new(),
        BTreeMap::new(),
        BTreeMap::new(),
    );
    // Each hop at its vault's price, and each vault's state after the operation, by Core's own functions.
    let mut hops: Vec<SwapHop> = Vec::new();
    let mut vault_posts: Vec<VaultStateLeaf> = Vec::new();
    match &settle {
        Settle::Swap { token_in, amount_in, pays } => {
            if pays.len() != legs.len() {
                return Err("a route pays one token per leg".into());
            }
            let (mut token_in, mut amount_in) = (*token_in, *amount_in);
            for (index, (through, pay)) in legs.iter().zip(pays).enumerate() {
                let (reserve_in, reserve_out, fee_bps) = reserves_of(through.vault, &token_in, pay)?;
                let amount_out = dsm::dlv::route_commit::constant_product_output_classified(
                    amount_in,
                    reserve_in,
                    reserve_out,
                    fee_bps,
                )
                .map_err(why("the vault's price"))?;
                let hop = SwapHop {
                    vault_id: through.vault.id,
                    parent_root: through.vault.tree.root(),
                    setup_ref: through.leg.setup_ref,
                    token_in,
                    amount_in,
                    token_out: *pay,
                    amount_out,
                };
                let policies = Policies::resolve(&objects_alone, &through.vault.state)
                    .map_err(|r| format!("the vault's policies: {r:?}"))?;
                vault_posts.push(
                    swap_vault_post(&through.vault.state, &policies, &hop, index)
                        .map_err(|r| format!("the vault's state after the hop: {r:?}"))?,
                );
                (token_in, amount_in) = (*pay, amount_out);
                hops.push(hop);
            }
        }
        Settle::Close | Settle::Release { .. } => vault_posts.push(
            retire_vault_post(&one.vault.state).map_err(|r| format!("the vault's state after its end: {r:?}"))?,
        ),
    }
    // Core's `trader_movements`: (token, credit, debit).
    let movements: Vec<([u8; 32], u64, u64)> = match (&settle, &one.vault.terms) {
        (Settle::Swap { .. }, _) => {
            let (first, last) = (hops.first().ok_or("a route of no hop")?, hops.last().ok_or("a route of no hop")?);
            vec![(last.token_out, last.amount_out, 0), (first.token_in, 0, first.amount_in)]
        }
        (Settle::Close, Terms::Market { token_a, token_b, .. }) => {
            vec![(*token_a, one.vault.state.reserve_a, 0), (*token_b, one.vault.state.reserve_b, 0)]
        }
        (Settle::Release { .. }, Terms::Escrow(terms)) => vec![(*terms.token(), one.vault.state.reserve_a, 0)],
        (Settle::Close, Terms::Escrow(_)) | (Settle::Release { .. }, Terms::Market { .. }) => {
            return Err("the settlement is not one of the vault's kind".into())
        }
    };
    let mut objects = shelf.objects.clone();
    let mut refs = vec![parent.validation_ref(&g, &d, p)];
    let mut entries = Vec::new();
    let mut posts = Vec::new();
    let mut held_before = Vec::new();
    for (token, credit, debit) in &movements {
        let before = held_balance(b, token);
        held_before.extend_from_slice(token);
        held_before.extend_from_slice(&before.to_be_bytes());
        let after = before.checked_add(*credit).and_then(|v| v.checked_sub(*debit)).ok_or("a balance out of range")?;
        let key = dsm::economic::keys::balance_key(&g, &d, token);
        if before > 0 {
            // The balance before, as the closure names it (SoFi Amendment S12).
            let object = TraderPreBalance::new(g, d, *token, before).map_err(why("a balance before"))?;
            let addr = derive::trader_pre_balance_addr(&object);
            refs.push(ValidationRef::ContentAddr { object_class: class::SOFI_TRADER_PRE_BALANCE, addr });
            objects.insert(addr, object.encode());
        }
        entries.push(CoreEntry::Mutation {
            key,
            pre: absent_or(balance(*token, before)?)?,
            post: absent_or(balance(*token, after)?)?,
            path: b.tree.siblings(&key).to_vec(),
        });
        posts.push((*token, key, after));
    }
    refs.sort_by_key(ValidationRef::encode);
    let mut rel_keys = Vec::new();
    for Through { leg, vault, .. } in legs {
        if leg.vault != vault.id {
            return Err("a leg's relationship is with another vault".into());
        }
        let rel = TraderRelationshipLeaf { vault_id: leg.vault, leaf: leg.base };
        let rel_key = EconomicLeafState::Relationship(rel.clone()).leaf_key(&g, &d);
        if b.tree.get(&rel_key) != Some(&derive::trader_relationship_leaf_value(&rel)) {
            return Err("the trader holds no relationship leaf at the base the operation names".into());
        }
        entries.push(CoreEntry::Relationship {
            genesis: g,
            device_id: d,
            vault_id: leg.vault,
            base: leg.base,
            path: b.tree.siblings(&rel_key).to_vec(),
        });
        rel_keys.push(rel_key);
    }
    entries.sort_by_key(CoreEntry::key);
    let core = TraderCore::new(g, d, q, b.root, entries).map_err(why("T°"))?;
    let c_t = derive::trader_core_digest(&core.encode().map_err(why("T°"))?);
    let mut dlvs = Vec::new();
    let mut leg_fields = Vec::new();
    for (Through { leg, vault, attempt }, post) in legs.iter().zip(&vault_posts) {
        let state_key = derive::vault_state_key(&vault.id);
        let pre = derive::vault_state_leaf_value(&vault.state).map_err(why("a vault state leaf"))?;
        if vault.tree.get(&state_key) != Some(&pre) {
            return Err("the vault's tree does not hold the state the operation reads".into());
        }
        let rel_key = derive::relationship_key(&g, &d, &vault.id);
        let held = derive::vault_relationship_leaf_value(&VaultRelationshipLeaf {
            trader_genesis: g,
            trader_device_id: d,
            leaf: leg.base,
        });
        let present = match vault.tree.get(&rel_key) {
            None => false,
            Some(value) if *value == held => true,
            Some(_) => return Err("the vault holds the relationship at another base".into()),
        };
        let mut core_entries = vec![
            CoreEntry::Mutation {
                key: state_key,
                pre,
                post: derive::vault_state_leaf_value(post).map_err(why("a vault state leaf"))?,
                path: vault.tree.siblings(&state_key).to_vec(),
            },
            CoreEntry::Relationship {
                genesis: g,
                device_id: d,
                vault_id: vault.id,
                base: leg.base,
                path: vault.tree.siblings(&rel_key).to_vec(),
            },
        ];
        core_entries.sort_by_key(CoreEntry::key);
        dlvs.push(DlvCore::new(vault.id, vault.tree.root(), g, d, leg.base, core_entries).map_err(why("V°"))?);
        // An escrow names no pair and no fee: the vault step takes the owner's two coordinates, in order, and zero
        // (`validation::step_witness`).
        let (token_a, token_b, fee_bps, escrow) = match (&vault.terms, &settle) {
            (Terms::Market { token_a, token_b, fee_bps }, _) => (*token_a, *token_b, *fee_bps, None),
            (Terms::Escrow(terms), Settle::Release { outcome }) => {
                let (x, y) = (vault.state.owner_genesis, vault.state.owner_device_id);
                let cell = dsm::sofi::escrow::verdict_cell_of(terms);
                (x.min(y), x.max(y), 0, Some((terms.encode(), cell, outcome.clone())))
            }
            (Terms::Escrow(_), _) => return Err("an escrow vault is only released".into()),
        };
        leg_fields.push(LegFields {
            state: vault.state.encode().map_err(why("a vault state"))?,
            token_a,
            token_b,
            fee_bps,
            present,
            attempt: *attempt,
            escrow,
        });
    }
    dlvs.sort_by_key(|c| *c.vault_id());
    let c_vs = dlvs
        .iter()
        .map(|c| Ok(derive::dlv_core_digest(&c.encode().map_err(why("V°"))?)))
        .collect::<Result<Vec<_>, String>>()?;
    let closure = PreEClosureIndex::new(refs).map_err(why("the closure"))?;
    let (vault_id, parent_root, setup_ref) = (one.vault.id, one.vault.tree.root(), one.leg.setup_ref);
    let settlement = match &settle {
        Settle::Swap { .. } => SettlementBody::Swap {
            token_in: hops[0].token_in,
            amount_in: hops[0].amount_in,
            token_out: hops[hops.len() - 1].token_out,
            exact_out: hops[hops.len() - 1].amount_out,
            hops,
            trader_core: c_t,
            dlv_cores: c_vs,
            closure,
        },
        Settle::Close => SettlementBody::Close {
            vault_id,
            parent_root,
            setup_ref,
            owner_authority: OwnerAuthority::Origin,
            reserve_a: one.vault.state.reserve_a,
            reserve_b: one.vault.state.reserve_b,
            trader_core: c_t,
            dlv_core: c_vs[0],
            closure,
        },
        Settle::Release { outcome } => SettlementBody::Release {
            vault_id,
            parent_root,
            setup_ref,
            verdict_cell: leg_fields[0].escrow.as_ref().ok_or("a release of no escrow")?.1,
            outcome: outcome.clone(),
            amount: one.vault.state.reserve_a,
            trader_core: c_t,
            dlv_core: c_vs[0],
            closure,
        },
    };
    let preimage = SettlementPreimage::new(settlement, core.clone(), dlvs).map_err(why("P(E)"))?;
    let e = derive::recompute_e(&preimage).map_err(why("E"))?;
    let core_realize = dsm::sofi::validation::realize_root(&core, &e).map_err(|r| format!("realize_root: {r:?}"))?;
    // The tree a realized operation leaves.
    let mut tree = b.tree.clone();
    let mut balances = b.balances.clone();
    for (commit, key, amount) in posts {
        match balance(commit, amount)? {
            Some(state) => {
                tree.insert(key, state.leaf_value().map_err(why("a leaf value"))?);
                balances.insert(commit, amount);
            }
            None => {
                tree.remove(&key);
                balances.remove(&commit);
            }
        }
    }
    let mut vaults = Vec::new();
    for ((Through { leg, vault, .. }, rel_key), post) in legs.iter().zip(rel_keys).zip(vault_posts) {
        let leaf = derive::relationship_leaf_next(&leg.base, &e);
        let next = TraderRelationshipLeaf { vault_id: leg.vault, leaf };
        tree.insert(rel_key, derive::trader_relationship_leaf_value(&next));
        let mut after = (*vault).clone();
        after.tree.insert(
            derive::vault_state_key(&vault.id),
            derive::vault_state_leaf_value(&post).map_err(why("a vault state leaf"))?,
        );
        after.tree.insert(
            derive::relationship_key(&g, &d, &vault.id),
            derive::vault_relationship_leaf_value(&VaultRelationshipLeaf {
                trader_genesis: g,
                trader_device_id: d,
                leaf,
            }),
        );
        after.state = post;
        vaults.push(after);
    }
    if tree.root() != core_realize {
        return Err("Core's realize root is not the tree the operation leaves".into());
    }
    let mut precommit_legs: Vec<PrecommitLeg> = legs
        .iter()
        .map(|t| PrecommitLeg {
            vault_id: t.vault.id,
            parent_root: t.vault.tree.root(),
            setup_ref: t.leg.setup_ref,
        })
        .collect();
    precommit_legs.sort_by_key(|l| l.vault_id);
    let precommit = TraderPrecommitBody::new(
        g,
        d,
        p,
        parent,
        e,
        precommit_legs,
        core_realize,
        b.root,
        canonical_set_id()?,
        sigalg::SPHINCS_PLUS_SPX256F,
        &b.id.pk,
    )
    .map_err(why("P"))?;
    let mut policy_fulfillment: Vec<[u8; 32]> =
        legs.iter().map(|t| domain_hash_bytes(TAG_DSM_POLICY, &[&e[..], &t.vault.id[..]].concat())).collect();
    policy_fulfillment.sort();
    let mut attempts: Vec<AttemptEntry> =
        legs.iter().map(|t| AttemptEntry { vault_id: t.vault.id, attempt: t.attempt }).collect();
    attempts.sort_by_key(|a| a.vault_id);
    let fulfillment = TraderFulfillmentBody::new(
        derive::precommit_id(&precommit),
        policy_fulfillment,
        attempts,
        q,
        sigalg::SPHINCS_PLUS_SPX256F,
        &b.id.pk,
        b.id.att_a,
    )
    .map_err(why("F"))?;
    let signature = sphincs_sign(&b.id.sk, &derive::fulfillment_signing_digest(&fulfillment))
        .map_err(why("the AK signs m_F"))?;
    let f_bytes = dsm::sofi::publication::Publication::Fulfillment { body: &fulfillment, signature: &signature }
        .object_bytes()
        .map_err(why("F's envelope"))?;
    let held = dsm::sofi::wire::AuthorizedSofiResolutionClaim::new(f_bytes, precommit.encode())
        .map_err(why("C_q"))?
        .encode();
    // Core's own judgement of the operation, over every object it names.
    let mut vault_leaves = BTreeMap::new();
    for core in preimage.dlv_cores() {
        let vault = legs.iter().find(|t| t.vault.id == *core.vault_id()).ok_or("a V° of no leg")?.vault;
        vault_leaves.extend(vault_leaves_from_core(core, &vault.state));
    }
    let evidence = Evidence::acquired(
        objects,
        vault_leaves,
        legs.iter().map(|t| (t.leg.setup_ref, t.leg.envelope.clone())).collect(),
        shelf.token_policies.clone(),
        legs.iter()
            .map(|t| (t.leg.accepted.economic_position(), SetupLineage::Accepted(t.leg.accepted)))
            .collect(),
    );
    let core_valid = validate(&precommit, &preimage, &evidence).map_err(|refusal| format!("{refusal:?}"));
    Ok(Trade {
        precommit,
        held,
        preimage: preimage.encode().map_err(why("P(E)"))?,
        balances: held_before,
        legs: leg_fields,
        realized: (tree, balances),
        vaults,
        core_realize,
        core_valid,
    })
}

/// Core's words on a resolved position: `F` and `P` recognized as one trade's authorization
/// (`signature::authorized_resolution_claim`); the operation Valid over every object it names, the vault side
/// included (`validation::validate`); and, for a realized one, the root its precommit names Core's
/// `realize_root(T°, E)` (`validation::realize_root`).
fn resolved_verdict(t: &Trade, realized: bool) -> String {
    if let Err(refusal) = dsm::sofi::signature::authorized_resolution_claim(&t.held) {
        return format!("refused: {refusal:?}");
    }
    if let Err(refusal) = &t.core_valid {
        return format!("refused: {refusal}");
    }
    if realized && *t.precommit.realize_root() != t.core_realize {
        return "refused: the precommit's realize root is not Fold(T°, E)".to_string();
    }
    "accepted".to_string()
}

/// Row `row`: a resolved position of a trader at its next position, its outcome, its settlement's kind and Core's
/// words.
#[allow(clippy::too_many_arguments)]
fn resolved_row(
    out: &mut Vec<u8>,
    row: &str,
    b: &Trader,
    t: &Trade,
    realized: bool,
    parent_envelope: Option<&[u8]>,
    verdict: &str,
    settlement_kind: &str,
) -> Result<(), String> {
    let mut put = |name: &str, bytes: &[u8]| put(out, &format!("{row}_{name}"), bytes);
    put("kind", b"resolved")?;
    put("verdict", verdict.as_bytes())?;
    put("outcome", if realized { b"realized" } else { b"void" })?;
    put("genesis", &b.id.genesis)?;
    put("device", &b.id.devid)?;
    put("position_prev", &b.position.to_be_bytes())?;
    put("root_prev", &b.root)?;
    put("root", if realized { t.precommit.realize_root() } else { &b.root })?;
    put("held", &t.held)?;
    put("claim_entry", &dsm::storage_cell::entry_digest(&t.held))?;
    if let Some(envelope) = parent_envelope {
        put("parent", envelope)?;
    }
    put("settlement_kind", settlement_kind.as_bytes())?;
    put("preimage", &t.preimage)?;
    put("balances", &t.balances)?;
    for (j, leg) in t.legs.iter().enumerate() {
        put(&format!("v{j}_state"), &leg.state)?;
        put(&format!("v{j}_token_a"), &leg.token_a)?;
        put(&format!("v{j}_token_b"), &leg.token_b)?;
        put(&format!("v{j}_fee"), &leg.fee_bps.to_be_bytes())?;
        put(&format!("v{j}_present"), &[u8::from(leg.present)])?;
        put(&format!("v{j}_attempt"), &leg.attempt.to_be_bytes())?;
        if let Some((terms, cell, outcome)) = &leg.escrow {
            put(&format!("v{j}_terms"), terms)?;
            put(&format!("v{j}_verdict_cell"), cell)?;
            put(&format!("v{j}_outcome"), outcome)?;
        }
    }
    Ok(())
}

/// B's payment of `amount` T to `to` at its next position, admitted by Core's producer (`build_write_set`) and signed:
/// the root claim after a resolved position names C_q's entry as its parent claim (A48). Row `row` holds what a debit
/// row holds; its verdict is the producer's admission (this vector's store resolves no conditional position, so no
/// receiver-side peer check runs over it here).
fn payment_after(
    world: &mut World,
    b: &mut Trader,
    row: &str,
    to: &Ident,
    t: &Token,
    amount: u64,
) -> Result<(Vec<u8>, Vec<u8>), String> {
    let op = b.id.signs(&Operation::Transfer {
        to_device_id: to.devid.to_vec(),
        to_genesis: to.genesis,
        amount: Balance::amount(amount),
        policy_commit: t.commit,
        token_policy: t.policy.clone(),
        terms_commitment: TransferTerms {
            token_id: b"TKN".to_vec(),
            nonce: vec![0x77; 32],
            mode: TransactionMode::Unilateral,
            memo: String::new(),
            salt: vec![0x5A; 32],
        }
        .commitment(),
        signature: Vec::new(),
        authority_policy: None,
    })?;
    let step = b.admit_op(world, &op, CreditSourceFacts::None, &Substrate::plain())?;
    world.cells.pop();
    let mut out = Vec::new();
    let mut put = |name: &str, bytes: &[u8]| put(&mut out, &format!("{row}_{name}"), bytes);
    put("kind", b"debit")?;
    put("verdict", b"admitted")?;
    put("genesis", &b.id.genesis)?;
    put("device", &b.id.devid)?;
    put("position_prev", &(step.position - 1).to_be_bytes())?;
    put("root_prev", &step.root_prev)?;
    put("authority", &b.id.authority)?;
    put("authority_position", &b.id.authority_position)?;
    put("ak", &b.id.pk)?;
    put("claim", &step.claim)?;
    put("manifest", &step.manifest)?;
    put("witness", &step.witness)?;
    put("successor", &step.successor)?;
    put("root", &step.root)?;
    put("policy", &t.policy)?;
    put("policy_commit", &t.commit)?;
    Ok((out, step.claim))
}

/// What [`resolved_book`] trades over: A's market vault and its ERA escrow vault at their genesis, B's relationships
/// with both, A at its position with the claim there and its relationship with its market vault, and the objects the
/// vaults name.
struct ResolvedWorld<'a> {
    market: VaultSide,
    b_market: Leg,
    escrow: VaultSide,
    b_escrow: Leg,
    token: &'a Token,
    owner: &'a Trader,
    owner_claim: &'a [u8],
    owner_market: Leg,
    shelf: Shelf,
}

/// Register C (seed 0xC3): its faucet claim, its token U (burn | transferable, supply 100,000) and its market vault
/// of ERA and U (500 ERA, 20,000 U, a 50 bps fee), each step accepted by Core. The vault and U; the vault's objects
/// and U's policy are put on `shelf`.
fn second_market(world: &mut World, shelf: &mut Shelf, rows: &mut Book) -> Result<(VaultSide, Token), String> {
    const FEE_BPS: u32 = 50;
    let mut accepted = |world: &World, c: &Trader, step: &Admitted, row: &str, kind: &str, extra: &[(&str, &[u8])]| {
        match core_verdict(world, &c.id, step.position, &step.root).as_str() {
            "accepted" => rows.row(row, kind, &c.id, step, "accepted", extra),
            verdict => Err(format!("{row}, C's {kind}: Core gives {verdict}")),
        }
    };
    let mut c = Trader::new(ident(0xC3)?);
    let claim = next_faucet_claim(world)?;
    let step = c.claims_the_faucet(world, &claim, &Substrate::plain())?;
    accepted(world, &c, &step, "k1", "faucet", &[])?;
    let policy = Spec::plain(&c.id, POLICY_FLAG_BURN | POLICY_FLAG_TRANSFERABLE, "UTK", 100_000).policy()?;
    let u = Token::of(policy);
    world.policies.insert(u.commit, u.policy.clone());
    let op = c.id.signs(&create("UTK", 100_000, u.commit, dsm::core::token::TOKEN_CREATION_FEE_ERA))?;
    let step = c.admit_op(world, &op, CreditSourceFacts::GenesisRelease, &Substrate::plain())?;
    accepted(world, &c, &step, "k2", "create", &[("policy", &u.policy), ("policy_commit", &u.commit)])?;
    let ((token_a, amount_a), (token_b, amount_b)) = ordered((era(), 500), (u.commit, 20_000));
    let market = market_policy(token_a, token_b)?;
    let address = policy_object_address(class::MARKET_POLICY, &market).ok_or("no market address")?;
    let genesis = Genesis::of(
        &c.id,
        c.position + 1,
        [address, fee_policy_addr(FEE_BPS)?, release_policy_addr()?],
        (amount_a, amount_b),
    )?;
    let op = c.id.signs(&vault_create(
        &genesis.preimage,
        &genesis.creation(),
        &market,
        (token_a, token_b),
        vec![u.policy.clone()],
    )?)?;
    let step = c.admit_op(world, &op, CreditSourceFacts::None, &Substrate::plain())?;
    accepted(
        world,
        &c,
        &step,
        "k3",
        "vault",
        &[("vault_id", &genesis.vault_id), ("genesis_root", &genesis.root)],
    )?;
    shelf.market_objects(&market, FEE_BPS)?;
    shelf.token_policies.insert(u.commit, u.policy.clone());
    Ok((VaultSide::at_genesis(&genesis, Terms::Market { token_a, token_b, fee_bps: FEE_BPS })?, u))
}

/// B after b3: resolved positions of each settlement kind on its lineage, and A's close of its market vault. One
/// history: each realized trade moves its vault's own state and tree on, a void one leaves them.
///
/// - `r1`: a realized swap of 10 ERA for T in A's market vault (generation 0, B's leaf absent from its tree) at 4,
///   its parent b3's single-root claim.
/// - `r2`: a realized swap of 10 ERA for T at 5 in the same vault (generation 1), its parent r1's conditional claim,
///   the relationship advanced by r1's E.
/// - `r3`: a void position at 6 (10 ERA for T at generation 2, attempt 0), its parent r2's conditional claim: the
///   lineage stays at r2's root and the vault at generation 2.
/// - `d7`: a payment of 100 T to A at 7, after the void position.
/// - `k1`, `k2`, `k3`: register C's faucet claim, its token U and its market vault of ERA and U ([`second_market`]);
///   their fields are a `sofi_range.bin` faucet, creation and vault row's.
/// - `b4`: B's setup with that vault at 8, over d7's claim; its fields are a `sofi_range.bin` setup row's.
/// - `r4`: a realized release of A's ERA escrow vault (1,000 ERA, outcome "yes", B the recipient) at 9, its parent
///   b4's single-root claim.
/// - `m1`: a realized chain of two legs at 10: 200 T for ERA in A's market vault (generation 2, attempt 1: r3's
///   attempt 0 is void), that ERA for U in C's (generation 0), its parent r4's conditional claim.
/// - `c1`: A's realized close at 8 of the market vault r1, r2 and m1 traded in, at the reserves they left
///   (generation 3), its parent a7's single-root claim.
///
/// Every row is Core's `validation::validate` over `P`, `P(E)` and every object they name (the vaults' states,
/// policies and terms, the setups and the claims they name, the token policies, the balances before), and Core's
/// `authorized_resolution_claim` on (F, P).
///
/// Each resolved row also holds `preimage` (the canonical bytes of `P(E)`), `balances` (each token it moves and the
/// trader's balance of it before) and, for its leg `j` in hop order,
/// `v{j}_state` (the vault's state leaf at the parent root), `v{j}_token_a`, `v{j}_token_b`, `v{j}_fee`,
/// `v{j}_present` (one byte: the vault's tree held the trader's relationship leaf), `v{j}_attempt`, and for an escrow
/// `v{j}_terms`, `v{j}_verdict_cell`, `v{j}_outcome`.
fn resolved_book(
    b: &mut Trader,
    world: &mut World,
    b3_claim: &[u8],
    over: ResolvedWorld<'_>,
) -> Result<Vec<u8>, String> {
    let ResolvedWorld {
        mut market,
        b_market: mut leg,
        escrow,
        b_escrow,
        token,
        owner,
        owner_claim,
        owner_market,
        mut shelf,
    } = over;
    let t = &token.commit;
    let era = era();
    let mut out = Vec::new();
    let mut names = Vec::new();
    let single = |claim: &[u8]| ParentClaimRef::SingleRoot { claim_ref: derive::claim_ref(claim) };

    fn conditional(made: &Trade) -> Result<ParentClaimRef, String> {
        let decoded = dsm::sofi::wire::AuthorizedSofiResolutionClaim::decode(&made.held).map_err(why("C_q"))?;
        let signed = dsm::sofi::wire::SignedSofiObject::decode(decoded.fulfillment()).map_err(why("F's envelope"))?;
        let body = dsm::sofi::wire::TraderFulfillmentBody::decode(signed.body_ccb()).map_err(why("F"))?;
        Ok(ParentClaimRef::Conditional {
            fulfillment_id: derive::fulfillment_id(&body),
            claim_entry: dsm::storage_cell::entry_digest(&made.held),
        })
    }
    // B takes the position: its claim C_q, and for a realized one the root and tree.
    fn take(b: &mut Trader, made: Trade, realized: bool) {
        b.position += 1;
        b.claim_entry = dsm::storage_cell::entry_digest(&made.held);
        if realized {
            b.root = *made.precommit.realize_root();
            (b.tree, b.balances) = made.realized;
        }
    }
    fn accepted(row: &str, made: &Trade, realized: bool) -> Result<String, String> {
        let verdict = resolved_verdict(made, realized);
        if verdict != "accepted" {
            return Err(format!("{row}: Core gives {verdict}"));
        }
        Ok(verdict)
    }

    let mut parent = single(b3_claim);
    for (row, realized) in [("r1", true), ("r2", true), ("r3", false)] {
        let swap = Settle::Swap { token_in: era, amount_in: 10, pays: vec![*t] };
        let made = trade(b, parent, &[Through { leg: &leg, vault: &market, attempt: 0 }], swap, &shelf)?;
        let verdict = accepted(row, &made, realized)?;
        let envelope = (row == "r1").then_some(b3_claim);
        resolved_row(&mut out, row, b, &made, realized, envelope, &verdict, "swap")?;
        names.push(row);
        parent = conditional(&made)?;
        if realized {
            leg.base = derive::relationship_leaf_next(&leg.base, made.precommit.external_commitment());
            market = made.vaults[0].clone();
        }
        take(b, made, realized);
    }
    // d7: a payment of 100 T to A after the void position, its claim naming r3's C_q.
    let (d7, d7_claim) = payment_after(world, b, "d7", &owner.id, token, 100)?;
    out.extend(d7);
    names.push("d7");

    // b4: B's relationship with C's market vault, over d7's claim.
    let mut rows = Book::default();
    let (second, u) = second_market(world, &mut shelf, &mut rows)?;
    names.extend(["k1", "k2", "k3"]);
    let setup = b.setup(&second.id, &d7_claim)?;
    let op = b.setup_op(&setup.body, &setup.body)?;
    let step = b.admit_op(world, &op, CreditSourceFacts::None, &Substrate::plain())?;
    let verdict = core_verdict(world, &b.id, step.position, &step.root);
    world.cells.pop();
    if verdict != "accepted" {
        return Err(format!("b4: Core gives {verdict}"));
    }
    let second_leg = Leg::of(&b.id, &setup, &op, &step, &d7_claim)?;
    rows.row("b4", "setup", &b.id, &step, &verdict, &[("vault_id", &second.id)])?;
    out.extend(rows.out);
    names.push("b4");
    let b4_claim = step.claim;

    // r4: the escrow's release to B, over b4's single-root claim.
    let release = Settle::Release { outcome: b"yes".to_vec() };
    let through = Through { leg: &b_escrow, vault: &escrow, attempt: 0 };
    let made = trade(b, single(&b4_claim), &[through], release, &shelf)?;
    let verdict = accepted("r4", &made, true)?;
    resolved_row(&mut out, "r4", b, &made, true, Some(&b4_claim), &verdict, "release")?;
    names.push("r4");
    let parent = conditional(&made)?;
    take(b, made, true);

    // m1: a chain through two market vaults, over r4's conditional claim.
    let made = trade(
        b,
        parent,
        &[
            Through { leg: &leg, vault: &market, attempt: 1 },
            Through { leg: &second_leg, vault: &second, attempt: 0 },
        ],
        Settle::Swap { token_in: *t, amount_in: 200, pays: vec![era, u.commit] },
        &shelf,
    )?;
    let verdict = accepted("m1", &made, true)?;
    resolved_row(&mut out, "m1", b, &made, true, None, &verdict, "swap of two legs")?;
    names.push("m1");
    market = made.vaults[0].clone();
    take(b, made, true);

    // c1: A's close of its market vault at the reserves the trades left, over a7's single-root claim.
    let through = Through { leg: &owner_market, vault: &market, attempt: 0 };
    let made = trade(owner, single(owner_claim), &[through], Settle::Close, &shelf)?;
    let verdict = accepted("c1", &made, true)?;
    resolved_row(&mut out, "c1", owner, &made, true, Some(owner_claim), &verdict, "close")?;
    names.push("c1");

    let mut file = Vec::new();
    put(&mut file, "network", NETWORK)?;
    put(&mut file, "storage_set_id", &canonical_set_id()?)?;
    put(&mut file, "rows", names.join(",").as_bytes())?;
    file.extend(out);
    println!("sofi_resolved.bin: {} bytes, {} rows", file.len(), names.len());
    Ok(file)
}
