// SPDX-License-Identifier: Apache-2.0

//! Token steps (creations, debits, credits and burns of device-created tokens and of ERA), built with DSM Core's
//! public producers and given Core's verdict from the parent each step's claim names.
//!
//! Core reads a token's committed `TokenPolicyV3` bytes in two places. A `Transfer` or a `Burn` carries them in the
//! signed operation, and the write set re-hashes them to the operation's `policy_commit` and parses them before
//! anything moves (`write_set.rs` `moved_token_policy`): `transferable` gates a transfer, `burn_enabled` a burn. A
//! `CreateToken` carries only the commit; its credit's provenance reads the anchored bytes from the store, re-hashes
//! and parses them, and holds the creation to the creator, the recipient allowlist and the genesis supply they state
//! (`provenance.rs` `verify_genesis_release`), and the write set holds it to the protocol's fee. One parser decides
//! every policy (`token_policy.rs` `parse_token_policy`). What the research proofs must cover is every shape of those
//! bytes Core accepts and every one it refuses.
//!
//! Each row is checked by Core from the parent its claim names (DSM Amendment A14, `peer_root_at`): the root its
//! witness was built on and the claim before it (`parent_claim_ref`, the entry digest of that claim's exact envelope),
//! its claim final at the cell routed from that root. Nothing of a peer is kept. A credit's check reads the payer's
//! debit the same way, from the parent the debit's claim names.
//!
//! The harness is `position_range_vectors.rs`'s (an in-memory store Core's check of a peer reads), with Core's own token and credit harness ported from `dsm/tests/economic_acceptance_shapes.rs`:
//! anchored policies, signed operations, the payer's device chain advanced by `DeviceState::advance`, the receipt of
//! its step and the acceptance bundle both sides sign.
//!
//! ## The vector (`vectors/token_range.bin`)
//!
//! Each field is its name's length (one byte), its name, its length (four bytes, big-endian), its bytes. `network`,
//! `storage_set_id` and `rows` (the row names, comma separated) once, then for each row, every field prefixed
//! `{row}_`: `kind` (`faucet`, `debit`, `credit`, `burn` or `create`), `verdict` (`accepted`, or `refused: ` and
//! Core's words: Core's check of the step from the parent its claim names at `position_prev`, `peer_root_at`), the step's fields as the shape vectors write them (`genesis`, `device`, `position_prev`,
//! `root_prev`, `authority`, `authority_position`, `ak`, `claim`, `manifest`, `witness`, `successor`, `root`), and
//! `release` for a faucet claim. A debit, burn, credit or creation also has `policy` (the exact `TokenPolicyV3`
//! bytes: the bytes the operation carries for a debit, a burn and a credit, the anchored bytes for a creation) and
//! `policy_commit` (the operation's). A credit also has `payer` (the payer row whose debit it credits),
//! `acceptance` (the acceptance bundle its credit source names), and `objects` (eight bytes, big-endian) with
//! `obj{i}_ns`, `obj{i}_addr` and `obj{i}_bytes`: every immutable object Core's check of the credit read, in the
//! order it first read them, as `dsm/tests/vectors/economic_credit.bin` writes them.
//!
//! A refused row is a well-formed step in which only the named check fails: its witness is the write set the
//! operation would have, signed and published like any other, so the guest side can show it gets no proof. Where
//! Core's producer refuses to build that write set (it refuses a transfer of a token that is not transferable, a
//! burn of one that is not burnable, a fee that is not the protocol's, and any carried policy that does not parse or
//! is not the token's), the write set is built here by the producer's own rule (key order, progressive siblings),
//! checked against the producer's on accepted rows `a2` (a creation) and `a4` (a debit).
//!
//! ### Accepted rows (and `a6`, whose verdict is recorded whatever it is)
//!
//! - `a1`: register A (seed 0xA1) claims the faucet at 1.
//! - `a2`: A creates token T at 2: flags burn | transferable, all at creation to A, one signer, supply 1,000,000,
//!   ticker TKN (Core's SHAPE 9 policy with burn added). The creation fee debit and the genesis release, together.
//! - `a3`: A sends 25 T to B, the transfer signed, on A's relationship with B as A's device chain advanced it.
//! - `a4`: A burns 5 T.
//! - `a5`: A sends 10 ERA to B: a debit of the native token after steps of a device-created one.
//! - `a6`: A burns 3 ERA. ERA's own policy sets burn (flags 0x03).
//! - `b1`: register B (seed 0xB2) claims the faucet at 1.
//! - `b2`: B's credit of `a3`'s 25 T: a credit of a device-created token, its source A's validated debit at 3 and
//!   the acceptance bundle of A's receipt and B's countersignature. B never adopted T: Core's check of a peer reads
//!   no adoption.
//! - `b3`: B's credit of `a5`'s 10 ERA, A's debit at 5, on the next step of the same relationship.
//! - `b4`: B sends 7 T to A: a debit of a token the register holds by credit, not by creation.
//! - `c1`: register C (seed 0xC3) claims the faucet. `c2`: C creates token W under a text-heavy policy: a ticker of
//!   eight four-byte characters (32 bytes); an alias of exactly 65,535 bytes that opens with Unicode whitespace
//!   (U+3000, U+00A0, U+2028, two ASCII spaces) and then holds only non-whitespace multi-byte characters; a
//!   description and an icon URL of exactly 65,535 bytes each, mixing one- to four-byte characters at the encoding
//!   boundaries (U+007F, U+0080, U+07FF, U+0800, U+D7FF, U+E000, U+FFFF, U+10000, U+10FFFF); sixteen signer keys of
//!   64 bytes that differ only in their last byte, threshold 16; an INLINE allowlist naming C's device among three
//!   others; all three flags. `c3`: C sends 1,000 W to B with that policy carried.
//! - `d1`: register D (seed 0xD4) claims the faucet. `d2`: D creates token X whose anchored policy is exactly
//!   1,048,576 bytes, the store's cap (`storage_object::MAX_IMMUTABLE_PAYLOAD_BYTES`; Core's check itself bounds no
//!   policy): an INLINE allowlist of 32,764 device ids with D's second to last, and 13 description bytes padding the
//!   rest. Core accepts it.
//!   `d3`: D creates token Y whose policy is the largest that lets a transfer of it fit successor evidence of exactly
//!   1,048,576 bytes: 998,369 bytes (31,195 ids, D's second to last, 14 description bytes). The transfer's own
//!   signature field is empty, which Core accepts, so the policy is as large as the evidence allows; a signed
//!   transfer would leave 49,856 bytes fewer for it. `d4`: D sends 10 Y: its successor evidence is exactly 1,048,576
//!   bytes, the operation 998,542 of them.
//! - `e1`, `e2`, `e3`: register E (seed 0xE5) claims the faucet, creates token NT (flags burn only, not
//!   transferable) and token NB (flags transferable only, not burnable). These set up the refused rows on E.
//! - `g1` (after the refused rows): register G (seed 0x97) claims the faucet. `g2`: G creates token K whose policy
//!   is the largest that lets a transfer of it fit successor evidence of exactly 1,048,576 bytes, as `d3` sizes Y's,
//!   the room filled by signer keys instead of allowlist ids: 998,369 bytes, sixteen distinct signer keys (threshold
//!   16) of 62,390 or 62,389 bytes (998,227 key bytes), no allowlist, no description. `g3`: G sends 10 K to B, the policy carried and the
//!   transfer's own signature field empty: its successor evidence is exactly 1,048,576 bytes. `g4`: G creates token
//!   K2 whose anchored policy is exactly 1,048,576 bytes, the store's cap: sixteen distinct signer keys of 65,528 or
//!   65,527 bytes (1,048,434 key bytes), no allowlist, no description.
//!
//! ### Refused rows
//!
//! On register E, each on E's state at 3:
//!
//! - `r_nontransferable`: a transfer of 10 NT, whose policy lacks transferable.
//! - `r_noburn`: a burn of 10 NB, whose policy lacks burn.
//! - `r_fee`: a creation whose `fee_amount` is 999, not `TOKEN_CREATION_FEE_ERA` (1,000); its write set debits 999.
//! - `r_creator`: a creation whose policy names A as creator.
//! - `r_allowlist`: a creation whose policy sets the allowlist flag with an INLINE list that does not name E's device.
//! - `r_supply`: a creation whose `initial_supply` is 1,000,001 where the policy's `genesis_supply` is 1,000,000.
//! - `r_supply_u64`: a creation whose policy's `genesis_supply` is 2^64, past what one balance holds (the operation's
//!   `initial_supply` is `u64::MAX`, the most an operation can name).
//! - `r_not_token`: a transfer naming NB's commit whose carried policy is NT's bytes, which do not hash to it.
//! - `r_burn_msg`: a burn of 1 NT whose message bytes (`FF FE`) are not UTF-8. `Operation` holds a `String`, so the
//!   operation's bytes are Core's encoding of the same burn with the message's two bytes replaced; the write set is
//!   the producer's for that burn. Core refuses it before any burn rule: decoding the operation its successor
//!   evidence carries fails (`successor evidence malformed: operation: ... invalid utf-8`).
//!
//! On register F (seed 0xF6), each on one state at 1: F's faucet claim at 1, as Core's check accepted it, its root
//! with a balance of 100 added by hand under the commit of each malformed policy below (no step can create a token
//! whose policy does not parse, and a transfer needs a balance to debit). Each is a signed transfer of 10 whose
//! carried policy hashes to the operation's commit and fails to parse:
//!
//! - `r_blank_alias`: the alias is only Unicode whitespace (U+3000 U+0020).
//! - `r_bad_utf8`: the description holds a surrogate (`ED A0 80`). `r_overlong`: it holds an overlong `C0 80`.
//! - `r_dup_signer`: the policy names one signer key twice.
//! - `r_trailing`: the blob has one trailing byte.
//! - `r_wrapper`: the `TokenPolicyV3` wrapper writes the blob's length as a non-minimal varint.
//! - `r_ticker`: the ticker is nine characters.
//!
//! After the rows on F, on register E again, creations, each on E's state at 3 (the first two with Core's
//! producer's write set, the last two by the producer's rule):
//!
//! - `r_faucet_rule`: the anchored policy is valid but its release rule is Faucet (rule byte 1, so no creator,
//!   threshold or signers follow): a network-anchored policy releases nothing at creation.
//! - `r_policy_hash`: the creation names the commit of one valid policy while the store serves another valid
//!   policy's bytes under it, which do not re-hash to the commit. The row's `policy` is the bytes served,
//!   `policy_commit` the operation's commit. Core's words call the step incomplete (`peer lineage incomplete`): the
//!   bytes served are not the policy, so they prove nothing either way.
//! - `r_record_present`: E creates NT again (created at `e2`), the write set by the producer's rule with the creation
//!   record's mutation claiming the record absent before, although E's tree holds it: the mutation's pre-state is
//!   not in the standing root.
//! - `r_record_replaced`: the same re-creation with the record's mutation present before and after: a creation
//!   record is insert-only.
//!
//! After every row the vector holds F's faucet claim as fields `f1_*` (the fields of an accepted faucet row, with
//! `f1_release`), not named in `rows`: it is the reserve's generation 6, which G's claim (generation 7) extends, and
//! it is appended so that every row before it is byte-identical.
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
use dsm::common::domain_tags::{TAG_DSM_ECONOMIC_TRANSITION_WITNESS_OBJ, TAG_DSM_POLICY};
use dsm::core::bilateral_transaction_manager::compute_smt_key;
use dsm::core::identity::directory::{
    DirectoryEntry, DirectoryEntryBody, FIRST_INBOX_LOCK_LEN, KYBER_PUBLIC_KEY_LEN,
};
use dsm::core::identity::genesis_v2::{derive_atta, genesis_authority_policy_hash};
use dsm::core::identity::genesis_v3::derive_genesis_v3_self_attested;
use dsm::crypto::blake3::domain_hash_bytes;
use dsm::crypto::domain::TaggedHashDomain;
use dsm::crypto::ephemeral_key::sign_ek_cert;
use dsm::crypto::sphincs::{generate_keypair_from_seed, sphincs_sign, SphincsVariant};
use dsm::economic::admission::{
    dsm_economic_operation_id, dsm_operation_digest, PendingAdmissionKind, PendingEconomicAdmission,
};
use dsm::economic::authority_evidence::authority_evidence_addr;
use dsm::economic::claim::{AdmissionSubstrate, EconomicAdmissionManifest, EconomicRootClaimBody};
use dsm::economic::claim_envelope::sign_economic_root_claim;
use dsm::economic::credit::{CreditSource, CreditSourceGenesisRelease};
use dsm::economic::keys::balance_key;
use dsm::economic::lineage::{AcceptedClaim, ValidatedEconomicRoot};
use dsm::economic::mutation::EconomicLeafMutation;
use dsm::economic::native_reserve::{
    release_evidence_addr, sign_release, NativeReserveReleaseBody, NativeReserveState, ReleaseSource,
    ReserveLineage, ERA_FAUCET_PAYOUT,
};
use dsm::economic::peer_acceptance::acceptance_evidence_addr;
use dsm::economic::peer_lineage::{
    peer_root_at, ConditionalPositionResolver, OfflineRecords, PeerEvidenceFetcher, PeerOfflineAccount,
};
use dsm::economic::provenance::{PeerLineageFailure, ReserveReleaseWin};
use dsm::economic::register::{pinned_root_register_members, resolve_root_register_profile, RootCell};
use dsm::economic::state::{EconomicBalanceState, EconomicLeafState, EconomicTokenCreationState};
use dsm::economic::successor_evidence::{sign_dsm_successor_evidence, successor_evidence_addr};
use dsm::economic::token_policy::{
    ALLOWLIST_KIND_INLINE, ALLOWLIST_KIND_NONE, POLICY_FLAG_ALLOWLIST, POLICY_FLAG_BURN,
    POLICY_FLAG_TRANSFERABLE,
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
use dsm::storage_object::{immutable_inner, MAX_IMMUTABLE_PAYLOAD_BYTES};
use dsm::types::device_state::{
    relationship_chain_tip_v2, AdvanceOutcome, BalanceDelta, BalanceDirection, DeviceState,
    RelationshipChainState,
};
use dsm::types::operations::{Operation, TransactionMode, TransferTerms};
use dsm::types::proto;
use dsm::types::receipt_types::{
    compute_receipt_b_canonical_target, compute_receipt_challenge_response_target,
    DeviceTreeAcceptanceCommitment, StitchedReceiptV2,
};
use dsm::types::token_types::Balance;

const NETWORK: &[u8] = b"dsm-testnet";

/// The length of an SPX256f signature, which successor evidence carries.
const SPX_SIGNATURE_BYTES: usize = 49_856;

/// The store's cap on one immutable payload: an anchored policy and successor evidence alike.
const CAP: usize = MAX_IMMUTABLE_PAYLOAD_BYTES;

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
    /// The release rule's code: 0 (all at creation) writes the creator, the threshold and the signers; any other
    /// code (1 is Faucet) writes none of them, as a network-anchored policy carries none.
    rule: u8,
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
            rule: 0,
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
            u16::try_from(n).map(u16::to_be_bytes).map_err(|e| format!("{what}: {e}"))
        };
        let mut b = vec![3, 0, 0, self.flags, self.rule];
        if self.rule == 0 {
            b.extend_from_slice(&self.creator.0);
            b.extend_from_slice(&self.creator.1);
            b.push(self.threshold);
            b.push(u8::try_from(self.signers.len()).map_err(why("the signer count"))?);
            for key in &self.signers {
                b.extend_from_slice(&u16_of(key.len(), "a signer key's length")?);
                b.extend_from_slice(key);
            }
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
        Ok(proto::TokenPolicyV3 { policy_bytes: self.blob()? }.encode_to_vec())
    }
}

/// A token as an operation names it: its policy commit, the policy bytes it carries, its id.
#[derive(Clone)]
struct Token {
    commit: [u8; 32],
    policy: Vec<u8>,
    id: Vec<u8>,
}

impl Token {
    /// The token whose policy is `policy`, its commit the policy's hash.
    fn of(policy: Vec<u8>, id: &str) -> Self {
        Self {
            commit: domain_hash_bytes(TAG_DSM_POLICY, &policy),
            policy,
            id: id.as_bytes().to_vec(),
        }
    }

    fn era() -> Self {
        Self {
            commit: era(),
            policy: dsm::core::token::era_policy::era_policy_bytes().to_vec(),
            id: b"ERA".to_vec(),
        }
    }
}

/// Text of exactly `len` bytes: `prefix`, then `cycle`'s characters in turn while at least twelve bytes remain, then
/// `finish` closing it exactly (two-byte characters, and one three-byte one when an odd count remains), or one-byte
/// ones when `finish` is `None`.
fn text_of(prefix: &str, cycle: &[char], len: usize, finish: Option<(char, char)>) -> Result<String, String> {
    let mut s = prefix.to_string();
    let mut at = 0usize;
    while len.checked_sub(s.len()).ok_or("the prefix is past the length")? >= 12 {
        s.push(cycle[at % cycle.len()]);
        at += 1;
    }
    let mut left = len - s.len();
    match finish {
        None => s.extend(std::iter::repeat_n('a', left)),
        Some((two, three)) => {
            if left % 2 == 1 {
                s.push(three);
                left -= 3;
            }
            s.extend(std::iter::repeat_n(two, left / 2));
        }
    }
    if s.len() != len {
        return Err(format!("text of {} bytes, not {len}", s.len()));
    }
    Ok(s)
}

/// The varint length of `n`, as prost writes a length.
fn varint_len(n: usize) -> usize {
    prost::encoding::encoded_len_varint(n as u64)
}

/// `base` with an INLINE allowlist and description padding sized so its `TokenPolicyV3` bytes are exactly `target`
/// long: as many 32-byte ids as fit, `late` second to last, the rest as ASCII description bytes.
fn policy_of_len(base: &Spec, late: [u8; 32], target: usize) -> Result<Vec<u8>, String> {
    let blob_len = (1..=5)
        .map(|v| target.saturating_sub(1 + v))
        .find(|&b| 1 + varint_len(b) + b == target)
        .ok_or_else(|| format!("no blob length wraps to {target}"))?;
    let mut spec = base.clone();
    spec.flags |= POLICY_FLAG_ALLOWLIST;
    spec.allowlist = Some(Vec::new());
    spec.description = Vec::new();
    let fixed = spec.blob()?.len();
    let room = blob_len.checked_sub(fixed).ok_or("the fixed fields are past the target")?;
    let (count, pad) = (room / 32, room % 32);
    if count < 2 {
        return Err("room for fewer than two ids".into());
    }
    let ids = (0..count)
        .map(|i| {
            if i == count - 2 {
                late
            } else {
                let mut id = [0xA7; 32];
                id[..8].copy_from_slice(&(i as u64).to_be_bytes());
                id
            }
        })
        .collect();
    spec.allowlist = Some(ids);
    spec.description = vec![b'p'; pad];
    let policy = spec.policy()?;
    if policy.len() != target {
        return Err(format!("a policy of {} bytes, not {target}", policy.len()));
    }
    Ok(policy)
}

/// The most signer keys a policy names (`token_policy.rs` `MAX_POLICY_SIGNERS`).
const MAX_SIGNERS: usize = 16;

/// `base` with sixteen signer keys (threshold 16) and no allowlist, sized so its `TokenPolicyV3` bytes are exactly
/// `target` long: the room shared out as evenly as it goes (lengths differing by at most one, the longer keys
/// first), each key at most a u16 length, key `i` opening with the byte `i` so no two are alike; whatever room the
/// keys cannot hold goes to ASCII description bytes. Returns the policy and its key lengths.
fn policy_of_keys(base: &Spec, target: usize) -> Result<(Vec<u8>, Vec<usize>), String> {
    let blob_len = (1..=5)
        .map(|v| target.saturating_sub(1 + v))
        .find(|&b| 1 + varint_len(b) + b == target)
        .ok_or_else(|| format!("no blob length wraps to {target}"))?;
    let mut spec = base.clone();
    spec.flags &= !POLICY_FLAG_ALLOWLIST;
    spec.allowlist = None;
    spec.description = Vec::new();
    spec.threshold = MAX_SIGNERS as u8;
    spec.signers = vec![Vec::new(); MAX_SIGNERS];
    let fixed = spec.blob()?.len();
    let room = blob_len.checked_sub(fixed).ok_or("the fixed fields are past the target")?;
    let keys_room = room.min(MAX_SIGNERS * usize::from(u16::MAX));
    let (each, extra) = (keys_room / MAX_SIGNERS, keys_room % MAX_SIGNERS);
    let lens: Vec<usize> = (0..MAX_SIGNERS).map(|i| each + usize::from(i < extra)).collect();
    spec.signers = lens
        .iter()
        .enumerate()
        .map(|(i, &len)| {
            let mut key = vec![0x4B; len];
            key[0] = i as u8;
            key
        })
        .collect();
    spec.description = vec![b'p'; room - keys_room];
    let policy = spec.policy()?;
    if policy.len() != target {
        return Err(format!("a policy of {} bytes, not {target}", policy.len()));
    }
    Ok((policy, lens))
}

// ── Operations ──────────────────────────────────────────────────────────────

/// An unsigned online transfer of `amount` of `token` to `to`, a device and its genesis.
fn transfer(to: (&[u8; 32], &[u8; 32]), amount: u64, token: &Token, nonce: u8) -> Operation {
    Operation::Transfer {
        to_device_id: to.0.to_vec(),
        to_genesis: *to.1,
        amount: Balance::amount(amount),
        policy_commit: token.commit,
        token_policy: token.policy.clone(),
        terms_commitment: TransferTerms {
            token_id: token.id.clone(),
            nonce: vec![nonce; 32],
            mode: TransactionMode::Unilateral,
            memo: String::new(),
            salt: vec![0x5A; 32],
        }
        .commitment(),
        signature: Vec::new(),
        authority_policy: None,
    }
}

fn burn(amount: u64, token: &Token, message: &str) -> Operation {
    Operation::Burn {
        amount: Balance::amount(amount),
        token_id: token.id.clone(),
        policy_commit: token.commit,
        token_policy: token.policy.clone(),
        message: message.to_string(),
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

    /// The length of the evidence Core's producer writes for an operation of `operation_len` bytes on this substrate:
    /// prost's encoding, with a signature of SPX256f's length.
    fn evidence_len(&self, operation_len: usize) -> usize {
        proto::DsmSuccessorEvidenceV1 {
            rel_key: self.rel_key.to_vec(),
            embedded_parent: self.embedded_parent.to_vec(),
            counterparty_devid: self.counterparty.to_vec(),
            operation_bytes: vec![0; operation_len],
            entropy: self.entropy.clone(),
            encapsulated_entropy: self.encapsulated.clone(),
            c_dsm_plus: vec![0; 32],
            sigma_dsm: vec![0; SPX_SIGNATURE_BYTES],
        }
        .encoded_len()
    }
}

/// A length that makes `len(n)` exactly `target`, from the first guess `n`: `len` grows by one with `n` except where
/// a varint widens, so a few corrections settle it.
fn fill(target: usize, mut n: usize, len: impl Fn(usize) -> Result<usize, String>) -> Result<usize, String> {
    for _ in 0..8 {
        let at = len(n)?;
        if at == target {
            return Ok(n);
        }
        n = if at < target { n + (target - at) } else { n - (at - target) };
    }
    Err(format!("no length fills the evidence to {target}"))
}

/// One leaf a write set moves: its key, its states before and after, and whether it is the credit a genesis release
/// funds.
struct Leaf {
    key: [u8; 32],
    pre: Option<EconomicLeafState>,
    post: Option<EconomicLeafState>,
    genesis_release: bool,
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
/// siblings from the tree with the ones before it applied.
fn by_the_producers_rule(
    tree: &mut EconomicSmt,
    mut leaves: Vec<Leaf>,
) -> Result<(Vec<EconomicLeafMutation>, Vec<CreditSource>, [u8; 32], [u8; 32]), String> {
    let pre_root = tree.root();
    leaves.sort_by_key(|l| l.key);
    let mut mutations = Vec::new();
    let mut sources = Vec::new();
    for (index, leaf) in leaves.into_iter().enumerate() {
        let siblings = tree.siblings(&leaf.key).to_vec();
        let mutation =
            EconomicLeafMutation::new(leaf.pre, leaf.post.clone(), siblings).map_err(why("a mutation"))?;
        match &leaf.post {
            Some(state) => tree.insert(leaf.key, state.leaf_value().map_err(why("a leaf value"))?),
            None => tree.remove(&leaf.key),
        }
        if leaf.genesis_release {
            sources.push(CreditSource::GenesisRelease(CreditSourceGenesisRelease {
                credit_mutation_index: u32::try_from(index).map_err(why("a mutation index"))?,
            }));
        }
        mutations.push(mutation);
    }
    Ok((mutations, sources, pre_root, tree.root()))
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
        Ok(Leaf { key, pre, post: balance(policy_commit, after)?, genesis_release: false })
    }

    /// The leaves of a creation of `supply` under `policy_commit` paying `fee` ERA: the fee debit, the creation
    /// record from zero, and the genesis release's credit.
    fn creation_leaves(&self, fee: u64, policy_commit: [u8; 32], supply: u64) -> Result<Vec<Leaf>, String> {
        let (g, d) = (&self.id.genesis, &self.id.devid);
        let record = EconomicLeafState::TokenCreation(EconomicTokenCreationState { policy_commit });
        let have = self.balances.get(&policy_commit).copied().unwrap_or(0);
        Ok(vec![
            self.debit_leaf(era(), fee)?,
            Leaf { key: record.leaf_key(g, d), pre: None, post: Some(record), genesis_release: false },
            Leaf {
                key: balance_key(g, d, &policy_commit),
                pre: balance(policy_commit, have)?,
                post: balance(policy_commit, have.checked_add(supply).ok_or("a credit past u64")?)?,
                genesis_release: true,
            },
        ])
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
            RootCell::new(&g, &dev, position, &self.root, &register_members()?, &canonical_set_id()?)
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
        self.admit(world, &operation.to_bytes(), Plan::Producer(operation, facts), substrate)
    }

    /// `operation` claimed at the reserve's next generation over `world`'s releases, at this trader's next position,
    /// on `substrate`: the release signed once, the step admitted, both published.
    fn claims_the_faucet(
        &mut self,
        world: &mut World,
        operation: &Operation,
        substrate: &Substrate,
    ) -> Result<Admitted, String> {
        let mut lineage =
            ReserveLineage::from_genesis(&reserve_genesis()?).map_err(|e| e.to_string())?;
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
/// countersignature over the pair of B's own successor on `b_substrate`, which carries `signed`.
fn acceptance_bundle(
    a: &Ident,
    b: &Ident,
    outcome: &AdvanceOutcome,
    signed: &Operation,
    unsigned: &Operation,
    b_substrate: &Substrate,
    ek_seeds: (u8, u8),
) -> Result<Vec<u8>, String> {
    let mut receipt = StitchedReceiptV2::of_step(
        a.genesis,
        a.devid,
        b.devid,
        outcome,
        None,
        &DeviceTreeAcceptanceCommitment::from_root(DeviceTree::single(a.devid).root()),
    )
    .map_err(why("the receipt"))?;
    if receipt.child_tip != Substrate::of(&outcome.new_chain_state).tip(&signed.to_bytes()) {
        return Err("the receipt is not of the step admitted".into());
    }
    let ek_a = generate_keypair_from_seed(SphincsVariant::SPX256f, &[ek_seeds.0; 32]).map_err(why("EK_A"))?;
    let ek_b = generate_keypair_from_seed(SphincsVariant::SPX256f, &[ek_seeds.1; 32]).map_err(why("EK_B"))?;
    let parent_tip = receipt.parent_tip;
    receipt.ek_pk_a = ek_a.public_key.clone();
    receipt.ek_cert_a =
        sign_ek_cert(&a.sk, &ek_a.public_key, &parent_tip).map_err(why("A certifies its EK"))?;
    let commitment = receipt.compute_commitment().map_err(why("the receipt's commitment"))?;
    receipt.sig_a = sphincs_sign(
        &ek_a.secret_key,
        &compute_receipt_challenge_response_target(&commitment, &commitment),
    )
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
        receipt_evidence_digest_a: domain_hash_bytes(
            dsm::common::domain_tags::TAG_DSM_RECEIPT_EVIDENCE_A,
            &evidence_a,
        )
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

impl Book {
    /// Core's verdict on `step` of `id`, from the parent its claim names.
    fn check(&mut self, id: &Ident, step: &Admitted) -> String {
        core_verdict(&self.world, id, step.position, &step.root)
    }

    /// Row `row` of `kind`: the step's fields, Core's verdict, and `policy` with its commit where the row names one.
    fn row(
        &mut self,
        row: &str,
        kind: &str,
        id: &Ident,
        step: &Admitted,
        verdict: &str,
        policy: Option<(&[u8], &[u8; 32])>,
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
        if let Some((bytes, commit)) = policy {
            put("policy", bytes)?;
            put("policy_commit", commit)?;
        }
        self.names.push(row.to_string());
        self.summary.push(format!(
            "{row:<18} {kind:<7} at {:>2}  successor {:>9}  witness {:>6}  policy {:>9}  {verdict}",
            step.position,
            step.successor.len(),
            step.witness.len(),
            policy.map_or(0, |(bytes, _)| bytes.len()),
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
        policy: Option<(&[u8], &[u8; 32])>,
    ) -> Result<(), String> {
        let verdict = self.check(id, step);
        if verdict != "accepted" {
            return Err(format!("{row}: Core gives {verdict}"));
        }
        self.row(row, kind, id, step, &verdict, policy)
    }

    /// A refused step: checked from the parent its claim names, which stays the trader's state, its claim taken off
    /// the root cell so the next refused step at that position is the one the cell holds; refused with words
    /// holding `expect`.
    #[allow(clippy::too_many_arguments)]
    fn refused(
        &mut self,
        row: &str,
        kind: &str,
        trader: &mut Trader,
        saved: Saved,
        step: &Admitted,
        policy: (&[u8], &[u8; 32]),
        expect: &str,
    ) -> Result<(), String> {
        let verdict = self.check(&trader.id, step);
        self.world.cells.pop();
        trader.restore(saved);
        if !verdict.starts_with("refused: ") || !verdict.contains(expect) {
            self.mismatches.push(format!("{row}: Core gives {verdict}, not a refusal for {expect:?}"));
        }
        self.row(row, kind, &trader.id, step, &verdict, Some(policy))
    }

    /// The credit fields of row `row`: the payer row, the acceptance bundle, and every object the check read.
    fn credit_fields(&mut self, row: &str, payer: &str, bundle: &[u8]) -> Result<(), String> {
        let mut objects: Vec<Served> = Vec::new();
        for object in self.world.served.borrow().iter() {
            if !objects.contains(object) {
                objects.push(object.clone());
            }
        }
        put(&mut self.out, &format!("{row}_payer"), payer.as_bytes())?;
        put(&mut self.out, &format!("{row}_acceptance"), bundle)?;
        let count = u64::try_from(objects.len()).map_err(why("the object count"))?;
        put(&mut self.out, &format!("{row}_objects"), &count.to_be_bytes())?;
        for (i, (namespace, addr, bytes)) in objects.iter().enumerate() {
            put(&mut self.out, &format!("{row}_obj{i}_ns"), namespace)?;
            put(&mut self.out, &format!("{row}_obj{i}_addr"), addr)?;
            put(&mut self.out, &format!("{row}_obj{i}_bytes"), bytes)?;
        }
        if let Some(line) = self.summary.last_mut() {
            line.push_str(&format!(
                "  objects {count}, bundle {}, {} bytes read",
                bundle.len(),
                objects.iter().map(|(_, _, b)| b.len()).sum::<usize>()
            ));
        }
        Ok(())
    }

    /// A register's faucet claim on a plain substrate, accepted and written as `row`.
    fn faucet(&mut self, row: &str, trader: &mut Trader) -> Result<(), String> {
        let claim = next_faucet_claim(&self.world)?;
        let step = trader.claims_the_faucet(&mut self.world, &claim, &Substrate::plain())?;
        self.accepted(row, "faucet", &trader.id, &step, None)
    }

    /// `trader` creates the token of `policy`, anchored, with Core's producer: accepted and written as `row`.
    fn creates(&mut self, row: &str, trader: &mut Trader, policy: &[u8], ticker: &str, supply: u64) -> Result<Token, String> {
        let token = Token::of(policy.to_vec(), ticker);
        self.world.policies.insert(token.commit, token.policy.clone());
        let op = trader.id.signs(&create(ticker, supply, token.commit, dsm::core::token::TOKEN_CREATION_FEE_ERA))?;
        let step = trader.admit_op(&mut self.world, &op, CreditSourceFacts::GenesisRelease, &Substrate::plain())?;
        self.accepted(row, "create", &trader.id, &step, Some((policy, &token.commit)))?;
        Ok(token)
    }
}

/// Every token step and refusal named in the module doc, each with Core's verdict from the parent its claim names.
#[test]
fn core_gives_its_verdicts_on_token_steps() -> Result<(), String> {
    const T_SUPPLY: u64 = 1_000_000;
    let fee = dsm::core::token::TOKEN_CREATION_FEE_ERA;
    let mut book = Book::default();

    // ERA's own policy: burn set.
    let era_policy = dsm::economic::token_policy::parse_token_policy(&Token::era().policy)
        .map_err(why("ERA's policy"))?;
    assert!(era_policy.burn_enabled, "ERA's policy sets burn");

    // ── A, through its device chain, and B ──
    let mut a = Trader::new(ident(0xA1)?);
    let mut b = Trader::new(ident(0xB2)?);
    let (a_dev, b_dev) = (a.id.devid, b.id.devid);
    let a_self = compute_smt_key(&a_dev, &a_dev);
    let a_to_b = compute_smt_key(&a_dev, &b_dev);
    let delta = |policy_commit: [u8; 32], direction: BalanceDirection, amount: u64| BalanceDelta {
        policy_commit,
        direction,
        amount,
    };

    // a1: the faucet claim, prepared on A's head and advanced.
    let claim = next_faucet_claim(&book.world)?;
    let prepared = PendingEconomicAdmission::prepared(
        PendingAdmissionKind::DsmBacked,
        1,
        empty_economic_root(),
        dsm_operation_digest(&claim.to_bytes()),
    );
    let claimed = DeviceState::genesis_head(a.id.genesis, a_dev, a.id.pk.clone())
        .with_pending_economic_admission(Some(prepared))
        .advance(a_self, a_dev, claim.clone(), &[delta(era(), BalanceDirection::Credit, ERA_FAUCET_PAYOUT)], None)
        .map_err(why("A's claim advances"))?;
    let a1 = a.claims_the_faucet(&mut book.world, &claim, &Substrate::of(&claimed.new_chain_state))?;
    book.accepted("a1", "faucet", &a.id, &a1, None)?;

    // a2: A creates T. The producer's write set, and the same leaves by the producer's rule, agree.
    let t = Token::of(Spec::plain(&a.id, POLICY_FLAG_BURN | POLICY_FLAG_TRANSFERABLE, "TKN", T_SUPPLY.into()).policy()?, "TKN");
    book.world.policies.insert(t.commit, t.policy.clone());
    let create_t = a.id.signs(&create("TKN", T_SUPPLY, t.commit, fee))?;
    let created = claimed
        .new_device_state
        .with_pending_economic_admission(None)
        .advance(
            a_self,
            a_dev,
            create_t.clone(),
            &[delta(era(), BalanceDirection::Debit, fee), delta(t.commit, BalanceDirection::Credit, T_SUPPLY)],
            None,
        )
        .map_err(why("A's creation advances"))?;
    let by_rule = by_the_producers_rule(&mut a.tree.clone(), a.creation_leaves(fee, t.commit, T_SUPPLY)?)?;
    let a2 = a.admit_op(&mut book.world, &create_t, CreditSourceFacts::GenesisRelease, &Substrate::of(&created.new_chain_state))?;
    let a2_witness = dsm::economic::decode::decode_transition_witness(&a2.witness).map_err(why("a2's witness"))?;
    assert_eq!(a2_witness.mutations, by_rule.0, "the producer's rule builds a2's mutations");
    assert_eq!(a2_witness.credit_sources, by_rule.1, "and its credit source");
    book.accepted("a2", "create", &a.id, &a2, Some((&t.policy, &t.commit)))?;

    // a3: 25 T to B, signed, on A's relationship with B.
    let unsigned_t = transfer((&b_dev, &b.id.genesis), 25, &t, 9);
    let signed_t = a.id.signs(&unsigned_t)?;
    let sent_t = created
        .new_device_state
        .relationship_established_by_fixture(b_dev)
        .map_err(why("A's relationship with B"))?
        .advance(a_to_b, b_dev, signed_t.clone(), &[delta(t.commit, BalanceDirection::Debit, 25)], None)
        .map_err(why("A's transfer of T advances"))?;
    let a3 = a.admit_op(&mut book.world, &signed_t, CreditSourceFacts::None, &Substrate::of(&sent_t.new_chain_state))?;
    book.accepted("a3", "debit", &a.id, &a3, Some((&t.policy, &t.commit)))?;

    // a4: A burns 5 T. The producer's write set, and the debit leaf by the producer's rule, agree.
    let burn_t = burn(5, &t, "five burnt");
    let burnt_t = sent_t
        .new_device_state
        .advance(a_self, a_dev, burn_t.clone(), &[delta(t.commit, BalanceDirection::Debit, 5)], None)
        .map_err(why("A's burn of T advances"))?;
    let by_rule = by_the_producers_rule(&mut a.tree.clone(), vec![a.debit_leaf(t.commit, 5)?])?;
    let a4 = a.admit_op(&mut book.world, &burn_t, CreditSourceFacts::None, &Substrate::of(&burnt_t.new_chain_state))?;
    let a4_witness = dsm::economic::decode::decode_transition_witness(&a4.witness).map_err(why("a4's witness"))?;
    assert_eq!(a4_witness.mutations, by_rule.0, "the producer's rule builds a4's mutations");
    book.accepted("a4", "burn", &a.id, &a4, Some((&t.policy, &t.commit)))?;

    // a5: 10 ERA to B, the next step of the same relationship.
    let era_token = Token::era();
    let unsigned_e = transfer((&b_dev, &b.id.genesis), 10, &era_token, 10);
    let signed_e = a.id.signs(&unsigned_e)?;
    let sent_e = burnt_t
        .new_device_state
        .advance(a_to_b, b_dev, signed_e.clone(), &[delta(era(), BalanceDirection::Debit, 10)], None)
        .map_err(why("A's transfer of ERA advances"))?;
    let a5 = a.admit_op(&mut book.world, &signed_e, CreditSourceFacts::None, &Substrate::of(&sent_e.new_chain_state))?;
    book.accepted("a5", "debit", &a.id, &a5, Some((&era_token.policy, &era_token.commit)))?;

    // a6: A burns 3 ERA, Core's verdict recorded whatever it is.
    let burn_e = burn(3, &era_token, "three burnt");
    let burnt_e = sent_e
        .new_device_state
        .advance(a_self, a_dev, burn_e.clone(), &[delta(era(), BalanceDirection::Debit, 3)], None)
        .map_err(why("A's burn of ERA advances"))?;
    let a6 = a.admit_op(&mut book.world, &burn_e, CreditSourceFacts::None, &Substrate::of(&burnt_e.new_chain_state))?;
    let a6_verdict = book.check(&a.id, &a6);
    book.row("a6", "burn", &a.id, &a6, &a6_verdict, Some((&era_token.policy, &era_token.commit)))?;

    // b1, then B's credits of a3 and a5.
    book.faucet("b1", &mut b)?;
    let b_side = |embedded_parent: [u8; 32], entropy: u8| Substrate {
        rel_key: compute_smt_key(&b_dev, &a_dev),
        embedded_parent,
        counterparty: a_dev,
        entropy: vec![entropy; 32],
        encapsulated: None,
    };
    let credit_facts = |position: u64, bundle: &[u8]| CreditSourceFacts::PeerDebit {
        peer_genesis: a.id.genesis,
        peer_devid: a_dev,
        peer_economic_position: position,
        peer_debit_mutation_index: 0,
        acceptance_evidence_addr: acceptance_evidence_addr(bundle),
    };
    let b2_side = b_side([0xBE; 32], 0xB3);
    let bundle_t = acceptance_bundle(&a.id, &b.id, &sent_t, &signed_t, &unsigned_t, &b2_side, (0xEA, 0xEB))?;
    book.world.objects.insert(acceptance_evidence_addr(&bundle_t), bundle_t.clone());
    let b2 = b.admit_op(&mut book.world, &signed_t, credit_facts(a3.position, &bundle_t), &b2_side)?;
    book.accepted("b2", "credit", &b.id, &b2, Some((&t.policy, &t.commit)))?;
    book.credit_fields("b2", "a3", &bundle_t)?;

    let b3_side = b_side(b2_side.tip(&signed_t.to_bytes()), 0xB4);
    let bundle_e = acceptance_bundle(&a.id, &b.id, &sent_e, &signed_e, &unsigned_e, &b3_side, (0xEC, 0xED))?;
    book.world.objects.insert(acceptance_evidence_addr(&bundle_e), bundle_e.clone());
    let b3 = b.admit_op(&mut book.world, &signed_e, credit_facts(a5.position, &bundle_e), &b3_side)?;
    book.accepted("b3", "credit", &b.id, &b3, Some((&era_token.policy, &era_token.commit)))?;
    book.credit_fields("b3", "a5", &bundle_e)?;

    // b4: B sends 7 T, which it holds by credit, back to A.
    let send_back = b.id.signs(&transfer((&a_dev, &a.id.genesis), 7, &t, 11))?;
    let b4 = b.admit_op(&mut book.world, &send_back, CreditSourceFacts::None, &Substrate::plain())?;
    book.accepted("b4", "debit", &b.id, &b4, Some((&t.policy, &t.commit)))?;

    // ── C: a text-heavy policy ──
    let mut c = Trader::new(ident(0xC3)?);
    book.faucet("c1", &mut c)?;
    let boundaries = [
        'A', '\u{7F}', '\u{80}', '\u{7FF}', '\u{800}', '\u{D7FF}', '\u{E000}', '\u{FFFF}', '\u{10000}',
        '\u{10FFFF}', 'z', '\u{E9}', '\u{4E2D}', '\u{1F600}',
    ];
    let w_spec = Spec {
        flags: POLICY_FLAG_BURN | POLICY_FLAG_TRANSFERABLE | POLICY_FLAG_ALLOWLIST,
        rule: 0,
        creator: (c.id.genesis, c.id.devid),
        threshold: 16,
        signers: (0u8..16)
            .map(|i| {
                let mut key = vec![0x5C; 64];
                key[63] = i;
                key
            })
            .collect(),
        ticker: ('\u{1F600}'..='\u{1F607}').collect::<String>().into_bytes(),
        alias: text_of(
            "\u{3000}\u{A0}\u{2028}  ",
            &['\u{E9}', '\u{4E2D}', '\u{1F600}', '\u{416}', '\u{FFFD}', '\u{10FFFF}'],
            65_535,
            Some(('\u{E9}', '\u{4E2D}')),
        )?
        .into_bytes(),
        decimals: 8,
        supply: 21_000_000,
        description: text_of("", &boundaries, 65_535, None)?.into_bytes(),
        icon: text_of("https://", &boundaries[2..], 65_535, None)?.into_bytes(),
        allowlist: Some(vec![[0x01; 32], c.id.devid, [0x03; 32], [0x04; 32]]),
        trailing: Vec::new(),
    };
    assert_eq!(w_spec.ticker.len(), 32);
    let w_policy = w_spec.policy()?;
    let w_parsed = dsm::economic::token_policy::parse_token_policy(&w_policy).map_err(why("W's policy"))?;
    assert_eq!(w_parsed.ticker.chars().count(), 8);
    let w = book.creates("c2", &mut c, &w_policy, "WWW", 21_000_000)?;
    let send_w = c.id.signs(&transfer((&b_dev, &b.id.genesis), 1_000, &w, 12))?;
    let c3 = c.admit_op(&mut book.world, &send_w, CreditSourceFacts::None, &Substrate::plain())?;
    book.accepted("c3", "debit", &c.id, &c3, Some((&w.policy, &w.commit)))?;

    // ── D: policies at the store's cap ──
    let mut d = Trader::new(ident(0xD4)?);
    book.faucet("d1", &mut d)?;
    let x_base = Spec::plain(&d.id, POLICY_FLAG_BURN | POLICY_FLAG_TRANSFERABLE, "XXX", 1_000_000);
    let x_policy = policy_of_len(&x_base, d.id.devid, CAP)?;
    let x_parsed = dsm::economic::token_policy::parse_token_policy(&x_policy).map_err(why("X's policy"))?;
    let x_ids = x_parsed.allowlist_device_ids.len();
    assert_eq!(x_parsed.allowlist_device_ids.iter().position(|id| *id == d.id.devid), Some(x_ids - 2));
    println!("X: {} policy bytes, {x_ids} allowlist ids, {} description bytes", x_policy.len(), x_parsed.description.map_or(0, |t| t.len()));
    book.creates("d2", &mut d, &x_policy, "XXX", 1_000_000)?;
    let y_base = Spec::plain(&d.id, POLICY_FLAG_BURN | POLICY_FLAG_TRANSFERABLE, "YYY", 1_000_000);
    let to_far = ([0x33; 32], [0x6E; 32]);
    let d4_len = |policy_len: usize| -> Result<usize, String> {
        let y = Token::of(policy_of_len(&y_base, d.id.devid, policy_len)?, "YYY");
        Ok(Substrate::plain().evidence_len(transfer((&to_far.0, &to_far.1), 10, &y, 13).to_bytes().len()))
    };
    // First guess: the cap less the evidence's signature.
    let y_len = fill(CAP, CAP - SPX_SIGNATURE_BYTES, d4_len)?;
    let y_policy = policy_of_len(&y_base, d.id.devid, y_len)?;
    let y_parsed = dsm::economic::token_policy::parse_token_policy(&y_policy).map_err(why("Y's policy"))?;
    println!("Y: {} policy bytes, {} allowlist ids, {} description bytes", y_policy.len(), y_parsed.allowlist_device_ids.len(), y_parsed.description.map_or(0, |t| t.len()));
    let y = book.creates("d3", &mut d, &y_policy, "YYY", 1_000_000)?;
    let send_y = transfer((&to_far.0, &to_far.1), 10, &y, 13);
    let d4 = d.admit_op(&mut book.world, &send_y, CreditSourceFacts::None, &Substrate::plain())?;
    assert_eq!(d4.successor.len(), CAP, "d4's evidence is at the cap");
    book.accepted("d4", "debit", &d.id, &d4, Some((&y.policy, &y.commit)))?;

    // ── E: refusals from real tokens ──
    let mut e = Trader::new(ident(0xE5)?);
    book.faucet("e1", &mut e)?;
    let nt_policy = Spec::plain(&e.id, POLICY_FLAG_BURN, "NTT", 1_000).policy()?;
    let nt = book.creates("e2", &mut e, &nt_policy, "NTT", 1_000)?;
    let nb_policy = Spec::plain(&e.id, POLICY_FLAG_TRANSFERABLE, "NBB", 1_000).policy()?;
    let nb = book.creates("e3", &mut e, &nb_policy, "NBB", 1_000)?;
    let to_c = (c.id.devid, c.id.genesis);

    // r_nontransferable: the debit by the producer's rule (the producer refuses the transfer).
    let saved = e.save();
    let op = e.id.signs(&transfer((&to_c.0, &to_c.1), 10, &nt, 20))?;
    let leaf = e.debit_leaf(nt.commit, 10)?;
    let step = e.admit(&mut book.world, &op.to_bytes(), Plan::Hand(vec![leaf]), &Substrate::plain())?;
    book.refused("r_nontransferable", "debit", &mut e, saved, &step, (&nt.policy, &nt.commit), "does not let it move between holders")?;

    // r_noburn.
    let saved = e.save();
    let op = burn(10, &nb, "burn what cannot burn");
    let leaf = e.debit_leaf(nb.commit, 10)?;
    let step = e.admit(&mut book.world, &op.to_bytes(), Plan::Hand(vec![leaf]), &Substrate::plain())?;
    book.refused("r_noburn", "burn", &mut e, saved, &step, (&nb.policy, &nb.commit), "does not let it be burned")?;

    // r_fee: 999, debited as the operation names it.
    let saved = e.save();
    let f1 = Token::of(Spec::plain(&e.id, POLICY_FLAG_TRANSFERABLE, "FEE", 1_000).policy()?, "FEE");
    book.world.policies.insert(f1.commit, f1.policy.clone());
    let op = e.id.signs(&create("FEE", 1_000, f1.commit, fee - 1))?;
    let leaves = e.creation_leaves(fee - 1, f1.commit, 1_000)?;
    let step = e.admit(&mut book.world, &op.to_bytes(), Plan::Hand(leaves), &Substrate::plain())?;
    book.refused("r_fee", "create", &mut e, saved, &step, (&f1.policy, &f1.commit), "creation fee of 1000 ERA base units, not 999")?;

    // r_creator, r_allowlist, r_supply, r_supply_u64: Core's producer builds each; Core's check refuses.
    let other_creator = Spec { creator: (a.id.genesis, a.id.devid), ..Spec::plain(&e.id, POLICY_FLAG_TRANSFERABLE, "CRE", 1_000) };
    let not_listed = Spec {
        flags: POLICY_FLAG_TRANSFERABLE | POLICY_FLAG_ALLOWLIST,
        allowlist: Some(vec![[0x01; 32], [0x02; 32]]),
        ..Spec::plain(&e.id, POLICY_FLAG_TRANSFERABLE, "ALW", 1_000)
    };
    let past_u64 = Spec::plain(&e.id, POLICY_FLAG_TRANSFERABLE, "BIG", u128::from(u64::MAX) + 1);
    let creations: [(&str, Spec, &str, u64, &str); 4] = [
        ("r_creator", other_creator, "CRE", 1_000, "names another creator"),
        ("r_allowlist", not_listed, "ALW", 1_000, "allowlist does not name its creator"),
        ("r_supply", Spec::plain(&e.id, POLICY_FLAG_TRANSFERABLE, "SUP", 1_000_000), "SUP", 1_000_001, "the source funds 1000000 but the credit adds 1000001"),
        ("r_supply_u64", past_u64, "BIG", u64::MAX, "exceeds what one balance can hold"),
    ];
    for (row, spec, ticker, supply, expect) in creations {
        let saved = e.save();
        let token = Token::of(spec.policy()?, ticker);
        book.world.policies.insert(token.commit, token.policy.clone());
        let op = e.id.signs(&create(ticker, supply, token.commit, fee))?;
        let step = e.admit_op(&mut book.world, &op, CreditSourceFacts::GenesisRelease, &Substrate::plain())?;
        book.refused(row, "create", &mut e, saved, &step, (&token.policy, &token.commit), expect)?;
    }

    // r_not_token: NB's commit, NT's bytes.
    let saved = e.save();
    let posing = Token { commit: nb.commit, policy: nt.policy.clone(), id: nb.id.clone() };
    let op = e.id.signs(&transfer((&to_c.0, &to_c.1), 10, &posing, 21))?;
    let leaf = e.debit_leaf(nb.commit, 10)?;
    let step = e.admit(&mut book.world, &op.to_bytes(), Plan::Hand(vec![leaf]), &Substrate::plain())?;
    book.refused("r_not_token", "debit", &mut e, saved, &step, (&posing.policy, &posing.commit), "are not the committed policy of token")?;

    // r_burn_msg: Core's encoding of the burn with its message's two bytes replaced by FF FE.
    let saved = e.save();
    let op = burn(1, &nt, "ok");
    let mut bytes = op.to_bytes();
    let at = bytes.len().checked_sub(2).ok_or("a burn shorter than its message")?;
    if &bytes[at..] != b"ok" {
        return Err("the burn's message is not its last bytes".into());
    }
    bytes[at..].copy_from_slice(&[0xFF, 0xFE]);
    let step = e.admit(&mut book.world, &bytes, Plan::Producer(&op, CreditSourceFacts::None), &Substrate::plain())?;
    book.refused("r_burn_msg", "burn", &mut e, saved, &step, (&nt.policy, &nt.commit), "operation.decode - details: invalid utf-8")?;

    // ── F: transfers whose carried policy does not parse, on a state holding each one's balance ──
    let mut f = Trader::new(ident(0xF6)?);
    let claim = next_faucet_claim(&book.world)?;
    let f1_step = f.claims_the_faucet(&mut book.world, &claim, &Substrate::plain())?;
    let verdict = core_verdict(&book.world, &f.id, 1, &f1_step.root);
    if verdict != "accepted" {
        return Err(format!("F's faucet claim: Core gives {verdict}"));
    }
    // F's faucet claim is the reserve's generation 6, the release G's claim (generation 7) extends. It is written
    // after every row, as fields `f1_*` not named in `rows`, so the rows before stay byte-identical.
    let f1_start = book.out.len();
    book.row("f1", "faucet", &f.id, &f1_step, &verdict, None)?;
    let f1_fields = book.out.split_off(f1_start);
    book.names.pop();
    book.summary.pop();
    let base = Spec::plain(&f.id, POLICY_FLAG_BURN | POLICY_FLAG_TRANSFERABLE, "BAD", 1_000);
    let wrapper = {
        let blob = base.blob()?;
        let len = blob.len();
        if len >= 128 {
            return Err("the base blob is too long for a two-byte non-minimal length".into());
        }
        let mut w = vec![0x0A, u8::try_from(len).map_err(why("the blob length"))? | 0x80, 0x00];
        w.extend_from_slice(&blob);
        w
    };
    let malformed: Vec<(&str, Vec<u8>, &str)> = vec![
        ("r_blank_alias", Spec { alias: "\u{3000} ".as_bytes().to_vec(), ..base.clone() }.policy()?, "alias is blank"),
        ("r_bad_utf8", Spec { description: b"ok\xED\xA0\x80".to_vec(), ..base.clone() }.policy()?, "not UTF-8"),
        ("r_overlong", Spec { description: b"ok\xC0\x80".to_vec(), ..base.clone() }.policy()?, "not UTF-8"),
        ("r_dup_signer", Spec { signers: vec![b"key".to_vec(), b"key".to_vec()], ..base.clone() }.policy()?, "signer twice"),
        ("r_trailing", Spec { trailing: vec![0x00], ..base.clone() }.policy()?, "trailing bytes"),
        ("r_wrapper", wrapper, "canonical encoding"),
        ("r_ticker", Spec { ticker: b"NINELONGS".to_vec(), ..base.clone() }.policy()?, "9 characters"),
    ];
    for (_, policy, _) in &malformed {
        let leaf = EconomicLeafState::Balance(
            EconomicBalanceState::new(domain_hash_bytes(TAG_DSM_POLICY, policy), 100).map_err(why("a balance"))?,
        );
        f.tree.insert(leaf.leaf_key(&f.id.genesis, &f.id.devid), leaf.leaf_value().map_err(why("a leaf value"))?);
        f.balances.insert(domain_hash_bytes(TAG_DSM_POLICY, policy), 100);
    }
    // Each transfer is built on that root and names F's faucet claim at 1 as its parent.
    f.root = f.tree.root();
    for (nonce, (row, policy, expect)) in (30u8..).zip(malformed) {
        let saved = f.save();
        let token = Token::of(policy, "BAD");
        let op = f.id.signs(&transfer((&to_c.0, &to_c.1), 10, &token, nonce))?;
        let leaf = f.debit_leaf(token.commit, 10)?;
        let step = f.admit(&mut book.world, &op.to_bytes(), Plan::Hand(vec![leaf]), &Substrate::plain())?;
        book.refused(row, "debit", &mut f, saved, &step, (&token.policy, &token.commit), expect)?;
    }

    // ── E again: creations refused by the anchored policy and by the creation record, on E's state at 3 ──
    // r_faucet_rule: a valid policy whose release rule is Faucet (no creator, no signers); Core's producer builds it.
    let saved = e.save();
    let faucet_rule = Token::of(Spec { rule: 1, ..Spec::plain(&e.id, POLICY_FLAG_TRANSFERABLE, "FCT", 1_000) }.policy()?, "FCT");
    let parsed = dsm::economic::token_policy::parse_token_policy(&faucet_rule.policy).map_err(why("the Faucet-rule policy"))?;
    assert_eq!(parsed.release, dsm::economic::token_policy::Release::Faucet);
    book.world.policies.insert(faucet_rule.commit, faucet_rule.policy.clone());
    let op = e.id.signs(&create("FCT", 1_000, faucet_rule.commit, fee))?;
    let step = e.admit_op(&mut book.world, &op, CreditSourceFacts::GenesisRelease, &Substrate::plain())?;
    book.refused("r_faucet_rule", "create", &mut e, saved, &step, (&faucet_rule.policy, &faucet_rule.commit), "does not release its supply at creation")?;

    // r_policy_hash: the commit of one valid policy, the store serving another valid policy's bytes under it.
    let saved = e.save();
    let named = Token::of(Spec::plain(&e.id, POLICY_FLAG_TRANSFERABLE, "PHA", 1_000).policy()?, "PHA");
    let served = Spec::plain(&e.id, POLICY_FLAG_TRANSFERABLE, "PHB", 1_000).policy()?;
    dsm::economic::token_policy::parse_token_policy(&served).map_err(why("the served policy"))?;
    assert_ne!(domain_hash_bytes(TAG_DSM_POLICY, &served), named.commit);
    book.world.policies.insert(named.commit, served.clone());
    let op = e.id.signs(&create("PHA", 1_000, named.commit, fee))?;
    let step = e.admit_op(&mut book.world, &op, CreditSourceFacts::GenesisRelease, &Substrate::plain())?;
    book.refused("r_policy_hash", "create", &mut e, saved, &step, (&served, &named.commit), "do not re-hash")?;

    // r_record_present, r_record_replaced: NT created again, its write set by the producer's rule, the creation
    // record's mutation claiming the record absent before (E's tree holds it), then present before and after.
    let nt_record = EconomicLeafState::TokenCreation(EconomicTokenCreationState { policy_commit: nt.commit });
    let recreations: [(&str, Option<EconomicLeafState>, &str); 2] = [
        ("r_record_present", None, "pre-state is not in the standing root"),
        ("r_record_replaced", Some(nt_record.clone()), "insert-only"),
    ];
    for (row, record_pre, expect) in recreations {
        let saved = e.save();
        let op = e.id.signs(&create("NTT", 1_000, nt.commit, fee))?;
        let mut leaves = e.creation_leaves(fee, nt.commit, 1_000)?;
        for leaf in &mut leaves {
            if leaf.post.as_ref() == Some(&nt_record) {
                leaf.pre = record_pre.clone();
            }
        }
        let step = e.admit(&mut book.world, &op.to_bytes(), Plan::Hand(leaves), &Substrate::plain())?;
        book.refused(row, "create", &mut e, saved, &step, (&nt.policy, &nt.commit), expect)?;
    }

    // ── G: a key-heavy policy ──
    let mut g = Trader::new(ident(0x97)?);
    book.faucet("g1", &mut g)?;
    let to_b = (b_dev, b.id.genesis);
    let k_base = Spec::plain(&g.id, POLICY_FLAG_BURN | POLICY_FLAG_TRANSFERABLE, "KKK", 1_000_000);
    let g3_len = |policy_len: usize| -> Result<usize, String> {
        let k = Token::of(policy_of_keys(&k_base, policy_len)?.0, "KKK");
        Ok(Substrate::plain().evidence_len(transfer((&to_b.0, &to_b.1), 10, &k, 40).to_bytes().len()))
    };
    // First guess: the cap less the evidence's signature.
    let k_len = fill(CAP, CAP - SPX_SIGNATURE_BYTES, g3_len)?;
    let (k_policy, k_keys) = policy_of_keys(&k_base, k_len)?;
    let k_parsed = dsm::economic::token_policy::parse_token_policy(&k_policy).map_err(why("K's policy"))?;
    assert!(k_parsed.allowlist_device_ids.is_empty() && k_parsed.description.is_none());
    println!(
        "K: {} policy bytes, {} signer key bytes, keys of {:?} bytes",
        k_policy.len(),
        k_keys.iter().sum::<usize>(),
        k_keys
    );
    let k = book.creates("g2", &mut g, &k_policy, "KKK", 1_000_000)?;
    let send_k = transfer((&to_b.0, &to_b.1), 10, &k, 40);
    let g3 = g.admit_op(&mut book.world, &send_k, CreditSourceFacts::None, &Substrate::plain())?;
    assert_eq!(g3.successor.len(), CAP, "g3's evidence is at the cap");
    book.accepted("g3", "debit", &g.id, &g3, Some((&k.policy, &k.commit)))?;
    let k2_base = Spec::plain(&g.id, POLICY_FLAG_BURN | POLICY_FLAG_TRANSFERABLE, "KKT", 1_000_000);
    let (k2_policy, k2_keys) = policy_of_keys(&k2_base, CAP)?;
    let k2_parsed = dsm::economic::token_policy::parse_token_policy(&k2_policy).map_err(why("K2's policy"))?;
    assert!(k2_parsed.allowlist_device_ids.is_empty());
    println!(
        "K2: {} policy bytes, {} signer key bytes, keys of {:?} bytes, {} description bytes",
        k2_policy.len(),
        k2_keys.iter().sum::<usize>(),
        k2_keys,
        k2_parsed.description.map_or(0, |t| t.len())
    );
    book.creates("g4", &mut g, &k2_policy, "KKT", 1_000_000)?;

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
    out.extend(f1_fields);
    println!("token_range.bin: {} bytes, {} rows (and F's faucet claim, f1)", out.len(), book.names.len());
    kept_vector("token_range.bin", &out)
}
