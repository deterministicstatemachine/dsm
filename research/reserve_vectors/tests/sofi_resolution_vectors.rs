// SPDX-License-Identifier: Apache-2.0

//! A SoFi conditional position whole: a market vault at its accepted genesis, a trader's setup, `P` and a signed `F`,
//! the claim `AuthorizedSofiResolutionClaim::new(F, P)` its `K_root(q)` holds, the exercise every key of its route holds
//! (`SofiExercise`, as `exercise::exercise_from_objects` builds it, with each leg's record and the one proof of them,
//! `vault_proof::LegSteps::prove`), the trader core `T°` and `E`, and Core's verdicts. Built with DSM Core's public API
//! only.
//!
//! The swap is SoFi's own fixture shape (`validation.rs` `fixtures::swap_fixture_over`, which is `cfg(test)`), laid out
//! here with public constructors: one hop through a market vault of two fixture tokens, from the vault's accepted
//! genesis (`lineage::kept_genesis_accepted` over the owner's `SofiVaultCreate`), so the leg's parent is
//! `LegParent::Genesis` and its chain `VaultChain::from_genesis`; the trader spends 1,000 of 50,000.
//!
//! ## The vector (`vectors/sofi_resolution.bin`)
//!
//! Each field is its name's length (one byte), its name, its length (four bytes, big-endian), its bytes. `rows` (the
//! row names, comma separated) once, then for each row, every field prefixed `{row}_`:
//!
//! - `kind`: `position` (a whole position) or `exercise` (an exercise read alone);
//! - `exercise`: the exercise's bytes, as a key holds them;
//! - `recognized`: `yes` or `no`, Core's `exercise::recognize_exercise(bytes).is_some()`;
//! - `records`: the exercise's record count (u32 big-endian), `proof_len` its proof's length (u32 big-endian), as
//!   `SofiExercise::decode` reads them (absent when the bytes do not decode);
//! - `verdict`: for `position` rows Core's resolution (`realized`, `void`, `invalid: ...`, or `refused: ...`); for
//!   `exercise` rows `recognized` or `refused: ` and why the row is refused (Core's recognizer says only `None`).
//!
//! A `position` row also has `claim` (what `K_root(q)` holds), `core` (`CCB(T°)`), `e`, `realize_root`, `void_root`,
//! `root_after` (the root the verdict installs; absent for `invalid`), `vault_id`, `genesis_root`, `parent_root` (the
//! leg's, here the genesis root), `genesis_preimage` (the owner's genesis preimage bytes), `market_policy`,
//! `parent_claim` (the single-root claim `P` names, also in the closure), `setup_lineage_claim_ref` (the claim the
//! verifier's lineage validation accepted at the setup's position), `held_parent_claim_ref` (the claim it holds at
//! `P.p`), `held_exercise` (only where the leg's key holds another exercise than the row's own), and the objects
//! validation reads: `objs` (u32 count) and `obj{i}` (the market, fee and release policies, the pre-balance, the setup
//! envelope, the two token policies, in that order).
//!
//! Core's verdict of a position row is `facts::establish` over the reads (both position cells final on `F` and the
//! claim, the leg's attempt cell final on the held exercise, the leg's chain `VaultChain::from_genesis` of the vault's
//! accepted genesis, the trader's parent as the row states it), then `lineage::advance_peer_resolved` from the root the
//! verifier kept at `P.p` (the void root): what `PeerPositionResolver::position_facts` establishes and the ladder
//! decides, without the SDK's reads. Every cell is final at every seat of its route.
//!
//! ### Rows
//!
//! - `s_swap`: the swap; `realized`, installing `P.realize_root`.
//! - `s_void`: the same position, the leg's key final on another trader's swap through the same vault from the same
//!   root at the same attempt (`E` another); `void`, the root unchanged.
//! - `s_invalid_setup`: the same position, the trader's lineage having accepted another claim at the setup's position
//!   than the setup names; `invalid: LineageIsTerminal`.
//! - `s_invalid_parent`: the same position, the trader's lineage holding another claim at `P.p` than `P` names;
//!   `invalid: LineageIsTerminal`.
//! - `x_sig`: the exercise's `F` signed over another `F`'s `m_F`.
//! - `x_witness_count`: one witness too many (the leg's witness twice).
//! - `x_witness_vault`: the witness naming another vault.
//! - `x_e`: a preimage whose `recompute_e` is not `P.E` (its swap names one more unit in).
//! - `x_closure`: the parent claim in the closure with one byte changed (not its reference).
//! - `x_records_count`: the leg's record twice.
//! - `x_record_key`: records proven for `F`'s attempt 1 beside an `F` naming attempt 0 (the header names another key).
//! - `x_trailing`: a byte after the exercise.
//! - `x_proof`: the proof with one byte changed (b3's verifier refuses it; acceptance runs that check, not e1).
//! - `s_closure_setup`: the swap with its closure carrying the trader's setup envelope; `realized`.
//! - `s_closure_claim`: the swap with its closure carrying the other trader's conditional claim (`s_void`'s); `realized`.
//! - `s_closure_unnamed_setup`: the swap with its closure carrying a setup no leg names (the other trader's);
//!   `realized`.
//! - `x_setup_sig`: `s_closure_setup`'s exercise with the setup's signature's last byte changed.
//! - `x_claim_object`: `s_closure_claim`'s exercise with the conditional claim's last byte changed.
//!
//! Not built: a computed escrow leg (the registered `wildstate-duel` v1 program).
//!
//! With `DSM_WRITE_RESERVE_VECTORS` set a run writes the vector; without it a run compares with the kept file.

use std::collections::BTreeMap;

use dsm::ccb::decode::policy_object_address;
use dsm::ccb::{class, sigalg, FeePolicy, MarketPolicy, ReleasePolicy, StorageSetMembers};
use dsm::common::domain_tags::TAG_DSM_POLICY;
use dsm::core::identity::genesis_v2::derive_devid;
use dsm::crypto::blake3::domain_hash_bytes;
use dsm::crypto::sphincs::{generate_keypair_from_seed, sphincs_sign, SphincsVariant};
use dsm::dlv::route_commit::constant_product_output_classified;
use dsm::economic::claim::EconomicRootClaimBody;
use dsm::economic::claim_envelope::sign_economic_root_claim;
use dsm::economic::keys::balance_key;
use dsm::economic::lineage::{AcceptedClaim, AdmittedEconomicPosition};
use dsm::economic::register::{pinned_root_register_members, resolve_root_register_profile};
use dsm::economic::lineage::ValidatedEconomicRoot;
use dsm::route_chain::{
    leader_copy, leader_copy_record, CellEvidence, ChainSlot, CommittedAt, HeldLog, RouteEntry, RoutedCell, SeatEvidence,
    ROUTE_LEN,
};
use dsm::sofi::escrow::EscrowCellRead;
use dsm::sofi::exercise::{attempt_resolution, AttemptCell};
use dsm::sofi::facts::{establish, Established, ExerciseReads, LegReads, ResolvedParent, TraderAtParent};
use dsm::sofi::lineage::advance_peer_resolved;
use dsm::sofi::registration::{fulfillment_registered, PositionCells};
use dsm::sofi::resolution::{Resolution, VaultChain};
use dsm::storage_cell::{cell_tree, replay, ByteCommit, CellCommitProof};
use dsm::economic::state::{EconomicBalanceState, EconomicLeafState};
use dsm::economic::token_policy::{
    ReleaseRule, ALLOWLIST_KIND_NONE, POLICY_FLAG_TRANSFERABLE, SUPPLY_CLASS_NATIVE, TOKEN_KIND_FUNGIBLE,
    TOKEN_POLICY_VERSION,
};
use dsm::economic::tree::{EconomicSmt, ABSENT_LEAF};
use dsm::sofi::conformance::{derive_policy_fulfillments, ConformanceEvidence};
use dsm::sofi::derive;
use dsm::sofi::exercise::{exercise_from_objects, recognize_exercise};
use dsm::sofi::lineage::{kept_genesis_accepted, KeptOwnerCreation};
use dsm::sofi::publication::Publication;
use dsm::sofi::resolve::ExerciseObjects;
use dsm::sofi::validation::{realize_root, Evidence, SetupLineage, VaultLeafPre};
use dsm::sofi::vault_proof::{genesis_tree, leg_steps, LegParent, LegRecords};
use dsm::sofi::wire::{
    AttemptEntry, AuthorizedSofiResolutionClaim, CoreEntry, DlvCore, DlvPolicyFulfillmentBody, ParentClaimRef,
    PreEClosureIndex, PrecommitLeg, SettlementBody, SettlementPreimage, SofiExercise, SofiSetupBody, SwapHop,
    TraderCore, TraderFulfillmentBody, TraderPreBalance, TraderPrecommitBody, TraderRelationshipLeaf, ValidationRef,
    VaultGenesisPreimage, VaultStateLeaf, VAULT_STATUS_ACTIVE,
};
use dsm::types::operations::Operation;
use dsm::types::proto;

type D32 = [u8; 32];

const NETWORK: &[u8] = b"dsm-testnet";
const SIG_ALG: u16 = sigalg::SPHINCS_PLUS_SPX256F;

/// The trader's genesis; its device id derives from its key and AttA.
const G: D32 = [0x11; 32];
/// The owner of the market vault.
const OWNER_G: D32 = [0x0A; 32];
const OWNER_DEV: D32 = [0x0B; 32];
/// The position of the owner's creation.
const P_CREATE: u64 = 7;
/// The trader's setup position, and `P`'s (its parent claim's) position.
const SETUP_POS: u64 = 4;
const P_POS: u64 = 5;
/// The claim the trader's lineage accepted at `SETUP_POS`, which its setup names.
const SETUP_CLAIM_REF: D32 = [0xA0; 32];
/// Another claim at `SETUP_POS` (`s_invalid_setup`), and another at `P_POS` (`s_invalid_parent`).
const OTHER_SETUP_CLAIM_REF: D32 = [0xA1; 32];
const OTHER_PARENT_CLAIM_REF: D32 = [0xA2; 32];

/// What the verifier established, beside the position's own bytes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Variant {
    /// What the trader made.
    Honest,
    /// The trader's lineage accepted another claim at the setup's position than the setup names.
    OtherSetupClaim,
    /// The trader's lineage holds another claim at `P.p` than `P` names.
    OtherParentClaim,
    /// The setup fetched has its signature's last byte changed (`setup_bytes` gives it).
    BadSetupSignature,
    /// The verifier holds no accepted claim at the setup's position.
    NoSetupLineage,
    /// The setup fetched is malformed in one rule `recognize_setup` or `SofiSetupBody::decode` enforces (`MALFORMED`),
    /// a body change signed again by the trader's key.
    Malformed(u8),
}

/// The rules a malformed setup breaks, each alone: the body's class, its schema, an unknown key algorithm (the body's
/// and the envelope's both), a key length not the algorithm's, a trailing byte after the body, the envelope's
/// algorithm not the body's, the envelope's schema, the signature's length.
const MALFORMED: [&str; 8] =
    ["body_class", "body_schema", "key_alg", "key_len", "trailing", "env_alg", "env_schema", "sig_len"];
/// What the swap's closure carries beside its parent claim and its pre-balance.
#[derive(Clone)]
enum Extra {
    None,
    /// The trader's setup envelope, under its setup reference.
    Setup,
    /// Another position's conditional claim, under its reference.
    Claim(ValidationRef, Vec<u8>),
    /// No parent claim: the closure carries the pre-balance only, so P's parent reference is not in it
    /// (validation's `ParentReferenceNotInClosure`).
    NoParent,
    /// The vault is the trader's own (its owner G and DevID the trader's), so the trader may close it.
    OwnVault,
}

/// The trader's setup and the claim its lineage accepted at the setup's position. `Legacy` is the setup the
/// resolution rows were made with (it names a claim reference that no claim's bytes have); every other kind names a
/// signed single-root claim of the trader's, whose bytes the setups vector carries (`vectors/sofi_setups.bin`).
#[derive(Clone, Copy, PartialEq, Eq)]
enum SetupKind {
    Legacy,
    /// The setup names the claim at its position, under the trader's own key.
    Honest,
    /// The setup names another vault than the leg's (conformance item 7; validation's `SetupNotThisVault`).
    OtherVault,
    /// The setup is signed by another key than P's, its body naming that key (validation's `SetupSignature`).
    OtherKey,
    /// The setup names another device than P's trader (item 7; `SetupNotThisTrader`).
    OtherTrader,
    /// The setup is at P's own position (item 7 requires a setup before P).
    Late,
    /// `Honest` with every position of the trader's 2^32 higher (its history a tree of 64 levels).
    High,
    /// `Honest` with the setup's position a resolved conditional SoFi position: the claim the lineage accepted there is
    /// C_q, derived from the 0x007A claim its K_root(q) holds.
    Sofi,
}

const FEE_BPS: u32 = 30;
const RESERVE_A: u64 = 10_000;
const RESERVE_B: u64 = 20_000;
const HELD: u64 = 50_000;

fn why<E: std::fmt::Debug>(what: &'static str) -> impl Fn(E) -> String {
    move |e| format!("{what}: {e:?}")
}

fn put(out: &mut Vec<u8>, name: &str, bytes: &[u8]) {
    out.push(u8::try_from(name.len()).expect("a short name"));
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(&u32::try_from(bytes.len()).expect("a field under 4 GiB").to_be_bytes());
    out.extend_from_slice(bytes);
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
    Err(format!("{path} {found}: run with DSM_WRITE_RESERVE_VECTORS=1 to keep this run's {} bytes", bytes.len()))
}

struct Trader {
    pk: Vec<u8>,
    sk: Vec<u8>,
    att: D32,
    device: D32,
}

fn trader(seed: u8) -> Result<Trader, String> {
    let kp = generate_keypair_from_seed(SphincsVariant::SPX256f, &[seed; 32]).map_err(why("a key pair"))?;
    let att = [seed ^ 0x5a; 32];
    let device = derive_devid(&kp.public_key, &att);
    Ok(Trader { pk: kp.public_key.clone(), sk: kp.secret_key.clone(), att, device })
}

fn set_id() -> Result<D32, String> {
    Ok(resolve_root_register_profile(NETWORK).map_err(why("the beta profile"))?.storage_set_id)
}

/// A fixture token's `TokenPolicyV3` bytes: fungible, native, transferable, its whole supply at creation, created by
/// the trader (SoFi's fixture layout, `validation.rs` `token_policy_bytes_with`).
fn token_policy_bytes(t: &Trader, i: u8) -> Vec<u8> {
    let ticker = format!("T{i:02}");
    let alias = format!("Token {i}");
    let mut blob = vec![
        TOKEN_POLICY_VERSION,
        TOKEN_KIND_FUNGIBLE,
        SUPPLY_CLASS_NATIVE,
        POLICY_FLAG_TRANSFERABLE,
        ReleaseRule::AllAtCreation.code(),
    ];
    blob.extend_from_slice(&G);
    blob.extend_from_slice(&t.device);
    blob.push(1);
    blob.push(1);
    blob.extend_from_slice(&(t.pk.len() as u16).to_be_bytes());
    blob.extend_from_slice(&t.pk);
    blob.push(ticker.len() as u8);
    blob.extend_from_slice(ticker.as_bytes());
    blob.extend_from_slice(&(alias.len() as u16).to_be_bytes());
    blob.extend_from_slice(alias.as_bytes());
    blob.push(6);
    blob.extend_from_slice(&1_000_000_000u128.to_be_bytes());
    blob.extend_from_slice(&0u16.to_be_bytes());
    blob.extend_from_slice(&0u16.to_be_bytes());
    blob.push(ALLOWLIST_KIND_NONE);
    blob.extend_from_slice(&0u16.to_be_bytes());
    prost::Message::encode_to_vec(&proto::TokenPolicyV3 { policy_bytes: blob })
}

fn balance_value(commit: D32, amount: u64) -> Result<D32, String> {
    EconomicLeafState::Balance(EconomicBalanceState { policy_commit: commit, amount })
        .leaf_value()
        .map_err(why("a balance leaf"))
}

fn policy_addr(class: u16, bytes: &[u8]) -> Result<D32, String> {
    policy_object_address(class, bytes).ok_or_else(|| format!("no address for class {class:#06x}"))
}

/// Everything one swap is made of, and its exercise's parts.
#[derive(Clone)]
struct Swap {
    precommit: TraderPrecommitBody,
    fulfillment: TraderFulfillmentBody,
    signature: Vec<u8>,
    preimage: SettlementPreimage,
    trader_core: TraderCore,
    e: D32,
    evidence: Evidence,
    closure: BTreeMap<ValidationRef, Vec<u8>>,
    parent_claim: Vec<u8>,
    genesis_preimage: Vec<u8>,
    market_policy: Vec<u8>,
    vault_id: D32,
    genesis_root: D32,
    accepted: dsm::sofi::lineage::AcceptedVaultGenesis,
    objects: Vec<Vec<u8>>,
    /// The setup's envelope and position; the claim the lineage accepted there and another claim there (each empty
    /// for `SetupKind::Legacy`), and the other claim's reference (`s_invalid_setup`'s lineage).
    setup_env: Vec<u8>,
    setup_pos: u64,
    setup_claim: Vec<u8>,
    other_setup_claim: Vec<u8>,
    other_setup_ref: D32,
    /// The setup's body and its signer's secret key (to sign a malformed body again).
    setup_body: Vec<u8>,
    setup_sk: Vec<u8>,
}

/// A resolved conditional SoFi position of `t`'s at `position`: the 0x007A claim its K_root holds (F' at `position`,
/// P' at the one before, realizing `realize`), C_q's reference (`derive::claim_ref(resolution_claim(P', F'))`) and F''s
/// identity.
fn sofi_claim(t: &Trader, position: u64, realize: D32) -> Result<(Vec<u8>, D32, D32), String> {
    let leg = PrecommitLeg { vault_id: [0x73; 32], parent_root: [0x74; 32], setup_ref: [0x75; 32] };
    let p = TraderPrecommitBody::new(
        G,
        t.device,
        position - 1,
        ParentClaimRef::SingleRoot { claim_ref: [0x71; 32] },
        [0x72; 32],
        vec![leg],
        realize,
        [0x76; 32],
        set_id()?,
        SIG_ALG,
        &t.pk,
    )
    .map_err(why("an earlier P"))?;
    let f = TraderFulfillmentBody::new(
        derive::precommit_id(&p),
        vec![[0x77; 32]],
        vec![AttemptEntry { vault_id: [0x73; 32], attempt: 0 }],
        position,
        SIG_ALG,
        &t.pk,
        t.att,
    )
    .map_err(why("an earlier F"))?;
    let sig = sphincs_sign(&t.sk, &derive::fulfillment_signing_digest(&f)).map_err(why("an earlier m_F"))?;
    let env = Publication::Fulfillment { body: &f, signature: &sig }.object_bytes().map_err(why("an earlier F's envelope"))?;
    let claim = AuthorizedSofiResolutionClaim::new(env, p.encode()).map_err(why("an earlier claim"))?.encode();
    Ok((claim, derive::claim_ref(&derive::resolution_claim(&p, &f).encode()), derive::fulfillment_id(&f)))
}

/// A single-root claim of `t`'s at `position` over `root` (the claims a setup's lineage accepted).
fn root_claim(t: &Trader, position: u64, root: D32) -> Result<Vec<u8>, String> {
    let body = EconomicRootClaimBody::new(G, t.device, position, root, [0x78; 32], set_id()?, SIG_ALG, &t.pk, t.att)
        .map_err(why("a setup position's claim body"))?;
    sign_economic_root_claim(&body, &t.sk).map_err(why("a setup position's claim"))
}

fn fulfillment_of(t: &Trader, p: &TraderPrecommitBody, preimage: &SettlementPreimage, attempt: u64) -> Result<TraderFulfillmentBody, String> {
    let canonical = derive::canonical_legs(preimage).map_err(why("the canonical legs"))?;
    let shadows: Vec<D32> = p
        .legs()
        .iter()
        .map(|leg| canonical.iter().find(|l| l.vault_id == leg.vault_id).map(|l| l.shadow_core).ok_or("a leg's shadow"))
        .collect::<Result<_, _>>()?;
    let mut set: Vec<D32> = derive_policy_fulfillments(p, &shadows)
        .map_err(why("the policy fulfillments"))?
        .iter()
        .map(derive::policy_fulfillment_id)
        .collect();
    set.sort();
    let attempts = p.legs().iter().map(|leg| AttemptEntry { vault_id: leg.vault_id, attempt }).collect();
    TraderFulfillmentBody::new(derive::precommit_id(p), set, attempts, p.position() + 1, SIG_ALG, &t.pk, t.att)
        .map_err(why("F"))
}

fn swap(issuer: &Trader, t: &Trader, amount_in: u64, extra: Extra) -> Result<Swap, String> {
    swap_with(issuer, t, amount_in, extra, SetupKind::Legacy)
}

fn swap_with(issuer: &Trader, t: &Trader, amount_in: u64, extra: Extra, kind: SetupKind) -> Result<Swap, String> {
    // The tokens, ascending by commit as a market pair must be.
    let mut tokens: Vec<(D32, Vec<u8>)> = (0..2u8)
        .map(|i| {
            let b = token_policy_bytes(issuer, i);
            (domain_hash_bytes(TAG_DSM_POLICY, &b), b)
        })
        .collect();
    tokens.sort();
    let (token_in, token_out) = (tokens[0].0, tokens[1].0);

    // The vault's policies and its genesis, as its owner creates it at P_CREATE.
    let (owner_g, owner_dev) = if matches!(extra, Extra::OwnVault) { (G, t.device) } else { (OWNER_G, OWNER_DEV) };
    let market = MarketPolicy::beta_constant_product(token_in, token_out).map_err(why("the market policy"))?;
    let fee = FeePolicy::new(FEE_BPS).map_err(why("the fee policy"))?;
    let release = ReleasePolicy::beta_owner_local_full_close();
    let (market_bytes, fee_bytes, release_bytes) = (market.encode(), fee.encode(), release.encode());
    let state = VaultStateLeaf {
        owner_genesis: owner_g,
        owner_device_id: owner_dev,
        create_position: P_CREATE,
        market_policy: policy_addr(class::MARKET_POLICY, &market_bytes)?,
        fee_policy: policy_addr(class::FEE_POLICY, &fee_bytes)?,
        release_policy: policy_addr(class::RELEASE_POLICY, &release_bytes)?,
        storage_set_id: set_id()?,
        generation: 0,
        reserve_a: RESERVE_A,
        reserve_b: RESERVE_B,
        status: VAULT_STATUS_ACTIVE,
    };
    let gp = VaultGenesisPreimage { owner_genesis: owner_g, owner_device_id: owner_dev, create_position: P_CREATE, state: state.clone() };
    let vault_id = gp.vault_id();
    let genesis_root = dsm::sofi::lineage::genesis_root(&vault_id, &state).map_err(why("R_0"))?;
    let genesis_preimage = gp.encode().map_err(why("the genesis preimage"))?;
    let creation = dsm::sofi::wire::VaultCreation { vault_id, genesis_root, amount_a: RESERVE_A, amount_b: RESERVE_B };
    let owner_op = Operation::SofiVaultCreate {
        genesis_preimage: genesis_preimage.clone(),
        creation: creation.encode(),
        market_policy_preimage: market_bytes.clone(),
        funding_a_policy_commit: token_in,
        funding_b_policy_commit: token_out,
        funding_policies: tokens.iter().map(|(_, b)| b.clone()).collect(),
        signature: Vec::new(),
    };
    let token_policies: BTreeMap<D32, Vec<u8>> = tokens.iter().cloned().collect();
    let accepted = kept_genesis_accepted(
        NETWORK,
        &genesis_preimage,
        &KeptOwnerCreation { genesis: owner_g, device_id: owner_dev, position: P_CREATE, operation: owner_op },
        &token_policies,
    )
    .map_err(why("the genesis Core accepts"))?;
    genesis_tree(&accepted).map_err(why("the genesis tree"))?;

    // The trader's setup with the vault, and the relationship base it inserts.
    let base = if kind == SetupKind::High { 1u64 << 32 } else { 0 };
    let p_pos = base + P_POS;
    let setup_pos = base + if kind == SetupKind::Late { P_POS } else { SETUP_POS };
    let mut sofi_fid = None;
    let (setup_claim, other_setup_claim, setup_claim_ref, other_setup_ref) = match kind {
        SetupKind::Legacy => (Vec::new(), Vec::new(), SETUP_CLAIM_REF, OTHER_SETUP_CLAIM_REF),
        SetupKind::Sofi => {
            let (a, ra, fid) = sofi_claim(t, setup_pos, [0x9A; 32])?;
            let (b, rb, _) = sofi_claim(t, setup_pos, [0x9B; 32])?;
            sofi_fid = Some(fid);
            (a, b, ra, rb)
        }
        _ => {
            let (a, b) = (root_claim(t, setup_pos, [0x9A; 32])?, root_claim(t, setup_pos, [0x9B; 32])?);
            let (ra, rb) = (derive::claim_ref(&a), derive::claim_ref(&b));
            (a, b, ra, rb)
        }
    };
    let other_signer = if kind == SetupKind::OtherKey { Some(trader(0xC3)?) } else { None };
    let signer = other_signer.as_ref().unwrap_or(t);
    let (setup_device, setup_vault) = match kind {
        SetupKind::OtherTrader => ([0x6D; 32], vault_id),
        SetupKind::OtherVault => (t.device, [0x5E; 32]),
        _ => (t.device, vault_id),
    };
    let setup = SofiSetupBody::new(G, setup_device, setup_pos, setup_vault, setup_claim_ref, [0xB0; 32], SIG_ALG, &signer.pk)
        .map_err(why("the setup"))?;
    let setup_sig = sphincs_sign(&signer.sk, &derive::setup_signing_digest(&setup)).map_err(why("m_setup"))?;
    let setup_env = Publication::Setup { body: &setup, signature: &setup_sig }.object_bytes().map_err(why("the setup envelope"))?;
    let setup_ref = derive::setup_ref(&setup);
    let base = derive::relationship_leaf_genesis(&derive::setup_id(&G, &t.device, setup_pos, &vault_id));

    // The vault's side: its tree at genesis holds the state leaf alone, so the trader's relationship is absent.
    let state_key = derive::vault_state_key(&vault_id);
    let rel_key = derive::relationship_key(&G, &t.device, &vault_id);
    let mut vault_tree = EconomicSmt::new();
    vault_tree.insert(state_key, derive::vault_state_leaf_value(&state).map_err(why("V_0"))?);
    if vault_tree.root() != genesis_root {
        return Err("the vault's one-leaf tree is not R_0".into());
    }
    let amount_out = constant_product_output_classified(amount_in, RESERVE_A, RESERVE_B, FEE_BPS).map_err(why("the output"))?;
    let post_state = VaultStateLeaf { generation: 1, reserve_a: RESERVE_A + amount_in, reserve_b: RESERVE_B - amount_out, ..state.clone() };
    let mut vault_entries = vec![
        CoreEntry::Mutation {
            key: state_key,
            pre: derive::vault_state_leaf_value(&state).map_err(why("V_0"))?,
            post: derive::vault_state_leaf_value(&post_state).map_err(why("V_1"))?,
            path: vault_tree.siblings(&state_key).to_vec(),
        },
        CoreEntry::Relationship { genesis: G, device_id: t.device, vault_id, base, path: vault_tree.siblings(&rel_key).to_vec() },
    ];
    vault_entries.sort_by_key(|e| e.key());
    let dlv = DlvCore::new(vault_id, genesis_root, G, t.device, base, vault_entries).map_err(why("the DLV core"))?;
    let hop = SwapHop { vault_id, parent_root: genesis_root, setup_ref, token_in, amount_in: amount_in, token_out, amount_out };

    // The trader's side: the token spent, and its relationship leaf from the setup.
    let in_key = balance_key(&G, &t.device, &token_in);
    let out_key = balance_key(&G, &t.device, &token_out);
    let mut trader_tree = EconomicSmt::new();
    trader_tree.insert(in_key, balance_value(token_in, HELD)?);
    trader_tree.insert(rel_key, derive::trader_relationship_leaf_value(&TraderRelationshipLeaf { vault_id, leaf: base }));
    let pre_balance = TraderPreBalance::new(G, t.device, token_in, HELD).map_err(why("the pre-balance"))?;
    let mut trader_entries = vec![
        CoreEntry::Mutation {
            key: in_key,
            pre: balance_value(token_in, HELD)?,
            post: balance_value(token_in, HELD - amount_in)?,
            path: trader_tree.siblings(&in_key).to_vec(),
        },
        CoreEntry::Mutation {
            key: out_key,
            pre: ABSENT_LEAF,
            post: balance_value(token_out, amount_out)?,
            path: trader_tree.siblings(&out_key).to_vec(),
        },
        CoreEntry::Relationship { genesis: G, device_id: t.device, vault_id, base, path: trader_tree.siblings(&rel_key).to_vec() },
    ];
    trader_entries.sort_by_key(|e| e.key());
    let trader_core = TraderCore::new(G, t.device, p_pos + 1, trader_tree.root(), trader_entries).map_err(why("T°"))?;

    // The parent claim P names, and the closure: it and the pre-balance (SoFi Amendment S12).
    let parent_body = EconomicRootClaimBody::new(G, t.device, p_pos, trader_tree.root(), [0x78; 32], set_id()?, SIG_ALG, &t.pk, t.att)
        .map_err(why("the parent claim's body"))?;
    let parent_claim = sign_economic_root_claim(&parent_body, &t.sk).map_err(why("the parent claim"))?;
    let parent_ref = ValidationRef::SingleRootClaim { claim_ref: derive::claim_ref(&parent_claim) };
    let pre_ref = ValidationRef::ContentAddr {
        object_class: class::SOFI_TRADER_PRE_BALANCE,
        addr: derive::trader_pre_balance_addr(&pre_balance),
    };
    let mut refs = vec![parent_ref.clone(), pre_ref.clone()];
    let mut closure = BTreeMap::from([(parent_ref.clone(), parent_claim.clone()), (pre_ref, pre_balance.encode())]);
    match extra {
        Extra::None | Extra::OwnVault => {}
        Extra::NoParent => {
            refs.retain(|r| *r != parent_ref);
            closure.remove(&parent_ref);
        }
        Extra::Setup => {
            let r = ValidationRef::Setup { setup_ref };
            refs.push(r.clone());
            closure.insert(r, setup_env.clone());
        }
        Extra::Claim(r, bytes) => {
            refs.push(r.clone());
            closure.insert(r, bytes);
        }
    }
    refs.sort_by_key(ValidationRef::encode);
    let closure_index = PreEClosureIndex::new(refs).map_err(why("the closure"))?;

    let core_id = derive::dlv_core_digest(&dlv.encode().map_err(why("the DLV core"))?);
    let settlement = SettlementBody::Swap {
        token_in,
        amount_in: amount_in,
        token_out,
        exact_out: amount_out,
        hops: vec![hop],
        trader_core: derive::trader_core_digest(&trader_core.encode().map_err(why("T°"))?),
        dlv_cores: vec![core_id],
        closure: closure_index,
    };
    let preimage = SettlementPreimage::new(settlement, trader_core.clone(), vec![dlv]).map_err(why("P(E)"))?;
    let e = derive::recompute_e(&preimage).map_err(why("E"))?;
    let realize = realize_root(&trader_core, &e).map_err(why("the realize root"))?;
    let precommit = TraderPrecommitBody::new(
        G,
        t.device,
        p_pos,
        ParentClaimRef::SingleRoot { claim_ref: derive::claim_ref(&parent_claim) },
        e,
        vec![PrecommitLeg { vault_id, parent_root: genesis_root, setup_ref }],
        realize,
        trader_tree.root(),
        set_id()?,
        SIG_ALG,
        &t.pk,
    )
    .map_err(why("P"))?;
    let fulfillment = fulfillment_of(t, &precommit, &preimage, 0)?;
    let signature = sphincs_sign(&t.sk, &derive::fulfillment_signing_digest(&fulfillment)).map_err(why("m_F"))?;

    // What validation reads: the vault's three policies, the pre-balance, the setup, both tokens' policies.
    let mut objects_map = BTreeMap::new();
    let mut objects = Vec::new();
    for (class, bytes) in [(class::MARKET_POLICY, &market_bytes), (class::FEE_POLICY, &fee_bytes), (class::RELEASE_POLICY, &release_bytes)] {
        objects_map.insert(policy_addr(class, bytes)?, bytes.clone());
        objects.push(bytes.clone());
    }
    objects_map.insert(derive::trader_pre_balance_addr(&pre_balance), pre_balance.encode());
    objects.push(pre_balance.encode());
    objects.push(setup_env.clone());
    objects.extend(tokens.iter().filter(|(_, b)| !b.is_empty()).map(|(_, b)| b.clone()));
    let admitted = match sofi_fid {
        Some(fulfillment_id) => AdmittedEconomicPosition::ResolvedSofi {
            economic_position: setup_pos,
            selected_root: [0x9A; 32],
            fulfillment_id,
            claim_ref: setup_claim_ref,
        },
        None => AdmittedEconomicPosition::SingleRoot { economic_position: setup_pos, economic_root: [0x9A; 32], claim_ref: setup_claim_ref },
    };
    let accepted_setup = AcceptedClaim::rehydrate_from_admitted_store(G, t.device, admitted)
    .map_err(why("the setup's accepted claim"))?;
    let evidence = Evidence {
        objects: objects_map,
        vault_leaves: BTreeMap::from([
            ((vault_id, state_key), VaultLeafPre::State(state.clone())),
            ((vault_id, rel_key), VaultLeafPre::Absent),
        ]),
        setups: BTreeMap::from([(setup_ref, setup_env.clone())]),
        token_policies,
        setup_lineages: BTreeMap::from([(setup_pos, SetupLineage::Accepted(accepted_setup))]),
    };
    Ok(Swap {
        precommit,
        fulfillment,
        signature,
        preimage,
        trader_core,
        e,
        evidence,
        closure,
        parent_claim,
        genesis_preimage,
        market_policy: market_bytes,
        vault_id,
        genesis_root,
        accepted,
        objects,
        setup_env,
        setup_pos,
        setup_claim,
        other_setup_claim,
        other_setup_ref,
        setup_body: setup.encode(),
        setup_sk: signer.sk.clone(),
    })
}

impl Swap {
    /// The setup envelope the verifier fetches under `v`.
    fn setup_bytes(&self, v: Variant) -> Vec<u8> {
        let mut env = self.setup_env.clone();
        if v == Variant::BadSetupSignature {
            let last = env.len() - 1;
            env[last] ^= 1;
        }
        if let Variant::Malformed(k) = v {
            let mut body = self.setup_body.clone();
            let (mut env_alg, mut env_schema) = ([0x00, 0x02], [0x00, 0x01]);
            match MALFORMED[k as usize] {
                "body_class" => body[1] = 0x37,
                "body_schema" => body[3] = 0x02,
                "key_alg" => {
                    body[173] = 0x03;
                    env_alg = [0x00, 0x03];
                }
                "key_len" => {
                    body[177] = 0x41;
                    body.push(0);
                }
                "trailing" => body.push(0),
                "env_alg" => env_alg = [0x00, 0x03],
                "env_schema" => env_schema = [0x00, 0x02],
                _ => {}
            }
            let signed = domain_hash_bytes(dsm::common::domain_tags::TAG_DSM_SOFI_SETUP_SIGN, &body);
            let mut sig = sphincs_sign(&self.setup_sk, &signed).expect("a signature");
            if MALFORMED[k as usize] == "sig_len" {
                sig.pop();
            }
            env = vec![0x00, 0x5c];
            env.extend_from_slice(&env_schema);
            env.extend_from_slice(&[0x00, 0x36]);
            env.extend_from_slice(&(body.len() as u32).to_be_bytes());
            env.extend_from_slice(&body);
            env.extend_from_slice(&env_alg);
            env.extend_from_slice(&(sig.len() as u32).to_be_bytes());
            env.extend_from_slice(&sig);
        }
        env
    }

    /// The claim the verifier's lineage holds at the setup's position under `v` (none without one).
    fn lineage_claim(&self, v: Variant) -> Vec<u8> {
        match v {
            Variant::OtherSetupClaim => self.other_setup_claim.clone(),
            Variant::NoSetupLineage => Vec::new(),
            _ => self.setup_claim.clone(),
        }
    }

    /// Each leg's record and the one proof of them, for F `f`, from the vault's genesis.
    fn records(&self, f: &TraderFulfillmentBody) -> Result<LegRecords, String> {
        let accepted = &self.accepted;
        let steps = leg_steps(&self.precommit, f, &self.preimage, &self.evidence, &|_, _| {
            genesis_tree(accepted).ok().map(|tree| LegParent::Genesis(Box::new(tree)))
        })
            .map_err(why("the legs' steps"))?;
        steps.prove().map_err(why("the legs' proof"))
    }

    fn exercise(&self, records: LegRecords) -> Result<SofiExercise, String> {
        let own = BTreeMap::new();
        exercise_from_objects(
            &ExerciseObjects {
                precommit: &self.precommit,
                preimage: &self.preimage,
                fulfillment: &self.fulfillment,
                fulfillment_signature: &self.signature,
                own_objects: &own,
            },
            &ConformanceEvidence {
                precommit: self.precommit.clone(),
                preimage: self.preimage.clone(),
                closure: self.closure.clone(),
                setups: self.evidence.setups.clone(),
                prior_attempts: BTreeMap::new(),
                parent_fulfillment: None,
            },
            records,
        )
        .map_err(why("the exercise"))
    }

    fn f_envelope(&self, signature: &[u8]) -> Result<Vec<u8>, String> {
        Publication::Fulfillment { body: &self.fulfillment, signature }.object_bytes().map_err(why("F's envelope"))
    }

    fn claim(&self) -> Result<Vec<u8>, String> {
        Ok(AuthorizedSofiResolutionClaim::new(self.f_envelope(&self.signature)?, self.precommit.encode())
            .map_err(why("the claim"))?
            .encode())
    }
}


// ── Cells final at every seat (the shape harness's, `sofi_range_vectors.rs`) ──

fn fields_of(bytes: &[u8]) -> Result<BTreeMap<String, Vec<u8>>, String> {
    let mut out = BTreeMap::new();
    let mut at = 0usize;
    while at < bytes.len() {
        let name_end = at + 1 + usize::from(bytes[at]);
        let name = bytes.get(at + 1..name_end).ok_or("a name past the end")?;
        let len: [u8; 4] = bytes.get(name_end..name_end + 4).ok_or("a length past the end")?.try_into().map_err(why("a length"))?;
        let value_end = name_end + 4 + u32::from_be_bytes(len) as usize;
        let value = bytes.get(name_end + 4..value_end).ok_or("a value past the end")?;
        out.insert(String::from_utf8_lossy(name).into_owned(), value.to_vec());
        at = value_end;
    }
    Ok(out)
}

/// A ByteCommit's parent digest at cycle 1, as Core's kept root cell vector records it (read, never written).
fn cycle_one_parent_digest() -> Result<D32, String> {
    const NAME: &str = "q1_seat0_commit_parent_digest";
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../dsm_client/deterministic_state_machine/dsm/tests/vectors/economic_root_cell_final.bin"
    );
    let bytes = std::fs::read(path).map_err(|e| format!("{path}: {e}"))?;
    fields_of(&bytes)?.get(NAME).ok_or_else(|| format!("{path} has no {NAME}"))?.as_slice().try_into().map_err(why(NAME))
}

fn members() -> Result<StorageSetMembers, String> {
    StorageSetMembers::new(pinned_root_register_members(NETWORK).map_err(why("the beta network's register"))?)
        .map_err(why("the pinned beta set"))
}

fn closed(seat: &[u8], namespace: &[u8], key: &D32, log: &[Vec<u8>]) -> Result<CommittedAt, String> {
    let &(index, running_hash) = replay(namespace, key, log).last().ok_or("a seat with nothing at the cell")?;
    let tree = cell_tree([(namespace, key, index, &running_hash)]);
    let proof = CellCommitProof::from_tree(&tree, namespace, key, index, running_hash).ok_or("no inclusion proof")?;
    Ok(CommittedAt {
        commit: ByteCommit {
            member_id: seat.to_vec(),
            cycle_index: 1,
            smt_root: *tree.root(),
            bytes_used: log.iter().map(Vec::len).sum::<usize>() as u64,
            parent_digest: cycle_one_parent_digest()?,
        },
        parent: None,
        proof,
    })
}

// Every cell a captured row's verdict reads, with Core's readings of it (`vectors/sofi_cell_*.bin`).
#[path = "common/sofi_cell_capture.rs"]
mod cells;

/// A captured row set's cells and their values as a vector's bytes.
fn cells_vector(rows: &[(String, Vec<cells::Captured>)]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut values = BTreeMap::new();
    let mut siblings = BTreeMap::new();
    let names: Vec<&str> = rows.iter().map(|(n, _)| n.as_str()).collect();
    put(&mut out, "rows", names.join(",").as_bytes());
    let mut ids: Vec<(Vec<u8>, D32)> = members()?.entries().iter().map(|e| (e.member_id().to_vec(), e.register_incarnation_id())).collect();
    ids.sort();
    for (i, (id, incarnation)) in ids.iter().enumerate() {
        put(&mut out, &format!("member{i}"), id);
        put(&mut out, &format!("incarnation{i}"), incarnation);
    }
    put(&mut out, "set_id", &set_id()?);
    for (row, c) in rows {
        cells::put_row(&mut |n, b| put(&mut out, n, b), &mut values, &mut siblings, row, c);
    }
    cells::put_values(&mut |n, b| put(&mut out, n, b), &values, &siblings);
    Ok(out)
}

/// The evidence of `value` written at `cell` and copied along its whole route, every seat committed: final.
fn written(cell: &RoutedCell, keep: &dyn Fn(&RouteEntry) -> bool, value: &[u8]) -> Result<CellEvidence, String> {
    cells::capture(cell, keep, value, cycle_one_parent_digest()?)?;
    let route = cell.route();
    let leader = leader_copy(cell, value);
    let leader_log = vec![leader.encode()];
    let record = leader_copy_record(cell, value, &HeldLog::of(cell, &leader_log, keep)).ok_or("no leader record")?;
    let mut logs = vec![leader_log];
    for position in 1..ROUTE_LEN {
        let copy = leader.after_leader(position, ChainSlot::Link(record.clone()), route).ok_or("no route position")?;
        logs.push(vec![copy.encode()]);
    }
    let mut committed = Vec::new();
    for (log, seat) in logs.iter().zip(route.seats()) {
        committed.push(closed(seat, cell.namespace(), cell.key(), log)?);
    }
    let lead = committed[0].clone();
    Ok(CellEvidence {
        seats: logs
            .iter()
            .zip(committed)
            .enumerate()
            .map(|(position, (log, c))| SeatEvidence {
                values: Some(HeldLog::of(cell, log, keep)),
                committed: Some(c),
                leader_seen: (position > 0).then(|| lead.clone()),
            })
            .collect(),
    })
}

impl Swap {
    /// Core's verdict at q over the exercise `x` held at the leg's key and the pair `(F, claim)` final at the
    /// position's two cells, from the root this verifier kept at `P_POS` (the trader's void root): `facts::establish`
    /// over those reads (the leg's chain from the vault's accepted genesis), then `lineage::advance_peer_resolved`.
    fn verdict(&self, own: &[u8], held_x: &[u8], claim: &[u8], v: Variant) -> Result<(String, Option<D32>), String> {
        let members = members()?;
        let set = set_id()?;
        let cells = PositionCells::new(&G, self.precommit.device_id(), self.fulfillment.position(), self.precommit.void_root(), &members, &set)
            .map_err(why("the position's cells"))?;
        let f_env = self.f_envelope(&self.signature)?;
        let keep_f = cells.keeps_fulfillment();
        let ful = written(cells.fulfillment(), &keep_f, &f_env)?;
        let keep_r = cells.root().keeps();
        let root = written(cells.root().routed(), &keep_r, claim)?;
        let registration = match fulfillment_registered(&cells, &ful, &root) {
            Ok(r) => r,
            Err(m) => return Ok((format!("refused: the registration is not established: {m:?}"), None)),
        };
        let leg = &self.precommit.legs()[0];
        let attempt = self.fulfillment.attempts()[0].attempt;
        let cell = AttemptCell::new(&leg.vault_id, &leg.parent_root, attempt, &members, &set).map_err(why("the attempt cell"))?;
        let keep_a = cell.keeps();
        let held = written(cell.routed(), &keep_a, held_x)?;
        let read = match attempt_resolution(&cell, &held) {
            Ok(r) => r,
            Err(m) => return Ok((format!("refused: the attempt cell is not established: {m:?}"), None)),
        };
        if read.exercise().is_none() {
            return Ok(("refused: the attempt cell holds no exercise of this key".into(), None));
        }
        let Some(exercise) = recognize_exercise(own) else {
            return Ok(("refused: the position's own exercise is not recognized".into(), None));
        };
        let mut evidence = self.evidence.clone();
        if v == Variant::OtherSetupClaim {
            let other = AcceptedClaim::rehydrate_from_admitted_store(
                G,
                *self.precommit.device_id(),
                AdmittedEconomicPosition::SingleRoot { economic_position: self.setup_pos, economic_root: [0x9A; 32], claim_ref: self.other_setup_ref },
            )
            .map_err(why("another accepted claim"))?;
            evidence.setup_lineages = BTreeMap::from([(self.setup_pos, SetupLineage::Accepted(other))]);
        }
        if v == Variant::NoSetupLineage {
            evidence.setup_lineages = BTreeMap::new();
        }
        if matches!(v, Variant::BadSetupSignature | Variant::Malformed(_)) {
            for env in evidence.setups.values_mut() {
                *env = self.setup_bytes(v);
            }
        }
        let chain = VaultChain::from_genesis(&self.accepted);
        let legs = [LegReads { cell: &read, chain: Some(&chain), walk: None, parent_state: None }];
        let conformance = ConformanceEvidence {
            precommit: self.precommit.clone(),
            preimage: self.preimage.clone(),
            closure: self.closure.clone(),
            setups: evidence.setups.clone(),
            prior_attempts: BTreeMap::new(),
            parent_fulfillment: None,
        };
        let parent = TraderAtParent::Held(ResolvedParent {
            economic_position: self.precommit.position(),
            selected_root: *self.precommit.void_root(),
            named: if v == Variant::OtherParentClaim {
                ParentClaimRef::SingleRoot { claim_ref: OTHER_PARENT_CLAIM_REF }
            } else {
                *self.precommit.parent_claim_ref()
            },
        });
        let facts = match establish(&ExerciseReads {
            exercise: &exercise,
            registration: &registration,
            conformance: &conformance,
            evidence: &evidence,
            parent: Some(parent),
            legs: &legs,
            verdict: None,
        }) {
            Ok(f) => f,
            Err(n) => return Ok((format!("refused: not established: {n:?}"), None)),
        };
        let previous = ValidatedEconomicRoot::rehydrate_from_admitted_store(AdmittedEconomicPosition::SingleRoot {
            economic_position: self.precommit.position(),
            economic_root: *self.precommit.void_root(),
            claim_ref: derive::claim_ref(&self.parent_claim),
        })
        .map_err(why("the kept root at p"))?;
        match advance_peer_resolved(
            &previous,
            &self.precommit,
            &self.fulfillment,
            self.precommit.parent_claim_ref(),
            &Established::Facts(Box::new(facts)),
        ) {
            Ok(a) => Ok((
                match a.resolution {
                    Resolution::Realized => "realized".into(),
                    Resolution::Void => "void".into(),
                    Resolution::Invalid => "invalid".into(),
                },
                Some(a.root.economic_root()),
            )),
            Err(e) => Ok((format!("invalid: {e:?}"), None)),
        }
    }
}

/// An exercise's parts, to lay out a changed one with Core's constructor.
fn parts_of(x: &SofiExercise) -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<Vec<u8>>, Vec<Vec<u8>>, Vec<Vec<u8>>, Vec<u8>) {
    (
        x.fulfillment().to_vec(),
        x.precommit().to_vec(),
        x.preimage().to_vec(),
        x.witnesses().to_vec(),
        x.closure().to_vec(),
        x.records().to_vec(),
        x.proof().to_vec(),
    )
}

fn rebuilt(
    p: (Vec<u8>, Vec<u8>, Vec<u8>, Vec<Vec<u8>>, Vec<Vec<u8>>, Vec<Vec<u8>>, Vec<u8>),
) -> Result<Vec<u8>, String> {
    Ok(SofiExercise::new(p.0, p.1, p.2, p.3, p.4, p.5, p.6).map_err(why("Core's exercise codec"))?.encode())
}

struct Book {
    out: Vec<u8>,
    names: Vec<String>,
    summary: Vec<String>,
}

impl Book {
    fn exercise_row(&mut self, name: &str, kind: &str, bytes: &[u8], refused_because: Option<&str>) -> Result<bool, String> {
        let recognized = recognize_exercise(bytes).is_some();
        put(&mut self.out, &format!("{name}_kind"), kind.as_bytes());
        put(&mut self.out, &format!("{name}_exercise"), bytes);
        put(&mut self.out, &format!("{name}_recognized"), if recognized { b"yes" } else { b"no" });
        let (records, proof) = match SofiExercise::decode(bytes) {
            Ok(x) => {
                put(&mut self.out, &format!("{name}_records"), &(x.records().len() as u32).to_be_bytes());
                put(&mut self.out, &format!("{name}_proof_len"), &(x.proof().len() as u32).to_be_bytes());
                (x.records().len().to_string(), x.proof().len().to_string())
            }
            Err(_) => ("-".into(), "-".into()),
        };
        if kind == "exercise" {
            let verdict = match (recognized, refused_because) {
                (true, None) => "recognized".to_string(),
                (false, Some(r)) => format!("refused: {r}"),
                (true, Some(r)) => return Err(format!("{name}: Core recognizes an exercise refused because {r}")),
                (false, None) => return Err(format!("{name}: Core does not recognize the exercise")),
            };
            put(&mut self.out, &format!("{name}_verdict"), verdict.as_bytes());
            self.summary.push(format!("{name}: {verdict}; {} bytes, {records} records, proof {proof}", bytes.len()));
        }
        self.names.push(name.to_string());
        Ok(recognized)
    }
}

impl Book {
    /// A whole position's row: its exercise (`bytes`, which Core must recognize), the exercise the leg's key holds
    /// (`held`), the claim at `K_root(q)`, what the verifier established beside them, and Core's verdict, which must
    /// be `want`.
    #[allow(clippy::too_many_arguments)]
    fn position_row(
        &mut self,
        name: &str,
        s: &Swap,
        bytes: &Vec<u8>,
        held: &Vec<u8>,
        claim: &Vec<u8>,
        v: Variant,
        want: &str,
    ) -> Result<(), String> {
        if !self.exercise_row(name, "position", bytes, None)? {
            return Err(format!("{name}: Core does not recognize the swap's own exercise"));
        }
        let (verdict, root_after) = s.verdict(bytes, held, claim, v)?;
        if !verdict.starts_with(want) {
            return Err(format!("{name}: Core's verdict {verdict}, the row names {want}"));
        }
        match (want, root_after) {
            ("realized", Some(r)) if r == *s.precommit.realize_root() => {}
            ("void", Some(r)) if r == *s.precommit.void_root() => {}
            ("invalid", None) => {}
            _ => return Err(format!("{name}: the root after is not the verdict's")),
        }
        let mut fields = vec![
            ("claim", claim.clone()),
            ("core", s.trader_core.encode().map_err(why("T°"))?),
            ("e", s.e.to_vec()),
            ("realize_root", s.precommit.realize_root().to_vec()),
            ("void_root", s.precommit.void_root().to_vec()),
            ("vault_id", s.vault_id.to_vec()),
            ("genesis_root", s.genesis_root.to_vec()),
            ("parent_root", s.genesis_root.to_vec()),
            ("genesis_preimage", s.genesis_preimage.clone()),
            ("market_policy", s.market_policy.clone()),
            ("parent_claim", s.parent_claim.clone()),
            (
                "setup_lineage_claim_ref",
                if v == Variant::OtherSetupClaim { OTHER_SETUP_CLAIM_REF } else { SETUP_CLAIM_REF }.to_vec(),
            ),
            (
                "held_parent_claim_ref",
                if v == Variant::OtherParentClaim { OTHER_PARENT_CLAIM_REF } else { derive::claim_ref(&s.parent_claim) }.to_vec(),
            ),
            ("objs", (s.objects.len() as u32).to_be_bytes().to_vec()),
            ("verdict", verdict.clone().into_bytes()),
        ];
        if let Some(r) = root_after {
            fields.push(("root_after", r.to_vec()));
        }
        if held != bytes {
            fields.push(("held_exercise", held.clone()));
        }
        for (field, value) in fields {
            put(&mut self.out, &format!("{name}_{field}"), &value);
        }
        for (i, obj) in s.objects.iter().enumerate() {
            put(&mut self.out, &format!("{name}_obj{i}"), obj);
        }
        self.summary.push(format!("{name}: {verdict}; exercise {} bytes, held {} bytes, claim {} bytes", bytes.len(), held.len(), claim.len()));
        Ok(())
    }
}

#[test]
fn sofi_resolutions_with_cores_verdicts() -> Result<(), String> {
    let t = trader(0xA1)?;
    let s = swap(&t, &t, 1_000, Extra::None)?;
    let records = s.records(&s.fulfillment)?;
    let exercise = s.exercise(records)?;
    let bytes = exercise.encode();
    let claim = s.claim()?;
    // Another trader's swap through the same vault from the same root, at the same attempt: it names the same key.
    let u = trader(0xB2)?;
    let o = swap(&t, &u, 2_000, Extra::None)?;
    if o.vault_id != s.vault_id || o.genesis_root != s.genesis_root {
        return Err("the other swap is not through the same vault at the same root".into());
    }
    let other = o.exercise(o.records(&o.fulfillment)?)?.encode();
    let mut b = Book { out: Vec::new(), names: Vec::new(), summary: Vec::new() };

    // Whole positions, each with Core's verdict.
    for (name, held, v, want) in [
        ("s_swap", &bytes, Variant::Honest, "realized"),
        ("s_void", &other, Variant::Honest, "void"),
        ("s_invalid_setup", &bytes, Variant::OtherSetupClaim, "invalid"),
        ("s_invalid_parent", &bytes, Variant::OtherParentClaim, "invalid"),
    ] {
        b.position_row(name, &s, &bytes, held, &claim, v, want)?;
    }
    // The swap with its closure carrying the trader's setup, and with it carrying another position's conditional
    // claim (the other trader's, at its own K_root): each recognized, each realized.
    let with_setup = swap(&t, &t, 1_000, Extra::Setup)?;
    let setup_x = with_setup.exercise(with_setup.records(&with_setup.fulfillment)?)?;
    let setup_bytes = setup_x.encode();
    b.position_row("s_closure_setup", &with_setup, &setup_bytes, &setup_bytes, &with_setup.claim()?, Variant::Honest, "realized")?;
    let other_claim = o.claim()?;
    let cond_ref = ValidationRef::ConditionalClaim {
        genesis: G,
        device_id: u.device,
        position: o.fulfillment.position(),
        fulfillment_id: derive::fulfillment_id(&o.fulfillment),
    };
    let with_claim = swap(&t, &t, 1_000, Extra::Claim(cond_ref, other_claim))?;
    let claim_x = with_claim.exercise(with_claim.records(&with_claim.fulfillment)?)?;
    let claim_bytes = claim_x.encode();
    b.position_row("s_closure_claim", &with_claim, &claim_bytes, &claim_bytes, &with_claim.claim()?, Variant::Honest, "realized")?;

    // The swap with its closure carrying a setup no leg names (the other trader's, under its own reference): Core
    // checks only that the bytes are the setup the reference names (conformance item 8), so it is realized.
    let unnamed_ref = ValidationRef::Setup { setup_ref: o.precommit.legs()[0].setup_ref };
    let with_unnamed = swap(&t, &t, 1_000, Extra::Claim(unnamed_ref, o.setup_env.clone()))?;
    let unnamed_x = with_unnamed.exercise(with_unnamed.records(&with_unnamed.fulfillment)?)?;
    let unnamed_bytes = unnamed_x.encode();
    b.position_row(
        "s_closure_unnamed_setup",
        &with_unnamed,
        &unnamed_bytes,
        &unnamed_bytes,
        &with_unnamed.claim()?,
        Variant::Honest,
        "realized",
    )?;

    // The exercise alone, each changed in one place.
    let base = parts_of(&exercise);

    let mut other = s.fulfillment.clone();
    other = TraderFulfillmentBody::new(
        *other.precommit_id(),
        other.policy_fulfillment_set().to_vec(),
        other.attempts().to_vec(),
        other.position() + 1,
        SIG_ALG,
        &t.pk,
        t.att,
    )
    .map_err(why("another F"))?;
    let bad_sig = sphincs_sign(&t.sk, &derive::fulfillment_signing_digest(&other)).map_err(why("m_F"))?;
    let mut p = base.clone();
    p.0 = s.f_envelope(&bad_sig)?;
    b.exercise_row("x_sig", "exercise", &rebuilt(p)?, Some("F's signature is over another F's m_F"))?;

    let mut p = base.clone();
    p.3.push(p.3[0].clone());
    b.exercise_row("x_witness_count", "exercise", &rebuilt(p)?, Some("two witnesses beside one leg"))?;

    let mut p = base.clone();
    let mut w = DlvPolicyFulfillmentBody::decode(&p.3[0]).map_err(why("the witness"))?;
    w.vault_id = [0xEE; 32];
    p.3[0] = w.encode();
    b.exercise_row("x_witness_vault", "exercise", &rebuilt(p)?, Some("the witness names another vault"))?;

    let mut p = base.clone();
    let other_pre = match s.preimage.settlement().clone() {
        SettlementBody::Swap { token_in, amount_in, token_out, exact_out, hops, trader_core, dlv_cores, closure } => SettlementPreimage::new(
            SettlementBody::Swap { token_in, amount_in: amount_in + 1, token_out, exact_out, hops, trader_core, dlv_cores, closure },
            s.preimage.trader_core().clone(),
            s.preimage.dlv_cores().to_vec(),
        )
        .map_err(why("another P(E)"))?,
        _ => return Err("not a swap".into()),
    };
    if derive::recompute_e(&other_pre).map_err(why("E"))? == s.e {
        return Err("the changed preimage recomputes P's E".into());
    }
    p.2 = other_pre.encode().map_err(why("another P(E)"))?;
    b.exercise_row("x_e", "exercise", &rebuilt(p)?, Some("recompute_e(P(E)) is not P.E"))?;

    let mut p = base.clone();
    let at = s.preimage.settlement().closure().refs().iter().position(|r| matches!(r, ValidationRef::SingleRootClaim { .. })).ok_or("the parent's reference")?;
    let last = p.4[at].len() - 1;
    p.4[at][last] ^= 1;
    b.exercise_row("x_closure", "exercise", &rebuilt(p)?, Some("the closure's parent claim is not its reference"))?;

    let mut p = base.clone();
    p.5.push(p.5[0].clone());
    b.exercise_row("x_records_count", "exercise", &rebuilt(p)?, Some("two records beside one leg"))?;

    let f1 = fulfillment_of(&t, &s.precommit, &s.preimage, 1)?;
    let r1 = s.records(&f1)?;
    let mut p = base.clone();
    p.5 = r1.records;
    p.6 = r1.proof;
    b.exercise_row("x_record_key", "exercise", &rebuilt(p)?, Some("the record's header names attempt 1's key, F attempt 0"))?;

    let mut trailing = bytes.clone();
    trailing.push(0);
    b.exercise_row("x_trailing", "exercise", &trailing, Some("a byte after the exercise"))?;

    let mut p = base.clone();
    let mid = p.6.len() / 2;
    p.6[mid] ^= 1;
    b.exercise_row("x_proof", "exercise", &rebuilt(p)?, Some("the records' proof does not verify (b3's verifier)"))?;

    // The setup in the closure with its signature's last byte changed, and the conditional claim in the closure with
    // its last byte changed (its F's signature then fails).
    let mut p = parts_of(&setup_x);
    let at = with_setup.preimage.settlement().closure().refs().iter().position(|r| matches!(r, ValidationRef::Setup { .. })).ok_or("the setup's reference")?;
    let last = p.4[at].len() - 1;
    p.4[at][last] ^= 1;
    b.exercise_row("x_setup_sig", "exercise", &rebuilt(p)?, Some("the closure's setup does not verify"))?;
    let mut p = parts_of(&claim_x);
    let at = with_claim.preimage.settlement().closure().refs().iter().position(|r| matches!(r, ValidationRef::ConditionalClaim { .. })).ok_or("the claim's reference")?;
    let last = p.4[at].len() - 1;
    p.4[at][last] ^= 1;
    b.exercise_row("x_claim_object", "exercise", &rebuilt(p)?, Some("the closure's conditional claim does not verify"))?;

    let mut out = Vec::new();
    put(&mut out, "rows", b.names.join(",").as_bytes());
    out.extend_from_slice(&b.out);
    for line in &b.summary {
        eprintln!("SR {line}");
    }
    kept_vector("sofi_resolution.bin", &out)
}

/// The setups vector (`vectors/sofi_setups.bin`): positions whose setup names a signed single-root claim of the
/// trader's, each with Core's verdict over the whole position (`Swap::verdict`). The fields as the resolution
/// vector's: `rows` once, then for each row `{row}_claim` (what `K_root(q)` holds), `{row}_precommit` (`P`'s body),
/// `{row}_setup` (the setup envelope the verifier fetches under the setup's reference), `{row}_setup_pos` (u64
/// big-endian), `{row}_setup_claim` (the claim the verifier's lineage accepted at the setup's position; empty when it
/// holds none), `{row}_verdict` (Core's: `realized`, `invalid...` or `refused: ...`).
#[test]
fn sofi_setups_with_cores_verdicts() -> Result<(), String> {
    let t = trader(0xA1)?;
    let mut out = Vec::new();
    let mut names = Vec::new();
    for (name, kind, v, want) in [
        ("u_honest", SetupKind::Honest, Variant::Honest, "realized"),
        ("u_other_claim", SetupKind::Honest, Variant::OtherSetupClaim, "invalid"),
        ("u_other_vault", SetupKind::OtherVault, Variant::Honest, "invalid"),
        ("u_other_key", SetupKind::OtherKey, Variant::Honest, "invalid"),
        ("u_other_trader", SetupKind::OtherTrader, Variant::Honest, "invalid"),
        ("u_late", SetupKind::Late, Variant::Honest, "invalid"),
        ("u_high", SetupKind::High, Variant::Honest, "realized"),
        ("u_sofi", SetupKind::Sofi, Variant::Honest, "realized"),
        ("u_sofi_other_claim", SetupKind::Sofi, Variant::OtherSetupClaim, "invalid"),
        ("x_setup_sig", SetupKind::Honest, Variant::BadSetupSignature, "refused"),
        ("x_no_lineage", SetupKind::Honest, Variant::NoSetupLineage, "refused"),
        ("x_body_class", SetupKind::Honest, Variant::Malformed(0), "refused"),
        ("x_body_schema", SetupKind::Honest, Variant::Malformed(1), "refused"),
        ("x_key_alg", SetupKind::Honest, Variant::Malformed(2), "refused"),
        ("x_key_len", SetupKind::Honest, Variant::Malformed(3), "refused"),
        ("x_trailing", SetupKind::Honest, Variant::Malformed(4), "refused"),
        ("x_env_alg", SetupKind::Honest, Variant::Malformed(5), "refused"),
        ("x_env_schema", SetupKind::Honest, Variant::Malformed(6), "refused"),
        ("x_sig_len", SetupKind::Honest, Variant::Malformed(7), "refused"),
    ] {
        let s = swap_with(&t, &t, 1_000, Extra::None, kind)?;
        let body = SofiSetupBody::decode(&s.setup_body).map_err(why("the setup body"))?;
        if domain_hash_bytes(dsm::common::domain_tags::TAG_DSM_SOFI_SETUP_SIGN, &s.setup_body) != derive::setup_signing_digest(&body) {
            return Err("a malformed body's signing digest is not m_setup's rule".into());
        }
        let bytes = s.exercise(s.records(&s.fulfillment)?)?.encode();
        let claim = s.claim()?;
        let (verdict, _) = s.verdict(&bytes, &bytes, &claim, v)?;
        eprintln!("SU {name}: {verdict}");
        if !verdict.starts_with(want) {
            return Err(format!("{name}: Core's verdict {verdict}, the row names {want}"));
        }
        for (field, value) in [
            ("claim", claim),
            ("precommit", s.precommit.encode()),
            ("setup", s.setup_bytes(v)),
            ("setup_pos", s.setup_pos.to_be_bytes().to_vec()),
            ("setup_claim", s.lineage_claim(v)),
            ("verdict", verdict.into_bytes()),
        ] {
            put(&mut out, &format!("{name}_{field}"), &value);
        }
        names.push(name);
    }
    let mut all = Vec::new();
    put(&mut all, "rows", names.join(",").as_bytes());
    all.extend_from_slice(&out);
    kept_vector("sofi_setups.bin", &all)
}

// ── Multi-leg routes (`vectors/sofi_route.bin`) ──

/// The setups of a two-leg route.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum RouteKind {
    /// Each leg names its own vault's setup, fetched under its reference.
    Honest,
    /// Each leg names its own vault's setup, and the closure carries both.
    ClosureSetups,
    /// Both legs name the first vault's setup, which the closure carries: the second leg's setup names another vault
    /// (conformance item 7; validation's `SetupNotThisVault`).
    SharedSetup,
}

/// One vault of a route, at its accepted genesis.
struct RouteVault {
    vault_id: D32,
    genesis_root: D32,
    accepted: dsm::sofi::lineage::AcceptedVaultGenesis,
    genesis_preimage: Vec<u8>,
    /// The market, fee and release policies' bytes.
    policies: [Vec<u8>; 3],
}

/// A leg's setup: its envelope, its position and the signed single-root claim the trader's lineage accepted there.
#[derive(Clone)]
struct RouteSetup {
    env: Vec<u8>,
    pos: u64,
    claim: Vec<u8>,
}

/// A two-leg route through two market vaults (token 0 to token 1 to token 2), and its exercise's parts.
struct Route {
    /// The trader's genesis.
    genesis: D32,
    precommit: TraderPrecommitBody,
    fulfillment: TraderFulfillmentBody,
    signature: Vec<u8>,
    preimage: SettlementPreimage,
    trader_core: TraderCore,
    e: D32,
    evidence: Evidence,
    closure: BTreeMap<ValidationRef, Vec<u8>>,
    parent_claim: Vec<u8>,
    /// In P's leg order (ascending vault id).
    vaults: Vec<RouteVault>,
    /// Each leg's setup, in P's leg order.
    setups: Vec<RouteSetup>,
    /// What validation reads: each vault's three policies (P's leg order), the pre-balance, the three token policies.
    objects: Vec<Vec<u8>>,
}

/// The route's vaults' owner and tokens: the fixture owner (no key) at `P_CREATE + j` with the trader's tokens, or a
/// keyed owner whose register created the tokens and the vaults (`vectors/sofi_route_owner.bin`).
struct RouteOwner {
    genesis: D32,
    device: D32,
    /// Vault j's creation position.
    create: [u64; 2],
    /// The three tokens, Core's order: commit and policy bytes (none for a pre-rooted token, ERA).
    tokens: Vec<(D32, Vec<u8>)>,
    /// Vault j's genesis reserves.
    reserves: [(u64, u64); 2],
}

fn fixture_owner(t: &Trader) -> RouteOwner {
    let mut tokens: Vec<(D32, Vec<u8>)> = (0..3u8)
        .map(|i| {
            let b = token_policy_bytes(t, i);
            (domain_hash_bytes(TAG_DSM_POLICY, &b), b)
        })
        .collect();
    tokens.sort();
    RouteOwner { genesis: OWNER_G, device: OWNER_DEV, create: [P_CREATE, P_CREATE + 1], tokens, reserves: [(RESERVE_A, RESERVE_B); 2] }
}

fn route(t: &Trader, amount_in: u64, kind: RouteKind) -> Result<Route, String> {
    route_with(t, amount_in, kind, &fixture_owner(t))
}

fn route_with(t: &Trader, amount_in: u64, kind: RouteKind, owner: &RouteOwner) -> Result<Route, String> {
    route_of(t, G, amount_in, kind, owner, None)
}

/// A trader whose register Core admitted (`vectors/sofi_route_trader.bin`): each setup's envelope, its body's `p`,
/// the claim the register holds at `p` and that claim's root, in the route's vault order (vault j of the pair
/// (token j, token j + 1)); the leaves of its tree at P's position `p_pos` (after its last setup), and its claim there.
struct RealTrader {
    setups: Vec<(Vec<u8>, u64, Vec<u8>, D32)>,
    leaves: Vec<(D32, D32)>,
    p_pos: u64,
    parent_claim: Vec<u8>,
    /// Its balances at P (token, amount), as its steps' witnesses state them.
    balances: Vec<(D32, u64)>,
}

impl RealTrader {
    /// What the trader holds of `token` at P (its balance leaf at `key`), zero when the leaf is absent; the leaf's value
    /// held to the amount its witnesses state.
    fn balance(&self, key: &D32, token: &D32) -> Result<u64, String> {
        let leaf = self.leaves.iter().find(|(k, _)| k == key).map(|(_, v)| *v);
        let amount = self.balances.iter().find(|(t, _)| t == token).map(|(_, a)| *a);
        match (leaf, amount) {
            (None, None) => Ok(0),
            (Some(v), Some(a)) if v == balance_value(*token, a)? => Ok(a),
            _ => Err("the real trader's balance leaf is not its witnesses' amount".into()),
        }
    }
}

/// The route of `route_with`, by the trader `t` of genesis `tg`: the fixture trader (`real` none: its setups at
/// SETUP_POS - 1 + j over fixture claims, its tree its spent balance and the relationships, P at P_POS over a claim
/// signed here), or a trader whose register Core admitted (`real`).
fn route_of(t: &Trader, tg: D32, amount_in: u64, kind: RouteKind, owner: &RouteOwner, real: Option<&RealTrader>) -> Result<Route, String> {
    let p_pos = real.map_or(P_POS, |r| r.p_pos);
    let tokens = owner.tokens.clone();
    let token_policies: BTreeMap<D32, Vec<u8>> = tokens.iter().filter(|t| !t.1.is_empty()).cloned().collect();
    let (owner_g, owner_dev) = (owner.genesis, owner.device);

    // Vault j: the pair (token j, token j + 1), created by the owner at its creation position j.
    let mut made = Vec::new();
    for j in 0..2usize {
        let (a, b) = (tokens[j].0, tokens[j + 1].0);
        let market = MarketPolicy::beta_constant_product(a, b).map_err(why("a market policy"))?;
        let fee = FeePolicy::new(FEE_BPS).map_err(why("a fee policy"))?;
        let release = ReleasePolicy::beta_owner_local_full_close();
        let policies = [market.encode(), fee.encode(), release.encode()];
        let create = owner.create[j];
        let state = VaultStateLeaf {
            owner_genesis: owner_g,
            owner_device_id: owner_dev,
            create_position: create,
            market_policy: policy_addr(class::MARKET_POLICY, &policies[0])?,
            fee_policy: policy_addr(class::FEE_POLICY, &policies[1])?,
            release_policy: policy_addr(class::RELEASE_POLICY, &policies[2])?,
            storage_set_id: set_id()?,
            generation: 0,
            reserve_a: owner.reserves[j].0,
            reserve_b: owner.reserves[j].1,
            status: VAULT_STATUS_ACTIVE,
        };
        let gp = VaultGenesisPreimage { owner_genesis: owner_g, owner_device_id: owner_dev, create_position: create, state: state.clone() };
        let vault_id = gp.vault_id();
        let genesis_root = dsm::sofi::lineage::genesis_root(&vault_id, &state).map_err(why("R_0"))?;
        let genesis_preimage = gp.encode().map_err(why("a genesis preimage"))?;
        let creation = dsm::sofi::wire::VaultCreation { vault_id, genesis_root, amount_a: owner.reserves[j].0, amount_b: owner.reserves[j].1 };
        let owner_op = Operation::SofiVaultCreate {
            genesis_preimage: genesis_preimage.clone(),
            creation: creation.encode(),
            market_policy_preimage: policies[0].clone(),
            funding_a_policy_commit: a,
            funding_b_policy_commit: b,
            funding_policies: [&tokens[j].1, &tokens[j + 1].1].into_iter().filter(|p| !p.is_empty()).cloned().collect(),
            signature: Vec::new(),
        };
        let accepted = kept_genesis_accepted(
            NETWORK,
            &genesis_preimage,
            &KeptOwnerCreation { genesis: owner_g, device_id: owner_dev, position: create, operation: owner_op },
            &token_policies,
        )
        .map_err(why("a genesis Core accepts"))?;
        genesis_tree(&accepted).map_err(why("a genesis tree"))?;
        made.push((RouteVault { vault_id, genesis_root, accepted, genesis_preimage, policies }, state, a, b));
    }

    // The setups: vault j's at position SETUP_POS - 1 + j, each naming the claim the lineage accepted there.
    let mut own_setups = Vec::new();
    for (j, (v, ..)) in made.iter().enumerate() {
        if let Some(r) = real {
            let (env, pos, claim, _) = r.setups[j].clone();
            let (setup_ref, signed) = dsm::sofi::publication::recognize_setup(&env).ok_or("a real setup's envelope")?;
            if signed.body.vault_id() != &v.vault_id || setup_ref != derive::setup_ref(&signed.body) {
                return Err("a real setup of another vault".into());
            }
            own_setups.push((setup_ref, RouteSetup { env, pos, claim }));
            continue;
        }
        let pos = SETUP_POS - 1 + j as u64;
        let claim = root_claim(t, pos, [0x9A ^ j as u8; 32])?;
        let body = SofiSetupBody::new(tg, t.device, pos, v.vault_id, derive::claim_ref(&claim), [0xB0; 32], SIG_ALG, &t.pk)
            .map_err(why("a setup"))?;
        let sig = sphincs_sign(&t.sk, &derive::setup_signing_digest(&body)).map_err(why("m_setup"))?;
        let env = Publication::Setup { body: &body, signature: &sig }.object_bytes().map_err(why("a setup envelope"))?;
        own_setups.push((derive::setup_ref(&body), RouteSetup { env, pos, claim }));
    }
    // What each vault's leg names, by vault (made's order).
    let named: Vec<(D32, RouteSetup)> = match kind {
        RouteKind::SharedSetup => vec![own_setups[0].clone(), own_setups[0].clone()],
        _ => own_setups.clone(),
    };

    // Each vault's core, and the hop through it.
    let mut amount = amount_in;
    let (mut cores, mut hops, mut bases) = (Vec::new(), Vec::new(), Vec::new());
    for (j, (v, state, a, b)) in made.iter().enumerate() {
        let base = derive::relationship_leaf_genesis(&derive::setup_id(&tg, &t.device, own_setups[j].1.pos, &v.vault_id));
        let state_key = derive::vault_state_key(&v.vault_id);
        let rel_key = derive::relationship_key(&tg, &t.device, &v.vault_id);
        let mut tree = EconomicSmt::new();
        tree.insert(state_key, derive::vault_state_leaf_value(state).map_err(why("V_0"))?);
        if tree.root() != v.genesis_root {
            return Err("a vault's one-leaf tree is not R_0".into());
        }
        let (ra, rb) = owner.reserves[j];
        let out = constant_product_output_classified(amount, ra, rb, FEE_BPS).map_err(why("a hop's output"))?;
        let post = VaultStateLeaf { generation: 1, reserve_a: ra + amount, reserve_b: rb - out, ..state.clone() };
        let mut entries = vec![
            CoreEntry::Mutation {
                key: state_key,
                pre: derive::vault_state_leaf_value(state).map_err(why("V_0"))?,
                post: derive::vault_state_leaf_value(&post).map_err(why("V_1"))?,
                path: tree.siblings(&state_key).to_vec(),
            },
            CoreEntry::Relationship { genesis: tg, device_id: t.device, vault_id: v.vault_id, base, path: tree.siblings(&rel_key).to_vec() },
        ];
        entries.sort_by_key(|e| e.key());
        cores.push(DlvCore::new(v.vault_id, v.genesis_root, tg, t.device, base, entries).map_err(why("a DLV core"))?);
        hops.push(SwapHop {
            vault_id: v.vault_id,
            parent_root: v.genesis_root,
            setup_ref: named[j].0,
            token_in: *a,
            amount_in: amount,
            token_out: *b,
            amount_out: out,
        });
        bases.push((v.vault_id, rel_key, base));
        amount = out;
    }
    let amount_out = amount;
    let (token_in, token_out) = (tokens[0].0, tokens[2].0);

    // The trader's side: token 0 spent, token 2 credited, a relationship with each vault.
    let in_key = balance_key(&tg, &t.device, &token_in);
    let out_key = balance_key(&tg, &t.device, &token_out);
    let mut trader_tree = EconomicSmt::new();
    match real {
        None => {
            trader_tree.insert(in_key, balance_value(token_in, HELD)?);
            for (vault_id, rel_key, base) in &bases {
                trader_tree.insert(*rel_key, derive::trader_relationship_leaf_value(&TraderRelationshipLeaf { vault_id: *vault_id, leaf: *base }));
            }
        }
        Some(r) => {
            for (key, value) in &r.leaves {
                trader_tree.insert(*key, *value);
            }
            let held = |key: &D32| r.leaves.iter().find(|(k, _)| k == key).map(|(_, v)| *v);
            if held(&in_key) != Some(balance_value(token_in, HELD)?) || held(&out_key).is_some() {
                return Err("the real trader does not hold what the route spends".into());
            }
            for (vault_id, rel_key, base) in &bases {
                if held(rel_key) != Some(derive::trader_relationship_leaf_value(&TraderRelationshipLeaf { vault_id: *vault_id, leaf: *base })) {
                    return Err("the real trader's relationship with a vault is not its setup's".into());
                }
            }
        }
    }
    let pre_balance = TraderPreBalance::new(tg, t.device, token_in, HELD).map_err(why("the pre-balance"))?;
    let mut trader_entries = vec![
        CoreEntry::Mutation {
            key: in_key,
            pre: balance_value(token_in, HELD)?,
            post: balance_value(token_in, HELD - amount_in)?,
            path: trader_tree.siblings(&in_key).to_vec(),
        },
        CoreEntry::Mutation {
            key: out_key,
            pre: ABSENT_LEAF,
            post: balance_value(token_out, amount_out)?,
            path: trader_tree.siblings(&out_key).to_vec(),
        },
    ];
    for (vault_id, rel_key, base) in &bases {
        trader_entries.push(CoreEntry::Relationship { genesis: tg, device_id: t.device, vault_id: *vault_id, base: *base, path: trader_tree.siblings(rel_key).to_vec() });
    }
    trader_entries.sort_by_key(|e| e.key());
    let trader_core = TraderCore::new(tg, t.device, p_pos + 1, trader_tree.root(), trader_entries).map_err(why("T°"))?;

    // The parent claim, the pre-balance and the setups the closure carries.
    let parent_claim = match real {
        None => {
            let parent_body = EconomicRootClaimBody::new(tg, t.device, P_POS, trader_tree.root(), [0x78; 32], set_id()?, SIG_ALG, &t.pk, t.att)
                .map_err(why("the parent claim's body"))?;
            sign_economic_root_claim(&parent_body, &t.sk).map_err(why("the parent claim"))?
        }
        Some(r) => r.parent_claim.clone(),
    };
    let parent_ref = ValidationRef::SingleRootClaim { claim_ref: derive::claim_ref(&parent_claim) };
    let pre_ref = ValidationRef::ContentAddr {
        object_class: class::SOFI_TRADER_PRE_BALANCE,
        addr: derive::trader_pre_balance_addr(&pre_balance),
    };
    let mut closure = BTreeMap::from([(parent_ref, parent_claim.clone()), (pre_ref, pre_balance.encode())]);
    if kind != RouteKind::Honest {
        for (setup_ref, s) in &named {
            closure.insert(ValidationRef::Setup { setup_ref: *setup_ref }, s.env.clone());
        }
    }
    let mut refs: Vec<ValidationRef> = closure.keys().cloned().collect();
    refs.sort_by_key(ValidationRef::encode);
    let closure_index = PreEClosureIndex::new(refs).map_err(why("the closure"))?;

    // B°, P(E) (cores ascending by vault id), E, P (legs ascending by vault id) and F.
    let mut order: Vec<usize> = (0..2).collect();
    order.sort_by_key(|&j| made[j].0.vault_id);
    let core_refs = order
        .iter()
        .map(|&j| Ok(derive::dlv_core_digest(&cores[j].encode().map_err(why("a DLV core"))?)))
        .collect::<Result<Vec<D32>, String>>()?;
    let settlement = SettlementBody::Swap {
        token_in,
        amount_in,
        token_out,
        exact_out: amount_out,
        hops: hops.clone(),
        trader_core: derive::trader_core_digest(&trader_core.encode().map_err(why("T°"))?),
        dlv_cores: core_refs,
        closure: closure_index,
    };
    let sorted_cores = order.iter().map(|&j| cores[j].clone()).collect();
    let preimage = SettlementPreimage::new(settlement, trader_core.clone(), sorted_cores).map_err(why("P(E)"))?;
    let e = derive::recompute_e(&preimage).map_err(why("E"))?;
    let realize = realize_root(&trader_core, &e).map_err(why("the realize root"))?;
    let legs = order
        .iter()
        .map(|&j| PrecommitLeg { vault_id: made[j].0.vault_id, parent_root: made[j].0.genesis_root, setup_ref: named[j].0 })
        .collect();
    let precommit = TraderPrecommitBody::new(
        tg,
        t.device,
        p_pos,
        ParentClaimRef::SingleRoot { claim_ref: derive::claim_ref(&parent_claim) },
        e,
        legs,
        realize,
        trader_tree.root(),
        set_id()?,
        SIG_ALG,
        &t.pk,
    )
    .map_err(why("P"))?;
    let fulfillment = fulfillment_of(t, &precommit, &preimage, 0)?;
    let signature = sphincs_sign(&t.sk, &derive::fulfillment_signing_digest(&fulfillment)).map_err(why("m_F"))?;

    // What validation reads.
    let mut objects_map = BTreeMap::new();
    let mut objects = Vec::new();
    let mut vault_leaves = BTreeMap::new();
    for &j in &order {
        let (v, state, ..) = &made[j];
        for (class, bytes) in [class::MARKET_POLICY, class::FEE_POLICY, class::RELEASE_POLICY].into_iter().zip(&v.policies) {
            objects_map.insert(policy_addr(class, bytes)?, bytes.clone());
            objects.push(bytes.clone());
        }
        vault_leaves.insert((v.vault_id, derive::vault_state_key(&v.vault_id)), VaultLeafPre::State(state.clone()));
        vault_leaves.insert((v.vault_id, derive::relationship_key(&tg, &t.device, &v.vault_id)), VaultLeafPre::Absent);
    }
    objects_map.insert(derive::trader_pre_balance_addr(&pre_balance), pre_balance.encode());
    objects.push(pre_balance.encode());
    objects.extend(tokens.iter().filter(|(_, b)| !b.is_empty()).map(|(_, b)| b.clone()));
    let mut setups = BTreeMap::new();
    let mut setup_lineages = BTreeMap::new();
    for (setup_ref, s) in &named {
        setups.insert(*setup_ref, s.env.clone());
        let accepted = AcceptedClaim::rehydrate_from_admitted_store(
            tg,
            t.device,
            AdmittedEconomicPosition::SingleRoot {
                economic_position: s.pos,
                economic_root: match real {
                    None => [0x9A ^ (s.pos + 1 - SETUP_POS) as u8; 32],
                    Some(r) => r.setups.iter().find(|x| x.1 == s.pos).map(|x| x.3).ok_or("a real setup's root")?,
                },
                claim_ref: derive::claim_ref(&s.claim),
            },
        )
        .map_err(why("a setup's accepted claim"))?;
        setup_lineages.insert(s.pos, SetupLineage::Accepted(accepted));
    }
    let evidence = Evidence { objects: objects_map, vault_leaves, setups, token_policies, setup_lineages };
    let leg_setups = order.iter().map(|&j| named[j].1.clone()).collect();
    let mut slots: Vec<Option<RouteVault>> = made.into_iter().map(|m| Some(m.0)).collect();
    let vaults: Vec<RouteVault> = order.iter().filter_map(|&j| slots[j].take()).collect();
    if vaults.windows(2).any(|w| w[0].vault_id >= w[1].vault_id) {
        return Err("the route's vaults are not in P's leg order".into());
    }
    Ok(Route { genesis: tg, precommit, fulfillment, signature, preimage, trader_core, e, evidence, closure, parent_claim, vaults, setups: leg_setups, objects })
}

impl Route {
    fn records(&self) -> Result<LegRecords, String> {
        let steps = leg_steps(&self.precommit, &self.fulfillment, &self.preimage, &self.evidence, &|vault_id, _| {
            let v = self.vaults.iter().find(|v| v.vault_id == *vault_id)?;
            genesis_tree(&v.accepted).ok().map(|tree| LegParent::Genesis(Box::new(tree)))
        })
        .map_err(why("the legs' steps"))?;
        steps.prove().map_err(why("the legs' proof"))
    }

    fn conformance_evidence(&self) -> ConformanceEvidence {
        ConformanceEvidence {
            precommit: self.precommit.clone(),
            preimage: self.preimage.clone(),
            closure: self.closure.clone(),
            setups: self.evidence.setups.clone(),
            prior_attempts: BTreeMap::new(),
            parent_fulfillment: None,
        }
    }

    fn exercise(&self) -> Result<SofiExercise, String> {
        let own = BTreeMap::new();
        exercise_from_objects(
            &ExerciseObjects {
                precommit: &self.precommit,
                preimage: &self.preimage,
                fulfillment: &self.fulfillment,
                fulfillment_signature: &self.signature,
                own_objects: &own,
            },
            &self.conformance_evidence(),
            self.records()?,
        )
        .map_err(why("the exercise"))
    }

    fn f_envelope(&self) -> Result<Vec<u8>, String> {
        Publication::Fulfillment { body: &self.fulfillment, signature: &self.signature }.object_bytes().map_err(why("F's envelope"))
    }

    fn claim(&self) -> Result<Vec<u8>, String> {
        Ok(AuthorizedSofiResolutionClaim::new(self.f_envelope()?, self.precommit.encode()).map_err(why("the claim"))?.encode())
    }

    /// Core's verdict at q over the exercise `x` held at every leg's key, as `Swap::verdict` (each leg's chain from its
    /// vault's accepted genesis); a Release reads `release_cells`, what its vault's kind binds it to.
    fn verdict(&self, x: &[u8], claim: &[u8], release_cells: Option<&EscrowCellRead>) -> Result<(String, Option<D32>), String> {
        self.verdict_held(x, x, claim, release_cells)
    }

    /// The same verdict with every leg's key holding `held` (another operation's exercise, for a key lost) in place of
    /// the position's own exercise `x`.
    fn verdict_held(&self, x: &[u8], held: &[u8], claim: &[u8], release_cells: Option<&EscrowCellRead>) -> Result<(String, Option<D32>), String> {
        let members = members()?;
        let set = set_id()?;
        let cells = PositionCells::new(&self.genesis, self.precommit.device_id(), self.fulfillment.position(), self.precommit.void_root(), &members, &set)
            .map_err(why("the position's cells"))?;
        let ful = written(cells.fulfillment(), &cells.keeps_fulfillment(), &self.f_envelope()?)?;
        let root = written(cells.root().routed(), &cells.root().keeps(), claim)?;
        let registration = match fulfillment_registered(&cells, &ful, &root) {
            Ok(r) => r,
            Err(m) => return Ok((format!("refused: the registration is not established: {m:?}"), None)),
        };
        let mut reads = Vec::new();
        for (leg, attempt) in self.precommit.legs().iter().zip(self.fulfillment.attempts()) {
            let cell = AttemptCell::new(&leg.vault_id, &leg.parent_root, attempt.attempt, &members, &set).map_err(why("an attempt cell"))?;
            let held = written(cell.routed(), &cell.keeps(), held)?;
            match attempt_resolution(&cell, &held) {
                Ok(r) if r.exercise().is_some() => reads.push(r),
                Ok(_) => return Ok(("refused: an attempt cell holds no exercise of this key".into(), None)),
                Err(m) => return Ok((format!("refused: an attempt cell is not established: {m:?}"), None)),
            }
        }
        let Some(exercise) = recognize_exercise(x) else {
            return Ok(("refused: the position's own exercise is not recognized".into(), None));
        };
        let chains: Vec<VaultChain> = self.vaults.iter().map(|v| VaultChain::from_genesis(&v.accepted)).collect();
        let legs: Vec<LegReads<'_>> = reads
            .iter()
            .zip(&chains)
            .map(|(cell, chain)| LegReads { cell, chain: Some(chain), walk: None, parent_state: None })
            .collect();
        let conformance = self.conformance_evidence();
        let parent = TraderAtParent::Held(ResolvedParent {
            economic_position: self.precommit.position(),
            selected_root: *self.precommit.void_root(),
            named: *self.precommit.parent_claim_ref(),
        });
        let facts = match establish(&ExerciseReads {
            exercise: &exercise,
            registration: &registration,
            conformance: &conformance,
            evidence: &self.evidence,
            parent: Some(parent),
            legs: &legs,
            verdict: release_cells,
        }) {
            Ok(f) => f,
            Err(n) => return Ok((format!("refused: not established: {n:?}"), None)),
        };
        let previous = ValidatedEconomicRoot::rehydrate_from_admitted_store(AdmittedEconomicPosition::SingleRoot {
            economic_position: self.precommit.position(),
            economic_root: *self.precommit.void_root(),
            claim_ref: derive::claim_ref(&self.parent_claim),
        })
        .map_err(why("the kept root at p"))?;
        match advance_peer_resolved(
            &previous,
            &self.precommit,
            &self.fulfillment,
            self.precommit.parent_claim_ref(),
            &Established::Facts(Box::new(facts)),
        ) {
            Ok(a) => Ok((
                match a.resolution {
                    Resolution::Realized => "realized".into(),
                    Resolution::Void => "void".into(),
                    Resolution::Invalid => "invalid".into(),
                },
                Some(a.root.economic_root()),
            )),
            Err(e) => Ok((format!("invalid: {e:?}"), None)),
        }
    }
}

/// The routes vector (`vectors/sofi_route.bin`): two-leg routes built with Core, each with Core's verdicts. Fields as
/// the resolution vector's: `rows` once, then for each row `{row}_exercise` (what every leg's key holds),
/// `{row}_recognized` (`yes` or `no`), `{row}_claim` (what `K_root(q)` holds), `{row}_core` (`CCB(T°)`), `{row}_e`,
/// `{row}_legs` (u32 count), and for each leg `i` in P's order `{row}_vault{i}`, `{row}_genesis_root{i}`,
/// `{row}_genesis_preimage{i}`, `{row}_setup{i}` (the envelope the verifier fetches under the leg's setup reference),
/// `{row}_setup_pos{i}` (u64 big-endian), `{row}_setup_claim{i}` (the claim the lineage accepted there); then
/// `{row}_objs` (u32 count) and `{row}_obj{i}` (each vault's market, fee and release policies in P's leg order, the
/// pre-balance, the three token policies); `{row}_conformance` (Core's `fulfillment_conformance`), `{row}_validation`
/// (Core's `validation::validate`), `{row}_verdict` (Core's resolution: `realized`, `void`, `invalid...`).
///
/// Rows:
/// - `m_route`: the route, each leg's setup fetched; realized.
/// - `m_route_closure`: the same with the closure carrying both setups; realized.
/// - `m_shared_setup`: both legs naming the first vault's setup, which the closure carries; conformance Invalid (item
///   7: the second leg's setup names another vault), validation `Invalid(SetupNotThisVault)`, resolution invalid.
/// One route row as the routes vector writes it: Core's recognition, conformance, validation and verdict (as `want`
/// names), the exercise, the claim, T°, E, each leg's vault and setup, the objects validation reads; `extra` fields
/// after.
fn route_row(
    out: &mut Vec<u8>,
    name: &str,
    r: &Route,
    kind: RouteKind,
    want: &str,
    extra: &[(String, Vec<u8>)],
    release_cells: Option<&EscrowCellRead>,
) -> Result<(), String> {
    route_row_held(out, name, r, kind, want, extra, release_cells, None)
}

/// [`route_row`] with every leg's key holding `held` (another operation's exercise) when given, for a key lost.
#[allow(clippy::too_many_arguments)]
fn route_row_held(
    out: &mut Vec<u8>,
    name: &str,
    r: &Route,
    kind: RouteKind,
    want: &str,
    extra: &[(String, Vec<u8>)],
    release_cells: Option<&EscrowCellRead>,
    held: Option<&[u8]>,
) -> Result<(), String> {
    use dsm::sofi::conformance::fulfillment_conformance;
    let bytes = r.exercise()?.encode();
    let recognized = recognize_exercise(&bytes).is_some();
    let claim = r.claim()?;
    let conformance = format!("{:?}", fulfillment_conformance(&r.fulfillment, &r.signature, &r.conformance_evidence()));
    let validation = format!("{:?}", dsm::sofi::validation::validate(&r.precommit, &r.preimage, &r.evidence));
    let (verdict, root_after) = r.verdict_held(&bytes, held.unwrap_or(&bytes), &claim, release_cells)?;
    eprintln!("SM {name}: recognized={recognized} conformance={conformance} validation={validation} verdict={verdict}");
    if !recognized || !verdict.starts_with(want) {
        return Err(format!("{name}: Core's verdict {verdict} (recognized {recognized}), the row names {want}"));
    }
    match (want, kind) {
        ("realized", _) if root_after == Some(*r.precommit.realize_root()) && validation == "Ok(())" && conformance == "Ok(Valid)" => {}
        // Valid, conformant, storage-resolved and lost (a key, or a release's verdict): Void installs the void root.
        ("void", RouteKind::Honest) if root_after == Some(*r.precommit.void_root()) && validation == "Ok(())" && conformance == "Ok(Valid)" => {}
        ("invalid", RouteKind::SharedSetup)
            if validation == "Err(Invalid(SetupNotThisVault))" && conformance.starts_with("Ok(Invalid(") => {}
        // A release whose computed cells hold nothing on its outcome: valid, conformant, never final (Unsettled).
        ("invalid: FactsIncomplete(StorageNotFinal)", RouteKind::Honest)
            if release_cells.is_some() && validation == "Ok(())" && conformance == "Ok(Valid)" => {}
        _ => return Err(format!("{name}: Core's verdicts are not the row's: {conformance}, {validation}, {verdict}")),
    }
    let mut fields = vec![
        ("kind".to_string(), b"position".to_vec()),
        ("exercise".to_string(), bytes.clone()),
        ("recognized".to_string(), b"yes".to_vec()),
        ("claim".to_string(), claim),
        ("core".to_string(), r.trader_core.encode().map_err(why("T°"))?),
        ("e".to_string(), r.e.to_vec()),
        ("legs".to_string(), (r.vaults.len() as u32).to_be_bytes().to_vec()),
    ];
    for (i, (v, s)) in r.vaults.iter().zip(&r.setups).enumerate() {
        fields.push((format!("vault{i}"), v.vault_id.to_vec()));
        fields.push((format!("genesis_root{i}"), v.genesis_root.to_vec()));
        fields.push((format!("genesis_preimage{i}"), v.genesis_preimage.clone()));
        fields.push((format!("setup{i}"), s.env.clone()));
        fields.push((format!("setup_pos{i}"), s.pos.to_be_bytes().to_vec()));
        fields.push((format!("setup_claim{i}"), s.claim.clone()));
    }
    fields.push(("objs".to_string(), (r.objects.len() as u32).to_be_bytes().to_vec()));
    for (i, obj) in r.objects.iter().enumerate() {
        fields.push((format!("obj{i}"), obj.clone()));
    }
    fields.push(("conformance".to_string(), conformance.into_bytes()));
    fields.push(("validation".to_string(), validation.into_bytes()));
    fields.push(("verdict".to_string(), verdict.into_bytes()));
    fields.extend(extra.iter().cloned());
    for (field, value) in fields {
        put(out, &format!("{name}_{field}"), &value);
    }
    Ok(())
}

#[test]
fn sofi_routes_with_cores_verdicts() -> Result<(), String> {
    let t = trader(0xA1)?;
    let mut out = Vec::new();
    let mut names = Vec::new();
    for (name, kind, want) in [
        ("m_route", RouteKind::Honest, "realized"),
        ("m_route_closure", RouteKind::ClosureSetups, "realized"),
        ("m_shared_setup", RouteKind::SharedSetup, "invalid"),
    ] {
        let r = route(&t, 1_000, kind)?;
        route_row(&mut out, name, &r, kind, want, &[], None)?;
        names.push(name);
    }
    let mut all = Vec::new();
    put(&mut all, "rows", names.join(",").as_bytes());
    all.extend_from_slice(&out);
    kept_vector("sofi_route.bin", &all)
}

/// The routes over a keyed owner's vaults (`vectors/sofi_route_keyed.bin`, the routes vector's layout): the vaults
/// register O created at `o4` and `o5` of `vectors/sofi_route_owner.bin` (its two tokens and ERA between them, its
/// genesis and device, its creation positions, the vaults' reserves), traded through as `m_route` (`k_route`) and `m_route_closure` (`k_route_closure`); both
/// Core-realized. Each leg also names its vault's creation row of the owner's vector (`creation_row{i}`), whose step
/// the economic engine proves, and its unsigned creation head (`creation_head{i}`).
#[test]
fn sofi_routes_keyed_owner_with_cores_verdicts() -> Result<(), String> {
    let kept = std::fs::read(format!("{}/vectors/sofi_route_owner.bin", env!("CARGO_MANIFEST_DIR"))).map_err(why("the owner's vector"))?;
    let o = fields_of(&kept)?;
    let get = |k: &str| o.get(k).cloned().ok_or_else(|| format!("the owner's vector has no {k}"));
    let d32 = |k: &str| -> Result<D32, String> { get(k)?.try_into().map_err(|_| format!("{k} is not 32 bytes")) };
    // The tokens in Core's order: the owner's two (their policies carried) and ERA (pre-rooted) between them.
    let era = dsm::core::token::token_state_manager::era_policy_commit();
    let mut tokens = vec![(era, Vec::new())];
    for k in 0..2 {
        let b = get(&format!("token_policy{k}"))?;
        tokens.push((domain_hash_bytes(TAG_DSM_POLICY, &b), b));
    }
    tokens.sort();
    if tokens[1].0 != era || !tokens.windows(2).all(|w| w[0].0 < w[1].0) {
        return Err("ERA is not between the owner's tokens".into());
    }
    let position = |row: &str| -> Result<u64, String> {
        Ok(u64::from_be_bytes(get(&format!("{row}_position_prev"))?.try_into().map_err(|_| "a position")?) + 1)
    };
    let reserves = |row: &str| -> Result<(u64, u64), String> {
        let preimage = VaultGenesisPreimage::decode(&get(&format!("{row}_genesis_preimage"))?).map_err(why("a genesis preimage"))?;
        Ok((preimage.state.reserve_a, preimage.state.reserve_b))
    };
    let owner = RouteOwner {
        genesis: d32("o4_genesis")?,
        device: d32("o4_device")?,
        create: [position("o4")?, position("o5")?],
        tokens,
        reserves: [reserves("o4")?, reserves("o5")?],
    };
    let t = trader(0xA1)?;
    let mut out = Vec::new();
    let mut names = Vec::new();
    for (name, kind) in [("k_route", RouteKind::Honest), ("k_route_closure", RouteKind::ClosureSetups)] {
        let r = route_with(&t, 1_000, kind, &owner)?;
        let mut extra = Vec::new();
        for (i, v) in r.vaults.iter().enumerate() {
            let row = ["o4", "o5"].into_iter().find(|row| d32(&format!("{row}_vault_id")).ok() == Some(v.vault_id)).ok_or("a leg's vault the owner did not create")?;
            if d32(&format!("{row}_genesis_root"))? != v.genesis_root {
                return Err(format!("{row}: another genesis root"));
            }
            extra.push((format!("creation_row{i}"), row.as_bytes().to_vec()));
            extra.push((format!("creation_head{i}"), get(&format!("{row}_head"))?));
        }
        route_row(&mut out, name, &r, kind, "realized", &extra, None)?;
        names.push(name);
    }
    let mut all = Vec::new();
    put(&mut all, "rows", names.join(",").as_bytes());
    all.extend_from_slice(&out);
    kept_vector("sofi_route_keyed.bin", &all)
}

/// The routes over a keyed owner's vaults by a trader whose register Core admitted (`vectors/sofi_route_keyed_trader.bin`,
/// the routes vector's layout): `sofi_routes_keyed_owner_with_cores_verdicts`' routes (`k_route`, `k_route_closure`)
/// by register T of `vectors/sofi_route_trader.bin` (seed 0xA6) instead of the fixture trader: T's genesis, device
/// and key; each leg's setup the one T's register holds (`t3` with `o4`'s vault, `t4` with `o5`'s), at its body's
/// position over the claim T holds there; T° over T's tree after `t4` (its ERA from the faucet, the 50,000 of O's
/// token below ERA it credited from `o6`, its two relationships, each replayed from the steps' witnesses); P at T's
/// position 4 over `t4`'s claim. Both Core-realized. Each leg also names its vault's creation row and head, as the
/// keyed routes do.
#[test]
fn sofi_routes_keyed_trader_with_cores_verdicts() -> Result<(), String> {
    let kept = std::fs::read(format!("{}/vectors/sofi_route_trader.bin", env!("CARGO_MANIFEST_DIR"))).map_err(why("the trader's vector"))?;
    let o = fields_of(&kept)?;
    let get = |k: &str| o.get(k).cloned().ok_or_else(|| format!("the trader's vector has no {k}"));
    let d32 = |k: &str| -> Result<D32, String> { get(k)?.try_into().map_err(|_| format!("{k} is not 32 bytes")) };
    let era = dsm::core::token::token_state_manager::era_policy_commit();
    let mut tokens = vec![(era, Vec::new())];
    for k in 0..2 {
        let b = get(&format!("token_policy{k}"))?;
        tokens.push((domain_hash_bytes(TAG_DSM_POLICY, &b), b));
    }
    tokens.sort();
    if tokens[1].0 != era || !tokens.windows(2).all(|w| w[0].0 < w[1].0) {
        return Err("ERA is not between the owner's tokens".into());
    }
    let position = |row: &str| -> Result<u64, String> {
        Ok(u64::from_be_bytes(get(&format!("{row}_position_prev"))?.try_into().map_err(|_| "a position")?) + 1)
    };
    let reserves = |row: &str| -> Result<(u64, u64), String> {
        let preimage = VaultGenesisPreimage::decode(&get(&format!("{row}_genesis_preimage"))?).map_err(why("a genesis preimage"))?;
        Ok((preimage.state.reserve_a, preimage.state.reserve_b))
    };
    let owner = RouteOwner {
        genesis: d32("o4_genesis")?,
        device: d32("o4_device")?,
        create: [position("o4")?, position("o5")?],
        tokens,
        reserves: [reserves("o4")?, reserves("o5")?],
    };
    let (t, tg, real) = real_trader(&o, &["t1", "t2", "t3", "t4"], &["o4", "o5"])?;
    let mut out = Vec::new();
    let mut names = Vec::new();
    let mut captured = Vec::new();
    for (name, kind) in [("k_route", RouteKind::Honest), ("k_route_closure", RouteKind::ClosureSetups)] {
        let r = route_of(&t, tg, 1_000, kind, &owner, Some(&real))?;
        let mut extra = Vec::new();
        for (i, v) in r.vaults.iter().enumerate() {
            let row = ["o4", "o5"].into_iter().find(|row| d32(&format!("{row}_vault_id")).ok() == Some(v.vault_id)).ok_or("a leg's vault the owner did not create")?;
            if d32(&format!("{row}_genesis_root"))? != v.genesis_root {
                return Err(format!("{row}: another genesis root"));
            }
            extra.push((format!("creation_row{i}"), row.as_bytes().to_vec()));
            extra.push((format!("creation_head{i}"), get(&format!("{row}_head"))?));
        }
        cells::start();
        route_row(&mut out, name, &r, kind, "realized", &extra, None)?;
        captured.push((name.to_string(), cells::take()));
        names.push(name);
    }
    let mut all = Vec::new();
    put(&mut all, "rows", names.join(",").as_bytes());
    all.extend_from_slice(&out);
    kept_vector("sofi_route_keyed_trader.bin", &all)?;
    kept_vector("sofi_cell_keyed_trader.bin", &cells_vector(&captured)?)
}

/// Register T of `vectors/sofi_route_trader.bin` (seed 0xA6) as the routes builder takes it from a vector holding its
/// rows `t_rows` (in order, from its faucet claim): its key, AttA and device (derived as the trader producer derives
/// its identity, `sofi_range_vectors.rs` `ident`, and held to each row's), its genesis, and its register: its tree after
/// the last row, replayed from the rows' witnesses (with its balances), the setup it holds with each vault of
/// `vault_rows` (in that order: the envelope, its body's position, the claim T holds there and that claim's root), P's
/// position (the last row's) and its claim there.
fn real_trader(o: &BTreeMap<String, Vec<u8>>, t_rows: &[&str], vault_rows: &[&str]) -> Result<(Trader, D32, RealTrader), String> {
    real_trader_seeded(o, 0xA6, t_rows, vault_rows)
}

/// [`real_trader`] for the register of seed `seed` (T's 0xA6, U's 0xA7 of `vectors/sofi_route_trader_u.bin`).
fn real_trader_seeded(o: &BTreeMap<String, Vec<u8>>, seed: u8, t_rows: &[&str], vault_rows: &[&str]) -> Result<(Trader, D32, RealTrader), String> {
    use dsm::core::identity::genesis_v2::{derive_atta, genesis_authority_policy_hash};
    use dsm::core::identity::genesis_v3::derive_genesis_v3_self_attested;
    let get = |k: &str| o.get(k).cloned().ok_or_else(|| format!("the trader's vector has no {k}"));
    let d32 = |k: &str| -> Result<D32, String> { get(k)?.try_into().map_err(|_| format!("{k} is not 32 bytes")) };
    let position = |row: &str| -> Result<u64, String> {
        Ok(u64::from_be_bytes(get(&format!("{row}_position_prev"))?.try_into().map_err(|_| "a position")?) + 1)
    };
    let wallet_seed = [seed; 64];
    let genesis = derive_genesis_v3_self_attested(&wallet_seed, NETWORK, 0, 0, 3, &genesis_authority_policy_hash()).map_err(why("T's genesis"))?;
    let t = Trader { pk: genesis.ak_public.clone(), sk: genesis.ak_secret.clone(), att: derive_atta(&wallet_seed, &genesis.g, 0), device: genesis.devid };
    let tg = genesis.g;
    for row in t_rows {
        if d32(&format!("{row}_genesis"))? != tg || d32(&format!("{row}_device"))? != t.device || get(&format!("{row}_ak"))? != t.pk {
            return Err(format!("{row} is not T's"));
        }
    }
    // T's tree after its last row, replayed from its steps' witnesses.
    let mut leaves: BTreeMap<D32, D32> = BTreeMap::new();
    let mut balances: BTreeMap<D32, u64> = BTreeMap::new();
    let mut tree = EconomicSmt::new();
    for row in t_rows {
        let w = dsm::economic::decode::decode_transition_witness(&get(&format!("{row}_witness"))?).map_err(why("a witness"))?;
        if w.pre_economic_root != tree.root() {
            return Err(format!("{row}'s witness does not start at T's root"));
        }
        for m in &w.mutations {
            let state = m.post_state.as_ref().or(m.pre_state.as_ref()).ok_or("a mutation of nothing")?;
            let key = state.leaf_key(&tg, &t.device);
            match &m.post_state {
                Some(post) => {
                    let value = post.leaf_value().map_err(why("a leaf value"))?;
                    tree.insert(key, value);
                    leaves.insert(key, value);
                    if let dsm::economic::state::EconomicLeafState::Balance(b) = post {
                        balances.insert(b.policy_commit, b.amount);
                    }
                }
                None => {
                    tree.remove(&key);
                    leaves.remove(&key);
                    if let Some(dsm::economic::state::EconomicLeafState::Balance(b)) = &m.pre_state {
                        balances.remove(&b.policy_commit);
                    }
                }
            }
        }
        if tree.root() != w.post_economic_root || tree.root() != d32(&format!("{row}_root"))? {
            return Err(format!("{row}'s replay is not its root"));
        }
    }
    // Each vault's setup, in `vault_rows`' order.
    let mut setups = Vec::new();
    for vault_row in vault_rows {
        let row = t_rows
            .iter()
            .find(|r| o.contains_key(&format!("{r}_setup_body")) && d32(&format!("{r}_vault_id")).ok() == d32(&format!("{vault_row}_vault_id")).ok())
            .ok_or("no setup of a vault")?;
        let body = SofiSetupBody::decode(&get(&format!("{row}_setup_body"))?).map_err(why("a setup body"))?;
        let signature = get(&format!("{row}_setup_signature"))?;
        let env = Publication::Setup { body: &body, signature: &signature }.object_bytes().map_err(why("a setup envelope"))?;
        let pos = position(row)? - 1;
        let before = t_rows.iter().find(|r| position(r).ok() == Some(pos)).ok_or("the claim before a setup")?;
        setups.push((env, pos, get(&format!("{before}_claim"))?, d32(&format!("{before}_root"))?));
    }
    let last = t_rows.last().ok_or("no row of T")?;
    let real = RealTrader {
        setups,
        leaves: leaves.into_iter().collect(),
        p_pos: position(last)?,
        parent_claim: get(&format!("{last}_claim"))?,
        balances: balances.into_iter().collect(),
    };
    Ok((t, tg, real))
}

/// The routes over a keyed owner's vaults by the second trader U (`vectors/sofi_route_keyed_trader_u.bin`, the routes
/// vector's layout, one row `k_route`): `sofi_routes_keyed_trader_with_cores_verdicts`' `k_route` by register U of
/// `vectors/sofi_route_trader_u.bin` (seed 0xA7) instead of T: U's genesis, device and key; each leg's setup the one
/// U's register holds (`u3` with `o4`'s vault, `u4` with `o5`'s), at its body's position over the claim U holds there;
/// U° over U's tree after `u4` (its ERA from the faucet, the 50,000 of O's token below ERA it credited from `o11`, its
/// two relationships, each replayed from the steps' witnesses); P at U's position 4 over `u4`'s claim, so U's position
/// is at q 5, T's `k_route`'s. Core-realized. Each leg also names its vault's creation row and head. Then
/// `vectors/sofi_ladder_trader_u.bin`: the ladder's inputs for it (`ladder_put`, the exercise held to the kept row's).
#[test]
fn sofi_routes_keyed_trader_u_with_cores_verdicts() -> Result<(), String> {
    let kept = std::fs::read(format!("{}/vectors/sofi_route_trader_u.bin", env!("CARGO_MANIFEST_DIR"))).map_err(why("U's vector"))?;
    let o = fields_of(&kept)?;
    let get = |k: &str| o.get(k).cloned().ok_or_else(|| format!("U's vector has no {k}"));
    let d32 = |k: &str| -> Result<D32, String> { get(k)?.try_into().map_err(|_| format!("{k} is not 32 bytes")) };
    let era = dsm::core::token::token_state_manager::era_policy_commit();
    let mut tokens = vec![(era, Vec::new())];
    for k in 0..2 {
        let b = get(&format!("token_policy{k}"))?;
        tokens.push((domain_hash_bytes(TAG_DSM_POLICY, &b), b));
    }
    tokens.sort();
    if tokens[1].0 != era || !tokens.windows(2).all(|w| w[0].0 < w[1].0) {
        return Err("ERA is not between the owner's tokens".into());
    }
    let position = |row: &str| -> Result<u64, String> {
        Ok(u64::from_be_bytes(get(&format!("{row}_position_prev"))?.try_into().map_err(|_| "a position")?) + 1)
    };
    let reserves = |row: &str| -> Result<(u64, u64), String> {
        let preimage = VaultGenesisPreimage::decode(&get(&format!("{row}_genesis_preimage"))?).map_err(why("a genesis preimage"))?;
        Ok((preimage.state.reserve_a, preimage.state.reserve_b))
    };
    let owner = RouteOwner {
        genesis: d32("o4_genesis")?,
        device: d32("o4_device")?,
        create: [position("o4")?, position("o5")?],
        tokens,
        reserves: [reserves("o4")?, reserves("o5")?],
    };
    let (u, ug, real) = real_trader_seeded(&o, 0xA7, &["u1", "u2", "u3", "u4"], &["o4", "o5"])?;
    if real.p_pos != 4 {
        return Err(format!("P at U's position {}, not 4", real.p_pos));
    }
    let name = "k_route";
    let r = route_of(&u, ug, 1_000, RouteKind::Honest, &owner, Some(&real))?;
    let mut extra = Vec::new();
    for (i, v) in r.vaults.iter().enumerate() {
        let row = ["o4", "o5"].into_iter().find(|row| d32(&format!("{row}_vault_id")).ok() == Some(v.vault_id)).ok_or("a leg's vault the owner did not create")?;
        if d32(&format!("{row}_genesis_root"))? != v.genesis_root {
            return Err(format!("{row}: another genesis root"));
        }
        extra.push((format!("creation_row{i}"), row.as_bytes().to_vec()));
        extra.push((format!("creation_head{i}"), get(&format!("{row}_head"))?));
    }
    let mut out = Vec::new();
    cells::start();
    route_row(&mut out, name, &r, RouteKind::Honest, "realized", &extra, None)?;
    let captured = vec![(name.to_string(), cells::take())];
    let mut all = Vec::new();
    put(&mut all, "rows", name.as_bytes());
    all.extend_from_slice(&out);
    kept_vector("sofi_route_keyed_trader_u.bin", &all)?;
    kept_vector("sofi_cell_keyed_trader_u.bin", &cells_vector(&captured)?)?;
    let keyed = fields_of(&all)?;
    let mut ladder = Vec::new();
    ladder_put(&mut ladder, name, &r, &keyed)?;
    let mut l = Vec::new();
    put(&mut l, "rows", name.as_bytes());
    put(&mut l, "era", &era);
    l.extend_from_slice(&ladder);
    kept_vector("sofi_ladder_trader_u.bin", &l)
}

// ── AttemptLive: pending the owner's decision (`vectors/sofi_attempt_live.bin`) ──
//
// Core keeps its walk over a leg's earlier attempt keys (2026-12-14 decision, kept for now). These rows record what
// that walk decides where an earlier key is held by an exercise that makes no conditional carry: Core's verdict at
// the earlier exercise's own position, why the walk skips its key, and Core's verdict on the honest exercise at the
// next key, accepted through the walk. Nothing here is proven; the rows are for the owner's decision.

/// What one position of a swap reads: its pair (F's envelope at its cell, `root_bytes` at `K_root(q)`), its attempt
/// cell holding `held_x` final, the position's own exercise recognized, and the leg's chain from its genesis.
struct AtReads {
    registration: dsm::sofi::registration::RegistrationRead,
    cell: dsm::sofi::exercise::AttemptCellRead,
    exercise: dsm::sofi::exercise::RecognizedExercise,
    chain: VaultChain,
}

impl Swap {
    fn reads_at(&self, own: &[u8], held_x: &[u8], root_bytes: &[u8]) -> Result<AtReads, String> {
        let members = members()?;
        let set = set_id()?;
        let cells = PositionCells::new(&G, self.precommit.device_id(), self.fulfillment.position(), self.precommit.void_root(), &members, &set)
            .map_err(why("the position's cells"))?;
        let f_env = self.f_envelope(&self.signature)?;
        let keep_f = cells.keeps_fulfillment();
        let ful = written(cells.fulfillment(), &keep_f, &f_env)?;
        let keep_r = cells.root().keeps();
        let root = written(cells.root().routed(), &keep_r, root_bytes)?;
        let registration = fulfillment_registered(&cells, &ful, &root).map_err(|m| format!("the registration is not established: {m:?}"))?;
        let leg = &self.precommit.legs()[0];
        let attempt = self.fulfillment.attempts()[0].attempt;
        let cell = AttemptCell::new(&leg.vault_id, &leg.parent_root, attempt, &members, &set).map_err(why("the attempt cell"))?;
        let keep_a = cell.keeps();
        let held = written(cell.routed(), &keep_a, held_x)?;
        let read = attempt_resolution(&cell, &held).map_err(|m| format!("the attempt cell is not established: {m:?}"))?;
        let exercise = recognize_exercise(own).ok_or("the position's own exercise is not recognized")?;
        Ok(AtReads { registration, cell: read, exercise, chain: VaultChain::from_genesis(&self.accepted) })
    }

    fn conformance_with(&self, prior: BTreeMap<(D32, u64), dsm::route_chain::CellFact>) -> ConformanceEvidence {
        ConformanceEvidence {
            precommit: self.precommit.clone(),
            preimage: self.preimage.clone(),
            closure: self.closure.clone(),
            setups: self.evidence.setups.clone(),
            prior_attempts: prior,
            parent_fulfillment: None,
        }
    }

    fn held_parent(&self) -> TraderAtParent {
        TraderAtParent::Held(ResolvedParent {
            economic_position: self.precommit.position(),
            selected_root: *self.precommit.void_root(),
            named: *self.precommit.parent_claim_ref(),
        })
    }

    /// Core's verdict at this position over `r`, with `conformance`, the leg's walk `walk` (none at attempt zero):
    /// `facts::establish`, then `lineage::advance_peer_resolved` from the root kept at `P_POS`.
    fn verdict_over(
        &self,
        r: &AtReads,
        conformance: &ConformanceEvidence,
        walk: Option<&dsm::sofi::resolution::AttemptWalk>,
    ) -> Result<String, String> {
        let legs = [LegReads { cell: &r.cell, chain: Some(&r.chain), walk, parent_state: None }];
        let facts = match establish(&ExerciseReads {
            exercise: &r.exercise,
            registration: &r.registration,
            conformance,
            evidence: &self.evidence,
            parent: Some(self.held_parent()),
            legs: &legs,
            verdict: None,
        }) {
            Ok(f) => f,
            Err(n) => return Ok(format!("refused: not established: {n:?}")),
        };
        let previous = ValidatedEconomicRoot::rehydrate_from_admitted_store(AdmittedEconomicPosition::SingleRoot {
            economic_position: self.precommit.position(),
            economic_root: *self.precommit.void_root(),
            claim_ref: derive::claim_ref(&self.parent_claim),
        })
        .map_err(why("the kept root at p"))?;
        Ok(match advance_peer_resolved(&previous, &self.precommit, &self.fulfillment, self.precommit.parent_claim_ref(), &Established::Facts(Box::new(facts))) {
            Ok(a) => match a.resolution {
                Resolution::Realized => "realized".into(),
                Resolution::Void => "void".into(),
                Resolution::Invalid => "invalid".into(),
            },
            Err(e) => format!("invalid: {e:?}"),
        })
    }

    /// This swap at attempt `attempt` of its one leg: F re-made and re-signed.
    fn at_attempt(mut self, t: &Trader, attempt: u64) -> Result<Swap, String> {
        self.fulfillment = fulfillment_of(t, &self.precommit, &self.preimage, attempt)?;
        self.signature = sphincs_sign(&t.sk, &derive::fulfillment_signing_digest(&self.fulfillment)).map_err(why("m_F"))?;
        Ok(self)
    }
}

/// The AttemptLive rows (`vectors/sofi_attempt_live.bin`), each with Core's verdicts. Fields as the routes vector's,
/// prefixed by the row: `k0_*` the exercise holding the leg's attempt-0 key `K^0 = (v, R, 0)` (its exercise, the claim
/// at its `K_root`, its conformance, Core's verdict at its own position, why Core's walk skips `K^0`), `walk` and
/// `live` the walk from `K^0` and the liveness it gives attempt 1, then the honest trader's exercise at attempt 1 on
/// the same `(v, R)` (`exercise`, `claim`, `verdict`: Core's, through the walk) and the vault.
///
/// - `al_conformance`: `T'`'s exercise at `K^0` is final, its setup naming another trader (conformance Invalid,
///   `SetupNamesAnotherTraderOrVault`); Core skips `K^0` (`RejectedFinalConformance`) and accepts the honest leg at
///   attempt 1. `T'`'s position resolves Invalid at conformance: no Void, so no conditional carry.
/// - `al_lost`: `T''`'s `F''` never registers: another claim is final at its `K_root(q'')` (pair Lost); Core skips
///   `K^0` (`RejectedFinalInadmissible`) and accepts the honest leg at attempt 1. `q''` resolves through the claim
///   that holds it: no carry of `F''`.
///
/// Recorded under "AttemptLive: pending the owner's decision" in `research/leanvm/.../range/inventory.md`; the
/// attempt-1 leg's AttemptLive is not proven.
#[test]
fn sofi_attempt_live_pending_with_cores_verdicts() -> Result<(), String> {
    use dsm::route_chain::{CellFact, ChainState};
    use dsm::sofi::conformance::fulfillment_conformance;
    use dsm::sofi::facts::{establish_key_ground, KeyGroundReads};
    use dsm::sofi::resolution::{walk, KeyFacts};
    let t = trader(0xA1)?;
    let honest_t = trader(0xB2)?;
    let honest = swap(&t, &honest_t, 1_000, Extra::None)?.at_attempt(&honest_t, 1)?;
    let honest_x = honest.exercise(honest.records(&honest.fulfillment)?)?.encode();
    let honest_claim = honest.claim()?;
    let (v, root) = (honest.vault_id, honest.genesis_root);
    let mut out = Vec::new();
    let mut names = Vec::new();
    for name in ["al_conformance", "al_lost"] {
        let other_t = trader(if name == "al_conformance" { 0xD1 } else { 0xD2 })?;
        let kind = if name == "al_conformance" { SetupKind::OtherTrader } else { SetupKind::Legacy };
        let k0 = swap_with(&t, &other_t, 1_500, Extra::None, kind)?;
        if k0.vault_id != v || k0.genesis_root != root || k0.fulfillment.attempts()[0].attempt != 0 {
            return Err(format!("{name}: K^0's exercise is not on the leg's first key"));
        }
        let k0_x = k0.exercise(k0.records(&k0.fulfillment)?)?.encode();
        // Its K_root: its own claim, or (al_lost) another claim of the same trader at q'', final there.
        let k0_root = if name == "al_lost" { root_claim(&other_t, k0.fulfillment.position(), [0x5A; 32])? } else { k0.claim()? };
        let conformance = format!("{:?}", fulfillment_conformance(&k0.fulfillment, &k0.signature, &k0.conformance_with(BTreeMap::new())));
        let r0 = k0.reads_at(&k0_x, &k0_x, &k0_root)?;
        let k0_verdict = k0.verdict_over(&r0, &k0.conformance_with(BTreeMap::new()), None)?;
        let standing = format!("{:?}", r0.registration.standing_of(&k0.precommit, &k0.fulfillment));
        // The walk from K^0 over what Core establishes of the exercise holding it: its complete facts
        // (al_conformance), or the facts that need no validation evidence (al_lost: the pair lost).
        let conf0 = k0.conformance_with(BTreeMap::new());
        let legs0 = [LegReads { cell: &r0.cell, chain: Some(&r0.chain), walk: None, parent_state: None }];
        let complete = establish(&ExerciseReads {
            exercise: &r0.exercise,
            registration: &r0.registration,
            conformance: &conf0,
            evidence: &k0.evidence,
            parent: Some(k0.held_parent()),
            legs: &legs0,
            verdict: None,
        });
        let ground = establish_key_ground(&KeyGroundReads {
            exercise: &r0.exercise,
            registration: &r0.registration,
            parent: Some(k0.held_parent()),
            key: legs0[0],
            verdict: None,
        });
        let w = walk(&v, &root, 0, 16, |a| {
            if a != 0 {
                return None;
            }
            match (name, &complete, &ground) {
                ("al_conformance", Ok(f), _) => KeyFacts::of(&r0.cell, f),
                ("al_lost", _, Ok(g)) => KeyFacts::ground(&r0.cell, g),
                _ => None,
            }
        });
        let outcome = format!("{:?}", w.outcome());
        let skip = match (name, outcome.as_str()) {
            ("al_conformance", "Unresolved { attempt: 1 }") if conformance.starts_with("Ok(Invalid(") => {
                "RejectedFinalConformance: K^0 final on E', FulfillmentConformance(F') Invalid (resolution.rs classify_attempt)"
            }
            ("al_lost", "Unresolved { attempt: 1 }") if standing == "Lost" => {
                "RejectedFinalInadmissible: K^0 final on E'', F'' can never register, the pair Lost (resolution.rs skip_without_evidence)"
            }
            _ => return Err(format!("{name}: Core's walk {outcome} (conformance {conformance}, standing {standing}, complete {:?}, ground {:?})", complete.as_ref().err(), ground.as_ref().err())),
        };
        // The honest leg at attempt 1: conformance item 5 reads K^0 final, the leg's liveness is the walk.
        let e0 = *r0.exercise.external_commitment();
        let prior = BTreeMap::from([((v, 0), CellFact::Held { id: e0, state: ChainState::Final })]);
        let r1 = honest.reads_at(&honest_x, &honest_x, &honest_claim)?;
        let verdict = honest.verdict_over(&r1, &honest.conformance_with(prior.clone()), Some(&w))?;
        let without = honest.verdict_over(&r1, &honest.conformance_with(prior), None)?;
        eprintln!("AL {name}: K^0 conformance={conformance} standing={standing} verdict={k0_verdict}; walk {outcome}; attempt 1 {verdict} (no walk: {without})");
        if verdict != "realized" || !without.starts_with("refused: not established: AttemptLiveness") {
            return Err(format!("{name}: Core's verdicts at attempt 1: {verdict}, without the walk {without}"));
        }
        let fields = vec![
            ("k0_exercise", k0_x.clone()),
            ("k0_claim", k0_root.clone()),
            ("k0_setup", k0.setup_env.clone()),
            ("k0_conformance", conformance.into_bytes()),
            ("k0_standing", standing.into_bytes()),
            ("k0_verdict", k0_verdict.into_bytes()),
            ("k0_skip", skip.as_bytes().to_vec()),
            ("walk", outcome.into_bytes()),
            ("live", b"attempt 1 live: K^0 skipped".to_vec()),
            ("exercise", honest_x.clone()),
            ("claim", honest_claim.clone()),
            ("setup", honest.setup_env.clone()),
            ("vault", v.to_vec()),
            ("genesis_root", root.to_vec()),
            ("genesis_preimage", honest.genesis_preimage.clone()),
            ("verdict", verdict.into_bytes()),
            ("verdict_without_walk", without.into_bytes()),
        ];
        for (field, value) in fields {
            put(&mut out, &format!("{name}_{field}"), &value);
        }
        names.push(name);
    }
    let mut all = Vec::new();
    put(&mut all, "rows", names.join(",").as_bytes());
    all.extend_from_slice(&out);
    kept_vector("sofi_attempt_live.bin", &all)
}

// ── The route's vaults' creations (`vectors/sofi_creation.bin`) ──

/// The creations vector (`vectors/sofi_creation.bin`): the two vaults of the routes vector's legs as their owner
/// created them (each `Operation::SofiVaultCreate` exactly as `route` builds it, its bytes `Operation::to_bytes`, the
/// head the economic engine reads), and three creations of the first vault Core refuses at genesis acceptance, each
/// a head the economic engine's creation step proves (it does not check generation, status or storage set, as Core's
/// peer check does not), so the conditional carry must refuse a leg on it. Fields: `rows` once, `pinned_set` (the
/// network's pinned storage set, `resolve_root_register_profile`), then for each row `{row}_head`, `{row}_vault` and
/// `{row}_verdict` (Core's `kept_genesis_accepted`: `accepted`, or its refusal).
///
/// Rows:
/// - `c_route0`, `c_route1`: the routes vector's vaults 0 and 1; accepted.
/// - `c_generation`: vault 0 with its genesis state at generation 1; `NotGenerationZero`.
/// - `c_paused`: vault 0 with status 2; `NotActive`.
/// - `c_other_set`: vault 0 pinned to another storage set; `NotThePinnedSet`.
#[test]
fn sofi_creations_with_cores_verdicts() -> Result<(), String> {
    let t = trader(0xA1)?;
    let mut tokens: Vec<(D32, Vec<u8>)> = (0..3u8)
        .map(|i| {
            let b = token_policy_bytes(&t, i);
            (domain_hash_bytes(TAG_DSM_POLICY, &b), b)
        })
        .collect();
    tokens.sort();
    let token_policies: BTreeMap<D32, Vec<u8>> = tokens.iter().cloned().collect();
    let pinned = set_id()?;
    let made = |j: usize, edit: &dyn Fn(&mut VaultStateLeaf)| -> Result<(Vec<u8>, D32, String), String> {
        let (a, b) = (tokens[j].0, tokens[j + 1].0);
        let market = MarketPolicy::beta_constant_product(a, b).map_err(why("a market policy"))?;
        let fee = FeePolicy::new(FEE_BPS).map_err(why("a fee policy"))?;
        let release = ReleasePolicy::beta_owner_local_full_close();
        let policies = [market.encode(), fee.encode(), release.encode()];
        let create = P_CREATE + j as u64;
        let mut state = VaultStateLeaf {
            owner_genesis: OWNER_G,
            owner_device_id: OWNER_DEV,
            create_position: create,
            market_policy: policy_addr(class::MARKET_POLICY, &policies[0])?,
            fee_policy: policy_addr(class::FEE_POLICY, &policies[1])?,
            release_policy: policy_addr(class::RELEASE_POLICY, &policies[2])?,
            storage_set_id: pinned,
            generation: 0,
            reserve_a: RESERVE_A,
            reserve_b: RESERVE_B,
            status: VAULT_STATUS_ACTIVE,
        };
        edit(&mut state);
        let gp = VaultGenesisPreimage { owner_genesis: OWNER_G, owner_device_id: OWNER_DEV, create_position: create, state: state.clone() };
        let vault_id = gp.vault_id();
        let genesis_root = dsm::sofi::lineage::genesis_root(&vault_id, &state).map_err(why("R_0"))?;
        let genesis_preimage = gp.encode().map_err(why("a genesis preimage"))?;
        let creation = dsm::sofi::wire::VaultCreation { vault_id, genesis_root, amount_a: RESERVE_A, amount_b: RESERVE_B };
        let owner_op = Operation::SofiVaultCreate {
            genesis_preimage: genesis_preimage.clone(),
            creation: creation.encode(),
            market_policy_preimage: policies[0].clone(),
            funding_a_policy_commit: a,
            funding_b_policy_commit: b,
            funding_policies: vec![tokens[j].1.clone(), tokens[j + 1].1.clone()],
            signature: Vec::new(),
        };
        let head = owner_op.to_bytes();
        if head.first() != Some(&35) {
            return Err("a market vault's creation does not start with its tag".into());
        }
        let verdict = match kept_genesis_accepted(
            NETWORK,
            &genesis_preimage,
            &KeptOwnerCreation { genesis: OWNER_G, device_id: OWNER_DEV, position: create, operation: owner_op },
            &token_policies,
        ) {
            Ok(_) => "accepted".to_string(),
            Err(e) => format!("{e:?}"),
        };
        Ok((head, vault_id, verdict))
    };
    let rows: [(&str, usize, &dyn Fn(&mut VaultStateLeaf), &str); 5] = [
        ("c_route0", 0, &|_| {}, "accepted"),
        ("c_route1", 1, &|_| {}, "accepted"),
        ("c_generation", 0, &|s| s.generation = 1, "NotGenerationZero"),
        ("c_paused", 0, &|s| s.status = 2, "NotActive"),
        ("c_other_set", 0, &|s| s.storage_set_id = [0x7F; 32], "NotThePinnedSet"),
    ];
    let mut out = Vec::new();
    let mut names = Vec::new();
    for (name, j, edit, want) in rows {
        let (head, vault, verdict) = made(j, edit)?;
        if !verdict.contains(want) {
            return Err(format!("{name}: Core's verdict {verdict}, not {want}"));
        }
        put(&mut out, &format!("{name}_head"), &head);
        put(&mut out, &format!("{name}_vault"), &vault);
        put(&mut out, &format!("{name}_verdict"), verdict.as_bytes());
        names.push(name);
    }
    let mut all = Vec::new();
    put(&mut all, "rows", names.join(",").as_bytes());
    put(&mut all, "pinned_set", &pinned);
    all.extend_from_slice(&out);
    kept_vector("sofi_creation.bin", &all)
}

/// Escrow vaults' creations as Core builds and judges them at genesis (SoFi Amendments S21, S22): for the worst case of
/// the conditional carry's legs' creations chain (ROUTE_MAX_LEGS legs, every one an escrow vault): two of signed
/// terms at Core's largest (ESCROW_MAX_BRANCHES branches, each label ESCROW_MAX_OUTCOME_BYTES long with
/// ESCROW_MAX_SIGNERS signers) and two of computed terms (wildstate-duel's three labels), each the head
/// `Operation::to_bytes` lays out and Core's `kept_genesis_accepted` verdict.
#[test]
fn sofi_escrow_creations_with_cores_verdicts() -> Result<(), String> {
    use dsm::sofi::escrow::terms_address_of;
    use dsm::sofi::wire::{
        ComputedBranch, ComputedEscrowTerms, ComputedTable, EscrowBranch, EscrowOutcome, EscrowSigner, EscrowTerms,
        ESCROW_MAX_BRANCHES, ESCROW_MAX_OUTCOME_BYTES, ESCROW_MAX_SIGNERS,
    };
    let t = trader(0xA1)?;
    let token = {
        let b = token_policy_bytes(&t, 0);
        (domain_hash_bytes(TAG_DSM_POLICY, &b), b)
    };
    let token_policies: BTreeMap<D32, Vec<u8>> = [token.clone()].into_iter().collect();
    let pinned = set_id()?;
    let signer = |seed: u8| {
        let k: Vec<u8> = (0..64u8).map(|i| seed.wrapping_mul(37).wrapping_add(i)).collect();
        EscrowSigner::new(SIG_ALG, &k).map_err(why("a signer"))
    };
    let signed = |y: u8| -> Result<Vec<u8>, String> {
        let mut branches = Vec::new();
        for b in 0..ESCROW_MAX_BRANCHES as u8 {
            let mut label = vec![b'a' + b; ESCROW_MAX_OUTCOME_BYTES];
            label[0] = b'a' + b;
            let mut signers = (0..ESCROW_MAX_SIGNERS as u8).map(|s| signer(b * 8 + s + 1)).collect::<Result<Vec<_>, _>>()?;
            signers.sort_by_key(|x| x.canonical());
            let outcome = EscrowOutcome::new(&label, signers).map_err(why("an outcome"))?;
            branches.push(EscrowBranch::new(outcome, [0xB0 + b; 32], [0xC0 + b; 32]));
        }
        Ok(EscrowTerms::new(token.0, [y; 32], branches).map_err(why("signed terms"))?.encode())
    };
    let computed = |y: u8| -> Result<Vec<u8>, String> {
        let table = ComputedTable::new([0x50; 32], [0x51; 32], signer(0x61)?, signer(0x62)?, [0x63; 32], [0x64; 32])
            .map_err(why("a table"))?;
        let branches = vec![
            ComputedBranch::new(b"a-wins", [0xA1; 32], [0xA2; 32]),
            ComputedBranch::new(b"b-wins", [0xB1; 32], [0xB2; 32]),
            ComputedBranch::new(b"void", [0xC1; 32], [0xC2; 32]),
        ];
        Ok(ComputedEscrowTerms::new(token.0, [y; 32], table, branches).map_err(why("computed terms"))?.encode())
    };
    let made = |j: u64, terms: Vec<u8>| -> Result<(Vec<u8>, D32, String), String> {
        let addr = terms_address_of(&terms);
        let create = P_CREATE + j;
        let state = VaultStateLeaf {
            owner_genesis: OWNER_G,
            owner_device_id: OWNER_DEV,
            create_position: create,
            market_policy: addr,
            fee_policy: addr,
            release_policy: addr,
            storage_set_id: pinned,
            generation: 0,
            reserve_a: RESERVE_A,
            reserve_b: 0,
            status: VAULT_STATUS_ACTIVE,
        };
        let gp = VaultGenesisPreimage { owner_genesis: OWNER_G, owner_device_id: OWNER_DEV, create_position: create, state: state.clone() };
        let vault_id = gp.vault_id();
        let genesis_root = dsm::sofi::lineage::genesis_root(&vault_id, &state).map_err(why("R_0"))?;
        let genesis_preimage = gp.encode().map_err(why("a genesis preimage"))?;
        let creation = dsm::sofi::wire::VaultCreation { vault_id, genesis_root, amount_a: RESERVE_A, amount_b: 0 };
        let owner_op = Operation::EscrowVaultCreate {
            genesis_preimage: genesis_preimage.clone(),
            creation: creation.encode(),
            terms,
            funding_policies: vec![token.1.clone()],
            signature: Vec::new(),
        };
        let head = owner_op.to_bytes();
        if head.first() != Some(&38) {
            return Err("an escrow vault's creation does not start with its tag".into());
        }
        let verdict = match kept_genesis_accepted(
            NETWORK,
            &genesis_preimage,
            &KeptOwnerCreation { genesis: OWNER_G, device_id: OWNER_DEV, position: create, operation: owner_op },
            &token_policies,
        ) {
            Ok(_) => "accepted".to_string(),
            Err(e) => format!("{e:?}"),
        };
        Ok((head, vault_id, verdict))
    };
    let rows: [(&str, u64, Vec<u8>); 4] = [
        ("e_signed0", 10, signed(0x59)?),
        ("e_signed1", 11, signed(0x5A)?),
        ("e_computed0", 12, computed(0x5B)?),
        ("e_computed1", 13, computed(0x5C)?),
    ];
    let mut out = Vec::new();
    let mut names = Vec::new();
    for (name, j, terms) in rows {
        let (head, vault, verdict) = made(j, terms)?;
        if verdict != "accepted" {
            return Err(format!("{name}: Core's verdict {verdict}"));
        }
        put(&mut out, &format!("{name}_head"), &head);
        put(&mut out, &format!("{name}_vault"), &vault);
        put(&mut out, &format!("{name}_verdict"), verdict.as_bytes());
        names.push(name);
    }
    let mut all = Vec::new();
    put(&mut all, "rows", names.join(",").as_bytes());
    put(&mut all, "pinned_set", &pinned);
    all.extend_from_slice(&out);
    kept_vector("sofi_creation_escrow.bin", &all)
}

/// The fields of a kept vector (`put`'s layout).
fn kept_fields(b: &[u8]) -> Result<BTreeMap<String, Vec<u8>>, String> {
    let mut out = BTreeMap::new();
    let mut i = 0;
    while i < b.len() {
        let n = b[i] as usize;
        let name = String::from_utf8(b.get(i + 1..i + 1 + n).ok_or("a name")?.to_vec()).map_err(why("a name"))?;
        i += 1 + n;
        let len = u32::from_be_bytes(b.get(i..i + 4).ok_or("a length")?.try_into().map_err(why("4"))?) as usize;
        out.insert(name, b.get(i + 4..i + 4 + len).ok_or("a field")?.to_vec());
        i += 4 + len;
    }
    Ok(out)
}

/// S1c (the computed escrow consumer) over Core-built computed escrow vaults whose terms bind them to the duel
/// vectors' matches (`vectors/sofi_duel_route.bin`): vault `b` of the base game (`sofi_duel_start.bin`'s `s_base`,
/// `w_a`, `r_cell`, `w_cell`; `sofi_duel.bin`'s `e_equiv_a`, `e_equiv_b` at its match cell) and vault `x` at the cell
/// `sofi_duel.bin`'s `x_cell` row names (`Y` = d(0x59, 999), the base game's table). For each vault: the terms
/// (`ComputedEscrowTerms::new` over the table the occupants carry, wildstate-duel's three labels), Core's
/// `match_cell_of` (`{v}_match`, checked against the duel vectors' cells), the owner's `EscrowVaultCreate` head and
/// Core's genesis verdict (`kept_genesis_accepted`, the fixture owner at P_CREATE + 20 + j), and Core's verdict on each
/// duel occupant at this vault's start cell (`start_occupant`) or match cell (`match_occupant` under the production
/// registry): `{v}_{row}_verdict`.
#[test]
fn sofi_duel_route_with_cores_verdicts() -> Result<(), String> {
    use dsm::sofi::computed::{match_cell_of, match_occupant, start_cell_key, start_occupant};
    use dsm::sofi::escrow::terms_address_of;
    use dsm::sofi::wire::{ComputedBranch, ComputedEscrowTerms, ComputedTable, EscrowSigner};
    let duel = kept_fields(include_bytes!("../vectors/sofi_duel.bin"))?;
    let start = kept_fields(include_bytes!("../vectors/sofi_duel_start.bin"))?;
    let field = |m: &BTreeMap<String, Vec<u8>>, k: &str| m.get(k).cloned().ok_or(format!("the duel vectors' {k}"));
    let t = trader(0xA1)?;
    let token = {
        let b = token_policy_bytes(&t, 0);
        (domain_hash_bytes(TAG_DSM_POLICY, &b), b)
    };
    let token_policies: BTreeMap<D32, Vec<u8>> = [token.clone()].into_iter().collect();
    let pinned = set_id()?;
    // The base game's Y and table, as its Start lays them out (class 00 6B 00 02, Y, the 268-byte table, the kind).
    let s_base = field(&start, "s_base_bytes")?;
    let y_base: D32 = s_base[4..36].try_into().map_err(why("Y"))?;
    let table = &s_base[36..304];
    let d32 = |b: &[u8]| -> Result<D32, String> { b.try_into().map_err(why("32 bytes")) };
    let core_table = ComputedTable::new(
        d32(&table[0..32])?,
        d32(&table[32..64])?,
        EscrowSigner::new(u16::from_be_bytes([table[64], table[65]]), &table[70..134]).map_err(why("signer a"))?,
        EscrowSigner::new(u16::from_be_bytes([table[134], table[135]]), &table[140..204]).map_err(why("signer b"))?,
        d32(&table[204..236])?,
        d32(&table[236..268])?,
    )
    .map_err(why("the base game's table"))?;
    let mut y_x = [0x59u8; 32];
    y_x[28..].copy_from_slice(&999u32.to_be_bytes());
    let terms_of = |y: D32| -> Result<ComputedEscrowTerms, String> {
        let branches = vec![
            ComputedBranch::new(b"a-wins", [0xA1; 32], [0xA2; 32]),
            ComputedBranch::new(b"b-wins", [0xB1; 32], [0xB2; 32]),
            ComputedBranch::new(b"void", [0xC1; 32], [0xC2; 32]),
        ];
        ComputedEscrowTerms::new(token.0, y, core_table.clone(), branches).map_err(why("computed terms"))
    };
    let vaults = [("b", y_base, field(&start, "s_base_cell")?, true), ("x", y_x, field(&duel, "x_cell_cell")?, false)];
    let starts = ["s_base", "w_a", "r_cell", "w_cell"];
    let matches = ["e_equiv_a", "e_equiv_b", "x_cell"];
    let mut out = Vec::new();
    let mut names = Vec::new();
    for (j, (name, y, cell, by_start)) in vaults.into_iter().enumerate() {
        let terms = terms_of(y)?;
        let k_match = match_cell_of(&terms);
        let k_start = start_cell_key(&k_match);
        if (by_start && k_start.as_slice() != cell.as_slice()) || (!by_start && k_match.as_slice() != cell.as_slice()) {
            return Err(format!("{name}: the terms' match cell is not the duel vectors' cell"));
        }
        let bytes = terms.encode();
        let addr = terms_address_of(&bytes);
        let create = P_CREATE + 20 + j as u64;
        let state = VaultStateLeaf {
            owner_genesis: OWNER_G,
            owner_device_id: OWNER_DEV,
            create_position: create,
            market_policy: addr,
            fee_policy: addr,
            release_policy: addr,
            storage_set_id: pinned,
            generation: 0,
            reserve_a: RESERVE_A,
            reserve_b: 0,
            status: VAULT_STATUS_ACTIVE,
        };
        let gp = VaultGenesisPreimage { owner_genesis: OWNER_G, owner_device_id: OWNER_DEV, create_position: create, state: state.clone() };
        let vault_id = gp.vault_id();
        let genesis_root = dsm::sofi::lineage::genesis_root(&vault_id, &state).map_err(why("R_0"))?;
        let genesis_preimage = gp.encode().map_err(why("a genesis preimage"))?;
        let creation = dsm::sofi::wire::VaultCreation { vault_id, genesis_root, amount_a: RESERVE_A, amount_b: 0 };
        let owner_op = Operation::EscrowVaultCreate {
            genesis_preimage: genesis_preimage.clone(),
            creation: creation.encode(),
            terms: bytes.clone(),
            funding_policies: vec![token.1.clone()],
            signature: Vec::new(),
        };
        let head = owner_op.to_bytes();
        let verdict = match kept_genesis_accepted(
            NETWORK,
            &genesis_preimage,
            &KeptOwnerCreation { genesis: OWNER_G, device_id: OWNER_DEV, position: create, operation: owner_op },
            &token_policies,
        ) {
            Ok(_) => "accepted".to_string(),
            Err(e) => format!("{e:?}"),
        };
        if verdict != "accepted" {
            return Err(format!("{name}: Core's genesis verdict {verdict}"));
        }
        put(&mut out, &format!("{name}_terms"), &bytes);
        put(&mut out, &format!("{name}_match"), &k_match);
        put(&mut out, &format!("{name}_head"), &head);
        put(&mut out, &format!("{name}_vault"), &vault_id);
        put(&mut out, &format!("{name}_creation_verdict"), verdict.as_bytes());
        for row in starts {
            let v = match start_occupant(&field(&start, &format!("{row}_bytes"))?, &k_start) {
                Ok(dsm::sofi::wire::StartKind::Start) => "accepted: start".to_string(),
                Ok(dsm::sofi::wire::StartKind::Withdraw) => "accepted: withdraw".to_string(),
                Err(e) => format!("refused: {e:?}"),
            };
            eprintln!("{name} {row:10} {v}");
            put(&mut out, &format!("{name}_{row}_verdict"), v.as_bytes());
        }
        for row in matches {
            let v = match match_occupant(&field(&duel, &format!("{row}_bytes"))?, &k_match, dsm_sdk::sdk::outcome_programs::registry()) {
                Ok(o) => format!("accepted: {}", String::from_utf8_lossy(o.label())),
                Err(e) => format!("refused: {e:?}"),
            };
            eprintln!("{name} {row:10} {v}");
            put(&mut out, &format!("{name}_{row}_verdict"), v.as_bytes());
        }
        names.push(name);
    }
    let mut all = Vec::new();
    put(&mut all, "rows", names.join(",").as_bytes());
    put(&mut all, "pinned_set", &pinned);
    all.extend_from_slice(&out);
    kept_vector("sofi_duel_route.bin", &all)
}

// ── Item 2: Release routes over a keyed owner's computed escrow vault (`vectors/sofi_release_keyed.bin`) ──

/// The escrow vault register O created at `o6` of `vectors/sofi_route_owner_computed.bin` (computed terms) or of
/// `vectors/sofi_route_owner_signed.bin` (signed terms).
struct ReleaseVault {
    genesis: D32,
    device: D32,
    create: u64,
    stake: u64,
    terms: Vec<u8>,
}

/// A Release of the whole stake of O's escrow vault (computed or signed terms) along `outcome`, by the trader (the recipient of every
/// branch), built the way a trader builds one (Core's `escrow_fixture_of`, here at the vault's accepted genesis): the
/// vault retires, the trader takes the stake in the vault's one token and is debited nothing. One leg, its setup at
/// `SETUP_POS - 1` fetched under its reference. Also O's unsigned creation head.
fn release_route(t: &Trader, owner: &ReleaseVault, outcome: &[u8]) -> Result<(Route, Vec<u8>), String> {
    release_route_of(t, G, owner, outcome, None)
}

/// The Release of `release_route` by the trader `t` of genesis `tg`: the fixture trader (`real` none: its setup at
/// SETUP_POS - 1 over a fixture claim, its tree the relationship alone, P at P_POS over a claim signed here), or a
/// trader whose register Core admitted (`real`: the setup its register holds with the vault, at its body's position
/// over the claim it holds there and that claim's root; its tree at P's position after its last step; P over its
/// claim there). A trader that holds the vault's token before the release names its balance's pre-balance object in
/// the closure (Core's `trader_pre_balances`: one object for each balance T° states as present).
fn release_route_of(t: &Trader, tg: D32, owner: &ReleaseVault, outcome: &[u8], real: Option<&RealTrader>) -> Result<(Route, Vec<u8>), String> {
    use dsm::sofi::computed::match_cell_of;
    use dsm::sofi::escrow::terms_address_of;
    use dsm::sofi::validation::retire_vault_post;
    let addr = terms_address_of(&owner.terms);
    let state = VaultStateLeaf {
        owner_genesis: owner.genesis,
        owner_device_id: owner.device,
        create_position: owner.create,
        market_policy: addr,
        fee_policy: addr,
        release_policy: addr,
        storage_set_id: set_id()?,
        generation: 0,
        reserve_a: owner.stake,
        reserve_b: 0,
        status: VAULT_STATUS_ACTIVE,
    };
    let gp = VaultGenesisPreimage { owner_genesis: owner.genesis, owner_device_id: owner.device, create_position: owner.create, state: state.clone() };
    let vault_id = gp.vault_id();
    let genesis_root = dsm::sofi::lineage::genesis_root(&vault_id, &state).map_err(why("R_0"))?;
    let genesis_preimage = gp.encode().map_err(why("a genesis preimage"))?;
    let creation = dsm::sofi::wire::VaultCreation { vault_id, genesis_root, amount_a: owner.stake, amount_b: 0 };
    let owner_op = Operation::EscrowVaultCreate {
        genesis_preimage: genesis_preimage.clone(),
        creation: creation.encode(),
        terms: owner.terms.clone(),
        funding_policies: Vec::new(),
        signature: Vec::new(),
    };
    let head = owner_op.to_bytes();
    let accepted = kept_genesis_accepted(
        NETWORK,
        &genesis_preimage,
        &KeptOwnerCreation { genesis: owner.genesis, device_id: owner.device, position: owner.create, operation: owner_op },
        &BTreeMap::new(),
    )
    .map_err(why("a genesis Core accepts"))?;
    genesis_tree(&accepted).map_err(why("a genesis tree"))?;
    // The cell the release names: K_match for computed terms, K_verdict for signed ones.
    let (token, verdict_cell) = match dsm::sofi::wire::EscrowKind::decode(&owner.terms).map_err(why("O's terms"))? {
        dsm::sofi::wire::EscrowKind::Computed(_) => {
            let terms = accepted.computed().cloned().ok_or("O's vault is not a computed escrow vault")?;
            (*terms.token(), match_cell_of(&terms))
        }
        dsm::sofi::wire::EscrowKind::Signed(terms) => {
            if accepted.computed().is_some() {
                return Err("O's signed vault is accepted as a computed one".into());
            }
            (*terms.token(), dsm::sofi::escrow::verdict_cell_of(&terms))
        }
    };

    // The setup: the fixture's at SETUP_POS - 1, naming the claim the lineage accepted there; or the one the real
    // trader's register holds with this vault.
    let (setup_ref, setup, setup_root) = match real {
        None => {
            let pos = SETUP_POS - 1;
            let claim = root_claim(t, pos, [0x9A; 32])?;
            let body = SofiSetupBody::new(G, t.device, pos, vault_id, derive::claim_ref(&claim), [0xB0; 32], SIG_ALG, &t.pk).map_err(why("a setup"))?;
            let sig = sphincs_sign(&t.sk, &derive::setup_signing_digest(&body)).map_err(why("m_setup"))?;
            let env = Publication::Setup { body: &body, signature: &sig }.object_bytes().map_err(why("a setup envelope"))?;
            (derive::setup_ref(&body), RouteSetup { env, pos, claim }, [0x9A; 32])
        }
        Some(r) => {
            let mut found = None;
            for (env, pos, claim, root) in &r.setups {
                let (setup_ref, signed) = dsm::sofi::publication::recognize_setup(env).ok_or("a real setup's envelope")?;
                if signed.body.vault_id() == &vault_id {
                    if setup_ref != derive::setup_ref(&signed.body) || signed.body.genesis() != &tg {
                        return Err("a real setup that is not the trader's".into());
                    }
                    found = Some((setup_ref, RouteSetup { env: env.clone(), pos: *pos, claim: claim.clone() }, *root));
                }
            }
            found.ok_or("the real trader has no setup with the vault")?
        }
    };
    let pos = setup.pos;

    // The vault's core: the state retires, the relationship is inserted.
    let base = derive::relationship_leaf_genesis(&derive::setup_id(&tg, &t.device, pos, &vault_id));
    let state_key = derive::vault_state_key(&vault_id);
    let rel_key = derive::relationship_key(&tg, &t.device, &vault_id);
    let mut tree = EconomicSmt::new();
    tree.insert(state_key, derive::vault_state_leaf_value(&state).map_err(why("V_0"))?);
    if tree.root() != genesis_root {
        return Err("the vault's one-leaf tree is not R_0".into());
    }
    let retired = retire_vault_post(&state).map_err(why("the retired state"))?;
    let mut entries = vec![
        CoreEntry::Mutation {
            key: state_key,
            pre: derive::vault_state_leaf_value(&state).map_err(why("V_0"))?,
            post: derive::vault_state_leaf_value(&retired).map_err(why("V_1"))?,
            path: tree.siblings(&state_key).to_vec(),
        },
        CoreEntry::Relationship { genesis: tg, device_id: t.device, vault_id, base, path: tree.siblings(&rel_key).to_vec() },
    ];
    entries.sort_by_key(|e| e.key());
    let dlv_core = DlvCore::new(vault_id, genesis_root, tg, t.device, base, entries).map_err(why("a DLV core"))?;

    // The trader's side: the stake credited, a relationship with the vault. The fixture holds no balance of the token
    // before; a real trader holds what its register's tree holds at P.
    let out_key = balance_key(&tg, &t.device, &token);
    let relationship = derive::trader_relationship_leaf_value(&TraderRelationshipLeaf { vault_id, leaf: base });
    let mut trader_tree = EconomicSmt::new();
    let held = match real {
        None => {
            trader_tree.insert(rel_key, relationship);
            0
        }
        Some(r) => {
            for (key, value) in &r.leaves {
                trader_tree.insert(*key, *value);
            }
            if r.leaves.iter().find(|(k, _)| *k == rel_key).map(|(_, v)| *v) != Some(relationship) {
                return Err("the real trader's relationship with the vault is not its setup's".into());
            }
            r.balance(&out_key, &token)?
        }
    };
    let pre_value = if held == 0 { ABSENT_LEAF } else { balance_value(token, held)? };
    let post_amount = held.checked_add(owner.stake).ok_or("the credit overflows")?;
    let mut trader_entries = vec![
        CoreEntry::Mutation { key: out_key, pre: pre_value, post: balance_value(token, post_amount)?, path: trader_tree.siblings(&out_key).to_vec() },
        CoreEntry::Relationship { genesis: tg, device_id: t.device, vault_id, base, path: trader_tree.siblings(&rel_key).to_vec() },
    ];
    trader_entries.sort_by_key(|e| e.key());
    let p_pos = real.map_or(P_POS, |r| r.p_pos);
    let trader_core = TraderCore::new(tg, t.device, p_pos + 1, trader_tree.root(), trader_entries).map_err(why("T°"))?;
    let parent_claim = match real {
        None => {
            let parent_body = EconomicRootClaimBody::new(G, t.device, P_POS, trader_tree.root(), [0x78; 32], set_id()?, SIG_ALG, &t.pk, t.att)
                .map_err(why("the parent claim's body"))?;
            sign_economic_root_claim(&parent_body, &t.sk).map_err(why("the parent claim"))?
        }
        Some(r) => r.parent_claim.clone(),
    };
    let parent_ref = ValidationRef::SingleRootClaim { claim_ref: derive::claim_ref(&parent_claim) };
    let mut closure = BTreeMap::from([(parent_ref, parent_claim.clone())]);
    let pre_balance = if held == 0 {
        None
    } else {
        let pre_balance = TraderPreBalance::new(tg, t.device, token, held).map_err(why("the pre-balance"))?;
        let pre_ref = ValidationRef::ContentAddr { object_class: class::SOFI_TRADER_PRE_BALANCE, addr: derive::trader_pre_balance_addr(&pre_balance) };
        closure.insert(pre_ref, pre_balance.encode());
        Some(pre_balance)
    };
    let mut refs: Vec<ValidationRef> = closure.keys().cloned().collect();
    refs.sort_by_key(ValidationRef::encode);
    let closure_index = PreEClosureIndex::new(refs).map_err(why("the closure"))?;

    let settlement = SettlementBody::Release {
        vault_id,
        parent_root: genesis_root,
        setup_ref,
        verdict_cell,
        outcome: outcome.to_vec(),
        amount: owner.stake,
        trader_core: derive::trader_core_digest(&trader_core.encode().map_err(why("T°"))?),
        dlv_core: derive::dlv_core_digest(&dlv_core.encode().map_err(why("a DLV core"))?),
        closure: closure_index,
    };
    let preimage = SettlementPreimage::new(settlement, trader_core.clone(), vec![dlv_core]).map_err(why("P(E)"))?;
    let e = derive::recompute_e(&preimage).map_err(why("E"))?;
    let realize = realize_root(&trader_core, &e).map_err(why("the realize root"))?;
    let precommit = TraderPrecommitBody::new(
        tg,
        t.device,
        p_pos,
        ParentClaimRef::SingleRoot { claim_ref: derive::claim_ref(&parent_claim) },
        e,
        vec![PrecommitLeg { vault_id, parent_root: genesis_root, setup_ref }],
        realize,
        trader_tree.root(),
        set_id()?,
        SIG_ALG,
        &t.pk,
    )
    .map_err(why("P"))?;
    let fulfillment = fulfillment_of(t, &precommit, &preimage, 0)?;
    let signature = sphincs_sign(&t.sk, &derive::fulfillment_signing_digest(&fulfillment)).map_err(why("m_F"))?;

    // What validation reads: the terms (all three slots name them), the vault's state, the pre-balance when the
    // credited leaf is present before (none for the fixture), the setup.
    let mut objects_map = BTreeMap::from([(addr, owner.terms.clone())]);
    let mut objects = vec![owner.terms.clone()];
    if let Some(pb) = &pre_balance {
        objects_map.insert(derive::trader_pre_balance_addr(pb), pb.encode());
        objects.push(pb.encode());
    }
    let vault_leaves = BTreeMap::from([
        ((vault_id, state_key), VaultLeafPre::State(state.clone())),
        ((vault_id, rel_key), VaultLeafPre::Absent),
    ]);
    let accepted_setup = AcceptedClaim::rehydrate_from_admitted_store(
        tg,
        t.device,
        AdmittedEconomicPosition::SingleRoot { economic_position: pos, economic_root: setup_root, claim_ref: derive::claim_ref(&setup.claim) },
    )
    .map_err(why("a setup's accepted claim"))?;
    let evidence = Evidence {
        objects: objects_map,
        vault_leaves,
        setups: BTreeMap::from([(setup_ref, setup.env.clone())]),
        token_policies: BTreeMap::new(),
        setup_lineages: BTreeMap::from([(pos, SetupLineage::Accepted(accepted_setup))]),
    };
    let vault = RouteVault {
        vault_id,
        genesis_root,
        accepted,
        genesis_preimage,
        policies: [owner.terms.clone(), owner.terms.clone(), owner.terms.clone()],
    };
    Ok((
        Route {
            genesis: tg,
            precommit,
            fulfillment,
            signature,
            preimage,
            trader_core,
            e,
            evidence,
            closure,
            parent_claim,
            vaults: vec![vault],
            setups: vec![setup],
            objects,
        },
        head,
    ))
}

/// The evidence of `value` written at `cell` and copied along its whole route, every seat committed, read by a reader
/// keeping only what `keep` keeps: a value the cell's recognizer does not take is in every seat's log, and the reading
/// counts nothing of it.
fn written_read(cell: &RoutedCell, keep: &dyn Fn(&RouteEntry) -> bool, value: &[u8]) -> Result<CellEvidence, String> {
    cells::capture(cell, keep, value, cycle_one_parent_digest()?)?;
    let all = |_: &RouteEntry| true;
    let route = cell.route();
    let leader = leader_copy(cell, value);
    let leader_log = vec![leader.encode()];
    let record = leader_copy_record(cell, value, &HeldLog::of(cell, &leader_log, &all)).ok_or("no leader record")?;
    let mut logs = vec![leader_log];
    for position in 1..ROUTE_LEN {
        let copy = leader.after_leader(position, ChainSlot::Link(record.clone()), route).ok_or("no route position")?;
        logs.push(vec![copy.encode()]);
    }
    let mut committed = Vec::new();
    for (log, seat) in logs.iter().zip(route.seats()) {
        committed.push(closed(seat, cell.namespace(), cell.key(), log)?);
    }
    let lead = committed[0].clone();
    Ok(CellEvidence {
        seats: logs
            .iter()
            .zip(committed)
            .enumerate()
            .map(|(position, (log, c))| SeatEvidence {
                values: Some(HeldLog::of(cell, log, keep)),
                committed: Some(c),
                leader_seen: (position > 0).then(|| lead.clone()),
            })
            .collect(),
    })
}

/// Item 2 (the computed escrow consumer end to end): Release routes over register O's computed escrow vaults
/// (`vectors/sofi_release_keyed.bin`, the routes vector's layout, one leg). O created them at `o6` (Y and the table
/// the base game's Start carries, so its start and match cells are the duel vectors') and `o7` (the Y of the cell
/// `sofi_duel.bin`'s `x_cell` names) of `vectors/sofi_route_owner_computed.bin`, every branch paying the trader. Each
/// row releases the whole stake along one label, its setup fetched, and Core resolves it reading the vault's start and
/// match cells (`EscrowCellRead::Computed`, each occupant written final along its whole route and read as
/// `read_computed_cells` reads it, keeping what the cell's recognizer takes):
/// - `r_a_wins` (o6): `s_base` (Start) at K_start, `e_equiv_b` at K_match (Core: `a-wins`); realized;
/// - `r_b_wins` (o6): `s_base`, `e_equiv_a` (`b-wins`); realized;
/// - `r_void` (o6): `w_a` (Withdraw) at K_start, the match cell unread; realized;
/// - `r_b_wins_x` (o6): `s_base`, `x_cell` at K_match: x_cell's bytes are a `b-wins` result of the base game's match,
///   which is o6's (Core's `match_occupant` takes it there); realized;
/// - `r_x_cell` (o7): `s_base` at o7's K_start, `x_cell` at its K_match (Core: NotThisCell at both, so the start cell
///   holds nothing and the match cell is not read);
/// - `r_r_cell` (o6, label b-wins): `r_cell` (another match's Start) at K_start (NotThisCell);
/// - `r_w_cell` (o6, label void): `w_cell` (another match's Withdraw) at K_start (NotThisCell).
/// The last three are valid and conformant, and Core's resolution is `invalid: FactsIncomplete(StorageNotFinal)` (the
/// release's standing Unsettled): no position is installed, so there is no carry.
/// Each row also has `creation_row0`, `creation_head0` (O's unsigned head), `label`, `start_row` and (when the match
/// cell is read or placed) `match_row`. Then Core's verdict on each duel occupant at each vault's start cell
/// (`start_occupant`) or match cell (`match_occupant` under the production registry), `{vault}_occupant_{row}_verdict`
/// for s_base, w_a, r_cell, w_cell, e_equiv_a, e_equiv_b, x_cell, and `{vault}_match` (K_match).
#[test]
fn sofi_release_routes_with_cores_verdicts() -> Result<(), String> {
    use dsm::sofi::computed::{
        match_cell_of, match_occupant, match_resolution, start_occupant, start_resolution, ComputedCellRead, ComputedCells,
    };
    let kept = std::fs::read(format!("{}/vectors/sofi_route_owner_computed.bin", env!("CARGO_MANIFEST_DIR"))).map_err(why("the owner's vector"))?;
    let o = fields_of(&kept)?;
    let get = |k: &str| o.get(k).cloned().ok_or_else(|| format!("the owner's vector has no {k}"));
    let d32 = |k: &str| -> Result<D32, String> { get(k)?.try_into().map_err(|_| format!("{k} is not 32 bytes")) };
    let owner = |row: &str| -> Result<ReleaseVault, String> {
        let preimage = VaultGenesisPreimage::decode(&get(&format!("{row}_genesis_preimage"))?).map_err(why("a genesis preimage"))?;
        Ok(ReleaseVault {
            genesis: d32(&format!("{row}_genesis"))?,
            device: d32(&format!("{row}_device"))?,
            create: u64::from_be_bytes(get(&format!("{row}_position_prev"))?.try_into().map_err(|_| "a position")?) + 1,
            stake: preimage.state.reserve_a,
            terms: get(&format!("{row}_terms"))?,
        })
    };
    let duel = kept_fields(include_bytes!("../vectors/sofi_duel.bin"))?;
    let start = kept_fields(include_bytes!("../vectors/sofi_duel_start.bin"))?;
    let occupant = |row: &str| -> Result<Vec<u8>, String> {
        duel.get(&format!("{row}_bytes")).or_else(|| start.get(&format!("{row}_bytes"))).cloned().ok_or(format!("no duel row {row}"))
    };
    let registry = dsm_sdk::sdk::outcome_programs::registry();
    let (members, set) = (members()?, set_id()?);
    let t = trader(0xA1)?;
    let mut out = Vec::new();
    let mut names = Vec::new();
    let mut tail = Vec::new();
    for (name, vault_row, label, st, mt, realized) in [
        ("r_a_wins", "o6", &b"a-wins"[..], "s_base", Some("e_equiv_b"), true),
        ("r_b_wins", "o6", b"b-wins", "s_base", Some("e_equiv_a"), true),
        ("r_void", "o6", b"void", "w_a", None, true),
        ("r_b_wins_x", "o6", b"b-wins", "s_base", Some("x_cell"), true),
        ("r_x_cell", "o7", b"b-wins", "s_base", Some("x_cell"), false),
        ("r_r_cell", "o6", b"b-wins", "r_cell", Some("e_equiv_a"), false),
        ("r_w_cell", "o6", b"void", "w_cell", None, false),
    ] {
        let (r, head) = release_route(&t, &owner(vault_row)?, label)?;
        let v = &r.vaults[0];
        if v.vault_id != d32(&format!("{vault_row}_vault_id"))?
            || v.genesis_root != d32(&format!("{vault_row}_genesis_root"))?
            || head != get(&format!("{vault_row}_head"))?
        {
            return Err(format!("{name}: the vault is not the one O created at {vault_row}"));
        }
        let terms = v.accepted.computed().cloned().ok_or("a computed vault")?;
        let cells = ComputedCells::new(&terms, &members, &set).map_err(why("the computed cells"))?;
        let start_read = start_resolution(&cells, &written_read(cells.start_routed(), &cells.keeps_start(), &occupant(st)?)?)
            .map_err(why("the start cell"))?;
        // The match cell is read once a Start holds the start cell, and not before (`read_computed_cells`).
        let started = matches!(start_read.held(), Some(dsm::sofi::wire::StartKind::Start));
        let match_read = match mt {
            Some(m) if started => Some(
                match_resolution(&cells, &written_read(cells.match_routed(), &cells.keeps_match(registry), &occupant(m)?)?, registry)
                    .map_err(why("the match cell"))?,
            ),
            _ => None,
        };
        let read = EscrowCellRead::Computed(ComputedCellRead::of(start_read, match_read).map_err(why("the computed cells' read"))?);
        let mut extra = vec![
            ("creation_row0".to_string(), vault_row.as_bytes().to_vec()),
            ("creation_head0".to_string(), head),
            ("label".to_string(), label.to_vec()),
            ("start_row".to_string(), st.as_bytes().to_vec()),
        ];
        if let Some(m) = mt {
            extra.push(("match_row".to_string(), m.as_bytes().to_vec()));
        }
        route_row(&mut out, name, &r, RouteKind::Honest, if realized { "realized" } else { "invalid: FactsIncomplete(StorageNotFinal)" }, &extra, Some(&read))?;
        names.push(name);
        if !tail.windows(vault_row.len() + 6).any(|w: &[u8]| w == format!("{vault_row}_match").as_bytes()) {
            let k_match = match_cell_of(&terms);
            let k_start = dsm::sofi::computed::start_cell_key(&k_match);
            put(&mut tail, &format!("{vault_row}_match"), &k_match);
            for row in ["s_base", "w_a", "r_cell", "w_cell"] {
                let v = match start_occupant(&occupant(row)?, &k_start) {
                    Ok(dsm::sofi::wire::StartKind::Start) => "accepted: start".to_string(),
                    Ok(dsm::sofi::wire::StartKind::Withdraw) => "accepted: withdraw".to_string(),
                    Err(e) => format!("refused: {e:?}"),
                };
                eprintln!("{vault_row} {row:10} {v}");
                put(&mut tail, &format!("{vault_row}_occupant_{row}_verdict"), v.as_bytes());
            }
            for row in ["e_equiv_a", "e_equiv_b", "x_cell"] {
                let v = match match_occupant(&occupant(row)?, &k_match, registry) {
                    Ok(o) => format!("accepted: {}", String::from_utf8_lossy(o.label())),
                    Err(e) => format!("refused: {e:?}"),
                };
                eprintln!("{vault_row} {row:10} {v}");
                put(&mut tail, &format!("{vault_row}_occupant_{row}_verdict"), v.as_bytes());
            }
        }
    }
    let mut all = Vec::new();
    put(&mut all, "rows", names.join(",").as_bytes());
    all.extend_from_slice(&out);
    all.extend_from_slice(&tail);
    kept_vector("sofi_release_keyed.bin", &all)
}

// ── Signed escrow leg: Release routes over a keyed owner's signed escrow vault (`vectors/sofi_release_signed.bin`,
// and the ladder's inputs for its realized rows, `vectors/sofi_ladder_signed.bin`) ──

/// A signer of O's signed escrow vaults and its secret key, from the seed `sofi_route_owner_signed.bin`'s producer
/// derives it from (`sofi_range_vectors.rs` `verdict_signer`).
fn verdict_party(seed: u8) -> Result<(dsm::sofi::wire::EscrowSigner, Vec<u8>), String> {
    let kp = generate_keypair_from_seed(SphincsVariant::SPX256f, &[seed; 32]).map_err(why("a key pair"))?;
    Ok((dsm::sofi::wire::EscrowSigner::new(SIG_ALG, &kp.public_key).map_err(why("a signer"))?, kp.secret_key.clone()))
}

/// The signed escrow leg end to end: Release routes over register O's signed escrow vault `o6` of
/// `vectors/sofi_route_owner_signed.bin` (Y = [0x5B; 32]; `a-win` decided by signer 0xE1, `b-win` by 0xE2, every branch
/// paying the trader), the routes vector's layout, one leg, its setup fetched. Each row releases the whole stake along
/// one label, and Core resolves it reading the vault's verdict cell K_verdict (`EscrowCellRead::Signed`): a verdict on
/// the label, signed over m(label) by the key the row names, written final along the cell's whole route and read as
/// `read_verdict_cell` reads it (`verdict_resolution`, keeping what the cell's recognizer takes):
/// - `s_a_win`: the verdict on `a-win` by 0xE1 (the table's signer of it); realized;
/// - `s_b_win`: the verdict on `b-win` by 0xE2; realized;
/// - `s_wrong_signer`: a verdict on `a-win` by 0xE3 (o7's signer of it, not o6's): its signature verifies under its own
///   key, but the table assigns `a-win` to 0xE1, so the cell's recognizer takes nothing (Core: NotTheOutcomesSigners)
///   and the cell reads open. Valid and conformant, resolution `invalid: FactsIncomplete(StorageNotFinal)`: no position
///   is installed, so there is no carry.
/// Each row also has `creation_row0`, `creation_head0` (O's unsigned head), `label`, `verdict_bytes` and
/// `verdict_occupying` (Core's `verdict_occupying` of those bytes at o6's K_verdict), and `o6_verdict_cell` once.
/// Then `vectors/sofi_ladder_signed.bin`: for `s_a_win` and `s_b_win`, the ladder's inputs as
/// `sofi_ladder_inputs_with_cores_verdicts` lays them out (`ladder_put`), and `era`.
#[test]
fn sofi_signed_release_routes_with_cores_verdicts() -> Result<(), String> {
    use dsm::sofi::escrow::{assemble_verdict, sign_statement, verdict_cell_of, verdict_occupying, verdict_resolution, VerdictCell};
    use dsm::sofi::wire::{EscrowKind, EscrowVerdict};
    let kept = std::fs::read(format!("{}/vectors/sofi_route_owner_signed.bin", env!("CARGO_MANIFEST_DIR"))).map_err(why("the owner's vector"))?;
    let o = fields_of(&kept)?;
    let get = |k: &str| o.get(k).cloned().ok_or_else(|| format!("the owner's vector has no {k}"));
    let d32 = |k: &str| -> Result<D32, String> { get(k)?.try_into().map_err(|_| format!("{k} is not 32 bytes")) };
    let preimage = VaultGenesisPreimage::decode(&get("o6_genesis_preimage")?).map_err(why("a genesis preimage"))?;
    let o6 = ReleaseVault {
        genesis: d32("o6_genesis")?,
        device: d32("o6_device")?,
        create: u64::from_be_bytes(get("o6_position_prev")?.try_into().map_err(|_| "a position")?) + 1,
        stake: preimage.state.reserve_a,
        terms: get("o6_terms")?,
    };
    let EscrowKind::Signed(terms) = EscrowKind::decode(&o6.terms).map_err(why("o6's terms"))? else {
        return Err("o6 holds no signed terms".into());
    };
    let k = verdict_cell_of(&terms);
    let cell = VerdictCell::new(&k, &members()?, &set_id()?).map_err(why("the verdict cell"))?;
    let t = trader(0xA1)?;
    let mut out = Vec::new();
    let mut names = Vec::new();
    let mut ladder = Vec::new();
    let mut ladder_names = Vec::new();
    let mut routes = Vec::new();
    for (name, label, seed, realized) in [
        ("s_a_win", &b"a-win"[..], 0xE1u8, true),
        ("s_b_win", b"b-win", 0xE2, true),
        ("s_wrong_signer", b"a-win", 0xE3, false),
    ] {
        let (r, head) = release_route(&t, &o6, label)?;
        let v = &r.vaults[0];
        if v.vault_id != d32("o6_vault_id")? || v.genesis_root != d32("o6_genesis_root")? || head != get("o6_head")? {
            return Err(format!("{name}: the vault is not the one O created at o6"));
        }
        let (signer, sk) = verdict_party(seed)?;
        let signature = sign_statement(&signer, &sk, &k, label).map_err(why("a signature"))?;
        let verdict = if realized {
            assemble_verdict(*terms.external_commitment(), terms.outcome_table(), label, vec![signature]).map_err(why("the verdict"))?
        } else {
            EscrowVerdict::new(*terms.external_commitment(), terms.outcome_table(), label, vec![signature]).map_err(why("the verdict"))?
        };
        let bytes = verdict.encode();
        let occupying = match verdict_occupying(&bytes, &k) {
            Ok(v) => format!("accepted: {}", String::from_utf8_lossy(v.outcome())),
            Err(e) => format!("refused: {e:?}"),
        };
        eprintln!("SV {name:16} verdict at o6's K_verdict: {occupying}");
        let read = verdict_resolution(&cell, &written_read(cell.routed(), &cell.keeps(), &bytes)?).map_err(why("the verdict cell"))?;
        let read = EscrowCellRead::Signed(read);
        let extra = vec![
            ("creation_row0".to_string(), b"o6".to_vec()),
            ("creation_head0".to_string(), head),
            ("label".to_string(), label.to_vec()),
            ("verdict_bytes".to_string(), bytes),
            ("verdict_occupying".to_string(), occupying.into_bytes()),
        ];
        route_row(&mut out, name, &r, RouteKind::Honest, if realized { "realized" } else { "invalid: FactsIncomplete(StorageNotFinal)" }, &extra, Some(&read))?;
        names.push(name);
        if realized {
            routes.push((name, r));
        }
    }
    let mut all = Vec::new();
    put(&mut all, "rows", names.join(",").as_bytes());
    all.extend_from_slice(&out);
    put(&mut all, "o6_verdict_cell", &k);
    let kept_routes = fields_of(&all)?;
    for (name, r) in &routes {
        ladder_put(&mut ladder, name, r, &kept_routes)?;
        ladder_names.push(*name);
    }
    kept_vector("sofi_release_signed.bin", &all)?;
    let era = dsm::core::token::token_state_manager::era_policy_commit();
    let mut l = Vec::new();
    put(&mut l, "rows", ladder_names.join(",").as_bytes());
    put(&mut l, "era", &era);
    l.extend_from_slice(&ladder);
    kept_vector("sofi_ladder_signed.bin", &l)
}

// ── Trader pre-balance objects (SoFi piece 3: `vectors/sofi_pre_balance.bin`) ──

/// The swap `s` again with its closure naming `named` pre-balance objects in place of its own (P(E), E, the realize
/// root and P rebuilt with Core's constructors), and evidence holding `held` (address, bytes) in place of the
/// pre-balance it held.
fn with_pre_balances(s: &Swap, named: &[Vec<u8>], held: &[(D32, Vec<u8>)]) -> Result<(TraderPrecommitBody, SettlementPreimage, Evidence), String> {
    let pre_addr = |b: &[u8]| derive::closure_content_address(class::SOFI_TRADER_PRE_BALANCE, b).ok_or("an address");
    let SettlementBody::Swap { token_in, amount_in, token_out, exact_out, hops, trader_core, dlv_cores, closure } = s.preimage.settlement().clone() else {
        return Err("the swap's settlement".into());
    };
    let mut refs: Vec<ValidationRef> = closure
        .refs()
        .iter()
        .filter(|r| !matches!(r, ValidationRef::ContentAddr { object_class, .. } if *object_class == class::SOFI_TRADER_PRE_BALANCE))
        .cloned()
        .collect();
    for b in named {
        refs.push(ValidationRef::ContentAddr { object_class: class::SOFI_TRADER_PRE_BALANCE, addr: pre_addr(b)? });
    }
    refs.sort_by_key(ValidationRef::encode);
    let closure = PreEClosureIndex::new(refs).map_err(why("the closure"))?;
    let settlement = SettlementBody::Swap { token_in, amount_in, token_out, exact_out, hops, trader_core, dlv_cores, closure };
    let preimage = SettlementPreimage::new(settlement, s.preimage.trader_core().clone(), s.preimage.dlv_cores().to_vec()).map_err(why("P(E)"))?;
    let e = derive::recompute_e(&preimage).map_err(why("E"))?;
    let realize = realize_root(preimage.trader_core(), &e).map_err(why("the realize root"))?;
    let p = &s.precommit;
    let precommit = TraderPrecommitBody::new(
        *p.genesis(),
        *p.device_id(),
        p.position(),
        p.parent_claim_ref().clone(),
        e,
        p.legs().to_vec(),
        realize,
        *p.void_root(),
        *p.storage_set_id(),
        p.signature_alg(),
        p.claimant_public_key(),
    )
    .map_err(why("P"))?;
    let mut evidence = s.evidence.clone();
    for addr in dsm::sofi::validation::named_pre_balances(&s.preimage) {
        evidence.objects.remove(&addr);
    }
    for (addr, b) in held {
        evidence.objects.insert(*addr, b.clone());
    }
    Ok((precommit, preimage, evidence))
}

/// SoFi piece 3: the swap's trader pre-balance objects varied, each row's verdict Core's public `validate` over the
/// rebuilt precommit, preimage and evidence (`trader_pre_balances`: named count == present balances, each object held,
/// re-addressed under DSM/sofi/trader-pre-balance-object/v1, decoded (exactly 108 bytes, 00 61 00 01, genesis,
/// device, commit, u64 amount not zero), this trader's, keyed to exactly one present balance).
///
/// The vector: `rows`; per row `{row}_genesis`, `{row}_device` (P's trader), `{row}_present` (the present balance
/// keys T° states, 32 bytes each), `{row}_named` (the addresses P(E)'s closure names, 32 bytes each), `{row}_held{i}`
/// for each named address the bytes the evidence holds under it (absent when none), `{row}_verdict` (Core's
/// `validate`, Debug).
///
/// Rows: `b_ok` (Ok); `b_absent` (not held: Incomplete); `b_nonverifying` (another object's bytes under the address:
/// Incomplete); `b_short`, `b_trailing`, `b_head`, `b_zero` (the closure naming bytes that do not decode: 107 bytes,
/// 109, the class byte changed, a zero amount); `b_other_trader` (another device's); `b_other_token` (keyed to an
/// absent balance); `b_extra` (two named for one present balance).
#[test]
fn sofi_pre_balances_with_cores_verdicts() -> Result<(), String> {
    let t = trader(0xA1)?;
    let s = swap(&t, &t, 1_000, Extra::None)?;
    let named0 = dsm::sofi::validation::named_pre_balances(&s.preimage);
    let honest = s.evidence.objects.get(&named0[0]).ok_or("the honest pre-balance")?.clone();
    let token_in = *TraderPreBalance::decode(&honest).map_err(why("the honest pre-balance"))?.policy_commit();
    let SettlementBody::Swap { token_out, .. } = s.preimage.settlement().clone() else { return Err("a swap".into()) };
    let other = TraderPreBalance::new(G, t.device, token_in, HELD + 1).map_err(why("a pre-balance"))?.encode();
    let mut zero = honest.clone();
    zero[100..108].copy_from_slice(&[0; 8]);
    let mut head = honest.clone();
    head[1] = 0x62;
    let u = trader(0xB2)?;
    let other_trader = TraderPreBalance::new(G, u.device, token_in, HELD).map_err(why("a pre-balance"))?.encode();
    let other_token = TraderPreBalance::new(G, t.device, token_out, HELD).map_err(why("a pre-balance"))?.encode();
    let addr = |b: &[u8]| derive::closure_content_address(class::SOFI_TRADER_PRE_BALANCE, b).expect("an address");
    let rows: Vec<(&str, Vec<Vec<u8>>, Vec<(D32, Vec<u8>)>, &str)> = vec![
        ("b_ok", vec![honest.clone()], vec![(addr(&honest), honest.clone())], "Ok(())"),
        ("b_absent", vec![honest.clone()], vec![], "Err(Incomplete(TraderPreBalance"),
        ("b_nonverifying", vec![honest.clone()], vec![(addr(&honest), other.clone())], "Err(Incomplete(NonVerifyingObject"),
        ("b_short", vec![honest[..107].to_vec()], vec![(addr(&honest[..107]), honest[..107].to_vec())], "Err(Invalid(TraderPreBalanceDoesNotDecode"),
        ("b_trailing", vec![[honest.clone(), vec![0]].concat()], vec![(addr(&[honest.clone(), vec![0]].concat()), [honest.clone(), vec![0]].concat())], "Err(Invalid(TraderPreBalanceDoesNotDecode"),
        ("b_head", vec![head.clone()], vec![(addr(&head), head.clone())], "Err(Invalid(TraderPreBalanceDoesNotDecode"),
        ("b_zero", vec![zero.clone()], vec![(addr(&zero), zero.clone())], "Err(Invalid(TraderPreBalanceDoesNotDecode"),
        ("b_other_trader", vec![other_trader.clone()], vec![(addr(&other_trader), other_trader.clone())], "Err(Invalid(TraderPreBalanceNotThisTrader"),
        ("b_other_token", vec![other_token.clone()], vec![(addr(&other_token), other_token.clone())], "Err(Invalid(TraderPreBalanceSetNotExact"),
        (
            "b_extra",
            vec![honest.clone(), other_token.clone()],
            vec![(addr(&honest), honest.clone()), (addr(&other_token), other_token.clone())],
            "Err(Invalid(TraderPreBalanceSetNotExact",
        ),
    ];
    let mut out = Vec::new();
    let mut names = Vec::new();
    for (name, named, held, want) in rows {
        let (p, pe, ev) = with_pre_balances(&s, &named, &held)?;
        let verdict = format!("{:?}", dsm::sofi::validation::validate(&p, &pe, &ev));
        eprintln!("PB {name:16} {verdict}");
        if !verdict.starts_with(want) {
            return Err(format!("{name}: Core's verdict {verdict}, the row names {want}"));
        }
        let mut present = Vec::new();
        for entry in pe.trader_core().entries() {
            if let CoreEntry::Mutation { key, pre, .. } = entry {
                if *pre != ABSENT_LEAF {
                    present.extend_from_slice(key);
                }
            }
        }
        let named_addrs = dsm::sofi::validation::named_pre_balances(&pe);
        put(&mut out, &format!("{name}_genesis"), p.genesis());
        put(&mut out, &format!("{name}_device"), p.device_id());
        put(&mut out, &format!("{name}_present"), &present);
        put(&mut out, &format!("{name}_named"), &named_addrs.concat());
        for (i, a) in named_addrs.iter().enumerate() {
            if let Some(b) = ev.objects.get(a) {
                put(&mut out, &format!("{name}_held{i}"), b);
            }
        }
        put(&mut out, &format!("{name}_verdict"), verdict.as_bytes());
        names.push(name);
    }
    let mut all = Vec::new();
    put(&mut all, "rows", names.join(",").as_bytes());
    all.extend_from_slice(&out);
    kept_vector("sofi_pre_balance.bin", &all)
}

// ── DLV folds (SoFi validation piece 6: `vectors/sofi_dlv_fold.bin`) ──

/// The operation `(precommit, preimage, evidence)` of trader `t` again with `cores` as its DLV cores (and, where named,
/// its legs' and hops' parent roots), P(E), E, the realize root, P, F and F's signature rebuilt with Core's
/// constructors; the evidence's vault leaves the ones the verifier derives from each core (`vault_leaves_from_core`
/// over the vault state it held), none for the vault `unheld` names; and the exercise of it without records.
#[allow(clippy::type_complexity)]
fn with_cores(
    t: &Trader,
    precommit: &TraderPrecommitBody,
    preimage: &SettlementPreimage,
    evidence: &Evidence,
    closure: &BTreeMap<ValidationRef, Vec<u8>>,
    cores: Vec<DlvCore>,
    parents: &BTreeMap<D32, D32>,
    unheld: Option<D32>,
) -> Result<(TraderPrecommitBody, TraderFulfillmentBody, SettlementPreimage, Evidence, Vec<u8>), String> {
    let SettlementBody::Swap { token_in, amount_in, token_out, exact_out, hops, trader_core, closure: index, .. } = preimage.settlement().clone() else {
        return Err("a swap".into());
    };
    let hops: Vec<SwapHop> = hops.into_iter().map(|mut h| {
        if let Some(r) = parents.get(&h.vault_id) {
            h.parent_root = *r;
        }
        h
    }).collect();
    let dlv_cores = cores.iter().map(|c| Ok(derive::dlv_core_digest(&c.encode().map_err(why("V°"))?))).collect::<Result<Vec<_>, String>>()?;
    let settlement = SettlementBody::Swap { token_in, amount_in, token_out, exact_out, hops, trader_core, dlv_cores, closure: index };
    let pe = SettlementPreimage::new(settlement, preimage.trader_core().clone(), cores.clone()).map_err(why("P(E)"))?;
    let e = derive::recompute_e(&pe).map_err(why("E"))?;
    let realize = realize_root(pe.trader_core(), &e).map_err(why("the realize root"))?;
    let legs: Vec<PrecommitLeg> = precommit.legs().iter().map(|l| PrecommitLeg { parent_root: *parents.get(&l.vault_id).unwrap_or(&l.parent_root), ..l.clone() }).collect();
    let p = TraderPrecommitBody::new(
        *precommit.genesis(),
        *precommit.device_id(),
        precommit.position(),
        precommit.parent_claim_ref().clone(),
        e,
        legs,
        realize,
        *precommit.void_root(),
        *precommit.storage_set_id(),
        precommit.signature_alg(),
        precommit.claimant_public_key(),
    )
    .map_err(why("P"))?;
    let f = fulfillment_of(t, &p, &pe, 0)?;
    let sig = sphincs_sign(&t.sk, &derive::fulfillment_signing_digest(&f)).map_err(why("m_F"))?;
    let mut ev = evidence.clone();
    for core in &cores {
        let v = *core.vault_id();
        let state = match ev.vault_leaves.get(&(v, derive::vault_state_key(&v))) {
            Some(VaultLeafPre::State(s)) => s.clone(),
            _ => return Err("the vault's state".into()),
        };
        ev.vault_leaves.retain(|(vault, _), _| *vault != v);
        if unheld != Some(v) {
            ev.vault_leaves.extend(dsm::sofi::validation::vault_leaves_from_core(core, &state));
        }
    }
    let own = BTreeMap::new();
    let x = exercise_from_objects(
        &ExerciseObjects { precommit: &p, preimage: &pe, fulfillment: &f, fulfillment_signature: &sig, own_objects: &own },
        &ConformanceEvidence {
            precommit: p.clone(),
            preimage: pe.clone(),
            closure: closure.clone(),
            setups: ev.setups.clone(),
            prior_attempts: BTreeMap::new(),
            parent_fulfillment: None,
        },
        LegRecords { records: vec![], proof: vec![] },
    )
    .map_err(why("the exercise"))?;
    Ok((p, f, pe, ev, x.encode()))
}

/// `core` again with its entries changed by `edit` (re-sorted by key) and its relationship base `base` when named.
fn core_with(core: &DlvCore, base: Option<D32>, edit: &dyn Fn(Vec<CoreEntry>) -> Vec<CoreEntry>) -> Result<DlvCore, String> {
    let mut entries = edit(core.entries().to_vec());
    entries.sort_by_key(|e| e.key());
    DlvCore::new(
        *core.vault_id(),
        *core.pre_root(),
        *core.trader_genesis(),
        *core.trader_device_id(),
        base.unwrap_or(*core.relationship_base()),
        entries,
    )
    .map_err(why("V°"))
}

/// One sibling of `entry`'s path changed (the one next to the root).
fn path_changed(entry: CoreEntry) -> CoreEntry {
    let flip = |path: &[D32]| {
        let mut p = path.to_vec();
        let last = p.len() - 1;
        p[last][0] ^= 1;
        p
    };
    match entry {
        CoreEntry::Mutation { key, pre, post, path } => CoreEntry::Mutation { key, pre, post, path: flip(&path) },
        CoreEntry::Read { key, value, path } => CoreEntry::Read { key, value, path: flip(&path) },
        CoreEntry::Relationship { genesis, device_id, vault_id, base, path } => {
            CoreEntry::Relationship { genesis, device_id, vault_id, base, path: flip(&path) }
        }
    }
}

/// SoFi piece 6: each DLV core's fold (`dlv_fold_entries` then `fold_core`, validation's per-core check), on the swap
/// and the two-leg route rebuilt with Core's constructors. Per row Core's public `validate` and `leg_steps` (whose
/// `vault_post_states` runs each core's state checks and then its fold, in core order, stopping at the first refusal:
/// with the state checks passing, the first core's fold refusal), and for a row whose cores fold the root after each
/// core's entries: the record's root Core proved (an honest row's exercise carries the records), or the root of
/// Core's tree after the writes.
///
/// The vector: `rows`; per row `{row}_exercise`, `{row}_cores` (u32), `{row}_held` (one byte a core: whether the
/// verifier holds the vault's leaves), `{row}_post{i}` (each core's root after, when they fold), `{row}_fold`
/// (`leg_steps`: `Ok` or its refusal, Debug), `{row}_validate` (Debug).
///
/// Rows: `d_swap`, `d_route` (honest: Ok); `d_not_fold` (a sibling of the state entry's path changed:
/// CoreDoesNotFold); `d_not_fold_rel` (a sibling of the relationship entry's path changed, so neither the absent leaf
/// nor the trader's leaf folds: CoreDoesNotFold); `d_identity` (the relationship entry another device's:
/// RelationshipIdentityMismatch); `d_base` (the relationship entry's base not the core's: RelationshipBaseMismatch);
/// `d_unheld` (the vault's leaves not held: Incomplete VaultLeaf); `d_rel_present` (the vault's tree already holds the
/// trader's relationship leaf at the base, the parent root that tree's: the relationship's pre value the leaf, Ok);
/// `d_route_second` (the route's second core's state entry path changed: CoreDoesNotFold, the first core folding).
#[test]
fn sofi_dlv_folds_with_cores_verdicts() -> Result<(), String> {
    let t = trader(0xA1)?;
    let s = swap(&t, &t, 1_000, Extra::None)?;
    let r = route(&t, 1_000, RouteKind::Honest)?;
    let u = trader(0xB2)?;
    let core = s.preimage.dlv_cores()[0].clone();
    let v = *core.vault_id();
    let state_key = derive::vault_state_key(&v);
    let state = match s.evidence.vault_leaves.get(&(v, state_key)) {
        Some(VaultLeafPre::State(st)) => st.clone(),
        _ => return Err("the swap's vault state".into()),
    };
    let none = BTreeMap::new();
    let parent = |accepted: &dsm::sofi::lineage::AcceptedVaultGenesis| genesis_tree(accepted).ok().map(|tree| LegParent::Genesis(Box::new(tree)));
    let fold_of = |p: &TraderPrecommitBody, f: &TraderFulfillmentBody, pe: &SettlementPreimage, ev: &Evidence| match leg_steps(p, f, pe, ev, &|_, _| parent(&s.accepted)) {
        Ok(_) => "Ok".to_string(),
        Err(e) => format!("{e:?}"),
    };
    let record_roots = |x: &[u8]| -> Result<Vec<D32>, String> {
        let x = SofiExercise::decode(x).map_err(why("the exercise"))?;
        Ok(x.records().iter().map(|rec| rec[82..114].try_into().expect("32")).collect())
    };
    // The vault's tree at a root that already holds the trader's relationship leaf at the core's base.
    let rel_key = derive::relationship_key(&G, &t.device, &v);
    let mut tree = EconomicSmt::new();
    tree.insert(state_key, derive::vault_state_leaf_value(&state).map_err(why("V_0"))?);
    let held_leaf = dsm::sofi::wire::VaultRelationshipLeaf { trader_genesis: G, trader_device_id: t.device, leaf: *core.relationship_base() };
    tree.insert(rel_key, derive::vault_relationship_leaf_value(&held_leaf));
    let present_root = tree.root();
    let present = DlvCore::new(v, present_root, G, t.device, *core.relationship_base(), {
        let mut es: Vec<CoreEntry> = core
            .entries()
            .iter()
            .map(|e| match e.clone() {
                CoreEntry::Mutation { key, pre, post, .. } => CoreEntry::Mutation { key, pre, post, path: tree.siblings(&key).to_vec() },
                CoreEntry::Relationship { genesis, device_id, vault_id, base, .. } => {
                    CoreEntry::Relationship { genesis, device_id, vault_id, base, path: tree.siblings(&rel_key).to_vec() }
                }
                other => other,
            })
            .collect();
        es.sort_by_key(|e| e.key());
        es
    })
    .map_err(why("V°"))?;

    let mut out = Vec::new();
    let mut names = Vec::new();
    let mut row = |name: &str, x: Vec<u8>, cores: usize, held: Vec<u8>, posts: Vec<D32>, fold: String, validate: String, want: &str| -> Result<(), String> {
        eprintln!("DF {name:16} fold={fold} validate={validate}");
        if !fold.contains(want) || !(validate.contains(want) || (want == "Ok" && validate == "Ok(())")) {
            return Err(format!("{name}: Core's verdicts {fold}, {validate}; the row names {want}"));
        }
        put(&mut out, &format!("{name}_exercise"), &x);
        put(&mut out, &format!("{name}_cores"), &(cores as u32).to_be_bytes());
        put(&mut out, &format!("{name}_held"), &held);
        for (i, p) in posts.iter().enumerate() {
            put(&mut out, &format!("{name}_post{i}"), p);
        }
        put(&mut out, &format!("{name}_fold"), fold.as_bytes());
        put(&mut out, &format!("{name}_validate"), validate.as_bytes());
        names.push(name.to_string());
        Ok(())
    };
    let validate = |p: &TraderPrecommitBody, pe: &SettlementPreimage, ev: &Evidence| format!("{:?}", dsm::sofi::validation::validate(p, pe, ev));

    // The honest swap and route, their exercises with Core's records.
    let x = s.exercise(s.records(&s.fulfillment)?)?.encode();
    let posts = record_roots(&x)?;
    row("d_swap", x, 1, vec![1], posts, fold_of(&s.precommit, &s.fulfillment, &s.preimage, &s.evidence), validate(&s.precommit, &s.preimage, &s.evidence), "Ok")?;
    let x = r.exercise()?.encode();
    let posts = record_roots(&x)?;
    let rv = |p: &TraderPrecommitBody, f: &TraderFulfillmentBody, pe: &SettlementPreimage, ev: &Evidence| match leg_steps(p, f, pe, ev, &|vault_id, _| {
        r.vaults.iter().find(|w| w.vault_id == *vault_id).and_then(|w| parent(&w.accepted))
    }) {
        Ok(_) => "Ok".to_string(),
        Err(e) => format!("{e:?}"),
    };
    row("d_route", x, 2, vec![1, 1], posts, rv(&r.precommit, &r.fulfillment, &r.preimage, &r.evidence), validate(&r.precommit, &r.preimage, &r.evidence), "Ok")?;

    // The swap's core changed.
    let changed: Vec<(&str, DlvCore, BTreeMap<D32, D32>, Option<D32>, &str)> = vec![
        (
            "d_not_fold",
            core_with(&core, None, &|es| es.into_iter().map(|e| if matches!(e, CoreEntry::Mutation { .. }) { path_changed(e) } else { e }).collect())?,
            none.clone(),
            None,
            "CoreDoesNotFold",
        ),
        (
            "d_not_fold_rel",
            core_with(&core, None, &|es| es.into_iter().map(|e| if matches!(e, CoreEntry::Relationship { .. }) { path_changed(e) } else { e }).collect())?,
            none.clone(),
            None,
            "CoreDoesNotFold",
        ),
        (
            "d_identity",
            core_with(&core, None, &|es| {
                es.into_iter()
                    .map(|e| match e {
                        CoreEntry::Relationship { genesis, vault_id, base, path, .. } => CoreEntry::Relationship { genesis, device_id: u.device, vault_id, base, path },
                        e => e,
                    })
                    .collect()
            })?,
            none.clone(),
            None,
            "RelationshipIdentityMismatch",
        ),
        (
            "d_base",
            core_with(&core, None, &|es| {
                es.into_iter()
                    .map(|e| match e {
                        CoreEntry::Relationship { genesis, device_id, vault_id, path, .. } => CoreEntry::Relationship { genesis, device_id, vault_id, base: [0x5B; 32], path },
                        e => e,
                    })
                    .collect()
            })?,
            none.clone(),
            None,
            "RelationshipBaseMismatch",
        ),
        ("d_unheld", core.clone(), none.clone(), Some(v), "Incomplete(VaultLeaf"),
        ("d_rel_present", present.clone(), BTreeMap::from([(v, present_root)]), None, "Ok"),
    ];
    for (name, c, parents, unheld, want) in changed {
        let (p, f, pe, ev, x) = with_cores(&t, &s.precommit, &s.preimage, &s.evidence, &s.closure, vec![c.clone()], &parents, unheld)?;
        let posts = if want == "Ok" {
            // Core's tree after the writes: each entry's post value at its key.
            let mut after = tree.clone();
            for e in c.entries() {
                match e {
                    CoreEntry::Mutation { key, post, .. } => {
                        after.insert(*key, *post);
                    }
                    CoreEntry::Relationship { base, .. } => {
                        let next = dsm::sofi::wire::VaultRelationshipLeaf { trader_genesis: G, trader_device_id: t.device, leaf: derive::relationship_leaf_next(base, p.external_commitment()) };
                        after.insert(rel_key, derive::vault_relationship_leaf_value(&next));
                    }
                    CoreEntry::Read { .. } => {}
                }
            }
            vec![after.root()]
        } else {
            vec![]
        };
        let held = vec![u8::from(unheld.is_none())];
        row(name, x, 1, held, posts, fold_of(&p, &f, &pe, &ev), validate(&p, &pe, &ev), want)?;
    }

    // The route's second core changed.
    let rc: Vec<DlvCore> = r.preimage.dlv_cores().to_vec();
    let second = core_with(&rc[1], None, &|es| es.into_iter().map(|e| if matches!(e, CoreEntry::Mutation { .. }) { path_changed(e) } else { e }).collect())?;
    let (p, f, pe, ev, x) = with_cores(&t, &r.precommit, &r.preimage, &r.evidence, &r.closure, vec![rc[0].clone(), second], &none, None)?;
    row("d_route_second", x, 2, vec![1, 1], vec![], rv(&p, &f, &pe, &ev), validate(&p, &pe, &ev), "CoreDoesNotFold")?;

    let mut all = Vec::new();
    put(&mut all, "rows", names.join(",").as_bytes());
    all.extend_from_slice(&out);
    kept_vector("sofi_dlv_fold.bin", &all)
}

// ── Trader balances (SoFi piece 7: `vectors/sofi_balance.bin`) ──

/// `body` with `closure` as its closure index.
fn with_closure(body: SettlementBody, closure: PreEClosureIndex) -> SettlementBody {
    match body {
        SettlementBody::Swap { token_in, amount_in, token_out, exact_out, hops, trader_core, dlv_cores, .. } => {
            SettlementBody::Swap { token_in, amount_in, token_out, exact_out, hops, trader_core, dlv_cores, closure }
        }
        SettlementBody::Close { vault_id, parent_root, setup_ref, owner_authority, reserve_a, reserve_b, trader_core, dlv_core, .. } => {
            SettlementBody::Close { vault_id, parent_root, setup_ref, owner_authority, reserve_a, reserve_b, trader_core, dlv_core, closure }
        }
        SettlementBody::Release { vault_id, parent_root, setup_ref, verdict_cell, outcome, amount, trader_core, dlv_core, .. } => {
            SettlementBody::Release { vault_id, parent_root, setup_ref, verdict_cell, outcome, amount, trader_core, dlv_core, closure }
        }
    }
}

/// The preimage of `body` (its closure the swap's without its pre-balance references, with `named`'s), T° the swap's
/// trader's at its position and pre-root with `entries`, the swap's DLV cores (a close's or a release's the first).
fn balance_preimage(s: &Swap, body: SettlementBody, entries: Vec<CoreEntry>, named: &[Vec<u8>]) -> Result<SettlementPreimage, String> {
    let mut refs: Vec<ValidationRef> = s
        .preimage
        .settlement()
        .closure()
        .refs()
        .iter()
        .filter(|r| !matches!(r, ValidationRef::ContentAddr { object_class, .. } if *object_class == class::SOFI_TRADER_PRE_BALANCE))
        .cloned()
        .collect();
    for b in named {
        refs.push(ValidationRef::ContentAddr {
            object_class: class::SOFI_TRADER_PRE_BALANCE,
            addr: derive::closure_content_address(class::SOFI_TRADER_PRE_BALANCE, b).ok_or("an address")?,
        });
    }
    refs.sort_by_key(ValidationRef::encode);
    let closure = PreEClosureIndex::new(refs).map_err(why("the closure"))?;
    let tc = s.preimage.trader_core();
    let mut entries = entries;
    entries.sort_by_key(|e| e.key());
    let core = TraderCore::new(*tc.genesis(), *tc.device_id(), tc.position(), *tc.pre_root(), entries).map_err(why("T°"))?;
    let cores: Vec<DlvCore> = match &body {
        SettlementBody::Swap { .. } => s.preimage.dlv_cores().to_vec(),
        _ => s.preimage.dlv_cores()[..1].to_vec(),
    };
    SettlementPreimage::new(with_closure(body, closure), core, cores).map_err(why("P(E)"))
}

/// A balance mutation entry of `t`'s for `token`: pre `pre` (absent at zero), post `post` (absent at zero).
fn balance_entry(t: &Trader, token: &D32, pre: u64, post: u64) -> Result<CoreEntry, String> {
    let v = |a: u64| if a == 0 { Ok(ABSENT_LEAF) } else { balance_value(*token, a) };
    Ok(CoreEntry::Mutation { key: balance_key(&G, &t.device, token), pre: v(pre)?, post: v(post)?, path: vec![[0; 32]; 256] })
}

/// SoFi piece 7: Core's `trader_balance_changes` (`trader_posts`: the movements, the pre-balances, then each T° entry's
/// movement, balance before, checked arithmetic and post value), on the swap, the two-leg route, a close of the swap's
/// market vault and a release of an escrow vault, rebuilt with Core's constructors.
///
/// The vector: `rows`; per row `{row}_preimage` (P(E)), `{row}_genesis`, `{row}_device` (P's trader), `{row}_pre{i}`
/// for each named pre-balance address the bytes the evidence holds, `{row}_market` (a close's market policy object),
/// `{row}_terms` and `{row}_outcome` (a release's escrow terms object and outcome), `{row}_exercise` (where the row
/// is an exercise Core made), `{row}_verdict` (Core's `trader_balance_changes`, Debug) and, when Ok, `{row}_changes`
/// (each change's token, before and after, 48 bytes).
///
/// Rows: `bl_swap`, `bl_route` (Ok, with their exercises); `bl_out_present` (the credited balance held before);
/// `bl_drain` (the debited balance spent to zero, its post absent); `bl_close`, `bl_close_present`, `bl_release` (Ok);
/// `bl_post` (a post value changed: LeafPostValueMismatch); `bl_checked` (the pre-balance below the debit) and
/// `bl_overflow` (the credit past u64): CheckedArithmetic; `bl_write_set` (an entry no movement keys:
/// WriteSetNotExact); `bl_missing` (the pre-balance not held: Incomplete) and `bl_other_trader` (another device's:
/// TraderPreBalanceNotThisTrader), which are piece 3's and piece 4's.
#[test]
fn sofi_balances_with_cores_verdicts() -> Result<(), String> {
    let t = trader(0xA1)?;
    let s = swap(&t, &t, 1_000, Extra::None)?;
    let r = route(&t, 1_000, RouteKind::Honest)?;
    let u = trader(0xB2)?;
    let SettlementBody::Swap { token_in, amount_in, token_out, exact_out, .. } = s.preimage.settlement().clone() else {
        return Err("a swap".into());
    };
    let named0 = dsm::sofi::validation::named_pre_balances(&s.preimage);
    let honest = s.evidence.objects.get(&named0[0]).ok_or("the honest pre-balance")?.clone();
    let held = TraderPreBalance::decode(&honest).map_err(why("the pre-balance"))?.amount();
    let rel: Vec<CoreEntry> = s.preimage.trader_core().entries().iter().filter(|e| matches!(e, CoreEntry::Relationship { .. })).cloned().collect();
    let pb = |tok: D32, g: D32, d: D32, a: u64| TraderPreBalance::new(g, d, tok, a).map_err(why("a pre-balance")).map(|b| b.encode());
    let addr = |b: &[u8]| derive::closure_content_address(class::SOFI_TRADER_PRE_BALANCE, b).expect("an address");
    let swap_body = s.preimage.settlement().clone();
    let entries = |pre_in: u64, post_in: u64, pre_out: u64, post_out: u64| -> Result<Vec<CoreEntry>, String> {
        let mut es = rel.clone();
        es.push(balance_entry(&t, &token_in, pre_in, post_in)?);
        es.push(balance_entry(&t, &token_out, pre_out, post_out)?);
        Ok(es)
    };

    struct Case {
        name: &'static str,
        pe: SettlementPreimage,
        ev: Evidence,
        exercise: Option<Vec<u8>>,
        market: Option<Vec<u8>>,
        terms: Option<(Vec<u8>, Vec<u8>)>,
        want: &'static str,
    }
    let mut cases: Vec<Case> = Vec::new();
    let ev_with = |objects: &[Vec<u8>]| {
        let mut ev = s.evidence.clone();
        for a in &named0 {
            ev.objects.remove(a);
        }
        for b in objects {
            ev.objects.insert(addr(b), b.clone());
        }
        ev
    };

    // The honest swap and route, with Core's exercises.
    cases.push(Case { name: "bl_swap", pe: s.preimage.clone(), ev: s.evidence.clone(), exercise: Some(s.exercise(s.records(&s.fulfillment)?)?.encode()), market: None, terms: None, want: "Ok" });
    cases.push(Case { name: "bl_route", pe: r.preimage.clone(), ev: r.evidence.clone(), exercise: Some(r.exercise()?.encode()), market: None, terms: None, want: "Ok" });
    // The credited balance held before; the debited balance spent to zero.
    let out_obj = pb(token_out, G, t.device, 500)?;
    let pe = balance_preimage(&s, swap_body.clone(), entries(held, held - amount_in, 500, 500 + exact_out)?, &[honest.clone(), out_obj.clone()])?;
    cases.push(Case { name: "bl_out_present", pe, ev: ev_with(&[honest.clone(), out_obj.clone()]), exercise: None, market: None, terms: None, want: "Ok" });
    let drain = pb(token_in, G, t.device, amount_in)?;
    let pe = balance_preimage(&s, swap_body.clone(), entries(amount_in, 0, 0, exact_out)?, &[drain.clone()])?;
    cases.push(Case { name: "bl_drain", pe, ev: ev_with(&[drain.clone()]), exercise: None, market: None, terms: None, want: "Ok" });
    // A post value changed; the pre-balance below the debit; the credit past u64; an entry no movement keys.
    let pe = balance_preimage(&s, swap_body.clone(), entries(held, held - amount_in + 1, 0, exact_out)?, &[honest.clone()])?;
    cases.push(Case { name: "bl_post", pe, ev: ev_with(&[honest.clone()]), exercise: None, market: None, terms: None, want: "Err(Invalid(LeafPostValueMismatch" });
    let low = pb(token_in, G, t.device, amount_in - 1)?;
    let pe = balance_preimage(&s, swap_body.clone(), entries(amount_in - 1, 1, 0, exact_out)?, &[low.clone()])?;
    cases.push(Case { name: "bl_checked", pe, ev: ev_with(&[low.clone()]), exercise: None, market: None, terms: None, want: "Err(Invalid(CheckedArithmetic" });
    let top = pb(token_out, G, t.device, u64::MAX)?;
    let pe = balance_preimage(&s, swap_body.clone(), entries(held, held - amount_in, u64::MAX, 1)?, &[honest.clone(), top.clone()])?;
    cases.push(Case { name: "bl_overflow", pe, ev: ev_with(&[honest.clone(), top.clone()]), exercise: None, market: None, terms: None, want: "Err(Invalid(CheckedArithmetic" });
    let mut es = entries(held, held - amount_in, 0, exact_out)?;
    es.push(balance_entry(&t, &[0x77; 32], 0, 5)?);
    let pe = balance_preimage(&s, swap_body.clone(), es, &[honest.clone()])?;
    cases.push(Case { name: "bl_write_set", pe, ev: ev_with(&[honest.clone()]), exercise: None, market: None, terms: None, want: "Err(Invalid(WriteSetNotExact" });
    // Piece 3's and piece 4's: the pre-balance not held; another device's.
    let pe = balance_preimage(&s, swap_body.clone(), entries(held, held - amount_in, 0, exact_out)?, &[honest.clone()])?;
    cases.push(Case { name: "bl_missing", pe, ev: ev_with(&[]), exercise: None, market: None, terms: None, want: "Err(Incomplete(TraderPreBalance" });
    let other = pb(token_in, G, u.device, held)?;
    let pe = balance_preimage(&s, swap_body.clone(), entries(held, held - amount_in, 0, exact_out)?, &[other.clone()])?;
    cases.push(Case { name: "bl_other_trader", pe, ev: ev_with(&[other.clone()]), exercise: None, market: None, terms: None, want: "Err(Invalid(TraderPreBalanceNotThisTrader" });

    // A close of the swap's market vault: both reserves credited to the owner.
    let leg = s.precommit.legs()[0].clone();
    let close = |closure: PreEClosureIndex| SettlementBody::Close {
        vault_id: leg.vault_id,
        parent_root: leg.parent_root,
        setup_ref: leg.setup_ref,
        owner_authority: dsm::sofi::wire::OwnerAuthority::Origin,
        reserve_a: RESERVE_A,
        reserve_b: RESERVE_B,
        trader_core: [0; 32],
        dlv_core: [0; 32],
        closure,
    };
    let probe = balance_preimage(&s, close(s.preimage.settlement().closure().clone()), rel.clone(), &[])?;
    let moves = dsm::sofi::validation::trader_movements(&probe, &s.evidence).map_err(|e| format!("the close's movements: {e:?}"))?;
    let (ta, tb) = (moves[0].0, moves[1].0);
    let mut es = rel.clone();
    es.push(balance_entry(&t, &ta, 0, RESERVE_A)?);
    es.push(balance_entry(&t, &tb, 0, RESERVE_B)?);
    let pe = balance_preimage(&s, close(s.preimage.settlement().closure().clone()), es, &[])?;
    cases.push(Case { name: "bl_close", pe, ev: ev_with(&[]), exercise: None, market: Some(s.market_policy.clone()), terms: None, want: "Ok" });
    let a_obj = pb(ta, G, t.device, 77)?;
    let mut es = rel.clone();
    es.push(balance_entry(&t, &ta, 77, 77 + RESERVE_A)?);
    es.push(balance_entry(&t, &tb, 0, RESERVE_B)?);
    let pe = balance_preimage(&s, close(s.preimage.settlement().closure().clone()), es, &[a_obj.clone()])?;
    cases.push(Case { name: "bl_close_present", pe, ev: ev_with(&[a_obj.clone()]), exercise: None, market: Some(s.market_policy.clone()), terms: None, want: "Ok" });

    // A release of an escrow vault (the swap's vault's state with its three slots the terms' address).
    let signer = dsm::sofi::wire::EscrowSigner::new(SIG_ALG, &[0x42; 64]).map_err(why("a signer"))?;
    let outcome = dsm::sofi::wire::EscrowOutcome::new(b"yes", vec![signer]).map_err(why("an outcome"))?;
    let terms = dsm::sofi::wire::EscrowTerms::new(ta, [0x59; 32], vec![dsm::sofi::wire::EscrowBranch::new(outcome, G, t.device)]).map_err(why("terms"))?;
    let tbytes = terms.encode();
    let taddr = dsm::sofi::escrow::terms_address_of(&tbytes);
    let mut ev = ev_with(&[]);
    let state_key = derive::vault_state_key(&leg.vault_id);
    let Some(VaultLeafPre::State(st)) = ev.vault_leaves.get(&(leg.vault_id, state_key)).cloned() else {
        return Err("the swap's vault state".into());
    };
    ev.vault_leaves.insert((leg.vault_id, state_key), VaultLeafPre::State(VaultStateLeaf { market_policy: taddr, fee_policy: taddr, release_policy: taddr, ..st }));
    ev.objects.insert(taddr, tbytes.clone());
    let release = SettlementBody::Release {
        vault_id: leg.vault_id,
        parent_root: leg.parent_root,
        setup_ref: leg.setup_ref,
        verdict_cell: [0x5A; 32],
        outcome: b"yes".to_vec(),
        amount: 4_000,
        trader_core: [0; 32],
        dlv_core: [0; 32],
        closure: s.preimage.settlement().closure().clone(),
    };
    let mut es = rel.clone();
    es.push(balance_entry(&t, &ta, 0, 4_000)?);
    let pe = balance_preimage(&s, release, es, &[])?;
    cases.push(Case { name: "bl_release", pe, ev, exercise: None, market: None, terms: Some((tbytes.clone(), b"yes".to_vec())), want: "Ok" });

    let mut out = Vec::new();
    let mut names = Vec::new();
    for c in cases {
        let verdict = dsm::sofi::validation::trader_balance_changes(&s.precommit, &c.pe, &c.ev);
        let shown = format!("{verdict:?}");
        eprintln!("BL {:16} {}", c.name, shown.chars().take(160).collect::<String>());
        if !shown.starts_with(c.want) {
            return Err(format!("{}: Core's verdict {shown}, the row names {}", c.name, c.want));
        }
        let name = c.name;
        put(&mut out, &format!("{name}_preimage"), &c.pe.encode().map_err(why("P(E)"))?);
        put(&mut out, &format!("{name}_genesis"), s.precommit.genesis());
        put(&mut out, &format!("{name}_device"), s.precommit.device_id());
        for (i, a) in dsm::sofi::validation::named_pre_balances(&c.pe).iter().enumerate() {
            if let Some(b) = c.ev.objects.get(a) {
                put(&mut out, &format!("{name}_pre{i}"), b);
            }
        }
        if let Some(m) = &c.market {
            put(&mut out, &format!("{name}_market"), m);
        }
        if let Some((tb, o)) = &c.terms {
            put(&mut out, &format!("{name}_terms"), tb);
            put(&mut out, &format!("{name}_outcome"), o);
        }
        if let Some(x) = &c.exercise {
            put(&mut out, &format!("{name}_exercise"), x);
        }
        put(&mut out, &format!("{name}_verdict"), shown.as_bytes());
        if let Ok(changes) = verdict {
            let mut cb = Vec::new();
            for ch in changes {
                cb.extend_from_slice(&ch.policy_commit);
                cb.extend_from_slice(&ch.before.to_be_bytes());
                cb.extend_from_slice(&ch.after.to_be_bytes());
            }
            put(&mut out, &format!("{name}_changes"), &cb);
        }
        names.push(name);
    }
    let mut all = Vec::new();
    put(&mut all, "rows", names.join(",").as_bytes());
    all.extend_from_slice(&out);
    kept_vector("sofi_balance.bin", &all)
}

// ── P's parent reference not in the closure (`vectors/sofi_parent_ref.bin`) ──

/// The swap with its closure carrying no parent claim: Core recognizes the exercise and its verdict is Invalid
/// (`ParentReferenceNotInClosure`). Fields as the resolution vector's position rows.
#[test]
fn sofi_parent_reference_with_cores_verdicts() -> Result<(), String> {
    let t = trader(0xA1)?;
    let s = swap(&t, &t, 1_000, Extra::NoParent)?;
    let bytes = s.exercise(s.records(&s.fulfillment)?)?.encode();
    let mut b = Book { out: Vec::new(), names: Vec::new(), summary: Vec::new() };
    b.position_row("s_no_parent", &s, &bytes, &bytes, &s.claim()?, Variant::Honest, "invalid")?;
    // The Invalid Core's validation names (the advance reports only that the lineage is terminal).
    let why_invalid = format!("{:?}", dsm::sofi::validation::validate(&s.precommit, &s.preimage, &s.evidence));
    if why_invalid != "Err(Invalid(ParentReferenceNotInClosure))" {
        return Err(format!("s_no_parent: Core's validation gives {why_invalid}"));
    }
    put(&mut b.out, "s_no_parent_invalid", why_invalid.as_bytes());
    let mut out = Vec::new();
    put(&mut out, "rows", b.names.join(",").as_bytes());
    out.extend_from_slice(&b.out);
    for line in &b.summary {
        eprintln!("SR {line}");
    }
    kept_vector("sofi_parent_ref.bin", &out)
}

// ── The exercise's operation as Core reads it (`vectors/sofi_exercise_op.bin`) ──

/// The vectors whose rows carry exercises.
const EXERCISE_VECTORS: [&str; 7] = [
    "sofi_resolution.bin",
    "sofi_parent_ref.bin",
    "sofi_setups.bin",
    "sofi_route.bin",
    "sofi_pre_balance.bin",
    "sofi_dlv_fold.bin",
    "sofi_balance.bin",
];

fn op_d(out: &mut Vec<u8>, d: &D32) {
    out.extend_from_slice(d);
}

fn op_entries(out: &mut Vec<u8>, entries: &[CoreEntry]) {
    out.extend_from_slice(&(entries.len() as u32).to_be_bytes());
    for e in entries {
        match e {
            CoreEntry::Mutation { key, pre, post, .. } => {
                out.push(0);
                for d in [key, pre, post] {
                    op_d(out, d);
                }
            }
            CoreEntry::Read { key, value, .. } => {
                out.push(1);
                op_d(out, key);
                op_d(out, value);
            }
            CoreEntry::Relationship { genesis, device_id, vault_id, base, .. } => {
                out.push(2);
                for d in [genesis, device_id, vault_id, base] {
                    op_d(out, d);
                }
            }
        }
    }
}

/// P(E)'s part of piece 4's `{row}_in` (`sofi_val_enc::input` from B's branch byte on): B, T°'s fields and entries,
/// `trader_core_digest(T°)`, the fold `realize_root(T°, E)` (a byte 1 and it, or 0), the cores (vault, pre-root, G,
/// DevID, base, `dlv_core_digest`) each with its entries (piece 5's), and `named_pre_balances(P(E))`.
fn op_of_preimage(pe: &SettlementPreimage, e: &D32) -> Result<Vec<u8>, String> {
    let mut w = Vec::new();
    let u64b = |w: &mut Vec<u8>, v: u64| w.extend_from_slice(&v.to_be_bytes());
    let u32b = |w: &mut Vec<u8>, v: usize| w.extend_from_slice(&(v as u32).to_be_bytes());
    match pe.settlement() {
        SettlementBody::Swap { token_in, amount_in, token_out, exact_out, hops, trader_core, dlv_cores, .. } => {
            w.push(0);
            op_d(&mut w, token_in);
            u64b(&mut w, *amount_in);
            op_d(&mut w, token_out);
            u64b(&mut w, *exact_out);
            u32b(&mut w, hops.len());
            for h in hops {
                for x in [&h.vault_id, &h.parent_root, &h.setup_ref, &h.token_in] {
                    op_d(&mut w, x);
                }
                u64b(&mut w, h.amount_in);
                op_d(&mut w, &h.token_out);
                u64b(&mut w, h.amount_out);
            }
            op_d(&mut w, trader_core);
            u32b(&mut w, dlv_cores.len());
            for c in dlv_cores {
                op_d(&mut w, c);
            }
        }
        SettlementBody::Close { vault_id, parent_root, setup_ref, owner_authority, reserve_a, reserve_b, trader_core, dlv_core, .. } => {
            w.push(1);
            for x in [vault_id, parent_root, setup_ref] {
                op_d(&mut w, x);
            }
            w.push(u8::from(owner_authority.is_activated()));
            u64b(&mut w, *reserve_a);
            u64b(&mut w, *reserve_b);
            op_d(&mut w, trader_core);
            op_d(&mut w, dlv_core);
        }
        SettlementBody::Release { vault_id, parent_root, setup_ref, verdict_cell, outcome, amount, trader_core, dlv_core, .. } => {
            w.push(2);
            for x in [vault_id, parent_root, setup_ref, verdict_cell] {
                op_d(&mut w, x);
            }
            u32b(&mut w, outcome.len());
            w.extend_from_slice(outcome);
            u64b(&mut w, *amount);
            op_d(&mut w, trader_core);
            op_d(&mut w, dlv_core);
        }
    }
    let tc = pe.trader_core();
    op_d(&mut w, tc.genesis());
    op_d(&mut w, tc.device_id());
    u64b(&mut w, tc.position());
    op_d(&mut w, tc.pre_root());
    op_entries(&mut w, tc.entries());
    op_d(&mut w, &derive::trader_core_digest(&tc.encode().map_err(why("T°"))?));
    match realize_root(tc, e) {
        Ok(r) => {
            w.push(1);
            op_d(&mut w, &r);
        }
        Err(_) => w.push(0),
    }
    u32b(&mut w, pe.dlv_cores().len());
    for c in pe.dlv_cores() {
        for x in [c.vault_id(), c.pre_root(), c.trader_genesis(), c.trader_device_id(), c.relationship_base()] {
            op_d(&mut w, x);
        }
        op_d(&mut w, &derive::dlv_core_digest(&c.encode().map_err(why("V°"))?));
        op_entries(&mut w, c.entries());
    }
    let named = dsm::sofi::validation::named_pre_balances(pe);
    u32b(&mut w, named.len());
    for a in &named {
        op_d(&mut w, a);
    }
    Ok(w)
}

/// For every exercise in the vectors that carry exercises (each `{row}_exercise` and `{row}_held_exercise`) whose
/// P(E) Core's codec decodes, recognized or not: `{vector}:{row}_op`, P(E)'s operation as Core reads it
/// ([`op_of_preimage`], E `recompute_e(P(E))`), and, when P decodes too, `{vector}:{row}_pin`, a byte 1 when P's parent
/// reference is in the closure (validation's `ParentReferenceNotInClosure` check), 0 when not. Read from the kept
/// vectors, never written to them.
#[test]
fn sofi_exercise_operations_as_core_reads_them() -> Result<(), String> {
    let mut out = Vec::new();
    let mut names = Vec::new();
    for file in EXERCISE_VECTORS {
        let path = format!("{}/vectors/{file}", env!("CARGO_MANIFEST_DIR"));
        let fields = fields_of(&std::fs::read(&path).map_err(|e| format!("{path}: {e}"))?)?;
        for (name, bytes) in &fields {
            let Some(row) = name.strip_suffix("_exercise") else { continue };
            let Ok(x) = SofiExercise::decode(bytes) else { continue };
            let Ok(pe) = SettlementPreimage::decode(x.preimage()) else { continue };
            let Ok(e) = derive::recompute_e(&pe) else { continue };
            let key = format!("{}:{row}", file.trim_end_matches(".bin"));
            put(&mut out, &format!("{key}_op"), &op_of_preimage(&pe, &e)?);
            if let Ok(p) = TraderPrecommitBody::decode(x.precommit()) {
                let pin = pe.settlement().closure().refs().contains(&p.parent_reference());
                put(&mut out, &format!("{key}_pin"), &[u8::from(pin)]);
            }
            names.push(key);
        }
    }
    let mut all = Vec::new();
    put(&mut all, "rows", names.join(",").as_bytes());
    all.extend_from_slice(&out);
    eprintln!("SO {} exercises whose P(E) Core decodes", names.len());
    kept_vector("sofi_exercise_op.bin", &all)
}

// ── The exercise's arms Core's other exercises leave out (`vectors/sofi_exercise_arms.bin`) ──

/// `s` again for the settlement `body` (its T° and V° references set here), T° `s`'s trader's at its position and
/// pre-root with `entries`, the DLV core `core` (the leg's parent root its pre-root), the evidence `ev`: P(E), E, P
/// (its realize root `realize_root(T°, E)`, or `s`'s when T° does not fold), F and its signature, Core's way.
fn terminal(s: &Swap, t: &Trader, body: SettlementBody, entries: Vec<CoreEntry>, core: DlvCore, ev: Evidence) -> Result<Swap, String> {
    let tc = s.preimage.trader_core();
    let mut entries = entries;
    entries.sort_by_key(|e| e.key());
    let trader_core = TraderCore::new(*tc.genesis(), *tc.device_id(), tc.position(), *tc.pre_root(), entries).map_err(why("T°"))?;
    let t_ref = derive::trader_core_digest(&trader_core.encode().map_err(why("T°"))?);
    let v_ref = derive::dlv_core_digest(&core.encode().map_err(why("V°"))?);
    let parent_root = *core.pre_root();
    let body = match body {
        SettlementBody::Swap { token_in, amount_in, token_out, exact_out, hops, closure, .. } => {
            let hops = hops.into_iter().map(|h| SwapHop { parent_root, ..h }).collect();
            SettlementBody::Swap { token_in, amount_in, token_out, exact_out, hops, trader_core: t_ref, dlv_cores: vec![v_ref], closure }
        }
        SettlementBody::Close { vault_id, setup_ref, owner_authority, reserve_a, reserve_b, closure, .. } => {
            SettlementBody::Close { vault_id, parent_root, setup_ref, owner_authority, reserve_a, reserve_b, trader_core: t_ref, dlv_core: v_ref, closure }
        }
        SettlementBody::Release { vault_id, setup_ref, verdict_cell, outcome, amount, closure, .. } => {
            SettlementBody::Release { vault_id, parent_root, setup_ref, verdict_cell, outcome, amount, trader_core: t_ref, dlv_core: v_ref, closure }
        }
    };
    let pe = SettlementPreimage::new(body, trader_core.clone(), vec![core]).map_err(why("P(E)"))?;
    let e = derive::recompute_e(&pe).map_err(why("E"))?;
    let realize = realize_root(&trader_core, &e).unwrap_or(*s.precommit.realize_root());
    let p = s.precommit.clone();
    let legs: Vec<PrecommitLeg> = p.legs().iter().map(|l| PrecommitLeg { parent_root, ..l.clone() }).collect();
    let p = TraderPrecommitBody::new(
        *p.genesis(),
        *p.device_id(),
        p.position(),
        p.parent_claim_ref().clone(),
        e,
        legs,
        realize,
        *p.void_root(),
        *p.storage_set_id(),
        p.signature_alg(),
        p.claimant_public_key(),
    )
    .map_err(why("P"))?;
    let f = fulfillment_of(t, &p, &pe, 0)?;
    let signature = sphincs_sign(&t.sk, &derive::fulfillment_signing_digest(&f)).map_err(why("m_F"))?;
    let mut out = s.clone();
    out.precommit = p;
    out.fulfillment = f;
    out.signature = signature;
    out.preimage = pe;
    out.trader_core = trader_core;
    out.e = e;
    out.evidence = ev;
    out.genesis_root = parent_root;
    Ok(out)
}

/// Each leg's record and the one proof of them, for `sw`'s F, from the vault's tree holding the state the evidence
/// holds at the leg's parent root (its genesis tree: a vault whose genesis `sw` did not make through Core's creation,
/// such as the escrow vault a release retires, has the tree all the same).
fn records_at(sw: &Swap) -> Result<LegRecords, String> {
    let parent = |v: &D32, root: &D32| -> Option<LegParent> {
        let key = derive::vault_state_key(v);
        let Some(VaultLeafPre::State(state)) = sw.evidence.vault_leaves.get(&(*v, key)) else { return None };
        let rows = [(key, derive::vault_state_leaf_value(state).ok()?, state.encode().ok()?)];
        dsm::sofi::frontier::vault_tree_at(v, root, &rows).ok().map(|t| LegParent::Genesis(Box::new(t)))
    };
    leg_steps(&sw.precommit, &sw.fulfillment, &sw.preimage, &sw.evidence, &parent)
        .map_err(why("the legs' steps"))?
        .prove()
        .map_err(why("the legs' proof"))
}

/// The exercise's arms no other vector's exercise reaches, each an exercise Core makes (`exercise_from_objects`) with
/// Core's verdict (`validate`), and P(E)'s operation as Core reads it with Core's parent membership (as
/// `sofi_exercise_operations_as_core_reads_them` states them):
///
/// - `a_not_fold`: the swap with one sibling of T°'s first entry's path changed (T° does not fold: Core's
///   `realize_root` refuses, `CoreDoesNotFold`);
/// - `a_close`: the trader's own vault closed (Valid); `a_close_not_owner`: the swap's vault, another owner's, closed
///   (`NotTheVaultOwner`); `a_close_reserves`: a close stating reserve a less one (`CloseDoesNotRetireExactly`);
/// - `a_release`: the swap's vault with its three slots an escrow's terms released to the trader (Valid);
///   `a_release_amount`: the whole amount less one (`ReleaseIsNotTheWholeAmount`); `a_release_long`: an outcome
///   longer than 32 bytes (the outcome's second masked cell), Valid; `a_release_void`: the label `void` (4 bytes, the
///   shape of a computed escrow's void result), Valid.
///
/// The vector: `rows`; per row `{row}_exercise`, `{row}_claim` (the claim at `K_root(q)`, `AuthorizedSofiResolutionClaim`),
/// `{row}_recognized` (`recognize_exercise`: `yes` with its records, `no` for an exercise without them: Core's
/// `leg_steps` refuses to prove a step its validation refuses), `{row}_records`
/// (u32), `{row}_verdict` (`validate`, Debug), `{row}_op` and `{row}_pin` (`op_of_preimage`, the parent's membership).
#[test]
fn sofi_exercise_arms_with_cores_verdicts() -> Result<(), String> {
    let t = trader(0xA1)?;
    let s = swap(&t, &t, 1_000, Extra::None)?;
    let own = swap(&t, &t, 1_000, Extra::OwnVault)?;
    let named = dsm::sofi::validation::named_pre_balances(&s.preimage);
    let honest = s.evidence.objects.get(&named[0]).ok_or("the honest pre-balance")?.clone();
    let held = TraderPreBalance::decode(&honest).map_err(why("the pre-balance"))?.amount();
    let SettlementBody::Swap { token_in, token_out, .. } = s.preimage.settlement().clone() else {
        return Err("a swap".into());
    };
    // T°'s entries with their paths at the pre-root, by key: the balance of the token spent, of the token bought, the
    // relationship (the same keys a close or a release of the vault moves).
    let entry = |sw: &Swap, key: &D32| sw.preimage.trader_core().entries().iter().find(|e| e.key() == *key).cloned().ok_or("an entry");
    let with_post = |e: CoreEntry, post: D32| match e {
        CoreEntry::Mutation { key, pre, path, .. } => CoreEntry::Mutation { key, pre, post, path },
        other => other,
    };
    let rows_of = |sw: &Swap| -> Result<(CoreEntry, CoreEntry, CoreEntry), String> {
        let (ik, ok_) = (balance_key(&G, &t.device, &token_in), balance_key(&G, &t.device, &token_out));
        let rel = sw.preimage.trader_core().entries().iter().find(|e| matches!(e, CoreEntry::Relationship { .. })).cloned().ok_or("the relationship")?;
        Ok((entry(sw, &ik)?, entry(sw, &ok_)?, rel))
    };
    // A close of `sw`'s vault: both reserves credited, the vault retired (its core's state post the retired state).
    let close = |sw: &Swap, less: u64| -> Result<Swap, String> {
        let leg = sw.precommit.legs()[0].clone();
        let core = sw.preimage.dlv_cores()[0].clone();
        let state_key = derive::vault_state_key(&leg.vault_id);
        let Some(VaultLeafPre::State(state)) = sw.evidence.vault_leaves.get(&(leg.vault_id, state_key)).cloned() else {
            return Err("the vault's state".into());
        };
        let retired = dsm::sofi::validation::retire_vault_post(&state).map_err(|e| format!("{e:?}"))?;
        let retired_value = derive::vault_state_leaf_value(&retired).map_err(why("V'"))?;
        let ventries: Vec<CoreEntry> = core.entries().iter().cloned().map(|e| if e.key() == state_key { with_post(e, retired_value) } else { e }).collect();
        let core = core_with(&core, None, &|_| ventries.clone())?;
        let (a, b, rel) = rows_of(sw)?;
        let entries = vec![with_post(a, balance_value(token_in, held + RESERVE_A)?), with_post(b, balance_value(token_out, RESERVE_B)?), rel];
        let body = SettlementBody::Close {
            vault_id: leg.vault_id,
            parent_root: leg.parent_root,
            setup_ref: leg.setup_ref,
            owner_authority: dsm::sofi::wire::OwnerAuthority::Origin,
            reserve_a: RESERVE_A - less,
            reserve_b: RESERVE_B,
            trader_core: [0; 32],
            dlv_core: [0; 32],
            closure: sw.preimage.settlement().closure().clone(),
        };
        terminal(sw, &t, body, entries, core, sw.evidence.clone())
    };
    // A release of the swap's vault with its three slots an escrow's terms (token a escrowed, its one branch the
    // trader's) and its reserves (escrowed, 0): the escrowed amount credited, the vault retired.
    let release = |outcome: &[u8], less: u64| -> Result<Swap, String> {
        const ESCROWED: u64 = 4_000;
        let leg = s.precommit.legs()[0].clone();
        let signer = dsm::sofi::wire::EscrowSigner::new(SIG_ALG, &[0x42; 64]).map_err(why("a signer"))?;
        let eo = dsm::sofi::wire::EscrowOutcome::new(outcome, vec![signer]).map_err(why("an outcome"))?;
        let terms = dsm::sofi::wire::EscrowTerms::new(token_in, [0x59; 32], vec![dsm::sofi::wire::EscrowBranch::new(eo, G, t.device)]).map_err(why("terms"))?;
        let tbytes = terms.encode();
        let taddr = dsm::sofi::escrow::terms_address_of(&tbytes);
        let state_key = derive::vault_state_key(&leg.vault_id);
        let rel_key = derive::relationship_key(&G, &t.device, &leg.vault_id);
        let Some(VaultLeafPre::State(st)) = s.evidence.vault_leaves.get(&(leg.vault_id, state_key)).cloned() else {
            return Err("the swap's vault state".into());
        };
        let state = VaultStateLeaf { market_policy: taddr, fee_policy: taddr, release_policy: taddr, reserve_a: ESCROWED, reserve_b: 0, ..st };
        let retired = dsm::sofi::validation::retire_vault_post(&state).map_err(|e| format!("{e:?}"))?;
        let mut tree = EconomicSmt::new();
        tree.insert(state_key, derive::vault_state_leaf_value(&state).map_err(why("V"))?);
        let base = *s.preimage.dlv_cores()[0].relationship_base();
        let mut ventries = vec![
            CoreEntry::Mutation {
                key: state_key,
                pre: derive::vault_state_leaf_value(&state).map_err(why("V"))?,
                post: derive::vault_state_leaf_value(&retired).map_err(why("V'"))?,
                path: tree.siblings(&state_key).to_vec(),
            },
            CoreEntry::Relationship { genesis: G, device_id: t.device, vault_id: leg.vault_id, base, path: tree.siblings(&rel_key).to_vec() },
        ];
        ventries.sort_by_key(|e| e.key());
        let core = DlvCore::new(leg.vault_id, tree.root(), G, t.device, base, ventries).map_err(why("V°"))?;
        let mut ev = s.evidence.clone();
        ev.vault_leaves.insert((leg.vault_id, state_key), VaultLeafPre::State(state));
        ev.objects.insert(taddr, tbytes);
        let (a, _, rel) = rows_of(&s)?;
        let entries = vec![with_post(a, balance_value(token_in, held + ESCROWED)?), rel];
        let body = SettlementBody::Release {
            vault_id: leg.vault_id,
            parent_root: leg.parent_root,
            setup_ref: leg.setup_ref,
            verdict_cell: dsm::sofi::escrow::verdict_cell_of(&terms),
            outcome: outcome.to_vec(),
            amount: ESCROWED - less,
            trader_core: [0; 32],
            dlv_core: [0; 32],
            closure: s.preimage.settlement().closure().clone(),
        };
        terminal(&s, &t, body, entries, core, ev)
    };
    // The swap with T°'s first entry's path changed.
    let not_fold = {
        let mut entries = s.preimage.trader_core().entries().to_vec();
        entries[0] = path_changed(entries[0].clone());
        terminal(&s, &t, s.preimage.settlement().clone(), entries, s.preimage.dlv_cores()[0].clone(), s.evidence.clone())?
    };
    let long: Vec<u8> = (0..40u8).map(|i| b'a' + i % 26).collect();
    let cases: Vec<(&str, Swap, &str)> = vec![
        ("a_not_fold", not_fold, "Err(Invalid(CoreDoesNotFold"),
        ("a_close", close(&own, 0)?, "Ok(())"),
        ("a_close_not_owner", close(&s, 0)?, "Err(Invalid(NotTheVaultOwner"),
        ("a_close_reserves", close(&own, 1)?, "Err(Invalid(CloseDoesNotRetireExactly"),
        ("a_release", release(b"yes", 0)?, "Ok(())"),
        ("a_release_amount", release(b"yes", 1)?, "Err(Invalid(ReleaseIsNotTheWholeAmount"),
        ("a_release_long", release(&long, 0)?, "Ok(())"),
        ("a_release_void", release(b"void", 0)?, "Ok(())"),
    ];
    let mut out = Vec::new();
    let mut names = Vec::new();
    for (name, sw, want) in cases {
        let verdict = format!("{:?}", dsm::sofi::validation::validate(&sw.precommit, &sw.preimage, &sw.evidence));
        let records = records_at(&sw).unwrap_or(LegRecords { records: vec![], proof: vec![] });
        let n = records.records.len();
        let bytes = sw.exercise(records)?.encode();
        let recognized = recognize_exercise(&bytes).is_some();
        eprintln!("AR {name:18} verdict={verdict} records={n} recognized={recognized} bytes={}", bytes.len());
        if !verdict.starts_with(want) {
            return Err(format!("{name}: Core's verdict {verdict}, the row names {want}"));
        }
        if recognized != (n > 0) {
            return Err(format!("{name}: recognized {recognized} with {n} records"));
        }
        let x = SofiExercise::decode(&bytes).map_err(why("the exercise"))?;
        let pe = SettlementPreimage::decode(x.preimage()).map_err(why("P(E)"))?;
        let e = derive::recompute_e(&pe).map_err(why("E"))?;
        put(&mut out, &format!("{name}_exercise"), &bytes);
        put(&mut out, &format!("{name}_claim"), &sw.claim()?);
        put(&mut out, &format!("{name}_recognized"), if recognized { b"yes" } else { b"no" });
        put(&mut out, &format!("{name}_records"), &(n as u32).to_be_bytes());
        put(&mut out, &format!("{name}_verdict"), verdict.as_bytes());
        put(&mut out, &format!("{name}_op"), &op_of_preimage(&pe, &e)?);
        let pin = pe.settlement().closure().refs().contains(&sw.precommit.parent_reference());
        put(&mut out, &format!("{name}_pin"), &[u8::from(pin)]);
        names.push(name);
    }
    let mut all = Vec::new();
    put(&mut all, "rows", names.join(",").as_bytes());
    all.extend_from_slice(&out);
    kept_vector("sofi_exercise_arms.bin", &all)
}

// ── Route validation (`vectors/sofi_rv.bin`) ──

#[path = "common/sofi_val_enc.rs"]
mod enc;

/// What a route-validation row changes in what the verifier holds, beside the operation's own bytes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum RvEdit {
    /// The trader's lineage accepted another claim at the setup's position than the setup names.
    OtherSetupClaim,
    /// The verifier holds no accepted claim at the setup's position.
    NoSetupLineage,
    /// The setup fetched has its signature's last byte changed.
    BadSetupSignature,
    /// No setup was fetched under the leg's setup reference.
    NoSetup,
    /// The pre-balance the closure names was not fetched.
    NoPreBalance,
    /// The vault's state key holds a relationship leaf (`VaultLeafIsNotItsClass`).
    StateOfAnotherClass,
    /// `F` names attempt 1 for every leg (conformance item 5 then waits on `K^0`'s resolution, as AttemptLive's honest
    /// leg does).
    Attempt1,
    /// `P` names a parent claim whose reference `𝒞_E^pre` does not carry (`ParentReferenceNotInClosure`).
    ParentRef,
}

/// One route-validation row: P, F and its signature, P(E), the evidence validation reads, the closure conformance
/// reads, and each leg's (setup position, the claim the lineage accepted there or none).
struct RvRow {
    precommit: TraderPrecommitBody,
    fulfillment: TraderFulfillmentBody,
    signature: Vec<u8>,
    preimage: SettlementPreimage,
    evidence: Evidence,
    closure: BTreeMap<ValidationRef, Vec<u8>>,
    lineage: Vec<(u64, Vec<u8>)>,
}

/// `edits` applied to what the verifier holds for P (t's), its F and the evidence: a new P (and its F) where the edit
/// names one, the evidence and the lineage's claims otherwise (`other_claims`: each leg's other claim at its setup's
/// position and that claim's reference, as the setups vector's `OtherSetupClaim`).
fn rv_edited(t: &Trader, mut r: RvRow, edits: &[RvEdit], other_claims: &[(Vec<u8>, D32)], bad_setup: &dyn Fn(&[u8]) -> Vec<u8>) -> Result<RvRow, String> {
    for e in edits {
        match e {
            RvEdit::OtherSetupClaim => {
                let mut lineages = BTreeMap::new();
                for ((pos, claim), (other, other_ref)) in r.lineage.iter_mut().zip(other_claims) {
                    let accepted = AcceptedClaim::rehydrate_from_admitted_store(
                        G,
                        t.device,
                        AdmittedEconomicPosition::SingleRoot { economic_position: *pos, economic_root: [0x9A; 32], claim_ref: *other_ref },
                    )
                    .map_err(why("another accepted claim"))?;
                    lineages.insert(*pos, SetupLineage::Accepted(accepted));
                    *claim = other.clone();
                }
                r.evidence.setup_lineages = lineages;
            }
            RvEdit::NoSetupLineage => {
                r.evidence.setup_lineages = BTreeMap::new();
                for (_, claim) in r.lineage.iter_mut() {
                    claim.clear();
                }
            }
            RvEdit::BadSetupSignature => {
                for env in r.evidence.setups.values_mut() {
                    *env = bad_setup(env);
                }
            }
            RvEdit::NoSetup => r.evidence.setups = BTreeMap::new(),
            RvEdit::NoPreBalance => {
                let named = dsm::sofi::validation::named_pre_balances(&r.preimage);
                r.evidence.objects.retain(|a, _| !named.contains(a));
            }
            RvEdit::StateOfAnotherClass => {
                for c in r.preimage.dlv_cores() {
                    let leaf = dsm::sofi::wire::VaultRelationshipLeaf { trader_genesis: G, trader_device_id: t.device, leaf: [0x5C; 32] };
                    r.evidence.vault_leaves.insert((*c.vault_id(), derive::vault_state_key(c.vault_id())), VaultLeafPre::Relationship(leaf));
                }
            }
            RvEdit::Attempt1 => {
                r.fulfillment = fulfillment_of(t, &r.precommit, &r.preimage, 1)?;
                r.signature = sphincs_sign(&t.sk, &derive::fulfillment_signing_digest(&r.fulfillment)).map_err(why("m_F"))?;
            }
            RvEdit::ParentRef => {
                let p = &r.precommit;
                r.precommit = TraderPrecommitBody::new(
                    *p.genesis(),
                    *p.device_id(),
                    p.position(),
                    ParentClaimRef::SingleRoot { claim_ref: OTHER_PARENT_CLAIM_REF },
                    *p.external_commitment(),
                    p.legs().to_vec(),
                    *p.realize_root(),
                    *p.void_root(),
                    *p.storage_set_id(),
                    p.signature_alg(),
                    p.claimant_public_key(),
                )
                .map_err(why("P naming another parent"))?;
                r.fulfillment = fulfillment_of(t, &r.precommit, &r.preimage, 0)?;
                r.signature = sphincs_sign(&t.sk, &derive::fulfillment_signing_digest(&r.fulfillment)).map_err(why("m_F"))?;
            }
        }
    }
    Ok(r)
}

/// A route-validation row laid out, with Core's verdicts; Core's `route_validation` must start with `want`.
fn rv_put(out: &mut Vec<u8>, name: &str, r: &RvRow, want: &str) -> Result<String, String> {
    use dsm::sofi::conformance::{fulfillment_conformance, Validation};
    use dsm::sofi::validation::{route_validation, validate, Refusal};
    let (p, pe, ev) = (&r.precommit, &r.preimage, &r.evidence);
    let fold = realize_root(pe.trader_core(), p.external_commitment()).ok();
    let variant = |d: String| d.split(|c: char| !c.is_ascii_alphanumeric()).next().unwrap_or("").to_string();
    let verdict = match route_validation(p, pe, ev) {
        Ok(Validation::Valid) => "valid".to_string(),
        Ok(Validation::Invalid) => "invalid".to_string(),
        Err(m) => format!("incomplete: {}", variant(format!("{m:?}"))),
    };
    if !verdict.starts_with(want) {
        return Err(format!("{name}: Core's route validation {verdict}, the row names {want}"));
    }
    let reason = match validate(p, pe, ev) {
        Ok(()) => "valid".to_string(),
        Err(Refusal::Invalid(i)) => format!("invalid: {}", variant(format!("{i:?}"))),
        Err(Refusal::Incomplete(m)) => format!("incomplete: {}", variant(format!("{m:?}"))),
    };
    let conformance = ConformanceEvidence {
        precommit: p.clone(),
        preimage: pe.clone(),
        closure: r.closure.clone(),
        setups: ev.setups.clone(),
        prior_attempts: BTreeMap::new(),
        parent_fulfillment: None,
    };
    let conf = format!("{:?}", fulfillment_conformance(&r.fulfillment, &r.signature, &conformance));
    // Conformance item 6 exactly as Core evaluates it: every leg's setup Stored under its ρ, re-derived from its bytes.
    let item6 = p.legs().iter().all(|leg| {
        conformance
            .setups
            .get(&leg.setup_ref)
            .and_then(|b| dsm::sofi::publication::recognize_setup(b))
            .is_some_and(|(rho, _)| rho == leg.setup_ref)
    });
    let member = pe.settlement().closure().refs().contains(&p.parent_reference());
    let f_env = Publication::Fulfillment { body: &r.fulfillment, signature: &r.signature }.object_bytes().map_err(why("F's envelope"))?;
    let claim = AuthorizedSofiResolutionClaim::new(f_env, p.encode()).map_err(why("the claim"))?.encode();
    let mut fields = vec![
        ("in".to_string(), enc::input(p, pe, fold)?),
        ("ev".to_string(), enc::facts(p, pe, ev)?),
        ("claim".to_string(), claim),
        ("legs".to_string(), (p.legs().len() as u32).to_be_bytes().to_vec()),
    ];
    for (i, (leg, (pos, held))) in p.legs().iter().zip(&r.lineage).enumerate() {
        fields.push((format!("setup{i}"), ev.setups.get(&leg.setup_ref).cloned().unwrap_or_default()));
        fields.push((format!("setup_pos{i}"), pos.to_be_bytes().to_vec()));
        fields.push((format!("setup_claim{i}"), held.clone()));
        let carried = r.closure.contains_key(&ValidationRef::Setup { setup_ref: leg.setup_ref });
        fields.push((format!("closure{i}"), vec![u8::from(carried)]));
    }
    fields.push(("member".to_string(), vec![u8::from(member)]));
    fields.push(("item6".to_string(), if item6 { b"valid".to_vec() } else { b"missing".to_vec() }));
    fields.push(("conformance".to_string(), conf.clone().into_bytes()));
    fields.push(("reason".to_string(), reason.clone().into_bytes()));
    fields.push(("verdict".to_string(), verdict.clone().into_bytes()));
    for (field, value) in fields {
        put(out, &format!("{name}_{field}"), &value);
    }
    Ok(format!("{name}: {verdict} ({reason}); item 6 {item6}, member {member}; conformance {conf}"))
}

/// The route-validation vector (`vectors/sofi_rv.bin`, piece 8): Core's `RouteValidation(P, G, E)` (`validation::
/// route_validation`, the binary verdict the resolution ladder reads) on single-leg swaps (the `Swap` builder, each
/// setup kind) and two-leg routes (the `Route` builder), with what the verifier holds changed by [`RvEdit`]s. Fields:
/// `rows` once, then for each row `{row}_in` and `{row}_ev` (piece 4's inputs, `common/sofi_val_enc.rs`; the layout is
/// `sofi_val_vectors.rs`'s), `{row}_claim` (the `0x007A` claim `K_root(q)` holds), `{row}_legs` (u32), for each leg
/// `i` in P's order `{row}_setup{i}` (the envelope fetched under its setup reference, empty when none was),
/// `{row}_setup_pos{i}` (u64), `{row}_setup_claim{i}` (the claim the lineage accepted at the setup's position, empty
/// when it holds none), `{row}_closure{i}` (one byte: whether `𝒞_E^pre` carries the leg's setup); `{row}_member` (one
/// byte: whether `𝒞_E^pre` carries P's parent reference, Core's `ParentReferenceNotInClosure` test), `{row}_item6`
/// (conformance item 6 as Core evaluates it over the fetched setups: `valid` or `missing`), `{row}_conformance` (Core's
/// `fulfillment_conformance`), `{row}_reason` (Core's `validate`, its first reason) and `{row}_verdict` (Core's
/// `route_validation`: `valid`, `invalid` or `incomplete: {Missing}`).
///
/// Rows:
/// - `rv_swap`, `rv_swap_closure` (the closure carrying the setup), `rv_sofi` (the setup at a resolved SoFi position):
///   valid.
/// - `rv_other_vault`, `rv_other_key`, `rv_other_trader` (AttemptLive's `al_conformance` setup), `rv_other_claim`,
///   `rv_sofi_other_claim`: the setup Invalid, piece 4 valid; invalid.
/// - `rv_late`: the setup at P's own position naming the claim accepted there; valid (conformance Invalid by item 7).
/// - `rv_parent_ref`: P naming a parent the closure does not carry; invalid.
/// - `rv_class`: the vault's state key holding a relationship leaf (piece 4 Invalid, the setup valid); invalid.
/// - `rv_class_no_setup`: the same with no setup fetched; invalid (Invalid dominates the missing setup).
/// - `rv_no_pb_other_claim`: the pre-balance not fetched and the setup Invalid; invalid (piece 4 has no verdict).
/// - `rv_no_setup`, `rv_setup_sig`, `rv_no_lineage`, `rv_no_pb`: incomplete.
/// - `rv_attempt1`, `rv_route_attempt1`: F at attempt 1; valid, conformance waiting on item 5 (AttemptLive's honest
///   leg).
/// - `rv_route`, `rv_route_closure`: valid; `rv_route_shared_setup`: both legs naming the first vault's setup; invalid.
#[test]
fn sofi_route_validations_with_cores_verdicts() -> Result<(), String> {
    let t = trader(0xA1)?;
    let mut out = Vec::new();
    let mut names = Vec::new();
    let mut summary = Vec::new();
    use RvEdit::*;
    let swaps: &[(&str, SetupKind, Extra, &[RvEdit], &str)] = &[
        ("rv_swap", SetupKind::Honest, Extra::None, &[], "valid"),
        ("rv_swap_closure", SetupKind::Honest, Extra::Setup, &[], "valid"),
        ("rv_sofi", SetupKind::Sofi, Extra::None, &[], "valid"),
        ("rv_other_vault", SetupKind::OtherVault, Extra::None, &[], "invalid"),
        ("rv_other_key", SetupKind::OtherKey, Extra::None, &[], "invalid"),
        ("rv_other_trader", SetupKind::OtherTrader, Extra::None, &[], "invalid"),
        ("rv_other_claim", SetupKind::Honest, Extra::None, &[OtherSetupClaim], "invalid"),
        ("rv_sofi_other_claim", SetupKind::Sofi, Extra::None, &[OtherSetupClaim], "invalid"),
        ("rv_late", SetupKind::Late, Extra::None, &[], "valid"),
        ("rv_parent_ref", SetupKind::Honest, Extra::None, &[ParentRef], "invalid"),
        ("rv_class", SetupKind::Honest, Extra::None, &[StateOfAnotherClass], "invalid"),
        ("rv_class_no_setup", SetupKind::Honest, Extra::None, &[StateOfAnotherClass, NoSetup], "invalid"),
        ("rv_no_pb_other_claim", SetupKind::Honest, Extra::None, &[NoPreBalance, OtherSetupClaim], "invalid"),
        ("rv_no_setup", SetupKind::Honest, Extra::None, &[NoSetup], "incomplete"),
        ("rv_setup_sig", SetupKind::Honest, Extra::None, &[BadSetupSignature], "incomplete"),
        ("rv_no_lineage", SetupKind::Honest, Extra::None, &[NoSetupLineage], "incomplete"),
        ("rv_no_pb", SetupKind::Honest, Extra::None, &[NoPreBalance], "incomplete"),
        ("rv_attempt1", SetupKind::Honest, Extra::None, &[Attempt1], "valid"),
    ];
    for (name, kind, extra, edits, want) in swaps {
        let s = swap_with(&t, &t, 1_000, extra.clone(), *kind)?;
        let row = RvRow {
            precommit: s.precommit.clone(),
            fulfillment: s.fulfillment.clone(),
            signature: s.signature.clone(),
            preimage: s.preimage.clone(),
            evidence: s.evidence.clone(),
            closure: s.closure.clone(),
            lineage: vec![(s.setup_pos, s.setup_claim.clone())],
        };
        let bad = |_: &[u8]| s.setup_bytes(Variant::BadSetupSignature);
        let row = rv_edited(&t, row, edits, &[(s.other_setup_claim.clone(), s.other_setup_ref)], &bad)?;
        summary.push(rv_put(&mut out, name, &row, want)?);
        names.push(*name);
    }
    let routes: &[(&str, RouteKind, &[RvEdit], &str)] = &[
        ("rv_route", RouteKind::Honest, &[], "valid"),
        ("rv_route_closure", RouteKind::ClosureSetups, &[], "valid"),
        ("rv_route_shared_setup", RouteKind::SharedSetup, &[], "invalid"),
        ("rv_route_attempt1", RouteKind::Honest, &[Attempt1], "valid"),
    ];
    for (name, kind, edits, want) in routes {
        let r = route(&t, 1_000, *kind)?;
        let row = RvRow {
            precommit: r.precommit.clone(),
            fulfillment: r.fulfillment.clone(),
            signature: r.signature.clone(),
            preimage: r.preimage.clone(),
            evidence: r.evidence.clone(),
            closure: r.closure.clone(),
            lineage: r.setups.iter().map(|s| (s.pos, s.claim.clone())).collect(),
        };
        let row = rv_edited(&t, row, edits, &[], &|b: &[u8]| b.to_vec())?;
        summary.push(rv_put(&mut out, name, &row, want)?);
        names.push(*name);
    }
    for line in &summary {
        eprintln!("RV {line}");
    }
    let mut all = Vec::new();
    put(&mut all, "rows", names.join(",").as_bytes());
    all.extend_from_slice(&out);
    kept_vector("sofi_rv.bin", &all)
}

// ── The ladder's inputs over the keyed routes (`vectors/sofi_ladder.bin`) ──
//
// For each Core-realized route of `sofi_route_keyed.bin` (k_route, k_route_closure: market legs over keyed owner O's
// vaults) and each realized release of `sofi_release_keyed.bin` (r_a_wins, r_b_wins, r_void, r_b_wins_x: O's computed
// escrow vault o6), what the conditional carry's ladder takes beside the carry's own runs, each from Core's own
// objects: `{row}_in`, `{row}_ev` and `{row}_member` (piece 4's inputs, `sofi_val_enc`), `{row}_ws` (piece 5's sides),
// `{row}_objs` (u32 count, each u16 class, the address, u32 length and the bytes: every market vault's three policy
// objects in its slots' order, then each pre-balance `𝒞_E^pre` names), `{row}_tpols` (u32 count, each commit, u32
// length and the bytes: each terms token's policy that is not pre-rooted), `{row}_validate` (Core's `validate`) and
// `{row}_route_validation` (Core's `route_validation`); `era` once, the pre-rooted ERA commit. Each row's exercise is
// checked byte for byte against the kept route vector's, so the ladder's inputs are those routes'.

fn ladder_put(out: &mut Vec<u8>, name: &str, r: &Route, kept: &BTreeMap<String, Vec<u8>>) -> Result<(), String> {
    use dsm::sofi::conformance::Validation;
    use dsm::sofi::validation::{route_validation, validate, Refusal, VaultLeafPre, VaultTerms};
    let (p, pe, ev) = (&r.precommit, &r.preimage, &r.evidence);
    if kept.get(&format!("{name}_exercise")) != Some(&r.exercise()?.encode()) {
        return Err(format!("{name}: the exercise is not the kept route's"));
    }
    let fold = realize_root(pe.trader_core(), p.external_commitment()).ok();
    let reason = match validate(p, pe, ev) {
        Ok(()) => "valid".to_string(),
        Err(Refusal::Invalid(i)) => format!("invalid: {i:?}"),
        Err(Refusal::Incomplete(m)) => format!("incomplete: {m:?}"),
    };
    let rv = match route_validation(p, pe, ev) {
        Ok(Validation::Valid) => "valid".to_string(),
        Ok(Validation::Invalid) => "invalid".to_string(),
        Err(m) => format!("incomplete: {m:?}"),
    };
    if reason != "valid" || rv != "valid" {
        return Err(format!("{name}: Core's validate {reason}, route validation {rv}"));
    }
    let member = pe.settlement().closure().refs().contains(&p.parent_reference());
    let mut objs = enc::W::default();
    let mut n = 0;
    let mut tpols = enc::W::default();
    let mut nt = 0;
    for c in pe.dlv_cores() {
        let v = c.vault_id();
        let Some(VaultLeafPre::State(s)) = ev.vault_leaves.get(&(*v, derive::vault_state_key(v))) else {
            return Err(format!("{name}: a core's vault state is not held"));
        };
        let terms = VaultTerms::resolve(ev, s).map_err(|e| format!("{name}: terms {e:?}"))?;
        if let VaultTerms::Market(_) = terms {
            for (k, addr) in [(0u16, &s.market_policy), (2, &s.fee_policy), (1, &s.release_policy)] {
                let bytes = ev.objects.get(addr).ok_or(format!("{name}: a policy object is not held"))?;
                objs.0.extend_from_slice(&k.to_be_bytes());
                objs.d(addr);
                objs.u32(bytes.len());
                objs.0.extend_from_slice(bytes);
                n += 1;
            }
        }
        for tk in terms.tokens() {
            if dsm::core::token::builtin_token_id_for_policy_commit(&tk).is_some() {
                continue;
            }
            let bytes = ev.token_policies.get(&tk).ok_or(format!("{name}: a token policy is not held"))?;
            tpols.d(&tk);
            tpols.u32(bytes.len());
            tpols.0.extend_from_slice(bytes);
            nt += 1;
        }
    }
    for a in dsm::sofi::validation::named_pre_balances(pe) {
        let bytes = ev.objects.get(&a).ok_or(format!("{name}: a named pre-balance is not held"))?;
        objs.0.extend_from_slice(&3u16.to_be_bytes());
        objs.d(&a);
        objs.u32(bytes.len());
        objs.0.extend_from_slice(bytes);
        n += 1;
    }
    let mut on = enc::W::default();
    on.u32(n);
    on.0.extend_from_slice(&objs.0);
    let mut tn = enc::W::default();
    tn.u32(nt);
    tn.0.extend_from_slice(&tpols.0);
    for (field, value) in [
        ("in", enc::input(p, pe, fold)?),
        ("ev", enc::facts(p, pe, ev)?),
        ("member", vec![u8::from(member)]),
        ("ws", enc::ws_records(pe, ev)?),
        ("objs", on.0),
        ("tpols", tn.0),
        ("validate", reason.into_bytes()),
        ("route_validation", rv.into_bytes()),
    ] {
        put(out, &format!("{name}_{field}"), &value);
    }
    Ok(())
}

#[test]
fn sofi_ladder_inputs_with_cores_verdicts() -> Result<(), String> {
    let mut out = Vec::new();
    let mut names = Vec::new();
    // The keyed market routes, rebuilt as sofi_routes_keyed_owner_with_cores_verdicts builds them.
    let kept_owner = std::fs::read(format!("{}/vectors/sofi_route_owner.bin", env!("CARGO_MANIFEST_DIR"))).map_err(why("the owner's vector"))?;
    let o = fields_of(&kept_owner)?;
    let get = |k: &str| o.get(k).cloned().ok_or_else(|| format!("the owner's vector has no {k}"));
    let d32 = |k: &str| -> Result<D32, String> { get(k)?.try_into().map_err(|_| format!("{k} is not 32 bytes")) };
    let era = dsm::core::token::token_state_manager::era_policy_commit();
    let mut tokens = vec![(era, Vec::new())];
    for k in 0..2 {
        let b = get(&format!("token_policy{k}"))?;
        tokens.push((domain_hash_bytes(TAG_DSM_POLICY, &b), b));
    }
    tokens.sort();
    let position = |row: &str| -> Result<u64, String> {
        Ok(u64::from_be_bytes(get(&format!("{row}_position_prev"))?.try_into().map_err(|_| "a position")?) + 1)
    };
    let reserves = |row: &str| -> Result<(u64, u64), String> {
        let preimage = VaultGenesisPreimage::decode(&get(&format!("{row}_genesis_preimage"))?).map_err(why("a genesis preimage"))?;
        Ok((preimage.state.reserve_a, preimage.state.reserve_b))
    };
    let owner = RouteOwner {
        genesis: d32("o4_genesis")?,
        device: d32("o4_device")?,
        create: [position("o4")?, position("o5")?],
        tokens,
        reserves: [reserves("o4")?, reserves("o5")?],
    };
    let t = trader(0xA1)?;
    let keyed = kept_fields(include_bytes!("../vectors/sofi_route_keyed.bin"))?;
    for (name, kind) in [("k_route", RouteKind::Honest), ("k_route_closure", RouteKind::ClosureSetups)] {
        let r = route_with(&t, 1_000, kind, &owner)?;
        ladder_put(&mut out, name, &r, &keyed)?;
        names.push(name);
    }
    // The realized releases over O's computed escrow vault o6, rebuilt as sofi_release_routes_with_cores_verdicts does.
    let kept_c = std::fs::read(format!("{}/vectors/sofi_route_owner_computed.bin", env!("CARGO_MANIFEST_DIR"))).map_err(why("the owner's vector"))?;
    let oc = fields_of(&kept_c)?;
    let getc = |k: &str| oc.get(k).cloned().ok_or_else(|| format!("the owner's vector has no {k}"));
    let preimage = VaultGenesisPreimage::decode(&getc("o6_genesis_preimage")?).map_err(why("a genesis preimage"))?;
    let o6 = ReleaseVault {
        genesis: getc("o6_genesis")?.try_into().map_err(|_| "32 bytes")?,
        device: getc("o6_device")?.try_into().map_err(|_| "32 bytes")?,
        create: u64::from_be_bytes(getc("o6_position_prev")?.try_into().map_err(|_| "a position")?) + 1,
        stake: preimage.state.reserve_a,
        terms: getc("o6_terms")?,
    };
    let releases = kept_fields(include_bytes!("../vectors/sofi_release_keyed.bin"))?;
    for (name, label) in [("r_a_wins", &b"a-wins"[..]), ("r_b_wins", b"b-wins"), ("r_void", b"void"), ("r_b_wins_x", b"b-wins")] {
        let (r, _) = release_route(&t, &o6, label)?;
        ladder_put(&mut out, name, &r, &releases)?;
        names.push(name);
    }
    let mut all = Vec::new();
    put(&mut all, "rows", names.join(",").as_bytes());
    put(&mut all, "era", &era);
    all.extend_from_slice(&out);
    kept_vector("sofi_ladder.bin", &all)
}

// ── Releases onto the routes' trader T over its real register (`vectors/sofi_release_trader.bin`, and the ladder's
// inputs for every realized row by T, `vectors/sofi_ladder_trader.bin`) ──

/// O's escrow vault `row` of `vectors/sofi_route_trader_escrow.bin`.
fn escrow_vault(o: &BTreeMap<String, Vec<u8>>, row: &str) -> Result<ReleaseVault, String> {
    let get = |k: &str| o.get(k).cloned().ok_or_else(|| format!("the trader's vector has no {k}"));
    let d32 = |k: &str| -> Result<D32, String> { get(k)?.try_into().map_err(|_| format!("{k} is not 32 bytes")) };
    let preimage = VaultGenesisPreimage::decode(&get(&format!("{row}_genesis_preimage"))?).map_err(why("a genesis preimage"))?;
    Ok(ReleaseVault {
        genesis: d32(&format!("{row}_genesis"))?,
        device: d32(&format!("{row}_device"))?,
        create: u64::from_be_bytes(get(&format!("{row}_position_prev"))?.try_into().map_err(|_| "a position")?) + 1,
        stake: preimage.state.reserve_a,
        terms: get(&format!("{row}_terms"))?,
    })
}

/// Releases onto register T over its real register (`vectors/sofi_release_trader.bin`, the routes vector's layout,
/// one leg each): O's escrow vaults of `vectors/sofi_route_trader_escrow.bin` pay T, and T holds a setup with each
/// (`t5` with o7, `t6` with o8, `t7` with o9). Each Release is T's step after `t7`: P at T's position 7 over `t7`'s
/// claim, T° over T's tree there (its ERA from the faucet, the 50,000 of O's token below ERA, its five relationships,
/// replayed from t1..t7's witnesses), the stake credited onto the ERA T holds, so the closure names its pre-balance
/// object (Core's `trader_pre_balances`). Core resolves each as the keyed releases are resolved:
/// - computed (`sofi_release_routes_with_cores_verdicts`' rows, o6 there is o7 here, o7 there is o9 here): `r_a_wins`,
///   `r_b_wins`, `r_void`, `r_b_wins_x` realized; `r_x_cell` (o9), `r_r_cell`, `r_w_cell` (o7) valid and conformant,
///   resolution `invalid: FactsIncomplete(StorageNotFinal)`;
/// - signed over o8 (`sofi_signed_release_routes_with_cores_verdicts`' rows): `s_a_win` (0xE1), `s_b_win` (0xE2)
///   realized; `s_wrong_signer` (a-win by 0xE3, o10's signer of it) refused at the cell (NotTheOutcomesSigners),
///   resolution `invalid: FactsIncomplete(StorageNotFinal)`.
/// Rows carry the keyed releases' extra fields; then `{vault}_match` and Core's occupant verdicts for o7 and o9, and
/// `o8_verdict_cell`. Then `vectors/sofi_ladder_trader.bin`: the ladder's inputs (`ladder_put`) for every realized row
/// by T: `k_route`, `k_route_closure` (`sofi_route_keyed_trader.bin`'s, rebuilt) and the realized releases, and `era`.
#[test]
fn sofi_release_trader_routes_with_cores_verdicts() -> Result<(), String> {
    use dsm::sofi::computed::{match_cell_of, match_occupant, match_resolution, start_occupant, start_resolution, ComputedCellRead, ComputedCells};
    use dsm::sofi::escrow::{assemble_verdict, sign_statement, verdict_cell_of, verdict_occupying, verdict_resolution, VerdictCell};
    use dsm::sofi::wire::{EscrowKind, EscrowVerdict};
    let kept = std::fs::read(format!("{}/vectors/sofi_route_trader_escrow.bin", env!("CARGO_MANIFEST_DIR"))).map_err(why("the trader's vector"))?;
    let o = fields_of(&kept)?;
    let get = |k: &str| o.get(k).cloned().ok_or_else(|| format!("the trader's vector has no {k}"));
    let d32 = |k: &str| -> Result<D32, String> { get(k)?.try_into().map_err(|_| format!("{k} is not 32 bytes")) };
    let t_rows = ["t1", "t2", "t3", "t4", "t5", "t6", "t7"];
    let (t, tg, real) = real_trader(&o, &t_rows, &["o7", "o8", "o9"])?;
    if real.p_pos != 7 {
        return Err("P is not at T's position 7".into());
    }
    let duel = kept_fields(include_bytes!("../vectors/sofi_duel.bin"))?;
    let start = kept_fields(include_bytes!("../vectors/sofi_duel_start.bin"))?;
    let occupant = |row: &str| -> Result<Vec<u8>, String> {
        duel.get(&format!("{row}_bytes")).or_else(|| start.get(&format!("{row}_bytes"))).cloned().ok_or(format!("no duel row {row}"))
    };
    let registry = dsm_sdk::sdk::outcome_programs::registry();
    let (members, set) = (members()?, set_id()?);
    let mut out = Vec::new();
    let mut names = Vec::new();
    let mut tail = Vec::new();
    let mut routes = Vec::new();
    let mut captured = Vec::new();
    let check_vault = |name: &str, r: &Route, head: &[u8], vault_row: &str| -> Result<(), String> {
        let v = &r.vaults[0];
        if v.vault_id != d32(&format!("{vault_row}_vault_id"))? || v.genesis_root != d32(&format!("{vault_row}_genesis_root"))? || head != get(&format!("{vault_row}_head"))? {
            return Err(format!("{name}: the vault is not the one O created at {vault_row}"));
        }
        Ok(())
    };
    // The computed releases.
    for (name, vault_row, label, st, mt, realized) in [
        ("r_a_wins", "o7", &b"a-wins"[..], "s_base", Some("e_equiv_b"), true),
        ("r_b_wins", "o7", b"b-wins", "s_base", Some("e_equiv_a"), true),
        ("r_void", "o7", b"void", "w_a", None, true),
        ("r_b_wins_x", "o7", b"b-wins", "s_base", Some("x_cell"), true),
        ("r_x_cell", "o9", b"b-wins", "s_base", Some("x_cell"), false),
        ("r_r_cell", "o7", b"b-wins", "r_cell", Some("e_equiv_a"), false),
        ("r_w_cell", "o7", b"void", "w_cell", None, false),
    ] {
        let (r, head) = release_route_of(&t, tg, &escrow_vault(&o, vault_row)?, label, Some(&real))?;
        check_vault(name, &r, &head, vault_row)?;
        cells::start();
        if r.closure.len() != 2 {
            return Err(format!("{name}: the closure does not name T's pre-balance"));
        }
        let terms = r.vaults[0].accepted.computed().cloned().ok_or("a computed vault")?;
        let cells = ComputedCells::new(&terms, &members, &set).map_err(why("the computed cells"))?;
        let start_read = start_resolution(&cells, &written_read(cells.start_routed(), &cells.keeps_start(), &occupant(st)?)?).map_err(why("the start cell"))?;
        let started = matches!(start_read.held(), Some(dsm::sofi::wire::StartKind::Start));
        let match_read = match mt {
            Some(m) if started => Some(
                match_resolution(&cells, &written_read(cells.match_routed(), &cells.keeps_match(registry), &occupant(m)?)?, registry).map_err(why("the match cell"))?,
            ),
            _ => None,
        };
        let read = EscrowCellRead::Computed(ComputedCellRead::of(start_read, match_read).map_err(why("the computed cells' read"))?);
        let mut extra = vec![
            ("creation_row0".to_string(), vault_row.as_bytes().to_vec()),
            ("creation_head0".to_string(), head),
            ("label".to_string(), label.to_vec()),
            ("start_row".to_string(), st.as_bytes().to_vec()),
        ];
        if let Some(m) = mt {
            extra.push(("match_row".to_string(), m.as_bytes().to_vec()));
        }
        route_row(&mut out, name, &r, RouteKind::Honest, if realized { "realized" } else { "invalid: FactsIncomplete(StorageNotFinal)" }, &extra, Some(&read))?;
        captured.push((name.to_string(), cells::take()));
        names.push(name);
        if realized {
            routes.push((name, r));
        }
        if !tail.windows(vault_row.len() + 6).any(|w: &[u8]| w == format!("{vault_row}_match").as_bytes()) {
            let k_match = match_cell_of(&terms);
            let k_start = dsm::sofi::computed::start_cell_key(&k_match);
            put(&mut tail, &format!("{vault_row}_match"), &k_match);
            for row in ["s_base", "w_a", "r_cell", "w_cell"] {
                let v = match start_occupant(&occupant(row)?, &k_start) {
                    Ok(dsm::sofi::wire::StartKind::Start) => "accepted: start".to_string(),
                    Ok(dsm::sofi::wire::StartKind::Withdraw) => "accepted: withdraw".to_string(),
                    Err(e) => format!("refused: {e:?}"),
                };
                put(&mut tail, &format!("{vault_row}_occupant_{row}_verdict"), v.as_bytes());
            }
            for row in ["e_equiv_a", "e_equiv_b", "x_cell"] {
                let v = match match_occupant(&occupant(row)?, &k_match, registry) {
                    Ok(o) => format!("accepted: {}", String::from_utf8_lossy(o.label())),
                    Err(e) => format!("refused: {e:?}"),
                };
                put(&mut tail, &format!("{vault_row}_occupant_{row}_verdict"), v.as_bytes());
            }
        }
    }
    // The signed releases over o8.
    let o8 = escrow_vault(&o, "o8")?;
    let EscrowKind::Signed(terms) = EscrowKind::decode(&o8.terms).map_err(why("o8's terms"))? else {
        return Err("o8 holds no signed terms".into());
    };
    let k = verdict_cell_of(&terms);
    let cell = VerdictCell::new(&k, &members, &set).map_err(why("the verdict cell"))?;
    for (name, label, seed, realized) in [("s_a_win", &b"a-win"[..], 0xE1u8, true), ("s_b_win", b"b-win", 0xE2, true), ("s_wrong_signer", b"a-win", 0xE3, false)] {
        let (r, head) = release_route_of(&t, tg, &o8, label, Some(&real))?;
        check_vault(name, &r, &head, "o8")?;
        cells::start();
        let (signer, sk) = verdict_party(seed)?;
        let signature = sign_statement(&signer, &sk, &k, label).map_err(why("a signature"))?;
        let verdict = if realized {
            assemble_verdict(*terms.external_commitment(), terms.outcome_table(), label, vec![signature]).map_err(why("the verdict"))?
        } else {
            EscrowVerdict::new(*terms.external_commitment(), terms.outcome_table(), label, vec![signature]).map_err(why("the verdict"))?
        };
        let bytes = verdict.encode();
        let occupying = match verdict_occupying(&bytes, &k) {
            Ok(v) => format!("accepted: {}", String::from_utf8_lossy(v.outcome())),
            Err(e) => format!("refused: {e:?}"),
        };
        let read = EscrowCellRead::Signed(verdict_resolution(&cell, &written_read(cell.routed(), &cell.keeps(), &bytes)?).map_err(why("the verdict cell"))?);
        let extra = vec![
            ("creation_row0".to_string(), b"o8".to_vec()),
            ("creation_head0".to_string(), head),
            ("label".to_string(), label.to_vec()),
            ("verdict_bytes".to_string(), bytes),
            ("verdict_occupying".to_string(), occupying.into_bytes()),
        ];
        route_row(&mut out, name, &r, RouteKind::Honest, if realized { "realized" } else { "invalid: FactsIncomplete(StorageNotFinal)" }, &extra, Some(&read))?;
        captured.push((name.to_string(), cells::take()));
        names.push(name);
        if realized {
            routes.push((name, r));
        }
    }
    put(&mut tail, "o8_verdict_cell", &k);
    let mut all = Vec::new();
    put(&mut all, "rows", names.join(",").as_bytes());
    all.extend_from_slice(&out);
    all.extend_from_slice(&tail);
    let kept_routes = fields_of(&all)?;
    kept_vector("sofi_release_trader.bin", &all)?;
    kept_vector("sofi_cell_release_trader.bin", &cells_vector(&captured)?)?;

    // The ladder's inputs: k_route and k_route_closure by T (rebuilt as sofi_routes_keyed_trader_with_cores_verdicts
    // builds them, over sofi_route_trader.bin), then the realized releases.
    let mut ladder = Vec::new();
    let mut ladder_names = Vec::new();
    let kt = std::fs::read(format!("{}/vectors/sofi_route_trader.bin", env!("CARGO_MANIFEST_DIR"))).map_err(why("the trader's vector"))?;
    let ot = fields_of(&kt)?;
    let gt = |k: &str| ot.get(k).cloned().ok_or_else(|| format!("the trader's vector has no {k}"));
    let era = dsm::core::token::token_state_manager::era_policy_commit();
    let mut tokens = vec![(era, Vec::new())];
    for k in 0..2 {
        let b = gt(&format!("token_policy{k}"))?;
        tokens.push((domain_hash_bytes(TAG_DSM_POLICY, &b), b));
    }
    tokens.sort();
    let position = |row: &str| -> Result<u64, String> { Ok(u64::from_be_bytes(gt(&format!("{row}_position_prev"))?.try_into().map_err(|_| "a position")?) + 1) };
    let reserves = |row: &str| -> Result<(u64, u64), String> {
        let preimage = VaultGenesisPreimage::decode(&gt(&format!("{row}_genesis_preimage"))?).map_err(why("a genesis preimage"))?;
        Ok((preimage.state.reserve_a, preimage.state.reserve_b))
    };
    let owner = RouteOwner {
        genesis: gt("o4_genesis")?.try_into().map_err(|_| "32 bytes")?,
        device: gt("o4_device")?.try_into().map_err(|_| "32 bytes")?,
        create: [position("o4")?, position("o5")?],
        tokens,
        reserves: [reserves("o4")?, reserves("o5")?],
    };
    let (tk, tgk, real_k) = real_trader(&ot, &["t1", "t2", "t3", "t4"], &["o4", "o5"])?;
    let keyed = kept_fields(include_bytes!("../vectors/sofi_route_keyed_trader.bin"))?;
    for (name, kind) in [("k_route", RouteKind::Honest), ("k_route_closure", RouteKind::ClosureSetups)] {
        let r = route_of(&tk, tgk, 1_000, kind, &owner, Some(&real_k))?;
        ladder_put(&mut ladder, name, &r, &keyed)?;
        ladder_names.push(name);
    }
    for (name, r) in &routes {
        ladder_put(&mut ladder, name, r, &kept_routes)?;
        ladder_names.push(*name);
    }
    let mut l = Vec::new();
    put(&mut l, "rows", ladder_names.join(",").as_bytes());
    put(&mut l, "era", &era);
    l.extend_from_slice(&ladder);
    kept_vector("sofi_ladder_trader.bin", &l)
}

// ── Void over T's real register (`vectors/sofi_void_trader.bin`) ──

/// Releases onto register T that Core resolves Void (`vectors/sofi_void_trader.bin`, the layout of
/// `sofi_release_trader.bin`; their cells in `vectors/sofi_cell_void_trader.bin`). Each is a release of
/// `sofi_release_trader_routes_with_cores_verdicts` (P at T's position 7, the same route, exercise and claim), every
/// position cell final, with one thing lost, so `resolve_position` passes rungs 0-4 and stops at rung 5
/// (`storage_resolved` and a reserved key or a release's verdict lost):
/// - `s_a_win_void`: `s_a_win` (a-win over o8) with o8's verdict cell holding the verdict on `b-win` by 0xE2 (the
///   table's signer of it), final: `VerdictStanding::Lost`;
/// - `s_a_win_key_lost`: `s_a_win` with its attempt key K^(0)(o8, R) holding `s_b_win`'s exercise (another E), final,
///   and the verdict cell holding a-win's verdict: `a_reserved_key_is_lost`;
/// - `r_a_wins_match_lost`: `r_a_wins` (a-wins over o7) with o7's match cell holding `e_equiv_a` (b-wins) after the
///   start `s_base`: `VerdictStanding::Lost` (computed);
/// - `r_a_wins_withdrawn`: `r_a_wins` with o7's start cell holding the Withdraw `w_a` (settles `void`): Lost.
/// A parent lost (orphaned, or consumed by another E) is not reachable on these routes: every leg names its vault's
/// genesis root at attempt 0 (Core's `leg_facts`: `parent_consumed_elsewhere` only past attempt 0; a chain from the
/// accepted genesis names the parent, `Canonical`). Then the ladder's inputs (`ladder_put`) for the signed rows.
#[test]
fn sofi_void_trader_routes_with_cores_verdicts() -> Result<(), String> {
    use dsm::sofi::computed::{match_resolution, start_resolution, ComputedCellRead, ComputedCells};
    use dsm::sofi::escrow::{assemble_verdict, sign_statement, verdict_cell_of, verdict_occupying, verdict_resolution, VerdictCell};
    use dsm::sofi::wire::EscrowKind;
    let kept = std::fs::read(format!("{}/vectors/sofi_route_trader_escrow.bin", env!("CARGO_MANIFEST_DIR"))).map_err(why("the trader's vector"))?;
    let o = fields_of(&kept)?;
    let (t, tg, real) = real_trader(&o, &["t1", "t2", "t3", "t4", "t5", "t6", "t7"], &["o7", "o8", "o9"])?;
    if real.p_pos != 7 {
        return Err("P is not at T's position 7".into());
    }
    let duel = kept_fields(include_bytes!("../vectors/sofi_duel.bin"))?;
    let start = kept_fields(include_bytes!("../vectors/sofi_duel_start.bin"))?;
    let occupant = |row: &str| -> Result<Vec<u8>, String> {
        duel.get(&format!("{row}_bytes")).or_else(|| start.get(&format!("{row}_bytes"))).cloned().ok_or(format!("no duel row {row}"))
    };
    let released = kept_fields(include_bytes!("../vectors/sofi_release_trader.bin"))?;
    let registry = dsm_sdk::sdk::outcome_programs::registry();
    let (members, set) = (members()?, set_id()?);
    let (mut out, mut names, mut tail, mut captured, mut ladder_rows) = (Vec::new(), Vec::new(), Vec::new(), Vec::new(), Vec::new());
    // The signed releases over o8.
    let o8 = escrow_vault(&o, "o8")?;
    let EscrowKind::Signed(terms) = EscrowKind::decode(&o8.terms).map_err(why("o8's terms"))? else {
        return Err("o8 holds no signed terms".into());
    };
    let k = verdict_cell_of(&terms);
    let cell = VerdictCell::new(&k, &members, &set).map_err(why("the verdict cell"))?;
    let (b_win, _) = release_route_of(&t, tg, &o8, b"b-win", Some(&real))?;
    let b_win_x = b_win.exercise()?.encode();
    if released.get("s_b_win_exercise") != Some(&b_win_x) {
        return Err("s_b_win's exercise is not the kept one".into());
    }
    for (name, held_seed, held_label, key_lost) in [("s_a_win_void", 0xE2u8, &b"b-win"[..], false), ("s_a_win_key_lost", 0xE1, b"a-win", true)] {
        let (r, head) = release_route_of(&t, tg, &o8, b"a-win", Some(&real))?;
        if released.get("s_a_win_exercise") != Some(&r.exercise()?.encode()) || released.get("s_a_win_claim") != Some(&r.claim()?) {
            return Err(format!("{name}: the route is not s_a_win's"));
        }
        cells::start();
        let (signer, sk) = verdict_party(held_seed)?;
        let signature = sign_statement(&signer, &sk, &k, held_label).map_err(why("a signature"))?;
        let verdict = assemble_verdict(*terms.external_commitment(), terms.outcome_table(), held_label, vec![signature]).map_err(why("the verdict"))?;
        let bytes = verdict.encode();
        let occupying = match verdict_occupying(&bytes, &k) {
            Ok(v) => format!("accepted: {}", String::from_utf8_lossy(v.outcome())),
            Err(e) => format!("refused: {e:?}"),
        };
        let read = EscrowCellRead::Signed(verdict_resolution(&cell, &written_read(cell.routed(), &cell.keeps(), &bytes)?).map_err(why("the verdict cell"))?);
        let mut extra = vec![
            ("creation_row0".to_string(), b"o8".to_vec()),
            ("creation_head0".to_string(), head),
            ("label".to_string(), b"a-win".to_vec()),
            ("verdict_bytes".to_string(), bytes),
            ("verdict_occupying".to_string(), occupying.into_bytes()),
        ];
        if key_lost {
            extra.push(("held_exercise_of".to_string(), b"s_b_win".to_vec()));
        }
        route_row_held(&mut out, name, &r, RouteKind::Honest, "void", &extra, Some(&read), key_lost.then_some(&b_win_x[..]))?;
        captured.push((name.to_string(), cells::take()));
        names.push(name);
        ladder_rows.push((name, r));
    }
    put(&mut tail, "o8_verdict_cell", &k);
    // The computed releases over o7.
    let o7 = escrow_vault(&o, "o7")?;
    for (name, st, mt) in [("r_a_wins_match_lost", "s_base", Some("e_equiv_a")), ("r_a_wins_withdrawn", "w_a", None)] {
        let (r, head) = release_route_of(&t, tg, &o7, b"a-wins", Some(&real))?;
        if released.get("r_a_wins_exercise") != Some(&r.exercise()?.encode()) {
            return Err(format!("{name}: the route is not r_a_wins'"));
        }
        cells::start();
        let terms = r.vaults[0].accepted.computed().cloned().ok_or("a computed vault")?;
        let cc = ComputedCells::new(&terms, &members, &set).map_err(why("the computed cells"))?;
        let start_read = start_resolution(&cc, &written_read(cc.start_routed(), &cc.keeps_start(), &occupant(st)?)?).map_err(why("the start cell"))?;
        let match_read = match mt {
            Some(m) => Some(match_resolution(&cc, &written_read(cc.match_routed(), &cc.keeps_match(registry), &occupant(m)?)?, registry).map_err(why("the match cell"))?),
            None => None,
        };
        let read = EscrowCellRead::Computed(ComputedCellRead::of(start_read, match_read).map_err(why("the computed cells' read"))?);
        let mut extra = vec![
            ("creation_row0".to_string(), b"o7".to_vec()),
            ("creation_head0".to_string(), head),
            ("label".to_string(), b"a-wins".to_vec()),
            ("start_row".to_string(), st.as_bytes().to_vec()),
        ];
        if let Some(m) = mt {
            extra.push(("match_row".to_string(), m.as_bytes().to_vec()));
        }
        route_row(&mut out, name, &r, RouteKind::Honest, "void", &extra, Some(&read))?;
        captured.push((name.to_string(), cells::take()));
        names.push(name);
    }
    put(&mut tail, "o7_match", released.get("o7_match").ok_or("o7's K_match")?);
    let mut all = Vec::new();
    put(&mut all, "rows", names.join(",").as_bytes());
    all.extend_from_slice(&out);
    all.extend_from_slice(&tail);
    let kept_routes = fields_of(&all)?;
    // The ladder's inputs for the signed rows (static facts: the same as s_a_win's).
    let mut l = Vec::new();
    let ln: Vec<&str> = ladder_rows.iter().map(|(n, _)| *n).collect();
    put(&mut l, "ladder_rows", ln.join(",").as_bytes());
    put(&mut l, "era", &dsm::core::token::token_state_manager::era_policy_commit());
    for (name, r) in &ladder_rows {
        ladder_put(&mut l, name, r, &kept_routes)?;
    }
    all.extend_from_slice(&l);
    kept_vector("sofi_void_trader.bin", &all)?;
    kept_vector("sofi_cell_void_trader.bin", &cells_vector(&captured)?)
}

// ── T's step after a resolved position (`vectors/sofi_after_resolved.bin`) ──

/// T's next step after a resolved SoFi position, built and accepted by Core (`vectors/sofi_after_resolved.bin`, the
/// layout of `sofi_range_vectors.rs`' vectors: `network`, `storage_set_id`, `rows`, then each row's fields).
///
/// For each position Core realizes by the routes' trader T over its real register, `k_route` (P at T's position 4,
/// `sofi_route_keyed_trader.bin`), `r_a_wins` (P at 7, computed release over o7) and `s_a_win` (P at 7, signed release
/// over o8), T resolves its own position q = P + 1 by Core's own resolution (`lineage::advance_own_replayed` over the
/// facts `facts::establish` builds from the reads, as the releases producer's verdicts are reached), takes the leaves
/// the resolution installs (`ResolvedAdvance::installed_leaves` over its tree at P, replayed from its steps'
/// witnesses), and pays O 1,000 of O's token below ERA (the token T credited at t2) at q + 1 with Core's producer
/// (`build_write_set`, `CreditSourceFacts::None`): row `{name}_pay`, kind `debit`.
///
/// Core checks each payment as a receiver checks a payer (`validate_peer_step`), from the state it kept at P (T's claim
/// and root there, as `sofi_route_trader*.bin`'s producer had Core accept them): the walk reads the conditional claim at
/// K_root(q) routed from T's root at P and resolves it through `Resolver`, a `ConditionalPositionResolver` that is
/// Core's own verdict over that position's public objects (`facts::establish`, then `lineage::advance_peer_resolved`,
/// the claim at K_root(q) held equal to the one P and F derive), then validates the payment one hop from the root q
/// selected. The state Core kept at q then validates the payment again with no resolver at all (`NoResolution`).
///
/// Each row: `kind`, `verdict` (`accepted`), the step's fields (`genesis`, `device`, `position_prev`, `root_prev`,
/// `authority`, `authority_position`, `ak`, `claim`, `manifest`, `witness`, `successor`, `root`), `policy` and
/// `policy_commit` (the token paid), `payee` (O's genesis and device), `resolved_from` (the resolution row), `q_claim`
/// (what K_root(q) holds), `q_claim_id` (C_q's reference, the claim Core accepted at q), `kept_position`, `kept_root`,
/// and `verdict_unresolved`: Core's refusal of the same payment from the state kept at P when q is not resolved.
mod after_resolved {
    use super::*;
    use dsm::economic::peer_lineage::{
        validate_peer_step, ConditionalPositionResolver, KeptPeerState, KeptPeerStates, OfflineRecords, PeerEvidenceFetcher,
        PeerOfflineAccount,
    };
    use dsm::economic::provenance::{PeerLineageFailure, ReserveReleaseWin};
    use dsm::economic::register::RootCell;
    use dsm::sofi::lineage::{advance_own_replayed, ResolvedAdvance};
    use dsm::sofi::wire::SofiResolutionClaim;

    /// The amount T pays O after each resolved position.
    const PAID: u64 = 1_000;

    /// A position Core realizes by T: its route, the exercise its leg's key holds, the claim at K_root(q), the cells its
    /// release reads, and T's register up to P.
    struct Case {
        name: &'static str,
        route: Route,
        x: Vec<u8>,
        claim: Vec<u8>,
        cells: Option<EscrowCellRead>,
        /// T's rows up to P in the vector `book`.
        t_rows: &'static [&'static str],
        book: BTreeMap<String, Vec<u8>>,
    }

    impl Route {
        /// The facts Core establishes at q over the exercise `x` held at every leg's key and `(F, claim)` final at the
        /// position's two cells, the parent as the walk kept it (`Route::verdict`'s reads).
        fn established(&self, x: &[u8], claim: &[u8], release_cells: Option<&EscrowCellRead>, parent: &ParentClaimRef) -> Result<Established, String> {
            let members = members()?;
            let set = set_id()?;
            let cells = PositionCells::new(&self.genesis, self.precommit.device_id(), self.fulfillment.position(), self.precommit.void_root(), &members, &set)
                .map_err(why("the position's cells"))?;
            let ful = written(cells.fulfillment(), &cells.keeps_fulfillment(), &self.f_envelope()?)?;
            let root = written(cells.root().routed(), &cells.root().keeps(), claim)?;
            let registration = fulfillment_registered(&cells, &ful, &root).map_err(why("the registration"))?;
            let mut reads = Vec::new();
            for (leg, attempt) in self.precommit.legs().iter().zip(self.fulfillment.attempts()) {
                let cell = AttemptCell::new(&leg.vault_id, &leg.parent_root, attempt.attempt, &members, &set).map_err(why("an attempt cell"))?;
                let held = written(cell.routed(), &cell.keeps(), x)?;
                let r = attempt_resolution(&cell, &held).map_err(why("an attempt cell"))?;
                if r.exercise().is_none() {
                    return Err("an attempt cell holds no exercise of this key".into());
                }
                reads.push(r);
            }
            let exercise = recognize_exercise(x).ok_or("the position's own exercise is not recognized")?;
            let chains: Vec<VaultChain> = self.vaults.iter().map(|v| VaultChain::from_genesis(&v.accepted)).collect();
            let legs: Vec<LegReads<'_>> =
                reads.iter().zip(&chains).map(|(cell, chain)| LegReads { cell, chain: Some(chain), walk: None, parent_state: None }).collect();
            let conformance = self.conformance_evidence();
            let at_parent = TraderAtParent::Held(ResolvedParent {
                economic_position: self.precommit.position(),
                selected_root: *self.precommit.void_root(),
                named: *parent,
            });
            let facts = establish(&ExerciseReads {
                exercise: &exercise,
                registration: &registration,
                conformance: &conformance,
                evidence: &self.evidence,
                parent: Some(at_parent),
                legs: &legs,
                verdict: release_cells,
            })
            .map_err(why("not established"))?;
            Ok(Established::Facts(Box::new(facts)))
        }
    }

    /// Resolves T's conditional positions for a check of T's lineage: Core's own verdict over each position's public
    /// objects, for the position whose P and F derive the claim the walk holds at K_root(q).
    struct Resolver<'a>(Vec<&'a Case>);

    impl Resolver<'_> {
        fn case(&self, held: &SofiResolutionClaim) -> Result<&Case, PeerLineageFailure> {
            self.0
                .iter()
                .copied()
                .find(|c| derive::resolution_claim(&c.route.precommit, &c.route.fulfillment) == *held)
                .ok_or_else(|| PeerLineageFailure::Incomplete("no position whose P and F derive the claim held".into()))
        }

        fn facts(&self, c: &Case, parent: &ParentClaimRef) -> Result<Established, PeerLineageFailure> {
            c.route.established(&c.x, &c.claim, c.cells.as_ref(), parent).map_err(PeerLineageFailure::Incomplete)
        }
    }

    impl ConditionalPositionResolver for Resolver<'_> {
        fn resolve(
            &self,
            previous: &ValidatedEconomicRoot,
            parent: &ParentClaimRef,
            held: &SofiResolutionClaim,
        ) -> Result<(ValidatedEconomicRoot, AcceptedClaim), PeerLineageFailure> {
            let c = self.case(held)?;
            let a = advance_peer_resolved(previous, &c.route.precommit, &c.route.fulfillment, parent, &self.facts(c, parent)?)
                .map_err(|e| PeerLineageFailure::Invalid(format!("{e:?}")))?;
            Ok((a.root, a.claim))
        }

        fn replay(
            &self,
            previous: &ValidatedEconomicRoot,
            parent: &ParentClaimRef,
            held: &SofiResolutionClaim,
        ) -> Result<ResolvedAdvance, PeerLineageFailure> {
            let c = self.case(held)?;
            advance_own_replayed(previous, &c.route.precommit, &c.route.fulfillment, parent, &self.facts(c, parent)?)
                .map_err(|e| PeerLineageFailure::Invalid(format!("{e:?}")))
        }
    }

    /// No conditional position is resolved: a check from a state kept at q needs none.
    struct NoResolution;

    impl ConditionalPositionResolver for NoResolution {
        fn resolve(&self, _: &ValidatedEconomicRoot, _: &ParentClaimRef, _: &SofiResolutionClaim) -> Result<(ValidatedEconomicRoot, AcceptedClaim), PeerLineageFailure> {
            Err(PeerLineageFailure::Incomplete("no conditional position is resolved here".into()))
        }

        fn replay(&self, _: &ValidatedEconomicRoot, _: &ParentClaimRef, _: &SofiResolutionClaim) -> Result<ResolvedAdvance, PeerLineageFailure> {
            Err(PeerLineageFailure::Incomplete("no conditional position is resolved here".into()))
        }
    }

    /// What a receiver's check reads: the claims written to T's root cells and the objects published. Bytes only.
    #[derive(Default)]
    struct World {
        objects: BTreeMap<D32, Vec<u8>>,
        cells: Vec<(RootCell, Vec<u8>)>,
        policies: BTreeMap<D32, Vec<u8>>,
    }

    fn incomplete(why: impl Into<String>) -> PeerLineageFailure {
        PeerLineageFailure::Incomplete(why.into())
    }

    impl PeerEvidenceFetcher for World {
        fn register_key_values(&self, _: &D32, _: &D32, position: u64) -> Result<Vec<Vec<u8>>, PeerLineageFailure> {
            Err(incomplete(format!("this store answers routed cell reads only, not a key read at {position}")))
        }

        fn register_cell(&self, cell: &RootCell) -> Result<CellEvidence, PeerLineageFailure> {
            let (_, claim) = self.cells.iter().find(|(held, _)| held == cell).ok_or_else(|| incomplete("no claim was written to that root cell"))?;
            written(cell.routed(), &cell.keeps(), claim).map_err(incomplete)
        }

        fn origin_cell(&self, _: &dsm::offline_origin::OriginCell) -> Result<CellEvidence, PeerLineageFailure> {
            Err(incomplete("no such cell in this store"))
        }

        fn native_reserve_release(&self, _: &D32, generation: u64) -> Result<ReserveReleaseWin, PeerLineageFailure> {
            Err(incomplete(format!("no release of generation {generation} in this store")))
        }

        fn root_register_candidate_set(&self, network_id: &[u8]) -> Result<StorageSetMembers, PeerLineageFailure> {
            if network_id != NETWORK {
                return Err(incomplete("no register set for that network"));
            }
            members().map_err(incomplete)
        }

        fn immutable(&self, _: dsm::crypto::domain::TaggedHashDomain<'static>, addr: &D32) -> Result<Vec<u8>, PeerLineageFailure> {
            self.objects.get(addr).cloned().ok_or_else(|| incomplete("no object at that address"))
        }

        fn held_ek_step(&self, _: &D32, _: &D32) -> Result<Option<Vec<u8>>, PeerLineageFailure> {
            Ok(None)
        }

        fn anchored_policy_bytes(&self, policy_commit: &D32) -> Result<Vec<u8>, PeerLineageFailure> {
            self.policies.get(policy_commit).cloned().ok_or_else(|| incomplete("no policy anchored under that commit"))
        }
    }

    /// The receiver's kept states.
    struct Kept(Vec<KeptPeerState>);

    impl OfflineRecords for Kept {
        fn offline_account_below(&self, _: &D32, _: &D32, _: &D32, _: u64) -> Result<Option<PeerOfflineAccount>, PeerLineageFailure> {
            Ok(None)
        }
    }

    impl KeptPeerStates for Kept {
        fn kept_below(&self, genesis: &D32, device_id: &D32, position: u64) -> Result<Option<KeptPeerState>, PeerLineageFailure> {
            Ok(self.0.iter().filter(|k| k.genesis() == genesis && k.device_id() == device_id && k.economic_position() < position).max_by_key(|k| k.economic_position()).copied())
        }
    }

    /// T's leaf cache at its last row of `t_rows` (key, value, the state's bytes), replayed from the rows' witnesses.
    fn leaf_rows(f: &BTreeMap<String, Vec<u8>>, t_rows: &[&str], tg: &D32, dev: &D32) -> Result<Vec<dsm::economic::lineage::LeafRow>, String> {
        let mut cache: BTreeMap<D32, (D32, Vec<u8>)> = BTreeMap::new();
        for row in t_rows {
            let w = dsm::economic::decode::decode_transition_witness(f.get(&format!("{row}_witness")).ok_or("a witness")?).map_err(why("a witness"))?;
            for m in &w.mutations {
                let state = m.post_state.as_ref().or(m.pre_state.as_ref()).ok_or("a mutation of nothing")?;
                let key = state.leaf_key(tg, dev);
                match &m.post_state {
                    Some(post) => {
                        cache.insert(key, (post.leaf_value().map_err(why("a leaf value"))?, post.encode().map_err(why("a leaf's bytes"))?));
                    }
                    None => {
                        cache.remove(&key);
                    }
                }
            }
        }
        Ok(cache.into_iter().map(|(k, (v, b))| (k, v, b)).collect())
    }

    fn d32_of(f: &BTreeMap<String, Vec<u8>>, k: &str) -> Result<D32, String> {
        f.get(k).ok_or_else(|| format!("no {k}"))?.as_slice().try_into().map_err(|_| format!("{k} is not 32 bytes"))
    }

    /// The three positions Core realizes by T, rebuilt as their producers build them.
    fn cases() -> Result<Vec<Case>, String> {
        use dsm::sofi::computed::{match_resolution, start_resolution, ComputedCellRead, ComputedCells};
        use dsm::sofi::escrow::{assemble_verdict, sign_statement, verdict_cell_of, verdict_resolution, VerdictCell};
        use dsm::sofi::wire::EscrowKind;
        let (members, set) = (members()?, set_id()?);
        let mut out = Vec::new();

        // k_route by T over o4, o5 (`sofi_release_trader_routes_with_cores_verdicts`' ladder rows, rebuilt).
        let ot = kept_fields(include_bytes!("../vectors/sofi_route_trader.bin"))?;
        let gt = |k: &str| ot.get(k).cloned().ok_or_else(|| format!("the trader's vector has no {k}"));
        let era = dsm::core::token::token_state_manager::era_policy_commit();
        let mut tokens = vec![(era, Vec::new())];
        for k in 0..2 {
            let b = gt(&format!("token_policy{k}"))?;
            tokens.push((domain_hash_bytes(TAG_DSM_POLICY, &b), b));
        }
        tokens.sort();
        let position = |row: &str| -> Result<u64, String> { Ok(u64::from_be_bytes(gt(&format!("{row}_position_prev"))?.try_into().map_err(|_| "a position")?) + 1) };
        let reserves = |row: &str| -> Result<(u64, u64), String> {
            let preimage = VaultGenesisPreimage::decode(&gt(&format!("{row}_genesis_preimage"))?).map_err(why("a genesis preimage"))?;
            Ok((preimage.state.reserve_a, preimage.state.reserve_b))
        };
        let owner = RouteOwner {
            genesis: d32_of(&ot, "o4_genesis")?,
            device: d32_of(&ot, "o4_device")?,
            create: [position("o4")?, position("o5")?],
            tokens,
            reserves: [reserves("o4")?, reserves("o5")?],
        };
        const K_ROWS: &[&str] = &["t1", "t2", "t3", "t4"];
        let (tk, tgk, real_k) = real_trader(&ot, K_ROWS, &["o4", "o5"])?;
        let r = route_of(&tk, tgk, 1_000, RouteKind::Honest, &owner, Some(&real_k))?;
        let x = r.exercise()?.encode();
        let claim = r.claim()?;
        out.push(Case { name: "k_route", route: r, x, claim, cells: None, t_rows: K_ROWS, book: ot.clone() });

        // The releases over o7 (computed) and o8 (signed), P at T's position 7.
        let o = kept_fields(include_bytes!("../vectors/sofi_route_trader_escrow.bin"))?;
        const R_ROWS: &[&str] = &["t1", "t2", "t3", "t4", "t5", "t6", "t7"];
        let (t, tg, real) = real_trader(&o, R_ROWS, &["o7", "o8", "o9"])?;
        let duel = kept_fields(include_bytes!("../vectors/sofi_duel.bin"))?;
        let start = kept_fields(include_bytes!("../vectors/sofi_duel_start.bin"))?;
        let occupant = |row: &str| -> Result<Vec<u8>, String> {
            duel.get(&format!("{row}_bytes")).or_else(|| start.get(&format!("{row}_bytes"))).cloned().ok_or(format!("no duel row {row}"))
        };
        let registry = dsm_sdk::sdk::outcome_programs::registry();
        let (r, _) = release_route_of(&t, tg, &escrow_vault(&o, "o7")?, b"a-wins", Some(&real))?;
        let terms = r.vaults[0].accepted.computed().cloned().ok_or("a computed vault")?;
        let cc = ComputedCells::new(&terms, &members, &set).map_err(why("the computed cells"))?;
        let start_read = start_resolution(&cc, &written_read(cc.start_routed(), &cc.keeps_start(), &occupant("s_base")?)?).map_err(why("the start cell"))?;
        let match_read = match_resolution(&cc, &written_read(cc.match_routed(), &cc.keeps_match(registry), &occupant("e_equiv_b")?)?, registry).map_err(why("the match cell"))?;
        let read = EscrowCellRead::Computed(ComputedCellRead::of(start_read, Some(match_read)).map_err(why("the computed cells' read"))?);
        let x = r.exercise()?.encode();
        let claim = r.claim()?;
        out.push(Case { name: "r_a_wins", route: r, x, claim, cells: Some(read), t_rows: R_ROWS, book: o.clone() });

        let o8 = escrow_vault(&o, "o8")?;
        let EscrowKind::Signed(sterms) = EscrowKind::decode(&o8.terms).map_err(why("o8's terms"))? else {
            return Err("o8 holds no signed terms".into());
        };
        let k = verdict_cell_of(&sterms);
        let vcell = VerdictCell::new(&k, &members, &set).map_err(why("the verdict cell"))?;
        let (r, _) = release_route_of(&t, tg, &o8, b"a-win", Some(&real))?;
        let (signer, sk) = verdict_party(0xE1)?;
        let signature = sign_statement(&signer, &sk, &k, b"a-win").map_err(why("a signature"))?;
        let verdict = assemble_verdict(*sterms.external_commitment(), sterms.outcome_table(), b"a-win", vec![signature]).map_err(why("the verdict"))?;
        let read = EscrowCellRead::Signed(verdict_resolution(&vcell, &written_read(vcell.routed(), &vcell.keeps(), &verdict.encode())?).map_err(why("the verdict cell"))?);
        let x = r.exercise()?.encode();
        let claim = r.claim()?;
        out.push(Case { name: "s_a_win", route: r, x, claim, cells: Some(read), t_rows: R_ROWS, book: o });
        Ok(out)
    }

    /// The position each case's producer recorded: its exercise and claim byte for byte, its verdict `realized`.
    fn held_to_its_producer(c: &Case) -> Result<(), String> {
        let kept = match c.name {
            "k_route" => kept_fields(include_bytes!("../vectors/sofi_ladder_trader.bin"))?,
            _ => kept_fields(include_bytes!("../vectors/sofi_release_trader.bin"))?,
        };
        if c.name != "k_route" {
            if kept.get(&format!("{}_exercise", c.name)) != Some(&c.x) || kept.get(&format!("{}_claim", c.name)) != Some(&c.claim) {
                return Err(format!("{}: not the position sofi_release_trader.bin holds", c.name));
            }
            if kept.get(&format!("{}_verdict", c.name)).map(Vec::as_slice) != Some(&b"realized"[..]) {
                return Err(format!("{}: not realized", c.name));
            }
        }
        let (verdict, _) = c.route.verdict(&c.x, &c.claim, c.cells.as_ref())?;
        if verdict != "realized" {
            return Err(format!("{}: Core's verdict {verdict}", c.name));
        }
        Ok(())
    }

    #[test]
    fn t_pays_after_its_resolved_position_and_core_accepts_it() -> Result<(), String> {
        use dsm::core::bilateral_transaction_manager::compute_smt_key;
        use dsm::economic::admission::{dsm_economic_operation_id, dsm_operation_digest};
        use dsm::economic::authority_evidence::authority_evidence_addr;
        use dsm::economic::claim::{AdmissionSubstrate, EconomicAdmissionManifest};
        use dsm::economic::successor_evidence::{sign_dsm_successor_evidence, successor_evidence_addr};
        use dsm::economic::witness::EconomicTransitionWitness;
        use dsm::economic::write_set::{build_write_set, CreditSourceFacts, EconomicPreState};
        use dsm::common::domain_tags::TAG_DSM_ECONOMIC_TRANSITION_WITNESS_OBJ;
        use dsm::storage_object::immutable_inner;
        use dsm::types::device_state::relationship_chain_tip_v2;
        use dsm::types::operations::{TransactionMode, TransferTerms};
        use dsm::types::token_types::Balance;
        let cases = cases()?;
        let set = set_id()?;
        let members = members()?;
        let era = dsm::core::token::token_state_manager::era_policy_commit();
        let mut out = Vec::new();
        let mut names = Vec::new();
        for c in &cases {
            held_to_its_producer(c)?;
            let f = &c.book;
            let get = |k: &str| f.get(k).cloned().ok_or_else(|| format!("the trader's vector has no {k}"));
            let last = *c.t_rows.last().ok_or("no row of T")?;
            let (tg, dev) = (d32_of(f, &format!("{last}_genesis"))?, d32_of(f, &format!("{last}_device"))?);
            let p = c.route.precommit.position();
            let root_p = d32_of(f, &format!("{last}_root"))?;
            let claim_p = get(&format!("{last}_claim"))?;
            if u64::from_be_bytes(get(&format!("{last}_position_prev"))?.try_into().map_err(|_| "a position")?) + 1 != p || *c.route.precommit.void_root() != root_p {
                return Err(format!("{}: P is not at T's last row", c.name));
            }
            let named = ParentClaimRef::SingleRoot { claim_ref: derive::claim_ref(&claim_p) };
            if *c.route.precommit.parent_claim_ref() != named {
                return Err(format!("{}: P does not name T's claim at P", c.name));
            }
            let q = p + 1;

            // T resolves its own position by Core's resolution and takes the leaves it installs.
            let previous = ValidatedEconomicRoot::rehydrate_from_admitted_store(AdmittedEconomicPosition::SingleRoot {
                economic_position: p,
                economic_root: root_p,
                claim_ref: derive::claim_ref(&claim_p),
            })
            .map_err(why("T's root at P"))?;
            let est = c.route.established(&c.x, &c.claim, c.cells.as_ref(), &named)?;
            let own = advance_own_replayed(&previous, &c.route.precommit, &c.route.fulfillment, &named, &est).map_err(why("T's own resolution"))?;
            if own.resolution != Resolution::Realized || own.root.economic_root() != *c.route.precommit.realize_root() || own.root.economic_position() != q {
                return Err(format!("{}: T's resolution is not the realized root at q", c.name));
            }
            let rows = own.installed_leaves(leaf_rows(f, c.t_rows, &tg, &dev)?).map_err(why("the leaves q installs"))?;
            let mut tree = EconomicSmt::new();
            let mut balances = BTreeMap::new();
            for (key, value, ccb) in rows.rows() {
                tree.insert(*key, *value);
                if let EconomicLeafState::Balance(b) = dsm::economic::decode::decode_leaf_state(ccb).map_err(why("a leaf state"))? {
                    balances.insert(b.policy_commit, b.amount);
                }
            }
            let root_q = own.root.economic_root();
            if tree.root() != root_q {
                return Err(format!("{}: the installed leaves are not q's root", c.name));
            }

            // T pays O 1,000 of O's token below ERA at q + 1.
            let ot = kept_fields(include_bytes!("../vectors/sofi_route_trader.bin"))?;
            let below = (0..2)
                .map(|k| ot.get(&format!("token_policy{k}")).cloned().ok_or("a token policy"))
                .collect::<Result<Vec<_>, _>>()?
                .into_iter()
                .find(|b| domain_hash_bytes(TAG_DSM_POLICY, b) < era)
                .ok_or("no token below ERA")?;
            let below_commit = domain_hash_bytes(TAG_DSM_POLICY, &below);
            if balances.get(&below_commit).copied().unwrap_or(0) < PAID {
                return Err(format!("{}: T holds too little of the token below ERA after q", c.name));
            }
            let (og, odev) = (d32_of(f, "o4_genesis")?, d32_of(f, "o4_device")?);
            let wallet_seed = [0xA6u8; 64];
            let genesis = dsm::core::identity::genesis_v3::derive_genesis_v3_self_attested(
                &wallet_seed,
                NETWORK,
                0,
                0,
                3,
                &dsm::core::identity::genesis_v2::genesis_authority_policy_hash(),
            )
            .map_err(why("T's genesis"))?;
            let att = dsm::core::identity::genesis_v2::derive_atta(&wallet_seed, &genesis.g, 0);
            if genesis.g != tg || genesis.devid != dev || genesis.ak_public != get(&format!("{last}_ak"))? {
                return Err("T's identity is not its rows'".into());
            }
            let unsigned = Operation::Transfer {
                to_device_id: odev.to_vec(),
                to_genesis: og,
                amount: Balance::amount(PAID),
                policy_commit: below_commit,
                token_policy: below.clone(),
                terms_commitment: TransferTerms {
                    token_id: b"R".to_vec(),
                    nonce: vec![q as u8; 32],
                    mode: TransactionMode::Unilateral,
                    memo: String::new(),
                    salt: vec![0x5B; 32],
                }
                .commitment(),
                signature: Vec::new(),
                authority_policy: None,
            };
            let canonical = unsigned.to_bytes();
            let signed = Operation::decode_and_bind_signed(&canonical, &sphincs_sign(&genesis.ak_secret, &canonical).map_err(why("T signs"))?, &genesis.ak_public)
                .map_err(why("the transfer's signature binds"))?;
            let op_bytes = signed.to_bytes();
            let (rel_key, embedded_parent, entropy) = (compute_smt_key(&dev, &odev), [0xBA; 32], vec![0xB9; 32]);
            let successor = sign_dsm_successor_evidence(&rel_key, &embedded_parent, &odev, &op_bytes, &entropy, None, &tg, &dev, &genesis.ak_secret)
                .map_err(|e| format!("Core signs no successor evidence: {e}"))?;
            let c_plus = relationship_chain_tip_v2(&rel_key, &embedded_parent, &odev, &op_bytes, &entropy, None);
            let operation_id = dsm_economic_operation_id(&tg, &dev, &c_plus);
            let built = build_write_set(&signed, &tg, &dev, &operation_id, &EconomicPreState::new(&balances, q + 1), &mut tree, &CreditSourceFacts::None)
                .map_err(|e| format!("Core's producer builds no write set: {e:?}"))?;
            if built.pre_root != root_q {
                return Err(format!("{}: the payment does not start at q's root", c.name));
            }
            let witness = EconomicTransitionWitness::new(built.pre_root, built.post_root, operation_id, dsm_operation_digest(&op_bytes), built.mutations, built.credit_sources)
                .map_err(why("the witness"))?;
            let witness_bytes = witness.encode().map_err(why("the witness"))?;
            let witness_addr = immutable_inner(TAG_DSM_ECONOMIC_TRANSITION_WITNESS_OBJ, &witness_bytes);
            let authority = get(&format!("{last}_authority"))?;
            let authority_position = d32_of(f, &format!("{last}_authority_position"))?;
            let authority_addr = authority_evidence_addr(&authority);
            let successor_addr = successor_evidence_addr(&successor);
            let manifest = EconomicAdmissionManifest::new(
                authority_position,
                witness_addr,
                authority_addr,
                AdmissionSubstrate::DsmSuccessor { evidence_addr: successor_addr },
                witness.derived_provenance_index(),
            )
            .map_err(why("the manifest"))?;
            let manifest_bytes = manifest.encode().map_err(why("the manifest"))?;
            let manifest_addr = manifest.addr().map_err(why("the manifest's address"))?;
            let body = EconomicRootClaimBody::new(tg, dev, q + 1, built.post_root, manifest_addr, set, SIG_ALG, &genesis.ak_public, att).map_err(why("the claim body"))?;
            let claim = sign_economic_root_claim(&body, &genesis.ak_secret).map_err(why("the claim"))?;

            // Core's check from the state the receiver kept at P: q resolved by Core's verdict, then the payment.
            let mut world = World::default();
            world.objects.insert(witness_addr, witness_bytes.clone());
            world.objects.insert(manifest_addr, manifest_bytes.clone());
            world.objects.insert(authority_addr, authority.clone());
            world.objects.insert(successor_addr, successor.clone());
            world.policies.insert(below_commit, below.clone());
            world.cells.push((RootCell::new(&tg, &dev, q, &root_p, &members, &set).map_err(why("K_root(q)"))?, c.claim.clone()));
            world.cells.push((RootCell::new(&tg, &dev, q + 1, &root_q, &members, &set).map_err(why("K_root(q + 1)"))?, claim.clone()));
            let kept = Kept(vec![KeptPeerState::rehydrate_kept(tg, dev, p, root_p, named)]);
            let resolver = Resolver(vec![c]);
            let checked = validate_peer_step(&world, NETWORK, &tg, &dev, q + 1, &kept, &resolver).map_err(|e| format!("{}: Core refuses T's payment after q: {e}", c.name))?;
            let validated = checked.answer().validated_root();
            if validated.economic_position() != q + 1 || validated.economic_root() != built.post_root {
                return Err(format!("{}: Core validated another root", c.name));
            }
            let at_q = checked.kept_states().iter().find(|k| k.economic_position() == q).copied().ok_or("Core kept no state at q")?;
            let q_ref = derive::claim_ref(&derive::resolution_claim(&c.route.precommit, &c.route.fulfillment).encode());
            if *at_q.economic_root() != root_q || *at_q.accepted() != (ParentClaimRef::Conditional { fulfillment_id: derive::fulfillment_id(&c.route.fulfillment) }) {
                return Err(format!("{}: the state Core kept at q is not the resolution's ({:?})", c.name, at_q.accepted()));
            }
            // Without a resolution of q, Core does not take the payment from the state kept at P.
            let unresolved = match validate_peer_step(&world, NETWORK, &tg, &dev, q + 1, &kept, &NoResolution) {
                Ok(_) => return Err(format!("{}: Core took the payment with q unresolved", c.name)),
                Err(e) => format!("refused: {e}"),
            };
            if unresolved != format!("refused: peer lineage incomplete: at position {q}: no conditional position is resolved here") {
                return Err(format!("{}: Core's refusal with q unresolved: {unresolved}", c.name));
            }
            // From the state kept at q, the payment is one hop: no resolver is asked.
            let again = validate_peer_step(&world, NETWORK, &tg, &dev, q + 1, &Kept(vec![at_q]), &NoResolution)
                .map_err(|e| format!("{}: Core refuses the payment from its state kept at q: {e}", c.name))?;
            if again.answer().validated_root().economic_root() != built.post_root {
                return Err(format!("{}: Core validated another root from q", c.name));
            }
            println!("{}_pay: q {q} realized (root {}), payment at {} accepted from the state kept at P and at q", c.name, hex(&root_q), q + 1);

            let row = format!("{}_pay", c.name);
            let u64b = |v: u64| v.to_be_bytes().to_vec();
            let mut payee = og.to_vec();
            payee.extend_from_slice(&odev);
            for (k, v) in [
                ("kind", b"debit".to_vec()),
                ("verdict", b"accepted".to_vec()),
                ("genesis", tg.to_vec()),
                ("device", dev.to_vec()),
                ("position_prev", u64b(q)),
                ("root_prev", root_q.to_vec()),
                ("authority", authority),
                ("authority_position", authority_position.to_vec()),
                ("ak", genesis.ak_public.clone()),
                ("claim", claim),
                ("manifest", manifest_bytes),
                ("witness", witness_bytes),
                ("successor", successor),
                ("root", built.post_root.to_vec()),
                ("policy", below),
                ("policy_commit", below_commit.to_vec()),
                ("payee", payee),
                ("resolved_from", c.name.as_bytes().to_vec()),
                ("q_claim", c.claim.clone()),
                ("q_claim_id", q_ref.to_vec()),
                ("kept_position", u64b(p)),
                ("kept_root", root_p.to_vec()),
                ("verdict_unresolved", unresolved.into_bytes()),
            ] {
                put(&mut out, &format!("{row}_{k}"), &v);
            }
            names.push(row);
        }
        let mut all = Vec::new();
        put(&mut all, "network", NETWORK);
        put(&mut all, "storage_set_id", &set);
        put(&mut all, "rows", names.join(",").as_bytes());
        all.extend_from_slice(&out);
        kept_vector("sofi_after_resolved.bin", &all)
    }

    fn hex(d: &D32) -> String {
        d.iter().take(4).map(|b| format!("{b:02x}")).collect()
    }
}

/// The route layer (`route_chain.rs` 1131-1136, 390-400) over the pinned beta set: a verdict cell (`K_verdict`'s
/// namespace, a key and seed of the vector's own) holding a value, with the leader's earlier entries of that value at
/// position 1, seated at seat 1 and seated at a longer member id (`sofi_cell_capture::route_layer`). The recognizer is
/// Core's route rule (`recognized_copies`) over a value recognizer that knows the one value: the reading is about the
/// route, not the value. Kept as `vectors/sofi_cell_route_layer.bin` in the cell vectors' layout, row `route_layer`.
#[test]
fn sofi_cell_route_layer_with_cores_reading() -> Result<(), String> {
    use dsm::common::domain_tags::TAG_DSM_ESCROW_VERDICT_CELL;
    let key = domain_hash_bytes(TAG_DSM_POLICY, b"DSM/cell-vector/route-layer/key");
    let seed = domain_hash_bytes(TAG_DSM_POLICY, b"DSM/cell-vector/route-layer/seed");
    let cell = RoutedCell::new(TAG_DSM_ESCROW_VERDICT_CELL.source_bytes(), key, &seed, &members()?, &set_id()?).map_err(|e| format!("the cell: {e:?}"))?;
    let value = b"DSM/cell-vector/route-layer/value".to_vec();
    let keep = dsm::route_chain::recognized_copies(&cell, |v: &[u8]| v == value.as_slice());
    let captured = cells::route_layer(&cell, &keep, &value, cycle_one_parent_digest()?)?;
    kept_vector("sofi_cell_route_layer.bin", &cells_vector(&[("route_layer".to_string(), vec![captured])])?)
}

/// Copies at the signed verdict cell that Core's reader passes over for a deep refusal, one per reason
/// `verdict_authority` and `verdict_occupying` give (escrow.rs 152-227): each a value whose head is the verdict's own
/// (00 64), written at o6's K_verdict leader before `s_a_win`'s verdict (`vectors/sofi_release_signed.bin`), and Core's
/// `verdict_resolution` over that evidence holds `s_a_win`'s verdict Final with `passed_over` exactly that one reason:
/// - `does_not_decode`: `s_a_win`'s verdict bytes and one byte more (`DoesNotDecode`);
/// - `not_this_cell`: `s_a_win`'s verdict with Y's first byte flipped (`NotThisCell`);
/// - `outcome_not_in_table`: a verdict on `c-win`, no label of o6's table, by 0xE1 over m(c-win) (`OutcomeNotInTable`);
/// - `not_the_outcomes_signers`: `s_wrong_signer`'s verdict, `a-win` by 0xE3 (`NotTheOutcomesSigners`);
/// - `signature`: a verdict on `a-win` by 0xE1 signed over m(b-win) (`Signature`).
/// Kept as `vectors/sofi_verdict_passed_over.bin` in the cell vectors' layout (rows named for the reasons, readings
/// `honest` and `deep`), with each row's `{row}_refused` (the copy's value) and `{row}_passed_over` (Core's reason).
#[test]
fn sofi_verdict_passed_over_with_cores_reading() -> Result<(), String> {
    use dsm::sofi::escrow::{assemble_verdict, sign_statement, verdict_cell_of, verdict_occupying, verdict_resolution, VerdictCell, VerdictRefusal};
    use dsm::sofi::wire::{EscrowKind, EscrowVerdict};
    let kept = std::fs::read(format!("{}/vectors/sofi_route_owner_signed.bin", env!("CARGO_MANIFEST_DIR"))).map_err(why("the owner's vector"))?;
    let o = fields_of(&kept)?;
    let terms = o.get("o6_terms").cloned().ok_or("the owner's vector has no o6_terms")?;
    let EscrowKind::Signed(terms) = EscrowKind::decode(&terms).map_err(why("o6's terms"))? else {
        return Err("o6 holds no signed terms".into());
    };
    let k = verdict_cell_of(&terms);
    let cell = VerdictCell::new(&k, &members()?, &set_id()?).map_err(why("the verdict cell"))?;
    let (e1, sk1) = verdict_party(0xE1)?;
    let (e3, sk3) = verdict_party(0xE3)?;
    let y = *terms.external_commitment();
        let held = assemble_verdict(y, terms.outcome_table(), b"a-win", vec![sign_statement(&e1, &sk1, &k, b"a-win").map_err(why("a signature"))?]).map_err(why("the verdict"))?.encode();
    let mut long = held.clone();
    long.push(0);
    let mut y2 = y;
    y2[0] ^= 1;
    let other_cell = EscrowVerdict::new(y2, terms.outcome_table(), b"a-win", vec![sign_statement(&e1, &sk1, &k, b"a-win").map_err(why("a signature"))?]).map_err(why("a verdict"))?.encode();
    let not_in_table = EscrowVerdict::new(y, terms.outcome_table(), b"c-win", vec![sign_statement(&e1, &sk1, &k, b"c-win").map_err(why("a signature"))?]).map_err(why("a verdict"))?.encode();
    let wrong_signer = EscrowVerdict::new(y, terms.outcome_table(), b"a-win", vec![sign_statement(&e3, &sk3, &k, b"a-win").map_err(why("a signature"))?]).map_err(why("a verdict"))?.encode();
    let bad_signature = EscrowVerdict::new(y, terms.outcome_table(), b"a-win", vec![sign_statement(&e1, &sk1, &k, b"b-win").map_err(why("a signature"))?]).map_err(why("a verdict"))?.encode();
    let rows: [(&str, Vec<u8>, fn(&VerdictRefusal) -> bool); 5] = [
        ("does_not_decode", long, |r| matches!(r, VerdictRefusal::DoesNotDecode(_))),
        ("not_this_cell", other_cell, |r| matches!(r, VerdictRefusal::NotThisCell)),
        ("outcome_not_in_table", not_in_table, |r| matches!(r, VerdictRefusal::OutcomeNotInTable)),
        ("not_the_outcomes_signers", wrong_signer, |r| matches!(r, VerdictRefusal::NotTheOutcomesSigners)),
        ("signature", bad_signature, |r| matches!(r, VerdictRefusal::Signature(_))),
    ];
    let mut captured = Vec::new();
    let mut extra = Vec::new();
    for (name, refused, reason) in rows {
        if refused.get(..2) != Some(&[0x00, 0x64][..]) {
            return Err(format!("{name}: the copy's head is not the verdict's"));
        }
        let why_not = verdict_occupying(&refused, &k).err().ok_or_else(|| format!("{name}: Core accepts the copy"))?;
        if !reason(&why_not) {
            return Err(format!("{name}: Core refuses it otherwise ({why_not:?})"));
        }
        let seen = std::cell::RefCell::new(None);
        let check = |ev: &CellEvidence| -> Result<(), String> {
            let read = verdict_resolution(&cell, ev).map_err(|m| format!("Core's verdict reading is missing {m:?}"))?;
            if read.verdict().map(EscrowVerdict::encode) != Some(held.clone()) || read.passed_over().len() != 1 || !reason(&read.passed_over()[0]) {
                return Err(format!("Core reads the cell otherwise: passed over {:?}", read.passed_over()));
            }
            *seen.borrow_mut() = Some(format!("{:?}", read.passed_over()[0]));
            Ok(())
        };
        let c = cells::before_leader(cell.routed(), &cell.keeps(), &held, cycle_one_parent_digest()?, "deep", vec![leader_copy(cell.routed(), &refused).encode()], Some(&check))?;
        let passed = seen.into_inner().ok_or("no reading checked")?;
        eprintln!("VP {name:26} passed over: {passed}");
        extra.push((format!("{name}_refused"), refused));
        extra.push((format!("{name}_passed_over"), passed.into_bytes()));
        captured.push((name.to_string(), vec![c]));
    }
    let mut out = cells_vector(&captured)?;
    for (n, b) in &extra {
        put(&mut out, n, b);
    }
    kept_vector("sofi_verdict_passed_over.bin", &out)
}
