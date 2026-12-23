// SPDX-License-Identifier: MIT OR Apache-2.0

//! SoFi orchestration: one entry per route of SoFi §27, running the stages of
//! §28–§33 in order over the producers in `sofi_sdk`, the publication and
//! evidence acquisition in `sofi_publish` / `sofi_evidence`, and the
//! fulfillment, completion and resolution steps in `sofi_advance`.
//!
//! Producers assemble and publish; Core decides (§26). Nothing here interprets
//! a storage read, skips a Core check, or advances state other than through
//! the Core transition with Core's result unchanged. Every number a core
//! states — a hop's price, a vault's post state, `R_realize` — comes from the
//! Core function the verifier checks it with.

use std::collections::{BTreeMap, BTreeSet};

use dsm::ccb::state::{FeePolicy, MarketPolicy, ReleasePolicy};
use dsm::dlv::route_commit::{constant_product_output_classified, ConstantProductRefusal};
use dsm::economic::keys::balance_key;
use dsm::economic::lineage::{AdmittedEconomicPosition, ValidatedEconomicRoot};
use dsm::economic::state::{EconomicBalanceState, EconomicLeafState};
use dsm::economic::tree::{EconomicSmt, ABSENT_LEAF};
use dsm::economic::write_set::CreditSourceFacts;
use dsm::sofi::derive;
use dsm::sofi::frontier::VaultWitness;
use dsm::sofi::lineage::SetupNames;
use dsm::sofi::publication::{Publication, Signed, VaultPolicyClass};
use dsm::sofi::registration::{PairStanding, Registration};
use dsm::sofi::resolution::{VaultChain, WalkOutcome};
use dsm::sofi::conformance::{fulfillment_conformance, FulfillmentConformance};
use dsm::sofi::resolve::{
    AcceptedGeneses, Acquired, ExerciseObjects, LocalLeaves, SofiReads, VaultGenesis, Verifier,
    VerifierFailure, WALK_BUDGET,
};
use dsm::sofi::storage::Discovered;
use dsm::sofi::validation::{
    movement_shape, retire_vault_post, route_endpoints, swap_vault_post, Evidence, EvidenceNeeds,
    HopMovement, Policies, RouteShape, VaultTerms,
};
use dsm::sofi::wire::{
    next_attempt, next_position, CoreEntry, DlvCore, DlvPolicyFulfillmentBody, SettlementPreimage,
    SofiSetupBody, SwapHop, TraderCore, TraderFulfillmentBody, TraderPreBalance,
    TraderPrecommitBody, VaultGenesisPreimage, VaultStateLeaf, VAULT_STATUS_ACTIVE,
};
use dsm::types::device_state::{BalanceDelta, BalanceDirection};
use dsm::types::error::DsmError;

use crate::sdk::core_sdk::CoreSDK;
use crate::sdk::realized_records::{record_realized, Moved, Realized};
use crate::sdk::economic_admission_flow::{
    admitted_self_loop_operation, committed_network_id, producer_tree_and_pre_state,
    validated_root_or_activate, BuiltOn,
};
use crate::sdk::economic_registers::{resolve_peer, LiveRegisterResolver};
use crate::sdk::sofi_advance::{
    complete_fulfillment, complete_pending_fulfillment, fulfill, own_closure_objects,
    own_parent_claim, resolve_pending_position, Advanced, Completion, FulfillRequest, LegProofs,
};
use crate::sdk::sofi_reads::{
    local_leaves_of_validated, verifier_error, KeptReadings, LiveSofiReads, VerifierContext,
};
use crate::sdk::sofi_publish::{fetch_setup_for, publish, publish_all, publish_produced, Published};
use crate::sdk::sofi_relay::relay_fulfillment;
use crate::sdk::sofi_sdk::{
    build_fulfillment, build_setup, build_vault_create, check_draft, draft_close, draft_route,
    ToPublish, TraderContext, UncheckedDraft,
};
use crate::sdk::storage_set::StorageSet;
use crate::storage::client_db::{economic_lineage, sofi_vault_head};

type D32 = [u8; 32];

/// The signature algorithm of every SoFi object this device signs: its AK.
pub(crate) const SIGNATURE_ALG: u16 = dsm::ccb::genesis::sigalg::SPHINCS_PLUS_SPX256F;

/// How many times one route reads its position's resolution before it
/// reports `RetriesExhausted`: the network status, not a verdict.
pub const RESOLVE_ROUNDS: usize = 3;

/// How many attempt keys past the walk's first unresolved one a leg may
/// advance while earlier keys are held by exercises still in flight.
pub const ATTEMPT_ADVANCE: usize = 8;

/// `sofi.createVault` (§28). The beta market family (constant product, exact
/// input) and release family (the owner's full close) are fixed, so the
/// owner's choices are the pair, the reserves and the fee. The storage set is
/// the network's pinned set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CreateVaultIntent {
    /// `token_a < token_b`, bytewise: the market policy refuses any other
    /// order rather than swapping it.
    pub token_a_policy_commit: D32,
    pub token_b_policy_commit: D32,
    pub reserve_a: u64,
    pub reserve_b: u64,
    pub fee_bps: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultCreated {
    pub vault_id: D32,
    /// The owner's economic position whose transition carries the creation.
    pub position: u64,
}

/// A setup with one vault (§29), admitted ahead of the first operation
/// through it (Amendment S16).
#[derive(Debug, Clone, PartialEq, Eq)]
struct SetupIntent {
    vault_id: D32,
}

/// `sofi.findRoute` (§30): path search over walked heads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FindRouteIntent {
    pub token_in_policy_commit: D32,
    pub token_out_policy_commit: D32,
    pub amount_in: u64,
}

/// What `sofi.findRoute` searched (Amendment S16): every vault the two token
/// indexes name, or not every one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Search {
    /// Every candidate vault, and the head of each, was established.
    Complete,
    /// A candidate vault, or its head, was not established: a better route
    /// may run through it.
    Partial,
}

/// The best route over the vaults the search established, and how complete
/// the search was. An empty `hops` is no route among them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteFound {
    pub hops: Vec<Hop>,
    pub search: Search,
    /// What the route takes and gives as one operation; `None` for no route.
    pub ends: Option<RouteEnds>,
}

/// What a route takes and gives as one operation, by Core's one rule for a
/// chain's or a split's endpoints (Amendment S19): a chain gives its last
/// hop's output, a split the sum of its legs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouteEnds {
    pub shape: RouteShape,
    pub amount_in: u64,
    pub amount_out: u64,
}

/// One hop of a proposed route, priced at the vault's walked head. Carries no
/// authority.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hop {
    pub vault_id: D32,
    pub parent_root: D32,
    pub token_in_policy_commit: D32,
    pub token_out_policy_commit: D32,
    pub amount_in: u64,
    pub amount_out: u64,
}

/// `sofi.trade` and `sofi.route` (§31): one hop, or several through distinct
/// vaults in hop order, all or none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TradeIntent {
    pub vault_ids: Vec<D32>,
    pub token_in_policy_commit: D32,
    /// The token the trader asks for: the route must give it.
    pub token_out_policy_commit: D32,
    pub amount_in: u64,
    pub min_amount_out: u64,
}

/// `sofi.close` (§32).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloseIntent {
    pub vault_id: D32,
}

/// `sofi.relay` (§33).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayIntent {
    pub trader_genesis: D32,
    pub trader_device_id: D32,
    pub position: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Relayed {
    /// Cells whose write got its link at their route's leader: of the
    /// position pair's two, and of each leg key the exercise was carried to.
    /// A cell another value was first at is not counted.
    pub cells_written: u32,
}

/// Where a trade, route, close or resolve left the device's position.
/// Predicates are Valid or Invalid only; `RetriesExhausted` is the separate
/// network status: the predicates held, and the network retries ran out
/// before the position resolved (owner, 2026-09-23). Nothing is recorded for
/// it, and the device may try again.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PositionState {
    Realized,
    /// Nothing executed and no balance moved.
    Void,
    /// The predicates failed.
    Invalid,
    /// The predicates held; the network retries were exhausted.
    RetriesExhausted,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PositionOutcome {
    pub position: u64,
    pub state: PositionState,
}

pub(crate) fn refuse(what: impl std::fmt::Display) -> DsmError {
    DsmError::invalid_operation(format!("sofi: {what}"))
}

pub(crate) fn storage(what: &str, e: impl std::fmt::Display) -> DsmError {
    DsmError::storage(format!("sofi: {what}: {e}"), None::<std::io::Error>)
}

/// Sign `message` with this device's AK.
pub(crate) fn sign(message: &[u8]) -> Result<Vec<u8>, DsmError> {
    let secret_key = crate::sdk::signing_authority::current_secret_key()?;
    dsm::crypto::sphincs::sphincs_sign(&secret_key, message)
}

/// The published object must be `Stored`, read back from the members, before
/// anything is built on it.
/// The address `object` is stored at: its bytes under its namespace.
pub(crate) fn publication_addr(object: &Publication<'_>) -> Result<D32, DsmError> {
    let bytes = object.object_bytes().map_err(refuse)?;
    Ok(dsm::storage_object::immutable_addr(
        object.namespace(),
        &bytes,
    ))
}

pub(crate) fn require_stored(what: &str, published: &Published) -> Result<(), DsmError> {
    if published.stored {
        Ok(())
    } else {
        Err(storage(
            what,
            "not Stored yet: fewer than three members return the exact bytes; nothing advanced",
        ))
    }
}

/// This device's identity.
pub(crate) fn identity(core: &CoreSDK) -> Result<(D32, D32), DsmError> {
    let head = core
        .device_head()
        .ok_or_else(|| storage("device head", "none"))?;
    Ok((head.genesis_digest(), head.devid()))
}

// ── §28 Creating a vault ───────────────────────────────────────────────────

/// The committed policies of the tokens a vault creation funds, which the
/// creation carries (MR-SOFI-0311), each held or fetched and re-hashed to its
/// token. Core's own check is asked of them here, before anything is
/// published or signed: a token whose policy forbids it to move between
/// holders cannot be locked in a vault, and the owner learns that now rather
/// than from a refused admission. Core refuses the same creation in its write
/// set whatever this producer does.
pub(crate) async fn vault_funding_policies(
    set: &StorageSet,
    funded: &[D32],
) -> Result<Vec<Vec<u8>>, DsmError> {
    let mut carried = Vec::new();
    for commit in dsm::economic::write_set::carried_policy_commits(funded) {
        carried.push(
            crate::sdk::economic_registers::anchored_policy_bytes_async(set, &commit)
                .await
                .map_err(|e| storage("funded token policy", e))?,
        );
    }
    dsm::economic::write_set::funded_tokens_permitted(funded, &carried).map_err(refuse)?;
    Ok(carried)
}

/// §28: the owner's creation. The three policy objects and the genesis
/// preimage are published and read back `Stored` first: a genesis nobody's
/// creation carried is refused by `genesis_accepted`, so publishing first
/// asserts nothing, and it means the vault is findable — by its id and by
/// each of its two tokens (Amendment S16) — the moment it exists.
/// Then the creation runs through the Core transition, debiting both
/// reserves as one write set.
pub async fn create_vault(
    core: &CoreSDK,
    set: &StorageSet,
    intent: &CreateVaultIntent,
) -> Result<VaultCreated, DsmError> {
    let funding_policies = vault_funding_policies(
        set,
        &[intent.token_a_policy_commit, intent.token_b_policy_commit],
    )
    .await?;
    let created = create_vault_carrying(core, set, intent, funding_policies).await?;
    // The vault is open once anyone can verify it: a reader accepts its owner's creation position only through that
    // position's carry (DSM Amendment A47), so the creation returns once the carry is published and read back, by the
    // same check the next claim makes (DSM Amendment A50).
    crate::sdk::econ_proof::gate::parent_published(core, set, created.position + 1)
        .await
        .map_err(|why| storage("the vault's creation carry", why))?;
    Ok(created)
}

/// [`create_vault`] carrying `funding_policies` as the funded tokens'
/// committed policies. Core refuses the creation in its write set unless
/// they are exactly those policies and each lets its token be locked, so a
/// producer that skips [`vault_funding_policies`] meets the same refusal
/// there, before anything is debited.
pub(crate) async fn create_vault_carrying(
    core: &CoreSDK,
    set: &StorageSet,
    intent: &CreateVaultIntent,
    funding_policies: Vec<Vec<u8>>,
) -> Result<VaultCreated, DsmError> {
    let (genesis, device_id) = identity(core)?;
    let validated = validated_root_or_activate(core)?;
    let create_position = next_position(validated.economic_position()).map_err(refuse)?;
    // A creation the device cannot fund is refused before anything is
    // published: a genesis put under the vault's locator stays there, and a
    // creation refused at its debit left one behind beside the genesis of
    // the retry that followed (beta, 2026-12-04).
    let head = core
        .device_head()
        .ok_or_else(|| refuse("this device has no head to fund a vault from"))?;
    for (token, reserve) in [
        (&intent.token_a_policy_commit, intent.reserve_a),
        (&intent.token_b_policy_commit, intent.reserve_b),
    ] {
        let held = head.balance(token);
        if held < reserve {
            return Err(refuse(format!(
                "the vault's reserve of {reserve} of token {} is more than the {held} this \
                 device holds",
                crate::util::text_id::encode_base32_crockford(token)
            )));
        }
    }

    let pair = MarketPolicy::beta_constant_product(
        intent.token_a_policy_commit,
        intent.token_b_policy_commit,
    )
    .map_err(refuse)?;
    let market = pair.encode();
    let fee = FeePolicy::new(intent.fee_bps).map_err(refuse)?.encode();
    let release = ReleasePolicy::beta_owner_local_full_close().encode();
    let policies = [
        (VaultPolicyClass::Market, &market),
        (VaultPolicyClass::Fee, &fee),
        (VaultPolicyClass::Release, &release),
    ];
    // The genesis names each policy by its address, which its bytes fix: the
    // addresses are derived here, and the policies and the genesis that
    // names them are published together below, every one read back Stored
    // before the admission.
    let mut addresses = BTreeMap::new();
    for (class, bytes) in &policies {
        let publication = Publication::VaultPolicy {
            class: *class,
            bytes,
        };
        addresses.insert(class.class(), publication_addr(&publication)?);
    }
    let address = |class: u16| {
        addresses
            .get(&class)
            .copied()
            .ok_or_else(|| refuse("a vault policy was not published"))
    };
    let state = VaultStateLeaf {
        owner_genesis: genesis,
        owner_device_id: device_id,
        create_position,
        market_policy: address(dsm::ccb::class::MARKET_POLICY)?,
        fee_policy: address(dsm::ccb::class::FEE_POLICY)?,
        release_policy: address(dsm::ccb::class::RELEASE_POLICY)?,
        storage_set_id: set.id(),
        generation: 0,
        reserve_a: intent.reserve_a,
        reserve_b: intent.reserve_b,
        status: VAULT_STATUS_ACTIVE,
    };
    let preimage = VaultGenesisPreimage {
        owner_genesis: genesis,
        owner_device_id: device_id,
        create_position,
        state,
    };
    let produced = build_vault_create(&preimage, &market, funding_policies).map_err(refuse)?;
    // The genesis is indexed under its genesis locator and under each token
    // of its pair, so any trader finds it by the tokens it trades (Amendment
    // S16). None of the four objects waits on another's answer.
    let mut publications: Vec<Publication<'_>> = policies
        .iter()
        .map(|(class, bytes)| Publication::VaultPolicy {
            class: *class,
            bytes,
        })
        .collect();
    publications.push(Publication::VaultGenesis {
        preimage: &preimage,
        market: &pair,
    });
    let published =
        futures::future::try_join_all(publications.iter().map(|object| publish(set, object)))
            .await?;
    for (object, published) in publications.iter().zip(&published) {
        require_stored("vault object", published)?;
        if published.addr != publication_addr(object)? {
            return Err(refuse("a vault object was stored at another address"));
        }
    }

    let operation = produced
        .operation
        .clone()
        .with_signature(sign(produced.signs.bytes())?);
    let deltas = [
        BalanceDelta {
            policy_commit: intent.token_a_policy_commit,
            direction: BalanceDirection::Debit,
            amount: intent.reserve_a,
        },
        BalanceDelta {
            policy_commit: intent.token_b_policy_commit,
            direction: BalanceDirection::Debit,
            amount: intent.reserve_b,
        },
    ];
    // The genesis names `create_position`, the successor of the predecessor
    // it was built on: the admission is refused before the advance unless
    // that is still the predecessor this device stands on.
    let (outcome, admitted) = admitted_self_loop_operation(
        core,
        operation,
        &deltas,
        CreditSourceFacts::None,
        Vec::new(),
        None,
        Some(BuiltOn::of(&validated)),
    )
    .await?;
    let vault_id = preimage.vault_id();
    let moved: Vec<Moved> = deltas
        .iter()
        .map(|d| Moved {
            policy_commit: d.policy_commit,
            direction: d.direction,
            amount: d.amount,
        })
        .collect();
    record_realized(
        &outcome.new_device_state,
        Realized::VaultCreate,
        &vault_id,
        admitted.economic_position,
        &[vault_id],
        &moved,
    );
    Ok(VaultCreated {
        vault_id,
        position: admitted.economic_position,
    })
}

// ── §29 Setting up with a vault ────────────────────────────────────────────

/// The digest of the claim this device registered at its admitted position:
/// what a setup names as `claim_ref` (Amendment S9).
fn own_claim_ref(admitted: &AdmittedEconomicPosition) -> Result<D32, DsmError> {
    match admitted {
        AdmittedEconomicPosition::SingleRoot {
            economic_position, ..
        } => {
            let (.., bytes) = economic_lineage::get_frozen_root_claim(*economic_position)
                .map_err(|e| storage("frozen root claim", e))?
                .ok_or_else(|| {
                    refuse(format!(
                        "no claim of this device's own at position {economic_position}"
                    ))
                })?;
            Ok(derive::claim_ref(&bytes))
        }
        AdmittedEconomicPosition::ResolvedSofi { claim_ref, .. } => Ok(*claim_ref),
        AdmittedEconomicPosition::UnresolvedSofi {
            economic_position, ..
        } => Err(refuse(format!(
            "the admitted position {economic_position} is conditional and unresolved"
        ))),
    }
}

/// §29: the setup body is built against this device's validated predecessor,
/// published and read back `Stored`, then carried by the trader's transition,
/// which inserts `h⁰`. Run by [`set_up_with`] ahead of the first operation
/// through the vault (Amendment S16).
async fn setup(
    core: &CoreSDK,
    set: &StorageSet,
    intent: &SetupIntent,
    accepted: &AcceptedGeneses,
) -> Result<(), DsmError> {
    let (genesis, device_id) = identity(core)?;
    let admitted = economic_lineage::get_admitted()
        .map_err(|e| storage("load admitted", e))?
        .ok_or_else(|| {
            refuse("no admitted position: a setup names the claim registered at its position")
        })?;
    let validated = validated_root_or_activate(core)?;
    let ctx = VerifierContext::sharing(set, Some((genesis, device_id)), Some(&admitted), accepted)?;
    match ctx
        .verifier()
        .vault_genesis(&intent.vault_id)
        .map_err(verifier_error)?
    {
        VaultGenesis::Accepted(..) => {}
        VaultGenesis::NotPublished => {
            return Err(refuse(
                "no genesis the owner's creation carried is published",
            ))
        }
        VaultGenesis::OwnerUnresolved(why) => {
            return Err(refuse(format!(
                "the vault owner's lineage is unresolved: {why}"
            )))
        }
        VaultGenesis::Refused(why) => return Err(refuse(format!("vault genesis refused: {why}"))),
    }
    let (pre_tree, ..) = producer_tree_and_pre_state(&validated)?;
    let claim_ref = own_claim_ref(&admitted)?;
    let public_key = crate::sdk::signing_authority::current_public_key()?;
    let produced = build_setup(
        &validated,
        &pre_tree,
        &SetupNames {
            genesis,
            device_id,
            vault_id: intent.vault_id,
            claim_ref,
            signature_alg: SIGNATURE_ALG,
            claimant_public_key: &public_key,
        },
    )
    .map_err(refuse)?;
    let signature = sign(produced.signs.bytes())?;
    let setup_ref = match produced.publish.as_slice() {
        [ToPublish::Setup(body)] => derive::setup_ref(body),
        other => {
            return Err(refuse(format!(
                "a setup publishes its body alone, not {} objects",
                other.len()
            )))
        }
    };
    for published in publish_produced(set, &produced, &signature).await? {
        require_stored("setup", &published)?;
    }
    let operation = produced.operation.clone().with_signature(signature);
    // The setup is built against `validated`: the admission is refused
    // before the advance unless that is still the predecessor this device
    // stands on.
    let (outcome, admitted) = admitted_self_loop_operation(
        core,
        operation,
        &[],
        CreditSourceFacts::None,
        Vec::new(),
        None,
        Some(BuiltOn::of(&validated)),
    )
    .await?;
    record_realized(
        &outcome.new_device_state,
        Realized::Setup,
        &setup_ref,
        admitted.economic_position,
        &[intent.vault_id],
        &[],
    );
    Ok(())
}

// ── §30 Finding the head of a vault ────────────────────────────────────────

/// A vault at its walked head: the root the next hop is built on, its state,
/// this device's witness there — the state leaf and this device's
/// relationship leaf with their paths (SoFi Amendment S24) — and its terms: a
/// market's policies, or an escrow vault's terms (SoFi Amendment S21).
pub(crate) struct VaultAtHead {
    pub(crate) vault_id: D32,
    pub(crate) root: D32,
    pub(crate) state: VaultStateLeaf,
    pub(crate) witness: VaultWitness,
    pub(crate) terms: VaultTerms,
}

impl VaultAtHead {
    /// The market's policies; an escrow vault has no market to price by.
    fn market(&self) -> Result<&Policies, DsmError> {
        self.priced().market()
    }

    /// What pricing reads of this vault at its head.
    fn priced(&self) -> Priced<'_> {
        Priced {
            terms: &self.terms,
            state: &self.state,
        }
    }
}

/// What pricing reads of a vault: its terms and its state, at a head
/// witnessed for a trade, or as its newest proof record states it where a
/// route search orders its candidates ([`Estimated`]).
#[derive(Clone, Copy)]
struct Priced<'a> {
    terms: &'a VaultTerms,
    state: &'a VaultStateLeaf,
}

impl<'a> Priced<'a> {
    /// The market's policies; an escrow vault has no market to price by.
    fn market(&self) -> Result<&'a Policies, DsmError> {
        match self.terms {
            VaultTerms::Market(policies) => Ok(policies),
            VaultTerms::Escrow(..) | VaultTerms::Computed(..) => {
                Err(refuse("an escrow vault has no market"))
            }
        }
    }
}

/// What this device stands on: its identity, its validated predecessor and
/// the leaves that form it, and the conditional positions it resolved.
pub(crate) struct Standing {
    pub(crate) genesis: D32,
    pub(crate) device_id: D32,
    pub(crate) validated: ValidatedEconomicRoot,
    pub(crate) admitted: AdmittedEconomicPosition,
    pub(crate) local: LocalLeaves,
    pub(crate) tree: EconomicSmt,
    pub(crate) balances: BTreeMap<D32, u64>,
}

/// Stage 0 of §31: no pending position, and a resolved predecessor.
pub(crate) fn standing(core: &CoreSDK) -> Result<Standing, DsmError> {
    let head = core
        .device_head()
        .ok_or_else(|| storage("device head", "none"))?;
    if let Some(pending) = head.pending_economic_admission() {
        return Err(refuse(format!(
            "position {} is pending; resolve it before building the next one",
            pending.economic_position
        )));
    }
    let (genesis, device_id) = (head.genesis_digest(), head.devid());
    let validated = validated_root_or_activate(core)?;
    let admitted = economic_lineage::get_admitted()
        .map_err(|e| storage("load admitted", e))?
        .ok_or_else(|| refuse("no admitted position to build on"))?;
    let (tree, pre_state) = producer_tree_and_pre_state(&validated)?;
    let local = local_leaves_of_validated(&genesis, &device_id, &validated)?;
    Ok(Standing {
        genesis,
        device_id,
        validated,
        admitted,
        local,
        tree,
        balances: pre_state.balances,
    })
}

/// The terms `state` commits — a market's three policies, or an escrow
/// vault's terms — fetched by the addresses it names and decoded by Core,
/// which re-addresses each first.
///
/// The objects are content-addressed and none names another: they are read
/// at once, and an object once read `Stored` is kept by the process.
async fn vault_terms(set: &StorageSet, state: &VaultStateLeaf) -> Result<VaultTerms, DsmError> {
    let read = futures::future::try_join_all(EvidenceNeeds::policies_of(state).into_iter().map(
        |(class, addr)| async move {
            let bytes = crate::sdk::storage_io::read_stored_bytes_kept(set, &addr)
                .await?
                .ok_or_else(|| {
                    storage(
                        "vault policy",
                        format!("the class {class:#06x} object the vault commits is not Stored"),
                    )
                })?;
            Ok::<_, DsmError>((addr, bytes))
        },
    ))
    .await?;
    let objects: BTreeMap<_, _> = read.into_iter().collect();
    let evidence = Evidence::acquired(
        objects,
        BTreeMap::new(),
        BTreeMap::new(),
        BTreeMap::new(),
        BTreeMap::new(),
    );
    VaultTerms::resolve(&evidence, state).map_err(|refusal| refuse(format!("{refusal:?}")))
}

/// `vault_id` at its head, witnessed there: its newest proof record, Core
/// verified, and the consumption that record's trade made, judged from its
/// parent, with any generation after it (owner ruling 2026-11-22).
pub(crate) async fn vault_at_head(
    set: &StorageSet,
    verifier: &Verifier<'_, LiveSofiReads<'_>>,
    vault_id: &D32,
) -> Result<(VaultAtHead, VaultChain), DsmError> {
    let chain = tokio::task::block_in_place(|| verifier.chain(vault_id)).map_err(verifier_error)?;
    // The chain names every generation of this device's record it replaced
    // with what Core established (MR-DSM-0331): never silent, and never a
    // verdict on the vault.
    match verifier
        .replaced_records()
        .map_err(verifier_error)?
        .as_slice()
    {
        [] => {}
        replaced => log::warn!(
            "[sofi flow] {}: the chain replaced {} contradicted generation(s) of this \
             device's record: {}",
            crate::util::text_id::encode_base32_crockford(&vault_id[..5]),
            replaced.len(),
            replaced
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("; ")
        ),
    }
    head_of(set, verifier, vault_id, chain).await
}

/// Each of `vault_ids`' chains, established at once, in the order given. A
/// vault's chain reads its newest proof record and its own cells, and needs
/// nothing another vault's finds first, so each runs on a thread of its own
/// over the one verifier: the reads it keeps are shared, and each read blocks
/// only its own vault.
async fn chains_at_once(
    verifier: &Verifier<'_, LiveSofiReads<'_>>,
    vault_ids: &[D32],
) -> Vec<Result<VaultChain, DsmError>> {
    at_once(vault_ids, |vault_id| {
        verifier.chain(vault_id).map_err(verifier_error)
    })
}

/// `call` on each of `items` at once, in the order given: each on a thread
/// of its own, for calls that block on their reads, so each read blocks only
/// its own item. A call that panicked panics here, as it would have in line.
fn at_once<T: Sync, R: Send>(items: &[T], call: impl Fn(&T) -> R + Sync) -> Vec<R> {
    tokio::task::block_in_place(|| {
        std::thread::scope(|scope| {
            let call = &call;
            let calls: Vec<_> = items
                .iter()
                .map(|item| scope.spawn(move || call(item)))
                .collect();
            calls
                .into_iter()
                .map(|call| match call.join() {
                    Ok(answer) => answer,
                    Err(panic) => std::panic::resume_unwind(panic),
                })
                .collect()
        })
    })
}

/// Each of `vault_ids` at its walked head, in the order given: the chains
/// walked at once ([`chains_at_once`]), then each head's leaves and terms
/// taken at once. A vault's walk and head need nothing another vault's find
/// first, and nothing here writes to storage.
async fn heads_at_once(
    set: &StorageSet,
    verifier: &Verifier<'_, LiveSofiReads<'_>>,
    vault_ids: &[D32],
) -> Vec<Result<(VaultAtHead, VaultChain), DsmError>> {
    let chains = chains_at_once(verifier, vault_ids).await;
    futures::future::join_all(
        vault_ids
            .iter()
            .zip(chains)
            .map(|(vault_id, chain)| async move { head_of(set, verifier, vault_id, chain?).await }),
    )
    .await
}

/// Vault heads walked at once at most, where the list is as long as what was
/// published makes it.
const HEADS_AT_ONCE: usize = 16;

/// [`heads_at_once`] over a list of any length — the vaults bound to a cell,
/// the vaults a wallet created — [`HEADS_AT_ONCE`] at a time, in the order
/// given. One at a time, each vault of the list cost its whole walk before
/// the next began.
pub(crate) async fn heads_in_turns(
    set: &StorageSet,
    verifier: &Verifier<'_, LiveSofiReads<'_>>,
    vault_ids: &[D32],
) -> Vec<Result<(VaultAtHead, VaultChain), DsmError>> {
    let mut heads = Vec::with_capacity(vault_ids.len());
    for chunk in vault_ids.chunks(HEADS_AT_ONCE) {
        heads.extend(heads_at_once(set, verifier, chunk).await);
    }
    heads
}

/// `vault_id` at the head of its walked `chain`, witnessed for this device.
pub(crate) async fn head_of(
    set: &StorageSet,
    verifier: &Verifier<'_, LiveSofiReads<'_>>,
    vault_id: &D32,
    chain: VaultChain,
) -> Result<(VaultAtHead, VaultChain), DsmError> {
    if let Some(why) =
        sofi_vault_head::quarantined(vault_id).map_err(|e| storage("vault quarantine", e))?
    {
        return Err(refuse(format!("the vault is quarantined: {why}")));
    }
    // A walk that stopped where what it read did not decide the next
    // generation has not reached the vault's head: its last generation is
    // not the head, and is never read as one (MR-DSM-0331). A network
    // status: the caller asks again.
    if let Some(why) = chain.not_complete() {
        return Err(storage(
            "vault walk",
            format!("not complete yet, retry: {why}"),
        ));
    }
    let (.., root) = chain
        .head()
        .ok_or_else(|| refuse("no head of this vault is established"))?;
    let own = verifier.reads.own().ok_or_else(|| {
        refuse("a vault's head is witnessed for a trader, and this context is none")
    })?;
    let witness = head_witness(verifier, vault_id, &chain, own)?;
    let state = witness.state().clone();
    let terms = vault_terms(set, &state).await?;
    Ok((
        VaultAtHead {
            vault_id: *vault_id,
            root,
            state,
            witness,
            terms,
        },
        chain,
    ))
}

/// `vault_id`'s whole tree at `generation`, its state, and its relationship
/// leaves by key: this device's record, which Core binds leaf by leaf and
/// refuses unless it recomputes the root recorded there
/// (`sofi::frontier::vault_tree_at`). `None` when the record does not
/// recompute that root: this device did not see every leaf.
fn tree_at(
    vault_id: &D32,
    generation: u64,
    root: &D32,
) -> Result<Option<dsm::sofi::frontier::VaultTree>, DsmError> {
    let rows: Vec<(D32, D32, Vec<u8>)> = sofi_vault_head::leaf_rows(vault_id, generation)
        .map_err(|e| storage("vault leaves", e))?
        .into_iter()
        .map(|(key, value, _, preimage)| (key, value, preimage))
        .collect();
    match dsm::sofi::frontier::vault_tree_at(vault_id, root, &rows) {
        Ok(tree) => Ok(Some(tree)),
        Err(dsm::sofi::frontier::VaultTreeError::DoesNotRecomputeTheRoot { .. }) => Ok(None),
        Err(e) => Err(storage("vault tree", e)),
    }
}

/// This device's witness of `vault_id` at the head of `chain`: the one it
/// recorded and advanced to that head; at the genesis, the genesis's; or,
/// where this device holds the whole tree at the head (it walked every
/// generation), one stated from that tree. Each is checked by Core against
/// the chain's head before it is stood on, and kept, so the generations
/// recorded next advance it.
fn head_witness(
    verifier: &Verifier<'_, LiveSofiReads<'_>>,
    vault_id: &D32,
    chain: &VaultChain,
    own: (D32, D32),
) -> Result<VaultWitness, DsmError> {
    let (generation, root) = chain
        .head()
        .ok_or_else(|| refuse("no head of this vault is established"))?;
    let recorded = sofi_vault_head::witness(vault_id).map_err(|e| storage("vault witness", e))?;
    let witness = match recorded {
        Some(held)
            if held.generation == generation
                && held.root == root
                && (held.trader_genesis, held.trader_device_id) == own =>
        {
            match VaultWitness::recorded(chain, vault_id, &held.witness, own.0, own.1) {
                Ok(witness) => witness,
                Err(refused) => {
                    // This device's witness at the head it recorded does not
                    // fold to that head: two of its own conclusions disagree.
                    let why =
                        format!("the recorded witness at the head does not fold to it: {refused}");
                    sofi_vault_head::quarantine(vault_id, &why)
                        .map_err(|e| storage("vault quarantine", e))?;
                    return Err(refuse(why));
                }
            }
        }
        _ if generation == 0 => {
            let accepted = match verifier.vault_genesis(vault_id).map_err(verifier_error)? {
                VaultGenesis::Accepted(accepted) => accepted,
                VaultGenesis::NotPublished => {
                    return Err(refuse(
                        "no genesis the owner's creation carried is published",
                    ))
                }
                VaultGenesis::OwnerUnresolved(why) => {
                    return Err(refuse(format!(
                        "the vault owner's lineage is unresolved: {why}"
                    )))
                }
                VaultGenesis::Refused(why) => {
                    return Err(refuse(format!("vault genesis refused: {why}")))
                }
            };
            VaultWitness::at_genesis(&accepted, own.0, own.1).map_err(refuse)?
        }
        _ => {
            let whole = tree_at(vault_id, generation, &root)?.ok_or_else(|| {
                refuse("this device holds no witness of the vault's head, and not its whole tree")
            })?;
            let rel_key = derive::relationship_key(&own.0, &own.1, vault_id);
            let wire = dsm::sofi::frontier::witness_from_tree(
                &whole.tree,
                vault_id,
                &whole.state,
                whole.relationships.get(&rel_key).copied(),
                &own.0,
                &own.1,
            );
            VaultWitness::recorded(chain, vault_id, &wire, own.0, own.1).map_err(refuse)?
        }
    };
    sofi_vault_head::put_witness(&witness).map_err(|e| storage("vault witness", e))?;
    Ok(witness)
}

impl Standing {
    /// This device as the verifier: its identity and the position it
    /// resolved itself, over the pinned set.
    pub(crate) fn context<'a>(
        &'a self,
        set: &'a StorageSet,
        accepted: &AcceptedGeneses,
    ) -> Result<VerifierContext<'a>, DsmError> {
        self.context_kept(set, accepted, &KeptReadings::default())
    }

    /// [`Self::context`], keeping what it reads in `kept`, which the other
    /// contexts of the same operation share.
    pub(crate) fn context_kept<'a>(
        &'a self,
        set: &'a StorageSet,
        accepted: &AcceptedGeneses,
        kept: &KeptReadings,
    ) -> Result<VerifierContext<'a>, DsmError> {
        VerifierContext::sharing_kept(
            set,
            Some((self.genesis, self.device_id)),
            Some(&self.admitted),
            accepted,
            kept,
        )
    }
}

/// The other token of a vault's pair, and whether `token_in` is its `a`. An
/// escrow vault has no pair, and trades nothing.
fn other_token(terms: &VaultTerms, token_in: &D32) -> Option<(D32, bool)> {
    let VaultTerms::Market(policies) = terms else {
        return None;
    };
    let (a, b) = (*policies.market.token_a(), *policies.market.token_b());
    if *token_in == a {
        Some((b, true))
    } else if *token_in == b {
        Some((a, false))
    } else {
        None
    }
}

/// What a vault's head gives for `amount_in` of `token_in`: the other token
/// of its pair, and the amount the one constant-product arithmetic prices.
fn quote(
    vault: Priced<'_>,
    token_in: &D32,
    amount_in: u64,
    index: usize,
) -> Result<(D32, u64), DsmError> {
    // A vault without a market prices nothing, whatever token is offered.
    let fee_bps = vault.market()?.fee.fee_bps();
    let (token_out, in_is_a) = other_token(vault.terms, token_in)
        .ok_or_else(|| refuse(format!("hop {index}: the vault does not trade that token")))?;
    let (reserve_in, reserve_out) = if in_is_a {
        (vault.state.reserve_a, vault.state.reserve_b)
    } else {
        (vault.state.reserve_b, vault.state.reserve_a)
    };
    let amount_out =
        constant_product_output_classified(amount_in, reserve_in, reserve_out, fee_bps)
            .map_err(|e| refuse(format!("hop {index}: {e:?}")))?;
    Ok((token_out, amount_out))
}

/// One hop priced at a vault's head, naming this device's setup with it, and
/// the post state Core computes from it.
pub(crate) fn price_hop(
    vault: &VaultAtHead,
    token_in: D32,
    amount_in: u64,
    setup_ref: D32,
    index: usize,
) -> Result<(SwapHop, VaultStateLeaf), DsmError> {
    let (token_out, amount_out) = quote(vault.priced(), &token_in, amount_in, index)?;
    let hop = SwapHop {
        vault_id: vault.vault_id,
        parent_root: vault.root,
        setup_ref,
        token_in,
        amount_in,
        token_out,
        amount_out,
    };
    let post = swap_vault_post(&vault.state, vault.market()?, &hop, index)
        .map_err(|refusal| refuse(format!("hop {index}: {refusal:?}")))?;
    Ok((hop, post))
}

/// One hop as planned at its vault's head: what goes in and what comes out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Planned {
    token_in: D32,
    amount_in: u64,
    token_out: D32,
    amount_out: u64,
}

impl Planned {
    fn movement(&self) -> HopMovement {
        (
            self.token_in,
            self.amount_in,
            self.token_out,
            self.amount_out,
        )
    }
}

/// What `vault` gives for `amount_in` of `token_in` at its head: `None` for
/// an amount too small to move it. Any other refusal is an error.
fn leg_out(vault: Priced<'_>, token_in: &D32, amount_in: u64) -> Result<Option<u64>, DsmError> {
    let fee_bps = vault.market()?.fee.fee_bps();
    let (_, in_is_a) = other_token(vault.terms, token_in)
        .ok_or_else(|| refuse("the vault does not trade that token"))?;
    let (reserve_in, reserve_out) = if in_is_a {
        (vault.state.reserve_a, vault.state.reserve_b)
    } else {
        (vault.state.reserve_b, vault.state.reserve_a)
    };
    match constant_product_output_classified(amount_in, reserve_in, reserve_out, fee_bps) {
        Ok(out) => Ok(Some(out)),
        Err(ConstantProductRefusal::OutputZero) => Ok(None),
        Err(other) => Err(refuse(other.as_str())),
    }
}

/// The least input in `1..=max` that `vault` prices, by bisection: a larger
/// input never gives less.
fn least_priced(vault: Priced<'_>, token_in: &D32, max: u64) -> Result<Option<u64>, DsmError> {
    if leg_out(vault, token_in, max)?.is_none() {
        return Ok(None);
    }
    let (mut lo, mut hi) = (1u64, max);
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        match leg_out(vault, token_in, mid)? {
            Some(..) => hi = mid,
            None => lo = mid + 1,
        }
    }
    Ok(Some(lo))
}

/// The split of `amount_in` of `token_in` across `one` and `two`, which both
/// trade it for `token_out`, that gives the most (Amendment S19): each leg
/// priced at its own vault's head, the share searched over the inputs both
/// legs price. `None` when no split prices both legs.
fn plan_split(
    one: Priced<'_>,
    two: Priced<'_>,
    token_in: D32,
    token_out: D32,
    amount_in: u64,
) -> Result<Option<[Planned; 2]>, DsmError> {
    if amount_in < 2 {
        return Ok(None);
    }
    let (Some(least_one), Some(least_two)) = (
        least_priced(one, &token_in, amount_in - 1)?,
        least_priced(two, &token_in, amount_in - 1)?,
    ) else {
        return Ok(None);
    };
    let (mut lo, mut hi) = (least_one, amount_in - least_two);
    if lo > hi {
        return Ok(None);
    }
    let legs = |x: u64| -> Result<(u64, u64), DsmError> {
        let first = leg_out(one, &token_in, x)?
            .ok_or_else(|| refuse("a split leg below the first vault's least price"))?;
        let second = leg_out(two, &token_in, amount_in - x)?
            .ok_or_else(|| refuse("a split leg below the second vault's least price"))?;
        Ok((first, second))
    };
    let total = |x: u64| -> Result<u64, DsmError> {
        let (first, second) = legs(x)?;
        first
            .checked_add(second)
            .ok_or_else(|| refuse("a split's output overflows"))
    };
    // The total is concave in the share, up to the price's floor: narrow
    // by thirds, then take the best of what is left.
    while hi - lo > 2 {
        let m1 = lo + (hi - lo) / 3;
        let m2 = hi - (hi - lo) / 3;
        if total(m1)? < total(m2)? {
            lo = m1 + 1;
        } else {
            hi = m2;
        }
    }
    let mut best = (lo, total(lo)?);
    for x in lo + 1..=hi {
        let t = total(x)?;
        if t > best.1 {
            best = (x, t);
        }
    }
    let (first, second) = legs(best.0)?;
    Ok(Some([
        Planned {
            token_in,
            amount_in: best.0,
            token_out,
            amount_out: first,
        },
        Planned {
            token_in,
            amount_in: amount_in - best.0,
            token_out,
            amount_out: second,
        },
    ]))
}

/// The hops through `vaults` in order, each feeding the next.
fn plan_chain(
    vaults: &[Priced<'_>],
    token_in: D32,
    amount_in: u64,
) -> Result<Vec<Planned>, DsmError> {
    let mut token = token_in;
    let mut amount = amount_in;
    let mut out = Vec::with_capacity(vaults.len());
    for (index, vault) in vaults.iter().enumerate() {
        let (token_out, amount_out) = quote(*vault, &token, amount, index)?;
        out.push(Planned {
            token_in: token,
            amount_in: amount,
            token_out,
            amount_out,
        });
        token = token_out;
        amount = amount_out;
    }
    Ok(out)
}

/// A route through `vaults` at their heads (Amendment S19): split across
/// them when there are two and both trade `token_in` for the same token,
/// chained otherwise.
fn plan(vaults: &[Priced<'_>], token_in: D32, amount_in: u64) -> Result<Vec<Planned>, DsmError> {
    if let [one, two] = vaults {
        if let (Some((a, ..)), Some((b, ..))) = (
            other_token(one.terms, &token_in),
            other_token(two.terms, &token_in),
        ) {
            if a == b {
                return plan_split(*one, *two, token_in, a, amount_in)?
                    .map(Vec::from)
                    .ok_or_else(|| refuse("the amount does not split across the two vaults"));
            }
        }
    }
    plan_chain(vaults, token_in, amount_in)
}

/// What a planned route gives the trader: its output token and amount, by
/// Core's one rule for a chain's or a split's endpoints.
fn planned_out(planned: &[Planned]) -> Result<(D32, u64), DsmError> {
    let movements: Vec<HopMovement> = planned.iter().map(Planned::movement).collect();
    let (.., token_out, exact_out) =
        route_endpoints(&movements).map_err(|why| refuse(format!("{why:?}")))?;
    Ok((token_out, exact_out))
}

/// [`RouteEnds`] of a proposed route; `None` for no hops.
fn route_ends(hops: &[Hop]) -> Result<Option<RouteEnds>, DsmError> {
    let movements: Vec<HopMovement> = hops
        .iter()
        .map(|h| {
            (
                h.token_in_policy_commit,
                h.amount_in,
                h.token_out_policy_commit,
                h.amount_out,
            )
        })
        .collect();
    let Some(shape) = movement_shape(&movements) else {
        return Ok(None);
    };
    let (_, amount_in, _, amount_out) =
        route_endpoints(&movements).map_err(|why| refuse(format!("{why:?}")))?;
    Ok(Some(RouteEnds {
        shape,
        amount_in,
        amount_out,
    }))
}

/// Geneses accepted at once.
const GENESES_AT_ONCE: usize = 16;

/// What accepting vaults' geneses ahead came to: a report only. What a vault
/// of a cell is, is decided by `vaults_of_cell`.
pub(crate) struct AcceptedAhead {
    candidates: usize,
    accepted: usize,
    not_accepted: Vec<String>,
}

impl core::fmt::Display for AcceptedAhead {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(
            f,
            "{} candidate vaults, {} geneses accepted at once, {} not",
            self.candidates,
            self.accepted,
            self.not_accepted.len()
        )?;
        if let Some(first) = self.not_accepted.first() {
            write!(f, " (first: {first})")?;
        }
        Ok(())
    }
}

/// Accept the genesis of every vault published under `verdict_cell`'s
/// locator at once ([`geneses_ahead`]), so `vaults_of_cell` finds each one
/// already accepted for this operation. Call from a thread that may block.
pub(crate) fn accept_cell_ahead(
    verifier: &Verifier<'_, LiveSofiReads<'_>>,
    verdict_cell: &D32,
) -> AcceptedAhead {
    use dsm::sofi::resolve::SofiReads as _;
    match verifier.reads.escrow_cell_candidates(verdict_cell) {
        Ok(Discovered::Complete(found) | Discovered::Partial(found)) => {
            let mut vault_ids: Vec<D32> = Vec::with_capacity(found.len());
            for vault_id in found {
                if !vault_ids.contains(&vault_id) {
                    vault_ids.push(vault_id);
                }
            }
            geneses_ahead(verifier, &vault_ids)
        }
        Err(failure) => AcceptedAhead {
            candidates: 0,
            accepted: 0,
            not_accepted: vec![format!("the cell index: {failure}")],
        },
    }
}

/// Accept the genesis of each of `vault_ids` at once, [`GENESES_AT_ONCE`] at
/// a time, through the verifier's own `vault_genesis`, which keeps each one
/// it accepts for the rest of the operation. Nothing is decided here: what
/// asks for a vault's genesis next asks the verifier, and finds it kept.
/// Call from a thread that may block.
pub(crate) fn geneses_ahead(
    verifier: &Verifier<'_, LiveSofiReads<'_>>,
    vault_ids: &[D32],
) -> AcceptedAhead {
    let mut report = AcceptedAhead {
        candidates: vault_ids.len(),
        accepted: 0,
        not_accepted: Vec::new(),
    };
    for chunk in vault_ids.chunks(GENESES_AT_ONCE) {
        let outcomes: Vec<Result<VaultGenesis, String>> = std::thread::scope(|scope| {
            let handles: Vec<_> = chunk
                .iter()
                .map(|vault_id| {
                    scope.spawn(move || {
                        verifier
                            .vault_genesis(vault_id)
                            .map_err(|failure| failure.to_string())
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|handle| match handle.join() {
                    Ok(outcome) => outcome,
                    Err(panic) => std::panic::resume_unwind(panic),
                })
                .collect()
        });
        for outcome in outcomes {
            match outcome {
                Ok(VaultGenesis::Accepted(..)) => report.accepted += 1,
                Ok(VaultGenesis::NotPublished) => report.not_accepted.push("not published".into()),
                Ok(VaultGenesis::OwnerUnresolved(why) | VaultGenesis::Refused(why)) => {
                    report.not_accepted.push(why)
                }
                Err(why) => report.not_accepted.push(why),
            }
        }
    }
    report
}

/// How far below the best quote, in basis points, a route still counts as
/// near-equal to it. CLIENT POLICY, never validity: a route is valid or not
/// whatever this says. Wider spreads trades across more of a pair's vaults
/// (fewer races for one vault's key) at the cost of up to this much output;
/// tune it from the measured collision rate against the output given up.
pub(crate) const ROUTE_TOLERANCE_BPS: u64 = 300;

/// The order a search tries its routes in, each `(output, vault ids in hop
/// order)` as ranked (client policy): first those within
/// [`ROUTE_TOLERANCE_BPS`] of the best output, by the fewest legs, then the
/// order the trader's own identity gives the routes' vaults —
/// `H(DSM/sofi/route-lane/v1; G ‖ DevID ‖ sorted vault ids)` — then the
/// lowest vault ids; then every other route, the most output first.
/// Deterministic: the same candidates give one trader the same order, and
/// different traders different vaults of a pair, so small trades spread
/// across the pair's vaults instead of piling into the first; a split comes
/// first only when it beats every single vault by more than the tolerance.
fn route_order(routes: &[(u64, Vec<D32>)], trader: (&D32, &D32)) -> Vec<usize> {
    let Some(best) = routes.iter().map(|(out, ..)| *out).max() else {
        return Vec::new();
    };
    let floor = u128::from(best) * u128::from(10_000 - ROUTE_TOLERANCE_BPS);
    let lane = |vaults: &[D32]| {
        let mut sorted = vaults.to_vec();
        sorted.sort();
        let mut h = dsm::crypto::blake3::dsm_domain_hasher(
            dsm::common::domain_tags::TAG_DSM_SOFI_ROUTE_LANE,
        );
        h.update(trader.0);
        h.update(trader.1);
        for vault in &sorted {
            h.update(vault);
        }
        (vaults.len(), *h.finalize().as_bytes(), sorted)
    };
    let (mut near, mut far): (Vec<usize>, Vec<usize>) =
        (0..routes.len()).partition(|index| u128::from(routes[*index].0) * 10_000 >= floor);
    near.sort_by_key(|index| lane(&routes[*index].1));
    far.sort_by_key(|index| {
        (
            core::cmp::Reverse(routes[*index].0),
            lane(&routes[*index].1),
        )
    });
    near.extend(far);
    near
}

/// The vaults a route search walks to their heads: only those that can be in
/// a candidate route of `find_route`, in the order found. One pairs the two
/// tokens; or it is a leg of a chain whose middle token both legs pair. Every
/// other vault of either token takes no part in any route, so walking its
/// chain would decide nothing (and on a shared network, every vault of the
/// native token is a vault of either token).
///
/// A vault that pairs the two tokens is taken from either token's index
/// (Amendment S16: path search takes "the vaults that pair them directly"
/// from the two indexes). A reader reads a bounded number of an index's
/// candidates, and the native token's index outgrows that bound long before a
/// new token's does: a vault the input token's read did not reach is still
/// found through the output token's.
fn route_legs(firsts: &[Paired], seconds: &[Paired], token_in: &D32, token_out: &D32) -> Vec<D32> {
    let middles: BTreeSet<D32> = firsts
        .iter()
        .filter_map(|v| v.other(token_in))
        .filter(|middle| middle != token_out)
        .collect();
    let second_legs: Vec<&Paired> = seconds
        .iter()
        .filter(|v| v.other(token_out).is_some_and(|m| middles.contains(&m)))
        .collect();
    let reached: BTreeSet<D32> = second_legs
        .iter()
        .filter_map(|v| v.other(token_out))
        .collect();
    let mut walked: Vec<D32> = firsts
        .iter()
        .filter(|v| {
            v.other(token_in)
                .is_some_and(|o| &o == token_out || reached.contains(&o))
        })
        .map(|v| v.vault_id)
        .collect();
    for v in seconds
        .iter()
        .filter(|v| v.other(token_out).as_ref() == Some(token_in))
    {
        if !walked.contains(&v.vault_id) {
            walked.push(v.vault_id);
        }
    }
    for v in second_legs {
        if !walked.contains(&v.vault_id) {
            walked.push(v.vault_id);
        }
    }
    walked
}

/// A vault of a token, with the two tokens its published genesis commits
/// its market to: known before any record of it is read and before its
/// genesis is accepted.
struct Paired {
    vault_id: D32,
    tokens: (D32, D32),
}

impl Paired {
    /// The token this vault's market pairs with `token`, if it pairs `token`.
    fn other(&self, token: &D32) -> Option<D32> {
        if &self.tokens.0 == token {
            Some(self.tokens.1)
        } else if &self.tokens.1 == token {
            Some(self.tokens.0)
        } else {
            None
        }
    }
}

/// A candidate vault as a genesis published for it states it, carried
/// forward by its newest record that verifies back to that genesis's root:
/// what a route search ranks its candidates by (SoFi Amendment S37). Nothing
/// here is accepted, neither the genesis nor its owner. Never what a trade
/// is priced at: the route the search takes is walked to its heads from its
/// accepted genesis, and priced there.
#[derive(Clone)]
struct Estimated {
    vault_id: D32,
    genesis_root: D32,
    state: VaultStateLeaf,
    terms: VaultTerms,
}

impl Estimated {
    fn priced(&self) -> Priced<'_> {
        Priced {
            terms: &self.terms,
            state: &self.state,
        }
    }

    /// The two tokens its market pairs; an escrow vault pairs none.
    fn paired(&self) -> Option<Paired> {
        match &self.terms {
            VaultTerms::Market(policies) => Some(Paired {
                vault_id: self.vault_id,
                tokens: (*policies.market.token_a(), *policies.market.token_b()),
            }),
            VaultTerms::Escrow(..) | VaultTerms::Computed(..) => None,
        }
    }
}

/// The geneses `vault_id` starts from, in the order the index names them.
/// One this device accepted and kept is the vault's one genesis (SoFi
/// Amendment S43), stood on with no scan, as every verifier stands on it.
/// Otherwise each genesis published under its locator that names it: one
/// scan, no walk and no owner lineage. Anyone may publish under a vault's
/// locator, and a creation refused after its genesis was published leaves
/// that genesis there, so none is taken for the vault's start by its place
/// in the index ([`estimated`]).
fn published_geneses(
    verifier: &Verifier<'_, LiveSofiReads<'_>>,
    vault_id: &D32,
) -> Result<Vec<dsm::sofi::wire::VaultGenesisPreimage>, DsmError> {
    if verifier
        .reads
        .kept_genesis(vault_id)
        .map_err(|failure| storage("vault genesis", failure))?
        .is_some()
    {
        return match verifier.vault_genesis(vault_id).map_err(verifier_error)? {
            VaultGenesis::Accepted(genesis) => Ok(vec![genesis.preimage().clone()]),
            other => Err(refuse(format!("the genesis this device kept: {other:?}"))),
        };
    }
    match verifier.reads.vault_genesis_candidates(vault_id) {
        Ok(Discovered::Complete(found) | Discovered::Partial(found)) => Ok(found
            .into_iter()
            .map(|(preimage, _)| preimage)
            .filter(|preimage| preimage.vault_id() == *vault_id)
            .collect()),
        Err(failure) => Err(storage("vault genesis", failure)),
    }
}

/// `vault_id` as each of its `geneses` states it, one per root
/// ([`published_geneses`]), with their terms' objects; no record, no walk
/// and no head.
async fn published(
    set: &StorageSet,
    vault_id: &D32,
    geneses: Vec<dsm::sofi::wire::VaultGenesisPreimage>,
) -> Result<Vec<Estimated>, DsmError> {
    let mut starts: Vec<Estimated> = Vec::new();
    for preimage in &geneses {
        let genesis_root = dsm::sofi::lineage::genesis_root(vault_id, &preimage.state)
            .map_err(|e| refuse(format!("the published genesis: {e:?}")))?;
        if starts
            .iter()
            .any(|start| start.genesis_root == genesis_root)
        {
            continue;
        }
        let terms = vault_terms(set, &preimage.state).await?;
        starts.push(Estimated {
            vault_id: *vault_id,
            genesis_root,
            state: preimage.state.clone(),
            terms,
        });
    }
    if starts.is_empty() {
        return Err(storage(
            "vault genesis",
            "no published genesis names this vault",
        ));
    }
    Ok(starts)
}

/// The swap records at the header cell of each of a vault's `starts`, newest
/// first: one read of each cell ([`estimated`]).
fn newest_records(
    verifier: &Verifier<'_, LiveSofiReads<'_>>,
    starts: &[Estimated],
) -> Result<Vec<dsm::sofi::vault_proof::CheckedRecord>, DsmError> {
    let mut records = Vec::new();
    for start in starts {
        records.extend(
            verifier
                .header_records(&start.vault_id, &start.genesis_root)
                .map_err(verifier_error)?,
        );
    }
    Ok(records)
}

/// The vault carried forward to the newest swap at its header cell whose
/// record starts at the root of one of its published `starts`: one read of
/// that cell (SoFi Amendment S36). A vault with no swap there has never
/// traded and is ranked as its one start states it. One whose swaps start at
/// none of its starts, or with several starts and no swap to decide between
/// them, is not ranked, and the search names it.
async fn estimated(
    set: &StorageSet,
    starts: Vec<Estimated>,
    records: Vec<dsm::sofi::vault_proof::CheckedRecord>,
) -> Result<Estimated, DsmError> {
    let found = records
        .iter()
        .filter_map(|record| {
            starts
                .iter()
                .find(|start| start.genesis_root == *record.chain_start())
                .map(|start| (start, record))
        })
        .max_by_key(|(_, record)| record.header().generation);
    let Some((genesis, record)) = found else {
        if !records.is_empty() {
            return Err(storage(
                "vault proof",
                format!(
                    "swaps are at its header cell and none starts at any of its {} published \
                     genesis(es)",
                    starts.len()
                ),
            ));
        }
        if starts.len() > 1 {
            return Err(storage(
                "vault genesis",
                format!(
                    "{} geneses are published for it and no swap decides between them",
                    starts.len()
                ),
            ));
        }
        return match starts.into_iter().next() {
            Some(start) => Ok(start),
            None => Err(storage(
                "vault genesis",
                "no published genesis names this vault",
            )),
        };
    };
    let state = record.tree().state.clone();
    let terms = vault_terms(set, &state).await?;
    Ok(Estimated {
        state,
        terms,
        ..genesis.clone()
    })
}

/// The vaults named under `token`'s vault token locator (Amendment S16), in
/// the order the index names them: candidates only, none accepted (SoFi
/// Amendment S37). A scan that stopped short says so; one that could not be
/// made says why.
fn token_candidates(
    verifier: &Verifier<'_, LiveSofiReads<'_>>,
    token: &D32,
) -> Result<Discovered<D32>, String> {
    verifier
        .reads
        .vault_token_candidates(token)
        .map_err(|failure| format!("{failure}"))
}

/// §30 and the path search of `sofi.findRoute` (Amendment S16): the best
/// route of one or two hops (the beta `ROUTE_MAX_LEGS`) from `token_in` to
/// `token_out`. The vaults come from the two tokens' indexes — those that
/// pair the tokens directly, and a vault of each that share their other
/// token — and are not limited to the vaults this device is set up with; a
/// quote needs no setup. Routes are ranked by what each vault's newest proof
/// record states, and taken in [`route_order`]; only the vaults of the route
/// tried are walked to their heads, and the first route whose output there is
/// within [`ROUTE_TOLERANCE_BPS`] of the best ranked is the quote (Amendment
/// S37). A vault, or a head, that is not established is left out and makes
/// the search `Partial`; over what was established, no route is an empty
/// list.
pub async fn find_route(
    core: &CoreSDK,
    set: &StorageSet,
    intent: &FindRouteIntent,
) -> Result<RouteFound, DsmError> {
    let accepted = &AcceptedGeneses::default();
    let standing = standing(core)?;
    let ctx = standing.context(set, accepted)?;
    let verifier = ctx.verifier();
    let mut search = Search::Complete;
    let (token_in, token_out) = (
        intent.token_in_policy_commit,
        intent.token_out_policy_commit,
    );
    // The vaults the search did not establish, and why: it names them as it
    // names the vaults it could not rank.
    let mut unreached: Vec<String> = Vec::new();
    // Candidates from each token's index, none accepted: a vault is accepted
    // only when a route through it is tried (SoFi Amendment S37).
    let indexed = |scan: Result<Discovered<D32>, String>,
                   search: &mut Search,
                   unreached: &mut Vec<String>| match scan {
        Ok(Discovered::Complete(found)) => found,
        Ok(Discovered::Partial(found)) => {
            *search = Search::Partial;
            found
        }
        Err(why) => {
            unreached.push(format!("the vault token index: {why}"));
            *search = Search::Partial;
            Vec::new()
        }
    };
    // The two indexes are scanned at once: neither needs the other.
    let mut scans = at_once(&[token_in, token_out], |token| {
        token_candidates(&verifier, token)
    })
    .into_iter();
    let mut next_scan = || match scans.next() {
        Some(scan) => scan,
        None => Err("the scan was not made".to_string()),
    };
    let firsts = indexed(next_scan(), &mut search, &mut unreached);
    let seconds = indexed(next_scan(), &mut search, &mut unreached);
    let mut unique: Vec<D32> = Vec::with_capacity(firsts.len() + seconds.len());
    for vault_id in firsts.iter().chain(&seconds) {
        if !unique.contains(vault_id) {
            unique.push(*vault_id);
        }
    }
    // Each candidate's tokens, from the genesis published for it; then only
    // the vaults a route can use are ranked by their records.
    let found = at_once(&unique, |vault_id| published_geneses(&verifier, vault_id));
    let geneses = futures::future::join_all(
        unique
            .iter()
            .zip(found)
            .map(|(vault_id, found)| async move { published(set, vault_id, found?).await }),
    )
    .await;
    let mut kept: BTreeMap<D32, Vec<Estimated>> = BTreeMap::new();
    for (vault_id, genesis) in unique.iter().zip(geneses) {
        match genesis {
            Ok(genesis) => {
                kept.insert(*vault_id, genesis);
            }
            Err(why @ DsmError::Storage { .. }) => {
                unreached.push(format!(
                    "{}: {why}",
                    crate::util::text_id::encode_base32_crockford(&vault_id[..5])
                ));
                search = Search::Partial;
            }
            Err(..) => {}
        }
    }
    let paired = |ids: &[D32]| -> Vec<Paired> {
        ids.iter()
            .flat_map(|id| {
                kept.get(id)
                    .into_iter()
                    .flatten()
                    .filter_map(Estimated::paired)
            })
            .collect()
    };
    let walked = route_legs(&paired(&firsts), &paired(&seconds), &token_in, &token_out);
    let mut unique: Vec<D32> = Vec::with_capacity(walked.len());
    for vault_id in &walked {
        if kept.contains_key(vault_id) && !unique.contains(vault_id) {
            unique.push(*vault_id);
        }
    }
    let chosen: Vec<Vec<Estimated>> = unique
        .iter()
        .filter_map(|vault_id| kept.remove(vault_id))
        .collect();
    let records = at_once(&chosen, |starts| newest_records(&verifier, starts));
    let estimates = futures::future::join_all(
        chosen
            .into_iter()
            .zip(records)
            .map(|(starts, records)| async move { estimated(set, starts, records?).await }),
    )
    .await;
    let mut unread = |vault_id: &D32, why: &DsmError, search: &mut Search| {
        unreached.push(format!(
            "{}: {why}",
            crate::util::text_id::encode_base32_crockford(&vault_id[..5])
        ));
        *search = Search::Partial;
    };
    let mut stated: BTreeMap<D32, Estimated> = BTreeMap::new();
    for (vault_id, estimate) in unique.iter().zip(estimates) {
        match estimate {
            Ok(estimate) => {
                if estimate.state.status == VAULT_STATUS_ACTIVE {
                    stated.insert(*vault_id, estimate);
                }
            }
            // A vault the reads did not establish may be the best route.
            Err(why @ DsmError::Storage { .. }) => unread(vault_id, &why, &mut search),
            // A vault refused is no vault to trade through.
            Err(..) => {}
        }
    }
    // Every candidate route over the stated vaults: each vault of the input
    // token alone, each chain through a vault of each token, and each split
    // across two vaults of the pair (Amendment S19).
    let mut candidates: Vec<Vec<&Estimated>> = Vec::new();
    // A vault pairing the two tokens is direct whichever index found it (Amendment S16).
    let mut direct: Vec<&Estimated> = Vec::new();
    for vault in firsts
        .iter()
        .chain(&seconds)
        .filter_map(|id| stated.get(id))
    {
        if matches!(other_token(&vault.terms, &token_in), Some((t, ..)) if t == token_out)
            && !direct.iter().any(|known| known.vault_id == vault.vault_id)
        {
            direct.push(vault);
        }
    }
    for (i, one) in direct.iter().enumerate() {
        candidates.push(vec![one]);
        for two in &direct[i + 1..] {
            candidates.push(vec![one, two]);
        }
    }
    for first in firsts.iter().filter_map(|id| stated.get(id)) {
        let Some((middle, ..)) = other_token(&first.terms, &token_in) else {
            continue;
        };
        if middle == token_out {
            continue;
        }
        for second in seconds.iter().filter_map(|id| stated.get(id)) {
            if second.vault_id != first.vault_id
                && matches!(other_token(&second.terms, &middle), Some((t, ..)) if t == token_out)
            {
                candidates.push(vec![first, second]);
            }
        }
    }
    // Every candidate that carries the amount, priced as its records state
    // it; a candidate that cannot is not a route.
    let mut ranked: Vec<(u64, Vec<D32>)> = Vec::new();
    for vaults in &candidates {
        let refs: Vec<Priced<'_>> = vaults.iter().map(|vault| vault.priced()).collect();
        let Ok(planned) = plan(&refs, token_in, intent.amount_in) else {
            continue;
        };
        let (gives, out) = planned_out(&planned)?;
        if gives == token_out {
            ranked.push((out, vaults.iter().map(|vault| vault.vault_id).collect()));
        }
    }
    let floor = ranked
        .iter()
        .map(|(out, ..)| u128::from(*out) * u128::from(10_000 - ROUTE_TOLERANCE_BPS))
        .max();
    let mut heads: BTreeMap<D32, VaultAtHead> = BTreeMap::new();
    let mut tried: BTreeSet<D32> = BTreeSet::new();
    let mut hops: Vec<Hop> = Vec::new();
    // The most a route gave at its heads, where none came within the
    // tolerance of the ranking: the market moved past every record.
    let mut most: Option<(u64, Vec<Hop>)> = None;
    for index in route_order(&ranked, (&standing.genesis, &standing.device_id)) {
        let ids = &ranked[index].1;
        // The route's vaults are accepted first: only a genesis bound to its
        // owner's creation is a vault to walk. One its owner's lineage does
        // not decide yet may still be a vault, and the search says it is
        // partial; one refused, or never published, is no vault, whatever
        // was published under the index for it.
        let mut needed: Vec<D32> = Vec::new();
        let fresh: Vec<D32> = ids
            .iter()
            .filter(|id| tried.insert(**id))
            .copied()
            .collect();
        let accepted = at_once(&fresh, |vault_id| verifier.vault_genesis(vault_id));
        for (vault_id, genesis) in fresh.iter().zip(accepted) {
            match genesis {
                Ok(VaultGenesis::Accepted(..)) => needed.push(*vault_id),
                Ok(VaultGenesis::OwnerUnresolved(why)) => {
                    unread(vault_id, &storage("vault genesis", why), &mut search)
                }
                Err(VerifierFailure::Read(why)) => {
                    unread(vault_id, &storage("vault genesis", why), &mut search)
                }
                Ok(VaultGenesis::NotPublished | VaultGenesis::Refused(..))
                | Err(VerifierFailure::Refused(..)) => {}
            }
        }
        for (vault_id, at_head) in needed
            .iter()
            .zip(heads_at_once(set, &verifier, &needed).await)
        {
            match at_head {
                Ok((head, ..)) => {
                    if head.state.status == VAULT_STATUS_ACTIVE {
                        heads.insert(*vault_id, head);
                    }
                }
                Err(why @ DsmError::Storage { .. }) => unread(vault_id, &why, &mut search),
                Err(..) => {}
            }
        }
        let Some(at_heads) = ids
            .iter()
            .map(|id| heads.get(id))
            .collect::<Option<Vec<&VaultAtHead>>>()
        else {
            continue;
        };
        let refs: Vec<Priced<'_>> = at_heads.iter().map(|vault| vault.priced()).collect();
        let Ok(planned) = plan(&refs, token_in, intent.amount_in) else {
            continue;
        };
        let (gives, out) = planned_out(&planned)?;
        if gives != token_out {
            continue;
        }
        let route: Vec<Hop> = at_heads
            .iter()
            .zip(&planned)
            .map(|(vault, p)| Hop {
                vault_id: vault.vault_id,
                parent_root: vault.root,
                token_in_policy_commit: p.token_in,
                token_out_policy_commit: p.token_out,
                amount_in: p.amount_in,
                amount_out: p.amount_out,
            })
            .collect();
        if floor.is_some_and(|floor| u128::from(out) * 10_000 >= floor) {
            hops = route;
            break;
        }
        if most.as_ref().is_none_or(|(given, ..)| out > *given) {
            most = Some((out, route));
        }
    }
    if hops.is_empty() {
        if let Some((_, route)) = most {
            hops = route;
        }
    }
    if !unreached.is_empty() {
        log::info!(
            "[sofi] route search: {} head(s) not established: {}",
            unreached.len(),
            unreached.join("; ")
        );
    }
    let ends = route_ends(&hops)?;
    Ok(RouteFound { hops, search, ends })
}

/// `sofi.vaults`: one vault this device created, at its walked head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnedVault {
    pub vault_id: D32,
    pub token_a_policy_commit: D32,
    pub token_b_policy_commit: D32,
    pub reserve_a: u64,
    pub reserve_b: u64,
    pub fee_bps: u32,
    pub generation: u64,
    pub status: u16,
}

/// `sofi.vaults`: every vault this device created — the creation records its
/// validated root commits — each walked to its head (§30), so the owner sees
/// the live reserves, fee, generation and status without closing. A vault
/// whose head is not established is an error: the list would not be the
/// owner's vaults as they stand.
pub async fn owned_vaults(core: &CoreSDK, set: &StorageSet) -> Result<Vec<OwnedVault>, DsmError> {
    let accepted = &AcceptedGeneses::default();
    let standing = standing(core)?;
    let ctx = standing.context(set, accepted)?;
    let verifier = ctx.verifier();
    let mut out = Vec::new();
    for creation in standing.local.vault_creations() {
        let (vault, ..) = vault_at_head(set, &verifier, &creation.vault_id).await?;
        // An escrow vault is listed by `escrow.vaults` (SoFi Amendment S21).
        let VaultTerms::Market(policies) = &vault.terms else {
            continue;
        };
        out.push(OwnedVault {
            vault_id: vault.vault_id,
            token_a_policy_commit: *policies.market.token_a(),
            token_b_policy_commit: *policies.market.token_b(),
            reserve_a: vault.state.reserve_a,
            reserve_b: vault.state.reserve_b,
            fee_bps: policies.fee.fee_bps(),
            generation: vault.state.generation,
            status: vault.state.status,
        });
    }
    Ok(out)
}

// ── §31 A trade and a multihop route ───────────────────────────────────────

/// The setup this device admitted with `vault_id`, by its reference: of the
/// setups published under the relationship index, the one whose `R_T^setup`
/// is the root this device admitted right after the setup's position.
pub(crate) async fn own_setup_ref(
    set: &StorageSet,
    genesis: &D32,
    device_id: &D32,
    vault_id: &D32,
) -> Result<D32, DsmError> {
    // The setups this device published `Stored` with the vault are its own
    // to name: the one it admitted is found among them without a scan.
    let own = crate::sdk::sofi_publish::own_published(
        dsm::common::domain_tags::TAG_DSM_SOFI_REL_INDEX.source_bytes(),
        &derive::relationship_index_key(genesis, device_id, vault_id),
        &dsm::sofi::publication::recognize_setup_by_relationship,
    )?;
    if let Some(setup_ref) = admitted_setup(genesis, device_id, &own).await? {
        return Ok(setup_ref);
    }
    let (setups, complete) = match fetch_setup_for(set, genesis, device_id, vault_id).await? {
        Discovered::Complete(setups) => (setups, true),
        Discovered::Partial(setups) => (setups, false),
    };
    if let Some(setup_ref) = admitted_setup(genesis, device_id, &setups).await? {
        return Ok(setup_ref);
    }
    // A setup the scan could not establish may be the one this device
    // admitted: only a complete scan says it is not published.
    if complete {
        Err(refuse(
            "no published setup with this vault is one this device admitted",
        ))
    } else {
        Err(storage(
            "setup",
            "the relationship index scan did not establish every candidate",
        ))
    }
}

/// The reference of the setup among `setups` that this device admitted: the
/// one whose root is the economic root this device's register selected at the
/// position after the setup's. The admitted head is read as this device
/// admitted it; a position before it is read one hop, Core's check of it from
/// its own parent (DSM Amendment A49).
async fn admitted_setup(
    genesis: &D32,
    device_id: &D32,
    setups: &[Signed<SofiSetupBody>],
) -> Result<Option<D32>, DsmError> {
    for signed in setups {
        let admitted_at = next_position(signed.body.position()).map_err(refuse)?;
        let root = match crate::sdk::head_rows::own_position(admitted_at)? {
            crate::sdk::head_rows::OwnPosition::Head(AdmittedEconomicPosition::SingleRoot {
                economic_root,
                ..
            }) => Some(economic_root),
            crate::sdk::head_rows::OwnPosition::Head(_) => None,
            crate::sdk::head_rows::OwnPosition::NotAdmitted => None,
            crate::sdk::head_rows::OwnPosition::BeforeHead => {
                match crate::sdk::economic_registers::own_root_one_hop(
                    *genesis,
                    *device_id,
                    admitted_at,
                )
                .await
                {
                    Ok((root, dsm::sofi::wire::ParentClaimRef::SingleRoot { .. })) => {
                        Some(root.economic_root())
                    }
                    Ok((_, dsm::sofi::wire::ParentClaimRef::Conditional { .. })) => None,
                    Err(e) => return Err(storage("the register at the setup's position", e)),
                }
            }
        };
        if root.as_ref() == Some(signed.body.setup_root()) {
            return Ok(Some(derive::setup_ref(&signed.body)));
        }
    }
    Ok(None)
}

/// How many times a trade is planned again when the vault moves under its
/// draft before anything is published.
const TRADE_REPLANS: usize = 3;

/// What the walk at a parent found for a new attempt.
enum Walked {
    /// The live attempt: the walk's first unresolved key, advanced past keys
    /// an exercise still in flight holds.
    Live(u64),
    /// A key the walk would have passed was held by an exercise short of
    /// final: its withheld pair is now registered from the exercise, or was
    /// found taken by another claim at its leader, or the exercise of an
    /// already decided pair was carried to its keys. The walk is run again.
    Registered,
    /// The vault moved under the draft: every nearby key is held by an
    /// exercise still in flight. Nothing is published; the trade re-plans at
    /// the vault's new head.
    Moved(String),
    /// The parent was consumed at this attempt: the vault's head moved past
    /// it, to the record the consuming exercise carries.
    Consumed(u64),
}

/// The walk at `parent_root` of `vault_id` (§31 stage 6): its first
/// unresolved key, advanced past keys an exercise still in flight holds.
///
/// Before it goes past a key held by an exercise whose position pair is not
/// registered, it registers that pair from the trader's signed `C_q` the
/// exercise carries (owner ruling, 2026-10-01, pre-audit 12e: "If a vault key
/// is held by an exercise whose pair is not yet registered, the relayer MUST
/// use the signed C_q carried by that exercise to register the trader's
/// missing pair before advancing past that held key"). The relayer authors
/// nothing: it carries the trader's bytes exactly. A pair already
/// registered, lost, or not decided by the reads is not written.
async fn walk_for_attempt(
    set: &StorageSet,
    verifier: &Verifier<'_, LiveSofiReads<'_>>,
    chains: &BTreeMap<D32, VaultChain>,
    vault_id: &D32,
    parent_root: &D32,
) -> Result<Walked, DsmError> {
    let mut walked = verifier
        .walk_parent(chains, vault_id, parent_root, 0, WALK_BUDGET)
        .map_err(verifier_error)?;
    let first = loop {
        match walked.outcome {
            WalkOutcome::Unresolved { attempt } => break attempt,
            WalkOutcome::Continue { .. } => {
                walked = verifier
                    .continue_walk(chains, walked, WALK_BUDGET)
                    .map_err(verifier_error)?
            }
            WalkOutcome::Consumed { attempt } => return Ok(Walked::Consumed(attempt)),
            WalkOutcome::CounterExhausted { attempt } => {
                return Err(refuse(format!(
                    "the attempt counter is exhausted at {attempt}"
                )))
            }
        }
    };
    let mut attempt = first;
    // The walk read the key it stopped on: that reading is what holds the key
    // as this attempt knows it, and the key is not read again to learn it.
    let mut in_hand = walked.unresolved_reading().cloned();
    let mut advanced = 0;
    while advanced <= ATTEMPT_ADVANCE {
        let held = match in_hand.take() {
            Some(read) => Ok(read),
            None => verifier
                .read_attempt_cell(vault_id, parent_root, attempt)
                .map_err(verifier_error)?,
        };
        let read = match held {
            Ok(read) => read,
            Err(missing) => {
                return Err(storage(
                    "attempt cell",
                    format!("the reads do not decide attempt {attempt}: {missing:?}"),
                ))
            }
        };
        let Some(exercise) = read.exercise() else {
            return Ok(Walked::Live(attempt));
        };
        let standing = pair_standing(verifier, exercise, attempt)?;
        let final_here = matches!(
            read.fact(),
            dsm::route_chain::CellFact::Held {
                state: dsm::route_chain::ChainState::Final,
                ..
            }
        );
        // A pair already decided (registered, or lost to another claim)
        // whose exercise holds this key short of final: Core decides the key
        // only on a final cell, and stepping past it fenced this trader on a
        // fulfillment that could not conform until someone else finished it.
        // The exercise is carried to its keys and the walk runs again (SA-72).
        if !final_here
            && matches!(
                standing,
                Some(PairStanding::Registered | PairStanding::Lost | PairStanding::Misbodied)
            )
        {
            crate::sdk::sofi_relay::carry_held_exercise(set, vault_id, parent_root, attempt)
                .await?;
            let finished = matches!(
                verifier
                    .read_attempt_cell(vault_id, parent_root, attempt)
                    .map_err(verifier_error)?,
                Ok(read) if matches!(
                    read.fact(),
                    dsm::route_chain::CellFact::Held {
                        state: dsm::route_chain::ChainState::Final,
                        ..
                    }
                )
            );
            log::info!(
                "[sofi] carried the exercise held at attempt {attempt}, its pair {standing:?}; \
                 final: {finished}"
            );
            // Final now: Core decides the key, and the walk runs again. Seats
            // that do not take it leave it short of final, and the walk goes
            // on past it as before.
            if finished {
                return Ok(Walked::Registered);
            }
        }
        if standing == Some(PairStanding::Pending) {
            let relayed =
                crate::sdk::sofi_relay::relay_exercise(set, vault_id, parent_root, attempt).await?;
            match crate::sdk::route_seats::pair_at_leader(&relayed.pair) {
                crate::sdk::route_seats::AtLeader::Link => log::info!(
                    "[sofi] registered the withheld pair of the exercise at attempt {attempt} \
                     from its own signed C_q"
                ),
                // Another claim got to the leader of the pair first: the
                // exercise's fulfillment is lost at its position, and the
                // walk run again reads it so (SoFi Amendments S14, S20).
                crate::sdk::route_seats::AtLeader::Taken => log::info!(
                    "[sofi] the withheld pair of the exercise at attempt {attempt} lost its \
                     position to another claim"
                ),
                crate::sdk::route_seats::AtLeader::Unanswered => {
                    return Err(storage(
                        "withheld pair",
                        format!(
                            "the leader of the pair the exercise at attempt {attempt} carries \
                             did not take it"
                        ),
                    ))
                }
            }
            return Ok(Walked::Registered);
        }
        attempt = next_attempt(attempt).map_err(refuse)?;
        advanced += 1;
    }
    Ok(Walked::Moved(
        "every nearby attempt key is held by an exercise in flight".to_string(),
    ))
}

/// Where the position pair of the exercise holding `attempt` stands, as its
/// cells read now: `Pending` is a pair still to be registered. Reads that do
/// not decide the pair establish nothing (`None`), so nothing is written on
/// them.
fn pair_standing(
    verifier: &Verifier<'_, LiveSofiReads<'_>>,
    exercise: &dsm::sofi::exercise::RecognizedExercise,
    attempt: u64,
) -> Result<Option<PairStanding>, DsmError> {
    let (precommit, fulfillment) = (exercise.precommit(), &exercise.fulfillment().body);
    let standing = match verifier
        .read_registration(
            precommit.genesis(),
            precommit.device_id(),
            fulfillment.position(),
            precommit.void_root(),
        )
        .map_err(verifier_error)?
    {
        Ok(read) => Some(read.standing_of(precommit, fulfillment)),
        Err(missing) => {
            log::info!(
                "[sofi] the pair of the exercise at attempt {attempt} is not decided yet: \
                 {missing:?}"
            );
            None
        }
    };
    Ok(standing)
}

/// The live attempt of a leg at `parent_root` (§31 stage 6), every withheld
/// pair the walk meets registered first, or why the vault moved under the
/// draft (`Err`). A registration can consume the parent: the walk run again
/// then says the head moved.
///
/// A draft made at the head its own walk reached
/// ([`chain_past_withheld_pairs`]) already walked this parent and read its
/// attempt key: the attempt that walk found is the one named, and the key is
/// not read again. An exercise that takes the key after the walk is met
/// where the exercise is written, at the key's leader, as one that takes it
/// after this would be.
async fn live_attempt(
    set: &StorageSet,
    verifier: &Verifier<'_, LiveSofiReads<'_>>,
    chains: &mut BTreeMap<D32, VaultChain>,
    vault_id: &D32,
    parent_root: &D32,
) -> Result<Result<u64, String>, DsmError> {
    if let Some(attempt) = verifier.reads.take_live_attempt(vault_id, parent_root)? {
        return Ok(Ok(attempt));
    }
    // Each round registers a pair the walk met at one of the keys it
    // examines, at most ATTEMPT_ADVANCE + 1 of them.
    for _ in 0..=ATTEMPT_ADVANCE {
        match walk_for_attempt(set, verifier, chains, vault_id, parent_root).await? {
            Walked::Live(attempt) => return Ok(Ok(attempt)),
            Walked::Moved(why) => return Ok(Err(why)),
            Walked::Consumed(attempt) => {
                return Ok(Err(format!(
                    "the vault's parent was consumed at attempt {attempt}: its head moved"
                )))
            }
            Walked::Registered => {
                chains.insert(*vault_id, verifier.chain(vault_id).map_err(verifier_error)?);
            }
        }
    }
    Err(refuse(
        "every nearby attempt key is held by an exercise whose withheld pair was registered",
    ))
}

/// `vault_id`'s chain, walked again past every withheld pair the walk at its
/// head meets: each is registered from its exercise and the chain is walked
/// again, so a trade or a close is drafted at the head those registrations
/// leave (owner ruling, 2026-10-01: "After successful pair registration, the
/// relayer retries progression").
pub(crate) async fn chain_past_withheld_pairs(
    set: &StorageSet,
    verifier: &Verifier<'_, LiveSofiReads<'_>>,
    vault_id: &D32,
    chain: VaultChain,
) -> Result<VaultChain, DsmError> {
    let mut chains = BTreeMap::from([(*vault_id, chain)]);
    for _ in 0..=ATTEMPT_ADVANCE {
        let (.., head) = chains
            .get(vault_id)
            .and_then(VaultChain::head)
            .ok_or_else(|| refuse("no head of this vault is established"))?;
        match walk_for_attempt(set, verifier, &chains, vault_id, &head).await? {
            // The head's live attempt, kept for the fulfillment drafted
            // here: it names it without walking the head again.
            Walked::Live(attempt) => {
                verifier.reads.keep_live_attempt(vault_id, &head, attempt)?;
                return chains
                    .remove(vault_id)
                    .ok_or_else(|| refuse("the vault's chain is not in hand"));
            }
            // The head the chain named was consumed while it was walked:
            // the chain stands at the record the consuming exercise carries.
            // The header as this operation read it names the head that was
            // consumed: the exercise is kept as its newest entry, for the
            // operation's later contexts to find the vault at.
            Walked::Consumed(attempt) => {
                let past = match verifier
                    .chain_past(vault_id, &head, attempt)
                    .map_err(verifier_error)?
                {
                    Some(past) => {
                        keep_consuming_operation(verifier, vault_id, &head, attempt)?;
                        past
                    }
                    None => verifier.chain(vault_id).map_err(verifier_error)?,
                };
                chains.insert(*vault_id, past);
            }
            Walked::Moved(..) | Walked::Registered => {
                chains.insert(*vault_id, verifier.chain(vault_id).map_err(verifier_error)?);
            }
        }
    }
    Err(refuse(
        "every nearby attempt key is held by an exercise whose withheld pair was registered",
    ))
}

/// Keep the exercise final at `vault_id`'s key `attempt` of `head` as the
/// newest entry of the vault's header for the rest of the operation
/// ([`LiveSofiReads::keep_newer_operation`]).
fn keep_consuming_operation(
    verifier: &Verifier<'_, LiveSofiReads<'_>>,
    vault_id: &D32,
    head: &D32,
    attempt: u64,
) -> Result<(), DsmError> {
    let VaultGenesis::Accepted(genesis) =
        verifier.vault_genesis(vault_id).map_err(verifier_error)?
    else {
        return Err(refuse("the vault's genesis is not accepted"));
    };
    let cell = dsm::sofi::exercise::HeaderCell::new(
        vault_id,
        genesis.genesis_root(),
        verifier.members,
        &verifier.set_id,
    )
    .map_err(|e| refuse(format!("the vault's header cell: {e:?}")))?;
    let read = verifier
        .read_attempt_cell(vault_id, head, attempt)
        .map_err(verifier_error)?
        .map_err(|missing| {
            refuse(format!(
                "the reads do not decide attempt {attempt}: {missing:?}"
            ))
        })?;
    let operation = read
        .exercise()
        .ok_or_else(|| refuse(format!("attempt {attempt} holds no exercise")))?;
    verifier.reads.keep_newer_operation(&cell, operation)
}

/// `V°` of one vault: its state mutation to `post_state`, and this trader's
/// relationship advancement from `base`, by the paths of this device's
/// witness at the vault's head.
pub(crate) fn vault_core(
    standing: &Standing,
    vault: &VaultAtHead,
    post_state: &VaultStateLeaf,
    base: D32,
) -> Result<DlvCore, DsmError> {
    // The paths are this device's witness at the head: the vault's state
    // leaf's, and this device's own relationship leaf's.
    if vault.witness.trader() != (&standing.genesis, &standing.device_id) {
        return Err(refuse("the vault's witness is another trader's"));
    }
    let state_key = derive::vault_state_key(&vault.vault_id);
    let mut entries = vec![
        CoreEntry::Mutation {
            key: state_key,
            pre: derive::vault_state_leaf_value(&vault.state).map_err(refuse)?,
            post: derive::vault_state_leaf_value(post_state).map_err(refuse)?,
            path: vault.witness.state_path().to_vec(),
        },
        CoreEntry::Relationship {
            genesis: standing.genesis,
            device_id: standing.device_id,
            vault_id: vault.vault_id,
            base,
            path: vault.witness.relationship_path().to_vec(),
        },
    ];
    entries.sort_by_key(CoreEntry::key);
    DlvCore::new(
        vault.vault_id,
        vault.root,
        standing.genesis,
        standing.device_id,
        base,
        entries,
    )
    .map_err(refuse)
}

/// A balance leaf's value holding `amount`; a zero balance is the leaf's
/// absence.
fn balance_value(policy_commit: &D32, amount: u64) -> Result<D32, DsmError> {
    if amount == 0 {
        return Ok(ABSENT_LEAF);
    }
    EconomicLeafState::Balance(EconomicBalanceState {
        policy_commit: *policy_commit,
        amount,
    })
    .leaf_value()
    .map_err(refuse)
}

/// `T°`: each named balance movement `(token, credit, debit)` and one
/// relationship advancement per vault, against this device's own tree.
pub(crate) fn trader_core(
    standing: &Standing,
    movements: &[(D32, u64, u64)],
    vaults: &[(D32, D32)],
) -> Result<TraderCore, DsmError> {
    let mut entries = Vec::new();
    for (token, credit, debit) in movements {
        // An absent balance leaf is a zero balance.
        let held = match standing.balances.get(token) {
            Some(held) => *held,
            None => 0,
        };
        let after = held
            .checked_add(*credit)
            .and_then(|value| value.checked_sub(*debit))
            .ok_or_else(|| refuse("the balance does not cover the movement"))?;
        let key = balance_key(&standing.genesis, &standing.device_id, token);
        entries.push(CoreEntry::Mutation {
            key,
            pre: balance_value(token, held)?,
            post: balance_value(token, after)?,
            path: standing.tree.siblings(&key).to_vec(),
        });
    }
    for (vault_id, base) in vaults {
        let key = derive::relationship_key(&standing.genesis, &standing.device_id, vault_id);
        entries.push(CoreEntry::Relationship {
            genesis: standing.genesis,
            device_id: standing.device_id,
            vault_id: *vault_id,
            base: *base,
            path: standing.tree.siblings(&key).to_vec(),
        });
    }
    entries.sort_by_key(CoreEntry::key);
    TraderCore::new(
        standing.genesis,
        standing.device_id,
        next_position(standing.validated.economic_position()).map_err(refuse)?,
        standing.validated.economic_root(),
        entries,
    )
    .map_err(refuse)
}

/// The relationship leaf this device holds with `vault_id`: the base its
/// advancement starts from.
pub(crate) fn relationship_base(standing: &Standing, vault_id: &D32) -> Result<D32, DsmError> {
    standing
        .local
        .relationship(vault_id)
        .map(|leaf| leaf.leaf)
        .ok_or_else(|| refuse("no relationship with this vault: its setup is not admitted"))
}

/// The context a draft takes.
pub(crate) fn context<'a>(
    standing: &Standing,
    set: &StorageSet,
    public_key: &'a [u8],
    trader_core: TraderCore,
) -> Result<TraderContext<'a>, DsmError> {
    Ok(TraderContext {
        genesis: standing.genesis,
        device_id: standing.device_id,
        position: standing.validated.economic_position(),
        parent_claim: own_parent_claim(&standing.admitted)?,
        storage_set_id: set.id(),
        signature_alg: SIGNATURE_ALG,
        claimant_public_key: public_key,
        trader_core,
    })
}

/// A position read after the route's cells are written, as the route reports
/// it. A position that does not resolve within the rounds is
/// `RetriesExhausted`: the network status, recording nothing.
async fn settle(
    core: &CoreSDK,
    set: &StorageSet,
    accepted: &AcceptedGeneses,
    kept: &KeptReadings,
    turn: &crate::sdk::vault_proof_io::PositionTurn,
) -> Result<PositionOutcome, DsmError> {
    let mut last = None;
    for round in 1..=RESOLVE_ROUNDS {
        match resolve_pending_position(core, set, accepted, kept, turn).await? {
            Advanced::Installed {
                resolution,
                validated,
                ..
            } => {
                return Ok(PositionOutcome {
                    position: validated.economic_position(),
                    state: match resolution {
                        dsm::sofi::resolution::Resolution::Realized => PositionState::Realized,
                        dsm::sofi::resolution::Resolution::Void => PositionState::Void,
                        dsm::sofi::resolution::Resolution::Invalid => PositionState::Invalid,
                    },
                })
            }
            Advanced::Invalid { position } => {
                return Ok(PositionOutcome {
                    position,
                    state: PositionState::Invalid,
                })
            }
            Advanced::NotYet { position, why } => {
                log::info!(
                    "[sofi] position {position} not resolved (round {round}/{RESOLVE_ROUNDS}): \
                     {why:?}"
                );
                last = Some(position);
            }
        }
    }
    let position = last.ok_or_else(|| refuse("the resolution rounds read no position"))?;
    Ok(PositionOutcome {
        position,
        state: PositionState::RetriesExhausted,
    })
}

/// Stages 3 to 10 of §31 for a draft: validate over acquired evidence, sign
/// and publish, fulfill through the Core transition, complete, resolve.
///
/// `ctx` is the context the caller drafted over, built from the same
/// standing: what it read and kept is not read again here.
pub(crate) async fn exercise_draft(
    core: &CoreSDK,
    set: &StorageSet,
    ctx: &VerifierContext<'_>,
    draft: UncheckedDraft,
    accepted: &AcceptedGeneses,
    turn: &crate::sdk::vault_proof_io::PositionTurn,
) -> Result<PositionOutcome, DsmError> {
    match exercise_draft_at_head(core, set, ctx, draft, accepted, turn).await? {
        Drafted::Position(outcome) => Ok(outcome),
        Drafted::HeadMoved(why) => Err(refuse(why)),
    }
}

/// What a draft came to: a position, or a vault that moved under it before
/// anything was published.
pub(crate) enum Drafted {
    Position(PositionOutcome),
    HeadMoved(String),
}

/// [`exercise_draft`], with a vault that moved under the draft before
/// anything was published returned as such, for a trade to re-plan.
///
/// A fulfillment this device prepared against the same parent before, and
/// stopped short of its transition, is completed in this draft's place, and
/// no other is signed against that parent (SA-71); this call's draft is not
/// made, and the caller is told so. Under the caller's turn that fulfillment
/// is one an earlier operation left unfinished (a restart, or its resolution
/// rounds exhausted), never one another request is still finishing.
pub(crate) async fn exercise_draft_at_head(
    core: &CoreSDK,
    set: &StorageSet,
    ctx: &VerifierContext<'_>,
    draft: UncheckedDraft,
    accepted: &AcceptedGeneses,
    turn: &crate::sdk::vault_proof_io::PositionTurn,
) -> Result<Drafted, DsmError> {
    let (position, parent) = (draft.precommit().position(), *draft.precommit().void_root());
    if let Some(prepared) = prepared_fulfillment(position, &parent)? {
        let id = derive::fulfillment_id(&prepared.fulfillment()?.body);
        let outcome =
            finish_prepared(core, set, accepted, &ctx.kept(), &prepared, None, turn).await?;
        return Err(refuse(format!(
            "this device prepared fulfillment {} against this parent before; it was completed \
             in this request's place ({outcome:?}), and this request was not carried out",
            crate::util::text_id::encode_base32_crockford(&id[..5])
        )));
    }
    match prepare_fulfillment(set, ctx, draft, turn).await? {
        Prepared::Published(prepared, gated) => finish_prepared(
            core,
            set,
            accepted,
            &ctx.kept(),
            &prepared,
            Some(*gated),
            turn,
        )
        .await
        .map(Drafted::Position),
        Prepared::HeadMoved(why) => Ok(Drafted::HeadMoved(why)),
    }
}

/// The purpose a fulfillment built on position `position` freezes its
/// objects under before any is published (SA-71). The position is part of
/// it because a root can repeat: a Void position keeps its parent's root.
pub(crate) fn prepared_purpose(position: u64) -> String {
    format!("sofi-prepared-fulfillment/{position}")
}

/// One object of a prepared fulfillment, complete with its signature.
#[derive(Debug, Clone, PartialEq, Eq)]
enum PreparedObject {
    Setup(Signed<SofiSetupBody>),
    Precommit(TraderPrecommitBody),
    Preimage(SettlementPreimage),
    PolicyFulfillment(DlvPolicyFulfillmentBody),
    Fulfillment(Signed<TraderFulfillmentBody>),
    PreBalance(TraderPreBalance),
}

impl PreparedObject {
    fn publication(&self) -> Publication<'_> {
        match self {
            Self::Setup(signed) => Publication::Setup {
                body: &signed.body,
                signature: &signed.signature,
            },
            Self::Precommit(body) => Publication::Precommit(body),
            Self::Preimage(preimage) => Publication::Preimage(preimage),
            Self::PolicyFulfillment(body) => Publication::PolicyFulfillment(body),
            Self::Fulfillment(signed) => Publication::Fulfillment {
                body: &signed.body,
                signature: &signed.signature,
            },
            Self::PreBalance(balance) => Publication::TraderPreBalance(balance),
        }
    }

    /// The object at `object_key`, read back from its frozen bytes.
    fn recognize(object_key: &str, bytes: &[u8]) -> Result<Self, String> {
        use dsm::common::domain_tags as tags;
        use dsm::sofi::publication as recognized;
        let unread = || format!("{object_key} does not read back as its kind");
        let (namespace, ..) =
            crate::storage::client_db::frozen_publication_artifact::parse_immutable_object_key(
                object_key,
            )
            .ok_or_else(|| format!("{object_key} is no object address"))?;
        let ns = namespace.source_bytes();
        if ns == tags::TAG_DSM_SOFI_SETUP_OBJECT.source_bytes() {
            recognized::recognize_setup(bytes)
                .map(|(.., s)| Self::Setup(s))
                .ok_or_else(unread)
        } else if ns == tags::TAG_DSM_SOFI_PRECOMMIT_OBJECT.source_bytes() {
            recognized::recognize_precommit(bytes)
                .map(|(.., p)| Self::Precommit(p))
                .map_err(|why| format!("{}: {why}", unread()))
        } else if ns == tags::TAG_DSM_SOFI_PREIMAGE_OBJECT.source_bytes() {
            recognized::recognize_preimage(bytes)
                .map(|(.., p)| Self::Preimage(p))
                .ok_or_else(unread)
        } else if ns == tags::TAG_DSM_SOFI_POLICY_FULFILLMENT_OBJECT.source_bytes() {
            recognized::recognize_policy_fulfillment(bytes)
                .map(|(.., b)| Self::PolicyFulfillment(b))
                .ok_or_else(unread)
        } else if ns == tags::TAG_DSM_SOFI_FULFILLMENT_OBJECT.source_bytes() {
            recognized::recognize_fulfillment(bytes)
                .map(|(.., s)| Self::Fulfillment(s))
                .ok_or_else(unread)
        } else if ns == tags::TAG_DSM_SOFI_TRADER_PRE_BALANCE_OBJECT.source_bytes() {
            TraderPreBalance::decode(bytes)
                .map(Self::PreBalance)
                .map_err(|e| format!("{object_key}: {e:?}"))
        } else {
            Err(format!("{object_key} is no kind a fulfillment publishes"))
        }
    }
}

/// A fulfillment this device signed and froze before publishing: every
/// object it publishes, complete.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PreparedFulfillment {
    objects: Vec<PreparedObject>,
}

impl PreparedFulfillment {
    fn one<T>(
        &self,
        what: &str,
        pick: impl Fn(&PreparedObject) -> Option<&T>,
    ) -> Result<&T, DsmError> {
        let mut found = self.objects.iter().filter_map(pick);
        match (found.next(), found.next()) {
            (Some(one), None) => Ok(one),
            (None, ..) => Err(refuse(format!("the prepared fulfillment holds no {what}"))),
            (Some(..), Some(..)) => Err(refuse(format!(
                "the prepared fulfillment holds two of its {what}: this device's state cannot be \
                 reconciled, and nothing is signed or completed"
            ))),
        }
    }
    fn precommit(&self) -> Result<&TraderPrecommitBody, DsmError> {
        self.one("precommit", |o| match o {
            PreparedObject::Precommit(s) => Some(s),
            _ => None,
        })
    }
    fn preimage(&self) -> Result<&SettlementPreimage, DsmError> {
        self.one("preimage", |o| match o {
            PreparedObject::Preimage(p) => Some(p),
            _ => None,
        })
    }
    pub(crate) fn fulfillment(&self) -> Result<&Signed<TraderFulfillmentBody>, DsmError> {
        self.one("fulfillment", |o| match o {
            PreparedObject::Fulfillment(s) => Some(s),
            _ => None,
        })
    }
}

/// What preparing a draft came to.
pub(crate) enum Prepared {
    Published(PreparedFulfillment, Box<Gated>),
    HeadMoved(String),
}

/// What the gate established for a published fulfillment, in hand for the
/// stages after it: the trader's own closure objects, and the evidence `F`'s
/// conformance was decided Valid on. The install decides over the same
/// evidence and the exercise carries it, so it is acquired once. And the
/// legs' proofs, started when the conformance was decided: the exercise
/// carries their records.
pub(crate) struct Gated {
    own_objects: BTreeMap<dsm::sofi::wire::ValidationRef, Vec<u8>>,
    evidence: dsm::sofi::conformance::ConformanceEvidence,
    proofs: Option<LegProofs>,
}

/// The fulfillment this device prepared on position `position` at root
/// `parent`, if it froze one: read back from its frozen objects, which must
/// hold one precommit built there, one preimage and one fulfillment of that
/// precommit. Anything else is state this device cannot reconcile, and is
/// refused.
pub(crate) fn prepared_fulfillment(
    position: u64,
    parent: &D32,
) -> Result<Option<PreparedFulfillment>, DsmError> {
    let rows = crate::storage::client_db::frozen_publication_artifact::list_with_purpose_and_root(
        &prepared_purpose(position),
        parent,
    )
    .map_err(|e| storage("prepared fulfillment", e))?;
    if rows.is_empty() {
        return Ok(None);
    }
    let mut objects = Vec::with_capacity(rows.len());
    for row in &rows {
        objects.push(
            PreparedObject::recognize(&row.object_key, &row.payload).map_err(|why| {
                refuse(format!(
                    "a prepared fulfillment's object: {why}; this device's state cannot be \
                 reconciled, and nothing is signed or completed"
                ))
            })?,
        );
    }
    let prepared = PreparedFulfillment { objects };
    let precommit = prepared.precommit()?;
    if precommit.void_root() != parent
        || precommit.position() != position
        || prepared.fulfillment()?.body.precommit_id() != &derive::precommit_id(precommit)
    {
        return Err(refuse(
            "the prepared fulfillment is not one fulfillment of a precommit on this parent: this \
             device's state cannot be reconciled, and nothing is signed or completed",
        ));
    }
    prepared.preimage()?;
    Ok(Some(prepared))
}

/// The successor keys the fulfillment this device prepared on position
/// `position` at root `parent` names, one `(vault, leg parent root,
/// attempt)` per leg in `F`'s order, if it froze one: read from its frozen
/// precommit and fulfillment alone, `F` naming that precommit. Anything else
/// is state this device cannot reconcile, and is refused.
pub(crate) fn prepared_attempts(
    position: u64,
    parent: &D32,
) -> Result<Option<Vec<(D32, D32, u64)>>, DsmError> {
    use dsm::common::domain_tags as tags;
    let rows = crate::storage::client_db::frozen_publication_artifact::list_with_purpose_and_root(
        &prepared_purpose(position),
        parent,
    )
    .map_err(|e| storage("prepared fulfillment", e))?;
    let mut objects = Vec::with_capacity(2);
    for row in &rows {
        let Some((namespace, ..)) =
            crate::storage::client_db::frozen_publication_artifact::parse_immutable_object_key(
                &row.object_key,
            )
        else {
            return Err(refuse(format!("{} is no object address", row.object_key)));
        };
        let ns = namespace.source_bytes();
        if ns == tags::TAG_DSM_SOFI_PRECOMMIT_OBJECT.source_bytes()
            || ns == tags::TAG_DSM_SOFI_FULFILLMENT_OBJECT.source_bytes()
        {
            objects.push(
                PreparedObject::recognize(&row.object_key, &row.payload)
                    .map_err(|why| refuse(format!("a prepared fulfillment's object: {why}")))?,
            );
        }
    }
    if objects.is_empty() {
        return Ok(None);
    }
    let prepared = PreparedFulfillment { objects };
    let (precommit, fulfillment) = (prepared.precommit()?, prepared.fulfillment()?);
    if precommit.void_root() != parent
        || precommit.position() != position
        || fulfillment.body.precommit_id() != &derive::precommit_id(precommit)
    {
        return Err(refuse(
            "the prepared fulfillment is not one fulfillment of a precommit on this parent",
        ));
    }
    let mut attempts = Vec::with_capacity(fulfillment.body.attempts().len());
    for attempt in fulfillment.body.attempts() {
        let Some(leg) = precommit
            .legs()
            .iter()
            .find(|leg| leg.vault_id == attempt.vault_id)
        else {
            return Err(refuse("F names an attempt for a vault P has no leg for"));
        };
        attempts.push((leg.vault_id, leg.parent_root, attempt.attempt));
    }
    Ok(Some(attempts))
}

/// Freeze every object of `prepared`, bound to `parent`, in one transaction,
/// before any is published. The store freezes the fulfillment withheld,
/// owed to no set until its conformance is Valid ([`publish_gated`]).
fn freeze_prepared(
    set: &StorageSet,
    position: u64,
    parent: &D32,
    prepared: &PreparedFulfillment,
) -> Result<(), DsmError> {
    let purpose = prepared_purpose(position);
    let binding = crate::storage::client_db::get_connection()
        .map_err(|e| storage("prepared fulfillment", e))?;
    let mut conn = binding.lock().map_err(|e| {
        storage(
            "prepared fulfillment",
            format!("the store is poisoned: {e}"),
        )
    })?;
    let tx = conn
        .transaction()
        .map_err(|e| storage("prepared fulfillment", e))?;
    for object in &prepared.objects {
        let publication = object.publication();
        let bytes = publication
            .object_bytes()
            .map_err(|e| refuse(format!("a prepared object does not encode: {e:?}")))?;
        let key =
            crate::sdk::economic_registers::immutable_object_key(publication.namespace(), &bytes);
        crate::storage::client_db::frozen_publication_artifact::freeze_artifact_with_conn(
            &tx,
            &set.id(),
            &key,
            &bytes,
            parent,
            &purpose,
        )
        .map_err(|e| storage("prepared fulfillment", e))?;
    }
    tx.commit().map_err(|e| storage("prepared fulfillment", e))
}

/// Stages 3 to 5 of §31: validate the draft over acquired evidence, sign it,
/// freeze what it publishes, and publish it, the fulfillment only once its
/// conformance is Valid ([`publish_gated`]). The head does not move: a
/// device that stops here finds this fulfillment frozen against its parent
/// and completes it, and signs no other there (SA-71).
pub(crate) async fn prepare_fulfillment(
    set: &StorageSet,
    ctx: &VerifierContext<'_>,
    draft: UncheckedDraft,
    _turn: &crate::sdk::vault_proof_io::PositionTurn,
) -> Result<Prepared, DsmError> {
    // Stage 3.
    let verifier = ctx.verifier();
    let evidence = match verifier
        .acquire_evidence(draft.precommit(), draft.preimage(), &draft.carried())
        .map_err(verifier_error)?
    {
        Acquired::Complete(evidence) => evidence,
        Acquired::Exhausted(missing) => {
            return Err(storage(
                "evidence",
                format!("not in hand after the acquisition rounds: {missing:?}; nothing published"),
            ))
        }
    };
    let checked = check_draft(draft, &evidence).map_err(refuse)?;

    // Stage 6: each leg's live attempt, from the walk at its parent.
    let mut chains = BTreeMap::new();
    for leg in checked.precommit().legs() {
        chains.insert(
            leg.vault_id,
            verifier.chain(&leg.vault_id).map_err(verifier_error)?,
        );
    }
    let mut attempts = Vec::new();
    for leg in checked.precommit().legs() {
        match live_attempt(set, &verifier, &mut chains, &leg.vault_id, &leg.parent_root).await? {
            Ok(attempt) => attempts.push((leg.vault_id, attempt)),
            Err(why) => return Ok(Prepared::HeadMoved(why)),
        }
    }
    let att_a = crate::sdk::signing_authority::current_att_a()?;
    let produced = build_fulfillment(&checked, &attempts, att_a).map_err(refuse)?;
    // The legs' proof starts here, on a thread of its own, over the evidence
    // the draft was just checked on: it reads nothing of `F`'s signature,
    // of what is published or of `F`'s conformance, so it is made while
    // those are, and the exercise waits only for what is left of it. Where
    // it cannot start yet, the gate starts it once `F` conforms, and says
    // why.
    let proofs = match produced.publish.iter().find_map(|item| match item {
        ToPublish::Fulfillment(body) => Some(body),
        _ => None,
    }) {
        Some(fulfillment) => match LegProofs::start_over(
            &verifier,
            checked.precommit(),
            checked.preimage(),
            fulfillment,
            &evidence,
        )? {
            Ok(started) => Some(started),
            Err(why) => {
                log::info!(
                    "[sofi] position: its proofs are not started ahead of its signature: {why}"
                );
                None
            }
        },
        None => None,
    };
    let fulfillment_signature = sign(produced.signs.bytes())?;
    let objects = produced
        .publish
        .iter()
        .map(|item| match item {
            ToPublish::Setup(body) => PreparedObject::Setup(Signed {
                body: body.clone(),
                signature: fulfillment_signature.clone(),
            }),
            ToPublish::Precommit(body) => PreparedObject::Precommit(body.clone()),
            ToPublish::Preimage(preimage) => PreparedObject::Preimage(preimage.clone()),
            ToPublish::PolicyFulfillment(body) => PreparedObject::PolicyFulfillment(*body),
            ToPublish::Fulfillment(body) => PreparedObject::Fulfillment(Signed {
                body: body.clone(),
                signature: fulfillment_signature.clone(),
            }),
            ToPublish::PreBalance(balance) => PreparedObject::PreBalance(balance.clone()),
        })
        .collect();
    let prepared = PreparedFulfillment { objects };
    prepared.fulfillment()?;

    // SA-71: frozen before anything is published.
    freeze_prepared(
        set,
        checked.precommit().position(),
        checked.precommit().void_root(),
        &prepared,
    )?;
    // Stages 4 and 5.
    let gated = publish_gated(set, &verifier, &prepared, proofs).await?;
    Ok(Prepared::Published(prepared, Box::new(gated)))
}

/// Publish `prepared` in the order SoFi's producer rule fixes (L1738: "A
/// producer MUST obtain Valid before it publishes F"): every object but `F`,
/// each read back Stored; then `F`'s conformance over evidence the verifier
/// acquires, the predicate the install decides; and `F` itself only on
/// Valid, released from where it was withheld and read back Stored. An
/// Invalid `F` is refused with nothing of it put and the head unmoved;
/// evidence not yet in hand is the network's status, and `F` stays withheld.
///
/// `started` is the legs' proof where the caller started it when it built
/// `F`; with none, it is started here once `F` conforms.
async fn publish_gated<R: SofiReads>(
    set: &StorageSet,
    verifier: &Verifier<'_, R>,
    prepared: &PreparedFulfillment,
    started: Option<LegProofs>,
) -> Result<Gated, DsmError> {
    let ahead: Vec<Publication<'_>> = prepared
        .objects
        .iter()
        .filter(|object| !matches!(object, PreparedObject::Fulfillment(..)))
        .map(PreparedObject::publication)
        .collect();
    for published in publish_all(set, &ahead).await? {
        require_stored("route object", &published)?;
    }
    let precommit = prepared.precommit()?;
    let preimage = prepared.preimage()?;
    let fulfillment = prepared.fulfillment()?;
    let own_objects = own_closure_objects(set, precommit, preimage).await?;
    let objects = ExerciseObjects {
        precommit,
        preimage,
        fulfillment: &fulfillment.body,
        fulfillment_signature: &fulfillment.signature,
        own_objects: &own_objects,
    };
    let evidence = match verifier
        .acquire_conformance_evidence(&objects)
        .map_err(verifier_error)?
    {
        Acquired::Complete(evidence) => evidence,
        Acquired::Exhausted(missing) => {
            return Err(storage(
                "conformance evidence",
                format!(
                    "not in hand after the acquisition rounds: {missing:?}; the fulfillment stays \
                     withheld"
                ),
            ))
        }
    };
    match fulfillment_conformance(&fulfillment.body, &fulfillment.signature, &evidence) {
        Ok(FulfillmentConformance::Valid) => {}
        Ok(FulfillmentConformance::Invalid(why)) => {
            return Err(refuse(format!(
                "the fulfillment does not conform ({why:?}): it is not published, and the head \
                 does not move"
            )))
        }
        Err(missing) => {
            return Err(storage(
                "conformance evidence",
                format!("{missing:?} not in hand; the fulfillment stays withheld"),
            ))
        }
    }
    // The legs' proof, where the caller did not start it when it built `F`
    // (a fulfillment completed after a restart), starts here, on a thread of
    // its own, and is made while `F` is published, the position advances
    // and the pair is registered: the exercise waits only for what is left
    // of it. It is the proof stage 8 makes; where it cannot start yet,
    // stage 8 starts it and says why it is not made.
    let proofs = match started {
        Some(started) => Some(started),
        None => match LegProofs::start(verifier, &objects)? {
            Ok(started) => Some(started),
            Err(why) => {
                log::info!(
                    "[sofi] position: its proofs are not started ahead of the exercise: {why}"
                );
                None
            }
        },
    };
    let publication = Publication::Fulfillment {
        body: &fulfillment.body,
        signature: &fulfillment.signature,
    };
    let bytes = publication
        .object_bytes()
        .map_err(|e| refuse(format!("the fulfillment does not encode: {e:?}")))?;
    let key = crate::sdk::economic_registers::immutable_object_key(publication.namespace(), &bytes);
    crate::storage::client_db::frozen_publication_artifact::release_withheld(&key)
        .map_err(|e| storage("prepared fulfillment", e))?;
    require_stored("fulfillment", &publish(set, &publication).await?)?;
    Ok(Gated {
        own_objects,
        evidence,
        proofs,
    })
}

/// Stages 6 to 10 for a prepared fulfillment: published and gated first
/// when `gated` is `None` (a device that stopped before its transition may
/// not have finished publishing), then the transition, the install and the
/// exercise from what is in hand, and the resolution rounds.
async fn finish_prepared(
    core: &CoreSDK,
    set: &StorageSet,
    accepted: &AcceptedGeneses,
    kept: &KeptReadings,
    prepared: &PreparedFulfillment,
    gated: Option<Gated>,
    turn: &crate::sdk::vault_proof_io::PositionTurn,
) -> Result<PositionOutcome, DsmError> {
    let gated = match gated {
        Some(gated) => gated,
        None => {
            let standing = standing(core)?;
            let ctx = standing.context_kept(set, accepted, kept)?;
            publish_gated(set, &ctx.verifier(), prepared, None).await?
        }
    };
    let precommit = prepared.precommit()?;
    let preimage = prepared.preimage()?;
    let fulfillment = prepared.fulfillment()?;
    let Gated {
        own_objects,
        evidence,
        proofs,
    } = gated;
    let request = FulfillRequest {
        precommit,
        preimage,
        fulfillment: &fulfillment.body,
        fulfillment_signature: &fulfillment.signature,
        own_objects: &own_objects,
    };
    // Stage 6: the transition. The position is durable and fenced from here.
    fulfill(core, set, &request).await?;
    log::info!("[sofi] position: completing its fulfillment");
    if let Completion::NotTaken { position, why } =
        complete_fulfillment(core, set, accepted, kept, &request, &evidence, proofs).await?
    {
        log::info!("[sofi] position {position}: stages 7 and 8 not taken by the network this pass: {why:?}");
    }
    log::info!("[sofi] position: settling");
    settle(core, set, accepted, kept, turn).await
}

/// Stages 7 to 10 for the pending position: the install and the exercise
/// from what storage holds, then the resolution rounds. A stage the network
/// did not take this pass is the network's status, logged; the rounds still
/// read the position as storage holds it — another party may have carried
/// the pair or the exercise (§33) — and report `RetriesExhausted` if it does
/// not resolve. A refusal is an error, and reported as one.
async fn complete_and_settle(
    core: &CoreSDK,
    set: &StorageSet,
    accepted: &AcceptedGeneses,
    turn: &crate::sdk::vault_proof_io::PositionTurn,
) -> Result<PositionOutcome, DsmError> {
    let kept = &KeptReadings::default();
    log::info!("[sofi] position: completing its fulfillment");
    if let Completion::NotTaken { position, why } =
        complete_pending_fulfillment(core, set, accepted, kept).await?
    {
        log::info!("[sofi] position {position}: stages 7 and 8 not taken by the network this pass: {why:?}");
    }
    log::info!("[sofi] position: settling");
    settle(core, set, accepted, kept, turn).await
}

/// Amendment S16: the setup with each of `vault_ids` this device has none
/// with, admitted in order before the operation that needs it — one
/// transaction per vault, a position of its own that every later leg through
/// that vault names by `ρ` (§16, §29). A vault this device is already set up
/// with is passed over, so later trades reuse their setup.
pub(crate) async fn set_up_with(
    core: &CoreSDK,
    set: &StorageSet,
    vault_ids: &[D32],
    accepted: &AcceptedGeneses,
) -> Result<(), DsmError> {
    for vault_id in vault_ids {
        match standing(core)?.local.relationship(vault_id) {
            Some(..) => {}
            None => {
                setup(
                    core,
                    set,
                    &SetupIntent {
                        vault_id: *vault_id,
                    },
                    accepted,
                )
                .await?;
            }
        }
    }
    Ok(())
}

/// The route through `intent.vault_ids` at each vault's walked head, and
/// that this device can receive what it gives: checked before a setup is
/// admitted for it, so a route that cannot be built admits nothing.
async fn check_route(
    core: &CoreSDK,
    set: &StorageSet,
    standing: &Standing,
    intent: &TradeIntent,
    accepted: &AcceptedGeneses,
    kept: &KeptReadings,
) -> Result<(), DsmError> {
    let ctx = standing.context_kept(set, accepted, kept)?;
    let verifier = ctx.verifier();
    let mut vaults = Vec::with_capacity(intent.vault_ids.len());
    for at_head in heads_at_once(set, &verifier, &intent.vault_ids).await {
        vaults.push(at_head?.0);
    }
    let refs: Vec<Priced<'_>> = vaults.iter().map(VaultAtHead::priced).collect();
    let (token, amount) = planned_out(&plan(
        &refs,
        intent.token_in_policy_commit,
        intent.amount_in,
    )?)?;
    received(core, intent, &token, amount)
}

/// A route's output is the token the trader asked for, at least its minimum,
/// in a token this device adopted.
fn received(
    core: &CoreSDK,
    intent: &TradeIntent,
    token: &D32,
    amount: u64,
) -> Result<(), DsmError> {
    if *token != intent.token_out_policy_commit {
        return Err(refuse("the route does not give the token asked for"));
    }
    if amount < intent.min_amount_out {
        return Err(refuse(format!(
            "the route gives {amount}, below the minimum {}",
            intent.min_amount_out
        )));
    }
    let head = core
        .device_head()
        .ok_or_else(|| storage("device head", "none"))?;
    if !head.has_adopted(token) {
        return Err(refuse(
            "the output token is not adopted: adopt it before receiving it",
        ));
    }
    Ok(())
}

/// One round of a trade's draft: each vault walked to its head past its
/// withheld pairs, the route planned at the heads, and drafted from
/// `standing`.
pub(crate) async fn draft_trade(
    core: &CoreSDK,
    set: &StorageSet,
    intent: &TradeIntent,
    standing: &Standing,
    verifier: &Verifier<'_, LiveSofiReads<'_>>,
) -> Result<UncheckedDraft, DsmError> {
    // Each vault walked past its withheld pairs in turn: two vaults' walks
    // can meet one exercise of a split route and would each register its
    // pair. Each head's leaves and terms are then taken at once.
    let mut chains = Vec::with_capacity(intent.vault_ids.len());
    for (vault_id, chain) in intent
        .vault_ids
        .iter()
        .zip(chains_at_once(verifier, &intent.vault_ids).await)
    {
        chains.push(chain_past_withheld_pairs(set, verifier, vault_id, chain?).await?);
    }
    let verifier_ref = &verifier;
    let mut heads = Vec::with_capacity(intent.vault_ids.len());
    for at_head in
        futures::future::join_all(intent.vault_ids.iter().zip(chains).map(
            |(vault_id, chain)| async move { head_of(set, verifier_ref, vault_id, chain).await },
        ))
        .await
    {
        heads.push(at_head?.0);
    }
    log::info!("[sofi] trade: walked {} vault heads", heads.len());
    // A chain, or a split across two vaults of the pair (Amendment S19),
    // planned again at the heads walked now.
    let refs: Vec<Priced<'_>> = heads.iter().map(VaultAtHead::priced).collect();
    let planned = plan(&refs, intent.token_in_policy_commit, intent.amount_in)?;
    let (token, amount) = planned_out(&planned)?;
    received(core, intent, &token, amount)?;
    // Each vault's setup is found by its own index scan: all at once, in
    // hop order.
    let setup_refs =
        futures::future::try_join_all(heads.iter().map(|vault| {
            own_setup_ref(set, &standing.genesis, &standing.device_id, &vault.vault_id)
        }))
        .await?;
    let mut hops = Vec::new();
    let mut cores = Vec::new();
    let mut vaults = Vec::new();
    for (index, ((vault, p), setup_ref)) in heads.iter().zip(&planned).zip(setup_refs).enumerate() {
        let base = relationship_base(standing, &vault.vault_id)?;
        let (hop, post) = price_hop(vault, p.token_in, p.amount_in, setup_ref, index)?;
        cores.push(vault_core(standing, vault, &post, base)?);
        vaults.push((vault.vault_id, base));
        hops.push(hop);
    }
    let movements = [
        (token, amount, 0),
        (intent.token_in_policy_commit, 0, intent.amount_in),
    ];
    let trader = trader_core(standing, &movements, &vaults)?;
    let public_key = crate::sdk::signing_authority::current_public_key()?;
    let ctx = context(standing, set, &public_key, trader)?;
    draft_route(hops, cores, &ctx, &standing.local).map_err(refuse)
}

/// `sofi.trade` and `sofi.route` (§31): a route through `intent.vault_ids`
/// in hop order, priced at each vault's walked head. A vault this device has
/// no setup with is set up with first (Amendment S16).
pub async fn trade(
    core: &CoreSDK,
    set: &StorageSet,
    intent: &TradeIntent,
) -> Result<PositionOutcome, DsmError> {
    // The trade is made in this device's turn at a position, held until it
    // has its answer. Its proof is made from the proof accepted with each
    // vault's state before the swap is written (SoFi Amendment S36).
    let turn = &crate::sdk::vault_proof_io::PositionTurn::take().await;
    // One memo for the whole operation: the check, the setups, the plan at
    // the heads and the settle each read a vault's genesis from it.
    let accepted = &AcceptedGeneses::default();
    // And one store of what its contexts read and keep: the check's, the
    // walk at the heads' and the draft's.
    let kept = &KeptReadings::default();
    {
        let standing = standing(core)?;
        let unset = intent
            .vault_ids
            .iter()
            .any(|vault_id| standing.local.relationship(vault_id).is_none());
        if unset {
            check_route(core, set, &standing, intent, accepted, kept).await?;
        }
    }
    set_up_with(core, set, &intent.vault_ids, accepted).await?;
    // Each stage logs where it ends; the log's own timestamps time it.
    log::info!(
        "[sofi] trade: set up with each of {} vaults",
        intent.vault_ids.len()
    );
    // The vault can move under the draft — another trade consumes the head
    // the plan was priced at — before anything is published: the trade is
    // re-planned at the new head, up to TRADE_REPLANS times.
    let mut moved = String::new();
    for round in 1..=TRADE_REPLANS {
        let standing = standing(core)?;
        let verifying = standing.context_kept(set, accepted, kept)?;
        let verifier = verifying.verifier();
        let draft = draft_trade(core, set, intent, &standing, &verifier).await?;
        log::info!("[sofi] trade: drafted");
        match exercise_draft_at_head(core, set, &verifying, draft, accepted, turn).await? {
            Drafted::Position(outcome) => return Ok(outcome),
            Drafted::HeadMoved(why) => {
                log::info!("[sofi] trade: re-planning ({round}/{TRADE_REPLANS}): {why}");
                moved = why;
            }
        }
    }
    Err(refuse(format!(
        "the vault moved under the trade {TRADE_REPLANS} times: {moved}"
    )))
}

// ── §32 Closing a vault ────────────────────────────────────────────────────

/// Only the vault's origin owner closes it (§19.7).
fn only_the_owner(standing: &Standing, vault: &VaultAtHead) -> Result<(), DsmError> {
    if vault.state.owner_genesis != standing.genesis
        || vault.state.owner_device_id != standing.device_id
    {
        return Err(refuse("only the vault's origin owner closes it"));
    }
    Ok(())
}

/// `sofi.close` (§32): the owner's full close of its own vault, a one-hop
/// route under its release policy that credits both reserves. The owner's
/// first Close sets up with its vault first (Amendment S16).
pub async fn close(
    core: &CoreSDK,
    set: &StorageSet,
    intent: &CloseIntent,
) -> Result<PositionOutcome, DsmError> {
    // A close is made in this device's turn at a position, as a trade is.
    let turn = &crate::sdk::vault_proof_io::PositionTurn::take().await;
    let accepted = &AcceptedGeneses::default();
    {
        let standing = standing(core)?;
        if standing.local.relationship(&intent.vault_id).is_none() {
            let ctx = standing.context(set, accepted)?;
            let verifier = ctx.verifier();
            let (vault, ..) = vault_at_head(set, &verifier, &intent.vault_id).await?;
            only_the_owner(&standing, &vault)?;
        }
    }
    set_up_with(core, set, &[intent.vault_id], accepted).await?;
    let standing = standing(core)?;
    let verifying = standing.context(set, accepted)?;
    let verifier = verifying.verifier();
    let chain = chain_past_withheld_pairs(
        set,
        &verifier,
        &intent.vault_id,
        verifier.chain(&intent.vault_id).map_err(verifier_error)?,
    )
    .await?;
    let (vault, ..) = head_of(set, &verifier, &intent.vault_id, chain).await?;
    only_the_owner(&standing, &vault)?;
    let setup_ref = own_setup_ref(
        set,
        &standing.genesis,
        &standing.device_id,
        &intent.vault_id,
    )
    .await?;
    let base = relationship_base(&standing, &intent.vault_id)?;
    let retired =
        retire_vault_post(&vault.state).map_err(|refusal| refuse(format!("{refusal:?}")))?;
    let dlv = vault_core(&standing, &vault, &retired, base)?;
    let policies = vault.market()?;
    let (token_a, token_b) = (*policies.market.token_a(), *policies.market.token_b());
    let head = core
        .device_head()
        .ok_or_else(|| storage("device head", "none"))?;
    if !head.has_adopted(&token_a) || !head.has_adopted(&token_b) {
        return Err(refuse(
            "both reserve tokens must be adopted before they are released",
        ));
    }
    let movements = [
        (token_a, vault.state.reserve_a, 0),
        (token_b, vault.state.reserve_b, 0),
    ];
    let trader = trader_core(&standing, &movements, &[(intent.vault_id, base)])?;
    let public_key = crate::sdk::signing_authority::current_public_key()?;
    let ctx = context(&standing, set, &public_key, trader)?;
    let draft = draft_close(
        intent.vault_id,
        vault.root,
        setup_ref,
        vault.state.reserve_a,
        vault.state.reserve_b,
        dlv,
        &ctx,
        &standing.local,
    )
    .map_err(refuse)?;
    exercise_draft(core, set, &verifying, draft, accepted, turn).await
}

// ── §33 Relaying ───────────────────────────────────────────────────────────

/// `sofi.relay` (§33): the trader's lineage is walked to `p = q − 1`, whose
/// root routes the position pair; `F` is read at `K_ful(q)` and its
/// exercise and copies carried. It needs nothing from the trader.
pub async fn relay(set: &StorageSet, intent: &RelayIntent) -> Result<Relayed, DsmError> {
    let parent_position = intent
        .position
        .checked_sub(1)
        .ok_or_else(|| refuse("position 0 has no fulfillment"))?;
    let network = committed_network_id()?;
    let resolver = LiveRegisterResolver {
        set,
        runtime: tokio::runtime::Handle::current(),
        expected_network_id: network.clone(),
        checkpoint: crate::sdk::native_reserve::Checkpoint::Sealed,
    };
    let ctx = VerifierContext::new(set, None, None)?;
    let parent = resolve_peer(
        &resolver,
        &network,
        &intent.trader_genesis,
        &intent.trader_device_id,
        parent_position,
        &ctx.peer_position_resolver(),
    )
    .map_err(|failure| {
        refuse(format!(
            "the trader's lineage at {parent_position}: {failure:?}"
        ))
    })?;
    let parent_root = parent.validated_root().economic_root();
    let registration = ctx
        .verifier()
        .read_registration(
            &intent.trader_genesis,
            &intent.trader_device_id,
            intent.position,
            &parent_root,
        )
        .map_err(verifier_error)?
        .map_err(|missing| storage("position pair", format!("not decided yet: {missing:?}")))?;
    let fulfillment = match registration.into_registration() {
        Registration::Registered(signed) => signed,
        Registration::NeverRegistered { .. } => {
            return Err(refuse("the position holds no fulfillment"))
        }
        Registration::Held(..) | Registration::RootTaken { .. } | Registration::Unresolved => {
            return Err(refuse("no fulfillment is registered at the position yet"))
        }
    };
    let relayed = relay_fulfillment(set, &derive::fulfillment_id(&fulfillment.body)).await?;
    let mut cells_written = 0u32;
    for report in &relayed.pair {
        if report.leader() == crate::sdk::route_seats::AtLeader::Link {
            cells_written += 1;
        }
    }
    for leg in &relayed.legs {
        if leg.leader == crate::sdk::route_seats::AtLeader::Link {
            cells_written += 1;
        }
    }
    Ok(Relayed { cells_written })
}

// ── Resolving the device's own position ────────────────────────────────────

/// `sofi.resolve`: finish this device's pending fulfillment from what storage
/// holds — install and exercise, idempotently — and resolve it.
pub async fn resolve(core: &CoreSDK, set: &StorageSet) -> Result<PositionOutcome, DsmError> {
    let turn = &crate::sdk::vault_proof_io::PositionTurn::take().await;
    complete_and_settle(core, set, &AcceptedGeneses::default(), turn).await
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;
    use crate::sdk::storage_node_sdk::SetClient;
    use dsm::common::domain_tags::TAG_DSM_SOFI_REL_INDEX;
    use dsm::crypto::domain::TaggedHashDomain;

    /// A route search walks only the vaults that can be in a route: the one
    /// pairing ERA and WILD, and the two legs of the chain WILD→TKN→ERA.
    fn lane(i: u8) -> [u8; 32] {
        [0x30 + i; 32]
    }

    fn trader(i: u16) -> ([u8; 32], [u8; 32]) {
        let mut g = [0x51; 32];
        g[..2].copy_from_slice(&i.to_be_bytes());
        (g, [0x52; 32])
    }

    /// MR-DSM-0215: pricing is checked integer arithmetic and the choice a
    /// function of the candidates and the trader, so two conforming SDKs given
    /// the same vault states choose byte-identical routes. Each vault alone
    /// and each pair split are priced from the same reserves, and the route
    /// chosen is the same whatever order the candidates were enumerated in.
    ///
    /// MUTATION CONTROL: breaking ties by candidate position instead of the
    /// route-lane order turns this red.
    #[test]
    fn the_same_vault_states_choose_the_same_route_in_any_enumeration_order() {
        use dsm::dlv::route_commit::constant_product_output;
        let reserves: [(u64, u64); 4] = [(100, 1_000), (100, 1_000), (100, 1_000), (90, 900)];
        let price = |amount: u64, (a, b): (u64, u64)| {
            constant_product_output(amount, a, b, 30).expect("priced within the reserves")
        };
        let mut routes: Vec<(u64, Vec<[u8; 32]>)> = reserves
            .iter()
            .zip(0u8..)
            .map(|(r, i)| (price(10, *r), vec![lane(i)]))
            .collect();
        for (i, a) in reserves.iter().enumerate() {
            for (j, b) in reserves.iter().enumerate().skip(i + 1) {
                let lanes = vec![lane(i as u8), lane(j as u8)];
                routes.push((price(5, *a) + price(5, *b), lanes));
            }
        }
        for t in 0..20 {
            let (g, d) = trader(t);
            let chosen = |candidates: &[(u64, Vec<[u8; 32]>)]| {
                candidates[route_order(candidates, (&g, &d))
                    .first()
                    .copied()
                    .expect("a route")]
                .clone()
            };
            let reference = chosen(&routes);
            let mut reversed = routes.clone();
            reversed.reverse();
            assert_eq!(chosen(&reversed), reference, "trader {t}, reversed");
            for k in 1..routes.len() {
                let mut rotated = routes.clone();
                rotated.rotate_left(k);
                assert_eq!(chosen(&rotated), reference, "trader {t}, rotated by {k}");
            }
        }
    }

    /// MR-DSM-0215: a split is the same route whichever order its two legs
    /// are listed in. A search builds each split in the order discovery
    /// returned the pair's vaults (`find_route`), so two SDKs reading one
    /// index can list one split in two hop orders. Four equal vaults, every
    /// pair a split that beats any vault alone by more than the tolerance:
    /// for each of twenty traders, the split chosen from the candidates as
    /// built and the one chosen with every split's legs reversed spend the
    /// same two vaults.
    ///
    /// MUTATION CONTROL: hashing the route lane over the legs in hop order,
    /// not sorted, turns this red.
    #[test]
    fn a_split_is_chosen_the_same_whichever_order_its_legs_are_listed_in() {
        let mut built: Vec<(u64, Vec<[u8; 32]>)> = (0..4).map(|i| (100, vec![lane(i)])).collect();
        for i in 0..4 {
            for j in i + 1..4 {
                built.push((300, vec![lane(i), lane(j)]));
            }
        }
        let reversed: Vec<(u64, Vec<[u8; 32]>)> = built
            .iter()
            .map(|(out, legs)| (*out, legs.iter().rev().copied().collect()))
            .collect();
        for t in 0..20 {
            let (g, d) = trader(t);
            let spent = |candidates: &[(u64, Vec<[u8; 32]>)]| {
                let chosen = route_order(candidates, (&g, &d))
                    .first()
                    .copied()
                    .expect("a route");
                let mut legs = candidates[chosen].1.clone();
                legs.sort();
                legs
            };
            let as_built = spent(&built);
            assert_eq!(as_built.len(), 2, "trader {t} takes a split");
            assert_eq!(spent(&reversed), as_built, "trader {t}");
        }
    }

    /// Five equal vaults of a pair, each alone or split in two: a small
    /// trade's split is within the tolerance of a single vault, so each
    /// trader takes one vault alone — the same one every time — and traders
    /// spread over all five instead of piling into the first.
    #[test]
    fn near_equal_routes_spread_traders_over_a_pairs_vaults() {
        let mut routes: Vec<(u64, Vec<[u8; 32]>)> =
            (0..5).map(|i| (1_000, vec![lane(i)])).collect();
        for i in 0..5 {
            for j in i + 1..5 {
                routes.push((1_020, vec![lane(i), lane(j)]));
            }
        }
        let mut chosen = std::collections::BTreeSet::new();
        for t in 0..60 {
            let (g, d) = trader(t);
            let pick = route_order(&routes, (&g, &d))
                .first()
                .copied()
                .expect("a route");
            assert_eq!(
                routes[pick].1.len(),
                1,
                "a single vault within the tolerance"
            );
            assert_eq!(
                route_order(&routes, (&g, &d)).first().copied(),
                Some(pick),
                "one trader, one route"
            );
            chosen.insert(routes[pick].1[0]);
        }
        assert_eq!(chosen.len(), 5, "the traders spread over every vault");
    }

    /// Both sides of the tolerance band, to the base unit: a single vault
    /// exactly `ROUTE_TOLERANCE_BPS` below a split is inside the band
    /// (inclusive) and wins on fewer legs; one base unit lower is outside it,
    /// and the economically better split wins.
    #[test]
    fn the_tolerance_band_is_inclusive_to_the_base_unit() {
        let (g, d) = trader(3);
        let best = 10_000u64;
        let at_band = best * (10_000 - ROUTE_TOLERANCE_BPS) / 10_000;
        let inside = vec![(at_band, vec![lane(0)]), (best, vec![lane(0), lane(1)])];
        assert_eq!(
            route_order(&inside, (&g, &d)).first().copied(),
            Some(0),
            "inside: fewer legs win"
        );
        let outside = vec![(at_band - 1, vec![lane(0)]), (best, vec![lane(0), lane(1)])];
        assert_eq!(
            route_order(&outside, (&g, &d)).first().copied(),
            Some(1),
            "outside: the split wins"
        );
    }

    /// A split that beats every single vault by more than the tolerance is
    /// taken; a single vault far below the best is never; no routes, none.
    #[test]
    fn a_materially_better_route_wins_and_a_poor_one_never_does() {
        let (g, d) = trader(7);
        let big = vec![
            (1_000, vec![lane(0)]),
            (1_000, vec![lane(1)]),
            (1_100, vec![lane(0), lane(1)]),
        ];
        assert_eq!(route_order(&big, (&g, &d)).first().copied(), Some(2));
        let poor = vec![(900, vec![lane(0)]), (1_000, vec![lane(1)])];
        assert_eq!(route_order(&poor, (&g, &d)).first().copied(), Some(1));
        assert_eq!(route_order(&[], (&g, &d)).first().copied(), None);
    }

    /// An ERA vault of an unrelated pair, and a chain whose second leg is
    /// missing, take no part in any route and are never walked.
    #[test]
    fn a_route_search_walks_only_the_vaults_a_route_can_use() {
        let (wild, era, tkn, other, lone) = ([1u8; 32], [2u8; 32], [3u8; 32], [4u8; 32], [5u8; 32]);
        let vault = |id: u8, a: D32, b: D32| Paired {
            vault_id: [id; 32],
            tokens: (a, b),
        };
        let firsts = [
            vault(10, wild, era),
            vault(11, tkn, wild),
            vault(12, wild, lone),
        ];
        let seconds = [
            vault(10, wild, era),
            vault(20, era, tkn),
            vault(21, other, era),
        ];
        assert_eq!(
            route_legs(&firsts, &seconds, &wild, &era),
            vec![[10; 32], [11; 32], [20; 32]],
            "the direct vault and the WILD→TKN→ERA legs; not ERA/OTHER, not WILD/LONE"
        );
        // a chain whose second leg is missing is never walked
        let no_direct = [vault(20, era, tkn), vault(21, other, era)];
        assert!(route_legs(&[vault(12, wild, lone)], &no_direct, &wild, &era).is_empty());
        // the WILD/ERA vault ERA's index names is direct, though WILD's read did not reach it (Amendment S16)
        assert_eq!(
            route_legs(&[vault(12, wild, lone)], &seconds, &wild, &era),
            vec![[10; 32]]
        );
    }

    /// Amendment S16: a vault pairing the two tokens is found through either
    /// token's index. The native token's index is read only to its bound, so a
    /// new market's vault may be missing from the input token's read and named
    /// only by the output token's; it is walked all the same, once.
    #[test]
    fn a_direct_vault_found_only_by_the_output_tokens_index_is_walked() {
        let (era, dbucks, wild) = ([2u8; 32], [6u8; 32], [1u8; 32]);
        let vault = |id: u8, a: D32, b: D32| Paired {
            vault_id: [id; 32],
            tokens: (a, b),
        };
        // ERA's read stopped at its bound before the ERA/DBUCKS vault
        let firsts = [vault(10, wild, era), vault(11, era, wild)];
        let seconds = [vault(30, dbucks, era)];
        assert_eq!(
            route_legs(&firsts, &seconds, &era, &dbucks),
            vec![[30; 32]],
            "the ERA/DBUCKS vault, from DBUCKS's index; not the ERA/WILD vaults, which reach no DBUCKS"
        );
        // found by both indexes: walked once
        let both = [vault(30, dbucks, era), vault(10, wild, era)];
        assert_eq!(route_legs(&both, &seconds, &era, &dbucks), vec![[30; 32]]);
    }

    /// MR-STOR-0021 (storage §4): a setup candidate whose bytes no member
    /// returns — listed by a hostile member, for an honest one appends only
    /// what it holds — may be this device's setup, so a relationship-index
    /// scan that met one is a network failure; only a scan whose every
    /// candidate was established says no admitted setup is published. On the
    /// storage node's own code, on Postgres.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[serial_test::serial]
    async fn a_setup_scan_that_met_an_unestablished_candidate_is_not_a_refusal() {
        let fleet = crate::test_support::one_device::Fleet::start();
        let set = crate::sdk::storage_set::canonical_set(crate::economic_fixtures::NETWORK)
            .expect("the pinned set");
        let client = SetClient::new(&set).expect("a client of the set");
        let index = TAG_DSM_SOFI_REL_INDEX.source_bytes();
        let (genesis, device_id) = ([0x61; 32], [0x62; 32]);

        // Held bytes that are not a setup: every candidate established.
        let held_vault = [0x63; 32];
        let domain = TaggedHashDomain::try_new(b"DSM/test/not-a-setup").expect("domain");
        let garbage = b"these bytes decode as no setup";
        assert_eq!(client.put_immutable(domain, garbage).await, 5);
        let held = dsm::storage_object::immutable_addr(domain, garbage);
        let locator = derive::relationship_index_key(&genesis, &device_id, &held_vault);
        assert_eq!(client.append_index(index, &locator, &held).await, 5);
        assert!(matches!(
            own_setup_ref(&set, &genesis, &device_id, &held_vault).await,
            Err(DsmError::InvalidOperation(_))
        ));

        // An address whose bytes no member holds, listed by a hostile member:
        // not established.
        let unknown_vault = [0x64; 32];
        let locator = derive::relationship_index_key(&genesis, &device_id, &unknown_vault);
        assert_eq!(client.append_index(index, &locator, &[0x98; 32]).await, 0);
        let hostile = fleet.nodes().nodes[0].member_id.clone();
        fleet
            .nodes()
            .list_unheld(&hostile, index, &locator, &[0x98; 32])
            .await;
        assert!(matches!(
            own_setup_ref(&set, &genesis, &device_id, &unknown_vault).await,
            Err(DsmError::Storage { .. })
        ));
    }
}
