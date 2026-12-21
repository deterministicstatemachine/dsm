// SPDX-License-Identifier: MIT OR Apache-2.0

//! Device state: the canonical per-device head
//!
//! This module defines [`DeviceState`] — the authoritative representation of a
//! DSM device's state. It consists of:
//!
//! - Per-Device SMT whose root `r_A` is the device's head pointer
//! - Device-level fungible token balances keyed by CPTA `policy_commit` (§9)
//! - Per-relationship chain tips + minimal acceptance material
//!
//! Advances take the device from `r_A → r'_A` via a single SMT leaf replace
//!. The design follows first-commit-wins semantics: each advance is an
//! atomic head update. Concurrency is structurally impossible at the head
//! level — two attempted advances from the same `r_A` will each see the same
//! parent root, build valid successors, and race at the caller's CAS step;
//! the loser's receipt references a stale `r_A` and is rejected.
//!
//! Per §4.3, this module contains **no counters, no timestamps, no heights**
//! in any acceptance predicate or canonical hash. Ordering is by hash
//! adjacency: each [`RelationshipChainState`] embeds its predecessor
//! tip `h_{i-1}`. Per-transition entropy (§11) makes state identity unique
//! even when balance values round-trip.

use std::collections::BTreeMap;
use std::fmt;

use crate::crypto::blake3::dsm_domain_hasher;
use crate::merkle::sparse_merkle_tree::SparseMerkleTree;
use crate::types::error::DsmError;
use crate::types::offline_account::{offline_account_leaf_key, OfflineAccount};
use crate::core::relationship_lifecycle::{next_lifecycle, RelationshipLifecycle};
use crate::types::operations::Operation;

/// The canonical per-device head per §2.2.
///
/// `DeviceState` stores **current truth only** — tip-per-relationship plus
/// device-level fungible balances. Full per-relationship history lives in
/// BCR archives, not here.
#[derive(Clone)]
pub struct DeviceState {
    /// Genesis digest `G_A` (§2.4–§2.5). Immutable 32 bytes.
    genesis: [u8; 32],

    /// Device identifier `DevID_A = BLAKE3("DSM/devid\0" ‖ pk ‖ att)`.
    devid: [u8; 32],

    /// Device's SPHINCS+ public key for receipt signatures.
    public_key: Vec<u8>,

    /// Per-Device SMT. Leaves: `rel_key → chain_tip`. Root is `r_A`.
    smt: SparseMerkleTree,

    /// Device-level fungible token balances.
    ///
    /// Keyed by the **32-byte CPTA `policy_commit`** per §9 — not by a
    /// token_id string. This eliminates any runtime policy-resolution
    /// dependency in canonical hashing: a verifier reproducing a
    /// [`RelationshipChainState`] hash only needs the 32-byte keys from
    /// the state itself, never a CPTA lookup.
    ///
    /// `BTreeMap` for deterministic iteration order during canonical hashing.
    balances: BTreeMap<[u8; 32], u64>,

    /// Per-relationship current tip cache. Mirrors the SMT leaf values plus
    /// the minimum acceptance material needed to build the next advance
    /// (embedded parent, balance witness, counterparty binding).
    ///
    /// Canonical source of truth is [`SparseMerkleTree`]; this map is a
    /// fast-path for building successors without archive fetches.
    tips: BTreeMap<[u8; 32], RelChainTip>,

    /// Legacy compat anchor: if a State was bootstrapped via `set_state`,
    /// its hash is stored here so that `verify_state` and similar legacy
    /// checks have a head_hash to compare against. Strictly compat path —
    /// new code reads `root()` (the SMT root, §2.2 canonical).
    legacy_anchor: Option<[u8; 32]>,

    /// Non-relationship SMT leaves that also commit into the device root `r_A`:
    /// the token adoption leaves [`Self::advance`] writes. The [`SparseMerkleTree`] is the canonical source
    /// of truth for their VALUE, but — exactly like [`Self::tips`] — this map is the
    /// enumerable record needed to REPLAY them in [`Self::restore`]. Without it a state that
    /// has any such leaf recomputes a different root on reload (the leaf is in the stored root
    /// but absent from the replayed one), bricking the wallet. `BTreeMap` for deterministic
    /// iteration during persistence.
    extra_leaves: BTreeMap<[u8; 32], [u8; 32]>,

    /// The offline accounts, one per enrolled anchor bundle `B`: value moved out of the online
    /// balance by a canonical load, held in an SMT of its own whose root is the device-SMT leaf
    /// at `offline_account_leaf_key(B)` (see [`crate::types::offline_account`]). Each account
    /// holds its allocations, the software counter and the offline frontier. The device leaf is
    /// derived from the account, so [`Self::restore`] rebuilds it from this map. Mutated only by
    /// opening, the boundaries and the offline-bearer spend inside [`Self::advance`].
    offline_accounts: BTreeMap<[u8; 32], OfflineAccount>,

    /// The economic admission in flight, if any — the authoritative fence
    /// state for [`Self::advance`].
    ///
    /// Deliberately **not** a parameter of `advance`. A caller-supplied
    /// `pending: bool` would move the bypass one argument inward: any caller
    /// wanting to spend fenced value would simply pass `false`. It rides on
    /// the head instead, so the gate reads state the persistence layer put
    /// there and no call site can choose otherwise.
    ///
    /// Also deliberately **not** part of `encode_device_state`. Serializing it
    /// would require a `DEVICE_STATE_VERSION` bump, which under the beta
    /// no-legacy rule means wiping every existing head. It is durably held in
    /// its own table and re-attached on load; [`Self::restore`] requires it as
    /// an argument so every rebuild path must supply it or fail to compile.
    pending_economic_admission: Option<crate::economic::admission::PendingEconomicAdmission>,
}

impl fmt::Debug for DeviceState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeviceState")
            .field("genesis", &hex_short(&self.genesis))
            .field("devid", &hex_short(&self.devid))
            .field("root", &hex_short(&self.root()))
            .field("balances", &self.balances.len())
            .field("tips", &self.tips.len())
            .finish()
    }
}

fn hex_short(b: &[u8; 32]) -> String {
    let mut s = String::with_capacity(16);
    for byte in &b[..8] {
        s.push_str(&format!("{byte:02x}"));
    }
    s
}

/// A device head Core produced: the genesis head, a head restored from this
/// device's own persisted encoding, or a head one of Core's transitions made
/// from a realized head. The realization predicate is the only way a state
/// comes into existence (DSM §78, MR-DSM-0243/0244): this is the only kind
/// [`StateMachine::set_device_head`](crate::core::state_machine::StateMachine::set_device_head)
/// installs, its field is private, and nothing outside Core builds one, so a
/// head assembled any other way does not compile into an install. Reading goes
/// through `Deref`; every transition is a method here, taking a realized head
/// and returning one.
#[derive(Clone)]
pub struct RealizedHead(DeviceState);

/// What each closed offline account held, by bundle: token id to amount, what was loaded and what
/// was received offline alike ([`crate::types::offline_account::OfflineAccount::held`]).
pub type ClosedOfflineHoldings = BTreeMap<[u8; 32], BTreeMap<[u8; 32], u64>>;

impl RealizedHead {
    /// A head one of Core's own transitions produced.
    pub(crate) fn of(state: DeviceState) -> Self {
        Self(state)
    }

    /// The head as a plain value, for a caller that only reads, persists or
    /// simulates from it. It is never installed again without passing back
    /// through Core.
    pub fn into_head(self) -> DeviceState {
        self.0
    }

    /// One transition on `rel_key`: see [`DeviceState::advance`].
    pub fn advance(
        &self,
        rel_key: [u8; 32],
        counterparty_devid: [u8; 32],
        operation: Operation,
        deltas: &[BalanceDelta],
        offline: Option<OfflineMove>,
    ) -> Result<AdvanceOutcome, DsmError> {
        self.0
            .advance(rel_key, counterparty_devid, operation, deltas, offline)
    }

    /// An admitted payment's or burn's staged successor installed once: see
    /// [`DeviceState::install_admitted_candidate`].
    pub fn install_admitted_candidate(
        &self,
        registered: &crate::economic::register::RegisteredEconomicRoot,
        successor: &crate::economic::successor_evidence::VerifiedDsmSuccessor,
        candidate: &RelationshipChainState,
        deltas: &[BalanceDelta],
    ) -> Result<AdvanceOutcome, DsmError> {
        self.0
            .install_admitted_candidate(registered, successor, candidate, deltas)
    }

    /// The relationship with `counterparty_devid` established at its `h_0`:
    /// see [`DeviceState::establish_relationship`].
    pub fn establish_relationship(
        &self,
        counterparty_devid: [u8; 32],
    ) -> Result<RealizedHead, DsmError> {
        self.0.establish_relationship(counterparty_devid).map(Self)
    }

    /// The relationship with `counterparty_devid` established on this device
    /// alone, its ESTABLISH step applied: see
    /// [`DeviceState::relationship_established_by_fixture`].
    pub fn relationship_established_by_fixture(
        &self,
        counterparty_devid: [u8; 32],
    ) -> Result<RealizedHead, DsmError> {
        self.0
            .relationship_established_by_fixture(counterparty_devid)
            .map(Self)
    }

    /// This head with `pending` as its admission in flight: see
    /// [`DeviceState::with_pending_economic_admission`].
    pub fn with_pending_economic_admission(
        &self,
        pending: Option<crate::economic::admission::PendingEconomicAdmission>,
    ) -> RealizedHead {
        Self(self.0.with_pending_economic_admission(pending))
    }

    /// This head after a resolved SoFi position: see
    /// [`DeviceState::with_resolved_position`].
    pub fn with_resolved_position(
        &self,
        balances: &crate::sofi::lineage::ResolvedBalances,
    ) -> Result<RealizedHead, DsmError> {
        self.0.with_resolved_position(balances).map(Self)
    }

    /// This head with the offline account of `bundle` advanced by `hops`, the
    /// steps final at its origin cells after it: see
    /// [`DeviceState::advanced_by_cells`].
    pub fn advanced_by_cells(
        &self,
        bundle: &[u8; 32],
        anchor: &crate::types::offline_chain::ChainAnchor,
        hops: &[crate::types::offline_chain::AccountHop],
    ) -> Result<RealizedHead, DsmError> {
        self.0.advanced_by_cells(bundle, anchor, hops).map(Self)
    }

    /// This genesis head holding the balances its own register holds: see
    /// [`DeviceState::restored_from_register`].
    pub fn restored_from_register(
        &self,
        head: &crate::economic::lineage::AdmittedTree,
    ) -> Result<RealizedHead, DsmError> {
        self.0.restored_from_register(head).map(Self)
    }

    /// This head with the offline account of `bundle` opened: see
    /// [`DeviceState::open_offline_account`].
    pub fn open_offline_account(
        &self,
        bundle: &[u8; 32],
        frontier: [u8; 32],
        counter: u64,
    ) -> Result<RealizedHead, DsmError> {
        self.0
            .open_offline_account(bundle, frontier, counter)
            .map(Self)
    }

    /// This head with every offline account but `keep`'s closed, and what
    /// each closed account held: see
    /// [`DeviceState::close_offline_accounts_except`].
    pub fn close_offline_accounts_except(
        &self,
        keep: &[u8; 32],
    ) -> Result<(RealizedHead, ClosedOfflineHoldings), DsmError> {
        let (state, lost) = self.0.close_offline_accounts_except(keep)?;
        Ok((Self(state), lost))
    }

    /// One offline boundary from this head: see
    /// [`DeviceState::cross_offline_boundary`].
    pub fn cross_offline_boundary(
        &self,
        bundle: &[u8; 32],
        kind: OfflineBoundaryKind,
        asset: &[u8; 32],
        amount: u64,
        next_frontier: [u8; 32],
    ) -> Result<OfflineBoundaryOutcome, DsmError> {
        self.0
            .cross_offline_boundary(bundle, kind, asset, amount, next_frontier)
    }
}

impl core::ops::Deref for RealizedHead {
    type Target = DeviceState;

    fn deref(&self) -> &DeviceState {
        &self.0
    }
}

impl fmt::Debug for RealizedHead {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// Canonical value-capability of a relationship, for recovery gate-set construction
/// (anti-shrink). This is the ONLY representation — there is no
/// legacy bool, no default-false, no `missing == No`.
///
/// - `Yes` — PROVEN value-capable: a value-bearing op was observed. Sticky; never downgraded.
/// - `No` — PROVEN never value-capable: the relationship's birth was witnessed and complete
///   observed history shows no value-bearing op.
/// - `Unknown` — INCOMPLETE PROOF: imported / capsule-restored / partial or unwitnessed
///   history. Transitional — eliminated by canonicalization when history becomes provable.
///
/// **Invariant: `Unknown` is NOT false. `Unknown` is INCLUDED in the recovery gate. Only
/// proven `No` is excluded.** No relationship may be excluded unless exclusion is proven.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ValueCapability {
    Yes,
    No,
    Unknown,
}

impl ValueCapability {
    /// Canonical wire value (matches proto `ValueCapabilityV1`; `0`/UNSPECIFIED is invalid).
    pub fn to_wire(self) -> i32 {
        match self {
            ValueCapability::Yes => 1,
            ValueCapability::No => 2,
            ValueCapability::Unknown => 3,
        }
    }

    /// Decode from the wire, **fail-closed**: `0`/UNSPECIFIED and any unrecognized value are
    /// rejected (returned `None`) — NEVER silently treated as `No` or any other variant.
    pub fn from_wire(v: i32) -> Option<Self> {
        match v {
            1 => Some(ValueCapability::Yes),
            2 => Some(ValueCapability::No),
            3 => Some(ValueCapability::Unknown),
            _ => None,
        }
    }

    /// Stable 1-byte tag for domain-separated commitments (equals the wire value).
    pub fn commit_tag(self) -> u8 {
        self.to_wire() as u8
    }

    /// R4 gate inclusion: include unless PROVEN `No`. (`Yes` and `Unknown` both include.)
    pub fn includes_in_gate(self) -> bool {
        !matches!(self, ValueCapability::No)
    }

    /// Sticky-monotone update on an accepted op. A value-bearing op proves `Yes` (and `Yes`
    /// is never downgraded); a non-value op leaves the prior verdict unchanged. Starting
    /// from `No` (a freshly witnessed birth) this yields `Yes` on first value op and `No`
    /// otherwise; starting from `Unknown` (unwitnessed history) a non-value op keeps
    /// `Unknown` (we still cannot prove `No`).
    pub fn advance(self, op_is_value_bearing: bool) -> Self {
        if op_is_value_bearing {
            ValueCapability::Yes
        } else {
            self
        }
    }
}

/// Cached per-relationship tip metadata.
///
/// This is a **bounded accumulator entry**: a fixed-size commitment to the
/// relationship's position, not a copy of the state that produced it.
///
/// The head previously retained the whole [`RelationshipChainState`] per tip.
/// That cost ~50 KB per relationship — the operation embeds a 49,856-byte
/// SPHINCS+ signature — while only two values were ever read back out:
/// `entropy`, and a chain-tip recomputation that the codec already forced to
/// equal `chain_tip`. Heads therefore grew ~50 KB per counterparty and
/// overran the storage node's 128 KiB `MAX_ENVELOPE_BYTES`, which the
/// envelope inherits because it carries the head.
///
/// So the tip keeps the digest and the entropy and nothing else. `root()` is
/// unaffected: the SMT leaf has always been `rel_key -> chain_tip`, never the
/// state. The operation being transacted still travels in full in its own
/// envelope field — it is only the *retained history* that is now a
/// commitment.
#[derive(Clone, Debug)]
pub struct RelChainTip {
    /// Current chain tip `h_n = H(canonical_bytes(state))`.
    /// Mirrors the SMT leaf value.
    pub chain_tip: [u8; 32],

    /// Counterparty device identifier for this relationship.
    pub counterparty_devid: [u8; 32],

    /// Entropy of the state at this tip — the `prior_entropy` input to the
    /// next advance's hash-adjacency derivation (§11 eq. 14).
    ///
    /// This is the ONLY part of the tip state that later operations consume,
    /// which is why it is retained explicitly instead of being recovered from
    /// a 50 KB state copy. Empty for a relationship established but not yet
    /// stepped (its tip is `h_0`, which no transition produced) and for a
    /// digest-only tip restored by recovery; an advance on such a
    /// tip falls back to the SMT-root derivation.
    pub tip_entropy: Vec<u8>,

    /// Canonical value-capability (anti-shrink). Witnessed-birth relationships are
    /// `Yes`/`No`; imported/capsule-restored tips are `Unknown` until history proves
    /// otherwise. There is no legacy/default form — every tip carries this explicitly.
    pub value_capability: ValueCapability,

    /// Where the relationship stands on this chain (Amendment A33): opened
    /// at `h_0`, established by its ESTABLISH step, ended by a TERMINATE.
    /// A device's own relationship is established from its creation.
    pub lifecycle: RelationshipLifecycle,
}

/// One accepted state in a per-relationship straight hash chain.
///
/// Replaces the old monolithic `State` for per-chain semantics. Carries
/// adjacency material, the operation, entropy, a device-level balance
/// witness, and signatures. **No `state_number`, no `sparse_index`** —
/// both are forbidden in acceptance predicates by §4.3.
#[derive(Clone, Debug)]
pub struct RelationshipChainState {
    /// 32-byte relationship key `k_{A↔B}` per §2.2 canonical derivation.
    pub rel_key: [u8; 32],

    /// Embedded parent hash `h_{i-1}` from the **same** relationship chain
    ///. For first-ever advances on a relationship this is the
    /// spec-canonical initial tip derived from genesis + counterparty.
    pub embedded_parent: [u8; 32],

    /// Counterparty device identifier.
    pub counterparty_devid: [u8; 32],

    /// Operation performed in this transition.
    pub operation: Operation,

    /// Fresh per-transition entropy (§11 eq. 14). Makes state identity
    /// unique even when field values round-trip.
    pub entropy: Vec<u8>,

    /// Optional ML-KEM-768 ciphertext binding this transition to the
    /// counterparty (§11 eq. 12).
    pub encapsulated_entropy: Option<Vec<u8>>,

    /// Entity (advancing party) SPHINCS+ signature.
    pub entity_sig: Option<Vec<u8>>,

    /// Counterparty SPHINCS+ signature (bilateral mode).
    pub counterparty_sig: Option<Vec<u8>>,
}

/// THE canonical relationship-successor commitment — `h_n = C_dsm+` — as ONE
/// preimage helper. `compute_chain_tip` and the foreign successor-evidence
/// verifier both call this; there are never two encodings of the preimage.
///
/// `DSM/relationship-chain-tip/v2`: succession facts ONLY. The `/v1`-era
/// relationship use of `DSM/state-hash` folded the whole balance map into
/// every tip and is burned — `R_econ` is the sole authenticated online
/// balance representation. The layout still EXCLUDES `state_number`,
/// `sparse_index`, and any counter-like metadata per §4.3; signatures are
/// not hashed — they sign this digest, not the other way around.
pub fn relationship_chain_tip_v2(
    rel_key: &[u8; 32],
    embedded_parent: &[u8; 32],
    counterparty_devid: &[u8; 32],
    operation_bytes: &[u8],
    entropy: &[u8],
    encapsulated_entropy: Option<&[u8]>,
) -> [u8; 32] {
    let mut hasher =
        dsm_domain_hasher(crate::common::domain_tags::TAG_DSM_RELATIONSHIP_CHAIN_TIP_V2);
    hasher.update(rel_key);
    hasher.update(embedded_parent);
    hasher.update(counterparty_devid);
    hasher.update(&(operation_bytes.len() as u32).to_le_bytes());
    hasher.update(operation_bytes);
    hasher.update(&(entropy.len() as u32).to_le_bytes());
    hasher.update(entropy);
    match encapsulated_entropy {
        Some(enc) => {
            hasher.update(&[1u8]);
            hasher.update(&(enc.len() as u32).to_le_bytes());
            hasher.update(enc);
        }
        None => {
            hasher.update(&[0u8]);
        }
    }
    *hasher.finalize().as_bytes()
}

impl RelationshipChainState {
    /// Compute `h_n` via [`relationship_chain_tip_v2`] — the one canonical
    /// preimage.
    pub fn compute_chain_tip(&self) -> [u8; 32] {
        relationship_chain_tip_v2(
            &self.rel_key,
            &self.embedded_parent,
            &self.counterparty_devid,
            &self.operation.to_bytes(),
            &self.entropy,
            self.encapsulated_entropy.as_deref(),
        )
    }
}

/// A balance mutation to apply during [`DeviceState::advance`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BalanceDelta {
    /// CPTA `policy_commit` (32B) identifying the token.
    pub policy_commit: [u8; 32],

    /// Direction and magnitude of the change.
    pub direction: BalanceDirection,

    /// Magnitude.
    pub amount: u64,
}

/// Direction of a [`BalanceDelta`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BalanceDirection {
    /// Increase the balance (`B^T ← B^T + amount`).
    Credit,
    /// Decrease the balance (`B^T ← B^T - amount`), failing on underflow
    /// per §8 eq. 10.
    Debit,
}

/// The value source for an [`DeviceState::advance`] that spends from the offline account of
/// an enrolled anchor bundle instead of the online balance (an offline-bearer transfer).
///
/// When present, the transfer's value is conserved by debiting the account's allocation of the
/// operation's asset by `amount` — the online balance is NOT touched (the canonical load already
/// moved the value out of it) and `deltas` MUST be empty. The allocation debit, the counter's
/// `u → u + 1` and the frontier's advance are one write set over the account, and the account's
/// new root lands with the relationship leaf in ONE atomic device-root replacement: the value
/// move, the counter step and the transition are inseparable.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OfflineSpend {
    /// The enrolled anchor bundle `B` whose offline account is spent from.
    pub anchor_bundle_b: [u8; 32],
    /// Asset (CPTA `policy_commit`) whose allocation is being spent.
    pub asset: [u8; 32],
    /// Amount drawn from the allocation — must equal the transfer operation's amount.
    pub amount: u64,
    /// The frontier the spend advances the account to, `h_{i+1} = H(h_i ‖ D_{i+1})`.
    pub next_frontier: [u8; 32],
}

/// The receiver's side of an offline-bearer transfer (owner, 2026-11-07: an offline payment needs a
/// board on both sides, and the money received lands in the receiver's own offline balance): its
/// own board's receive commit credits what its offline account holds received of the operation's
/// asset — never its loaded allocation, never its online balance — and the account's counter and
/// frontier advance with the board's. One write set over the account, landing with the relationship
/// leaf in ONE device-root replacement, as a spend's does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OfflineReceive {
    /// The receiver's own anchor bundle `B_r`, whose offline account receives.
    pub anchor_bundle_b: [u8; 32],
    /// Asset (CPTA `policy_commit`) received.
    pub asset: [u8; 32],
    /// Amount received — must equal the transfer operation's amount.
    pub amount: u64,
    /// The frontier the receiver's board's receive commit advances the account to.
    pub next_frontier: [u8; 32],
}

/// How an offline-bearer transfer moves this device's offline account: the sender's spend draws its
/// allocation down, the receiver's receive credits what it holds received.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OfflineMove {
    Spend(OfflineSpend),
    Receive(OfflineReceive),
}

impl OfflineMove {
    fn amount(&self) -> u64 {
        match self {
            Self::Spend(s) => s.amount,
            Self::Receive(r) => r.amount,
        }
    }
}

/// By-construction balance-conservation guard for [`DeviceState::advance`].
///
/// Validates that `deltas` exactly realize `operation` for the device identified
/// by `local_devid`, so a caller cannot apply a balance mutation that diverges
/// from the (authenticated) signed operation. It is the one balance-consistency
/// rule of a step (code correspondence: lean4 `DSMOfflineFinality.lean`
/// `commitTransfer` / `commit_conservation`).
///
/// - `Transfer` (online): exactly one delta, `amount == op.amount`, direction is `Credit`
///   iff this device is the recipient (`op.to_device_id == local_devid`) else
///   `Debit`, and `policy_commit == op.policy_commit` (§9.5 token binding).
/// - `Transfer` (offline-bearer): value moves only through the offline accounts, so `deltas` MUST
///   be empty (the online balance is not touched on either side). The sender's spend debits its
///   loaded allocation by `op.amount`; the recipient's receive credits what its own account holds
///   received by `op.amount` (owner, 2026-11-07). Neither side may take the other's move. This
///   keeps ONE conservation chokepoint across both value regimes.
/// - `Burn`: exactly one `Debit` delta of `amount`.
/// - `CreateToken`: the debit of the protocol's ERA creation fee,
///   [`TOKEN_CREATION_FEE_ERA`](crate::core::token::TOKEN_CREATION_FEE_ERA)
///   and no other amount (SoFi Amendment S18), then the release of the whole
///   genesis supply.
/// - `SofiVaultCreate`: exactly the debits of its two funded legs.
/// - `EscrowVaultCreate`: exactly the debit of the held amount of the terms'
///   token (SoFi Amendment S21).
/// - Every other operation: no balance deltas, and no `offline_spend`.
fn validate_conservation(
    local_devid: &[u8; 32],
    operation: &Operation,
    deltas: &[BalanceDelta],
    offline: Option<&OfflineMove>,
) -> Result<(), DsmError> {
    // An offline account move is only ever valid for an offline-bearer transfer. Reject it on any
    // other operation before the per-op match, so no non-transfer path can move an offline account.
    if offline.is_some()
        && !crate::core::bilateral_transaction_manager::operation_requires_offline_bearer(operation)
    {
        return Err(DsmError::invalid_operation(
            "conservation: offline-cash allocation spend is only valid for an offline-bearer transfer",
        ));
    }
    match operation {
        Operation::FaucetClaim { .. } => {
            // The economics are DERIVED, never carried: exactly one credit of
            // exactly the beta payout of exactly builtin ERA. The operation
            // has no amount/asset fields to lie with, and this arm is what
            // stops a delta smuggling a different quantity in beside it.
            let era = crate::core::token::token_state_manager::era_policy_commit();
            if deltas.len() != 1
                || deltas[0].direction != BalanceDirection::Credit
                || deltas[0].amount != crate::economic::native_reserve::ERA_FAUCET_PAYOUT
                || deltas[0].policy_commit != era
            {
                return Err(DsmError::invalid_operation(
                    "conservation: a faucet claim applies exactly one credit of exactly the \
                     derived payout of builtin ERA — nothing about it is caller-chosen",
                ));
            }
            Ok(())
        }
        Operation::Transfer {
            to_device_id,
            amount,
            policy_commit,
            ..
        } => {
            // An offline-bearer transfer, on either side, moves only a token its committed policy
            // lets move: no economic write set checks it offline.
            let is_recipient =
                to_device_id.len() == 32 && to_device_id.as_slice() == local_devid.as_slice();
            if crate::core::bilateral_transaction_manager::operation_requires_offline_bearer(
                operation,
            ) {
                crate::bilateral::offline::bearer_token_moves(operation)
                    .map_err(|e| DsmError::invalid_operation(format!("conservation: {e}")))?;
                // The side of the transfer this device is on.
                enum Side {
                    Sender,
                    Recipient,
                }
                let side = if is_recipient {
                    Side::Recipient
                } else {
                    Side::Sender
                };
                if !deltas.is_empty() {
                    return Err(DsmError::invalid_operation(
                        "conservation: an offline-bearer transfer applies no online balance delta \
                         on either side",
                    ));
                }
                if let Some(moved) = offline {
                    if moved.amount() != amount.value() {
                        return Err(DsmError::invalid_operation(
                            "conservation: the offline account moves another amount than the \
                             transfer's",
                        ));
                    }
                }
                return match (offline, side) {
                    // The sender draws the value from its loaded allocation.
                    (Some(OfflineMove::Spend(_)), Side::Sender) => Ok(()),
                    // The receiver's board's receive commit credits what its own offline account
                    // holds received (owner, 2026-11-07): never its online balance.
                    (Some(OfflineMove::Receive(_)), Side::Recipient) => Ok(()),
                    (Some(OfflineMove::Receive(_)), Side::Sender) => {
                        Err(DsmError::invalid_operation(
                            "conservation: the sender of an offline-bearer transfer receives \
                             nothing",
                        ))
                    }
                    (Some(OfflineMove::Spend(_)), Side::Recipient) => {
                        Err(DsmError::invalid_operation(
                            "conservation: a transfer to this device spends nothing of its \
                             offline account",
                        ))
                    }
                    (None, Side::Recipient) => Err(DsmError::invalid_operation(
                        "conservation: an offline-bearer transfer to this device is received \
                         only through its own board's receive commit, into its offline account",
                    )),
                    (None, Side::Sender) => Err(DsmError::invalid_operation(
                        "conservation: an offline-bearer transfer's sender draws it from its \
                         offline account",
                    )),
                };
            }
            if deltas.len() != 1 {
                return Err(DsmError::invalid_operation(
                    "conservation: transfer must apply exactly one balance delta",
                ));
            }
            let d = &deltas[0];
            if d.amount != amount.value() {
                return Err(DsmError::invalid_operation(
                    "conservation: transfer delta amount != operation amount",
                ));
            }
            let expected = if is_recipient {
                BalanceDirection::Credit
            } else {
                BalanceDirection::Debit
            };
            if d.direction != expected {
                return Err(DsmError::invalid_operation(
                    "conservation: transfer delta direction does not match sender/recipient role",
                ));
            }
            if &d.policy_commit != policy_commit {
                return Err(DsmError::invalid_operation(
                    "conservation: transfer delta policy_commit != operation policy_commit",
                ));
            }
            Ok(())
        }
        Operation::Burn {
            amount,
            policy_commit,
            ..
        } => {
            if deltas.len() != 1
                || deltas[0].direction != BalanceDirection::Debit
                || deltas[0].amount != amount.value()
            {
                return Err(DsmError::invalid_operation(
                    "conservation: burn must apply exactly one debit delta of the burn amount",
                ));
            }
            if &deltas[0].policy_commit != policy_commit {
                return Err(DsmError::invalid_operation(
                    "conservation: burn delta policy_commit != operation policy_commit",
                ));
            }
            Ok(())
        }
        // Token creation is the only multi-asset operation. It destroys ERA to
        // pay the creation fee and releases the new token's whole genesis
        // supply to its creator (`ReleaseRule::AllAtCreation`, SoFi §51) in one
        // advance, so either the token exists and the fee was paid, or neither
        // happened. The rule is positional and exact: the ERA fee debit, then
        // the release credit, and nothing else. The fee is the protocol's
        // (SoFi Amendment S18), never the operation's to choose.
        Operation::CreateToken {
            initial_supply,
            policy_commit,
            fee_amount,
            ..
        } => {
            // A builtin asset is never created: its units come only from its
            // own reserve or backing.
            if crate::core::token::builtin_token_id_for_policy_commit(policy_commit).is_some() {
                return Err(DsmError::invalid_operation(
                    "conservation: create-token policy_commit collides with a builtin asset",
                ));
            }
            // A token with no genesis supply is not a token (SoFi §50).
            if initial_supply.value() == 0 {
                return Err(DsmError::invalid_operation(
                    "conservation: a token with no genesis supply is not a token",
                ));
            }
            if *fee_amount != crate::core::token::TOKEN_CREATION_FEE_ERA {
                return Err(DsmError::invalid_operation(format!(
                    "conservation: a token creation pays the protocol's creation fee of {} ERA \
                     base units, not {fee_amount}",
                    crate::core::token::TOKEN_CREATION_FEE_ERA
                )));
            }
            let expected = [
                BalanceDelta {
                    policy_commit: crate::core::token::token_state_manager::era_policy_commit(),
                    direction: BalanceDirection::Debit,
                    amount: *fee_amount,
                },
                BalanceDelta {
                    policy_commit: *policy_commit,
                    direction: BalanceDirection::Credit,
                    amount: initial_supply.value(),
                },
            ];
            if deltas != expected.as_slice() {
                return Err(DsmError::invalid_operation(
                    "conservation: create-token must apply exactly its ERA fee debit, then the \
                     release of its whole initial supply under its own policy_commit",
                ));
            }
            Ok(())
        }

        // A vault creation (P15-12) debits exactly its two funded legs: the
        // creation record's amounts, of the two assets the operation names,
        // in the pair's canonical order, and nothing else. Whether that pair
        // and those amounts are the authorized ones is the economic write
        // set's check (`semantic_write_set`); this arm holds the deltas to the
        // operation's own legs.
        Operation::SofiVaultCreate {
            creation,
            funding_a_policy_commit,
            funding_b_policy_commit,
            ..
        } => {
            let record = crate::sofi::wire::VaultCreation::decode(creation).map_err(|_| {
                DsmError::invalid_operation(
                    "conservation: a vault creation record that is not canonical moves nothing",
                )
            })?;
            let expected = [
                BalanceDelta {
                    policy_commit: *funding_a_policy_commit,
                    direction: BalanceDirection::Debit,
                    amount: record.amount_a,
                },
                BalanceDelta {
                    policy_commit: *funding_b_policy_commit,
                    direction: BalanceDirection::Debit,
                    amount: record.amount_b,
                },
            ];
            if deltas != expected.as_slice() {
                return Err(DsmError::invalid_operation(
                    "conservation: a vault creation must apply exactly the debits of its two \
                     funded legs",
                ));
            }
            Ok(())
        }

        // An escrow vault's creation (SoFi Amendment S21) debits exactly the
        // held amount, of the one token its terms name, and nothing else.
        // Whether those terms are the ones the genesis state commits is the
        // economic write set's check; this arm holds the deltas to them.
        Operation::EscrowVaultCreate {
            creation, terms, ..
        } => {
            let record = crate::sofi::wire::VaultCreation::decode(creation).map_err(|e| {
                DsmError::invalid_operation(format!(
                    "conservation: an escrow creation record that is not canonical moves \
                     nothing: {e}"
                ))
            })?;
            let terms = crate::sofi::wire::EscrowKind::decode(terms).map_err(|e| {
                DsmError::invalid_operation(format!(
                    "conservation: escrow terms that are not canonical name no token: {e}"
                ))
            })?;
            let expected = [BalanceDelta {
                policy_commit: *terms.token(),
                direction: BalanceDirection::Debit,
                amount: record.amount_a,
            }];
            if deltas != expected.as_slice() {
                return Err(DsmError::invalid_operation(
                    "conservation: an escrow vault creation must apply exactly the debit of its \
                     stake",
                ));
            }
            Ok(())
        }
        _ => {
            if !deltas.is_empty() {
                return Err(DsmError::invalid_operation(
                    "conservation: non-balance operation must not apply balance deltas",
                ));
            }
            Ok(())
        }
    }
}

/// Result of a successful [`DeviceState::advance`] build.
///
/// The caller must CAS-swap the device head from `parent_r_a` to
/// `child_r_a`. If the CAS fails, another advance landed first and this
/// outcome is stale; discard and rebuild from the new head.
/// The proofs that the device roots before and after an offline-bearer spend commit the
/// spent offline account at the spend's frontier and counter (`Π_i`/`Π_{i+1}`): each is an
/// encoded `OfflineStateProof` (see [`crate::types::offline_account::verify_offline_state`]).
#[derive(Clone, Debug)]
pub struct OfflineStateProofs {
    pub parent: Vec<u8>,
    pub child: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct AdvanceOutcome {
    /// The new head to install on CAS success.
    pub new_device_state: RealizedHead,

    /// The new chain state for the advanced relationship. Signatures are
    /// `None` in this outcome — the caller attaches them via the stitched
    /// receipt flow before CAS.
    pub new_chain_state: RelationshipChainState,

    /// Every leaf the step wrote, with its path against `parent_r_a`, and
    /// both roots: what the step's receipt proves.
    pub transition: crate::types::step_transition::StepTransition,

    /// Parent device root `r_A` at the time the outcome was built. Used
    /// by the caller to CAS-check the current head.
    pub parent_r_a: [u8; 32],

    /// Child device root `r'_A` produced by the leaf replace.
    pub child_r_a: [u8; 32],

    /// Offline-state proofs, `Some` exactly for an offline-bearer spend: `parent` proves the
    /// spent account at its frontier and counter under `parent_r_a`, `child` the account after
    /// the spend under `child_r_a`. `None` for ordinary transitions.
    pub offline_state_proofs: Option<OfflineStateProofs>,

    /// The transition's one entropy, as `advance` derived it. Only `advance`
    /// sets it.
    transition_entropy: [u8; 32],
}

impl AdvanceOutcome {
    /// The one entropy of this transition, exactly as Core derived it inside
    /// `advance` (Part VII step 3). This is the value that sits in the
    /// relationship tip and that the SDK carries — unchanged — into both
    /// receipt hashes, `C_pre` and the symmetric tip.
    pub fn transition_entropy(&self) -> [u8; 32] {
        self.transition_entropy
    }

    /// This outcome with its successor holding `admission` as its pending
    /// economic admission: the one change a caller makes to an outcome before
    /// committing it.
    pub fn with_pending_economic_admission(
        self,
        admission: Option<crate::economic::admission::PendingEconomicAdmission>,
    ) -> Self {
        Self {
            new_device_state: self
                .new_device_state
                .with_pending_economic_admission(admission),
            ..self
        }
    }

    /// This device's canonical relationship pair for the advanced step: the
    /// lineage head it consumed (`embedded_parent` — the prior SMT leaf, or the
    /// shared initial tip on a first-ever advance) and the head it produced
    /// (`compute_chain_tip()`, the new SMT leaf). Per-device values: the same
    /// pair the device will sign under as its parent when it next originates on
    /// this relationship, and the pair a recipient authenticates to its peer.
    pub fn relationship_pair(&self) -> ([u8; 32], [u8; 32]) {
        (
            self.new_chain_state.embedded_parent,
            self.new_chain_state.compute_chain_tip(),
        )
    }
}

impl DeviceState {
    /// Construct a fresh, empty device state at genesis.
    ///
    /// The SMT starts empty (root = empty-leaf default), balances are
    /// zero, and no relationship tips exist.
    pub fn new(genesis: [u8; 32], devid: [u8; 32], public_key: Vec<u8>) -> Self {
        let mut state = Self {
            genesis,
            devid,
            public_key,
            smt: SparseMerkleTree::new(),
            balances: BTreeMap::new(),
            tips: BTreeMap::new(),
            legacy_anchor: None,
            extra_leaves: BTreeMap::new(),
            offline_accounts: BTreeMap::new(),
            pending_economic_admission: None,
        };
        // A device's own relationship exists from its creation.
        state.insert_relationship_leaf(devid);
        state
    }

    /// A wallet restored from its words (DSM Amendment A40): the offline account
    /// of `bundle` this head holds, advanced by `hops`, the steps final at its
    /// origin cells after it, in order. Each is the board's signed advance from
    /// the root the one before left and folds there (`verify_account_hops`,
    /// under the anchor of `bundle` and this device), and applying each to the
    /// account must reach exactly the root the last one installs; nothing else
    /// in the head moves. Whether the account is then the board's own is the
    /// board's to say: every use requires its counter and frontier exactly.
    pub(crate) fn advanced_by_cells(
        &self,
        bundle: &[u8; 32],
        anchor: &crate::types::offline_chain::ChainAnchor,
        hops: &[crate::types::offline_chain::AccountHop],
    ) -> Result<Self, DsmError> {
        if anchor.bundle != *bundle {
            return Err(DsmError::invalid_operation(
                "offline account from its cells: the anchor names another bundle",
            ));
        }
        let account = self.offline_accounts.get(bundle).ok_or_else(|| {
            DsmError::invalid_operation("offline account from its cells: no account of this bundle")
        })?;
        let (_payments, after) = crate::types::offline_chain::verify_account_hops(
            &account.root(),
            anchor,
            &self.devid,
            hops,
        )?;
        let mut at = account.clone();
        for hop in hops {
            at = at.step(&hop.account_step())?.account;
        }
        if at.root() != after {
            return Err(DsmError::invalid_operation(
                "offline account from its cells: the steps do not reach the root their cells hold",
            ));
        }
        let mut next = self.clone();
        next.smt
            .apply_writes(&[(offline_account_leaf_key(bundle), at.root())])?;
        next.offline_accounts.insert(*bundle, at);
        Ok(next)
    }

    /// A wallet restored from its phrase: this head, which must be its genesis
    /// head and nothing more, holding the balances its own register holds at
    /// its head: the balances of the leaves that recompute the head's root
    /// ([`crate::economic::lineage::ValidatedEconomicRoot::admitted_tree`],
    /// DSM Amendment A49). Balances are outside the device tree, so the root
    /// is the genesis head's.
    pub(crate) fn restored_from_register(
        &self,
        head: &crate::economic::lineage::AdmittedTree,
    ) -> Result<Self, DsmError> {
        let genesis = Self::new(self.genesis, self.devid, self.public_key.clone());
        if self.root() != genesis.root()
            || !self.balances.is_empty()
            || !self.offline_accounts.is_empty()
            || self.pending_economic_admission.is_some()
        {
            return Err(DsmError::invalid_operation(
                "a restore installs its register's balances on the genesis head only: this head \
                 already holds state of its own",
            ));
        }
        let mut next = self.clone();
        next.balances = head
            .balances()
            .iter()
            .filter(|(_, amount)| **amount > 0)
            .map(|(policy, amount)| (*policy, *amount))
            .collect();
        Ok(next)
    }

    /// The genesis head of a device: its own relationship at `h_0` and
    /// nothing else, with the genesis digest `G` as its compat anchor. The base
    /// case of the realization predicate: every other head is reached from one
    /// of these through Core's transitions.
    pub fn genesis_head(genesis: [u8; 32], devid: [u8; 32], public_key: Vec<u8>) -> RealizedHead {
        let mut state = Self::new(genesis, devid, public_key);
        state.legacy_anchor = Some(genesis);
        RealizedHead::of(state)
    }

    /// Write the relationship with `counterparty_devid` into this device's
    /// tree at its `h_0` (§26: the leaf holds the chain's current head, from
    /// the first). `h_0` is derived here, never supplied.
    fn insert_relationship_leaf(&mut self, counterparty_devid: [u8; 32]) {
        let rel_key = crate::core::bilateral_transaction_manager::compute_smt_key(
            &self.devid,
            &counterparty_devid,
        );
        let h0 = crate::core::bilateral_transaction_manager::initial_chain_tip_from_device_ids(
            &self.devid,
            &counterparty_devid,
        );
        self.smt.update_leaf(&rel_key, &h0);
        // A device's own relationship takes no establishment (Amendment
        // A33); every other opens here and is established by its first step.
        let lifecycle = if counterparty_devid == self.devid {
            RelationshipLifecycle::Established
        } else {
            RelationshipLifecycle::Opened
        };
        self.tips.insert(
            rel_key,
            RelChainTip {
                chain_tip: h0,
                counterparty_devid,
                tip_entropy: Vec::new(),
                value_capability: ValueCapability::No,
                lifecycle,
            },
        );
    }

    /// Where the relationship under `rel_key` stands on this chain, if this
    /// device holds it (Amendment A33).
    pub fn relationship_lifecycle(&self, rel_key: &[u8; 32]) -> Option<RelationshipLifecycle> {
        self.tips.get(rel_key).map(|t| t.lifecycle)
    }

    /// The relationship with `counterparty_devid` established on this device
    /// alone: its leaf at `h_0`, then its ESTABLISH step applied here as a
    /// device applies a countersigned one. For fixtures and tests that need
    /// a relationship steps can move on without the other device; production
    /// establishes through the step both devices sign.
    pub fn relationship_established_by_fixture(
        &self,
        counterparty_devid: [u8; 32],
    ) -> Result<Self, DsmError> {
        let opened = self.establish_relationship(counterparty_devid)?;
        let rel_key = crate::core::bilateral_transaction_manager::compute_smt_key(
            &self.devid,
            &counterparty_devid,
        );
        let made_from =
            crate::core::bilateral_transaction_manager::initial_chain_tip_from_device_ids(
                &self.devid,
                &counterparty_devid,
            );
        let establish = crate::core::relationship_lifecycle::establish_operation(
            &counterparty_devid,
            &made_from,
        );
        Ok(opened
            .advance(rel_key, counterparty_devid, establish, &[], None)?
            .new_device_state
            .into_head())
    }

    /// Establish the relationship with `counterparty_devid`: its leaf enters
    /// this device's tree at `h_0`, a root advance of its own that moves no
    /// value. Every step on the relationship then replaces a leaf the device
    /// committed, so the step's parent root is one the device held. Refused
    /// when the relationship is already established.
    pub(crate) fn establish_relationship(
        &self,
        counterparty_devid: [u8; 32],
    ) -> Result<Self, DsmError> {
        let rel_key = crate::core::bilateral_transaction_manager::compute_smt_key(
            &self.devid,
            &counterparty_devid,
        );
        if self.tips.contains_key(&rel_key) {
            return Err(DsmError::invalid_operation(
                "establish_relationship: the relationship is already established on this device",
            ));
        }
        let mut next = self.clone();
        next.insert_relationship_leaf(counterparty_devid);
        Ok(next)
    }

    /// The admission in flight, if any. Read by [`Self::advance`]'s fence.
    pub fn pending_economic_admission(
        &self,
    ) -> Option<&crate::economic::admission::PendingEconomicAdmission> {
        self.pending_economic_admission.as_ref()
    }

    /// Attach or clear the pending admission, returning the updated head.
    ///
    /// The persistence layer calls this inside the same transaction that
    /// writes the pending row, so the head and the fence state can never
    /// disagree about whether an admission is in flight.
    pub(crate) fn with_pending_economic_admission(
        &self,
        pending: Option<crate::economic::admission::PendingEconomicAdmission>,
    ) -> Self {
        let mut next = self.clone();
        next.pending_economic_admission = pending;
        next
    }

    /// Reconstruct a `DeviceState` from previously-encoded fields, building
    /// the SMT over its leaves to recompute the canonical root.
    ///
    /// The caller supplies the device-level fields plus the sorted-by-`rel_key`
    /// tip list and this constructor:
    ///
    /// 1. Builds a fresh `DeviceState::new(...)` with empty SMT and balances.
    /// 2. Takes each relationship tip, then every other leaf, in the supplied
    ///    order (a later leaf at a key replaces an earlier one), and builds the
    ///    tree over them once. The tree is a pure function of its leaves, so
    ///    the root is determined.
    /// 3. Installs `balances`, `tips`, and `legacy_anchor` directly.
    /// 4. Refuses unless the rebuilt root is `stored_root`, the root this
    ///    device persisted with the fields: a head is restored as it was
    ///    realized, or not at all.
    #[allow(clippy::too_many_arguments)]
    pub fn restore(
        genesis: [u8; 32],
        devid: [u8; 32],
        public_key: Vec<u8>,
        legacy_anchor: Option<[u8; 32]>,
        balances: BTreeMap<[u8; 32], u64>,
        tips_in_order: Vec<([u8; 32], RelChainTip)>,
        extra_leaves: BTreeMap<[u8; 32], [u8; 32]>,
        offline_accounts: BTreeMap<[u8; 32], OfflineAccount>,
        // The admission in flight, from its own durable table. REQUIRED, not
        // defaulted: every rebuild path must state it or fail to compile. A
        // defaulted `None` here would be a silent fence-open on any path that
        // forgot — a gate precondition with no mandatory producer.
        pending_economic_admission: Option<crate::economic::admission::PendingEconomicAdmission>,
        stored_root: [u8; 32],
    ) -> Result<RealizedHead, DsmError> {
        let mut state = Self::new(genesis, devid, public_key);
        state.legacy_anchor = legacy_anchor;
        state.balances = balances;
        // Each offline account's leaf is its root, so the accounts themselves
        // are what the device tree replays below.
        state.offline_accounts = offline_accounts;
        state.pending_economic_admission = pending_economic_admission;

        for (rel_key, tip) in tips_in_order.into_iter() {
            state.tips.insert(rel_key, tip);
        }

        // Non-tip leaves (token adoptions, offline accounts) go into the tree after
        // the tips, so the recomputed root matches the stored one. Omitting these was the
        // reload-brick bug: a state with any such leaf recomputed a different root after a restart.
        state.extra_leaves = extra_leaves;

        // One build over every leaf, each node hashed once: the device's own relationship `new`
        // wrote, each tip, then each other leaf.
        state.smt = Self::device_tree(&state.tips, &state.extra_leaves, &state.offline_accounts);

        if state.root() != stored_root {
            return Err(DsmError::invalid_operation(format!(
                "restore: the rebuilt device root {} is not the stored root {}",
                crate::utils::text_id::encode_base32_crockford(&state.root()),
                crate::utils::text_id::encode_base32_crockford(&stored_root)
            )));
        }
        Ok(RealizedHead::of(state))
    }

    /// The device tree over a head's leaves: each relationship tip, then every
    /// other leaf, then each offline account's root. A pure function of its
    /// leaves, so the root is determined; [`Self::restore`] builds a head over
    /// exactly this tree.
    fn device_tree(
        tips: &BTreeMap<[u8; 32], RelChainTip>,
        extra_leaves: &BTreeMap<[u8; 32], [u8; 32]>,
        offline_accounts: &BTreeMap<[u8; 32], OfflineAccount>,
    ) -> SparseMerkleTree {
        SparseMerkleTree::from_leaves(
            tips.iter()
                .map(|(rel_key, tip)| (*rel_key, tip.chain_tip))
                .chain(extra_leaves.iter().map(|(key, value)| (*key, *value)))
                .chain(
                    offline_accounts.iter().map(|(bundle, account)| {
                        (offline_account_leaf_key(bundle), account.root())
                    }),
                ),
        )
    }

    /// The root [`Self::restore`] rebuilds for these fields: the device's own
    /// relationship at `h_0`, the tips (a later one at a key replaces an earlier
    /// one), every other leaf and each offline account. Only a root: nothing
    /// built from it is a head.
    pub fn root_over(
        devid: [u8; 32],
        tips_in_order: &[([u8; 32], RelChainTip)],
        extra_leaves: &BTreeMap<[u8; 32], [u8; 32]>,
        offline_accounts: &BTreeMap<[u8; 32], OfflineAccount>,
    ) -> [u8; 32] {
        let own = Self::new(devid, devid, Vec::new());
        let mut tips = own.tips;
        for (rel_key, tip) in tips_in_order {
            tips.insert(*rel_key, tip.clone());
        }
        *Self::device_tree(&tips, extra_leaves, offline_accounts).root()
    }

    /// Current device head `r_A` — the Per-Device SMT root.
    pub fn root(&self) -> [u8; 32] {
        *self.smt.root()
    }

    /// Per-Device SMT inclusion proof for a relationship leaf (`rel_key → current chain
    /// tip`) against [`Self::root`]. Used by the recovery PDSMT head builder to attest
    /// each posted leaf. Generated from the live SMT (which may also hold vault leaves),
    /// so the proof recomputes the true `root()`.
    pub fn rel_inclusion_proof(
        &self,
        rel_key: &[u8; 32],
    ) -> Result<crate::merkle::sparse_merkle_tree::SmtInclusionProof, DsmError> {
        self.smt
            .get_inclusion_proof(rel_key, 256)
            .map_err(|e| DsmError::invalid_operation(format!("rel_inclusion_proof: {e}")))
    }

    /// Returns the legacy anchor if set (compat path).
    pub fn legacy_anchor(&self) -> Option<[u8; 32]> {
        self.legacy_anchor
    }

    /// Device genesis digest.
    pub fn genesis_digest(&self) -> [u8; 32] {
        self.genesis
    }

    /// Device identifier.
    pub fn devid(&self) -> [u8; 32] {
        self.devid
    }

    /// Genesis identifier. A key-derivation input for every device-scoped leaf,
    /// so a verifier that must recompute a leaf position needs it alongside
    /// [`Self::devid`].
    pub fn genesis(&self) -> [u8; 32] {
        self.genesis
    }

    /// Device SPHINCS+ public key.
    pub fn public_key(&self) -> &[u8] {
        &self.public_key
    }

    /// Current device-level fungible balance for a token, keyed by its
    /// 32-byte CPTA `policy_commit`.
    pub fn balance(&self, policy_commit: &[u8; 32]) -> u64 {
        self.balances.get(policy_commit).copied().unwrap_or(0)
    }

    /// Snapshot of all device-level balances (read-only view).
    pub fn balances_snapshot(&self) -> &BTreeMap<[u8; 32], u64> {
        &self.balances
    }

    /// Snapshot of the non-tip SMT leaves (offline-bearer anchor-state + SoFi vault-state) that
    /// also commit into the device root. The persistence layer enumerates these to replay them in
    /// [`Self::restore`]; without persisting them a reload recomputes a mismatched root.
    pub fn extra_leaves_snapshot(&self) -> &BTreeMap<[u8; 32], [u8; 32]> {
        &self.extra_leaves
    }

    /// SMT key of the leaf committing this device's adoption of `policy_commit`.
    pub fn token_adoption_leaf_key(policy_commit: &[u8; 32]) -> [u8; 32] {
        crate::crypto::blake3::domain_hash_bytes(
            crate::common::domain_tags::TAG_DSM_TOKEN_ADOPTION,
            policy_commit,
        )
    }

    /// Whether this device's committed state carries the adoption of
    /// `policy_commit`. Builtin ERA and dBTC are pre-adopted: every device
    /// holds their policies by construction.
    pub fn has_adopted(&self, policy_commit: &[u8; 32]) -> bool {
        if crate::core::token::token_state_manager::builtin_token_id_for_policy_commit(
            policy_commit,
        )
        .is_some()
        {
            return true;
        }
        self.extra_leaves
            .get(&Self::token_adoption_leaf_key(policy_commit))
            .is_some_and(|v| v == policy_commit)
    }

    /// Current chain tip for a relationship, if one exists. Returns
    /// `None` for first-ever transactions on an unseen relationship —
    /// the caller must supply a spec-canonical initial tip.
    pub fn chain_tip(&self, rel_key: &[u8; 32]) -> Option<[u8; 32]> {
        self.tips.get(rel_key).map(|t| t.chain_tip)
    }

    /// Entropy of the state at a relationship's current tip — the
    /// `prior_entropy` input to the next advance (§11 eq. 14).
    ///
    /// `None` when the relationship is unknown, or when its tip carries no
    /// entropy (a digest-only tip restored by recovery). Both
    /// cases mean the caller must fall back to the SMT-root derivation.
    pub fn tip_entropy(&self, rel_key: &[u8; 32]) -> Option<&[u8]> {
        self.tips
            .get(rel_key)
            .map(|t| t.tip_entropy.as_slice())
            .filter(|e| !e.is_empty())
    }

    /// The one entropy of a transition (Part VII, order inside the transition,
    /// step 3): `e_{n+1} = H(DSM/state-entropy; e_n ‖ op ‖ h_n)` from this
    /// relationship's tip. With no tip, `e_n = H(DSM/genesis-entropy; root)`
    /// and `h_n = root`.
    ///
    /// Core derives it here and nowhere else. No caller supplies entropy to
    /// an advance; the SDK has no parameter to put one through. The transfer
    /// nonce, where an operation has one, stays in the operation bytes, which
    /// are hashed here.
    pub fn derive_transition_entropy(&self, rel_key: &[u8; 32], operation: &Operation) -> [u8; 32] {
        let (prior_entropy, prior_hash): (Vec<u8>, [u8; 32]) =
            match (self.tip_entropy(rel_key), self.chain_tip(rel_key)) {
                (Some(entropy), Some(tip)) => (entropy.to_vec(), tip),
                _ => {
                    let root = self.root();
                    let mut h =
                        dsm_domain_hasher(crate::common::domain_tags::TAG_DSM_GENESIS_ENTROPY);
                    h.update(&root);
                    (h.finalize().as_bytes().to_vec(), root)
                }
            };
        let mut hasher = dsm_domain_hasher(crate::common::domain_tags::TAG_DSM_STATE_ENTROPY);
        hasher.update(&prior_entropy);
        hasher.update(&operation.to_bytes());
        hasher.update(&prior_hash);
        *hasher.finalize().as_bytes()
    }

    /// Retrieve the cached tip metadata for a relationship, if present.
    pub fn rel_chain_tip(&self, rel_key: &[u8; 32]) -> Option<&RelChainTip> {
        self.tips.get(rel_key)
    }

    /// Device ID as a 32-byte array. Convenience for callers migrating from
    /// `State.device_info.device_id`.
    pub fn device_id(&self) -> [u8; 32] {
        self.devid
    }

    /// All relationship keys currently in the SMT.
    pub fn relationship_keys(&self) -> Vec<[u8; 32]> {
        self.tips.keys().copied().collect()
    }

    /// Number of active relationships in the SMT.
    pub fn relationship_count(&self) -> usize {
        self.tips.len()
    }

    /// The head once a SoFi position it registered resolves: the trader
    /// balances the installed root holds.
    ///
    /// A SoFi fulfillment's advance moves no balance — it installs the
    /// conditional claim, and the claim commits two roots (§38). The balance
    /// leaves the resolution selects are what this device's balances must now
    /// be: `P.R_realize`'s for a Realized position, unchanged for a Void one.
    /// The changes come only from [`advance_resolved`], which derives them
    /// from the settlement and the evidence its verdict was reached on, so no
    /// caller names an amount.
    ///
    /// Each balance must be the one the change starts from. The pre values
    /// are the leaves of the validated root the position was built on, and
    /// the fence held every other economic write while it was pending, so a
    /// head that holds anything else is not the head that registered the
    /// position.
    ///
    /// [`advance_resolved`]: crate::sofi::lineage::advance_resolved
    pub(crate) fn with_resolved_position(
        &self,
        balances: &crate::sofi::lineage::ResolvedBalances,
    ) -> Result<Self, DsmError> {
        let mut next = self.clone();
        for change in balances.changes() {
            let held = self.balance(&change.policy_commit);
            if held != change.before {
                return Err(DsmError::invalid_operation(format!(
                    "resolved position: this head holds {held} of token {}, and the root the \
                     position was built on holds {} — the head is not the one that registered it",
                    crate::utils::text_id::encode_base32_crockford(&change.policy_commit),
                    change.before
                )));
            }
            if change.after == 0 {
                next.balances.remove(&change.policy_commit);
            } else {
                next.balances.insert(change.policy_commit, change.after);
            }
        }
        Ok(next)
    }

    /// MR-DSM-0201: a zero-effect transition is not a transition (the
    /// explainer's spam-resistance aside: "send nothing a million times" is not
    /// representable). Refuses an operation that this advance gives no effect
    /// and that no verifier reads as one.
    ///
    /// An operation is not zero-effect merely because it moves no value: an
    /// adoption writes its policy leaf, a setup its relationship leaf, a vault
    /// operation the vault lifecycle the vault manager records, and each of
    /// those is admitted. A second adoption of a policy rewrites the leaf the
    /// first wrote, so it changes nothing and is refused (owner ruling,
    /// 2026-10-28). The match has no wildcard arm, so a variant added to
    /// `Operation` does not compile until it is classified here.
    fn refuse_zero_effect(&self, operation: &Operation) -> Result<(), DsmError> {
        match operation {
            // Nothing at all.
            Operation::Noop
            // An application payload: this advance applies none of it, and no
            // verifier reads it.
            | Operation::Generic { .. }
            // An identity's genesis is not a step on a relationship.
            | Operation::Genesis
            // Legacy operations with no producer: this advance applies nothing
            // for them, and no verifier reads them.
            | Operation::Create { .. }
            | Operation::Update { .. }
            | Operation::Delete { .. }
            | Operation::AddRelationship { .. }
            | Operation::Link { .. }
            | Operation::Unlink { .. }
            | Operation::Invalidate { .. }
            // Value operations this advance moves nothing for: conservation
            // admits each only with no balance delta, nothing here writes a
            // credit or an encumbrance, and the economic classifier gives each
            // no write set (`economic::classifier`, UnsupportedValueTransition).
            | Operation::Receive { .. }
            | Operation::Lock { .. }
            | Operation::Unlock { .. }
            | Operation::LockToken { .. }
            | Operation::UnlockToken { .. } => Err(DsmError::ZeroEffectTransition),
            Operation::AdoptToken { policy_commit, .. } if self.has_adopted(policy_commit) => {
                Err(DsmError::ZeroEffectTransition)
            }
            Operation::AdoptToken { .. }
            | Operation::CreateToken { .. }
            | Operation::Transfer { .. }
            | Operation::Burn { .. }
            | Operation::FaucetClaim { .. }
            | Operation::SofiSetup { .. }
            | Operation::SofiVaultCreate { .. }
            | Operation::SofiFulfill { .. }
            | Operation::EscrowVaultCreate { .. }
            | Operation::DlvCreate { .. }
            | Operation::DlvUnlock { .. }
            | Operation::DlvClaim { .. }
            | Operation::DlvInvalidate { .. }
            // Recovery's own operation; recovery's verifiers read it
            // (`recovery::chain_segment`, `recovery::succession_binding`).
            | Operation::Recovery { .. } => Ok(()),
            // A relationship's ESTABLISH and TERMINATE (Amendment A33) write
            // its lifecycle; a `CreateRelationship` or `RemoveRelationship`
            // that is neither writes nothing.
            Operation::CreateRelationship { .. } | Operation::RemoveRelationship { .. } => {
                match crate::core::relationship_lifecycle::lifecycle_step_of(operation)? {
                    Some(_) => Ok(()),
                    None => Err(DsmError::ZeroEffectTransition),
                }
            }
        }
    }

    /// Attempt to build an advance by one transition on `rel_key`.
    ///
    /// Takes the current state by reference and returns an
    /// [`AdvanceOutcome`] containing the new device state by value. The
    /// caller commits the advance by CAS-swapping their device head from
    /// `outcome.parent_r_a` to `outcome.child_r_a`. On CAS failure the
    /// outcome is stale and must be discarded.
    ///
    /// # Parameters
    ///
    /// - `rel_key` — 32-byte relationship key `k_{A↔B}`
    /// - `counterparty_devid` — the other party's `DevID`
    /// - `operation` — the op being performed
    /// - `entropy` — fresh per-transition entropy (§11 eq. 14)
    /// - `encapsulated_entropy` — optional ML-KEM ciphertext (§11 eq. 12)
    /// - `deltas` — balance mutations to apply to device-level `B^T`
    ///
    /// # Errors
    ///
    /// - A relationship not established on this device
    /// - Balance underflow or overflow
    /// - SMT replace failure
    ///
    /// # Concurrency
    ///
    /// This method is pure: it does not mutate `self`. Two concurrent
    /// callers on the same device observe identical `parent_r_a`
    /// snapshots and build valid candidates; the caller's CAS layer
    /// enforces first-commit-wins.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn advance(
        &self,
        rel_key: [u8; 32],
        counterparty_devid: [u8; 32],
        operation: Operation,
        deltas: &[BalanceDelta],
        offline: Option<OfflineMove>,
    ) -> Result<AdvanceOutcome, DsmError> {
        // A zero-effect transition is not a transition (MR-DSM-0201), online or
        // offline, refused before anything else is computed.
        self.refuse_zero_effect(&operation)?;
        // The leaf a step moves is the one its two device ids name,
        // whatever key the caller passed beside them.
        if rel_key
            != crate::core::bilateral_transaction_manager::compute_smt_key(
                &self.devid,
                &counterparty_devid,
            )
        {
            return Err(DsmError::invalid_operation(
                "advance: the relationship key is not the one this device and the counterparty \
                 derive",
            ));
        }
        // The one entropy of this transition, derived from the tip before
        // anything else reads the relationship (Part VII step 3).
        let transition_entropy = self.derive_transition_entropy(&rel_key, &operation);
        let entropy: Vec<u8> = transition_entropy.to_vec();
        // The step extends the relationship's committed leaf. A relationship
        // is established before its first step (`establish_relationship`), so
        // the parent path always authenticates a leaf the device holds under
        // the root it holds.
        let embedded_parent = self.chain_tip(&rel_key).ok_or_else(|| {
            DsmError::invalid_operation(
                "advance: the relationship is not established on this device",
            )
        })?;
        // Where the relationship stands after this step (Amendment A33):
        // value moves only on an established relationship, an establishment
        // opens one, a termination ends one for good.
        let lifecycle = self.lifecycle_after(&rel_key, &operation, &counterparty_devid)?;

        // §9.5 + balance conservation (token-policy doctrine §4; code
        // correspondence: lean4 DSMOfflineFinality.lean commit_conservation /
        // commitTransfer): the supplied deltas MUST exactly realize the signed
        // operation — one delta of op.amount, role-correct direction, bound to the
        // op's policy_commit — OR, for an offline-bearer transfer, `offline_spend` sources the
        // value from the device-bound allocation and `deltas` is empty. This is the by-construction
        // guard at the sole balance-mutation chokepoint (online balance AND offline allocation); it
        // rejects value creation/substitution regardless of caller.
        validate_conservation(&self.devid, &operation, deltas, offline.as_ref())?;

        // SOFI v8 SIGNS ITS PROTOCOL OBJECTS, NOT A SECOND COPY OF THEM.
        //
        // A setup signs `m_setup` and a fulfillment signs `m_F` — the digests
        // of the objects themselves, which is what a storage member checks
        // when the same object arrives with no operation wrapped around it.
        // Verifying an additional generic operation signature here would
        // demand a second signature nobody else can check, over bytes that
        // exist only on this path.
        //
        // A vault creation has no object digest of its own and signs the
        // operation, so `sofi::signature::verify_operation` is the one place
        // that knows which rule each of the three follows. Every one of them
        // is fail-closed and BEFORE the chain tip is computed: the signature
        // is part of the committed operation bytes.
        if matches!(
            operation,
            Operation::SofiSetup { .. }
                | Operation::SofiVaultCreate { .. }
                | Operation::SofiFulfill { .. }
                | Operation::EscrowVaultCreate { .. }
        ) {
            crate::sofi::signature::verify_operation(&operation, &self.public_key)?;
        }

        // THE PENDING-ADMISSION FENCE.
        //
        // Reads `self`, not an argument. A caller-supplied `pending: bool`
        // would move the bypass one argument inward — anyone wanting to spend
        // fenced value would pass `false`. The state rides on the head, so
        // every route AND every direct internal caller crosses this same gate.
        //
        // The predicate is the exhaustive economic classifier, NOT
        // `Operation::is_value_bearing`: that gate exists for recovery and is
        // too coarse here — `DlvUnlock` is value-egress by its measure while
        // producing no `R_econ` mutation at all.
        if let Some(pending) = &self.pending_economic_admission {
            let effect = crate::economic::classifier::classify(&operation);
            crate::economic::admission::fence_allows(pending, effect, &operation)
                .map_err(|blocked| DsmError::invalid_operation(format!("advance: {blocked}")))?;
        }

        // A faucet claim names the reserve generation its release installs,
        // and generation 0 is the reserve's genesis state, which no release
        // installs. The canonical reserve id and the release itself are
        // established by the provenance verifier (0x005D), where the
        // authenticated network id exists; this layer holds only the genesis
        // digest.
        //
        // The credit is accepted only as the economic admission the head
        // carries for it: `Prepared`, for exactly this operation's digest. The
        // admission is what establishes, through the release's provenance
        // (0x005D), that the units left the reserve; a claim the head carries
        // no admission for would credit units nothing released.
        if let Operation::FaucetClaim { generation, .. } = &operation {
            if *generation == 0 {
                return Err(DsmError::invalid_operation(
                    "advance: a faucet claim names the reserve generation its release \
                     installs, which is never the genesis generation 0",
                ));
            }
            let digest = crate::economic::admission::dsm_operation_digest(&operation.to_bytes());
            let admitted = self
                .pending_economic_admission
                .as_ref()
                .is_some_and(|pending| {
                    pending.state == crate::economic::admission::EconomicAdmissionState::Prepared
                        && pending.operation_digest == digest
                });
            if !admitted {
                return Err(DsmError::invalid_operation(
                    "advance: a faucet claim is accepted only as the prepared economic \
                     admission the head carries for exactly this claim",
                ));
            }
        }

        // Offline-bearer spend: draw the value from the offline account of the
        // spend's bundle instead of the online balance. The allocation debit,
        // the counter step and the frontier's advance are one write set over the
        // account, and the account's new root is written with the relationship
        // leaf below, so they land in ONE atomic device root.
        let account_spend = match offline {
            None => None,
            Some(moved) => {
                use crate::types::offline_account::{
                    AccountWitness, OfflineAccountStep, ReceiveWitness, SpendWitness,
                };
                let (bundle, asset, step) = match moved {
                    OfflineMove::Spend(os) => (
                        os.anchor_bundle_b,
                        os.asset,
                        OfflineAccountStep::Spend {
                            asset: os.asset,
                            amount: os.amount,
                            next_frontier: os.next_frontier,
                        },
                    ),
                    OfflineMove::Receive(or) => {
                        // A receive is a credit, held to the adoption gate an online credit is:
                        // value of a token arrives only where its policy is installed.
                        if !self.has_adopted(&or.asset) {
                            return Err(DsmError::invalid_operation(format!(
                                "advance: refusing to receive token {} offline — this device has \
                                 not adopted its policy",
                                crate::utils::text_id::encode_base32_crockford(&or.asset)
                            )));
                        }
                        (
                            or.anchor_bundle_b,
                            or.asset,
                            OfflineAccountStep::Receive {
                                asset: or.asset,
                                amount: or.amount,
                                next_frontier: or.next_frontier,
                            },
                        )
                    }
                };
                // The account moved is the one for the operation's own asset: its receipt's
                // verifier derives the leaf from it.
                if !matches!(
                    &operation,
                    Operation::Transfer { policy_commit, .. } if *policy_commit == asset
                ) {
                    return Err(DsmError::invalid_operation(
                        "advance: an offline-bearer transfer moves the offline account of the \
                         operation's own asset",
                    ));
                }
                let account = self.offline_accounts.get(&bundle).ok_or_else(|| {
                    DsmError::invalid_operation(
                        "advance: this device holds no offline account for the anchor bundle",
                    )
                })?;
                let stepped = account.step(&step)?;
                let witness = match moved {
                    OfflineMove::Spend(_) => {
                        AccountWitness::Spend(SpendWitness::of(account, &stepped)?)
                    }
                    OfflineMove::Receive(_) => {
                        AccountWitness::Receive(ReceiveWitness::of(account, &stepped)?)
                    }
                };
                Some((bundle, stepped.account, witness))
            }
        };

        // (For an offline-bearer spend, `deltas` is empty — conservation
        // enforced above — so the online balance is untouched here; the value
        // moved via the allocation debit instead.)
        let new_balances = self.balances_after(&operation, deltas)?;

        // Every non-relationship leaf this advance writes. ONE vector, consumed
        // by every batch arm and by the `extra_leaves` replay, so no arm can
        // forget a leaf.
        let mut batch_leaves: Vec<([u8; 32], [u8; 32])> = Vec::new();
        // ADOPTION LEAF. Written from the signed operation, never from a
        // caller-supplied leaf: `AdoptToken` adopts the named policy, and
        // `CreateToken` adopts the token it issues (the creator must be able
        // to receive its own token back). Idempotent — re-adopting rewrites
        // the same value.
        match &operation {
            Operation::AdoptToken { policy_commit, .. }
            | Operation::CreateToken { policy_commit, .. } => {
                batch_leaves.push((Self::token_adoption_leaf_key(policy_commit), *policy_commit));
            }
            _ => {}
        }

        // Build the successor chain state with the updated witness.
        let new_chain_state = RelationshipChainState {
            rel_key,
            embedded_parent,
            counterparty_devid,
            operation,
            entropy,
            encapsulated_entropy: None,
            entity_sig: None,
            counterparty_sig: None,
        };

        // Derive h_{n+1} = H(canonical_bytes(new_chain_state)).
        let child_chain_tip = new_chain_state.compute_chain_tip();

        // Atomic SMT-replace on a working copy of the SMT. `parent_r_a` is the
        // device head entering this advance, the root the CAS compares and the
        // receipt's pre-state root.
        let parent_r_a = *self.smt.root();
        let mut new_smt = self.smt.clone();
        // One move of the tree over every leaf the step writes: the
        // relationship leaf; for an offline-bearer spend the offline account's
        // leaf, whose new root carries the allocation debit, the counter step
        // and the frontier's advance (§9: the counter and the value source are
        // inside the root); and any adoption leaves. Every write's path is
        // against the one pre-root, and the transition proves its own move
        // before it is returned.
        let mut writes: Vec<([u8; 32], [u8; 32])> = vec![(rel_key, child_chain_tip)];
        if let Some((bundle, account, _)) = &account_spend {
            writes.push((offline_account_leaf_key(bundle), account.root()));
        }
        writes.extend(batch_leaves.iter().copied());
        let transition = crate::types::step_transition::StepTransition::apply(
            &mut new_smt,
            &writes,
            account_spend
                .as_ref()
                .map(|(bundle, _, witness)| (offline_account_leaf_key(bundle), witness.clone())),
        )?;

        // The anchor appliance's release carries, beside each device root, the
        // proof that the root commits the spent account at the release's
        // frontier and counter (`Π_i`, `Π_{i+1}`).
        let offline_state_proofs = match &account_spend {
            None => None,
            Some((bundle, account, _)) => {
                let before = self.offline_accounts.get(bundle).ok_or_else(|| {
                    DsmError::invalid_operation("advance: the spent offline account is not held")
                })?;
                Some(OfflineStateProofs {
                    parent: crate::types::offline_account::offline_state_proof(
                        &self.smt, bundle, before,
                    )?,
                    child: crate::types::offline_account::offline_state_proof(
                        &new_smt, bundle, account,
                    )?,
                })
            }
        };

        let child_r_a = transition.post_root();

        // Update the tip cache with the new state. value_capability is sticky-monotone:
        // a missing prior means we are witnessing this relationship's birth, so we start
        // from `No` (proven non-value until a value op is seen); an existing prior
        // (including a restored `Unknown`) is advanced — `Yes` is never downgraded and a
        // restored `Unknown` only becomes `Yes` (never `No`) since earlier history is
        // unproven.
        let new_tips = self.tips_after(&new_chain_state, lifecycle);

        let mut new_extra_leaves = self.extra_leaves.clone();
        // Adoption leaves replay through `extra_leaves` too, or a reloaded
        // device recomputes a root missing them and refuses to start.
        for (k, v) in &batch_leaves {
            new_extra_leaves.insert(*k, *v);
        }
        // The spent account replaces its predecessor; `restore` rebuilds its
        // device leaf from it.
        let mut new_offline_accounts = self.offline_accounts.clone();
        if let Some((bundle, account, _)) = account_spend {
            new_offline_accounts.insert(bundle, account);
        }
        let new_device_state = Self {
            genesis: self.genesis,
            devid: self.devid,
            public_key: self.public_key.clone(),
            smt: new_smt,
            balances: new_balances,
            tips: new_tips,
            legacy_anchor: self.legacy_anchor,
            extra_leaves: new_extra_leaves,
            offline_accounts: new_offline_accounts,
            pending_economic_admission: self.pending_economic_admission.clone(),
        };

        Ok(AdvanceOutcome {
            new_device_state: RealizedHead::of(new_device_state),
            new_chain_state,
            transition,
            parent_r_a,
            child_r_a,
            offline_state_proofs,
            transition_entropy,
        })
    }

    /// Where the relationship under `rel_key` stands after `operation`
    /// (Amendment A33): value moves only on an established relationship, an
    /// establishment opens one, a termination ends one for good.
    fn lifecycle_after(
        &self,
        rel_key: &[u8; 32],
        operation: &Operation,
        counterparty_devid: &[u8; 32],
    ) -> Result<RelationshipLifecycle, DsmError> {
        let current = self.tips.get(rel_key).map(|t| t.lifecycle).ok_or_else(|| {
            DsmError::invalid_operation("advance: the relationship's tip is not held")
        })?;
        next_lifecycle(current, operation, &self.devid, counterparty_devid)
            .map_err(|e| DsmError::invalid_operation(format!("advance: {e}")))
    }

    /// The online balances after `deltas`, which conservation has bound to
    /// `operation`, on a working copy: a failure leaves `self` untouched.
    ///
    /// ADOPTION GATE. A credit of a non-builtin token is accepted only if
    /// this device's PRE-state already commits the token's adoption leaf —
    /// the authenticated fact that its public policy was installed here
    /// before any value under it arrived. This is what keeps receipt
    /// verifiable offline: nothing about the token is fetched at acceptance
    /// time. The creator adopts in the same advance that creates (the leaf
    /// is written from the signed operation); every other device adopts
    /// through `AdoptToken` first. A settlement path that roots the token on
    /// the receiver's behalf does not satisfy this, by design.
    fn balances_after(
        &self,
        operation: &Operation,
        deltas: &[BalanceDelta],
    ) -> Result<BTreeMap<[u8; 32], u64>, DsmError> {
        for d in deltas {
            if d.direction == BalanceDirection::Credit
                && !self.has_adopted(&d.policy_commit)
                && !matches!(
                    operation,
                    Operation::CreateToken { policy_commit, .. } if *policy_commit == d.policy_commit
                )
            {
                return Err(DsmError::invalid_operation(format!(
                    "advance: refusing to credit token {} — this device has not adopted its \
                     policy; adoption (ADD TOKEN) must precede receipt so the policy is \
                     verifiable from local state",
                    crate::utils::text_id::encode_base32_crockford(&d.policy_commit)
                )));
            }
        }
        let mut new_balances = self.balances.clone();
        for d in deltas {
            let cur = new_balances.get(&d.policy_commit).copied().unwrap_or(0);
            let next = match d.direction {
                BalanceDirection::Credit => cur.checked_add(d.amount).ok_or_else(|| {
                    DsmError::invalid_operation("advance: balance overflow on credit")
                })?,
                BalanceDirection::Debit => cur.checked_sub(d.amount).ok_or_else(|| {
                    DsmError::invalid_operation(
                        "advance: balance underflow on debit (insufficient funds)",
                    )
                })?,
            };
            if next == 0 {
                new_balances.remove(&d.policy_commit);
            } else {
                new_balances.insert(d.policy_commit, next);
            }
        }
        Ok(new_balances)
    }

    /// The tip cache after `chain_state` on its relationship.
    /// `value_capability` is sticky-monotone: a missing prior means we are
    /// witnessing this relationship's birth, so we start from `No` (proven
    /// non-value until a value op is seen); an existing prior (including a
    /// restored `Unknown`) is advanced — `Yes` is never downgraded and a
    /// restored `Unknown` only becomes `Yes` (never `No`) since earlier
    /// history is unproven.
    fn tips_after(
        &self,
        chain_state: &RelationshipChainState,
        lifecycle: RelationshipLifecycle,
    ) -> BTreeMap<[u8; 32], RelChainTip> {
        let mut new_tips = self.tips.clone();
        let prior_vc = self
            .tips
            .get(&chain_state.rel_key)
            .map(|t| t.value_capability)
            .unwrap_or(ValueCapability::No);
        new_tips.insert(
            chain_state.rel_key,
            RelChainTip {
                chain_tip: chain_state.compute_chain_tip(),
                counterparty_devid: chain_state.counterparty_devid,
                // Retain only the entropy: the next advance's sole input from
                // this tip. The state that produced it is not kept — its
                // digest is the chain tip, already committed to the SMT.
                tip_entropy: chain_state.entropy.clone(),
                value_capability: prior_vc.advance(chain_state.operation.is_value_bearing()),
                lifecycle,
            },
        );
        new_tips
    }

    /// The online payment an admission authorized, installed once its
    /// position is final (DSM Amendment A45; owner, 2026-12-07:
    /// "finalization installs an already authorized state transition; it
    /// does not execute the operation again").
    ///
    /// [`Self::advance`] prepared the payment's successor when the payment
    /// was staged, and the admission accepted exactly that successor: its
    /// `(embedded_parent, C_dsm+)`, which the device signed as successor
    /// evidence. Nothing here derives another successor. `candidate` is the
    /// staged one, held to that evidence (`successor`, verified under the
    /// device's AK, whose `C_dsm+` commits every field of the candidate) and
    /// to the root claim registered final at the admission's position
    /// (`registered`, verified under its own key), and both must be the
    /// admission this head carries. The step is then applied once: the
    /// relationship's leaf, its tip and the debit. Every other relationship,
    /// offline account and leaf stands as this head holds it, so steps taken
    /// while the admission was pending are kept.
    ///
    /// The fence is neither consulted nor changed: this is the operation the
    /// fencing admission authorized, applied to the head that still carries
    /// that admission, which the caller clears with it. It applies exactly
    /// once: it needs the relationship's tip to be the candidate's parent,
    /// and moves it past.
    pub(crate) fn install_admitted_candidate(
        &self,
        registered: &crate::economic::register::RegisteredEconomicRoot,
        successor: &crate::economic::successor_evidence::VerifiedDsmSuccessor,
        candidate: &RelationshipChainState,
        deltas: &[BalanceDelta],
    ) -> Result<AdvanceOutcome, DsmError> {
        let refused = |why: &str| DsmError::invalid_operation(format!("install: {why}"));
        let pending = self
            .pending_economic_admission
            .as_ref()
            .ok_or_else(|| refused("the head carries no admission"))?;
        if !pending.state.is_fencing() {
            return Err(refused("the head's admission was never accepted"));
        }
        let coords = pending.accepted_coords().map_err(refused)?;
        // The claim final at the position is this head's admission's.
        if registered.trader_genesis() != self.genesis_digest()
            || registered.trader_devid() != self.devid
            || registered.economic_position() != pending.economic_position
            || registered.post_economic_root() != coords.post_economic_root
            || registered.admission_manifest_addr() != coords.admission_manifest_addr
        {
            return Err(refused(
                "the registered root claim is not the admission this head carries",
            ));
        }
        // The successor it accepted is the one the device signed.
        if successor.evidence_addr() != coords.accepted_substrate_addr
            || coords.substrate.successor()
                != Some((successor.embedded_parent(), successor.c_dsm_plus()))
            || successor.operation_digest() != pending.operation_digest
        {
            return Err(refused(
                "the successor evidence is not the one the admission accepted",
            ));
        }
        // And the candidate is that successor: its commitment is the signed
        // `C_dsm+`, over every field of it.
        let child_chain_tip = candidate.compute_chain_tip();
        if child_chain_tip != successor.c_dsm_plus()
            || candidate.embedded_parent != successor.embedded_parent()
            || crate::economic::admission::dsm_operation_digest(&candidate.operation.to_bytes())
                != pending.operation_digest
        {
            return Err(refused(
                "the candidate is not the successor the admission accepted",
            ));
        }
        // An online payment, or a burn on the device's own relationship, as
        // `advance` prepares one (DSM Amendment A45): no offline move, no leaf
        // beside the relationship's, nothing signed onto it yet.
        if !matches!(
            candidate.operation,
            Operation::Transfer { .. } | Operation::Burn { .. }
        ) || candidate.encapsulated_entropy.is_some()
            || candidate.entity_sig.is_some()
            || candidate.counterparty_sig.is_some()
        {
            return Err(refused("only a staged online payment or burn is installed"));
        }
        let rel_key = candidate.rel_key;
        let counterparty_devid = candidate.counterparty_devid;
        if rel_key
            != crate::core::bilateral_transaction_manager::compute_smt_key(
                &self.devid,
                &counterparty_devid,
            )
        {
            return Err(refused(
                "the relationship key is not the one this device and the counterparty derive",
            ));
        }
        // Exactly once, from the parent it was prepared on: the relationship
        // still stands where the candidate leaves it, and its entropy is the
        // one that parent derives for this operation.
        if self.chain_tip(&rel_key) != Some(candidate.embedded_parent) {
            return Err(refused(
                "the relationship's tip is not the candidate's parent: it is installed already, \
                 or the relationship moved under it",
            ));
        }
        let transition_entropy = self.derive_transition_entropy(&rel_key, &candidate.operation);
        if candidate.entropy.as_slice() != transition_entropy.as_slice() {
            return Err(refused(
                "the candidate's entropy is not the one its parent derives",
            ));
        }
        self.refuse_zero_effect(&candidate.operation)?;
        validate_conservation(&self.devid, &candidate.operation, deltas, None)?;
        let lifecycle =
            self.lifecycle_after(&rel_key, &candidate.operation, &counterparty_devid)?;
        let new_balances = self.balances_after(&candidate.operation, deltas)?;
        let parent_r_a = *self.smt.root();
        let mut new_smt = self.smt.clone();
        let transition = crate::types::step_transition::StepTransition::apply(
            &mut new_smt,
            &[(rel_key, child_chain_tip)],
            None,
        )?;
        let child_r_a = transition.post_root();
        let new_device_state = Self {
            smt: new_smt,
            balances: new_balances,
            tips: self.tips_after(candidate, lifecycle),
            ..self.clone()
        };
        Ok(AdvanceOutcome {
            new_device_state: RealizedHead::of(new_device_state),
            new_chain_state: candidate.clone(),
            transition,
            parent_r_a,
            child_r_a,
            offline_state_proofs: None,
            transition_entropy,
        })
    }

    /// Open the offline account of an enrolled anchor bundle `B` at the
    /// anchor's frontier and counter: the account's root becomes the device-SMT
    /// leaf at `offline_account_leaf_key(B)`. Once per bundle; an account that
    /// is open is never opened again, so its counter is never reset.
    pub(crate) fn open_offline_account(
        &self,
        bundle: &[u8; 32],
        frontier: [u8; 32],
        counter: u64,
    ) -> Result<Self, DsmError> {
        if self.offline_accounts.contains_key(bundle) {
            return Err(DsmError::invalid_operation(
                "the offline account of this anchor bundle is already open",
            ));
        }
        let account = OfflineAccount::open(frontier, counter);
        let mut smt = self.smt.clone();
        smt.update_leaf(&offline_account_leaf_key(bundle), &account.root());
        let mut offline_accounts = self.offline_accounts.clone();
        offline_accounts.insert(*bundle, account);
        Ok(Self {
            smt,
            offline_accounts,
            ..self.clone()
        })
    }

    /// Close every offline account but `keep`'s: what the install of an
    /// anchor does to the accounts earlier anchors of this device left. A
    /// device has one anchor; an account under another bundle followed an
    /// earlier birth of it, and that birth is over — a trial cleared at its
    /// board's next boot, so the anchor came back born again, with a new
    /// bundle, at its origin. Its account is lost with the trial (owner,
    /// 2026-11-08): it is closed, and what it held is returned so the wallet
    /// can say it. The device tree is rebuilt over what remains.
    pub(crate) fn close_offline_accounts_except(
        &self,
        keep: &[u8; 32],
    ) -> Result<(Self, ClosedOfflineHoldings), DsmError> {
        let mut offline_accounts = self.offline_accounts.clone();
        let mut lost = BTreeMap::new();
        for (bundle, account) in &self.offline_accounts {
            if bundle != keep {
                // What it loaded and what it received offline alike (owner, 2026-11-07: received
                // money waits in the account for its unload).
                lost.insert(*bundle, account.held()?);
                offline_accounts.remove(bundle);
            }
        }
        if lost.is_empty() {
            return Ok((self.clone(), lost));
        }
        let smt = Self::device_tree(&self.tips, &self.extra_leaves, &offline_accounts);
        Ok((
            Self {
                smt,
                offline_accounts,
                ..self.clone()
            },
            lost,
        ))
    }

    /// The offline account of `bundle`, if it is open.
    pub fn offline_account(&self, bundle: &[u8; 32]) -> Option<&OfflineAccount> {
        self.offline_accounts.get(bundle)
    }

    /// Every open offline account, keyed by its bundle, for persistence.
    pub fn offline_accounts(&self) -> &BTreeMap<[u8; 32], OfflineAccount> {
        &self.offline_accounts
    }

    /// The allocation of `asset` in the offline account of `bundle`, if the
    /// account is open and holds one.
    pub fn offline_allocation(&self, bundle: &[u8; 32], asset: &[u8; 32]) -> Option<u64> {
        self.offline_accounts.get(bundle)?.allocation(asset)
    }

    /// Whether any offline account holds value.
    pub fn holds_offline_value(&self) -> bool {
        self.offline_accounts
            .values()
            .any(|account| account.allocations().values().any(|amount| *amount > 0))
    }

    /// The proof that this device's root commits the offline account of
    /// `bundle` at the account's frontier and counter.
    pub fn offline_state_proof(&self, bundle: &[u8; 32]) -> Result<Vec<u8>, DsmError> {
        let account = self.offline_accounts.get(bundle).ok_or_else(|| {
            DsmError::invalid_operation("no offline account is open for this anchor bundle")
        })?;
        crate::types::offline_account::offline_state_proof(&self.smt, bundle, account)
    }

    /// The counter and frontier the offline account of `bundle` stands at: where its board signs
    /// the account's next step from.
    pub fn offline_account_standing(&self, bundle: &[u8; 32]) -> Result<(u64, [u8; 32]), DsmError> {
        let account = self.offline_accounts.get(bundle).ok_or_else(|| {
            DsmError::invalid_operation("no offline account is open for this anchor bundle")
        })?;
        Ok((account.counter(), account.frontier()))
    }

    /// The operation id the boundary of `kind` would take from this head, and
    /// the counter and frontier its account stands at: what the board's
    /// transition for it is built from before it is taken (DSM Amendment A39).
    pub fn offline_boundary_start(
        &self,
        bundle: &[u8; 32],
        kind: OfflineBoundaryKind,
        asset: &[u8; 32],
        amount: u64,
    ) -> Result<([u8; 32], u64, [u8; 32]), DsmError> {
        let account = self.offline_accounts.get(bundle).ok_or_else(|| {
            DsmError::invalid_operation("no offline account is open for this anchor bundle")
        })?;
        let id = OfflineBoundaryId {
            genesis: self.genesis,
            device_id: self.devid,
            kind,
            bundle: *bundle,
            asset: *asset,
            amount,
            pre_device_root: *self.smt.root(),
            pre_account_root: account.root(),
        }
        .operation_id();
        Ok((id, account.counter(), account.frontier()))
    }

    /// Cross an offline boundary: a load moves `amount` of `asset` from the
    /// online balance into the offline account of `bundle`, an unload moves it
    /// back. The online balance and the account move together, from the same
    /// amount, so value is moved and never made; the account's new root is
    /// the one device leaf written.
    ///
    /// The boundary's operation id is derived here, from the roots it starts
    /// from ([`OfflineBoundaryId::operation_id`]), and becomes the account's
    /// funding chain: the funding origin is never the caller's to name.
    pub(crate) fn cross_offline_boundary(
        &self,
        bundle: &[u8; 32],
        kind: OfflineBoundaryKind,
        asset: &[u8; 32],
        amount: u64,
        next_frontier: [u8; 32],
    ) -> Result<OfflineBoundaryOutcome, DsmError> {
        use crate::types::offline_account::OfflineAccountStep;
        let account = self.offline_accounts.get(bundle).ok_or_else(|| {
            DsmError::invalid_operation("no offline account is open for this anchor bundle")
        })?;
        let pre_device_root = *self.smt.root();
        let boundary_id = OfflineBoundaryId {
            genesis: self.genesis,
            device_id: self.devid,
            kind,
            bundle: *bundle,
            asset: *asset,
            amount,
            pre_device_root,
            pre_account_root: account.root(),
        }
        .operation_id();
        let held = self.balances.get(asset).copied();
        let (step, balance) = match kind {
            OfflineBoundaryKind::Load => (
                OfflineAccountStep::Load {
                    asset: *asset,
                    amount,
                    boundary_id,
                    next_frontier,
                },
                held.and_then(|b| b.checked_sub(amount)).ok_or_else(|| {
                    DsmError::invalid_operation("a load moves more than the online balance holds")
                })?,
            ),
            OfflineBoundaryKind::Unload => (
                OfflineAccountStep::Unload {
                    asset: *asset,
                    amount,
                    boundary_id,
                    next_frontier,
                },
                match held {
                    Some(b) => b.checked_add(amount).ok_or_else(|| {
                        DsmError::invalid_operation("an unload overflows the online balance")
                    })?,
                    None => amount,
                },
            ),
            OfflineBoundaryKind::Settle => {
                return Err(DsmError::invalid_operation(
                    "the unload of a received payment is not a boundary of the loaded \
                     allocation: it moves what the account holds received \
                     (settle_offline_receipt)",
                ))
            }
        };
        let account_move = account.step(&step)?;
        let mut balances = self.balances.clone();
        // The advance's rule: a balance that reaches zero is removed.
        match balance {
            0 => balances.remove(asset),
            b => balances.insert(*asset, b),
        };
        let mut smt = self.smt.clone();
        let device_writes = smt.apply_writes(&[(
            offline_account_leaf_key(bundle),
            account_move.account.root(),
        )])?;
        let mut offline_accounts = self.offline_accounts.clone();
        offline_accounts.insert(*bundle, account_move.account.clone());
        let post_device_root = *smt.root();
        let offline_state_proofs = OfflineStateProofs {
            parent: crate::types::offline_account::offline_state_proof(&self.smt, bundle, account)?,
            child: crate::types::offline_account::offline_state_proof(
                &smt,
                bundle,
                &account_move.account,
            )?,
        };
        Ok(OfflineBoundaryOutcome {
            new_device_state: RealizedHead::of(Self {
                smt,
                balances,
                offline_accounts,
                ..self.clone()
            }),
            operation_id: boundary_id,
            pre_device_root,
            post_device_root,
            pre_account_root: account.root(),
            device_writes,
            account_move,
            offline_state_proofs,
        })
    }
}

impl RealizedHead {
    /// The unload of a payment this device received offline (owner, 2026-11-07): `amount` of
    /// `asset` leaves what its offline account under its own bundle `bundle` holds received, and its
    /// online balance is credited by it. The credit is an admitted economic transition, funded by the
    /// payer's spend its origin cells hold (`economic::offline_boundary::OfflineSettlementBody`). The
    /// account's board signs the unload at its next counter, advancing to `next_frontier` (DSM
    /// Amendment A39). Answers the head it leaves, with the account's step as the
    /// witness the account's next boundary carries in its ancestry, and the device roots and
    /// offline-state proofs the board's release carries.
    pub fn settle_offline_receipt(
        &self,
        bundle: &[u8; 32],
        asset: &[u8; 32],
        amount: u64,
        next_frontier: [u8; 32],
    ) -> Result<OfflineSettleOutcome, DsmError> {
        use crate::types::offline_account::{OfflineAccountStep, SettleWitness};
        if amount == 0 {
            return Err(DsmError::invalid_operation(
                "a settlement credits a positive amount",
            ));
        }
        let account = self.0.offline_accounts.get(bundle).ok_or_else(|| {
            DsmError::invalid_operation(
                "the unload of a received payment names an offline account this device does not \
                 hold",
            )
        })?;
        let settled = account.step(&OfflineAccountStep::Settle {
            asset: *asset,
            amount,
            next_frontier,
        })?;
        let witness = SettleWitness::of(account, &settled)?;
        let mut balances = self.0.balances.clone();
        let credited = match balances.get(asset) {
            Some(held) => held.checked_add(amount).ok_or_else(|| {
                DsmError::invalid_operation("a settlement overflows the online balance")
            })?,
            None => amount,
        };
        balances.insert(*asset, credited);
        let mut smt = self.0.smt.clone();
        smt.apply_writes(&[(offline_account_leaf_key(bundle), settled.account.root())])?;
        let offline_state_proofs = OfflineStateProofs {
            parent: crate::types::offline_account::offline_state_proof(
                &self.0.smt,
                bundle,
                account,
            )?,
            child: crate::types::offline_account::offline_state_proof(
                &smt,
                bundle,
                &settled.account,
            )?,
        };
        let pre_device_root = *self.0.smt.root();
        let post_device_root = *smt.root();
        let mut offline_accounts = self.0.offline_accounts.clone();
        offline_accounts.insert(*bundle, settled.account);
        Ok(OfflineSettleOutcome {
            new_device_state: RealizedHead::of(DeviceState {
                balances,
                smt,
                offline_accounts,
                ..self.0.clone()
            }),
            witness,
            pre_device_root,
            post_device_root,
            offline_state_proofs,
        })
    }
}

/// The unload of a payment received offline, taken: the head it leaves, the account's step as
/// its witness, and what the board's release of it carries (DSM Amendment A39).
#[derive(Clone)]
pub struct OfflineSettleOutcome {
    pub new_device_state: RealizedHead,
    pub witness: crate::types::offline_account::SettleWitness,
    pub pre_device_root: [u8; 32],
    pub post_device_root: [u8; 32],
    pub offline_state_proofs: OfflineStateProofs,
}

/// Which way an offline boundary moves value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OfflineBoundaryKind {
    /// From the online balance into the offline account.
    Load,
    /// From the offline account back to the online balance.
    Unload,
    /// The unload of a payment received offline: its amount leaves what the receiver's offline
    /// account holds received for its online balance, funded by the payer's spend that is final at
    /// the payer's origin cell (DSM Amendment A39).
    Settle,
}

impl OfflineBoundaryKind {
    /// The byte the boundary's identity commits for its kind.
    pub fn code(self) -> u8 {
        match self {
            Self::Load => 1,
            Self::Unload => 2,
            Self::Settle => 3,
        }
    }
}

/// What identifies one offline boundary: who crosses it, which way, what,
/// and the roots it starts from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OfflineBoundaryId {
    pub genesis: [u8; 32],
    pub device_id: [u8; 32],
    pub kind: OfflineBoundaryKind,
    pub bundle: [u8; 32],
    pub asset: [u8; 32],
    pub amount: u64,
    pub pre_device_root: [u8; 32],
    pub pre_account_root: [u8; 32],
}

impl OfflineBoundaryId {
    /// `H(DSM/economic-operation-id/offline-boundary/v1 ‖ G ‖ DevID ‖ kind ‖ B
    /// ‖ asset ‖ u64_be(amount) ‖ R_A ‖ R_off)`. The two pre-roots make it
    /// unique: the account's origin or counter leaf moves on every transition
    /// of the account, so it never stands at the same root twice.
    pub fn operation_id(&self) -> [u8; 32] {
        let mut h = dsm_domain_hasher(
            crate::common::domain_tags::TAG_DSM_ECONOMIC_OPERATION_ID_OFFLINE_BOUNDARY,
        );
        h.update(&self.genesis);
        h.update(&self.device_id);
        h.update(&[self.kind.code()]);
        h.update(&self.bundle);
        h.update(&self.asset);
        h.update(&self.amount.to_be_bytes());
        h.update(&self.pre_device_root);
        h.update(&self.pre_account_root);
        *h.finalize().as_bytes()
    }
}

/// One offline boundary as Core took it: the device after it, the
/// boundary's operation id, both device roots and the account's pre-root,
/// the device-SMT write of the account leaf against the pre-root, and the
/// account's own write set. The caller installs `new_device_state` only once
/// the boundary is admitted.
#[derive(Debug, Clone)]
pub struct OfflineBoundaryOutcome {
    pub new_device_state: RealizedHead,
    pub operation_id: [u8; 32],
    pub pre_device_root: [u8; 32],
    pub post_device_root: [u8; 32],
    pub pre_account_root: [u8; 32],
    pub device_writes: Vec<crate::merkle::batch_fold::FoldEntry>,
    pub account_move: crate::types::offline_account::OfflineAccountMove,
    /// The proofs that the device roots before and after commit the account at
    /// its counter and frontier before and after the boundary: what the board's
    /// release of it carries beside each root (`Π_i`, `Π_{i+1}`).
    pub offline_state_proofs: OfflineStateProofs,
}

/// Test-only transitions on a device, built through the real `advance`.
#[cfg(test)]
impl DeviceState {
    /// TEST-ONLY. ERA through the faucet, at the core layer: one admitted
    /// `FaucetClaim` on this device's self-loop, crediting exactly the beta
    /// payout (`ERA_FAUCET_PAYOUT`) of builtin ERA, as the release at
    /// `generation` of the reserve. A test that needs more claims more
    /// generations — there is no amount to ask for, because the claim has
    /// none.
    ///
    /// The claim is advanced as production advances it: the head carries the
    /// `Prepared` admission for exactly this claim's digest. The returned head
    /// carries the admission this head carried, as once the claim's own
    /// admission completed.
    pub fn admitted_faucet_claim(&self, generation: u64) -> Result<Self, DsmError> {
        let rel_key = self.self_loop_key();
        let claim = Operation::FaucetClaim {
            reserve_id: crate::economic::native_reserve::era_reserve_id(b"dsm-testnet"),
            generation: generation.max(1),
        };
        let prepared = crate::economic::admission::PendingEconomicAdmission::prepared(
            crate::economic::admission::PendingAdmissionKind::DsmBacked,
            1,
            crate::economic::tree::empty_economic_root(),
            crate::economic::admission::dsm_operation_digest(&claim.to_bytes()),
        );
        self.with_pending_economic_admission(Some(prepared))
            .advance(
                rel_key,
                self.devid,
                claim,
                &[BalanceDelta {
                    policy_commit: crate::core::token::token_state_manager::era_policy_commit(),
                    direction: BalanceDirection::Credit,
                    amount: crate::economic::native_reserve::ERA_FAUCET_PAYOUT,
                }],
                None,
            )
            .map(|o| {
                o.new_device_state
                    .with_pending_economic_admission(self.pending_economic_admission.clone())
                    .into_head()
            })
    }

    /// TEST-ONLY. A native token created on this device's self-loop by the
    /// `CreateToken` advance its creator makes: the protocol's ERA creation
    /// fee debited from this device and the whole genesis supply released to
    /// it. A device that does not hold the fee first claims one faucet payout
    /// (ten fees) through [`Self::admitted_faucet_claim`], as a wallet with no
    /// ERA would before creating a token.
    pub fn created_token(&self, policy_commit: [u8; 32], supply: u64) -> Result<Self, DsmError> {
        let era = crate::core::token::token_state_manager::era_policy_commit();
        let funded = if self.balance(&era) < crate::core::token::TOKEN_CREATION_FEE_ERA {
            self.admitted_faucet_claim(1)?
        } else {
            self.clone()
        };
        let rel_key = funded.self_loop_key();
        funded
            .advance(
                rel_key,
                funded.devid,
                Operation::CreateToken {
                    token_id: b"TEST".to_vec(),
                    initial_supply: crate::types::token_types::Balance::amount(supply),
                    policy_commit,
                    fee_amount: crate::core::token::TOKEN_CREATION_FEE_ERA,
                    name: "Test Token".to_string(),
                    symbol: "TEST".to_string(),
                    decimals: 0,
                    metadata_uri: None,
                    signature: Vec::new(),
                },
                &[
                    BalanceDelta {
                        policy_commit: crate::core::token::token_state_manager::era_policy_commit(),
                        direction: BalanceDirection::Debit,
                        amount: crate::core::token::TOKEN_CREATION_FEE_ERA,
                    },
                    BalanceDelta {
                        policy_commit,
                        direction: BalanceDirection::Credit,
                        amount: supply,
                    },
                ],
                None,
            )
            .map(|o| o.new_device_state.into_head())
    }

    /// TEST-ONLY. Adopt `policy_commit` on this device: the authenticated
    /// transition behind ADD TOKEN, as a no-delta self-loop advance. Idempotent.
    pub fn adopt_token(&self, policy_commit: [u8; 32]) -> Result<Self, DsmError> {
        let rel_key = self.self_loop_key();
        self.clone()
            .advance(
                rel_key,
                self.devid,
                Operation::AdoptToken {
                    policy_commit,
                    signature: Vec::new(),
                },
                &[],
                None,
            )
            .map(|o| o.new_device_state.into_head())
    }

    /// The device's self-loop relationship key — where every self-authored
    /// economic origin lands.
    fn self_loop_key(&self) -> [u8; 32] {
        crate::core::bilateral_transaction_manager::compute_smt_key(&self.devid, &self.devid)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    /// A frontier the account of `bundle` on `head` does not stand at: the advance a
    /// boundary's board signature makes, where these account-level tests need no board.
    fn frontier_after(head: &DeviceState, bundle: &[u8; 32]) -> [u8; 32] {
        let frontier = head
            .offline_accounts
            .get(bundle)
            .expect("the account is open")
            .frontier();
        *::blake3::hash(&frontier).as_bytes()
    }

    use super::*;
    use crate::types::operations::{Operation, TransactionMode};

    fn devid(b: u8) -> [u8; 32] {
        [b; 32]
    }
    /// The test device's ACTUAL signing keypair, cached — SPHINCS+ keygen is slow.
    ///
    /// `pubkey()` used to be `vec![0xAA; 64]`, which was fine while nothing verified
    /// anything. `advance` verifies the signed SoFi operations against the advancing
    /// device's own key, so a head whose public key is not a real SPX256f key cannot
    /// authorize its own transitions — and a test that cannot sign is a test that
    /// cannot exercise the gate. Same 64-byte length (SPX256f pk = 2n), so every other
    /// fixture is unaffected.
    pub(crate) fn test_keypair() -> &'static crate::crypto::signatures::SignatureKeyPair {
        static KP: std::sync::OnceLock<crate::crypto::signatures::SignatureKeyPair> =
            std::sync::OnceLock::new();
        KP.get_or_init(|| {
            crate::crypto::signatures::SignatureKeyPair::generate_from_entropy(&[0xAA; 32])
                .expect("test keypair")
        })
    }

    fn pubkey() -> Vec<u8> {
        test_keypair().public_key.clone()
    }

    fn pc(b: u8) -> [u8; 32] {
        [b; 32]
    }

    // ── vault reserves ─────────────────────────────────────────────────────
    //
    // A SoFi vault's advertised liquidity was a number inside its fulfillment
    // condition: the owner asserted it, nothing held it, and a settled swap
    // moved no value. These pin the accounting that makes the claim real.

    /// A builtin asset is never created: ERA's units come only from its
    /// reserve and dBTC's only from its backing, so a `CreateToken` naming a
    /// builtin commit is refused at the accepting transition.
    ///
    /// MUTATION CONTROL: delete the builtin check in the `CreateToken` arm of
    /// `validate_conservation` and this goes red by creating ERA.
    #[test]
    fn a_builtin_token_cannot_be_created_at_the_accepting_transition() {
        for ticker in ["ERA", "dBTC"] {
            let pc = crate::core::token::builtin_policy_commit_for_token(ticker)
                .expect("builtin commit");
            let dev = DeviceState::new(devid(0xA1), devid(0xA1), vec![0x01; 32]);
            let err = format!(
                "{}",
                dev.created_token(pc, 1_000)
                    .expect_err("creating a builtin token must be refused")
            );
            assert!(
                err.contains("collides with a builtin asset"),
                "must fail as a builtin collision for {ticker}, got: {err}"
            );
            assert_eq!(dev.balance(&pc), 0);
        }
    }

    /// Creation releases the whole genesis supply to the creator and pays the
    /// ERA fee in the same advance (SoFi §51), and the creator adopts the
    /// token it creates.
    #[test]
    fn creating_a_token_releases_its_supply_to_the_creator_and_pays_the_fee() {
        const PC: [u8; 32] = [0x7C; 32];
        const SUPPLY: u64 = 500;
        const FEE: u64 = crate::core::token::TOKEN_CREATION_FEE_ERA;
        let era = crate::core::token::token_state_manager::era_policy_commit();
        let dev = DeviceState::new(devid(0xA4), devid(0xA4), vec![0x04; 32])
            .admitted_faucet_claim(0)
            .expect("faucet claim");
        let rk = dev.self_loop_key();
        let op = Operation::CreateToken {
            token_id: b"NEWCOIN".to_vec(),
            initial_supply: bal(SUPPLY),
            policy_commit: PC,
            fee_amount: FEE,
            name: "New Coin".to_string(),
            symbol: "NEW".to_string(),
            decimals: 0,
            metadata_uri: None,
            signature: Vec::new(),
        };
        let fee = BalanceDelta {
            policy_commit: era,
            direction: BalanceDirection::Debit,
            amount: FEE,
        };
        let release = BalanceDelta {
            policy_commit: PC,
            direction: BalanceDirection::Credit,
            amount: SUPPLY,
        };
        let created = dev
            .advance(
                rk,
                dev.devid,
                op.clone(),
                &[fee.clone(), release.clone()],
                None,
            )
            .expect("a creation with its fee and its release")
            .new_device_state;
        assert_eq!(created.balance(&PC), SUPPLY);
        assert_eq!(
            created.balance(&era),
            crate::economic::native_reserve::ERA_FAUCET_PAYOUT - FEE
        );
        assert!(created.has_adopted(&PC));
        // Positional and exact: reordered, short, or a release of another
        // amount is refused.
        for deltas in [
            vec![release.clone(), fee.clone()],
            vec![fee.clone()],
            vec![
                fee.clone(),
                BalanceDelta {
                    amount: SUPPLY - 1,
                    ..release.clone()
                },
            ],
        ] {
            assert!(
                dev.advance(rk, dev.devid, op.clone(), &deltas, None)
                    .is_err(),
                "{deltas:?} is not this creation's exact effect"
            );
        }
    }

    /// The creation fee is the protocol's (SoFi Amendment S18): a creation
    /// naming any other fee is refused at the accepting transition, however
    /// exactly its deltas realize the fee it names. A fee of 0 used to pass,
    /// creating a token for nothing.
    ///
    /// MUTATION CONTROL: delete the fee check in the `CreateToken` arm of
    /// `validate_conservation` and the free creation is accepted.
    #[test]
    fn a_creation_paying_other_than_the_protocol_fee_is_refused() {
        const PC: [u8; 32] = [0x7E; 32];
        let fee = crate::core::token::TOKEN_CREATION_FEE_ERA;
        let era = crate::core::token::token_state_manager::era_policy_commit();
        let dev = DeviceState::new(devid(0xA6), devid(0xA6), vec![0x06; 32])
            .admitted_faucet_claim(1)
            .expect("faucet claim");
        let rk = dev.self_loop_key();
        for named in [0, fee - 1, fee + 1] {
            let op = Operation::CreateToken {
                token_id: b"NEWCOIN".to_vec(),
                initial_supply: bal(9),
                policy_commit: PC,
                fee_amount: named,
                name: "New Coin".to_string(),
                symbol: "NEW".to_string(),
                decimals: 0,
                metadata_uri: None,
                signature: Vec::new(),
            };
            let mut deltas = Vec::new();
            if named > 0 {
                deltas.push(BalanceDelta {
                    policy_commit: era,
                    direction: BalanceDirection::Debit,
                    amount: named,
                });
            }
            deltas.push(BalanceDelta {
                policy_commit: PC,
                direction: BalanceDirection::Credit,
                amount: 9,
            });
            let refused = dev
                .advance(rk, dev.devid, op, &deltas, None)
                .expect_err("a fee other than the protocol's");
            assert!(
                refused.to_string().contains("creation fee"),
                "{named}: {refused}"
            );
        }
        assert_eq!(dev.balance(&PC), 0);
        assert_eq!(
            dev.balance(&era),
            crate::economic::native_reserve::ERA_FAUCET_PAYOUT
        );
    }

    /// A faucet claim is accepted only as the prepared admission the head
    /// carries for exactly that claim, as `Operation::FaucetClaim` and the
    /// state machine document. It used to credit the payout with none.
    ///
    /// MUTATION CONTROL: delete the admission check in `advance`'s faucet
    /// arm and the claim the head carries no admission for credits.
    #[test]
    fn a_faucet_claim_is_accepted_only_as_its_prepared_admission() {
        use crate::economic::admission::{
            dsm_operation_digest, PendingAdmissionKind, PendingEconomicAdmission,
        };
        let era = crate::core::token::token_state_manager::era_policy_commit();
        let dev = DeviceState::new(devid(0xA7), devid(0xA7), vec![0x07; 32]);
        let rk = dev.self_loop_key();
        let claim = |generation: u64| Operation::FaucetClaim {
            reserve_id: crate::economic::native_reserve::era_reserve_id(b"dsm-testnet"),
            generation,
        };
        let payout = [BalanceDelta {
            policy_commit: era,
            direction: BalanceDirection::Credit,
            amount: crate::economic::native_reserve::ERA_FAUCET_PAYOUT,
        }];
        let prepared_for = |op: &Operation| {
            Some(PendingEconomicAdmission::prepared(
                PendingAdmissionKind::DsmBacked,
                1,
                crate::economic::tree::empty_economic_root(),
                dsm_operation_digest(&op.to_bytes()),
            ))
        };

        let refused = dev
            .advance(rk, dev.devid, claim(1), &payout, None)
            .expect_err("no admission");
        assert!(
            refused.to_string().contains("prepared economic admission"),
            "{refused}"
        );

        let another = dev.with_pending_economic_admission(prepared_for(&claim(2)));
        let refused = another
            .advance(rk, another.devid, claim(1), &payout, None)
            .expect_err("another claim's admission");
        assert!(
            refused.to_string().contains("prepared economic admission"),
            "{refused}"
        );

        let own = dev.with_pending_economic_admission(prepared_for(&claim(1)));
        let credited = own
            .advance(rk, own.devid, claim(1), &payout, None)
            .expect("the claim's own prepared admission")
            .new_device_state;
        assert_eq!(
            credited.balance(&era),
            crate::economic::native_reserve::ERA_FAUCET_PAYOUT
        );
    }

    /// The leaf a step moves is the one its two device ids name. A step that
    /// names one counterparty beside another relationship's key used to move
    /// that other relationship's leaf.
    ///
    /// MUTATION CONTROL: delete the relationship-key check at the top of
    /// `advance` and the step on the other relationship's leaf is accepted.
    #[test]
    fn a_step_moves_only_the_leaf_its_counterparty_names() {
        use crate::core::bilateral_transaction_manager::compute_smt_key;
        let bob = devid(0xB0);
        let carol = devid(0xC0);
        let dev = fresh_device(0xA8)
            .relationship_established_by_fixture(bob)
            .expect("establish bob")
            .relationship_established_by_fixture(carol)
            .expect("establish carol");
        let bob_key = compute_smt_key(&dev.devid, &bob);
        let carol_key = compute_smt_key(&dev.devid, &carol);

        let refused = dev
            .advance(carol_key, bob, op(), &[], None)
            .expect_err("carol's leaf named for bob");
        assert!(
            refused.to_string().contains("relationship key"),
            "{refused}"
        );
        dev.advance(bob_key, bob, op(), &[], None)
            .expect("bob's own leaf");
    }

    /// DSM Amendment A45 (owner, 2026-12-07: "finalization installs an
    /// already authorized state transition; it does not execute the
    /// operation again"). A payment's successor is prepared once, at staging,
    /// and its admission accepts exactly it. Once the position is final the
    /// candidate is installed on the head as it then stands: the debit and
    /// the relationship's step land once, a step another relationship took
    /// while the admission was pending is kept, and a second install is
    /// refused. A candidate the admission did not accept, a head whose
    /// admission is still `Prepared`, a claim for another position and a
    /// relationship that moved under the candidate are all refused.
    ///
    /// MUTATION CONTROL: dropping the tip check lets the second install
    /// debit again; dropping the successor check installs another payment.
    #[test]
    fn an_admitted_payment_is_installed_once_from_the_parent_it_was_staged_on() {
        use crate::core::bilateral_transaction_manager::compute_smt_key;
        use crate::economic::admission::{
            dsm_operation_digest, AcceptedAdmissionCoords, AcceptedSubstrateCoords,
            PendingAdmissionKind, PendingEconomicAdmission,
        };
        let d =
            crate::economic::claim_envelope::device_fixture::device([0xA7; 32]).expect("a device");
        let genesis = [0x11; 32];
        let (bob, carol) = (devid(0xB2), devid(0xC2));
        let token = pc(0x42);
        let mut base = DeviceState::new(genesis, d.devid, d.pk.clone())
            .relationship_established_by_fixture(bob)
            .expect("establish bob")
            .relationship_established_by_fixture(carol)
            .expect("establish carol");
        base.balances.insert(token, 100);
        let (bob_key, carol_key) = (
            compute_smt_key(&d.devid, &bob),
            compute_smt_key(&d.devid, &carol),
        );
        let payment = |amount: u64| Operation::Transfer {
            to_device_id: bob.to_vec(),
            to_genesis: [0x6E; 32],
            amount: bal(amount),
            policy_commit: token,
            token_policy: Vec::new(),
            terms_commitment: crate::types::operations::TransferTerms {
                token_id: b"ERA".to_vec(),
                nonce: vec![0x11; 32],
                mode: crate::types::operations::TransactionMode::Bilateral,
                memo: String::new(),
                salt: vec![0x5A; 32],
            }
            .commitment(),
            signature: Vec::new(),
            authority_policy: None,
        };
        let debit = |amount: u64| {
            [BalanceDelta {
                policy_commit: token,
                direction: BalanceDirection::Debit,
                amount,
            }]
        };

        // Staged: the successor is prepared, and the head takes none of it.
        let staged = base
            .advance(bob_key, bob, payment(30), &debit(30), None)
            .expect("the payment prepares");
        let candidate = staged.new_chain_state.clone();
        // The device signs that successor, and its admission accepts it.
        let evidence = crate::economic::successor_evidence::sign_dsm_successor_evidence(
            &candidate.rel_key,
            &candidate.embedded_parent,
            &bob,
            &candidate.operation.to_bytes(),
            &candidate.entropy,
            None,
            &genesis,
            &d.devid,
            &d.sk,
        )
        .expect("successor evidence");
        let successor = crate::economic::successor_evidence::verify_dsm_successor_evidence(
            &evidence, &genesis, &d.devid, &d.pk,
        )
        .expect("the evidence verifies");
        let (post_root, manifest) = ([0xC0; 32], [0xD0; 32]);
        let prepared = PendingEconomicAdmission::prepared(
            PendingAdmissionKind::DsmBacked,
            2,
            [0x0E; 32],
            dsm_operation_digest(&payment(30).to_bytes()),
        );
        let accepted = prepared
            .clone()
            .into_locally_accepted(AcceptedAdmissionCoords {
                post_economic_root: post_root,
                accepted_substrate_addr: successor.evidence_addr(),
                admission_manifest_addr: manifest,
                substrate: AcceptedSubstrateCoords::Successor {
                    c_dsm_plus: successor.c_dsm_plus(),
                    embedded_parent: successor.embedded_parent(),
                },
            })
            .expect("accepted");
        let fenced = base.with_pending_economic_admission(Some(accepted));
        // While it is pending, another relationship takes a step.
        let moved = fenced
            .advance(carol_key, carol, op(), &[], None)
            .expect("an unrelated step while the admission is pending")
            .new_device_state
            .into_head();
        // The claim final at the position.
        let claim_at = |position: u64| {
            let body = crate::economic::claim::EconomicRootClaimBody::new(
                genesis,
                d.devid,
                position,
                post_root,
                manifest,
                [0x77; 32],
                crate::ccb::genesis::sigalg::SPHINCS_PLUS_SPX256F,
                &d.pk,
                d.att_a,
                crate::economic::lineage::activation_parent(),
            )
            .expect("claim body");
            let envelope = crate::economic::claim_envelope::sign_economic_root_claim(&body, &d.sk)
                .expect("signed claim");
            crate::economic::register::RegisteredEconomicRoot::from_verified_single_root(
                crate::economic::claim_envelope::decode_registered_economic_claim(&envelope)
                    .expect("decodes")
                    .single_root()
                    .expect("single root"),
            )
        };
        let registered = claim_at(2);

        // Refused: a candidate the admission did not accept, a claim for
        // another position, a head whose admission is only Prepared.
        let other = base
            .advance(bob_key, bob, payment(31), &debit(31), None)
            .expect("another payment prepares")
            .new_chain_state;
        for (head, claim, candidate, deltas, why) in [
            (&moved, &registered, &other, debit(31), "not the successor"),
            (
                &moved,
                &claim_at(3),
                &candidate,
                debit(30),
                "registered root claim",
            ),
            (
                &base.with_pending_economic_admission(Some(prepared)),
                &registered,
                &candidate,
                debit(30),
                "never accepted",
            ),
        ] {
            let refused = head
                .install_admitted_candidate(claim, &successor, candidate, &deltas)
                .expect_err(why);
            assert!(refused.to_string().contains(why), "{refused}");
        }
        // Refused: the relationship moved under the candidate.
        let bob_moved = moved
            .advance(bob_key, bob, op(), &[], None)
            .expect("a step on the payment's own relationship")
            .new_device_state
            .into_head();
        let stranded = bob_moved
            .install_admitted_candidate(&registered, &successor, &candidate, &debit(30))
            .expect_err("the relationship moved");
        assert!(
            stranded.to_string().contains("not the candidate's parent"),
            "{stranded}"
        );

        // Installed once, on the head as it stands.
        let installed = moved
            .install_admitted_candidate(&registered, &successor, &candidate, &debit(30))
            .expect("the admitted payment installs");
        assert_eq!(installed.transition_entropy(), staged.transition_entropy());
        assert_eq!(installed.relationship_pair(), staged.relationship_pair());
        assert_eq!(installed.parent_r_a, *moved.smt.root());
        let head = installed.new_device_state.into_head();
        assert_eq!(head.balance(&token), 70, "the debit lands once");
        assert_eq!(
            head.chain_tip(&bob_key),
            Some(candidate.compute_chain_tip())
        );
        assert_eq!(
            head.chain_tip(&carol_key),
            moved.chain_tip(&carol_key),
            "the step taken while the admission was pending is kept"
        );
        assert_eq!(
            head.pending_economic_admission(),
            moved.pending_economic_admission(),
            "the admission is the caller's to clear, with the install"
        );
        let again = head
            .install_admitted_candidate(&registered, &successor, &candidate, &debit(30))
            .expect_err("a second install");
        assert!(
            again.to_string().contains("not the candidate's parent"),
            "{again}"
        );
    }

    /// MR-DSM-0020, MR-DSM-0102, MR-DSM-0245, MR-DSM-0095: no global order
    /// enters a device's state. The order relationships are established in is
    /// not state: either order gives one root. And once a relationship has a
    /// chain, its next step is a function of that chain alone: Bob's step
    /// lands after any number of Carol's exactly as it would have at once, so
    /// no step waits on a deadline or a count kept across relationships. (A
    /// relationship's first step is seeded from the device root it is taken
    /// from, which is that step's parent state.)
    ///
    /// MUTATION CONTROL: folding a device-wide step count (any sequence kept
    /// across relationships) into a step's entropy or tip turns this red.
    #[test]
    fn a_relationships_steps_depend_on_its_own_chain_and_have_no_deadline() {
        use crate::core::bilateral_transaction_manager::compute_smt_key;
        let (bob, carol) = (devid(0xB1), devid(0xC1));
        let base = fresh_device(0xA9);
        let (bob_key, carol_key) = (
            compute_smt_key(&base.devid, &bob),
            compute_smt_key(&base.devid, &carol),
        );
        // Opening a relationship (its leaf at h_0) in either order gives one
        // root; its establishment step is a step, seeded from the root it is
        // taken from, and steps are ordered.
        let open = |first: [u8; 32], second: [u8; 32]| {
            base.establish_relationship(first)
                .and_then(|d| d.establish_relationship(second))
                .expect("both relationships")
        };
        let establish = |first: [u8; 32], second: [u8; 32]| {
            base.relationship_established_by_fixture(first)
                .and_then(|d| d.relationship_established_by_fixture(second))
                .expect("both relationships")
        };
        let step = |dev: &DeviceState, key: [u8; 32], counterparty: [u8; 32]| {
            dev.advance(key, counterparty, op(), &[], None)
                .expect("a step on the relationship")
                .new_device_state
                .into_head()
        };
        assert_eq!(
            open(bob, carol).root(),
            open(carol, bob).root(),
            "the order relationships were opened in is not state"
        );
        let bob_first = establish(bob, carol);

        let stepped = step(&step(&bob_first, bob_key, bob), carol_key, carol);
        let mut late = stepped.clone();
        for _ in 0..5 {
            late = step(&late, carol_key, carol);
        }
        assert_eq!(
            step(&late, bob_key, bob).chain_tip(&bob_key),
            step(&stepped, bob_key, bob).chain_tip(&bob_key),
            "Bob's step lands after Carol's five exactly as it would have at once"
        );
    }

    #[test]
    fn creating_a_token_with_zero_supply_is_refused() {
        const PC: [u8; 32] = [0x7D; 32];
        const SUPPLY: u64 = 0;
        const FEE: u64 = crate::core::token::TOKEN_CREATION_FEE_ERA;
        let era = crate::core::token::token_state_manager::era_policy_commit();
        let dev = DeviceState::new(devid(0xA5), devid(0xA5), vec![0x05; 32])
            .admitted_faucet_claim(0)
            .expect("faucet claim");
        let rk = dev.self_loop_key();
        let err = format!(
            "{}",
            dev.advance(
                rk,
                dev.devid,
                Operation::CreateToken {
                    token_id: b"NEWCOIN".to_vec(),
                    initial_supply: bal(SUPPLY),
                    policy_commit: PC,
                    fee_amount: FEE,
                    name: "New Coin".to_string(),
                    symbol: "NEW".to_string(),
                    decimals: 0,
                    metadata_uri: None,
                    signature: Vec::new(),
                },
                &[BalanceDelta {
                    policy_commit: era,
                    direction: BalanceDirection::Debit,
                    amount: FEE,
                }],
                None,
            )
            .expect_err("a zero-supply creation is refused")
        );
        assert!(err.contains("no genesis supply"), "got: {err}");
        assert_eq!(
            dev.balance(&era),
            crate::economic::native_reserve::ERA_FAUCET_PAYOUT
        );
    }

    // ── settlement: positional movement ────────────────────────────────────

    // ── amendment 2c-H: a route settle's movement and its receipt leaves ────

    pub(crate) fn fresh_device(b: u8) -> DeviceState {
        DeviceState::new([0u8; 32], devid(b), pubkey())
    }

    /// A step that moves no value but changes state: it records a vault's
    /// creation, which the vault manager reads (MR-DSM-0201 admits it).
    fn op() -> Operation {
        vault_record(b"test")
    }

    fn vault_record(vault_id: &[u8]) -> Operation {
        Operation::DlvCreate {
            vault_id: vault_id.to_vec(),
            creator_public_key: vec![],
            parameters_hash: vec![],
            fulfillment_condition: vec![],
            intended_recipient: None,
            signature: vec![],
            mode: TransactionMode::Bilateral,
        }
    }

    fn bal(amount: u64) -> crate::types::token_types::Balance {
        crate::types::token_types::Balance::amount(amount)
    }

    /// A Burn op carrying one debit of `amount` — satisfies the conservation
    /// guard for a single Debit `BalanceDelta` of the same amount.
    fn burn_op_for(amount: u64, policy_commit: [u8; 32]) -> Operation {
        Operation::Burn {
            amount: bal(amount),
            token_id: b"ERA".to_vec(),
            policy_commit,
            token_policy: Vec::new(),
            message: String::new(),
        }
    }

    /// Value op matching a delta's direction, amount AND asset: the guard
    /// binds all three, so a fixture names the asset its delta moves. The
    /// credit arm is a credit-direction `Transfer`, the online credit a
    /// recipient accepts.
    fn value_op(dir: BalanceDirection, amount: u64, policy_commit: [u8; 32]) -> Operation {
        match dir {
            BalanceDirection::Credit => credit_transfer_op(amount, policy_commit),
            BalanceDirection::Debit => burn_op_for(amount, policy_commit),
        }
    }

    /// A credit-direction `Transfer` addressed to `to`.
    fn credit_transfer_op(amount: u64, policy_commit: [u8; 32]) -> Operation {
        Operation::Transfer {
            to_device_id: devid(0xAA).to_vec(),
            to_genesis: [0x6E; 32],
            amount: bal(amount),
            policy_commit,
            token_policy: Vec::new(),
            terms_commitment: crate::types::operations::TransferTerms {
                token_id: b"ERA".to_vec(),
                nonce: vec![0x11; 32],
                mode: crate::types::operations::TransactionMode::Bilateral,
                memo: String::new(),
                salt: vec![0x5A; 32],
            }
            .commitment(),
            signature: Vec::new(),
            authority_policy: None,
        }
    }

    /// An escrow vault's creation (SoFi Amendment S21) moves exactly its
    /// stake out of the owner's balance: the record's amount, of the one
    /// token its terms name. Anything more, less, or of another asset is
    /// refused.
    #[test]
    fn an_escrow_creation_debits_exactly_its_stake() {
        let me = devid(0xAA);
        let held = pc(0x41);
        let referee = crate::sofi::wire::EscrowSigner::new(
            crate::ccb::sigalg::SPHINCS_PLUS_SPX256F,
            &[0x5A; 64],
        )
        .expect("a declared key");
        let terms = crate::sofi::wire::EscrowTerms::new(
            held,
            [0x59; 32],
            vec![crate::sofi::wire::EscrowBranch::new(
                crate::sofi::wire::EscrowOutcome::new(b"void", vec![referee]).expect("outcome"),
                [0x01; 32],
                me,
            )],
        )
        .expect("terms");
        let creation = crate::sofi::wire::VaultCreation {
            vault_id: [0x51; 32],
            genesis_root: [0x52; 32],
            amount_a: 700,
            amount_b: 0,
        };
        let op = Operation::EscrowVaultCreate {
            genesis_preimage: Vec::new(),
            creation: creation.encode(),
            terms: terms.encode(),
            funding_policies: Vec::new(),
            signature: Vec::new(),
        };
        let debit = |amount: u64, policy_commit: [u8; 32]| BalanceDelta {
            policy_commit,
            direction: BalanceDirection::Debit,
            amount,
        };
        assert_eq!(
            validate_conservation(&me, &op, &[debit(700, held)], None).map_err(|e| e.to_string()),
            Ok(())
        );
        for (why, deltas) in [
            ("no deltas", Vec::new()),
            ("an amount changed", vec![debit(699, held)]),
            ("another asset", vec![debit(700, pc(0x43))]),
            ("a second debit", vec![debit(700, held), debit(1, pc(0x43))]),
        ] {
            let refused = validate_conservation(&me, &op, &deltas, None).map_err(|e| e.to_string());
            assert!(
                matches!(&refused, Err(why) if why.contains("exactly the debit of its stake")),
                "{why}: an escrow creation applies exactly its stake's debit, got {refused:?}"
            );
        }
    }

    /// A vault creation moves exactly its two funded legs out of the owner's
    /// balances: the record's amounts, of the operation's two assets, in
    /// order. Anything more, less, or of another asset is refused.
    #[test]
    fn a_vault_creation_debits_exactly_its_two_funded_legs() {
        let me = devid(0xAA);
        let (asset_a, asset_b) = (pc(0x41), pc(0x42));
        let creation = crate::sofi::wire::VaultCreation {
            vault_id: [0x51; 32],
            genesis_root: [0x52; 32],
            amount_a: 700,
            amount_b: 300,
        };
        let op = Operation::SofiVaultCreate {
            genesis_preimage: Vec::new(),
            creation: creation.encode(),
            market_policy_preimage: Vec::new(),
            funding_a_policy_commit: asset_a,
            funding_b_policy_commit: asset_b,
            funding_policies: Vec::new(),
            signature: Vec::new(),
        };
        let debit = |amount: u64, policy_commit: [u8; 32]| BalanceDelta {
            policy_commit,
            direction: BalanceDirection::Debit,
            amount,
        };
        assert!(
            validate_conservation(&me, &op, &[debit(700, asset_a), debit(300, asset_b)], None)
                .is_ok()
        );
        for (why, deltas) in [
            ("no deltas", vec![]),
            ("one leg", vec![debit(700, asset_a)]),
            (
                "legs swapped",
                vec![debit(300, asset_b), debit(700, asset_a)],
            ),
            (
                "an amount changed",
                vec![debit(700, asset_a), debit(301, asset_b)],
            ),
            (
                "another asset",
                vec![debit(700, asset_a), debit(300, pc(0x43))],
            ),
            (
                "a credit",
                vec![
                    debit(700, asset_a),
                    BalanceDelta {
                        policy_commit: asset_b,
                        direction: BalanceDirection::Credit,
                        amount: 300,
                    },
                ],
            ),
            (
                "an extra delta",
                vec![debit(700, asset_a), debit(300, asset_b), debit(1, asset_a)],
            ),
        ] {
            assert!(
                validate_conservation(&me, &op, &deltas, None).is_err(),
                "{why} must be refused"
            );
        }
    }

    #[test]
    fn conservation_guard_rules() {
        let me = devid(0xAA);
        let other = devid(0xBB);
        let pcx = pc(0xCC);
        let xfer = |to: [u8; 32], amt: u64, pcv: [u8; 32]| Operation::Transfer {
            to_device_id: to.to_vec(),
            to_genesis: [0x6E; 32],
            amount: bal(amt),
            policy_commit: pcv,
            token_policy: Vec::new(),
            terms_commitment: crate::types::operations::TransferTerms {
                token_id: b"ERA".to_vec(),
                nonce: vec![],
                mode: crate::types::operations::TransactionMode::Unilateral,
                memo: String::new(),
                salt: vec![0x5A; 32],
            }
            .commitment(),
            signature: vec![],
            authority_policy: None,
        };
        let credit = |amt: u64, pcv: [u8; 32]| BalanceDelta {
            policy_commit: pcv,
            direction: BalanceDirection::Credit,
            amount: amt,
        };
        let debit = |amt: u64, pcv: [u8; 32]| BalanceDelta {
            policy_commit: pcv,
            direction: BalanceDirection::Debit,
            amount: amt,
        };

        // Transfer: recipient credits, sender debits — accepted. (offline_spend None = online.)
        assert!(validate_conservation(&me, &xfer(me, 5, pcx), &[credit(5, pcx)], None).is_ok());
        assert!(validate_conservation(&me, &xfer(other, 5, pcx), &[debit(5, pcx)], None).is_ok());
        // Wrong amount / direction / token / count — rejected.
        assert!(validate_conservation(&me, &xfer(me, 5, pcx), &[credit(6, pcx)], None).is_err());
        assert!(validate_conservation(&me, &xfer(me, 5, pcx), &[debit(5, pcx)], None).is_err());
        assert!(validate_conservation(&me, &xfer(other, 5, pcx), &[credit(5, pcx)], None).is_err());
        assert!(
            validate_conservation(&me, &xfer(me, 5, pcx), &[credit(5, pc(0xEE))], None).is_err()
        );
        assert!(validate_conservation(&me, &xfer(me, 5, pcx), &[], None).is_err());
        assert!(validate_conservation(
            &me,
            &xfer(me, 5, pcx),
            &[credit(5, pcx), credit(5, pcx)],
            None
        )
        .is_err());
        // CreateToken: the protocol's ERA fee debit, then the release of its
        // whole supply under its own commit; Burn: one debit==amount.
        let fee = crate::core::token::TOKEN_CREATION_FEE_ERA;
        let era = crate::core::token::token_state_manager::era_policy_commit();
        let create = |supply: u64| Operation::CreateToken {
            token_id: b"NEW".to_vec(),
            initial_supply: bal(supply),
            policy_commit: pcx,
            fee_amount: fee,
            name: "New".to_string(),
            symbol: "NEW".to_string(),
            decimals: 0,
            metadata_uri: None,
            signature: Vec::new(),
        };
        let paid = debit(fee, era);
        validate_conservation(&me, &create(9), &[paid.clone(), credit(9, pcx)], None)
            .expect("the fee, then the release");
        validate_conservation(&me, &create(9), &[paid.clone(), debit(9, pcx)], None)
            .expect_err("a release debited");
        validate_conservation(&me, &create(9), &[paid.clone(), credit(8, pcx)], None)
            .expect_err("a release short of the supply");
        validate_conservation(&me, &create(9), &[credit(9, pcx)], None)
            .expect_err("a release with no fee paid");
        validate_conservation(&me, &create(0), std::slice::from_ref(&paid), None)
            .expect_err("no genesis supply");
        assert!(validate_conservation(&me, &burn_op_for(9, pcx), &[debit(9, pcx)], None).is_ok());
        assert!(validate_conservation(&me, &burn_op_for(9, pcx), &[credit(9, pcx)], None).is_err());
        // ASSET BINDING: a creation or burn may not move an asset other than
        // the one the signed operation names.
        validate_conservation(&me, &create(9), &[paid.clone(), credit(9, pc(0xEE))], None)
            .expect_err("the release must be bound to the operation's policy_commit");
        assert!(
            validate_conservation(&me, &burn_op_for(9, pcx), &[debit(9, pc(0xEE))], None).is_err(),
            "burn delta must be bound to the operation's policy_commit"
        );
        // Non-balance op must carry no deltas.
        assert!(validate_conservation(&me, &op(), &[], None).is_ok());
        assert!(validate_conservation(&me, &op(), &[credit(1, pcx)], None).is_err());
        // An offline account move is only valid on a bearer transfer, and forbids online deltas.
        validate_conservation(&me, &burn_op_for(9, pcx), &[], Some(&spend_of(9)))
            .expect_err("allocation spend on a non-bearer op must be rejected");
        validate_conservation(&me, &op(), &[], Some(&spend_of(1)))
            .expect_err("allocation spend on a non-transfer op must be rejected");
        validate_conservation(&me, &op(), &[], Some(&receive_of(1)))
            .expect_err("a receive on a non-transfer op must be rejected");
        // A bearer transfer sourced from the allocation: empty deltas + Some(offline_spend) is accepted;
        // but empty deltas WITHOUT offline_spend is rejected before commit (the fail-closed case the
        // activation seam must never produce — empty deltas and Some(offline_spend) are one choice).
        let bearer_to = |to: [u8; 32], amt: u64| {
            use crate::types::operations::{AuthorityMode, AuthorityPolicy};
            match xfer(to, amt, pcx) {
                Operation::Transfer {
                    to_device_id,
                    amount,
                    terms_commitment,
                    signature,
                    ..
                } => Operation::Transfer {
                    to_device_id,
                    to_genesis: [0x6E; 32],
                    amount,
                    policy_commit: moving_token().0,
                    token_policy: moving_token().1,
                    terms_commitment,
                    signature,
                    authority_policy: Some(AuthorityPolicy {
                        mode: AuthorityMode::OfflineBearerRequired,
                        policy_id: [0u8; 32],
                        anchor_set_id: [0u8; 32],
                    }),
                },
                other => other,
            }
        };
        let bearer_xfer = |amt: u64| bearer_to(other, amt);
        validate_conservation(&me, &bearer_xfer(5), &[], Some(&spend_of(5))).expect(
            "bearer transfer with empty deltas + matching allocation debit must be accepted",
        );
        validate_conservation(&me, &bearer_xfer(5), &[], None).expect_err(
            "bearer transfer with empty deltas and NO offline_spend must be rejected before commit",
        );
        validate_conservation(&me, &bearer_xfer(5), &[debit(5, pcx)], Some(&spend_of(5)))
            .expect_err(
                "bearer transfer must not carry an online delta alongside a allocation spend",
            );
        validate_conservation(&me, &bearer_xfer(5), &[], Some(&spend_of(6)))
            .expect_err("bearer allocation debit must equal the transfer amount");
        let received = validate_conservation(&me, &bearer_xfer(5), &[], Some(&receive_of(5)))
            .expect_err("the sender receiving its own payment");
        assert!(
            received.to_string().contains("receives nothing"),
            "refused for the receive: {received}"
        );
        // The receiver's board's receive commit credits what its own offline account holds
        // received (owner, 2026-11-07): never its online balance, never a spend, and never
        // nothing.
        let (moving, _) = moving_token();
        validate_conservation(&me, &bearer_to(me, 5), &[], Some(&receive_of(5)))
            .expect("the receiver's step receives into its offline account");
        let nothing = validate_conservation(&me, &bearer_to(me, 5), &[], None)
            .expect_err("a receipt that receives nothing into the offline account");
        assert!(
            nothing
                .to_string()
                .contains("only through its own board's receive commit"),
            "refused for receiving nothing: {nothing}"
        );
        let credited = validate_conservation(&me, &bearer_to(me, 5), &[credit(5, moving)], None)
            .expect_err("a receipt credited online");
        assert!(
            credited.to_string().contains("no online balance delta"),
            "refused for the credit: {credited}"
        );
        let spent = validate_conservation(&me, &bearer_to(me, 5), &[], Some(&spend_of(5)))
            .expect_err("a receipt that spends the receiver's own account");
        assert!(
            spent.to_string().contains("spends nothing of its offline"),
            "refused for the spend: {spent}"
        );
        let wrong = validate_conservation(&me, &bearer_to(me, 5), &[], Some(&receive_of(4)))
            .expect_err("a receive of another amount");
        assert!(
            wrong.to_string().contains("another amount"),
            "refused for the amount: {wrong}"
        );
    }

    fn spend_of(amount: u64) -> OfflineMove {
        OfflineMove::Spend(OfflineSpend {
            anchor_bundle_b: [0xB1; 32],
            asset: [0xA1; 32],
            amount,
            next_frontier: [0xF1; 32],
        })
    }

    fn receive_of(amount: u64) -> OfflineMove {
        OfflineMove::Receive(OfflineReceive {
            anchor_bundle_b: [0xB1; 32],
            asset: [0xA1; 32],
            amount,
            next_frontier: [0xF1; 32],
        })
    }

    /// The credit shape the recipient path builds for a custom token: a
    /// credit-direction Transfer addressed to `to`.
    fn custom_credit_op(to: &DeviceState, policy_commit: [u8; 32], amount: u64) -> Operation {
        Operation::Transfer {
            to_device_id: to.devid.to_vec(),
            to_genesis: to.genesis,
            amount: bal(amount),
            policy_commit,
            token_policy: Vec::new(),
            terms_commitment: crate::types::operations::TransferTerms {
                token_id: b"CUSTOM".to_vec(),
                nonce: vec![0x5C; 32],
                mode: TransactionMode::Bilateral,
                memo: String::new(),
                salt: vec![0x5A; 32],
            }
            .commitment(),
            signature: Vec::new(),
            authority_policy: None,
        }
    }

    /// THE OFFLINE-RECEIPT INVARIANT (owner ruling 2026-09-13). A receiver
    /// must already hold the token's public policy in its OWN authenticated
    /// state before any value under it arrives — it cannot fetch the policy
    /// later, and no online path may root it on the receiver's behalf. Proven
    /// on hardware the other way round: a device that never adopted SOFI was
    /// credited 44.56 SOFI by a routed settlement and could neither see nor
    /// spend it.
    #[test]
    fn a_credit_of_an_unadopted_token_is_refused_at_advance() {
        let bob = fresh_device(0xBB);
        let custom_token = pc(0xF1);
        assert!(!bob.has_adopted(&custom_token));
        let rk_self =
            crate::core::bilateral_transaction_manager::compute_smt_key(&bob.devid, &bob.devid);
        let credit_op = custom_credit_op(&bob, custom_token, 50);
        let err = bob
            .advance(
                rk_self,
                bob.devid,
                credit_op,
                &[BalanceDelta {
                    policy_commit: custom_token,
                    direction: BalanceDirection::Credit,
                    amount: 50,
                }],
                None,
            )
            .expect_err("a credit of a token this device never adopted must be refused");
        assert!(
            format!("{err}").contains("has not adopted"),
            "the refusal names adoption, got: {err}"
        );
        // Nothing moved: the working copy was discarded with the error.
        assert!(!bob.balances.contains_key(&custom_token));
    }

    /// Positive control for the gate above: adoption first, then the SAME
    /// credit lands. The adoption is a committed leaf, so a reloaded device
    /// recomputes the same root with it.
    #[test]
    fn adoption_precedes_receipt_and_is_committed() {
        let bob = fresh_device(0xBB);
        let custom_token = pc(0xF1);
        let bob = bob.adopt_token(custom_token).expect("adopt");
        assert!(bob.has_adopted(&custom_token));
        assert_eq!(
            bob.extra_leaves
                .get(&DeviceState::token_adoption_leaf_key(&custom_token)),
            Some(&custom_token),
            "adoption is a committed extra leaf, replayed on restore"
        );
        // Builtins are pre-adopted; an unrelated commit is not.
        assert!(
            bob.has_adopted(&crate::core::token::builtin_policy_commit_for_token("ERA").unwrap())
        );
        assert!(!bob.has_adopted(&pc(0xF2)));

        let rk_self =
            crate::core::bilateral_transaction_manager::compute_smt_key(&bob.devid, &bob.devid);
        let credit_op = custom_credit_op(&bob, custom_token, 50);
        let outcome = bob
            .advance(
                rk_self,
                bob.devid,
                credit_op,
                &[BalanceDelta {
                    policy_commit: custom_token,
                    direction: BalanceDirection::Credit,
                    amount: 50,
                }],
                None,
            )
            .expect("after adoption the same credit is accepted");
        assert_eq!(
            outcome
                .new_device_state
                .balances
                .get(&custom_token)
                .copied(),
            Some(50)
        );
        // A second adoption changes nothing, so it is no transition
        // (MR-DSM-0201), and the first adoption stands.
        let again = outcome
            .new_device_state
            .adopt_token(custom_token)
            .expect_err("a second adoption is refused");
        assert!(matches!(again, DsmError::ZeroEffectTransition), "{again}");
        assert!(outcome.new_device_state.has_adopted(&custom_token));
    }

    #[test]
    fn create_token_adopts_the_token_it_issues() {
        let bob = fresh_device(0xBB);
        let new_token = pc(0xF3);
        assert!(!bob.has_adopted(&new_token));
        let created = bob.created_token(new_token, 1).expect("token created");
        assert!(created.has_adopted(&new_token));
    }

    /// `advance` materialises a new `policy_commit` entry on a credit when the
    /// device has never held that commit: a claimant crediting a custom token
    /// for the first time gets the balance, not a silent no-op.
    #[test]
    fn advance_credit_materialises_new_policy_commit_entry() {
        let bob = fresh_device(0xBB);
        let custom_token = pc(0xF1);
        // Adoption is the precondition of receipt (see the tests above); this
        // test is about the balance entry, so adopt first.
        let bob = bob.adopt_token(custom_token).expect("adopt");

        // Bob starts with zero exposure to this policy_commit.
        assert!(
            !bob.balances.contains_key(&custom_token),
            "precondition: fresh device has no entry for the custom token"
        );

        let rk_self =
            crate::core::bilateral_transaction_manager::compute_smt_key(&bob.devid, &bob.devid);
        let credit_op = custom_credit_op(&bob, custom_token, 50);
        let outcome = bob
            .advance(
                rk_self,
                bob.devid,
                credit_op,
                &[BalanceDelta {
                    policy_commit: custom_token,
                    direction: BalanceDirection::Credit,
                    amount: 50,
                }],
                None,
            )
            .expect("credit advance succeeds");

        // advance() returns the successor device_state; `self` is untouched.
        let post = outcome
            .new_device_state
            .balances
            .get(&custom_token)
            .copied()
            .expect("Credit must materialise a new balance entry keyed by policy_commit");
        assert_eq!(post, 50);

        // The original bob remains unchanged — functional transform contract.
        assert!(
            !bob.balances.contains_key(&custom_token),
            "advance must not mutate &self"
        );
    }

    #[test]
    fn value_capability_is_sticky_monotone_and_fail_closed() {
        use ValueCapability::*;
        // Sticky-monotone toward Yes; `Yes` is NEVER downgraded — this is the Gemini
        // fatal case (value then later non-value / zero-balance MUST stay value-capable).
        assert_eq!(No.advance(true), Yes);
        assert_eq!(Yes.advance(false), Yes);
        assert_eq!(Yes.advance(true), Yes);
        assert_eq!(No.advance(false), No);
        assert_eq!(Unknown.advance(false), Unknown);
        assert_eq!(Unknown.advance(true), Yes);
        // Gate inclusion: include unless PROVEN No.
        assert!(Yes.includes_in_gate() && Unknown.includes_in_gate() && !No.includes_in_gate());
        // Wire is fail-closed: only 1/2/3 are valid; UNSPECIFIED(0) and any other value are
        // rejected — NEVER silently mapped to `No`.
        assert_eq!(ValueCapability::from_wire(1), Some(Yes));
        assert_eq!(ValueCapability::from_wire(2), Some(No));
        assert_eq!(ValueCapability::from_wire(3), Some(Unknown));
        assert_eq!(ValueCapability::from_wire(0), None);
        assert_eq!(ValueCapability::from_wire(4), None);
        assert_eq!(ValueCapability::from_wire(-1), None);
        for v in [Yes, No, Unknown] {
            assert_eq!(ValueCapability::from_wire(v.to_wire()), Some(v));
        }
    }

    /// A device holding 100 of `token` online with the offline account of
    /// `bundle` open at frontier `[0x01; 32]` and counter 0.
    fn with_offline_account(tag: u8, token: [u8; 32], bundle: [u8; 32]) -> DeviceState {
        fresh_device(tag)
            .created_token(token, 100)
            .expect("token created")
            .open_offline_account(&bundle, [0x01; 32], 0)
            .expect("account opened")
    }

    fn online(s: &DeviceState, token: &[u8; 32]) -> Option<u64> {
        s.balances.get(token).copied()
    }

    #[test]
    fn a_load_and_an_unload_move_value_between_the_online_balance_and_the_account() {
        use crate::merkle::batch_fold::verify_batch;
        use crate::merkle::sparse_merkle_tree::DeviceSmtHashes;
        use crate::types::offline_account::{verify_step, OfflineAccountStep};
        let (token, bundle) = (pc(0xA1), [0x7B; 32]);
        let dev = with_offline_account(0xC1, token, bundle);

        let load = dev
            .cross_offline_boundary(
                &bundle,
                OfflineBoundaryKind::Load,
                &token,
                30,
                frontier_after(&dev, &bundle),
            )
            .expect("load 30");
        let loaded = &load.new_device_state;
        assert_eq!(online(loaded, &token), Some(70));
        assert_eq!(loaded.offline_allocation(&bundle, &token), Some(30));
        assert_eq!(
            loaded
                .offline_account(&bundle)
                .expect("open")
                .funding_chain(),
            Some(load.operation_id),
            "the load's own identity funds the account"
        );
        // The device moves by exactly the account leaf, and the account by
        // exactly the load's write set.
        assert_eq!(
            verify_batch::<DeviceSmtHashes>(&dev.root(), &load.device_writes)
                .expect("the device write folds"),
            loaded.root()
        );
        let paths: Vec<_> = load
            .account_move
            .entries
            .iter()
            .map(|e| e.path.clone())
            .collect();
        assert_eq!(
            verify_step(
                &load.pre_account_root,
                &OfflineAccountStep::Load {
                    asset: token,
                    amount: 30,
                    boundary_id: load.operation_id,
                    next_frontier: load.account_move.account.frontier(),
                },
                &load.account_move.before,
                &paths,
            )
            .expect("the account step folds"),
            loaded.offline_account(&bundle).expect("open").root()
        );

        let unloaded = loaded
            .cross_offline_boundary(
                &bundle,
                OfflineBoundaryKind::Unload,
                &token,
                5,
                frontier_after(loaded, &bundle),
            )
            .expect("unload 5")
            .new_device_state;
        assert_eq!(online(&unloaded, &token), Some(75));
        assert_eq!(unloaded.offline_allocation(&bundle, &token), Some(25));

        let refused = |r: Result<OfflineBoundaryOutcome, DsmError>, reason: &str| {
            let e = r.expect_err(reason);
            assert!(e.to_string().contains(reason), "{e}");
        };
        refused(
            unloaded.cross_offline_boundary(
                &bundle,
                OfflineBoundaryKind::Load,
                &token,
                76,
                frontier_after(&unloaded, &bundle),
            ),
            "more than the online balance",
        );
        refused(
            unloaded.cross_offline_boundary(
                &bundle,
                OfflineBoundaryKind::Unload,
                &token,
                26,
                frontier_after(&unloaded, &bundle),
            ),
            "more than the offline allocation holds",
        );
        refused(
            unloaded.cross_offline_boundary(
                &[0x7C; 32],
                OfflineBoundaryKind::Load,
                &token,
                1,
                [0x7D; 32],
            ),
            "no offline account is open",
        );
        let reopened = unloaded
            .open_offline_account(&bundle, [0x09; 32], 0)
            .expect_err("an open account is not reopened");
        assert!(reopened.to_string().contains("already open"), "{reopened}");
    }

    /// A token whose committed policy lets it move between holders, and that
    /// policy's bytes.
    fn moving_token() -> ([u8; 32], Vec<u8>) {
        crate::sofi::validation::fixtures::committed(
            crate::sofi::validation::fixtures::token_policy_bytes_with(
                0xA1,
                crate::economic::token_policy::POLICY_FLAG_TRANSFERABLE,
            ),
        )
    }

    /// A bearer transfer of `amt` of [`moving_token`] to `cp`, or of another
    /// `token` carrying the moving token's policy bytes, which are not its own.
    fn bearer_op(cp: [u8; 32], token: [u8; 32], amt: u64) -> Operation {
        use crate::types::operations::{AuthorityMode, AuthorityPolicy, TransactionMode};
        Operation::Transfer {
            to_device_id: cp.to_vec(),
            to_genesis: [0x6E; 32],
            amount: bal(amt),
            policy_commit: token,
            token_policy: moving_token().1,
            terms_commitment: crate::types::operations::TransferTerms {
                token_id: b"ERA".to_vec(),
                nonce: vec![],
                mode: TransactionMode::Bilateral,
                memo: String::new(),
                salt: vec![0x5A; 32],
            }
            .commitment(),
            signature: vec![],
            authority_policy: Some(AuthorityPolicy {
                mode: AuthorityMode::OfflineBearerRequired,
                policy_id: [0u8; 32],
                anchor_set_id: [0u8; 32],
            }),
        }
    }

    #[test]
    fn a_bearer_spend_draws_from_the_account_and_moves_its_counter_and_frontier() {
        use crate::core::bilateral_transaction_manager::compute_smt_key;
        use crate::types::offline_account::verify_offline_state;
        let (token, bundle) = (moving_token().0, [0xB2; 32]);
        let loaded = with_offline_account(0xD5, token, bundle)
            .cross_offline_boundary(
                &bundle,
                OfflineBoundaryKind::Load,
                &token,
                40,
                frontier_after(&with_offline_account(0xD5, token, bundle), &bundle),
            )
            .expect("load 40")
            .new_device_state;
        let cp = devid(0xC5);
        let rk = compute_smt_key(&loaded.devid, &cp);
        let loaded = loaded
            .relationship_established_by_fixture(cp)
            .expect("establish");
        // Where the board-signed load left the account: the spend starts there.
        let (c0, f0) = {
            let account = loaded.offline_account(&bundle).expect("open");
            (account.counter(), account.frontier())
        };
        let spend = |amt: u64, asset: [u8; 32]| {
            Some(OfflineMove::Spend(OfflineSpend {
                anchor_bundle_b: bundle,
                asset,
                amount: amt,
                next_frontier: [0x02; 32],
            }))
        };

        let out = loaded
            .advance(rk, cp, bearer_op(cp, token, 25), &[], spend(25, token))
            .expect("bearer advance from the account");
        let spent = &out.new_device_state;
        assert_eq!(
            online(spent, &token),
            Some(60),
            "the online balance is untouched"
        );
        let account = spent.offline_account(&bundle).expect("open");
        assert_eq!(account.allocation(&token), Some(15));
        assert_eq!(
            account.counter(),
            c0 + 1,
            "the counter steps with the spend"
        );
        assert_eq!(account.frontier(), [0x02; 32]);

        // Each device root commits the account at its own frontier and
        // counter, and not at the other's.
        let proofs = out
            .offline_state_proofs
            .clone()
            .expect("a bearer spend's proofs");
        verify_offline_state(&out.parent_r_a, &bundle, &f0, c0, &proofs.parent)
            .expect("the parent root commits the account before");
        verify_offline_state(&out.child_r_a, &bundle, &[0x02; 32], c0 + 1, &proofs.child)
            .expect("the child root commits the account after");
        for (root, frontier, counter, proof, reason) in [
            (&out.child_r_a, f0, c0, &proofs.parent, "does not hold"),
            (&out.parent_r_a, f0, c0 + 1, &proofs.parent, "counter named"),
            (
                &out.parent_r_a,
                [0x02; 32],
                c0,
                &proofs.parent,
                "frontier named",
            ),
        ] {
            let e =
                verify_offline_state(root, &bundle, &frontier, counter, proof).expect_err(reason);
            assert!(
                e.to_string().contains(reason) || e.to_string().contains("does not commit"),
                "{e}"
            );
        }
        let other_bundle =
            verify_offline_state(&out.parent_r_a, &[0xB3; 32], &f0, c0, &proofs.parent)
                .expect_err("another bundle's account");
        assert!(
            other_bundle.to_string().contains("does not commit"),
            "{other_bundle}"
        );

        // The same inputs give the same root: the sim, the guard and the
        // commit all build this one advance.
        let again = loaded
            .advance(rk, cp, bearer_op(cp, token, 25), &[], spend(25, token))
            .expect("the same bearer advance");
        assert_eq!(again.child_r_a, out.child_r_a);

        let refused = |r: Result<AdvanceOutcome, DsmError>, reason: &str| {
            let e = r.expect_err(reason);
            assert!(e.to_string().contains(reason), "{e}");
        };
        refused(
            loaded.advance(
                rk,
                cp,
                bearer_op(cp, token, 25),
                &[BalanceDelta {
                    policy_commit: token,
                    direction: BalanceDirection::Debit,
                    amount: 25,
                }],
                spend(25, token),
            ),
            "applies no online balance delta on either side",
        );
        refused(
            loaded.advance(rk, cp, bearer_op(cp, token, 100), &[], spend(100, token)),
            "more than the offline allocation holds",
        );
        refused(
            loaded.advance(rk, cp, bearer_op(cp, token, 25), &[], spend(25, pc(0xA2))),
            "the operation's own asset",
        );
    }

    /// A bearer spend's receipt proves the account leaf it moved, folded from
    /// the account it states it started from — and that account must be the
    /// one the spend's release advances: its counter and both frontiers.
    #[test]
    fn the_receipt_of_a_bearer_spend_proves_the_account_its_release_advances() {
        use crate::core::bilateral_transaction_manager::compute_smt_key;
        use crate::types::receipt_types::{
            DeviceTreeAcceptanceCommitment, ReceiptLeaf, StitchedReceiptV2,
        };
        use crate::verification::receipt_verification::{
            verify_receipt_state, BearerLeaves, ReceiptStateContext,
        };
        let (token, bundle, genesis) = (moving_token().0, [0xB5; 32], [0x6E; 32]);
        let mut loaded = with_offline_account(0xD7, token, bundle)
            .cross_offline_boundary(
                &bundle,
                OfflineBoundaryKind::Load,
                &token,
                40,
                frontier_after(&with_offline_account(0xD7, token, bundle), &bundle),
            )
            .expect("load 40")
            .new_device_state
            .into_head();
        loaded.genesis = genesis;
        let cp = devid(0xC7);
        let rk = compute_smt_key(&loaded.devid, &cp);
        let loaded = loaded
            .relationship_established_by_fixture(cp)
            .expect("establish");
        // Where the board-signed load left the account: the spend starts there.
        let (c0, f0) = {
            let account = loaded.offline_account(&bundle).expect("open");
            (account.counter(), account.frontier())
        };
        let out = loaded
            .advance(
                rk,
                cp,
                bearer_op(cp, token, 25),
                &[],
                Some(OfflineMove::Spend(OfflineSpend {
                    anchor_bundle_b: bundle,
                    asset: token,
                    amount: 25,
                    next_frontier: [0x02; 32],
                })),
            )
            .expect("bearer advance");
        let commitment = DeviceTreeAcceptanceCommitment::from_root(
            crate::common::device_tree::DeviceTree::single(loaded.devid).root(),
        );
        let release = |counter: u64, frontier: [u8; 32], next: u8| BearerLeaves {
            bundle,
            counter,
            frontier,
            next_frontier: [next; 32],
        };
        let receipt = StitchedReceiptV2::of_step(
            genesis,
            loaded.devid,
            cp,
            &out,
            Some(release(c0, f0, 0x02)),
            &commitment,
        )
        .expect("the receipt proves the spend its release advances");
        let check = |receipt: &StitchedReceiptV2, bearer: Option<BearerLeaves>| {
            verify_receipt_state(
                receipt,
                &ReceiptStateContext {
                    device_tree_commitment: &commitment,
                    author_genesis: genesis,
                    operation: &out.new_chain_state.operation,
                    bearer,
                },
            )
        };
        let refused = |result: Result<(), DsmError>, reason: &str| {
            let e = result.expect_err(reason);
            assert!(e.to_string().contains(reason), "{e}");
        };
        for other in [
            release(c0 + 1, f0, 0x02),
            release(c0, [0x03; 32], 0x02),
            release(c0, f0, 0x03),
        ] {
            refused(
                check(&receipt, Some(other)),
                "not the one its release advances",
            );
        }
        refused(
            check(&receipt, None),
            "verified against its author's board certificate",
        );
        // A receipt stating another allocation before the spend folds to
        // another account root.
        let mut inflated = receipt.clone();
        for write in inflated.step_writes.iter_mut() {
            if let ReceiptLeaf::OfflineAccount(witness) = &mut write.leaf {
                witness.pre_allocation = 1_000;
            }
        }
        refused(
            check(&inflated, Some(release(c0, f0, 0x02))),
            "the offline account step:",
        );
    }

    /// The writes a model receipt names (`tla/DSM_ReceiptWriteSet.tla`).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct ModelWrites {
        rel: Presence,
        anchor: Presence,
        alloc: Presence,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Presence {
        Named,
        Absent,
    }

    /// MR-DSM-0267 (G3 ruling B9, owner 2026-10-28): Core's receipt state
    /// rules refine `tla/DSM_ReceiptWriteSet.tla` (its checked configuration:
    /// two peers, an allocation of 3, amounts 1 and 2, three accepted steps).
    /// Every reachable state of the model is reproduced on a real device with
    /// a real offline account, and in each, every receipt the model's
    /// unconstrained author can form — each subset of the three leaves, each
    /// amount, the counter moved or not, the allocation debited by 0, 1 or 2
    /// — is judged by `verify_receipt_state` exactly as the model's verifier
    /// `Holds` judges it. Core proves the counter and the allocation as one
    /// offline-account leaf, so a receipt naming one of them and not the
    /// other is a receipt without that leaf. An accepted receipt moves the
    /// device's account exactly as the model's `Accept`: the counter by one
    /// (`CounterMovesWithRoot`), the allocation by the amount, which the
    /// receiver is credited (`AllocationConserved`); and the honest spend is
    /// accepted whenever the allocation can pay it (`HonestSpendAcceptable`).
    /// MUTATION CONTROL: checking the relationship write alone (the model's
    /// `RelationshipOnlyCheck`), or not deriving the account's post-root from
    /// the spend, turns this red.
    #[test]
    fn the_receipt_state_rules_refine_the_receipt_write_set_model() {
        use crate::core::bilateral_transaction_manager::compute_smt_key;
        use crate::types::receipt_types::{
            DeviceTreeAcceptanceCommitment, ReceiptLeaf, StitchedReceiptV2,
        };
        use crate::verification::receipt_verification::{
            verify_receipt_state, BearerLeaves, ReceiptStateContext,
        };
        const INIT_ALLOC: u64 = 3;
        const MAX_STEPS: u64 = 3;
        let (token, bundle, genesis) = (moving_token().0, [0xB6; 32], [0x6F; 32]);
        let mut loaded = with_offline_account(0xD8, token, bundle)
            .cross_offline_boundary(
                &bundle,
                OfflineBoundaryKind::Load,
                &token,
                INIT_ALLOC,
                frontier_after(&with_offline_account(0xD8, token, bundle), &bundle),
            )
            .expect("load")
            .new_device_state
            .into_head();
        loaded.genesis = genesis;
        let peers = [devid(0xC8), devid(0xC9)];
        let mut start = loaded;
        for p in peers {
            start = start
                .relationship_established_by_fixture(p)
                .expect("establish");
        }
        let commitment = DeviceTreeAcceptanceCommitment::from_root(
            crate::common::device_tree::DeviceTree::single(start.devid).root(),
        );
        let all_writes = [Presence::Named, Presence::Absent];
        // The counter the board-signed load left the account at: each spend steps it from there.
        let loaded_at = start
            .offline_account(&bundle)
            .expect("the account is open")
            .counter();
        // (device, steps taken, value spent)
        let mut pending = vec![(start, 0u64, 0u64)];
        let mut states = 0usize;
        while let Some((dev, steps, spent)) = pending.pop() {
            states += 1;
            let account = dev.offline_account(&bundle).expect("the account is open");
            let counter = account.counter();
            let alloc = INIT_ALLOC - spent;
            assert_eq!(counter, loaded_at + steps, "CounterMovesWithRoot");
            assert_eq!(
                account.allocation(&token),
                Some(alloc),
                "AllocationConserved: the account holds the load less what receivers were credited"
            );
            if steps == MAX_STEPS {
                continue;
            }
            let frontier = account.frontier();
            let next_frontier = [0x10 + steps as u8; 32];
            for p in peers {
                let rk = compute_smt_key(&dev.devid, &p);
                for amount in [1u64, 2] {
                    let advanced = dev.advance(
                        rk,
                        p,
                        bearer_op(p, token, amount),
                        &[],
                        Some(OfflineMove::Spend(OfflineSpend {
                            anchor_bundle_b: bundle,
                            asset: token,
                            amount,
                            next_frontier,
                        })),
                    );
                    let Ok(out) = advanced else {
                        // Core cannot make a step the allocation cannot pay:
                        // no receipt of it exists, honest or not, and the
                        // model's verifier holds none (`Derived`).
                        assert!(amount > alloc, "an affordable spend refused: {advanced:?}");
                        continue;
                    };
                    let leaves = BearerLeaves {
                        bundle,
                        counter,
                        frontier,
                        next_frontier,
                    };
                    let honest = StitchedReceiptV2::of_step(
                        genesis,
                        dev.devid,
                        p,
                        &out,
                        Some(leaves),
                        &commitment,
                    )
                    .expect("HonestSpendAcceptable: the honest receipt holds");
                    let check = |r: &StitchedReceiptV2| {
                        verify_receipt_state(
                            r,
                            &ReceiptStateContext {
                                device_tree_commitment: &commitment,
                                author_genesis: genesis,
                                operation: &out.new_chain_state.operation,
                                bearer: Some(leaves),
                            },
                        )
                    };
                    for rel in all_writes {
                        for anchor_w in all_writes {
                            for alloc_w in all_writes {
                                let writes = ModelWrites {
                                    rel,
                                    anchor: anchor_w,
                                    alloc: alloc_w,
                                };
                                for ctr_post in [counter, counter + 1] {
                                    for alloc_post in
                                        [alloc, alloc.wrapping_sub(1), alloc.wrapping_sub(2)]
                                            .into_iter()
                                            .filter(|a| *a <= alloc)
                                    {
                                        let every = writes
                                            == ModelWrites {
                                                rel: Presence::Named,
                                                anchor: Presence::Named,
                                                alloc: Presence::Named,
                                            };
                                        let derived =
                                            ctr_post == counter + 1 && alloc_post + amount == alloc;
                                        let holds = every && derived;
                                        let mut r = honest.clone();
                                        if !derived {
                                            // Any post-state but the derived one folds to another
                                            // child root than the step's.
                                            r.child_root = r.parent_root;
                                        }
                                        r.step_writes.retain(|w| match &w.leaf {
                                            ReceiptLeaf::Relationship => rel == Presence::Named,
                                            ReceiptLeaf::OfflineAccount(_) => {
                                                anchor_w == Presence::Named
                                                    && alloc_w == Presence::Named
                                            }
                                            ReceiptLeaf::OfflineReceive(_) => {
                                                panic!("a spend's receipt names no receive")
                                            }
                                        });
                                        match check(&r) {
                                            Ok(()) => assert!(
                                                holds,
                                                "Core accepts what the model refuses: {writes:?}, counter {ctr_post}, allocation {alloc_post}"
                                            ),
                                            Err(e) => assert!(
                                                !holds,
                                                "Core refuses what the model accepts: {writes:?}: {e}"
                                            ),
                                        }
                                    }
                                }
                            }
                        }
                    }
                    let mut next = out.new_device_state.into_head();
                    next.genesis = genesis;
                    pending.push((next, steps + 1, spent + amount));
                }
            }
        }
        assert!(states > 10, "the model's states were reached: {states}");
    }

    #[test]
    fn an_ordinary_advance_leaves_the_offline_account_where_it_was() {
        use crate::core::bilateral_transaction_manager::compute_smt_key;
        let (token, bundle) = (pc(0xA1), [0xB4; 32]);
        let dev = with_offline_account(0xD6, token, bundle);
        let cp = devid(0xC6);
        let rk = compute_smt_key(&dev.devid, &cp);
        let plain = dev
            .relationship_established_by_fixture(cp)
            .expect("establish")
            .advance(
                rk,
                cp,
                burn_op_for(5, token),
                &[BalanceDelta {
                    policy_commit: token,
                    direction: BalanceDirection::Debit,
                    amount: 5,
                }],
                None,
            )
            .expect("plain advance");
        assert!(plain.offline_state_proofs.is_none());
        crate::types::offline_account::verify_offline_state(
            &plain.child_r_a,
            &bundle,
            &[0x01; 32],
            0,
            &plain
                .new_device_state
                .offline_state_proof(&bundle)
                .expect("the account's proof"),
        )
        .expect("the account is where it was");
    }

    #[test]
    fn advance_sets_value_capability_sticky_yes_and_birth_no() {
        use crate::core::bilateral_transaction_manager::{compute_smt_key};
        // Three created tokens to burn from: a burn is value-bearing, and a
        // debit needs no credit source of its own.
        let dev = fresh_device(0xAB)
            .created_token(pc(0xF1), 1_000)
            .expect("token created")
            .created_token(pc(0xF2), 1_000)
            .expect("token created")
            .created_token(pc(0xF3), 1_000)
            .expect("token created");

        // Relationship whose FIRST op is value-bearing → Yes.
        let cp = devid(0xC0);
        let rk = compute_smt_key(&dev.devid, &cp);
        let dev = dev
            .relationship_established_by_fixture(cp)
            .expect("establish");
        let o1 = dev
            .advance(
                rk,
                cp,
                burn_op_for(10, pc(0xF1)),
                &[BalanceDelta {
                    policy_commit: pc(0xF1),
                    direction: BalanceDirection::Debit,
                    amount: 10,
                }],
                None,
            )
            .expect("value advance");
        assert_eq!(
            o1.new_device_state
                .rel_chain_tip(&rk)
                .unwrap()
                .value_capability,
            ValueCapability::Yes
        );

        // A LATER non-value op on the same relationship (e.g. balance now drained) MUST
        // keep it `Yes` — the Gemini fatal case, end-to-end through advance().
        let o2 = o1
            .new_device_state
            .advance(rk, cp, op(), &[], None)
            .expect("non-value advance");
        assert_eq!(
            o2.new_device_state
                .rel_chain_tip(&rk)
                .unwrap()
                .value_capability,
            ValueCapability::Yes
        );

        // A DIFFERENT relationship whose first-ever op is non-value → `No` (witnessed birth).
        let cp2 = devid(0xD0);
        let rk2 = compute_smt_key(&dev.devid, &cp2);
        let dev = dev
            .relationship_established_by_fixture(cp2)
            .expect("establish");
        let o3 = dev
            .advance(rk2, cp2, op(), &[], None)
            .expect("first non-value advance");
        assert_eq!(
            o3.new_device_state
                .rel_chain_tip(&rk2)
                .unwrap()
                .value_capability,
            ValueCapability::No
        );
    }

    /// The burn control for the v2 chain-tip domain: the successor commitment
    /// must be a pure function of succession facts. Two devices in DIFFERENT
    /// balance states performing the identical advance (same parent, same
    /// operation, same entropy) must derive the IDENTICAL chain tip — the
    /// balance map is no longer an input, `R_econ` is the sole authenticated
    /// online balance representation, and a counterparty learns nothing about
    /// the balance portfolio from a tip.
    #[test]
    fn the_chain_tip_commits_succession_facts_and_no_balances() {
        let token = pc(0xCC);
        let bob = devid(0xBB);

        let tip_with_balances = |seed: u64| {
            // differing balance state, each reached through a token creation
            // The relationship is established before the portfolios differ,
            // so its establishment step (seeded from the root it was taken
            // from) is the same on both and the two burns share one parent.
            let dev = fresh_device(0xAA)
                .relationship_established_by_fixture(bob)
                .expect("establish")
                .created_token(token, 100 + seed)
                .expect("token created")
                .with_pending_economic_admission(None);
            let rk = crate::core::bilateral_transaction_manager::compute_smt_key(&dev.devid, &bob);
            dev.advance(
                rk,
                bob,
                burn_op_for(30, token),
                &[BalanceDelta {
                    policy_commit: token,
                    direction: BalanceDirection::Debit,
                    amount: 30,
                }],
                None,
            )
            .expect("advance")
        };

        // Two devices with different balance portfolios, the same succession
        // facts. The balance map is NOT an input to the tip. A relationship's
        // first step is seeded from the device root (Part VII step 3:
        // `e_n = H(DSM/genesis-entropy; root)`, `h_n = root`), which is where
        // a portfolio could reach a tip; here that first step is the
        // establishment, taken before the portfolios differ, so the burns'
        // entropies come from the chain alone and the two tips are one tip.
        let out0 = tip_with_balances(0);
        let out7 = tip_with_balances(7);
        let facts = |o: &AdvanceOutcome| {
            let cs = &o.new_chain_state;
            (
                cs.rel_key,
                cs.embedded_parent,
                cs.counterparty_devid,
                cs.operation.to_bytes(),
            )
        };
        assert_eq!(
            facts(&out0),
            facts(&out7),
            "the succession facts are identical"
        );
        assert_eq!(out0.transition_entropy(), out7.transition_entropy());
        assert_eq!(
            out0.new_chain_state.compute_chain_tip(),
            out7.new_chain_state.compute_chain_tip(),
            "two portfolios, one tip: the balance map is no input to the commitment"
        );

        // And the helper IS the commitment — one preimage, two entry points.
        let dev = fresh_device(0xAA)
            .created_token(token, 100)
            .expect("token created")
            .with_pending_economic_admission(None);
        let rk = crate::core::bilateral_transaction_manager::compute_smt_key(&dev.devid, &bob);
        let dev = dev
            .relationship_established_by_fixture(bob)
            .expect("establish");
        let out = dev
            .advance(
                rk,
                bob,
                burn_op_for(30, token),
                &[BalanceDelta {
                    policy_commit: token,
                    direction: BalanceDirection::Debit,
                    amount: 30,
                }],
                None,
            )
            .expect("advance");
        let cs = &out.new_chain_state;
        assert_eq!(
            cs.compute_chain_tip(),
            relationship_chain_tip_v2(
                &cs.rel_key,
                &cs.embedded_parent,
                &cs.counterparty_devid,
                &cs.operation.to_bytes(),
                &cs.entropy,
                cs.encapsulated_entropy.as_deref(),
            )
        );
    }

    /// Phase 6 test: stale-snapshot CAS detection.
    /// Two advances built from the SAME parent `r_A` produce different child
    /// `r'_A` values (different relationships → different SMT leaves replaced).
    /// In the CAS layer above this, only the first to install wins; the second
    /// sees its `parent_r_a` no longer matches the current head.
    #[test]
    fn concurrent_advances_from_same_root_produce_different_children() {
        let token = pc(0xCC);
        let dev = fresh_device(0xAA)
            .created_token(token, 100)
            .expect("token created")
            .with_pending_economic_admission(None);

        let bob = devid(0xBB);
        let charlie = devid(0xDD);
        let rk_bob = crate::core::bilateral_transaction_manager::compute_smt_key(&dev.devid, &bob);
        let rk_chrl =
            crate::core::bilateral_transaction_manager::compute_smt_key(&dev.devid, &charlie);
        let dev = dev
            .relationship_established_by_fixture(bob)
            .expect("establish");
        let dev = dev
            .relationship_established_by_fixture(charlie)
            .expect("establish");

        let parent_root = dev.root();

        // Two advances from the same parent root, on different relationships.
        let a = dev
            .advance(
                rk_bob,
                bob,
                burn_op_for(10, token),
                &[BalanceDelta {
                    policy_commit: token,
                    direction: BalanceDirection::Debit,
                    amount: 10,
                }],
                None,
            )
            .expect("advance A");
        let b = dev
            .advance(
                rk_chrl,
                charlie,
                burn_op_for(20, token),
                &[BalanceDelta {
                    policy_commit: token,
                    direction: BalanceDirection::Debit,
                    amount: 20,
                }],
                None,
            )
            .expect("advance B");

        // Both built from the same parent.
        assert_eq!(a.parent_r_a, parent_root);
        assert_eq!(b.parent_r_a, parent_root);

        // But produce different children — first-commit-wins at the CAS layer
        // means the second outcome is stale.
        assert_ne!(
            a.child_r_a, b.child_r_a,
            "different SMT leaf replacements must yield different child roots"
        );

        // Balances on the two outcomes also diverge.
        assert_eq!(a.new_device_state.balance(&token), 90);
        assert_eq!(b.new_device_state.balance(&token), 80);
    }

    /// Phase 6 test: same-relationship double advance from same SMT root.
    /// This is the per-relationship Tripwire scenario (§6.1, Theorem 2):
    /// two attempts to consume the same chain tip `h_n` on the same relationship.
    /// Both advances individually succeed (DeviceState::advance is pure), but
    /// they produce DIFFERENT `h_{n+1}` because entropy/op differ — yet both
    /// embed the same `embedded_parent`. Verifiers seeing both must reject one.
    #[test]
    fn tripwire_same_relationship_same_parent_different_children() {
        let token = pc(0xCC);
        let dev = fresh_device(0xAA)
            .created_token(token, 100)
            .expect("token created")
            .with_pending_economic_admission(None);

        let bob = devid(0xBB);
        let rk = crate::core::bilateral_transaction_manager::compute_smt_key(&dev.devid, &bob);
        let dev = dev
            .relationship_established_by_fixture(bob)
            .expect("establish");
        let h0 = dev
            .chain_tip(&rk)
            .expect("the established relationship holds its h_0");

        let a = dev
            .advance(
                rk,
                bob,
                burn_op_for(10, token),
                &[BalanceDelta {
                    policy_commit: token,
                    direction: BalanceDirection::Debit,
                    amount: 10,
                }],
                None,
            )
            .expect("advance A");
        let b = dev
            .advance(
                rk,
                bob,
                burn_op_for(20, token),
                &[BalanceDelta {
                    policy_commit: token,
                    direction: BalanceDirection::Debit,
                    amount: 20,
                }],
                None,
            )
            .expect("advance B");

        // Both consume the SAME embedded_parent (the established h_0).
        assert_eq!(a.new_chain_state.embedded_parent, h0);
        assert_eq!(b.new_chain_state.embedded_parent, h0);

        // But produce DIFFERENT successor chain tips (different entropy/op).
        let h_a = a.new_chain_state.compute_chain_tip();
        let h_b = b.new_chain_state.compute_chain_tip();
        assert_ne!(
            h_a, h_b,
            "Tripwire: two children of same h_n must be cryptographically distinguishable"
        );

        // A verifier seeing both signed receipts would detect the fork:
        // both claim to extend the same h_n, only one can be accepted.
    }

    /// Phase 6 test: balance underflow rejected.
    #[test]
    fn advance_rejects_balance_underflow() {
        let token = pc(0xCC);
        let dev = fresh_device(0xAA)
            .created_token(token, 5)
            .expect("token created")
            .with_pending_economic_admission(None);

        let bob = devid(0xBB);
        let rk = crate::core::bilateral_transaction_manager::compute_smt_key(&dev.devid, &bob);
        let dev = dev
            .relationship_established_by_fixture(bob)
            .expect("establish");

        let r = dev.advance(
            rk,
            bob,
            burn_op_for(10, token),
            &[BalanceDelta {
                policy_commit: token,
                direction: BalanceDirection::Debit,
                amount: 10,
            }],
            None,
        );
        assert!(
            r.is_err(),
            "debit > balance must fail with insufficient funds"
        );
    }

    /// Phase 6 test: balance overflow rejected.
    ///
    /// The credit is one the accepting layer would otherwise take, so the
    /// failure it asserts is the overflow in the delta loop's `checked_add`
    /// and not an earlier gate.
    #[test]
    fn advance_rejects_balance_overflow() {
        let token = pc(0xCC);
        let dev = fresh_device(0xAA)
            .created_token(token, u64::MAX)
            .expect("token created")
            .with_pending_economic_admission(None);

        let bob = devid(0xBB);
        let rk = crate::core::bilateral_transaction_manager::compute_smt_key(&dev.devid, &bob);
        let dev = dev
            .relationship_established_by_fixture(bob)
            .expect("establish");

        let credit_op = credit_transfer_op(1, token);
        let err = format!(
            "{}",
            dev.advance(
                rk,
                bob,
                credit_op,
                &[BalanceDelta {
                    policy_commit: token,
                    direction: BalanceDirection::Credit,
                    amount: 1,
                }],
                None,
            )
            .expect_err("u64::MAX + 1 must overflow")
        );
        assert!(
            err.contains("overflow"),
            "the refusal must be the overflow itself, not an earlier gate: {err}"
        );
    }

    /// Phase 6 test: balance conservation across cross-relationship sequence.
    /// Property: sum of all deltas across a sequence of valid advances equals
    /// the net change in the device-level balance scalar.
    #[test]
    fn balance_conservation_across_sequence() {
        let token = pc(0xCC);
        let mut dev = fresh_device(0xAA)
            .created_token(token, 1000)
            .expect("token created")
            .with_pending_economic_admission(None);

        let parties: Vec<[u8; 32]> = (0u8..5).map(|i| devid(0xB0 + i)).collect();
        let mut net_delta: i64 = 0;
        for (i, party) in parties.iter().enumerate() {
            let amt = (i + 1) as u64 * 7;
            let dir = if i % 2 == 0 {
                BalanceDirection::Debit
            } else {
                BalanceDirection::Credit
            };
            let signed = if matches!(dir, BalanceDirection::Debit) {
                -(amt as i64)
            } else {
                amt as i64
            };
            net_delta += signed;

            let rk = crate::core::bilateral_transaction_manager::compute_smt_key(&dev.devid, party);
            dev = dev
                .relationship_established_by_fixture(*party)
                .expect("establish");
            let op = value_op(dir, amt, token);
            let out = dev
                .clone()
                .advance(
                    rk,
                    *party,
                    op,
                    &[BalanceDelta {
                        policy_commit: token,
                        direction: dir,
                        amount: amt,
                    }],
                    None,
                )
                .expect("advance");
            dev = out
                .new_device_state
                .with_pending_economic_admission(None)
                .into_head();
        }

        let expected = (1000_i64 + net_delta) as u64;
        assert_eq!(
            dev.balance(&token),
            expected,
            "net balance change must equal sum of signed deltas"
        );
    }

    // ─────────────────────────────────────────────────────────────
    // The vault-state leaf rides the staged advance (one canonical root)
    // ─────────────────────────────────────────────────────────────

    // ─────────────────────────────────────────────────────────────
    // A relationship is established before its first step (§26)
    // ─────────────────────────────────────────────────────────────

    /// MR-DSM-0201: a zero-effect transition is not a transition (the
    /// explainer's spam-resistance aside), so Core's advance — the one
    /// chokepoint of a step, online and offline — refuses `Noop` on an
    /// established relationship with the typed [`DsmError::ZeroEffectTransition`].
    /// MUTATION CONTROL: dropping the refusal lets the `Noop` advance and turns
    /// this red.
    #[test]
    fn a_noop_is_no_transition() {
        let dev = fresh_device(0x73);
        let cp = devid(0x74);
        let rk = crate::core::bilateral_transaction_manager::compute_smt_key(&dev.devid, &cp);
        let established = dev
            .relationship_established_by_fixture(cp)
            .expect("establish");
        let refused = established
            .advance(rk, cp, Operation::Noop, &[], None)
            .expect_err("a Noop advances nothing");
        assert!(
            matches!(refused, DsmError::ZeroEffectTransition),
            "{refused}"
        );
        established
            .advance(rk, cp, op(), &[], None)
            .expect("the relationship still steps by an operation");
    }

    /// MR-DSM-0201 (owner ruling, 2026-10-28: "Refuse genuine no-effect
    /// operations in Core"): an application payload Core applies nowhere, a
    /// receipt or a lock that moves nothing, and a second adoption of a policy
    /// already adopted are each refused with the typed error, and the device's
    /// head does not move.
    /// MUTATION CONTROL: dropping the `Generic`, the `Receive`/lock or the
    /// re-adoption arm of `refuse_zero_effect` lets that step advance and
    /// turns this red.
    #[test]
    fn a_step_that_changes_nothing_is_no_transition() {
        let dev = fresh_device(0x75);
        let cp = devid(0x76);
        let rk = crate::core::bilateral_transaction_manager::compute_smt_key(&dev.devid, &cp);
        let established = dev
            .relationship_established_by_fixture(cp)
            .expect("establish");
        let policy = [0x5Au8; 32];
        let adopted = established.adopt_token(policy).expect("first adoption");
        let head = *adopted.smt.root();
        let nothing = [
            (
                "an application payload",
                Operation::Generic {
                    operation_type: b"lock".to_vec(),
                    data: b"amount".to_vec(),
                    message: "Lock".to_string(),
                    signature: vec![],
                },
            ),
            (
                "a bare receipt",
                Operation::Receive {
                    token_id: b"ERA".to_vec(),
                    from_device_id: cp.to_vec(),
                    amount: bal(1),
                    recipient: dev.devid.to_vec(),
                    message: String::new(),
                    mode: TransactionMode::Bilateral,
                    nonce: vec![1],
                    sender_state_hash: None,
                },
            ),
            (
                "a lock",
                Operation::LockToken {
                    token_id: b"ERA".to_vec(),
                    amount: 1,
                    purpose: b"exit".to_vec(),
                    signature: vec![],
                    mode: TransactionMode::Bilateral,
                },
            ),
            (
                "a second adoption",
                Operation::AdoptToken {
                    policy_commit: policy,
                    signature: vec![],
                },
            ),
        ];
        for (what, operation) in nothing {
            let refused = adopted
                .advance(rk, cp, operation, &[], None)
                .expect_err(what);
            assert!(
                matches!(refused, DsmError::ZeroEffectTransition),
                "{what}: {refused}"
            );
            assert_eq!(*adopted.smt.root(), head, "{what} moved the head");
        }
    }

    /// MR-DSM-0201's other half (owner ruling, 2026-10-28: "A meaningful state
    /// mutation isn't a no-op merely because its monetary delta is zero"): an
    /// adoption of a policy not yet adopted and a vault's creation move no value
    /// and are transitions, each writing what it carries.
    #[test]
    fn a_step_that_moves_no_value_but_writes_state_is_a_transition() {
        let dev = fresh_device(0x77);
        let cp = devid(0x78);
        let rk = crate::core::bilateral_transaction_manager::compute_smt_key(&dev.devid, &cp);
        let established = dev
            .relationship_established_by_fixture(cp)
            .expect("establish");
        let policy = [0x5Bu8; 32];
        assert!(!established.has_adopted(&policy));
        let adopted = established
            .advance(
                rk,
                cp,
                Operation::AdoptToken {
                    policy_commit: policy,
                    signature: vec![],
                },
                &[],
                None,
            )
            .expect("an adoption moves no value and writes its leaf")
            .new_device_state;
        assert!(adopted.has_adopted(&policy));
        assert_eq!(adopted.balances, established.balances);
        let recorded = adopted
            .advance(rk, cp, vault_record(b"vault"), &[], None)
            .expect("a vault's creation moves no value and is recorded");
        assert_ne!(
            recorded.new_device_state.chain_tip(&rk),
            adopted.chain_tip(&rk)
        );
    }

    /// Establishing a relationship is a root advance that writes `h_0` into
    /// the tree; a step on a relationship this device never established is
    /// refused; and the first step's pre-state root is the root the device
    /// committed, with its parent path authenticating `h_0` under it.
    #[test]
    fn a_relationship_steps_only_from_a_leaf_the_device_committed() {
        let dev = fresh_device(0x71);
        let cp = devid(0x72);
        let rk = crate::core::bilateral_transaction_manager::compute_smt_key(&dev.devid, &cp);

        let refused = dev.advance(rk, cp, op(), &[], None);
        assert!(
            refused.is_err(),
            "a step on an unestablished relationship must be refused"
        );

        let opened = dev.establish_relationship(cp).expect("establish");
        assert_ne!(opened.root(), dev.root(), "establishing advances the root");
        let h0 = crate::core::bilateral_transaction_manager::initial_chain_tip_from_device_ids(
            &dev.devid, &cp,
        );
        assert_eq!(opened.chain_tip(&rk), Some(h0));
        let twice = opened
            .establish_relationship(cp)
            .expect_err("a relationship is established once");
        assert!(twice.to_string().contains("already established"), "{twice}");
        // A value step waits for the establishment step (Amendment A33).
        let early = opened
            .advance(rk, cp, op(), &[], None)
            .expect_err("a step on an opened relationship is refused until it is established");
        assert!(early.to_string().contains("not established"), "{early}");
        let established = dev
            .relationship_established_by_fixture(cp)
            .expect("establish");
        assert_ne!(
            established.chain_tip(&rk),
            Some(h0),
            "the establishment step moves the leaf on from h_0"
        );

        let first = established
            .advance(rk, cp, op(), &[], None)
            .expect("first step");
        assert_eq!(first.parent_r_a, established.root());
        assert_eq!(
            first.transition.pre_root(),
            established.root(),
            "the step's pre-state root is the root the device committed"
        );
        let rel_write = first
            .transition
            .write_at(&rk)
            .expect("the step writes its relationship");
        // The write's pre-value is the leaf the establishment step left, not
        // `h_0`: the relationship's first value step follows its first step.
        assert_eq!(rel_write.pre, established.chain_tip(&rk));
        assert_ne!(rel_write.pre, Some(h0));
        let folded = crate::merkle::batch_fold::verify_batch::<
            crate::merkle::sparse_merkle_tree::DeviceSmtHashes,
        >(&established.root(), first.transition.writes())
        .expect("the step's writes fold from the committed root");
        assert_eq!(folded, first.child_r_a);
    }

    /// A relationship's leaf holds that relationship's current head, and the
    /// device root authenticates it there: `h_0` once established, then each
    /// step's new tip. The proof each earlier head had, as the device state
    /// of its time produced it, proves nothing under the root after the
    /// relationship moves on (MR-DSM-0116, MR-DSM-0121).
    #[test]
    fn a_relationships_leaf_holds_its_current_head() {
        use crate::merkle::sparse_merkle_tree::{SmtInclusionProof, SparseMerkleTree};

        fn holds_only_its_current_head(
            head: &DeviceState,
            rk: &[u8; 32],
            earlier: &[SmtInclusionProof],
        ) -> SmtInclusionProof {
            let tip = head
                .chain_tip(rk)
                .expect("an established relationship has a head");
            let proof = head.rel_inclusion_proof(rk).expect("a path for the leaf");
            assert_eq!(proof.value, Some(tip), "the leaf holds the current head");
            assert!(SparseMerkleTree::verify_proof_against_root(
                &proof,
                &head.root()
            ));
            for past in earlier {
                assert!(
                    !SparseMerkleTree::verify_proof_against_root(past, &head.root()),
                    "the proof of a head the relationship has moved past proves nothing"
                );
            }
            proof
        }

        let dev = fresh_device(0x73);
        let cp = devid(0x74);
        let rk = crate::core::bilateral_transaction_manager::compute_smt_key(&dev.devid, &cp);
        let mut head = dev
            .relationship_established_by_fixture(cp)
            .expect("establish");
        let mut proofs = vec![holds_only_its_current_head(&head, &rk, &[])];
        for _ in 0..2 {
            head = head
                .advance(rk, cp, op(), &[], None)
                .expect("a step on the relationship")
                .new_device_state
                .into_head();
            let proof = holds_only_its_current_head(&head, &rk, &proofs);
            proofs.push(proof);
        }
    }

    /// The device tree has no capacity: every relationship the device
    /// establishes stays in its root, however many follow it (MR-DSM-0116,
    /// MR-DSM-0121). The tree once held 1,024 leaves and evicted the oldest
    /// past that; this device holds its own relationship and 1,025 more.
    /// Every key and every `h_0` is derived by `establish_relationship`; the
    /// counterparty ids are the test's only input.
    #[test]
    fn every_relationship_stays_in_the_root_past_the_old_capacity() {
        use crate::core::bilateral_transaction_manager::compute_smt_key;
        use crate::merkle::sparse_merkle_tree::SparseMerkleTree;

        let dev = fresh_device(0x75);
        let counterparties: Vec<[u8; 32]> = (0u16..1_025)
            .map(|i| {
                let mut id = devid(0x76);
                id[..2].copy_from_slice(&i.to_be_bytes());
                id
            })
            .collect();
        let mut head = dev.clone();
        for cp in &counterparties {
            head = head
                .relationship_established_by_fixture(*cp)
                .expect("establish");
        }

        let own = compute_smt_key(&dev.devid, &dev.devid);
        let heads: Vec<([u8; 32], [u8; 32])> = std::iter::once(own)
            .chain(
                counterparties
                    .iter()
                    .map(|cp| compute_smt_key(&dev.devid, cp)),
            )
            .map(|rk| {
                (
                    rk,
                    head.chain_tip(&rk)
                        .expect("every relationship keeps its head"),
                )
            })
            .collect();
        assert_eq!(
            &head.root(),
            SparseMerkleTree::from_leaves(heads.iter().copied()).root(),
            "the root commits every relationship the device established"
        );
        let first = compute_smt_key(&dev.devid, &counterparties[0]);
        let proof = head
            .rel_inclusion_proof(&first)
            .expect("a path for the leaf");
        assert_eq!(proof.value, head.chain_tip(&first));
        assert!(SparseMerkleTree::verify_proof_against_root(
            &proof,
            &head.root()
        ));
    }

    // ─────────────────────────────────────────────────────────────
    // Closing a vault: the complete reserve set returns, exactly once
    // ─────────────────────────────────────────────────────────────

    /// THE DEVICE PATH VERIFIES A SOFI SIGNATURE, over the rule that
    /// operation's object actually uses.
    ///
    /// Every other SoFi signature test checks the verifier directly. This one
    /// drives `advance`, because that is the path a real transition takes —
    /// and removing the check there left every one of those tests green.
    #[test]
    fn a_sofi_setup_advances_only_with_a_signature_over_its_own_digest() {
        use crate::crypto::sphincs::{generate_sphincs_keypair, sphincs_sign};
        use crate::sofi::derive;
        use crate::sofi::wire::SofiSetupBody;

        let (pk, sk) = generate_sphincs_keypair().unwrap();
        let genesis = [0xA9u8; 32];
        let devid = [0xB9u8; 32];
        let head = DeviceState::new(genesis, devid, pk.clone());
        let body = SofiSetupBody::new(
            genesis,
            devid,
            5,
            [0xC1; 32],
            [0x66; 32],
            [0x67; 32],
            crate::ccb::genesis::sigalg::SPHINCS_PLUS_SPX256F,
            &pk,
        )
        .unwrap();
        // A setup runs on the device's self-loop, as `admitted_self_loop_operation` runs it.
        let self_loop = crate::core::bilateral_transaction_manager::compute_smt_key(&devid, &devid);
        let run = |signature: Vec<u8>| {
            head.advance(
                self_loop,
                devid,
                Operation::SofiSetup {
                    setup_body: body.encode(),
                    signature,
                },
                &[],
                None,
            )
        };

        // Unsigned, and signed over the wrong message: the operation's own
        // canonical bytes, which is the generic rule a setup does NOT use.
        let over_the_operation = sphincs_sign(
            &sk,
            &(Operation::SofiSetup {
                setup_body: body.encode(),
                signature: Vec::new(),
            })
            .signing_bytes(),
        )
        .unwrap();
        for (signature, case) in [
            (Vec::new(), "unsigned"),
            (vec![0xAB; 49_856], "garbage"),
            (over_the_operation, "signed over the operation, not m_setup"),
        ] {
            assert!(
                run(signature).is_err(),
                "{case}: the device path must refuse it"
            );
        }

        // And `m_setup` — the object's own digest — advances the head.
        let signed = sphincs_sign(&sk, &derive::setup_signing_digest(&body)).unwrap();
        assert!(
            run(signed).is_ok(),
            "a setup signed over m_setup must advance"
        );
    }

    // ── Part VII / §39: the one entropy of a transition ────────────────────
    //
    // MUTATION CONTROL (executed, not asserted): replace the derivation at the
    // top of `advance` with any caller-independent constant (e.g. `vec![0u8; 32]`)
    // and `advance_derives_the_one_entropy_and_nothing_else_supplies_it` goes
    // red on its `derive_transition_entropy` equality; leave the derivation but
    // stop hashing the operation bytes and
    // `changing_a_carried_byte_changes_the_derived_value_and_the_tip` goes red.

    fn seam_fixture() -> (DeviceState, [u8; 32], [u8; 32]) {
        let dev = fresh_device(0xE1);
        let cp = devid(0xE2);
        let rk = crate::core::bilateral_transaction_manager::compute_smt_key(&dev.devid, &cp);
        let dev = dev
            .relationship_established_by_fixture(cp)
            .expect("establish");
        (dev, cp, rk)
    }

    /// §39.1–39.2: applying one operation twice from one state gives byte-identical
    /// results, and the entropy inside the outcome is exactly Core's own derivation
    /// from the relationship tip — there is no argument through which anything
    /// else could have supplied it.
    #[test]
    fn advance_derives_the_one_entropy_and_nothing_else_supplies_it() {
        let (dev, cp, rk) = seam_fixture();
        let a = dev.advance(rk, cp, op(), &[], None).expect("first advance");
        let b = dev
            .advance(rk, cp, op(), &[], None)
            .expect("second advance from the same state");
        assert_eq!(a.transition_entropy(), b.transition_entropy());
        assert_eq!(
            a.new_chain_state.compute_chain_tip(),
            b.new_chain_state.compute_chain_tip()
        );
        assert_eq!(a.child_r_a, b.child_r_a);
        assert_eq!(a.new_chain_state.entropy.len(), 32);
        assert_eq!(
            a.transition_entropy(),
            dev.derive_transition_entropy(&rk, &op()),
            "the outcome's entropy must be Core's derivation from the tip, nothing else"
        );
        // The derivation is the hash-adjacency formula itself, not merely
        // stable: from the tip's own entropy and digest, which the
        // establishment step left (its own came from the root, the genesis
        // seeding of a relationship's first step).
        let explicit = {
            let tip = dev.chain_tip(&rk).expect("the established tip");
            let prior_entropy = dev.tip_entropy(&rk).expect("the establishment's entropy");
            let mut h = dsm_domain_hasher(crate::common::domain_tags::TAG_DSM_STATE_ENTROPY);
            h.update(prior_entropy);
            h.update(&op().to_bytes());
            h.update(&tip);
            *h.finalize().as_bytes()
        };
        assert_eq!(a.transition_entropy(), explicit);
    }

    /// §39 gate: changing any carried byte changes the derived value and the tip,
    /// and consuming the tip changes the next derivation (hash adjacency).
    #[test]
    fn changing_a_carried_byte_changes_the_derived_value_and_the_tip() {
        let (dev, cp, rk) = seam_fixture();
        let base = dev.advance(rk, cp, op(), &[], None).expect("advance");
        let flipped = vault_record(b"tesu");
        let other = dev
            .advance(rk, cp, flipped, &[], None)
            .expect("advance with one more carried byte");
        assert_ne!(base.transition_entropy(), other.transition_entropy());
        assert_ne!(
            base.new_chain_state.compute_chain_tip(),
            other.new_chain_state.compute_chain_tip()
        );
        // Same operation again, one step later: e_n and h_n moved, so e_{n+1} moves.
        let next = base
            .new_device_state
            .advance(rk, cp, op(), &[], None)
            .expect("second step");
        assert_ne!(base.transition_entropy(), next.transition_entropy());
        assert_eq!(
            next.new_chain_state.embedded_parent,
            base.new_chain_state.compute_chain_tip()
        );
    }

    /// §39.3: the relationship tip and BOTH receipt hashes — `C_pre` and the
    /// symmetric tip — contain the one derived value. The tip is recomputed from
    /// the outcome's fields with that value and matches; each receipt hash moves
    /// when that value moves and when nothing else does.
    #[test]
    fn tip_and_both_receipt_hashes_contain_the_one_derived_value() {
        use crate::core::bilateral_transaction_manager::{compute_precommit, compute_successor_tip};
        let (dev, cp, rk) = seam_fixture();
        let out = dev.advance(rk, cp, op(), &[], None).expect("advance");
        let e = out.transition_entropy();
        let op_bytes = out.new_chain_state.operation.to_bytes();
        let parent = out.new_chain_state.embedded_parent;
        assert_eq!(
            Some(parent),
            dev.chain_tip(&rk),
            "the first step extends h_0"
        );
        // The relationship tip: exactly the v2 preimage over the derived value.
        assert_eq!(
            out.new_chain_state.compute_chain_tip(),
            relationship_chain_tip_v2(&rk, &parent, &cp, &op_bytes, &e, None)
        );
        let mut e_other = e;
        e_other[0] ^= 0x01;
        assert_ne!(
            out.new_chain_state.compute_chain_tip(),
            relationship_chain_tip_v2(&rk, &parent, &cp, &op_bytes, &e_other, None)
        );
        // C_pre and the symmetric tip take the same value and nothing else.
        let c_pre = compute_precommit(&parent, &op_bytes, &e).expect("C_pre");
        let sym = compute_successor_tip(&parent, &op_bytes, &e, &c_pre);
        let c_pre_other = compute_precommit(&parent, &op_bytes, &e_other).expect("C_pre");
        assert_ne!(c_pre, c_pre_other);
        assert_ne!(
            sym,
            compute_successor_tip(&parent, &op_bytes, &e_other, &c_pre_other)
        );
        assert_eq!(
            c_pre,
            compute_precommit(&parent, &op_bytes, &e).expect("C_pre")
        );
        assert_eq!(sym, compute_successor_tip(&parent, &op_bytes, &e, &c_pre));
    }

    /// SoFi §39, MR-SOFI-0284: each SoFi operation is one deterministic
    /// transition with one derived entropy. A setup, a vault creation and a
    /// fulfillment, each signed by its own rule: applied twice from one head,
    /// each gives byte-identical outcomes; with a carried byte changed (and
    /// signed again) its entropy and tip move; with its signature changed it
    /// is refused; and its relationship tip and both receipt hashes contain
    /// its entropy.
    ///
    /// MUTATION CONTROL: deriving the entropy without the operation's bytes
    /// turns the "a carried byte moves it" assertions red.
    #[test]
    fn each_sofi_operation_is_one_deterministic_transition_with_one_entropy() {
        use crate::core::bilateral_transaction_manager::{
            compute_precommit, compute_smt_key, compute_successor_tip,
        };
        use crate::crypto::sphincs::sphincs_sign;
        use crate::sofi::{derive, wire};

        let keys = test_keypair();
        let alg = crate::ccb::genesis::sigalg::SPHINCS_PLUS_SPX256F;
        let att_a = [0x5A; 32];
        let devid = crate::core::identity::genesis_v2::derive_devid(&keys.public_key, &att_a);
        let genesis = [0x6E; 32];
        let token = pc(0x42);
        let era = crate::core::token::token_state_manager::era_policy_commit();
        let head = DeviceState::new(genesis, devid, keys.public_key.clone())
            .admitted_faucet_claim(0)
            .expect("ERA")
            .created_token(token, 1_000)
            .expect("a token");
        let self_loop = compute_smt_key(&devid, &devid);
        let sign = |message: &[u8]| sphincs_sign(&keys.secret_key, message).expect("signs");
        let forged = |mut signature: Vec<u8>| {
            signature[0] ^= 0x01;
            signature
        };

        let setup = |position: u64| {
            let body = wire::SofiSetupBody::new(
                genesis,
                devid,
                position,
                [0xC1; 32],
                [0x66; 32],
                [0x67; 32],
                alg,
                &keys.public_key,
            )
            .expect("a setup body");
            let signature = sign(&derive::setup_signing_digest(&body));
            (body.encode(), signature)
        };
        let vault = |amount_b: u64, signed: &dyn Fn(Vec<u8>) -> Vec<u8>| {
            let creation = wire::VaultCreation {
                vault_id: [0x51; 32],
                genesis_root: [0x52; 32],
                amount_a: 100,
                amount_b,
            }
            .encode();
            let unsigned = Operation::SofiVaultCreate {
                genesis_preimage: Vec::new(),
                creation: creation.clone(),
                market_policy_preimage: Vec::new(),
                funding_a_policy_commit: era,
                funding_b_policy_commit: token,
                funding_policies: Vec::new(),
                signature: Vec::new(),
            };
            let signature = signed(sign(&unsigned.signing_bytes()));
            let deltas = vec![
                BalanceDelta {
                    policy_commit: era,
                    direction: BalanceDirection::Debit,
                    amount: 100,
                },
                BalanceDelta {
                    policy_commit: token,
                    direction: BalanceDirection::Debit,
                    amount: amount_b,
                },
            ];
            (
                Operation::SofiVaultCreate {
                    genesis_preimage: Vec::new(),
                    creation,
                    market_policy_preimage: Vec::new(),
                    funding_a_policy_commit: era,
                    funding_b_policy_commit: token,
                    funding_policies: Vec::new(),
                    signature,
                },
                deltas,
            )
        };
        let fulfillment = |position: u64| {
            let body = wire::TraderFulfillmentBody::new(
                [0x0E; 32],
                vec![[0x21; 32]],
                vec![wire::AttemptEntry {
                    vault_id: [0x51; 32],
                    attempt: 0,
                }],
                position,
                alg,
                &keys.public_key,
                att_a,
            )
            .expect("a fulfillment body");
            let signature = sign(&derive::fulfillment_signing_digest(&body));
            (body.encode(), signature)
        };

        let unchanged = |signature: Vec<u8>| signature;
        let (setup_body, setup_signature) = setup(5);
        let (other_setup_body, other_setup_signature) = setup(6);
        let (vault_op, vault_deltas) = vault(300, &unchanged);
        let (other_vault_op, other_vault_deltas) = vault(301, &unchanged);
        let (forged_vault_op, _) = vault(300, &forged);
        let (fulfill_body, fulfill_signature) = fulfillment(6);
        let (other_fulfill_body, other_fulfill_signature) = fulfillment(7);
        let fulfill = |body: Vec<u8>, signature: Vec<u8>| Operation::SofiFulfill {
            fulfillment_body: body,
            precommit_id: vec![0x0E; 32],
            signature,
        };
        // Each case: its name, the operation and its deltas, the operation
        // with one carried byte changed and its deltas, and the operation
        // under a changed signature, which is refused.
        type Case = (
            &'static str,
            Operation,
            Vec<BalanceDelta>,
            Operation,
            Vec<BalanceDelta>,
            Operation,
        );
        let cases: Vec<Case> = vec![
            (
                "SofiSetup",
                Operation::SofiSetup {
                    setup_body: setup_body.clone(),
                    signature: setup_signature.clone(),
                },
                Vec::new(),
                Operation::SofiSetup {
                    setup_body: other_setup_body,
                    signature: other_setup_signature,
                },
                Vec::new(),
                Operation::SofiSetup {
                    setup_body,
                    signature: forged(setup_signature),
                },
            ),
            (
                "SofiVaultCreate",
                vault_op,
                vault_deltas.clone(),
                other_vault_op,
                other_vault_deltas,
                forged_vault_op,
            ),
            (
                "SofiFulfill",
                fulfill(fulfill_body.clone(), fulfill_signature.clone()),
                Vec::new(),
                fulfill(other_fulfill_body, other_fulfill_signature),
                Vec::new(),
                fulfill(fulfill_body, forged(fulfill_signature)),
            ),
        ];

        for (name, op, deltas, changed, changed_deltas, refused) in cases {
            let refused_deltas = match &refused {
                Operation::SofiVaultCreate { .. } => vault_deltas.clone(),
                _ => Vec::new(),
            };
            let advanced = |op: Operation, deltas: &[BalanceDelta], what: &str| match head
                .advance(self_loop, devid, op, deltas, None)
            {
                Ok(outcome) => outcome,
                Err(e) => panic!("{name} {what}: {e}"),
            };
            let once = advanced(op.clone(), &deltas, "advances");
            let twice = advanced(op, &deltas, "advances again");
            assert_eq!(
                once.transition_entropy(),
                twice.transition_entropy(),
                "{name}"
            );
            assert_eq!(
                once.new_chain_state.compute_chain_tip(),
                twice.new_chain_state.compute_chain_tip(),
                "{name}"
            );
            assert_eq!(
                once.new_device_state.root(),
                twice.new_device_state.root(),
                "{name}"
            );

            let other = advanced(
                changed,
                &changed_deltas,
                "with a carried byte changed advances",
            );
            assert_ne!(
                once.transition_entropy(),
                other.transition_entropy(),
                "{name}"
            );
            assert_ne!(
                once.new_chain_state.compute_chain_tip(),
                other.new_chain_state.compute_chain_tip(),
                "{name}"
            );
            let Err(..) = head.advance(self_loop, devid, refused, &refused_deltas, None) else {
                panic!("{name} under a changed signature is refused");
            };

            let e = once.transition_entropy();
            let parent = once.new_chain_state.embedded_parent;
            let op_bytes = once.new_chain_state.operation.to_bytes();
            assert_eq!(
                once.new_chain_state.compute_chain_tip(),
                relationship_chain_tip_v2(&self_loop, &parent, &devid, &op_bytes, &e, None),
                "{name}: the tip is the preimage over its entropy"
            );
            let mut e_other = e;
            e_other[0] ^= 0x01;
            let c_pre = compute_precommit(&parent, &op_bytes, &e).expect("C_pre");
            let c_pre_other = compute_precommit(&parent, &op_bytes, &e_other).expect("C_pre");
            assert_ne!(c_pre, c_pre_other, "{name}: C_pre contains the entropy");
            assert_ne!(
                compute_successor_tip(&parent, &op_bytes, &e, &c_pre),
                compute_successor_tip(&parent, &op_bytes, &e_other, &c_pre_other),
                "{name}: the symmetric tip contains the entropy"
            );
        }
    }

    /// A head rebuilt from its persisted tips and other leaves recomputes the
    /// root the live head committed, the tree built once over every leaf, and
    /// is restored. A tip or a leaf left out of the build moves the root, and
    /// restore refuses the head against the stored root.
    #[test]
    fn a_restored_head_recomputes_the_live_root() {
        let mut live = DeviceState::new(devid(0xC1), devid(0xC2), vec![0x01; 32]);
        for b in 0..40u8 {
            live = live
                .relationship_established_by_fixture(devid(b))
                .expect("a new relationship");
        }
        let live = live
            .adopt_token(pc(0xD1))
            .expect("an adoption leaf")
            .open_offline_account(&pc(0xD3), pc(0xD4), 0)
            .expect("an offline account");
        let tips: Vec<([u8; 32], RelChainTip)> = live
            .relationship_keys()
            .iter()
            .map(|k| (*k, live.rel_chain_tip(k).expect("a held tip").clone()))
            .collect();
        let restore = |tips: Vec<([u8; 32], RelChainTip)>,
                       extra: BTreeMap<[u8; 32], [u8; 32]>,
                       accounts: BTreeMap<[u8; 32], OfflineAccount>| {
            DeviceState::restore(
                live.genesis_digest(),
                live.devid(),
                live.public_key().to_vec(),
                live.legacy_anchor(),
                live.balances_snapshot().clone(),
                tips,
                extra,
                accounts,
                None,
                live.root(),
            )
        };
        let refused = |restored: Result<RealizedHead, DsmError>, why: &str| match restored {
            Err(e) => assert!(
                e.to_string().contains("is not the stored root"),
                "{why}: {e}"
            ),
            Ok(head) => panic!("{why}: restored at root {:?}", head.root()),
        };
        let extra = live.extra_leaves_snapshot().clone();
        let accounts = live.offline_accounts().clone();
        assert_eq!(
            restore(tips.clone(), extra.clone(), accounts.clone())
                .expect("the full set of leaves restores")
                .root(),
            live.root()
        );
        let dropped =
            crate::core::bilateral_transaction_manager::compute_smt_key(&live.devid(), &devid(7));
        let fewer: Vec<([u8; 32], RelChainTip)> = tips
            .iter()
            .filter(|(k, _)| *k != dropped)
            .cloned()
            .collect();
        assert_eq!(fewer.len() + 1, tips.len());
        refused(
            restore(fewer, extra.clone(), accounts.clone()),
            "a tip left out of the build moves the root",
        );
        refused(
            restore(tips.clone(), BTreeMap::new(), accounts),
            "an extra leaf left out of the build moves the root",
        );
        refused(
            restore(tips, extra, BTreeMap::new()),
            "an offline account left out of the build moves the root",
        );
    }
}
