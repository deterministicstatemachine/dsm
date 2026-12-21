// SPDX-License-Identifier: Apache-2.0

//! Canonical commit bytes (CCB) — the production encoder.
//!
//! Implements `docs/papers/ccb-object-registry.md`. The registry is the
//! authority; this module is an implementation of it, written from that text
//! rather than the other way round. If the two disagree, the registry is right.
//!
//! ## Scope
//!
//! The transitive encoding closure of `c_n` (`state`):
//!
//! | Class | Object |
//! |---|---|
//! | `0x0001` | `VaultStateV2` |
//! | `0x0002` | `StorageSet` |
//! | `0x0004` | `EncumbranceClaim` |
//! | `0x0005` | `EncumbranceSet` |
//! | `0x0007` | `MarketPolicy` |
//! | `0x0009` | `ReleasePolicy` |
//! | `0x000A` | `FeePolicy` |
//!
//! Every one of them ships against a field table the registry defines; a
//! class the registry has not defined has no encoder here, and
//! [`declared_unencoded`] keeps it that way structurally rather than by
//! convention.
//!
//! ## Decoders are strict, and the conformance parser stays independent
//!
//! CCB is not self-describing: structure comes from `(object_class,
//! schema_version)` plus the registry, never from the byte stream. The
//! decoders in `decode` rebuild objects through the same validating
//! constructors the encoders use and refuse burned schemas, trailing bytes
//! and misordered sets; they are consumers, not checks. The conformance
//! tests parse and encode with an independent implementation written from
//! the registry text, which is what makes them evidence.

use blake3::Hasher;

use crate::common::domain_tags::{
    TAG_DSM_STORAGE_SET, TAG_DSM_VAULT_STATE, TAG_DSM_VAULT_STATE_PARENT_GENESIS_V2,
    TAG_DSM_DLV_POLICY_DIGEST,
};
use crate::crypto::blake3::dsm_domain_hasher;

pub mod decode;
pub mod devtree;
pub mod genesis;
pub mod state;

#[cfg(test)]
mod every_class_tests;

pub use decode::{
    decode_delegation, decode_genesis_params, decode_transition, decode_vault_state, DecodeError,
};
pub use devtree::{
    delegation_genesis_sentinel, role, transition_genesis_sentinel, DeviceTreeRootTransition,
    RootProgressionDelegation,
};
pub use genesis::{genesis_v3_commitment, sigalg, GenesisParamsV3};
pub use state::{
    EncumbranceClaim, EncumbranceSet, FeePolicy, MarketPolicy, ReleasePolicy, StorageSetEntry,
    StorageSetMembers, VaultStateV2,
};

/// Object-class discriminants, from the single namespace of registry §3.
///
/// Frozen on first ship per §2.7: never recycled, never renumbered. `0x0003`
/// is burned — it was briefly a `StorageMemberId` class before §5.2 settled
/// that member ids are bare length-prefixed bytes with no envelope.
pub mod class {
    pub const VAULT_STATE_V2: u16 = 0x0001;
    pub const STORAGE_SET: u16 = 0x0002;
    pub const ENCUMBRANCE_CLAIM: u16 = 0x0004;
    pub const ENCUMBRANCE_SET: u16 = 0x0005;
    pub const MARKET_POLICY: u16 = 0x0007;
    pub const RELEASE_POLICY: u16 = 0x0009;
    pub const FEE_POLICY: u16 = 0x000A;
    /// Substrate class — the Genesis v3 parameter set (registry §5.15).
    pub const GENESIS_PARAMS_V3: u16 = 0x0018;
    /// Substrate class — GRK-signed root-progression delegation (§5.16).
    pub const ROOT_PROGRESSION_DELEGATION: u16 = 0x0019;
    /// Substrate class — delegate-signed Device Tree root transition (§5.17).
    pub const DEVICE_TREE_ROOT_TRANSITION: u16 = 0x001A;

    // ── Online economic root `R_econ` ───────────────────────────────────
    //
    // Encoders live in `crate::economic`, not in this module: `ccb` is the
    // transitive encoding closure of `c_n`, and none of these are reachable
    // from a `VaultStateV2`. The DISCRIMINANTS live here because §3 is a
    // single namespace — a class number allocated in a second place is a
    // class number allocated twice.

    /// The signed body of an economic root claim.
    pub const ECONOMIC_ROOT_CLAIM_BODY: u16 = 0x001B;
    /// The manifest an economic root claim names, and the only edge from a
    /// claim into its evidence DAG.
    pub const ECONOMIC_ADMISSION_MANIFEST: u16 = 0x001C;
    /// One leaf's pre-state, post-state and 256 siblings.
    pub const ECONOMIC_LEAF_MUTATION: u16 = 0x001E;

    // Leaf-state classes. The class is what says which key derivation
    // applies, so a mutation cannot claim a balance state at a reserve key.
    pub const ECONOMIC_BALANCE_STATE: u16 = 0x001F;
    pub const ECONOMIC_CONSUMED_SOURCE_STATE: u16 = 0x0022;

    /// A complete pre-root → post-root economic transition, carrying its
    /// mutations and its inline credit sources.
    pub const ECONOMIC_TRANSITION_WITNESS: u16 = 0x001D;

    // Credit-provenance classes. Eight arms, closed: a credit that names none
    // of them is unfunded, and there is deliberately no `Custom`. All are
    // schema 1 EXCEPT `0x0026`/`0x0027`, whose schema 1 is BURNED (3.6, owner
    // ruling 2026-08-28) — schema 2 adds the peer economic-position locator
    // (`owner_economic_position` / `trader_economic_position`), untrusted,
    // never authority.
    pub const CREDIT_SOURCE_VALIDATED_PEER_DEBIT: u16 = 0x0025;

    /// The recipient credit of a native reserve release (Part IX §51): one
    /// generation of the network's ONE ERA reserve lineage, released leader
    /// first to the recipient the release names. Scoped to one network
    /// through its `reserve_id`. Replaces the burned `0x0030` ticket credit.
    pub const CREDIT_SOURCE_NATIVE_RESERVE_RELEASE: u16 = 0x005D;
    /// `0x005F` — the creator's credit of a native token's whole genesis
    /// supply, released in the transition that creates the token
    /// (`ReleaseRule::AllAtCreation`, SoFi §51).
    pub const CREDIT_SOURCE_GENESIS_RELEASE: u16 = 0x005F;
    /// `0x0075` — the online credit of an offline unload, funded by the equal
    /// debit of the device's own offline account that the verified unload
    /// body proves. Valid only on an unload boundary; consumed exactly once.
    pub const CREDIT_SOURCE_OFFLINE_BOUNDARY_DEBIT: u16 = 0x0075;

    // ── Offline boundaries ──────────────────────────────────────────────
    //
    // A load moves value from the online balance into the device's offline
    // account; an unload moves it back. Each is the substrate of its
    // economic admission: the body states the device root and the offline
    // account it starts from, and its paths; Core folds both trees from it.
    /// `0x002A` — an offline load boundary body.
    pub const OFFLINE_LOAD_BOUNDARY_BODY: u16 = 0x002A;
    /// `0x002B` — an offline unload boundary body.
    pub const OFFLINE_UNLOAD_BOUNDARY_BODY: u16 = 0x002B;
    /// `0x002C` — an offline settlement body: a receiver's admission of value
    /// it received offline, funded by the payer's spend that is final at the
    /// payer's origin cell (DSM Amendment A39). Promoted from reserved (`OFFLINE_SPEND_STEP_EVIDENCE`)
    /// with its field table.
    pub const OFFLINE_SETTLEMENT_BODY: u16 = 0x002C;

    // ── SoFi v8: the unilateral trader operation ────────────────────────
    //
    // `TraderPrecommit P → DLVPolicyFulfillment G_1 … G_n → TraderFulfillment
    // F`. Encoders and the normative field tables live in `crate::sofi::wire`;
    // the discriminants live here because §3 is a single namespace. Unions
    // follow the house rule: the nested object's envelope IS the
    // discriminant, so every variant is its own class.

    /// `SofiSetupBody` — the relationship setup claim (F1).
    pub const SOFI_SETUP_BODY: u16 = 0x0036;
    /// `TraderPrecommitBody` `P` — signed, non-economic (F2 stage 1).
    pub const SOFI_TRADER_PRECOMMIT_BODY: u16 = 0x0037;
    /// `DlvPolicyFulfillmentBody` `G_j` — deterministic policy-fulfillment
    /// witness identity, no issuer (F2 stage 2).
    pub const SOFI_DLV_POLICY_FULFILLMENT_BODY: u16 = 0x0038;
    /// `TraderFulfillmentBody` `F` — the exercise when registered (F2 stage 3).
    pub const SOFI_TRADER_FULFILLMENT_BODY: u16 = 0x0039;
    /// `SofiResolutionClaim` `C_q` — the outcome-independent conditional
    /// position installed with F.
    pub const SOFI_RESOLUTION_CLAIM: u16 = 0x003A;
    /// `ParentClaimRef` variant: an exact single-root economic claim.
    pub const SOFI_PARENT_SINGLE_ROOT_CLAIM: u16 = 0x003B;
    /// `ParentClaimRef` variant: a conditional SoFi position by `FulfillmentId`.
    pub const SOFI_PARENT_CONDITIONAL_CLAIM: u16 = 0x003C;
    /// `ValidationRef` variant: a content-addressed immutable object.
    pub const SOFI_REF_CONTENT_ADDR: u16 = 0x003D;
    /// `ValidationRef` variant: an exact single-root economic claim.
    pub const SOFI_REF_SINGLE_ROOT_CLAIM: u16 = 0x003E;
    /// `ValidationRef` variant: a conditional position at `(G, DevID, p)`.
    pub const SOFI_REF_CONDITIONAL_CLAIM: u16 = 0x003F;
    /// `ValidationRef` variant: a relationship setup by `ρ`.
    pub const SOFI_REF_SETUP: u16 = 0x0040;
    /// `𝒞_E^pre` — the canonical pre-E validation closure index (lives in `B°`).
    pub const SOFI_PRE_E_CLOSURE_INDEX: u16 = 0x0041;
    /// `Γ` — the canonical route-leg set folded into a route E.
    pub const SOFI_ROUTE_LEG_SET: u16 = 0x004A;

    // ── The DLV tree, the cores, B° and vault genesis (E1b-2) ───────────
    //
    // P15-4, P15-6, P15-7, P15-8, P15-11 and P15-12. Unions follow the house
    // rule: the nested envelope IS the discriminant, so B°'s two branches,
    // `X_route`'s two branches, the owner authority's two branches and the
    // three core-entry kinds are each their own class.

    /// A vault's own state leaf in its DLV tree (`V_n`).
    pub const SOFI_VAULT_STATE_LEAF: u16 = 0x004B;
    /// A trader's relationship leaf in a vault's DLV tree.
    pub const SOFI_VAULT_RELATIONSHIP_LEAF: u16 = 0x004C;
    /// A trader's relationship leaf in its OWN economic tree (`R_econ`).
    pub const SOFI_TRADER_RELATIONSHIP_LEAF: u16 = 0x004D;
    /// Core entry: a leaf mutated from `pre` to `post`.
    pub const SOFI_CORE_ENTRY_MUTATION: u16 = 0x004E;
    /// Core entry: a leaf read, not written.
    pub const SOFI_CORE_ENTRY_READ: u16 = 0x004F;
    /// Core entry: a relationship leaf whose post is filled by BindExt.
    pub const SOFI_CORE_ENTRY_RELATIONSHIP: u16 = 0x0050;
    /// `T°` — the trader core, scoped to `(G, DevID, q)`.
    pub const SOFI_TRADER_CORE: u16 = 0x0051;
    /// `V°_j` — one vault's core, carrying the trader marker.
    pub const SOFI_DLV_CORE: u16 = 0x0052;
    /// `B°` branch: a swap over one or more hops.
    pub const SOFI_SETTLEMENT_SWAP: u16 = 0x0053;
    /// `B°` branch: a full close of one vault.
    pub const SOFI_SETTLEMENT_CLOSE: u16 = 0x0054;
    /// Owner authority: the vault's origin device. The only live branch.
    pub const SOFI_OWNER_AUTHORITY_ORIGIN: u16 = 0x0055;
    /// Owner authority: a DSM succession successor. Encodable, and ALWAYS
    /// refused by semantic validation until DSM succession is activated.
    pub const SOFI_OWNER_AUTHORITY_DSM_SUCCESSOR: u16 = 0x0056;
    /// `X_route` preimage branch: swap hops.
    pub const SOFI_ROUTE_DIGEST_SWAP: u16 = 0x0057;
    /// `X_route` preimage branch: a close.
    pub const SOFI_ROUTE_DIGEST_CLOSE: u16 = 0x0058;
    /// `P(E)` — the canonical settlement preimage.
    pub const SOFI_SETTLEMENT_PREIMAGE: u16 = 0x0059;
    /// `VaultGenesisPreimage` — what `GenesisAccepted` validates against.
    pub const SOFI_VAULT_GENESIS_PREIMAGE: u16 = 0x005A;
    /// `VaultCreation` — the owner's insert-only creation record at `p_create`.
    pub const SOFI_VAULT_CREATION: u16 = 0x005B;
    /// `SignedSofiObject` — the transport envelope that carries a canonical
    /// SoFi body together with the trader's signature over it.
    ///
    /// The frozen body classes (`SOFI_TRADER_PRECOMMIT_BODY`,
    /// `SOFI_TRADER_FULFILLMENT_BODY`) encode a body and nothing else, so a
    /// signed `P` or `F` had no carrier: a member checks "signature + key
    /// binding" at ingress and any relayer may publish, which means the
    /// signature has to travel and be stored WITH the body.
    ///
    /// **The envelope authenticates a body; it never redefines one.** The
    /// protocol identity of `P` and `F` stays `H(… ‖ CCB(body))` over the
    /// canonical body, so a different valid signature encoding over the same
    /// body is the same object, not a second one.
    pub const SOFI_SIGNED_OBJECT: u16 = 0x005C;
    /// The exercise (Section 17.5, rebuild step R11): the value written to
    /// every successor key of a route — the signed envelope of `F`, `P`'s
    /// canonical body (SoFi Amendment S40), `P(E)`, every `G_j` in leg order, and every
    /// object `𝒞_E^pre` references. It proves itself from its own bytes and
    /// state the reader already holds, and names its own attempt, so it
    /// cannot count at another key. `0x005D` is the native-reserve credit
    /// source (R4), which is why this is `0x005E`.
    pub const SOFI_EXERCISE: u16 = 0x005E;
    /// `0x0060` — the creator's insert-only record that a native token was
    /// created on its lineage (SoFi Amendment S8). Presence under a validated
    /// root proves the creation, and a second creation of the same policy
    /// commit on that lineage cannot insert it again.
    pub const ECONOMIC_TOKEN_CREATION_STATE: u16 = 0x0060;
    /// `0x0061` — a trader's balance of one token before a trade (SoFi
    /// Amendment S12). `T°` states that balance only by the hash of its leaf,
    /// so the exercise carries the value as this object, named in
    /// `𝒞_E^pre` and accepted only because it hashes to the leaf the core
    /// states.
    pub const SOFI_TRADER_PRE_BALANCE: u16 = 0x0061;
    /// `0x0063` — an escrow vault's terms (SoFi Amendment S21): the held
    /// token, the external commitment `Y`, and the branches, each an outcome,
    /// the exact signer set that decides it, and the identity it pays. The
    /// three policy slots of an escrow vault's state name this object.
    pub const ESCROW_TERMS: u16 = 0x0063;
    /// `0x0064` — a verdict on an external commitment (SoFi Amendment S21):
    /// `Y`, the outcome table, the outcome, and its signers' signatures over
    /// the statement for the verdict cell. It occupies the cell only when it
    /// proves its own authority from these bytes.
    pub const ESCROW_VERDICT: u16 = 0x0064;
    /// `B°`, the Release branch (SoFi Amendment S21): an escrow vault's whole
    /// amount to the recipient of the branch whose outcome the canonical
    /// verdict names.
    pub const SOFI_SETTLEMENT_RELEASE: u16 = 0x0065;
    /// `X_route` preimage branch: a release.
    pub const SOFI_ROUTE_DIGEST_RELEASE: u16 = 0x0066;
    /// `0x0067` — a computed escrow vault's terms (SoFi Amendment S22): the
    /// held token, `Y`, the computed table (the program hash, the setup
    /// digest and one session key per side) and the three branches
    /// `a-wins`, `b-wins`, `void` with their recipients. The class of the
    /// object an escrow vault's slots name decides its kind.
    pub const ESCROW_COMPUTED_TERMS: u16 = 0x0067;
    /// `0x0068` — one entry of a match transcript (SoFi Amendment S22): its
    /// index, its side, and a Commit, a Reveal or a Resign. Its canonical
    /// bytes are what the head chain hashes; it carries no signature.
    pub const ESCROW_TRANSCRIPT_ENTRY: u16 = 0x0068;
    /// `0x0069` — a transcript occupying a match cell (SoFi Amendment S22):
    /// `Y`, the table, the setup, the entries and each side's signature over
    /// the head of its last entry. It occupies the cell only when it proves
    /// the outcome from these bytes.
    pub const ESCROW_TRANSCRIPT_OUTCOME: u16 = 0x0069;
    /// `0x006A` — two different heads one session key signed at one index
    /// (SoFi Amendment S22): an occupant of the match cell for the other
    /// side.
    pub const ESCROW_EQUIVOCATION_PROOF: u16 = 0x006A;
    /// `0x006B` — a Start (side B) or a Withdraw (side A) at a match's start
    /// cell (SoFi Amendment S22).
    pub const ESCROW_MATCH_START: u16 = 0x006B;
    /// `0x006C` — a shared lineage's genesis (SoFi Amendment S23).
    pub const SHARED_LINEAGE_GENESIS: u16 = 0x006C;
    /// `0x006D` — a shared lineage's generation (SoFi Amendment S23).
    pub const SHARED_LINEAGE_GENERATION: u16 = 0x006D;
    /// `0x006E` — a generation hint, discovery only (SoFi Amendment S23).
    pub const SHARED_LINEAGE_GENERATION_HINT: u16 = 0x006E;
    /// `0x006F` — a 32-generation checkpoint, discovery only (SoFi
    /// Amendment S23).
    pub const SHARED_LINEAGE_CHECKPOINT: u16 = 0x006F;
    /// `0x0070` — a segment's read plan, discovery only (SoFi Amendment
    /// S23).
    pub const SHARED_LINEAGE_TRANSITION_BUNDLE: u16 = 0x0070;
    /// `0x0072` — a vault's state leaf and one trader's relationship proof
    /// under one of the vault's roots: a device's record of its own witness.
    pub const SOFI_VAULT_FRONTIER_WITNESS: u16 = 0x0072;
    /// `0x0077` — a write at an application cell (DSM Amendment A35): the
    /// application, the name it gives the cell, the writer set, the payload
    /// and one writer's signature. It occupies the cell only when it proves
    /// its own authority from these bytes; the payload means nothing here.
    pub const APP_CELL_WRITE: u16 = 0x0077;
    /// `0x0078` — a write at an offline origin cell (DSM Amendment A39
    /// draft): one step of an offline account as its owner's board signed
    /// it, with the owner's online key, device and the anchor material its
    /// bundle `B` recomputes from. It occupies the cell of the root the step
    /// starts from only when it proves that from these bytes and folds.
    pub const OFFLINE_ORIGIN_WRITE: u16 = 0x0078;
    /// `0x0079` — a boundary's departure at an offline origin cell (DSM
    /// Amendment A39): a load or an unload its account's board
    /// signed, with no steps carried, and the owner's genesis, online key and
    /// device. It occupies the cell of the root the boundary starts from only
    /// when the boundary folds there and its board signed it.
    pub const OFFLINE_ORIGIN_DEPARTURE: u16 = 0x0079;
    /// `0x007A` — what occupies `K_root(q)` (SoFi Amendment S40): the
    /// trader's signed `F` and the canonical `P` it names. `C_q` is
    /// `derive::resolution_claim(P, F)`, derived from these bytes; the one
    /// signature is `F`'s, which fixes `P` by `PrecommitId` and, under a key
    /// whose `AttA` derives the device, proves authority for the cell.
    pub const SOFI_AUTHORIZED_RESOLUTION_CLAIM: u16 = 0x007A;
}

/// Discriminants **allocated but not encodable** — see [`class`] for the ones
/// that are.
///
/// Allocation buys exactly one thing: the number cannot be handed out twice.
/// It confers no wire format. These classes have no field table, therefore no
/// canonical bytes, therefore nothing to hash-address, nest or sign. A
/// `0x001D` "witness" assembled by a caller today would be that caller's
/// struct layout, not the protocol's — and once something hash-addresses it,
/// the layout is burned by accident rather than by decision. That inversion is
/// what this module's header refuses, and reservation is how the refusal is
/// made structural instead of advisory.
///
/// They live in a **separate module from [`class`] on purpose**. A
/// [`CcbObject`] impl needs a `CLASS` constant, so writing an encoder for one
/// of these requires physically moving the constant into `class` — a
/// deliberate, reviewable diff that arrives with the field table that earns
/// it. Reaching into `reserved` from a `CcbObject` impl is caught by
/// `reserved_classes_have_no_encoder`.
pub mod reserved {
    pub const OFFLINE_BRANCH_EVIDENCE: u16 = 0x002D;
    pub const PORTABLE_ANCHOR_ENROLLMENT_BODY: u16 = 0x002E;
    pub const PORTABLE_HARDWARE_ENROLLMENT_BODY: u16 = 0x002F;

    /// Every reserved discriminant, so the set can be asserted against rather
    /// than restated.
    pub const ALL: &[u16] = &[
        OFFLINE_BRANCH_EVIDENCE,
        PORTABLE_ANCHOR_ENROLLMENT_BODY,
        PORTABLE_HARDWARE_ENROLLMENT_BODY,
    ];

    /// Whether a discriminant is allocated with no encoder. Never true for a
    /// live object's own `CLASS`, which [`super::CcbObject`] supplies.
    pub fn is_reserved(object_class: u16) -> bool {
        ALL.contains(&object_class)
    }
}

/// Discriminants the registry DEFINES (or names as blocked) that this crate
/// does not encode — the namespace-enforcement gap 2c-A assigned to 2c-C and
/// 2c-A.1 ruling 11 closes here.
///
/// Same discipline as [`reserved`]: a `CcbObject` impl cannot name one of
/// these without moving the constant into [`class`], which is a reviewable
/// diff arriving with the encoder that earns it. `0x0032` was here while it
/// was claimed prose; amendment 2c-D gave it a field table and this change is
/// the encoder that earns it, so it has moved to [`class`].
pub mod declared_unencoded {
    /// §6 partial table; only `0x0008` blocks it.
    pub const FULFILLMENT_MECHANISM: u16 = 0x0006;
    /// §5.6.
    pub const MARKET_BOUNDS: u16 = 0x0008;
    /// Blocked — §6.
    pub const TRADE_DIGEST: u16 = 0x0012;
    /// §5.8.
    pub const REFERENCE_WINDOW: u16 = 0x0013;
    /// SoFi §36's `PolicyFulfillmentAuxRef`, a content-addressed auxiliary
    /// evidence candidate's reference. The auxiliary-candidate mechanism is
    /// out of beta (owner, 2026-09-23, the rest of G8), so it has no encoder;
    /// the class stays one no pre-E closure may name, since auxiliary
    /// evidence depends on E.
    pub const SOFI_POLICY_FULFILLMENT_AUX_REF: u16 = 0x0042;
    pub const ALL: &[u16] = &[
        FULFILLMENT_MECHANISM,
        MARKET_BOUNDS,
        TRADE_DIGEST,
        REFERENCE_WINDOW,
        SOFI_POLICY_FULFILLMENT_AUX_REF,
    ];

    pub fn is_declared_unencoded(object_class: u16) -> bool {
        ALL.contains(&object_class)
    }
}

/// Class numbers the registry BURNED outright — never re-assigned, never
/// encoded at any schema.
pub mod burned_class {
    /// Briefly a `StorageMemberId` class before §5.2 settled that member ids
    /// are bare length-prefixed bytes.
    pub const STORAGE_MEMBER_ID: u16 = 0x0003;
    /// `ExternalCommitmentBody` — §6a finding 3.
    pub const EXTERNAL_COMMITMENT_BODY: u16 = 0x0014;
    /// `RouteSet` `R` — burned by amendment 2c-F R1. The shipped `X` commits
    /// one signed route, never a set of alternatives, so nothing encodes `R`
    /// at any schema; schema 2 never shipped an encoder.
    pub const ROUTE_SET: u16 = 0x000C;
    /// `RouteCommitmentBody` `Q` — burned by amendment 2c-F R1. `X` is
    /// `H_dom(DSM/ext, RC*)` over the signed RouteCommit carried inside `B`
    /// (registry §2.10), so no separate `Q` object exists; schema 2 never
    /// shipped an encoder.
    pub const ROUTE_COMMITMENT_BODY: u16 = 0x0017;
    /// The SoFi resolution-record family and the route-outcome cell values,
    /// `0x0043` to `0x0049` — burned by the demolition. Every fact they
    /// carried is derived by Core from raw member reads, so no stored record
    /// can be an authority for it.
    pub const SOFI_RECORD_FULFILLMENT_REGISTERED: u16 = 0x0043;
    pub const SOFI_RECORD_SUCCESSOR_DEAD: u16 = 0x0044;
    pub const SOFI_RECORD_SUCCESSOR_FINAL: u16 = 0x0045;
    pub const SOFI_RECORD_OUTCOME_COMPLETE: u16 = 0x0046;
    pub const SOFI_RECORD_OUTCOME_ABORT: u16 = 0x0047;
    pub const SOFI_OUTCOME_CELL_COMPLETE: u16 = 0x0048;
    pub const SOFI_OUTCOME_CELL_ABORT: u16 = 0x0049;
    /// The old market's credit sources — a vault reserve consumed by a settle,
    /// a route-wide reserve consumption, and the settlement payment a vault
    /// owner received — burned with the QuorumBind settlement they funded.
    pub const CREDIT_SOURCE_DLV_RESERVE_CONSUMPTION: u16 = 0x0026;
    pub const CREDIT_SOURCE_VALIDATED_DLV_SETTLEMENT_PAYMENT: u16 = 0x0027;
    pub const CREDIT_SOURCE_DLV_ROUTE_RESERVE_CONSUMPTION: u16 = 0x0035;
    /// The recipient credit of a consumed ERA faucet ticket — burned by
    /// rebuild step R4 with the ticket universe it named. ERA leaves the
    /// network's one native reserve by release (`0x005D`), never by ticket.
    pub const CREDIT_SOURCE_VALIDATED_FAUCET_DISTRIBUTION: u16 = 0x0030;
    /// A credit funded by a debit in the same transition — produced only by
    /// the old settle write set, burned with it.
    pub const CREDIT_SOURCE_SAME_TRANSITION_MOVE: u16 = 0x0024;
    /// The verified offline re-entry credit — never produced by any path.
    /// Offline value is the device's designated offline accounting; moving it
    /// back to the online balance is a state change in the device's own
    /// transition, with no credit source and no cost (owner, 2026-09-23).
    pub const CREDIT_SOURCE_VERIFIED_OFFLINE_REENTRY: u16 = 0x0028;
    /// The authorized-issuance credit and the issuance authorization it
    /// resolved against: a policy's signer set authorizing new units. There
    /// is no minting after genesis and the signer set never authorizes
    /// issuance (SoFi §48, §54; owner, 2026-09-23). A token's supply is
    /// released at creation (`0x005F`) or from a reserve (`0x005D`).
    pub const CREDIT_SOURCE_AUTHORIZED_ISSUANCE: u16 = 0x0023;
    pub const ISSUANCE_AUTHORIZATION_BODY: u16 = 0x0029;
    /// The old market's leaf states — a vault reserve leg, a settlement
    /// receipt and the bundle acceptance — and the trader acceptance and
    /// receipt objects that certified them. Burned with the QuorumBind
    /// settlement they recorded.
    pub const ECONOMIC_VAULT_RESERVE_STATE: u16 = 0x0020;
    pub const ECONOMIC_SETTLEMENT_RECEIPT_STATE: u16 = 0x0021;
    pub const ECONOMIC_BUNDLE_ACCEPTANCE_STATE: u16 = 0x0032;
    pub const TRADER_ACCEPTANCE: u16 = 0x0011;
    pub const SOFI_RECEIPT: u16 = 0x0034;
    /// The old market's settlement bundle and everything it nested — the
    /// trade intent, route, allocations, successor evidence, market terms,
    /// consumed transition and proof material. Burned with the QuorumBind
    /// settlement they described.
    pub const TRADE_INTENT: u16 = 0x000B;
    pub const ROUTE: u16 = 0x000D;
    pub const SETTLEMENT_BUNDLE: u16 = 0x000E;
    pub const CONSUMED_DLV_TRANSITION: u16 = 0x000F;
    pub const DLV_PROOF_MATERIAL: u16 = 0x0010;
    pub const ALLOCATION: u16 = 0x0015;
    pub const ALLOCATION_BUNDLE: u16 = 0x0016;
    pub const DSM_SUCCESSOR_EVIDENCE: u16 = 0x0031;
    pub const MARKET_TERMS: u16 = 0x0033;
    /// `C_q` signed on its own (SoFi Amendment S20). Amendment S40 makes
    /// `F`'s signature the one authorization of a trade, and `K_root(q)`
    /// holds `F` and `P` (`0x007A`); a separately signed `C_q` is nothing
    /// anywhere.
    pub const SOFI_SIGNED_RESOLUTION_CLAIM: u16 = 0x0062;

    pub const ALL: &[u16] = &[
        SOFI_SIGNED_RESOLUTION_CLAIM,
        STORAGE_MEMBER_ID,
        EXTERNAL_COMMITMENT_BODY,
        ROUTE_SET,
        ROUTE_COMMITMENT_BODY,
        SOFI_RECORD_FULFILLMENT_REGISTERED,
        SOFI_RECORD_SUCCESSOR_DEAD,
        SOFI_RECORD_SUCCESSOR_FINAL,
        SOFI_RECORD_OUTCOME_COMPLETE,
        SOFI_RECORD_OUTCOME_ABORT,
        SOFI_OUTCOME_CELL_COMPLETE,
        SOFI_OUTCOME_CELL_ABORT,
        CREDIT_SOURCE_DLV_RESERVE_CONSUMPTION,
        CREDIT_SOURCE_VALIDATED_DLV_SETTLEMENT_PAYMENT,
        CREDIT_SOURCE_DLV_ROUTE_RESERVE_CONSUMPTION,
        CREDIT_SOURCE_VALIDATED_FAUCET_DISTRIBUTION,
        CREDIT_SOURCE_SAME_TRANSITION_MOVE,
        ECONOMIC_VAULT_RESERVE_STATE,
        ECONOMIC_SETTLEMENT_RECEIPT_STATE,
        ECONOMIC_BUNDLE_ACCEPTANCE_STATE,
        TRADER_ACCEPTANCE,
        SOFI_RECEIPT,
        TRADE_INTENT,
        ROUTE,
        SETTLEMENT_BUNDLE,
        CONSUMED_DLV_TRANSITION,
        DLV_PROOF_MATERIAL,
        ALLOCATION,
        ALLOCATION_BUNDLE,
        DSM_SUCCESSOR_EVIDENCE,
        MARKET_TERMS,
        CREDIT_SOURCE_VERIFIED_OFFLINE_REENTRY,
        CREDIT_SOURCE_AUTHORIZED_ISSUANCE,
        ISSUANCE_AUTHORIZATION_BODY,
    ];

    pub fn is_burned_class(object_class: u16) -> bool {
        ALL.contains(&object_class)
    }
}

/// Live schema versions, and the ones the state-identity cut burned.
///
/// A burned `(class, schema)` pair is recorded so its number is never
/// re-assigned. **Nothing decodes or emits one.** There is no fallback, no
/// dual-read and no upgrade path: a clean reprovision means no old-format
/// state is valid, so there is nothing to migrate from.
pub mod schema {
    /// `(class, schema)` pairs retired by the cut, in registry order.
    ///
    /// `0x0001` retires **two**. Schema 2 defined field 13 but nested
    /// `0x0002` and `0x0005` at schema 1, and §2.7 nests by complete CCB
    /// including the nested schema version — so its bytes differ from schema
    /// 3's even though the field *list* is identical. That is exactly the
    /// silent divergence §2.8 exists to prevent, and it is why a bump
    /// propagates upward through every enclosing object.
    pub const BURNED: &[(u16, u16)] = &[
        // Schema 1 of the offline boundary bodies carried no ancestry: nothing
        // tied the account a boundary started from to the one the boundary
        // before it left, nor named the anchor its bundle commits. Schema 2
        // carries both, and the spends since the last boundary.
        (super::class::OFFLINE_LOAD_BOUNDARY_BODY, 1),
        (super::class::OFFLINE_UNLOAD_BOUNDARY_BODY, 1),
        // Schema 2's ancestry was a chain of spends only. Schema 3 (owner,
        // 2026-11-07: an offline payment needs a board on both sides) types
        // each step, so an account also moves by its board's receive commits
        // and by the unload of what it received.
        (super::class::OFFLINE_LOAD_BOUNDARY_BODY, 2),
        (super::class::OFFLINE_UNLOAD_BOUNDARY_BODY, 2),
        // Schema 3 named an account's opening by its frontier alone, so a
        // first boundary was taken to start at counter 0. Schema 4 also names
        // the counter it opened at, so an account reopened at a board's
        // counter starts there (owner, 2026-11-15: "Change Core tonight").
        (super::class::OFFLINE_LOAD_BOUNDARY_BODY, 3),
        (super::class::OFFLINE_UNLOAD_BOUNDARY_BODY, 3),
        // Schema 1 of the offline settlement did not carry the transfer its
        // payment was, so it named its recipient by device id alone. Schema 2
        // carries it, re-hashed to the payload the anchor signed (SA-133).
        (super::class::OFFLINE_SETTLEMENT_BODY, 1),
        // Schema 1 of the computed-escrow objects nested a table with no start
        // commitments, so nothing fixed either side's start entropy at lock and
        // a program's randomness was chosen by whoever supplied a key second.
        // Schema 2 commits both in the table, and the Start and the transcript
        // outcome open them (SoFi Amendment S33, SA-140).
        (super::class::ESCROW_COMPUTED_TERMS, 1),
        (super::class::ESCROW_TRANSCRIPT_OUTCOME, 1),
        (super::class::ESCROW_EQUIVOCATION_PROOF, 1),
        (super::class::ESCROW_MATCH_START, 1),
        // Schema 2 of the exercise carried `P` in a signed envelope and the
        // trader's separately signed `C_q`. Schema 3 (SoFi Amendment S40)
        // carries `P`'s canonical body and no `C_q`: `F`'s signature is the
        // one authorization, and `K_root(q)`'s value is derived from `F`
        // and `P`.
        (super::class::SOFI_EXERCISE, 2),
        // Schema 1 had no arm for an offline unload's credit, so an unload
        // could not be witnessed at all. Schema 2 adds `0x0075`; the source
        // sequence of schema 1 bytes is not that of schema 2.
        (super::class::ECONOMIC_TRANSITION_WITNESS, 1),
        // Schema 2 of the economic root claim named no parent: its signature
        // covered the position and the root it installed, never the claim
        // before it. Schema 3 adds field 10, `parent_claim_ref`, the entry
        // digest of the exact claim holding the predecessor's root cell, so
        // each signature covers every earlier claim (CLAUDE.md, section 3).
        (super::class::ECONOMIC_ROOT_CLAIM_BODY, 2),
        // Schema 1 of a conditional parent reference named the fulfillment by
        // its body's id alone, which leaves out its signature. Schema 2 adds
        // the entry digest of the exact root-cell value, `F` signed and `P`
        // (DSM Amendment A48).
        (super::class::SOFI_PARENT_CONDITIONAL_CLAIM, 1),
        (super::class::VAULT_STATE_V2, 1),
        (super::class::VAULT_STATE_V2, 2),
        // Schema 3 nested `0x0002` at schema 2, i.e. a storage set of bare
        // member ids. The register-incarnation cut makes field 14 a set of
        // `(member_id, register_incarnation_id)` pairs, and §2.7 nests by
        // complete CCB — so the enclosing bytes differ even though the field
        // list did not move.
        (super::class::VAULT_STATE_V2, 3),
        (super::class::STORAGE_SET, 1),
        // A set of bare member ids says only WHICH NODES a vault trusts. A
        // member that rebuilt its register still satisfied it, which is the
        // ambiguity schema 3 removes.
        (super::class::STORAGE_SET, 2),
        (super::class::ENCUMBRANCE_CLAIM, 1),
        (super::class::ENCUMBRANCE_SET, 1),
        // `RouteSet` and `RouteCommitmentBody` schema 1 stay recorded (2c-A.1
        // ruling 10); 2c-F R1 burned both classes outright, and the node cut
        // burned the rest of the settlement family with them.
        (super::burned_class::ROUTE_SET, 1),
        (super::burned_class::ROUTE_COMMITMENT_BODY, 1),
        // The ticket credit: its coordinate space (800M write-once tickets)
        // went with the faucet register. A credit naming it is unfunded.
        (
            super::burned_class::CREDIT_SOURCE_VALIDATED_FAUCET_DISTRIBUTION,
            1,
        ),
    ];

    /// Whether a `(class, schema)` pair is retired. Never true for a live
    /// object's own `SCHEMA`, which [`super::CcbObject`] supplies.
    pub fn is_burned(object_class: u16, schema_version: u16) -> bool {
        BURNED.contains(&(object_class, schema_version))
    }
}

/// A class whose canonical bytes this module emits.
///
/// The class and schema are **associated constants, not parameters**. That is
/// the whole point: a call site cannot pass the wrong schema, because it never
/// passes one. When a nested object's schema moves, every enclosing object's
/// envelope follows from its own constant and the change cannot be applied to
/// some call sites and missed at others.
pub trait CcbObject {
    /// Object-class discriminant from the single namespace of registry §3.
    const CLASS: u16;
    /// The one live schema version for that class.
    const SCHEMA: u16;
}

/// The beta families. Each is the only admissible member of its class at
/// `family_version = 1`.
pub mod family {
    /// Constant-product, exact-input market predicate.
    pub const CONSTANT_PRODUCT_EXACT_INPUT: u16 = 0x0001;
    /// Owner-local full close: both legs to zero, vault retired.
    pub const OWNER_LOCAL_FULL_CLOSE: u16 = 0x0001;
    pub const BETA_VERSION: u16 = 1;
}

/// The fixed denominator of the beta fee rational, per §3.4's exact-rational
/// allowance. `fee_bps` is interpreted as `fee_bps / FEE_DENOMINATOR`.
pub const FEE_DENOMINATOR: u32 = 10_000;

/// A logical object that cannot be encoded, because encoding it would produce
/// bytes the registry does not authorize.
///
/// Every variant is a validity condition rather than a normalization
/// opportunity. The encoder refuses instead of repairing: silently sorting an
/// unordered token pair, or collapsing a duplicate set element, would map two
/// distinct logical inputs onto one byte string, which is precisely what
/// Req 3.2 forbids.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CcbError {
    /// A set contained two elements with equal encodings.
    DuplicateSetElement { class: u16 },
    /// A storage set had no members, or a member id was empty.
    EmptyStorageSetOrMember,
    /// A storage-set entry carried an all-zero register incarnation — the
    /// value a member has before it has established one. Committing it would
    /// bind a vault to an incarnation the member had not yet decided.
    ZeroRegisterIncarnation,
    /// `token_a_policy_commit` was not strictly less than `token_b`.
    TokenPairNotStrictlyOrdered,
    /// `fee_bps` was at or above the denominator.
    FeeAtOrAboveDenominator { fee_bps: u32 },
    /// A family id or version outside the beta profile.
    UnknownFamily {
        class: u16,
        family_id: u16,
        family_version: u16,
    },
    /// A length did not fit the 4-byte prefix the format allows.
    LengthOverflow,
    /// A `bytes` field whose length schema 1 fixes (`sigma_dsm`,
    /// `close_authorization`) has another length.
    FixedLength {
        field: &'static str,
        expected: usize,
        got: usize,
    },
    /// A `bytes` field that carries the object's substance is empty.
    EmptyBytes { field: &'static str },
    /// A sequence or set that must have at least one element has none.
    EmptySequence { class: u16 },
    /// A `signature_alg` value the registry does not declare.
    UnknownSignatureAlg { alg: u16 },
    /// A public key whose length is not the declared width for its algorithm.
    KeyLengthMismatch {
        alg: u16,
        expected: usize,
        got: usize,
    },
    /// A balance leaf state carried `amount = 0`. Zero balance is the ABSENCE
    /// of the leaf, so a zero-valued balance object has no canonical bytes.
    ZeroBalanceLeafMustBeAbsent,
    /// A leaf mutation with neither a pre-state nor a post-state. "Absent to
    /// absent" is not a mutation; it is a mutation that should not have been
    /// emitted, and admitting it would let a witness pad its list.
    MutationBothStatesAbsent,
    /// A leaf mutation whose pre-state and post-state are different leaf
    /// classes. The class selects the key derivation, so this would be one
    /// mutation claiming two positions.
    MutationClassMismatch { pre: u16, post: u16 },
    /// A leaf mutation whose sibling count is not exactly the tree height. A
    /// short path is a shallower tree, and a verifier that accepts one is
    /// accepting a different tree than the one it thinks it is checking.
    MutationSiblingCount { expected: usize, got: usize },
    /// An admission manifest naming both substrates, or neither. The object
    /// shape is what states the substrate; exactly one is present.
    ManifestSubstrateNotExactlyOne,
    /// Credit sources out of order, or two sources for one credit.
    CreditSourcesNotStrictlyAscending { index: usize },
    /// A source naming a mutation index the witness does not have.
    CreditIndexOutOfRange { index: u32, mutations: usize },
    /// A mutation that increases a quantity with no source funding it.
    UnfundedCredit { mutation_index: usize },
    /// A source funding a mutation that is not a positive credit.
    SourceForNonCredit { mutation_index: u32 },
    /// A witness with no mutations. A transition that changes no economic
    /// leaf has no witness; it has `EconomicEffect::None`.
    WitnessHasNoMutations,
    /// The manifest's provenance index does not equal the sorted, unique set
    /// of external evidence addresses the witness's credit sources reference.
    ManifestProvenanceIndexMismatch {
        manifest_count: usize,
        derived_count: usize,
    },
    /// One transition introduces more direct external provenance references
    /// than `MAX_PROVENANCE_FANOUT` (SoFi §18.4). A known bound violation.
    ProvenanceFanoutExceeded { count: usize, max: usize },
    /// An offline boundary body of a kind that is no boundary of the
    /// device's own offline account: a settlement has a body of its own.
    NotAnOfflineAccountBoundary,
}

impl core::fmt::Display for CcbError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            CcbError::DuplicateSetElement { class } => write!(
                f,
                "class {class:#06x}: duplicate set element — duplicates are invalid, not deduplicated"
            ),
            CcbError::EmptyStorageSetOrMember => {
                write!(f, "storage set: at least one member, and no empty member id")
            }
            CcbError::ZeroRegisterIncarnation => write!(
                f,
                "storage set: a member's register incarnation is all zero, which is the \
                 value it has before establishing one"
            ),
            CcbError::TokenPairNotStrictlyOrdered => write!(
                f,
                "market policy: token_a must be strictly less than token_b; \
                 the order is a validity condition, not a normalization"
            ),
            CcbError::FeeAtOrAboveDenominator { fee_bps } => write!(
                f,
                "fee policy: fee_bps {fee_bps} is at or above {FEE_DENOMINATOR}, \
                 which leaves the pricing rule a zero or negative effective numerator"
            ),
            CcbError::UnknownFamily { class, family_id, family_version } => write!(
                f,
                "class {class:#06x}: family {family_id:#06x} version {family_version} \
                 is not the beta profile"
            ),
            CcbError::LengthOverflow => write!(f, "length does not fit a 4-byte prefix"),
            CcbError::UnknownSignatureAlg { alg } => write!(
                f,
                "signature_alg {alg:#06x} is not declared in the registry; \
                 enumerations range over declared values, never call-site inventions"
            ),
            CcbError::KeyLengthMismatch { alg, expected, got } => write!(
                f,
                "public key for signature_alg {alg:#06x} must be {expected} bytes, got {got}"
            ),
            CcbError::ZeroBalanceLeafMustBeAbsent => write!(
                f,
                "economic balance leaf: amount 0 is the ABSENCE of the leaf, not a leaf \
                 holding zero — a zero-valued balance state has no canonical bytes"
            ),
            CcbError::MutationBothStatesAbsent => write!(
                f,
                "economic leaf mutation: absent-to-absent is not a mutation; emitting one \
                 would let a witness pad its mutation list with no-ops"
            ),
            CcbError::MutationClassMismatch { pre, post } => write!(
                f,
                "economic leaf mutation: pre-state class {pre:#06x} and post-state class \
                 {post:#06x} differ — the class selects the key derivation, so this is one \
                 mutation claiming two positions"
            ),
            CcbError::MutationSiblingCount { expected, got } => write!(
                f,
                "economic leaf mutation: expected exactly {expected} siblings, got {got} — \
                 a short path proves a shallower tree than the one being verified"
            ),
            CcbError::ManifestSubstrateNotExactlyOne => write!(
                f,
                "economic admission manifest: exactly one of dsm_successor_evidence_addr \
                 and offline_boundary_evidence_addr must be present — the object shape is \
                 what states the substrate"
            ),
            CcbError::CreditSourcesNotStrictlyAscending { index } => write!(
                f,
                "economic transition witness: credit source {index} is not strictly after its \
                 predecessor by credit_mutation_index — repeats would fund one credit twice"
            ),
            CcbError::CreditIndexOutOfRange { index, mutations } => write!(
                f,
                "economic transition witness: a credit source names mutation {index}, but the \
                 witness carries {mutations} mutations"
            ),
            CcbError::UnfundedCredit { mutation_index } => write!(
                f,
                "economic transition witness: mutation {mutation_index} increases a quantity \
                 with no credit source funding it — a closed write set proves what changed, \
                 never that a credit was funded"
            ),
            CcbError::SourceForNonCredit { mutation_index } => write!(
                f,
                "economic transition witness: a credit source funds mutation {mutation_index}, \
                 which is not a positive credit — provenance for a debit or an insertion is \
                 provenance for nothing"
            ),
            CcbError::FixedLength {
                field,
                expected,
                got,
            } => write!(
                f,
                "{field} is {got} bytes; schema 1 fixes it at exactly {expected}"
            ),
            CcbError::EmptyBytes { field } => write!(f, "{field} is empty"),
            CcbError::EmptySequence { class } => {
                write!(f, "class {class:#06x}: a sequence with no elements is not defined")
            }
            CcbError::WitnessHasNoMutations => write!(
                f,
                "economic transition witness: no mutations — a transition that changes no \
                 economic leaf has no witness, it has EconomicEffect::None"
            ),
            CcbError::ManifestProvenanceIndexMismatch { manifest_count, derived_count } => write!(
                f,
                "economic admission manifest: provenance_evidence_addrs holds {manifest_count} \
                 addresses but the witness's credit sources reference {derived_count} distinct \
                 external addresses — the field is a DERIVED publication index, not a second \
                 description of provenance"
            ),
            CcbError::ProvenanceFanoutExceeded { count, max } => write!(
                f,
                "economic admission: the transition introduces {count} direct external \
                 provenance references, more than the bound of {max}"
            ),
            CcbError::NotAnOfflineAccountBoundary => write!(
                f,
                "an offline boundary body is a load or an unload of the device's own account"
            ),
        }
    }
}

impl std::error::Error for CcbError {}

// ── Primitive writers, registry §2.2 ────────────────────────────────────────

/// The §2.1 envelope: `u16_be(class) ‖ u16_be(schema_version)`.
///
/// **Every** conformant object begins with this, with no exceptions. The
/// state-identity cut removed the last one: `StorageSet` used to start
/// straight at its count, carrying a frozen envelope-less layout kept because
/// deployed anchors committed set ids under it. Those anchors are gone.
///
/// Takes the object as a type parameter rather than the numbers as arguments,
/// so a wrong schema is unwritable rather than merely unwritten.
pub(crate) fn push_envelope<T: CcbObject>(out: &mut Vec<u8>) {
    out.extend_from_slice(&T::CLASS.to_be_bytes());
    out.extend_from_slice(&T::SCHEMA.to_be_bytes());
}

pub(crate) fn push_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_be_bytes());
}

pub(crate) fn push_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_be_bytes());
}

pub(crate) fn push_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_be_bytes());
}

/// `digest32`: exactly 32 raw bytes, no length prefix. Distinct from `bytes`
/// on purpose — a redundant prefix is a divergence a second implementation
/// might reasonably omit.
pub(crate) fn push_digest32(out: &mut Vec<u8>, v: &[u8; 32]) {
    out.extend_from_slice(v);
}

/// `bytes`: `u32_be(len) ‖ raw`.
pub(crate) fn push_bytes(out: &mut Vec<u8>, v: &[u8]) -> Result<(), CcbError> {
    let len = u32::try_from(v.len()).map_err(|_| CcbError::LengthOverflow)?;
    push_u32(out, len);
    out.extend_from_slice(v);
    Ok(())
}

/// An absent optional field: the marker alone. Never skipped — skipping would
/// shift the following field and let two logical objects share a byte string.
pub(crate) fn push_absent(out: &mut Vec<u8>) {
    out.push(0x00);
}

/// A present optional field: marker then value.
pub(crate) fn push_present(out: &mut Vec<u8>) {
    out.push(0x01);
}

/// `c_n = H(DSM/vault-state ‖ CCB(V_n))`.
/// THE AMM DLV-POLICY DIGEST — a deterministic VIEW of the vault's DLV-layer
/// policy, not a second commitment.
///
/// `VaultStateV2` carries three policy members under the creator-signed
/// anchor: member 7 `market_policy` (the pair's two CPTA commits — the TOKEN
/// layer), member 8 `release_policy` and member 9 `fee_policy` (the DLV
/// layer). This digest folds members 8 and 9 and deliberately EXCLUDES
/// member 7: the two token policies are independent authorities over the
/// assets themselves and stay separate commitments under the same signature.
/// That exclusion is the layer separation, stated in the derivation.
///
/// Anyone holding an AMM `CCB(V_n)` can recompute it, so every AMM external
/// representation of the vault's policy identity (`DlvSpecV1.policy_digest`,
/// the persisted record, the routing advertisement's `unlock_spec_digest`)
/// is a copy of this value, never a caller's choice. Non-AMM DLVs have no
/// `ReleasePolicy`/`FeePolicy` object to derive from; today's supplied
/// 32-byte digest remains caller-supplied but creator-signed, and tightening
/// that meaning is follow-up semantic debt. The digest is folded into
/// `LimboVault::parameters_hash`, so the creator signs it at birth.
pub fn dlv_policy_digest(release: &ReleasePolicy, fee: &FeePolicy) -> [u8; 32] {
    let mut h = dsm_domain_hasher(TAG_DSM_DLV_POLICY_DIGEST);
    h.update(&release.encode());
    h.update(&fee.encode());
    *h.finalize().as_bytes()
}

pub fn vault_state_commitment(state: &VaultStateV2) -> Result<[u8; 32], CcbError> {
    Ok(vault_state_commitment_of_canon(&state.encode()?))
}

/// `c_n = H_dom(DSM/vault-state, CCB(V_n))` over bytes that already ARE
/// `CCB(V_n)` — the form `VDS.COMMON.10.a` needs, where the operand is the
/// exact supplied span of a bundle and nothing re-encodes it. The one
/// derivation; [`vault_state_commitment`] is this over a fresh encoding.
pub fn vault_state_commitment_of_canon(canon: &[u8]) -> [u8; 32] {
    let mut h = dsm_domain_hasher(TAG_DSM_VAULT_STATE);
    h.update(canon);
    *h.finalize().as_bytes()
}

/// `h_0 = H(DSM/vault-state-parent/genesis/v2 ‖ vault_id)`.
///
/// Commits the vault identity and nothing else. Birth reserves, `S` and `q`
/// are already members of `V_0`, so folding them in here would blur a field
/// whose only role is the predecessor edge.
pub fn genesis_parent_commitment(vault_id: &[u8; 32]) -> [u8; 32] {
    let mut h = dsm_domain_hasher(TAG_DSM_VAULT_STATE_PARENT_GENESIS_V2);
    h.update(vault_id);
    *h.finalize().as_bytes()
}

/// `storage_set_id = H_dom(DSM/storage-set, CCB(S))`.
///
/// An ordinary CCB object under an ordinary domain, over the canonical
/// ordered list of `(member_id, register_incarnation_id)` pairs.
///
/// The id is therefore not merely *which nodes* a vault trusts, but *which
/// durable register histories on those nodes*. That is the whole authority
/// commitment: a member that rebuilt its register is a different entry, so it
/// resolves to a different set id and cannot serve the vault that committed
/// the old one. Set ids differ from schema-2 ones, which is the reprovision
/// rather than a regression.
pub fn storage_set_id(members: &StorageSetMembers) -> Result<[u8; 32], CcbError> {
    let body = members.encode()?;
    let mut h: Hasher = dsm_domain_hasher(TAG_DSM_STORAGE_SET);
    h.update(&body);
    Ok(*h.finalize().as_bytes())
}

#[cfg(test)]
mod dlv_policy_digest_tests {
    use super::*;

    /// THE LAYER SEPARATION, IN THE DERIVATION. Two vaults over DIFFERENT
    /// token pairs but the same release family and fee have the SAME
    /// DLV-policy digest — member 7 (the CPTA pair) is not an input — while
    /// the pair IS in the signed state commitment. Two vaults over the same
    /// pair with different fees have different digests: member 9 is an input.
    #[test]
    fn dlv_policy_digest_folds_the_dlv_layer_and_excludes_the_cpta_pair() {
        let release = ReleasePolicy::beta_owner_local_full_close();
        let fee30 = FeePolicy::new(30).expect("fee");
        let fee31 = FeePolicy::new(31).expect("fee");
        let d = dlv_policy_digest(&release, &fee30);
        assert_eq!(d, dlv_policy_digest(&release, &fee30), "deterministic");
        assert_ne!(d, [0u8; 32]);
        assert_ne!(
            d,
            dlv_policy_digest(&release, &fee31),
            "the fee is a DLV-layer input"
        );

        let state_of = |mp: MarketPolicy| VaultStateV2 {
            owner_genesis_id: [1; 32],
            owner_device_id: [2; 32],
            vault_id: [3; 32],
            generation: 0,
            reserve_a: 1,
            reserve_b: 1,
            market_policy: mp,
            release_policy: ReleasePolicy::beta_owner_local_full_close(),
            fee_policy: FeePolicy::new(30).expect("fee"),
            encumbrances: EncumbranceSet::empty(),
            iteration_budget: None,
            parent_state_commitment: [0; 32],
            owner_authority_transition_digest: [0; 32],
            storage_set: StorageSetMembers::new(&[(&[9u8; 32][..], [0xE1; 32])]).expect("set"),
            quorum: 1,
        };
        let sa =
            state_of(MarketPolicy::beta_constant_product([0x11; 32], [0x22; 32]).expect("pair"));
        let sb =
            state_of(MarketPolicy::beta_constant_product([0x33; 32], [0x44; 32]).expect("pair"));
        assert_ne!(
            vault_state_commitment(&sa).expect("c_n"),
            vault_state_commitment(&sb).expect("c_n"),
            "the pair IS in the signed state commitment"
        );
        assert_eq!(
            dlv_policy_digest(&sa.release_policy, &sa.fee_policy),
            dlv_policy_digest(&sb.release_policy, &sb.fee_policy),
            "and is NOT in the DLV-policy digest"
        );
    }
}
