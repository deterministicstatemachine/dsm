// SPDX-License-Identifier: Apache-2.0

//! The SoFi v8 wire registry — normative field tables, bounds and codecs.
//!
//! This module is the version-controlled normative source for the v8 object
//! bytes. The prose explainer is not; if the two disagree, these tables win.
//!
//! ## Primitive grammar (the house CCB grammar, registry §2)
//!
//! | Primitive | Bytes |
//! |---|---|
//! | envelope | `u16_be(class) ‖ u16_be(schema)` — every object starts with it |
//! | `u16` / `u32` / `u64` | big-endian, fixed width |
//! | `digest32` | exactly 32 raw bytes, no prefix |
//! | `bytes` | `u32_be(len) ‖ raw` |
//! | `seq<T>` | `u32_be(count) ‖ T …` |
//! | nested object | its complete CCB, envelope included; for a union the nested envelope IS the discriminant |
//!
//! Decoders are strict: wrong class, unknown schema, truncation and trailing
//! bytes are refused, and every decoded object is rebuilt through the same
//! validating constructor the encoder uses.
//!
//! ## Field tables (all schema 1)
//!
//! `0x0036 SofiSetupBody`:
//! 1 `genesis` digest32 · 2 `device_id` digest32 · 3 `position` u64 ·
//! 4 `vault_id` digest32 · 5 `claim_ref` digest32 (exact root-claim envelope
//! digest at `position`) · 6 `setup_root` digest32 · 7 `signature_alg` u16 ·
//! 8 `claimant_public_key` bytes (width fixed by `signature_alg`).
//!
//! `0x0037 TraderPrecommitBody`:
//! 1 `genesis` digest32 · 2 `device_id` digest32 · 3 `position` u64 (`p`, must
//! be `< u64::MAX` so `q = p + 1` exists) · 4 `parent_claim_ref` nested
//! `0x003B | 0x003C` · 5 `external_commitment` digest32 (`E`) · 6 `legs`
//! `seq<(vault_id digest32, parent_root digest32, setup_ref digest32)>`,
//! `1..=CANONICAL_MAX_LEGS`, strictly ascending by `vault_id` · 7 `realize_root`
//! digest32 · 8 `void_root` digest32 · 9 `storage_set_id` digest32 ·
//! 10 `signature_alg` u16 · 11 `claimant_public_key` bytes.
//!
//! `0x0038 DlvPolicyFulfillmentBody`:
//! 1 `precommit_id` · 2 `external_commitment` · 3 `vault_id` · 4 `parent_root` ·
//! 5 `shadow_core` (`c°_{V,j}`) — all digest32. Identity-bearing fields only:
//! policy evidence never enters it.
//!
//! `0x0039 TraderFulfillmentBody`:
//! 1 `precommit_id` digest32 · 2 `policy_fulfillment_set` `seq<digest32>`,
//! `1..=CANONICAL_MAX_LEGS`, strictly ascending · 3 `attempts`
//! `seq<(vault_id digest32, attempt u64)>`, `1..=CANONICAL_MAX_LEGS`, strictly
//! ascending by `vault_id` · 4 `position` u64 (`q`) · 5 `signature_alg` u16 ·
//! 6 `claimant_public_key` bytes. F never restates a P field.
//!
//! `0x003A SofiResolutionClaim` (`C_q`):
//! 1 `genesis` · 2 `device_id` · 3 `position` u64 · 4 `fulfillment_id` ·
//! 5 `realize_root` · 6 `void_root`. No selector, no evidence bytes.
//!
//! `0x003B ParentSingleRootClaim`: 1 `claim_ref` digest32.
//! `0x003C ParentConditionalClaim`: 1 `fulfillment_id` digest32.
//!
//! `0x003D RefContentAddr`: 1 `object_class` u16 · 2 `addr` digest32.
//! `0x003E RefSingleRootClaim`: 1 `claim_ref` digest32.
//! `0x003F RefConditionalClaim`: 1 `genesis` · 2 `device_id` · 3 `position`
//! u64 · 4 `fulfillment_id`.
//! `0x0040 RefSetup`: 1 `setup_ref` digest32.
//!
//! `0x0041 PreEClosureIndex` (`𝒞_E^pre`): 1 `refs` `seq<ValidationRef>`,
//! `0..=MAX_CLOSURE_REFS`, strictly ascending by complete encoded bytes (so a
//! duplicate is malformed). A `RefContentAddr` may not name a class that
//! depends on the current E or that has its own reference variant.
//!
//!
//!
//! `0x004A RouteLegSet` (`Γ`): 1 `legs` `seq<(vault_id, parent_root,
//! setup_ref, shadow_core)>` all digest32, `ROUTE_MIN_LEGS..=CANONICAL_MAX_LEGS`,
//! strictly ascending by `vault_id`.
//!
//! ## The DLV tree, the cores, `B°` and vault genesis
//!
//! `0x004B VaultStateLeaf` (the value preimage of the vault's own leaf, at key
//! `H(vault-state-key/v1 ‖ v)`):
//! 1 `owner_genesis` digest32 · 2 `owner_device_id` digest32 (the ORIGIN
//! device: `vault_id` provenance, not eternal controller identity) ·
//! 3 `create_position` u64 · 4 `market_policy` digest32 (content address of a
//! `0x0007` object) · 5 `fee_policy` digest32 (`0x000A`) · 6 `release_policy`
//! digest32 (`0x0009`) · 7 `storage_set_id` digest32 · 8 `generation` u64 ·
//! 9 `reserve_a` u64 · 10 `reserve_b` u64 · 11 `status` u16, exactly
//! `VAULT_STATUS_ACTIVE` or `VAULT_STATUS_RETIRED`. A policy is named by
//! content address, so the pair's tokens and the release rule are fetched and
//! verified, never restated here.
//!
//! `0x004C VaultRelationshipLeaf` (at key `k_{T,v}`): 1 `trader_genesis` ·
//! 2 `trader_device_id` · 3 `leaf` digest32 (`hʲ`). The key material is
//! explicit, so the tree can be rebuilt by replay.
//!
//! Both leaf values are `H(vault-leaf-state/v1 ‖ CCB(leaf))`. One tag is safe
//! because the leaf's own envelope is inside the preimage.
//!
//! `0x005E SofiExercise` (the value at a successor key, Section 17.5): 1
//! `fulfillment` var bytes (a `0x005C` envelope over `F`) · 2
//! `resolution_claim` var bytes (the trader's signed `C_q`, `0x0062`, SoFi
//! Amendment S20) · 3 `precommit` var bytes (a `0x005C` envelope over `P`) ·
//! 4 `preimage` var bytes (`0x0059`) · 5 `witnesses` `seq<var bytes>` of
//! `0x0038`, `1..=CANONICAL_MAX_LEGS`, in P's leg order · 6 `closure`
//! `seq<var bytes>`, `0..=MAX_CLOSURE_REFS`, in `𝒞_E^pre` reference order · 7
//! `records` `seq<var bytes>`, `0..=CANONICAL_MAX_LEGS`, each at most
//! `MAX_EXERCISE_RECORD_BYTES`: the record of each leg's new generation, in
//! P's leg order (`sofi::vault_proof`) · 8 `proof` var bytes, at most
//! `MAX_EXERCISE_PROOF_BYTES`: the one proof of every record's step
//! (`vault_proof::ExerciseProof`, SoFi Amendment S45), empty exactly when there
//! is no record. Schema 4. The whole object is bounded by
//! `MAX_EXERCISE_BYTES`, a member's cell value cap.
//!
//! `0x004D TraderRelationshipLeaf` (the `R_econ` leaf state, at `k_{T,v}`):
//! 1 `vault_id` digest32 · 2 `leaf` digest32 (`hʲ`).
//!
//! `0x0061 TraderPreBalance` (SoFi Amendment S12, a trader's balance of one
//! token before a trade, named in `𝒞_E^pre` by its content address under
//! `DSM/sofi/trader-pre-balance-object/v1`): 1 `trader_genesis` digest32 · 2
//! `trader_device_id` digest32 · 3 `policy_commit` digest32 · 4 `amount` u64,
//! strictly positive.
//!
//! Core entries, each carrying a full authentication path against the core's
//! `pre_root` (default-sibling compression is deferred):
//! `0x004E CoreEntryMutation`: 1 `key` · 2 `pre` · 3 `post` · 4 `path`
//! `seq<digest32>` of exactly `ECONOMIC_SMT_HEIGHT`, leaf-to-root.
//! `0x004F CoreEntryRead`: 1 `key` · 2 `value` · 3 `path`.
//! `0x0050 CoreEntryRelationship`: 1 `genesis` · 2 `device_id` · 3 `vault_id`
//! (together they derive the key, so it is never restated) · 4 `base` digest32
//! (`hʲ`) · 5 `path`. Its post is `H(rel-leaf/v1 ‖ base ‖ E)`, filled by
//! BindExt — which is why the entry cannot carry it.
//!
//! `0x0051 TraderCore` (`T°`): 1 `genesis` · 2 `device_id` · 3 `position` u64
//! (`q`, so E cannot be replayed at another position) · 4 `pre_root` digest32
//! · 5 `entries` `seq<0x004E | 0x004F | 0x0050>`, `1..=MAX_CORE_ENTRIES`,
//! strictly ascending by entry key.
//!
//! `0x0052 DlvCore` (`V°_j`): 1 `vault_id` · 2 `pre_root` · 3
//! `trader_genesis` · 4 `trader_device_id` · 5 `relationship_base` digest32
//! (`T°`'s pre at `k_{T,v}`; `h⁰` on a first operation) · 6 `entries`.
//!
//! `B°` is a union; the nested envelope is the branch.
//! `0x0053 SettlementSwap`: 1 `token_in` digest32 · 2 `amount_in` u64 ·
//! 3 `token_out` digest32 · 4 `exact_out` u64 (the intent) · 5 `hops`
//! `seq<(vault_id, parent_root, setup_ref, token_in, amount_in, token_out,
//! amount_out)>` in hop order, `1..=CANONICAL_MAX_LEGS`, vault ids pairwise
//! distinct · 6 `trader_core` digest32 (`c_T°`) · 7 `dlv_cores`
//! `seq<digest32>` — `c°_{V,j}` for each core, positionally against `P(E)`'s
//! own cores, which are sorted by vault id. They are digests, so they carry no
//! order of their own; `sofi::validation` binds each one to the core `P(E)`
//! carries · 8 `closure` nested `0x0041`.
//! `0x0054 SettlementClose`: 1 `vault_id` · 2 `parent_root` · 3 `setup_ref` ·
//! 4 `owner_authority` nested `0x0055 | 0x0056` · 5 `reserve_a` u64 ·
//! 6 `reserve_b` u64 · 7 `trader_core` · 8 `dlv_core` · 9 `closure`.
//!
//! `0x0055 OwnerAuthorityOrigin`: envelope only. The only branch semantic
//! validation accepts.
//! `0x0056 OwnerAuthorityDsmSuccessor`: 1 `authority_class` u16 ·
//! 2 `authority_addr` digest32 — an opaque typed reference to a future DSM
//! succession-authority object. Canonically encodable so activating it needs
//! no byte change; ALWAYS Invalid (never Unavailable) until then, and no
//! production builder emits it.
//!
//! `X_route = H(route-digest/v1 ‖ CCB(RouteDigestPreimage))`, over a union:
//! `0x0057 RouteDigestSwap`: 1 `hops`, the same entries as the Swap branch.
//! `0x0058 RouteDigestClose`: 1 `vault_id` · 2 `parent_root` · 3 `setup_ref` ·
//! 4 `reserve_a` u64 · 5 `reserve_b` u64.
//!
//! `0x0059 SettlementPreimage` (`P(E)`): 1 `settlement` nested `0x0053 |
//! 0x0054` · 2 `trader_core` nested `0x0051` · 3 `dlv_cores` `seq<0x0052>`
//! sorted by vault id, EXACTLY one per DLV parent the settlement references
//! (a swap's hop count, a close's one). The whole encoding is bounded by
//! `MAX_SETTLEMENT_PREIMAGE_BYTES` on both sides of the codec: an oversized
//! preimage has no canonical representation, so it cannot be built, encoded,
//! decoded, or folded into an `E`.
//!
//! `0x005A VaultGenesisPreimage`: 1 `owner_genesis` · 2 `owner_device_id` ·
//! 3 `create_position` u64 · 4 `state` nested `0x004B`.
//! `0x005B VaultCreation`: 1 `vault_id` · 2 `genesis_root` digest32 (`R_0`) ·
//! 3 `amount_a` u64 · 4 `amount_b` u64.
//!
//! Escrow vaults (SoFi Amendment S21, §19.9):
//! `0x0063 EscrowTerms`: 1 `token` digest32 (the held token's policy commit)
//! · 2 `external_commitment` digest32 (`Y`) · 3 `branches` `seq<branch>`,
//! 1..=16, strictly ascending by outcome bytes. A branch is 1 `outcome`
//! `u32 len ‖ bytes`, 1..=64 · 2 `signers` `seq<(signature_alg u16 ‖ key
//! u32 len ‖ bytes)>`, 1..=4, strictly ascending by those bytes · 3
//! `recipient_genesis` · 4 `recipient_device_id`.
//! `0x0064 EscrowVerdict`: 1 `external_commitment` · 2 `table`
//! `seq<(outcome ‖ signers)>`, the outcome table, under the same bounds and
//! order · 3 `outcome` · 4 `signatures` `seq<(signer ‖ signature u32 len ‖
//! bytes)>`, 1..=4, strictly ascending by signer. A verdict holding only some
//! of its outcome's signatures encodes; it occupies no cell.
//! `0x0065 SettlementRelease` (`B°`, Release branch): 1 `vault_id` ·
//! 2 `parent_root` · 3 `setup_ref` · 4 `verdict_cell` · 5 `outcome` `u32 len ‖
//! bytes`, 1..=64 · 6 `amount` u64 · 7 `trader_core` · 8 `dlv_core` ·
//! 9 `closure`. One leg.
//! `0x0066 RouteDigestRelease`: 1 `vault_id` · 2 `parent_root` · 3 `setup_ref`
//! · 4 `verdict_cell` · 5 `outcome` · 6 `amount` u64.
//!
//! Computed escrow vaults (SoFi Amendment S22, §19.10). A computed table is
//! `program` digest32 · `setup_digest` digest32 · `session_a` and
//! `session_b`, each `signature_alg u16 ‖ key u32 len ‖ bytes`, distinct.
//! `0x0067 ComputedEscrowTerms`: 1 `token` · 2 `external_commitment` (`Y`) ·
//! 3 `table` · 4 `branches`, a `u32` count of exactly 3, each `label u32 len
//! ‖ bytes` · `recipient_genesis` · `recipient_device_id`, labelled `a-wins`,
//! `b-wins`, `void` in that order.
//! `0x0068 TranscriptEntry`: 1 `index` u32, from 1 · 2 `side` u8 (1 A, 2 B) ·
//! 3 `kind` u8 and its body: 1 Commit `commitment` digest32; 2 Reveal `salt`
//! digest32 · `move` `u32 len ‖ bytes`, 1..=64; 3 Resign, nothing.
//! `0x0069 TranscriptOutcome`: 1 `external_commitment` · 2 `table` · 3
//! `setup` `u32 len ‖ bytes`, 1..=16384 · 4 `entries` `seq<u32 len ‖ entry>`,
//! 1..=1024 · 5 `signatures` `seq<(side u8 ‖ signature u32 len ‖ bytes)>`,
//! 1..=2, strictly ascending by side.
//! `0x006A EquivocationProof`: 1 `external_commitment` · 2 `table` · 3 `side`
//! u8 · 4 `index` u32 · 5 `head` digest32 · 6 `signature` · 7 `head` · 8
//! `signature`, the heads strictly ascending.
//! `0x006B MatchStart`: 1 `external_commitment` · 2 `table` · 3 `kind` u8 ·
//! then for a Start (1) 4 `ready_a` · 5 `ready_b`, each `u32 len ‖ bytes`,
//! and for a Withdraw (2) 4 `side` u8 · 5 `signature` `u32 len ‖ bytes`.

pub mod objects;

pub use objects::*;

/// Storage finality: three matching write-once cells of the five committed
/// members. `3 + 3 > 5`.
pub const STORAGE_FINALITY_COUNT: usize = 3;
/// Beta route cardinality: two hops across two distinct vaults.
///
/// This is an ADMISSION and BUILDER limit, never a codec one [R16-6]. The
/// canonical objects below accept any leg count the byte bound allows, so a
/// three-hop route has canonical bytes and a golden digest today; what beta
/// refuses is executing one. Keeping the cap in the codec would have made the
/// bytes of a legal route undefined, and every later relaxation a format change.
pub const ROUTE_MAX_LEGS: usize = 2;
/// The smallest leg count the route (multivault) form of E admits.
pub const ROUTE_MIN_LEGS: usize = 2;
/// The encoded size of the smallest leg entry: three digests.
const SMALLEST_LEG_BYTES: usize = 96;
/// The largest leg count any canonical object can carry — the settlement
/// preimage bound divided by the smallest leg encoding. It is an allocation
/// guard derived from the byte bound, so a hostile count is refused before it
/// is allocated; it is not a protocol cardinality.
pub const CANONICAL_MAX_LEGS: usize = MAX_SETTLEMENT_PREIMAGE_BYTES / SMALLEST_LEG_BYTES;
/// The largest entry count one core may carry, on the same footing: the
/// smallest entry is a read of 64 bytes plus a 256-deep path.
pub const MAX_CORE_ENTRIES: usize = MAX_SETTLEMENT_PREIMAGE_BYTES / (64 + 32 * 256);
/// `VaultStateLeaf.status`: both reserves above zero, and tradeable.
pub const VAULT_STATUS_ACTIVE: u16 = 0x0001;
/// `VaultStateLeaf.status`: closed, both reserves zero. Terminal.
pub const VAULT_STATUS_RETIRED: u16 = 0x0002;

// ── R8-12 normative validation bounds (frozen for beta) ─────────────────────
//
// A candidate whose own bytes, or whose successfully retrieved canonical
// objects, establish that any of these is exceeded is Invalid — never
// Unavailable. Candidate-examination and local hostile-input budgets are NOT
// here: they are per-implementation work limits, and exhausting them yields
// Unavailable/Continue, never Invalid.

/// Distinct `ValidationRef` values in one closure; duplicates are malformed.
pub const MAX_CLOSURE_REFS: usize = 64;
/// The largest exercise a member's cell takes (`route_chain::MAX_VALUE_LEN`,
/// which the node's cell limit follows). An exercise carries four SPHINCS+
/// signatures, about 50 KB each: `F`'s, `P`'s, the trader's signed `C_q`
/// (SoFi Amendment S20) and the parent claim its closure holds. With a
/// two-leg beta preimage that is about 269 KB (a two-leg route measured
/// 218,735 bytes before `C_q`), inside this bound with room for seven more
/// core entries.
///
/// An exercise adds the one proof of its legs' steps
/// ([`MAX_EXERCISE_PROOF_BYTES`]) and each leg's record
/// ([`MAX_EXERCISE_RECORD_BYTES`]), and beta's routes have at most
/// [`ROUTE_MAX_LEGS`] legs.
pub const MAX_EXERCISE_BYTES: usize =
    320 * 1024 + MAX_EXERCISE_PROOF_BYTES + ROUTE_MAX_LEGS * MAX_EXERCISE_RECORD_BYTES;
/// The largest proof an exercise carries: one proof of every leg's step
/// (SoFi Amendment S45). Measured at rate 1/2 on a Galaxy A16: a step that
/// extends one proof is 258,128 to 265,716 bytes at every generation
/// (2026-12-04, `vault_proof::tests::recursive_step_sizes`), and a node that
/// verifies two proofs 301,920 (2026-12-08), which is what a two-leg route's
/// proof does. Its claims are a few hundred bytes.
pub const MAX_EXERCISE_PROOF_BYTES: usize = 512 * 1024;
/// The largest record an exercise carries for one leg: the vault's leaves,
/// 230 bytes of state and about 100 per trader that ever traded with it,
/// and the leaves of its parent that the step wrote.
pub const MAX_EXERCISE_RECORD_BYTES: usize = 128 * 1024;
/// Canonical encoded bytes of one referenced object (transport excluded).
pub const MAX_CLOSURE_OBJECT_BYTES: usize = 256 * 1024;
/// Authorization envelopes one candidate may require.
pub const MAX_AUTH_ENVELOPES: usize = 16;
/// Aggregate canonical bytes over the unique fetched objects `U(E)`,
/// deduplicated by `ValidationRef`. Non-verifying candidates do not count.
pub const MAX_VALIDATION_FETCH_BYTES: usize = 4 * 1024 * 1024;
/// Direct external provenance references introduced by one transition —
/// never recursive ancestry depth.
pub const MAX_PROVENANCE_FANOUT: usize = 16;
/// The canonical settlement preimage `P(E)` itself.
pub const MAX_SETTLEMENT_PREIMAGE_BYTES: usize = 256 * 1024;

/// Why a logical v8 object has no canonical bytes, or a counter cannot advance.
///
/// Every variant is a validity condition, never a normalization opportunity:
/// an encoder that sorted or de-duplicated on the caller's behalf would map
/// two logical inputs onto one byte string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SofiWireError {
    /// `signature_alg` is not declared in the registry.
    UnknownSignatureAlg { alg: u16 },
    /// The public key width does not match `signature_alg`.
    KeyLengthMismatch { expected: usize, got: usize },
    /// A sequence has fewer or more elements than its table allows.
    Cardinality {
        field: &'static str,
        min: usize,
        max: usize,
        got: usize,
    },
    /// A sequence is not strictly ascending by its ordering key; this also
    /// covers duplicates.
    NotStrictlyAscending { field: &'static str, index: usize },
    /// A checked counter would overflow. The operation is refused, never wrapped.
    CounterOverflow { counter: &'static str },
    /// A closure `RefContentAddr` names a class that may not be content-bound
    /// in `𝒞_E^pre`.
    ForbiddenClosureClass { object_class: u16 },
    /// A length does not fit its prefix.
    LengthOverflow,
    /// `status` is not one of the two declared vault statuses.
    UnknownVaultStatus { status: u16 },
    /// A frontier witness's relationship kind is neither Absent nor Present.
    UnknownFrontierRelationship { kind: u16 },
    /// An object exceeds the frozen byte bound for its class, so it has no
    /// canonical representation.
    ObjectTooLarge {
        field: &'static str,
        bytes: usize,
        max: usize,
    },
    /// An authentication path is not exactly `ECONOMIC_SMT_HEIGHT` deep.
    PathDepth { expected: usize, got: usize },
    /// `SignedSofiObject` was asked to carry a body class it does not carry.
    /// Only `P` and `F` are signed objects; `G` has no issuer signature, and a
    /// setup signs `m_setup` through its own object.
    UnsupportedSignedBodyClass { body_class: u16 },
    /// A `TraderPreBalance` of zero. A zero balance is an absent leaf, which
    /// needs no object, so an object holding zero has no canonical bytes.
    ZeroPreBalance,
    /// A vault genesis published with a market policy that is not the one
    /// its state commits: the vault would be indexed under tokens it does
    /// not trade (SoFi Amendment S16).
    MarketNotCommitted,
    /// An escrow vault genesis published with terms that are not the object
    /// all three of its state's slots name: it would be indexed under a
    /// verdict cell it is not bound to (SoFi Amendment S21).
    EscrowTermsNotCommitted,
    /// A computed escrow vault's branches are not exactly `a-wins`,
    /// `b-wins` and `void`, in that order (SoFi Amendment S22).
    ComputedBranchesNotTheThreeLabels,
    /// A computed table names one session key for both sides: an equivocation
    /// could not say which side cheated (SoFi Amendment S22).
    SessionKeysNotDistinct,
    /// A one-byte or index field holds a value the table does not declare: a
    /// side other than 1 or 2, an entry or start kind it does not have, or
    /// an entry index of 0.
    UndeclaredValue { field: &'static str, value: u32 },
}

impl core::fmt::Display for SofiWireError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::UnsupportedSignedBodyClass { body_class } => {
                write!(
                    f,
                    "class {body_class:#06x} is not a signed SoFi body: only a trader \
                     pre-commit and a trader fulfillment carry a trader signature"
                )
            }
            Self::UnknownSignatureAlg { alg } => {
                write!(
                    f,
                    "signature_alg {alg:#06x} is not declared in the registry"
                )
            }
            Self::KeyLengthMismatch { expected, got } => {
                write!(
                    f,
                    "claimant public key is {got} bytes; the algorithm fixes {expected}"
                )
            }
            Self::Cardinality {
                field,
                min,
                max,
                got,
            } => write!(f, "{field}: {got} elements, allowed {min}..={max}"),
            Self::NotStrictlyAscending { field, index } => write!(
                f,
                "{field}: element {index} is not strictly after its predecessor \
                 (duplicates are invalid, never collapsed)"
            ),
            Self::CounterOverflow { counter } => {
                write!(
                    f,
                    "{counter} is at its maximum; the successor does not exist"
                )
            }
            Self::ForbiddenClosureClass { object_class } => write!(
                f,
                "class {object_class:#06x} may not be content-bound in the pre-E closure"
            ),
            Self::LengthOverflow => write!(f, "length does not fit its prefix"),
            Self::ObjectTooLarge { field, bytes, max } => write!(
                f,
                "{field}: {bytes} bytes exceeds the {max}-byte bound, so it has \
                 no canonical encoding"
            ),
            Self::UnknownVaultStatus { status } => write!(
                f,
                "vault status {status:#06x} is neither Active nor Retired"
            ),
            Self::UnknownFrontierRelationship { kind } => write!(
                f,
                "frontier relationship kind {kind:#06x} is neither Absent nor Present"
            ),
            Self::PathDepth { expected, got } => write!(
                f,
                "authentication path is {got} siblings deep; the tree fixes {expected}"
            ),
            Self::ZeroPreBalance => write!(
                f,
                "a balance of zero is an absent leaf and has no TraderPreBalance"
            ),
            Self::MarketNotCommitted => write!(
                f,
                "the market policy is not the one the vault genesis commits"
            ),
            Self::EscrowTermsNotCommitted => write!(
                f,
                "the escrow terms are not the object all three of the vault genesis's slots name"
            ),
            Self::ComputedBranchesNotTheThreeLabels => write!(
                f,
                "a computed escrow vault's branches are exactly a-wins, b-wins and void, in that order"
            ),
            Self::SessionKeysNotDistinct => write!(
                f,
                "a computed table's two session keys are one key"
            ),
            Self::UndeclaredValue { field, value } => {
                write!(f, "{field}: {value} is not a value the table declares")
            }
        }
    }
}

impl std::error::Error for SofiWireError {}

/// `q = p + 1`, checked. A position at `u64::MAX` has no successor.
pub fn next_position(p: u64) -> Result<u64, SofiWireError> {
    p.checked_add(1).ok_or(SofiWireError::CounterOverflow {
        counter: "economic position",
    })
}

/// `a + 1`, checked.
pub fn next_attempt(a: u64) -> Result<u64, SofiWireError> {
    a.checked_add(1).ok_or(SofiWireError::CounterOverflow {
        counter: "successor attempt",
    })
}
