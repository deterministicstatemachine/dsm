// SPDX-License-Identifier: MIT OR Apache-2.0

//! DSM namespace tags: protocol/state domains

use crate::crypto::domain::TaggedHashDomain;

pub const TAG_DSM_CANONICAL_LP: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/canonical-lp");
pub const TAG_DSM_DETERMINISTIC_ID: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/deterministic-id");
pub const TAG_DSM_DETERMINISTIC_TIME: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/deterministic-time");
pub const TAG_DSM_DEV_ENT_V2: TaggedHashDomain<'static> = crate::tagged_domain!(b"DSM/DEV_ENT/v2");
pub const TAG_DSM_DJTE_SHARD_MERKLE: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/djte-shard-merkle");
pub const TAG_DSM_OP_VERIFY: TaggedHashDomain<'static> = crate::tagged_domain!(b"DSM/op-verify");
pub const TAG_DSM_PRE_FINALIZATION: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/pre-finalization");
pub const TAG_DSM_PROOF_ROOT: TaggedHashDomain<'static> = crate::tagged_domain!(b"DSM/proof-root");
pub const TAG_DSM_PROTOCOL_TRANSITION: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/protocol-transition");
pub const TAG_DSM_RECEIPT: TaggedHashDomain<'static> = crate::tagged_domain!(b"DSM/receipt");
pub const TAG_DSM_RECEIPT_BIND_SESSION: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/receipt-bind-session");
/// The deterministic `x` a vault close claims its parent slot with:
/// `H(tag ‖ 0x00 ‖ vault_id ‖ parent_be ‖ owner_devid)` — so a retry produces
/// the same slot occupant rather than a second one.
pub const TAG_DSM_DLV_CLOSE_X: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/dlv-close-x");
/// The close commitment a terminal pointer names as its expected receipt:
/// `H(tag ‖ 0x00 ‖ vault_id ‖ parent_be)`.
pub const TAG_DSM_DLV_CLOSE_COMMIT: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/dlv-close-commit");
/// The external-commitment domain: `X = BLAKE3("DSM/ext\0" ‖ canonical
/// signature-zeroed RouteCommit bytes)` (SoFi spec §3.2). RELOCATED from the
/// SDK (3.6 PR3) — same bytes, one constant — because the 0x0026 economic
/// verifier recomputes X in core.
pub const TAG_DSM_EXT_COMMIT: TaggedHashDomain<'static> = crate::tagged_domain!(b"DSM/ext");
/// History-bound vault state anchor, Rev 15 Definition 6.4:
/// `p_v = H(tag ‖ 0x00 ‖ vault_id ‖ generation ‖ parent_state_commitment
/// ‖ reserves_digest ‖ storage_set_id ‖ q)`. A distinct domain from the legacy
/// `DSM/vault-state-anchor\0`, which is what makes Req 6.6's clean cut
/// structural rather than a matter of caller discipline.
pub const TAG_DSM_VAULT_STATE_ANCHOR_V2: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/vault-state-anchor/v2");
/// Owner-signed baseline over the canonical state identity, Def 6.4a:
/// `m_sig = H(tag ‖ 0x00 ‖ c_n)`, and the signature carries **no other
/// authoritative content** — generation, reserves, storage set and the
/// authority position are all read from the `V_n` that `c_n` identifies,
/// never from anchor metadata. The `/v2` domain above is burned by the
/// state-identity cut; this is the only anchor form.
pub const TAG_DSM_VAULT_STATE_ANCHOR_V3: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/vault-state-anchor/v3");
/// Immutable content-addressed storage object (Rev 15 §15.3, Area 4):
/// `addr(N, P) = H(tag ‖ 0x00 ‖ N_bytes ‖ H(N ‖ 0x00 ‖ P))`, where `N` is the
/// payload's namespace tag. The address is a pure function of `(N, P)` — no
/// path, no partition id, no writer, no clock — which is what makes
/// Req 15.2's idempotence meaningful rather than accidental.
pub const TAG_DSM_STORAGE_OBJECT: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/storage-object");
/// The namespace of a part of a cell value put in the immutable store ahead
/// of the cell writes that carry it (storage spec §6, a value in parts): a
/// writer puts the bytes once, the members copy them to one another, and
/// each write of a value that holds those bytes names them by address.
pub const TAG_DSM_STORAGE_CELL_VALUE_PART_V1: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/storage/cell-value-part/v1");
/// Keyed-cell entry digest `d_i = H_dom(tag, v_i)` (storage spec §14,
/// keyed-cell commitment formats).
pub const TAG_DSM_STORAGE_CELL_ENTRY_V1: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/storage/cell-entry/v1");
/// Per-key running hash seed `h_0 = H_dom(tag, N ‖ K)` (storage spec §14).
pub const TAG_DSM_STORAGE_CELL_RUN_INIT_V1: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/storage/cell-run-init/v1");
/// Per-key running hash step `h_i = H_dom(tag, h_(i-1) ‖ d_i)` (storage spec §14).
pub const TAG_DSM_STORAGE_CELL_RUN_V1: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/storage/cell-run/v1");
/// SMT key of a keyed cell's committed leaf `H_dom(tag, N ‖ K)` (storage spec §14).
pub const TAG_DSM_STORAGE_CELL_LEAF_KEY_V1: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/storage/cell-leaf-key/v1");
/// SMT value of a keyed cell's committed leaf `H_dom(tag, i ‖ h_i)` (storage spec §14).
pub const TAG_DSM_STORAGE_CELL_LEAF_V1: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/storage/cell-leaf/v1");
/// ByteCommit digest `d_t = H_dom(tag, canonical fields)` (storage spec §14,
/// ByteCommit format).
pub const TAG_DSM_STORAGE_BYTECOMMIT_V1: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/storage/bytecommit/v1");
/// Completion digest of a route chain's completion proof (storage spec §9,
/// the completion proof): `c = H_dom(tag, len(N) ‖ N ‖ K ‖ d_x ‖ n ‖ s_0 ‖ …)`.
pub const TAG_DSM_STORAGE_ROUTE_COMPLETION_V1: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/storage/route-completion/v1");
/// The value a completion proof finalizes, `d_x = H_dom(tag, x)` (storage
/// spec §9, the completion proof).
pub const TAG_DSM_STORAGE_ROUTE_VALUE_V1: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/storage/route-value/v1");
/// `k_v = H_dom(DSM/binding-keyset, c_n)` — one settlement resource key from a
/// vault's committed parent state (Def 6.17). The vault id is NOT restated:
/// c_n commits it, so supplying both would admit a disagreeing pair.
pub const TAG_DSM_BINDING_KEYSET: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/binding-keyset");

// --- Device Tree root progression (area 8 / registry §5.16–§5.18). Each
// object has TWO domains over ONE preimage per registry §2.9: an identity
// domain for its digest and a signing domain for its signature. Using one
// for both would make a digest and a signature preimage interchangeable. ---
/// Delegation identity: `del_i = H(tag ‖ 0x00 ‖ CCB(D_i))`.
pub const TAG_DSM_DEVTREE_DELEGATION: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/devtree-delegation");
/// Delegation signing: the GRK signs `H(tag ‖ 0x00 ‖ CCB(D_i))`.
pub const TAG_DSM_DEVTREE_DELEGATION_SIGN: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/devtree-delegation-sign");
/// Transition identity: `t_j = H(tag ‖ 0x00 ‖ CCB(T_j))`.
pub const TAG_DSM_DEVTREE_TRANSITION: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/devtree-transition");
/// Transition signing: the delegated key signs `H(tag ‖ 0x00 ‖ CCB(T_j))`.
pub const TAG_DSM_DEVTREE_TRANSITION_SIGN: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/devtree-transition-sign");
/// Delegation chain origin (registry §5.18): `H(tag ‖ 0x00)` over EMPTY
/// input — a constant no other construction produces, deliberately not
/// all-zero (which a buggy producer reaches by accident) and deliberately
/// not per-genesis (every carrier already binds `genesis_id`).
pub const TAG_DSM_DEVTREE_DELEGATION_GENESIS_SENTINEL_V1: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/devtree-delegation/genesis-sentinel/v1");
/// Transition chain origin (registry §5.18): `H(tag ‖ 0x00)` over EMPTY
/// input. Distinct from the delegation sentinel so a delegation-parent field
/// can never validate against a transition origin.
pub const TAG_DSM_DEVTREE_TRANSITION_GENESIS_SENTINEL_V1: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/devtree-transition/genesis-sentinel/v1");
/// Content-addressing namespaces for the three policy objects a vault names.
/// A vault state carries them as addresses, so a verifier that fetches one
/// re-derives `immutable_addr(tag, CCB(policy))` and refuses bytes that do not
/// authenticate to the address it asked for — the arithmetic first, the class
/// agreement after decoding.
pub const TAG_DSM_MARKET_POLICY_OBJECT: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/market-policy-object/v1");
pub const TAG_DSM_RELEASE_POLICY_OBJECT: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/release-policy-object/v1");
pub const TAG_DSM_FEE_POLICY_OBJECT: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/fee-policy-object/v1");

/// Canonical DLV state commitment: `c_n = H(tag ‖ 0x00 ‖ CCB(V_n))`, over the
/// `VaultStateV2` encoding of the CCB object registry (class `0x0001`).
pub const TAG_DSM_VAULT_STATE: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/vault-state");
/// The genesis lineage edge: `h_0 = H(tag ‖ 0x00 ‖ vault_id)`. Commits the
/// vault identity and nothing else — birth reserves, `S` and `q` are already
/// members of `V_0`.
pub const TAG_DSM_VAULT_STATE_PARENT_GENESIS_V2: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/vault-state-parent/genesis/v2");
/// Canonical storage-set identity: `storage_set_id = H(tag ‖ 0x00 ‖ CCB(S))`
/// over the ordinary `StorageSet` CCB object (class `0x0002`, schema 2).
///
/// The tag is `DSM/storage-set`, matching the normative domain table. The
/// shipping `DSM/storage-set/v1` is **burned** by the state-identity cut: it
/// tagged the frozen envelope-less layout, which was kept only because
/// deployed anchors committed set ids under it. Those anchors are deleted, so
/// both the layout and its tag go.
pub const TAG_DSM_STORAGE_SET: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/storage-set");
/// Immutable namespace for a published `AnchorPresentationV3` — the owner's
/// complete verification bundle for one vault state (proto bytes as payload).
/// The object is pure transport: every claim inside is re-derived by the
/// consumer through P0–P6, so content-addressing it is about tamper-evident
/// distribution, not about making the bytes authoritative.
pub const TAG_DSM_ANCHOR_PRESENTATION_V1: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/anchor-presentation/v1");
/// Content address of an A-side receipt-evidence artifact (ADR 0003).
///
/// Separated BY ROLE from the B-side tag below. Every evidence artifact is a
/// byte blob, so an undifferentiated `H(full_bytes)` would make an A-side
/// object, a B-side delta, and any future evidence type structurally
/// interchangeable -- a reference obtained in one role could be satisfied by an
/// object produced for another. The role is part of the identity.
pub const TAG_DSM_RECEIPT_EVIDENCE_A: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/receipt-evidence/A/v1");
/// Content address of a B-side countersign delta artifact (ADR 0003).
pub const TAG_DSM_RECEIPT_EVIDENCE_B: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/receipt-evidence/B/v1");
/// The online recipient's B-side receipt response target: the standard
/// session-bound target extended with the recipient's own canonical
/// relationship pair (`b_parent_tip ‖ b_child_tip`) for the applied step, so
/// `sig_b` authenticates the pair the sender pins as the peer's head.
pub const TAG_DSM_RECEIPT_B_CANONICAL: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/receipt-b-canonical/v1");
/// Signing target of a `RelationshipFinalizedV1` certificate: the canonical
/// concatenation of its seven 32-byte fields.
pub const TAG_DSM_RELATIONSHIP_FINALIZED: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/relationship-finalized/v1");
/// Content address of a frozen `RelationshipFinalizedV1` artifact (role-separated
/// like the evidence tags above).
pub const TAG_DSM_RELATIONSHIP_FINALIZED_ARTIFACT: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/relationship-finalized-artifact/v1");
/// One relationship instance: the relationship key and the tip its ESTABLISH
/// step reached (DSM Amendment A34).
pub const TAG_DSM_RELATIONSHIP_INSTANCE: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/relationship-instance/v1");
/// The seed of a device's relationship write key, keyed by its master seed
/// (DSM Amendment A34).
pub const TAG_DSM_RELATIONSHIP_WRITE_KEY: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/relationship-write-key/v1");
/// An inbox's route digest: the recipient's genesis, device and tip, each
/// hashed on its own axis (DSM Amendment A34).
pub const TAG_DSM_B0X_ROUTE: TaggedHashDomain<'static> = crate::tagged_domain!(b"DSM/b0x-route/v1");
/// A locked inbox address: a route digest bound to the recipient's write
/// lock (DSM Amendment A34).
pub const TAG_DSM_B0X_LOCKED: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/b0x-locked/v1");
/// The seed of a relationship's write lock, keyed by the recipient's master
/// seed (DSM Amendment A34).
pub const TAG_DSM_RELATIONSHIP_WRITE_LOCK: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/relationship-write-lock/v1");
/// What a recipient's AK signs to bind its write lock to one relationship
/// instance, itself and the sender (DSM Amendment A34).
pub const TAG_DSM_RELATIONSHIP_WRITE_LOCK_BINDING: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/relationship-write-lock-binding/v1");
/// The seed of the key a device publishes in its directory entry and locks
/// its first write to each new relationship with, keyed by its master seed
/// (DSM Amendment A37).
pub const TAG_DSM_FIRST_INBOX_LOCK: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/first-inbox-lock/v1");
/// The seed of a device's cell lock, the key its directory entry publishes
/// and every cell the device owns is bound to, keyed by its master seed (owner
/// ruling, 2026-11-19: what a person pays for is theirs, and only their key
/// writes it).
pub const TAG_DSM_CELL_LOCK: TaggedHashDomain<'static> = crate::tagged_domain!(b"DSM/cell-lock/v1");
/// An owned cell's address: the cell's route bound to its owner's cell lock.
pub const TAG_DSM_OWNED_CELL: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/owned-cell/v1");
/// What an owner's cell lock signs for one write to one of its cells.
pub const TAG_DSM_OWNED_CELL_WRITE: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/owned-cell-write/v1");
/// What a device's AK signs for one write to its own directory cell.
pub const TAG_DSM_DIRECTORY_CELL_WRITE: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/directory-cell-write/v1");
/// What a writer's key signs for one write to an inbox address (DSM
/// Amendment A34).
pub const TAG_DSM_SPOOL_WRITE: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/spool-write/v1");
/// The commitment of a written envelope's bytes (DSM Amendment A34).
pub const TAG_DSM_SPOOL_WRITE_ENVELOPE: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/spool-write-envelope/v1");
/// The seed of the key a device rings its doorbell on one storage node with,
/// keyed by its master seed, one per node: only that device replaces or
/// removes its doorbell there, and no node holds a key another node takes.
/// A doorbell only wakes a device; nothing it holds is verified by anyone.
pub const TAG_DSM_B0X_DOORBELL_KEY: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/b0x-doorbell-key/v1");
/// What a node names a doorbell by: the hash of its key, so the key itself
/// is never kept.
pub const TAG_DSM_B0X_DOORBELL: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/b0x-doorbell/v1");
/// What a sender's AK signs to bind its relationship write key to one
/// relationship instance and one recipient (DSM Amendment A34).
pub const TAG_DSM_RELATIONSHIP_WRITE_KEY_BINDING: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/relationship-write-key-binding/v1");
/// What a relationship write key signs to prove its holder has the secret
/// (DSM Amendment A34).
pub const TAG_DSM_RELATIONSHIP_WRITE_KEY_POSSESSION: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/relationship-write-key-possession/v1");
/// A write grant's identifier: its fields before the identifier (DSM
/// Amendment A34).
pub const TAG_DSM_RELATIONSHIP_WRITE_GRANT_ID: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/relationship-write-grant-id/v1");
/// What a relationship's write lock signs to grant a sender's write key the
/// recipient's inbox for one relationship instance (DSM Amendment A34).
pub const TAG_DSM_RELATIONSHIP_WRITE_GRANT: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/relationship-write-grant/v1");
/// The restart statement both AKs of a relationship sign to continue one
/// device's per-step EK cert chain from the exact step it names, at the
/// agreed accepted tip (cert resync, DSM Amendment A20).
pub const TAG_DSM_CERT_RESTART: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/cert-restart/v1");
/// The statement the restarting device's AK signs to ask its counterparty for
/// a restart: the relationship, the agreed accepted tip, the epoch, the
/// preserved acceptance commitment and its new key (DSM Amendment A20).
pub const TAG_DSM_CERT_RESTART_REQUEST: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/cert-restart-request/v1");
/// The statement the counterparty's AK signs once it recorded a restart step:
/// that step's address and the counterparty's own latest step (DSM Amendment
/// A20).
pub const TAG_DSM_CERT_RESTART_DONE: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/cert-restart-done/v1");
pub const TAG_DSM_SMT_PROOF: TaggedHashDomain<'static> = crate::tagged_domain!(b"DSM/smt-proof");
pub const TAG_DSM_SPARSE_IDX: TaggedHashDomain<'static> = crate::tagged_domain!(b"DSM/sparse-idx");
pub const TAG_DSM_STATE_ENTROPY: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/state-entropy");
pub const TAG_DSM_TRANSITION: TaggedHashDomain<'static> = crate::tagged_domain!(b"DSM/transition");
pub const TAG_DSM_WAL_KEY_CTX: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/wal-key-ctx");
