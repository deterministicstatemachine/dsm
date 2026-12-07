// SPDX-License-Identifier: MIT OR Apache-2.0

//! DSM namespace tags: bilateral transport

use crate::crypto::domain::TaggedHashDomain;

/// An inbox address's genesis axis (`crypto::spool_address`).
pub const TAG_DSM_B0X_G: TaggedHashDomain<'static> = crate::tagged_domain!(b"DSM/b0x-G");
/// An inbox address's device axis.
pub const TAG_DSM_B0X_D: TaggedHashDomain<'static> = crate::tagged_domain!(b"DSM/b0x-D");
/// An inbox address's relationship-tip axis.
pub const TAG_DSM_B0X_T: TaggedHashDomain<'static> = crate::tagged_domain!(b"DSM/b0x-T");
/// An acceptance reply's spool message id.
pub const TAG_DSM_B0X_REPLY_MESSAGE_ID: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/b0x-reply-message-id");
/// A certificate resync message's spool message id.
pub const TAG_DSM_B0X_CERTRESYNC_MESSAGE_ID: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/b0x-certresync-message-id");
/// The content digest a reader keeps one copy of a spool message by.
pub const TAG_DSM_B0X_ENVELOPE_CONTENT: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/b0x-envelope-content");
/// A payment's intent id (DSM Amendment A45): over the sender's device id, its
/// persisted payment sequence and the canonical operation digest. It names the
/// relationship's send gate from staging, before any receipt exists.
pub const TAG_DSM_PAYMENT_INTENT_ID: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/payment-intent-id/v1");
/// The spool message id a transfer goes under, from its receipt commitment.
pub const TAG_DSM_B0X_SUBMISSION_ID: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/b0x-submission-id/v1");
/// The spool message id an artifact of a transfer goes under, from its
/// content digest (ADR 0003).
pub const TAG_DSM_B0X_ARTIFACT_SUBMISSION_ID: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/b0x-artifact-submission-id/v1");
pub const TAG_DSM_B0X_UNILATERAL: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/B0X/UNILATERAL");
pub const TAG_DSM_BILATERAL_COMMIT: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/bilateral-commit");
pub const TAG_DSM_BILATERAL_OP_COMMIT: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/bilateral-op-commit");
pub const TAG_DSM_BILATERAL_PARAMS_HASH: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/bilateral-params-hash");
pub const TAG_DSM_BILATERAL_STATE: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/bilateral-state");
pub const TAG_DSM_BLE_FRAME: TaggedHashDomain<'static> = crate::tagged_domain!(b"DSM/ble-frame");
pub const TAG_DSM_BLE_FRAME_CHECKSUM: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/ble-frame-checksum");
/// `H(tag ‖ label ‖ transcript ‖ secret)` — each key of a BLE link session's
/// handshake and of its two directions (DSM Amendment A27).
pub const TAG_DSM_BLE_LINK_KEY: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/ble-link/key/v1");
/// `H(tag ‖ label ‖ parts…)` — a BLE link handshake's transcript at each of
/// its three messages (DSM Amendment A27).
pub const TAG_DSM_BLE_LINK_TRANSCRIPT: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/ble-link/transcript/v1");
pub const TAG_DSM_CHAIN_TIP: TaggedHashDomain<'static> = crate::tagged_domain!(b"DSM/CHAIN_TIP");
pub const TAG_DSM_CHAIN_TIP_ID: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/chain-tip-id");
pub const TAG_DSM_ENVELOPE_ID: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/ENVELOPE_ID");
pub const TAG_DSM_ENVELOPE_MSGID: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/envelope-msgid");
pub const TAG_DSM_KYBER_IDENTITY_BINDING: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/kyber-identity-binding");
pub const TAG_DSM_OFFLINE_KEY_CTX: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/offline-key-ctx");
pub const TAG_DSM_OFFLINE_TX_CTX: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/offline-tx-ctx");
pub const TAG_DSM_RELATIONSHIP: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/relationship");
pub const TAG_DSM_RELATIONSHIP_KEY: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/relationship-key");
pub const TAG_DSM_SDK_BILATERAL_ENTRY_V1: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/sdk/bilateral-entry/v1");

#[cfg(test)]
pub(super) const TAGS: &[TaggedHashDomain<'static>] = &[
    TAG_DSM_B0X_G,
    TAG_DSM_B0X_D,
    TAG_DSM_B0X_T,
    TAG_DSM_B0X_REPLY_MESSAGE_ID,
    TAG_DSM_B0X_CERTRESYNC_MESSAGE_ID,
    TAG_DSM_B0X_ENVELOPE_CONTENT,
    TAG_DSM_B0X_SUBMISSION_ID,
    TAG_DSM_PAYMENT_INTENT_ID,
    TAG_DSM_B0X_ARTIFACT_SUBMISSION_ID,
    TAG_DSM_B0X_UNILATERAL,
    TAG_DSM_BILATERAL_COMMIT,
    TAG_DSM_BILATERAL_OP_COMMIT,
    TAG_DSM_BILATERAL_PARAMS_HASH,
    TAG_DSM_BILATERAL_STATE,
    TAG_DSM_BLE_FRAME,
    TAG_DSM_BLE_FRAME_CHECKSUM,
    TAG_DSM_BLE_LINK_KEY,
    TAG_DSM_BLE_LINK_TRANSCRIPT,
    TAG_DSM_CHAIN_TIP,
    TAG_DSM_CHAIN_TIP_ID,
    TAG_DSM_ENVELOPE_ID,
    TAG_DSM_ENVELOPE_MSGID,
    TAG_DSM_KYBER_IDENTITY_BINDING,
    TAG_DSM_OFFLINE_KEY_CTX,
    TAG_DSM_OFFLINE_TX_CTX,
    TAG_DSM_RELATIONSHIP,
    TAG_DSM_RELATIONSHIP_KEY,
    TAG_DSM_SDK_BILATERAL_ENTRY_V1,
];
