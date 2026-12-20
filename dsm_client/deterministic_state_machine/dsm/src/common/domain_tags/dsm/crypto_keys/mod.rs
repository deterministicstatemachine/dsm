// SPDX-License-Identifier: MIT OR Apache-2.0

//! DSM namespace tags: crypto keys

// TAGS below is consumed only by the cfg(test) `all_tags()` collector, so
// both it and this import are test-only in a non-test build.
#[cfg(test)]
use crate::crypto::domain::TaggedHashDomain;

mod commitments;
mod key_derivation;
mod nonce_randomness;

pub use commitments::*;
pub use key_derivation::*;
pub use nonce_randomness::*;

#[cfg(test)]
#[cfg(test)]
pub(super) const TAGS: &[TaggedHashDomain<'static>] = &[
    TAG_DSM_ATTRACTOR_COMMIT,
    TAG_DSM_BALANCE_COMMIT,
    TAG_DSM_BTC_NONCE,
    TAG_DSM_CERT_CHAIN_SK_AEAD,
    TAG_DSM_CODEC_HASH,
    TAG_DSM_EK_CERT,
    TAG_DSM_EK_V1,
    TAG_DSM_EXTERNAL_COMMIT_HASH,
    TAG_DSM_EXTERNAL_COMMIT_ID,
    TAG_DSM_KYBER_COINS_V1,
    TAG_DSM_KYBER_SS,
    TAG_DSM_SPOOL_SEAL,
    TAG_DSM_DEVICE_DIRECTORY_KEY,
    TAG_DSM_DEVICE_DIRECTORY_ENTRY,
    TAG_DSM_DEVICE_TOKEN_LIST,
    TAG_DSM_MERKLE_PATH,
    TAG_DSM_ML_KEM_KEYGEN_D,
    TAG_DSM_ML_KEM_KEYGEN_Z,
    TAG_DSM_ML_KEM_SEED,
    TAG_DSM_NEXT_ENTROPY,
    TAG_DSM_NONCE,
    TAG_DSM_RELATIONSHIP_NONCE,
    TAG_DSM_PK_HASH,
    TAG_DSM_PRECOMMIT,
    TAG_DSM_PRECOMMIT_INVALIDATION_PROOF_V2,
    TAG_DSM_REQUEST_HASH,
    TAG_DSM_SCRIPT_COMMIT,
    TAG_DSM_SIGNING_PREIMAGE,
    TAG_DSM_KDF_WALLET_ROOT_V1,
    TAG_DSM_KDF_DEVICE_ROOT_V1,
    TAG_DSM_KDF_S0_ROOT_V1,
    TAG_DSM_S0_V3,
    TAG_DSM_SMASTER_V3,
    TAG_DSM_DEVICE_SEED_V3,
    TAG_DSM_DEVICE_AK_V3,
    TAG_DSM_ATTA_V3,
    TAG_DSM_CHAIN_HEAD_AT_REST_V3,
    TAG_DSM_SDK_ENTROPY_V3,
    TAG_DSM_RECOVERY_AEAD_V2,
    TAG_DSM_RECOVERY_AUTHORITY_V2,
    TAG_DSM_ESCROW_SESSION_KEY_V2,
    TAG_DSM_ESCROW_START_ENTROPY_V1,
    TAG_DSM_ML_KEM_IDENTITY_V1,
    TAG_DSM_KYBER_RECIPIENT_PUB_V1,
    TAG_DSM_SPHINCS_SEED,
    TAG_DSM_STEP_SALT,
    TAG_DSM_TLS_CERT_HASH,
    TAG_DSM_TOKEN_HASH,
    TAG_DSM_TX_HASH,
    TAG_ONLINE_TX_ID_V2,
    TAG_DSM_WALK_SEED,
    TAG_DSM_WALK_STEP,
];
