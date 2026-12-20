// SPDX-License-Identifier: MIT OR Apache-2.0

//! DSM namespace tags: device identity domains

use crate::crypto::domain::TaggedHashDomain;

pub const TAG_DSM_DEVICE: TaggedHashDomain<'static> = TaggedHashDomain::from_static(b"DSM/device");
pub const TAG_DSM_DEVICE_ENTROPY: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/device-entropy");
pub const TAG_DSM_DEVICE_FINGERPRINT: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/device-fingerprint");
pub const TAG_DSM_DEVICE_ID_GEN: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/device-id-gen");
pub const TAG_DSM_DEVID: TaggedHashDomain<'static> = TaggedHashDomain::from_static(b"DSM/devid");
pub const TAG_DSM_GENESIS_DEVICE_COMMIT: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/genesis-device-commit");
pub const TAG_DSM_GENESIS_DEVICE_ENTROPY: TaggedHashDomain<'static> =
    crate::tagged_domain!(b"DSM/genesis-device-entropy");
