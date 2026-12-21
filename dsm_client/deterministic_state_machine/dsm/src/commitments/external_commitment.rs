// SPDX-License-Identifier: MIT OR Apache-2.0

//! External commitment functionality
//!
//! This module provides functions to create external commitments,
//! which are commitments that are published to external systems.

use crate::crypto::blake3::dsm_domain_hasher;

/// Canonical source id for external commitments
pub fn external_source_id(source: &str) -> [u8; 32] {
    let mut hasher = dsm_domain_hasher(crate::common::domain_tags::TAG_DSM_EXTERNAL_SOURCE_ID);
    hasher.update(source.as_bytes());
    *hasher.finalize().as_bytes()
}

/// Canonical evidence hash (zero if evidence is empty)
pub fn external_evidence_hash(evidence: &[u8]) -> [u8; 32] {
    if evidence.is_empty() {
        return [0u8; 32];
    }
    let mut hasher = dsm_domain_hasher(crate::common::domain_tags::TAG_DSM_EXTERNAL_EVIDENCE);
    hasher.update(evidence);
    *hasher.finalize().as_bytes()
}

/// Create an external commitment by combining payload, source id, and evidence hash
///
/// # Parameters
/// - `commitment`: The internal commitment to externalize.
/// - `context`: The context string that identifies where this commitment is published.
///
/// # Returns
/// - A new commitment that includes both the original commitment and the context.
pub fn create_external_commitment(
    payload: &[u8],
    source_id: &[u8; 32],
    evidence_hash: &[u8; 32],
) -> [u8; 32] {
    let mut hasher = dsm_domain_hasher(crate::common::domain_tags::TAG_DSM_EXTERNAL_COMMIT_ID);
    hasher.update(source_id);
    hasher.update(payload);
    hasher.update(evidence_hash);
    *hasher.finalize().as_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_create_external_commitment() {
        let internal = b"internal commitment";
        let context = "ethereum";

        let source_id = external_source_id(context);
        let evidence_hash = external_evidence_hash(&[]);
        let external = create_external_commitment(internal, &source_id, &evidence_hash);

        // Output should be a BLAKE3 hash (32 bytes)
        assert_eq!(external.len(), 32);

        // The same input should produce the same output
        let external2 = create_external_commitment(internal, &source_id, &evidence_hash);
        assert_eq!(external, external2);

        // Different context should produce different output
        let external3 = create_external_commitment(
            internal,
            &external_source_id("solana"),
            &external_evidence_hash(&[]),
        );
        assert_ne!(external, external3);
    }
}
