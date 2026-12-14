// SPDX-License-Identifier: MIT OR Apache-2.0

//! The payer's carry bundle on the storage nodes' generic immutable store, appended under a locator both sides compute
//! from the payment itself: the payer's genesis, device and debit position. No node change: any `DSM/` namespace is
//! an immutable object's, and the index takes an address the member holds.
//!
//! Anyone may append under a locator. A candidate counts only when its bytes are a bundle whose carry names that same
//! payer and position; the payee then binds it to the native debit ([`super::bind`]) and takes the first that binds.
//! The bundles are read here, outside the process's object store, so they never push the native flow's kept objects
//! out.

use dsm::crypto::domain::TaggedHashDomain;
use dsm::types::error::DsmError;

use crate::sdk::storage_node_sdk::{IndexRead, SetClient};
use crate::sdk::storage_set::StorageSet;

use super::bind::{decode_bundle, Bundle};
use super::engine::D32;

/// The bundle's object namespace.
pub const NS_BUNDLE: TaggedHashDomain<'static> = TaggedHashDomain::from_static(b"DSM/economic-proof/carry-bundle/v1");
/// The index namespace the bundle's address is appended under.
pub const NS_LOCATOR: TaggedHashDomain<'static> = TaggedHashDomain::from_static(b"DSM/economic-proof/carry-locator/v1");

/// Candidates read under one locator, at most: a flood of appends costs this many object reads and no more.
pub const CANDIDATES_AT_MOST: usize = 8;

/// The locator of the payer's carry of its debit at `position`.
pub fn locator(genesis: &D32, device: &D32, position: u64) -> D32 {
    let mut h = dsm::crypto::blake3::dsm_domain_hasher(NS_LOCATOR);
    h.update(genesis);
    h.update(device);
    h.update(&position.to_be_bytes());
    *h.finalize().as_bytes()
}

/// What a publish reached: the bundle's address and how many members took the bundle and the index entry.
pub struct Published {
    pub address: D32,
    pub took_object: u32,
    pub took_index: u32,
}

/// Put the bundle at every member and append its address under the payer's locator.
pub async fn publish(set: &StorageSet, locator: &D32, bundle: &[u8]) -> Result<Published, DsmError> {
    let client = SetClient::new(set)?;
    let took_object = client.put_immutable(NS_BUNDLE, bundle).await;
    let address = dsm::storage_object::immutable_addr(NS_BUNDLE, bundle);
    let took_index = client.append_index(NS_LOCATOR.source_bytes(), locator, &address).await;
    Ok(Published { address, took_object, took_index })
}

/// What one read of a locator found.
pub struct Found {
    /// Every bundle whose carry names the payer and position the locator is computed from, in index order, with its
    /// size in bytes.
    pub bundles: Vec<(Bundle, usize)>,
    /// How many candidates were read.
    pub read: usize,
    /// Why each other candidate was passed over.
    pub passed_over: Vec<String>,
}

/// The bundles under `locator`.
pub async fn candidates(set: &StorageSet, locator: &D32) -> Result<Found, DsmError> {
    let client = SetClient::new(set)?;
    let reads = client
        .read_index_after(NS_LOCATOR.source_bytes(), locator, &[], CANDIDATES_AT_MOST)
        .await;
    let merged: Vec<Option<dsm::sofi::storage::MemberIndex>> =
        reads.iter().map(|read| read.as_ref().map(IndexRead::member_index)).collect();
    let addrs = match dsm::sofi::storage::merge_index_reads(&merged) {
        dsm::sofi::storage::IndexCandidates::Candidates { addrs, .. } => addrs,
        dsm::sofi::storage::IndexCandidates::Unavailable => {
            return Err(DsmError::storage("no member answered the carry locator's index", None::<std::io::Error>))
        }
    };
    let mut found = Found { bundles: Vec::new(), read: addrs.len().min(CANDIDATES_AT_MOST), passed_over: Vec::new() };
    for addr in addrs.iter().take(CANDIDATES_AT_MOST) {
        let bytes = match dsm::sofi::storage::judge(addr, &client.get_immutable(addr).await) {
            dsm::sofi::storage::Candidate::Stored(bytes) | dsm::sofi::storage::Candidate::Seen(bytes) => bytes,
            dsm::sofi::storage::Candidate::Unestablished => {
                found.passed_over.push("no member served its bytes".into());
                continue;
            }
        };
        let size = bytes.len();
        let bundle = match decode_bundle(&bytes) {
            Ok(bundle) => bundle,
            Err(why) => {
                found.passed_over.push(format!("not a bundle: {why}"));
                continue;
            }
        };
        let names_locator = bundle
            .carry
            .0
            .economic
            .is_some_and(|s| locator_of(&s) == *locator);
        if names_locator {
            found.bundles.push((bundle, size));
        } else {
            found.passed_over.push("a bundle of another payer or position".into());
        }
    }
    Ok(found)
}

fn locator_of(s: &econ_aggregation::EconomicStatement) -> D32 {
    locator(&s.genesis, &s.device, s.position)
}
