// SPDX-License-Identifier: Apache-2.0

//! Part II §10 to §12, rebuild step R8: publish the objects a producer hands
//! back, and fetch them back by locator.
//!
//! Publishing is three member operations and one read: put the exact bytes
//! under their kind's namespace at every member, append the address under
//! each locator Core assigns to the kind, then read the object back and let
//! Core derive `Stored` from the raw answers. The fanout's own accounting is
//! never the fact: a producer that needs `Stored` — `SetupRegistered`, and
//! "each put and `Stored`" at stage 4 — gets it from what the members
//! return, exactly as a verifier will.
//!
//! Fetching is Part II §11 as Core states it: every candidate under the
//! locator is fetched, its identity recomputed from the bytes by the kind's
//! recognizer, and the one whose identity is the locator is kept. What a
//! member appended proves nothing by itself.

use dsm::common::domain_tags::{
    TAG_DSM_SOFI_DLV_POLICY_FULFILLMENT, TAG_DSM_SOFI_FULFILLMENT_ID,
    TAG_DSM_SOFI_PREIMAGE_LOCATOR, TAG_DSM_SOFI_REL_INDEX, TAG_DSM_SOFI_SETUP_REF,
    TAG_DSM_SOFI_TRADER_PRECOMMIT_ID,
};
use dsm::sofi::derive;
use dsm::sofi::publication::{
    recognize_fulfillment, recognize_policy_fulfillment, recognize_precommit, recognize_preimage,
    recognize_setup, recognize_setup_by_relationship, Locator, Publication, Signed,
};
use dsm::sofi::storage::{Discovered, Resolved};
use dsm::sofi::wire::{
    DlvPolicyFulfillmentBody, SettlementPreimage, SofiSetupBody, TraderFulfillmentBody,
    TraderPrecommitBody,
};
use dsm::types::error::DsmError;

/// Candidates one locator scan may examine before it is `Unavailable`.
pub const LOCATOR_BUDGET: usize = 64;
use crate::sdk::sofi_sdk::{Produced, ToPublish};
use crate::sdk::storage_io::{append_to_index, put_immutable, resolve_locator, resolve_locator_all};
use crate::sdk::storage_set::StorageSet;

use std::collections::BTreeMap;

type D32 = [u8; 32];

fn wire_err(e: impl core::fmt::Display) -> DsmError {
    DsmError::verification(format!("sofi publication: {e}"))
}

/// What publishing one object established.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Published {
    /// The content address the members computed and the reader recomputes.
    pub addr: D32,
    /// `Stored(o)`, read back from the members after the put.
    pub stored: bool,
    /// Each locator the address was appended under, with the number of
    /// members that took the append.
    pub indexed: Vec<(Locator, u32)>,
}

/// What this process published and read back `Stored`, with every locator
/// taken, by storage set and address. An address is its bytes and `Stored`
/// never ends (§5: there is no overwrite path), so publishing the same object
/// again in the same process puts, indexes and reads nothing: the first
/// publication is the fact. A process that stopped before it finished holds
/// nothing here and publishes again.
static PUBLISHED: std::sync::LazyLock<std::sync::Mutex<BTreeMap<(D32, D32), Published>>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(BTreeMap::new()));

fn published_before(set: &StorageSet, addr: &D32) -> Result<Option<Published>, DsmError> {
    Ok(PUBLISHED
        .lock()
        .map_err(|e| wire_err(format!("the published objects: {e}")))?
        .get(&(crate::sdk::route_seats::reached_at(set), *addr))
        .cloned())
}

/// Put `object` at every member, index it under every locator of its kind,
/// once per process for each object. `stored` is three members' answers that
/// they took it (SoFi Amendment S42): nothing is read back. A reader decides
/// `Stored` for itself from what members serve; a member that answered and
/// does not serve makes the object unavailable, which no read-back could
/// prevent, and never makes anything else accepted.
pub async fn publish(set: &StorageSet, object: &Publication<'_>) -> Result<Published, DsmError> {
    let bytes = object.object_bytes().map_err(wire_err)?;
    let addr = dsm::storage_object::immutable_addr(object.namespace(), &bytes);
    if let Some(published) = published_before(set, &addr)? {
        return Ok(published);
    }
    let (addr, took) = put_immutable(set, object.namespace(), &bytes).await?;
    // A cell value that holds this object names it and does not send its
    // bytes again; a member that did not take it is given it then.
    if took > 0 {
        crate::sdk::value_parts::remember(object.namespace(), &bytes);
    }
    // Each locator is an index of its own: the appends go at once, and are
    // reported in the order the object names its locators.
    let addr_ref = &addr;
    let indexed =
        futures::future::try_join_all(object.locators().map_err(wire_err)?.into_iter().map(
            |locator| async move {
                let took =
                    append_to_index(set, locator.index_namespace, &locator.locator, addr_ref)
                        .await?;
                Ok::<_, DsmError>((locator, took))
            },
        ))
        .await?;
    let stored = took as usize >= dsm::sofi::wire::STORAGE_FINALITY_COUNT;
    let published = Published {
        addr,
        stored,
        indexed,
    };
    // Stored, every locator taken: the object is its bytes for every
    // later reader in this process, which takes it from here and fetches
    // nothing.
    if published.stored && published.indexed.iter().all(|(_, took)| *took > 0) {
        for (locator, _) in &published.indexed {
            crate::storage::client_db::own_publication::keep(
                locator.index_namespace,
                &locator.locator,
                &addr,
                &bytes,
            )
            .map_err(|e| wire_err(format!("own publication: {e}")))?;
        }
        crate::sdk::final_reads::keep_stored_object(&addr, &bytes);
        crate::sdk::final_reads::keep_object(object.namespace(), &addr, &bytes);
        PUBLISHED
            .lock()
            .map_err(|e| wire_err(format!("the published objects: {e}")))?
            .insert(
                (crate::sdk::route_seats::reached_at(set), addr),
                published.clone(),
            );
    }
    Ok(published)
}

/// Publish everything a produced operation hands back. `operation_signature`
/// is the signature the caller made over `produced.signs`; it completes the
/// envelope of the kind that signs through the operation — the setup's
/// `m_setup`, the fulfillment's `m_F`. Nothing is published before that
/// signature exists, because the object a member stores is the signed one.
pub async fn publish_produced(
    set: &StorageSet,
    produced: &Produced,
    operation_signature: &[u8],
) -> Result<Vec<Published>, DsmError> {
    let publications = produced_publications(produced, operation_signature);
    // Every object is built and signed before any is put, and none waits on
    // another's answer: they are published at once, each put before its
    // locators are appended ([`publish`]), and reported in the order
    // produced. The caller reads each back Stored before going on.
    publish_all(set, &publications).await
}

/// Publish `publications` at once, each put before its locators are
/// appended ([`publish`]), reported in the order given.
pub async fn publish_all(
    set: &StorageSet,
    publications: &[Publication<'_>],
) -> Result<Vec<Published>, DsmError> {
    futures::future::try_join_all(publications.iter().map(|object| publish(set, object))).await
}

/// The objects a produced operation hands back, each complete:
/// `operation_signature` completes the kinds that sign through the
/// operation (the setup's `m_setup`, the fulfillment's `m_F`).
pub fn produced_publications<'a>(
    produced: &'a Produced,
    operation_signature: &'a [u8],
) -> Vec<Publication<'a>> {
    produced
        .publish
        .iter()
        .map(|item| match item {
            ToPublish::Setup(body) => Publication::Setup {
                body,
                signature: operation_signature,
            },
            ToPublish::Precommit(body) => Publication::Precommit(body),
            ToPublish::Preimage(preimage) => Publication::Preimage(preimage),
            ToPublish::PolicyFulfillment(body) => Publication::PolicyFulfillment(body),
            ToPublish::Fulfillment(body) => Publication::Fulfillment {
                body,
                signature: operation_signature,
            },
            ToPublish::PreBalance(balance) => Publication::TraderPreBalance(balance),
        })
        .collect()
}

async fn fetch<T>(
    set: &StorageSet,
    index_namespace: &[u8],
    locator: &D32,
    recognize: impl Fn(&[u8]) -> Option<(D32, T)>,
) -> Result<Resolved<T>, DsmError> {
    // An object this device published `Stored` under the locator, whose
    // identity its bytes re-derive as the locator, is the object.
    if let Some(own) = own_published(index_namespace, locator, &recognize)?
        .into_iter()
        .next()
    {
        return Ok(Resolved::Kept(own));
    }
    resolve_locator(set, index_namespace, locator, LOCATOR_BUDGET, recognize).await
}

/// What this device published `Stored` under `(index_namespace, locator)`
/// that `recognize` recognizes as naming the locator.
pub(crate) fn own_published<T>(
    index_namespace: &[u8],
    locator: &D32,
    recognize: &impl Fn(&[u8]) -> Option<(D32, T)>,
) -> Result<Vec<T>, DsmError> {
    let objects = crate::storage::client_db::own_publication::at(index_namespace, locator)
        .map_err(|e| wire_err(format!("own publications: {e}")))?;
    Ok(objects
        .iter()
        .filter_map(|bytes| recognize(bytes))
        .filter(|(identity, _)| identity == locator)
        .map(|(_, object)| object)
        .collect())
}

/// The setup at `ρ`: `Kept` once its envelope is `Stored` and re-derives `ρ`.
pub async fn fetch_setup(
    set: &StorageSet,
    setup_ref: &D32,
) -> Result<Resolved<Signed<SofiSetupBody>>, DsmError> {
    fetch(
        set,
        TAG_DSM_SOFI_SETUP_REF.source_bytes(),
        setup_ref,
        recognize_setup,
    )
    .await
}

/// The exact `Stored` envelope bytes of the setup at `ρ`: what `SetupValid`
/// and conformance item 6 are decided over.
pub async fn fetch_setup_bytes(
    set: &StorageSet,
    setup_ref: &D32,
) -> Result<Resolved<Vec<u8>>, DsmError> {
    fetch(
        set,
        TAG_DSM_SOFI_SETUP_REF.source_bytes(),
        setup_ref,
        |bytes| recognize_setup(bytes).map(|(rho, ..)| (rho, bytes.to_vec())),
    )
    .await
}

/// DISCOVERY of the setups trader `(G, DevID)` published for vault `v`, by
/// the relationship index key: every recognized setup envelope whose body
/// names that relationship, in append order.
///
/// The relationship index is references, never authority. A trader has one
/// setup per vault by construction — the relationship leaf is inserted from
/// absent exactly once in the trader's own tree, and the producer refuses a
/// second — but nothing stops a trader from PUBLISHING more than one body
/// (one never admitted, one built later at another `p`), and the index holds
/// them all. Which one applies is Core's question, answered by `ρ`: the
/// reference a precommit leg names and conformance checks (`fetch_setup`),
/// never by which arrived first here.
pub async fn fetch_setup_for(
    set: &StorageSet,
    genesis: &D32,
    device_id: &D32,
    vault_id: &D32,
) -> Result<Discovered<Signed<SofiSetupBody>>, DsmError> {
    resolve_locator_all(
        set,
        TAG_DSM_SOFI_REL_INDEX.source_bytes(),
        &derive::relationship_index_key(genesis, device_id, vault_id),
        LOCATOR_BUDGET,
        recognize_setup_by_relationship,
    )
    .await
}

/// `P` by `PrecommitId`, with the signature its envelope carries.
pub async fn fetch_precommit(
    set: &StorageSet,
    precommit_id: &D32,
) -> Result<Resolved<TraderPrecommitBody>, DsmError> {
    fetch(
        set,
        TAG_DSM_SOFI_TRADER_PRECOMMIT_ID.source_bytes(),
        precommit_id,
        precommit_at,
    )
    .await
}

/// `P` as storage holds it, bare (SoFi Amendment S40), with its id. Bytes
/// that are not a canonical `P` are not this locator's object.
fn precommit_at(bytes: &[u8]) -> Option<(D32, TraderPrecommitBody)> {
    match recognize_precommit(bytes) {
        Ok(found) => Some(found),
        Err(why) => {
            log::info!("[sofi fetch] not a precommit: {why}");
            None
        }
    }
}

/// `P(E)` by `E`: the one preimage under `L(E)` that recomputes `E`.
pub async fn fetch_preimage(
    set: &StorageSet,
    external_commitment: &D32,
) -> Result<Resolved<SettlementPreimage>, DsmError> {
    fetch(
        set,
        TAG_DSM_SOFI_PREIMAGE_LOCATOR.source_bytes(),
        &derive::preimage_locator(external_commitment),
        recognize_preimage,
    )
    .await
}

/// `G_j` by `PolicyFulfillmentId_j`.
pub async fn fetch_policy_fulfillment(
    set: &StorageSet,
    policy_fulfillment_id: &D32,
) -> Result<Resolved<DlvPolicyFulfillmentBody>, DsmError> {
    fetch(
        set,
        TAG_DSM_SOFI_DLV_POLICY_FULFILLMENT.source_bytes(),
        policy_fulfillment_id,
        recognize_policy_fulfillment,
    )
    .await
}

/// `F` by `FulfillmentId`, with the signature its envelope carries.
pub async fn fetch_fulfillment(
    set: &StorageSet,
    fulfillment_id: &D32,
) -> Result<Resolved<Signed<TraderFulfillmentBody>>, DsmError> {
    fetch(
        set,
        TAG_DSM_SOFI_FULFILLMENT_ID.source_bytes(),
        fulfillment_id,
        recognize_fulfillment,
    )
    .await
}

#[cfg(test)]
mod own_publication_tests {
    //! What this device published is answered from what it kept only when
    //! the kept bytes re-derive the locator they are asked for (SoFi
    //! Amendment S44): bytes kept under another identity's locator are never
    //! the object.

    use super::*;

    /// An object's identity, derived from its bytes alone.
    fn identity(bytes: &[u8]) -> Option<(D32, Vec<u8>)> {
        Some((dsm::storage_cell::entry_digest(bytes), bytes.to_vec()))
    }

    #[test]
    #[serial_test::serial]
    fn a_kept_object_is_answered_only_under_the_identity_its_bytes_derive() {
        crate::economic_fixtures::use_test_storage_dir();
        crate::storage::client_db::reset_database_for_tests();
        let namespace = TAG_DSM_SOFI_SETUP_REF.source_bytes();
        let object = b"the object this device published".to_vec();
        let its_locator = dsm::storage_cell::entry_digest(&object);
        crate::storage::client_db::own_publication::keep(
            namespace,
            &its_locator,
            &its_locator,
            &object,
        )
        .expect("kept");
        // Bytes planted under another object's locator: kept here, but they
        // derive their own identity, not the one asked for.
        let other_locator = dsm::storage_cell::entry_digest(b"another object");
        let planted = b"planted under another identity".to_vec();
        crate::storage::client_db::own_publication::keep(
            namespace,
            &other_locator,
            &dsm::storage_cell::entry_digest(&planted),
            &planted,
        )
        .expect("kept");
        assert_eq!(
            own_published(namespace, &its_locator, &identity).expect("read"),
            vec![object]
        );
        assert_eq!(
            own_published(namespace, &other_locator, &identity).expect("read"),
            Vec::<Vec<u8>>::new(),
            "bytes that derive another identity are not the object at this locator"
        );
    }
}
