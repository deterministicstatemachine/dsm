// SPDX-License-Identifier: MIT OR Apache-2.0

//! The payer's bundle on the storage nodes' generic immutable store, as two records appended under two locators both
//! sides compute from the payment itself (the payer's genesis, device and debit position): the debit's objects, as
//! soon as Core admits the debit, and the carry once it is proven. No node change: any `DSM/` namespace is an
//! immutable object's, and the index takes an address the member holds.
//!
//! Anyone may append under a locator. A carry candidate counts only when its bytes are a carry record whose carry
//! names that same payer and position; the payee binds the objects and then the carry to the native debit
//! ([`super::bind`]) and takes the first of each that binds.
//! The bundles are read here, outside the process's object store, so they never push the native flow's kept objects
//! out.
//!
//! The faucet reserve's lineage carries go the same way under their own namespaces: RC_g with the siblings of leaf
//! g + 1 under its history, appended under a locator of the register set and the generation. A claimant authenticates
//! a candidate by Core's reads of two reserve cells (`aggregation::endpoint::accept_reserve_head`), never by where it
//! was found; the siblings are refused by the reserve step unless they fold to the carry's own history.

use dsm::crypto::domain::TaggedHashDomain;
use dsm::types::error::DsmError;

use crate::sdk::storage_node_sdk::SetClient;
use crate::sdk::storage_set::StorageSet;

use super::bind::{decode_carry, decode_objects, DebitObjects};
use super::engine::{decode_node, encode_node, put, take, Node, D32};

pub use crate::sdk::payer_carries::{locator, CANDIDATES_AT_MOST, NS_BUNDLE, NS_LOCATOR};
use crate::sdk::payer_carries::locator_in;
/// The debit objects record's object namespace.
pub const NS_OBJECTS: TaggedHashDomain<'static> = TaggedHashDomain::from_static(b"DSM/economic-proof/debit-objects/v1");
/// The index namespace the debit objects record's address is appended under.
pub const NS_OBJECTS_LOCATOR: TaggedHashDomain<'static> =
    TaggedHashDomain::from_static(b"DSM/economic-proof/debit-objects-locator/v1");

/// The reserve-lineage bundle's object namespace.
pub const NS_RESERVE_BUNDLE: TaggedHashDomain<'static> = TaggedHashDomain::from_static(b"DSM/economic-proof/reserve-carry/v1");
/// The index namespace a reserve-lineage bundle's address is appended under.
pub const NS_RESERVE_LOCATOR: TaggedHashDomain<'static> =
    TaggedHashDomain::from_static(b"DSM/economic-proof/reserve-locator/v1");

/// The history witness record's object namespace: the siblings of leaf `q + 1` under a device's history at `q`,
/// published beside its carry at `q`, so a restore reads its head alone. A reader takes them only if they fold to the
/// history the head carry states.
pub const NS_WITNESS: TaggedHashDomain<'static> = TaggedHashDomain::from_static(b"DSM/economic-proof/history-witness/v1");
/// The index namespace a history witness record's address is appended under.
pub const NS_WITNESS_LOCATOR: TaggedHashDomain<'static> =
    TaggedHashDomain::from_static(b"DSM/economic-proof/history-witness-locator/v1");

/// The locator of the history witness a device publishes with its carry at `position`.
pub fn witness_locator(genesis: &D32, device: &D32, position: u64) -> D32 {
    locator_in(NS_WITNESS_LOCATOR, genesis, device, position)
}

/// The locator of the objects of the payer's debit at `position`.
pub fn objects_locator(genesis: &D32, device: &D32, position: u64) -> D32 {
    locator_in(NS_OBJECTS_LOCATOR, genesis, device, position)
}

/// What a publish reached: the bundle's address and how many members took the bundle and the index entry.
pub struct Published {
    pub address: D32,
    pub took_object: u32,
    pub took_index: u32,
}

/// Put the carry record at every member and append its address under the payer's locator.
pub async fn publish(set: &StorageSet, locator: &D32, record: &[u8]) -> Result<Published, DsmError> {
    publish_under(set, NS_BUNDLE, NS_LOCATOR, locator, record).await
}

/// Put a history witness record at every member and append its address under its witness locator.
pub async fn publish_witness(set: &StorageSet, locator: &D32, record: &[u8]) -> Result<Published, DsmError> {
    publish_under(set, NS_WITNESS, NS_WITNESS_LOCATOR, locator, record).await
}

/// Put the debit objects record at every member and append its address under the payer's objects locator.
pub async fn publish_objects(set: &StorageSet, locator: &D32, record: &[u8]) -> Result<Published, DsmError> {
    publish_under(set, NS_OBJECTS, NS_OBJECTS_LOCATOR, locator, record).await
}

async fn publish_under(
    set: &StorageSet,
    objects: TaggedHashDomain<'static>,
    index: TaggedHashDomain<'static>,
    locator: &D32,
    bytes: &[u8],
) -> Result<Published, DsmError> {
    let client = SetClient::new(set)?;
    let took_object = client.put_immutable(objects, bytes).await;
    let address = dsm::storage_object::immutable_addr(objects, bytes);
    let took_index = client.append_index(index.source_bytes(), locator, &address).await;
    Ok(Published { address, took_object, took_index })
}

/// The bytes of the candidates under `locator` in `index` ([`crate::sdk::payer_carries::read_under`]).
async fn read_under(
    set: &StorageSet,
    index: TaggedHashDomain<'static>,
    locator: &D32,
) -> Result<(Vec<Vec<u8>>, usize, Vec<String>), DsmError> {
    let read = crate::sdk::payer_carries::read_under(set, index, locator).await?;
    Ok((read.candidates, read.read, read.passed_over))
}

/// What one read of a locator found.
pub struct Found<T> {
    /// Every candidate that decodes as the record read, in index order, with its size in bytes (of a carry record,
    /// only those whose carry names the payer and position the locator is computed from).
    pub records: Vec<(T, usize)>,
    /// How many candidates were read.
    pub read: usize,
    /// Why each other candidate was passed over.
    pub passed_over: Vec<String>,
}

/// The history witnesses under `locator`: every candidate that decodes as one, in index order. Which of them folds to
/// the head carry's history is the reader's check.
pub async fn witness_candidates(set: &StorageSet, locator: &D32) -> Result<Found<Vec<D32>>, DsmError> {
    let (all, read, passed_over) = read_under(set, NS_WITNESS_LOCATOR, locator).await?;
    let mut found = Found { records: Vec::new(), read, passed_over };
    for bytes in all {
        match super::history::from_bytes(&bytes) {
            Ok(siblings) => found.records.push((siblings, bytes.len())),
            Err(why) => found.passed_over.push(format!("not a history witness: {why}")),
        }
    }
    Ok(found)
}

/// The carries under `locator`.
pub async fn candidates(set: &StorageSet, locator: &D32) -> Result<Found<Node>, DsmError> {
    let (all, read, passed_over) = read_under(set, NS_LOCATOR, locator).await?;
    let mut found = Found { records: Vec::new(), read, passed_over };
    for bytes in all {
        let size = bytes.len();
        let carry = match decode_carry(&bytes) {
            Ok((carry, _)) => carry,
            Err(why) => {
                found.passed_over.push(format!("not a carry record: {why}"));
                continue;
            }
        };
        if carry.0.economic.is_some_and(|s| locator_of(&s) == *locator) {
            found.records.push((carry, size));
        } else {
            found.passed_over.push("a carry of another payer or position".into());
        }
    }
    Ok(found)
}

/// The conditional carry records under `locator` (DSM's record of a resolved SoFi position's carry), each with W's
/// preimage; only those whose carry names the register and position the locator is computed from.
pub async fn conditional_candidates(
    set: &StorageSet,
    locator: &D32,
) -> Result<Found<(Node, super::conditional::Witness, Vec<u8>)>, DsmError> {
    let (all, read, passed_over) = read_under(set, NS_LOCATOR, locator).await?;
    let mut found = Found { records: Vec::new(), read, passed_over };
    for bytes in all {
        let size = bytes.len();
        match super::conditional::decode_record(&bytes) {
            Ok((carry, w)) if carry.0.economic.is_some_and(|s| locator_of(&s) == *locator) => {
                found.records.push(((carry, w, bytes), size))
            }
            Ok(_) => found.passed_over.push("a conditional carry of another register or position".into()),
            Err(why) => found.passed_over.push(format!("not a conditional carry record: {why}")),
        }
    }
    Ok(found)
}

/// The debit objects records under `locator`.
pub async fn objects_candidates(set: &StorageSet, locator: &D32) -> Result<Found<DebitObjects>, DsmError> {
    let (all, read, passed_over) = read_under(set, NS_OBJECTS_LOCATOR, locator).await?;
    let mut found = Found { records: Vec::new(), read, passed_over };
    for bytes in all {
        match decode_objects(&bytes) {
            Ok(objects) => found.records.push((objects, bytes.len())),
            Err(why) => found.passed_over.push(format!("not a debit objects record: {why}")),
        }
    }
    Ok(found)
}

fn locator_of(s: &econ_aggregation::EconomicStatement) -> D32 {
    locator(&s.genesis, &s.device, s.position)
}

// ── The faucet reserve's lineage ────────────────────────────────────────────

/// The locator of the reserve-lineage carry at `generation` under the register set `set_id`.
pub fn reserve_locator(set_id: &D32, generation: u64) -> D32 {
    let mut h = dsm::crypto::blake3::dsm_domain_hasher(NS_RESERVE_LOCATOR);
    h.update(set_id);
    h.update(&generation.to_be_bytes());
    *h.finalize().as_bytes()
}

/// RC_g and the siblings of leaf g + 1 under its history: what the next claimant extends it with.
#[derive(Clone)]
pub struct ReserveBundle {
    pub carry: Node,
    pub siblings: Vec<D32>,
}

pub fn encode_reserve_bundle(b: &ReserveBundle) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    put(&mut out, &encode_node(&b.carry)?)?;
    put(&mut out, &super::history::to_bytes(&b.siblings))?;
    Ok(out)
}

pub fn decode_reserve_bundle(bytes: &[u8]) -> Result<ReserveBundle, String> {
    let mut rest = bytes;
    let carry = take(&mut rest).ok_or("a reserve bundle's carry is cut short")?;
    let siblings = take(&mut rest).ok_or("a reserve bundle's siblings are cut short")?;
    if !rest.is_empty() {
        return Err("a reserve bundle has bytes past its siblings".into());
    }
    Ok(ReserveBundle { carry: decode_node(carry)?, siblings: super::history::from_bytes(siblings)? })
}

/// Whether `b` is a reserve-lineage carry at `generation` under `set_id` whose siblings show leaf `generation + 1`
/// empty under its history. Its proof, and that it owes nothing, are not checked here: the head check does both.
pub fn reserve_bundle_names(b: &ReserveBundle, set_id: &D32, generation: u64) -> Result<(), String> {
    let c = super::engine::reserve_carry_of(&b.carry)?;
    if c.generation != generation || c.storage_set_id != *set_id {
        return Err("a reserve carry of another generation or set".into());
    }
    let next = generation.checked_add(1).ok_or("a generation past every generation")?;
    if econ_vault_step::history::fold(econ_vault_step::history::empty(0), next, &b.siblings) != c.history {
        return Err("its siblings do not fold to the carry's history".into());
    }
    Ok(())
}

/// Put RC_g's bundle at every member and append its address under its generation's locator.
pub async fn publish_reserve(set: &StorageSet, set_id: &D32, generation: u64, bundle: &[u8]) -> Result<Published, DsmError> {
    publish_under(set, NS_RESERVE_BUNDLE, NS_RESERVE_LOCATOR, &reserve_locator(set_id, generation), bundle).await
}

/// What one read of a reserve locator found: the bundles that name its generation and set, in index order.
pub struct FoundReserve {
    pub bundles: Vec<ReserveBundle>,
    pub read: usize,
    pub passed_over: Vec<String>,
}

/// The reserve-lineage bundles under the locator of `generation`.
pub async fn reserve_candidates(set: &StorageSet, set_id: &D32, generation: u64) -> Result<FoundReserve, DsmError> {
    let (all, read, passed_over) = read_under(set, NS_RESERVE_LOCATOR, &reserve_locator(set_id, generation)).await?;
    let mut found = FoundReserve { bundles: Vec::new(), read, passed_over };
    for bytes in all {
        match decode_reserve_bundle(&bytes).and_then(|b| reserve_bundle_names(&b, set_id, generation).map(|()| b)) {
            Ok(b) => found.bundles.push(b),
            Err(why) => found.passed_over.push(format!("not a reserve carry of generation {generation}: {why}")),
        }
    }
    Ok(found)
}
