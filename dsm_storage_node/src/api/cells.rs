// SPDX-License-Identifier: MIT OR Apache-2.0

//! Keyed cells and indexes: bytes in, bytes out.
//!
//! A member does four things with a key. It keeps every value it is given for
//! that key, in the order the values arrive — one key at a time, or several
//! keys in one local transaction, all or none; it returns everything it
//! holds; it appends a content address under a locator; and it returns the
//! addresses under a locator in append order. It never replaces or compares,
//! and it decides nothing about what a value means. Before it keeps a value
//! it runs the one owner check (`dsm::owned_cell::admit_cell_write`, storage
//! spec §6 rule 6): a cell one party owns takes only a write the key its
//! address is bound to signed, and at a register, application or fulfillment
//! cell the member decodes only the signed object that check reads. A cell
//! several parties write by protocol takes a write with no proof. Which value
//! counts at a key is the reader's question, answered from the bytes and the
//! reader's own committed state.
//!
//! Every put answers with the entry's arrival record (storage spec §6, §14):
//! this member's id, the cell, the entry's per-key arrival index, and the
//! running hash after it. A get returns every value with its record. The
//! records are bytes, not signatures; they become checkable when the
//! member's ByteCommit that commits them closes.
//!
//! Absence is asserted by shape: a read of a key nothing was put under is
//! `200` with an empty list. A `404` is a route miss, never a statement about
//! the key.

use std::sync::Arc;

use axum::{
    body::Bytes,
    extract::{Path, RawQuery},
    http::{HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::post,
    Extension, Router,
};
use prost::Message;

use crate::AppState;
use dsm::utils::text_id;

/// The namespace a cell or locator belongs to, as the immutable store takes
/// it: `DSM/`- or `DJTE.`-prefixed, NUL-free, bounded. It scopes the key; the
/// member does nothing else with it.
const NAMESPACE_HEADER: &str = "x-namespace";
const MAX_NAMESPACE_BYTES: usize = 128;
/// A value held at a key. Objects live in the immutable store; a cell holds
/// an object's envelope or a small claim, never a bulk payload. Writers put a
/// route entry at each seat (storage spec §9), which wraps the value with its
/// chain, so the limit is Core's largest entry, not its largest value.
const MAX_CELL_VALUE_BYTES: usize = dsm::route_chain::MAX_ENTRY_BYTES;
/// Keys one batch put may take in one transaction. A position is two.
const MAX_BATCH_ENTRIES: usize = 16;
/// Parts one value may be put in ([`entry_value`]).
const MAX_VALUE_PARTS: usize = dsm::storage_object::MAX_CELL_VALUE_PARTS;
/// [`dsm::storage_object::MAX_INDEX_PAGE`], as the query's integer.
const MAX_INDEX_PAGE: i64 = dsm::storage_object::MAX_INDEX_PAGE as i64;

pub fn create_router(state: Arc<AppState>) -> Router<()> {
    Router::new()
        .route("/api/v2/cell/{key}", post(put_cell).get(get_cell))
        .route("/api/v2/cells", post(put_cells))
        .route(
            "/api/v2/index/{locator}",
            post(append_index).get(read_index),
        )
        .layer(Extension(state))
}

pub(crate) fn namespace(headers: &HeaderMap) -> Result<Vec<u8>, StatusCode> {
    let raw = headers
        .get(NAMESPACE_HEADER)
        .map(|v| v.as_bytes().to_vec())
        .ok_or(StatusCode::BAD_REQUEST)?;
    namespace_bytes(raw)
}

pub(crate) fn namespace_bytes(raw: Vec<u8>) -> Result<Vec<u8>, StatusCode> {
    if raw.is_empty()
        || raw.len() > MAX_NAMESPACE_BYTES
        || raw.contains(&0)
        || !(raw.starts_with(b"DSM/") || raw.starts_with(b"DJTE."))
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(raw)
}

pub(crate) fn digest32(b32: &str) -> Result<Vec<u8>, StatusCode> {
    let bytes = text_id::decode_base32_crockford(b32.trim()).ok_or(StatusCode::BAD_REQUEST)?;
    if bytes.len() != 32 {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(bytes)
}

/// A locator as this member keeps it: under its namespace, which holds no
/// zero byte.
pub(crate) fn scoped_locator(namespace: Vec<u8>, locator: &[u8]) -> Vec<u8> {
    let mut scoped = namespace;
    scoped.push(0);
    scoped.extend_from_slice(locator);
    scoped
}

/// This member's arrival record for an entry it holds.
fn arrival_record(
    state: &AppState,
    namespace: Vec<u8>,
    key: &[u8],
    index: u64,
    running_hash: [u8; 32],
) -> Result<dsm::storage_cell::ArrivalRecord, StatusCode> {
    Ok(dsm::storage_cell::ArrivalRecord {
        member_id: state.configured_member_id.as_bytes().to_vec(),
        namespace,
        key: key
            .try_into()
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?,
        index,
        running_hash,
    })
}

pub(crate) fn octets(body: Vec<u8>) -> Response {
    let mut r = (StatusCode::OK, body).into_response();
    r.headers_mut().insert(
        axum::http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    r
}

/// The one check every member runs before it keeps a value: a cell one party
/// pays for is theirs, and only the key its address is bound to writes it
/// (owner ruling, 2026-11-19; `dsm::owned_cell`). The protocol running, the
/// same on every member, with no list of owners and no state; a cell several
/// parties write by protocol takes a write with no proof.
fn admit(namespace: &[u8], key: &[u8; 32], value: &[u8], proof: &[u8]) -> Result<(), StatusCode> {
    dsm::owned_cell::admit_cell_write(namespace, key, value, proof).map_err(|why| {
        log::info!("cell put: refused: {why}");
        StatusCode::FORBIDDEN
    })
}

/// The check every member runs as it appends a value, holding the cell's
/// lock, against the value it holds last there: the order a DLV's header
/// keeps at its leader (`dsm::owned_cell::admit_cell_append`).
fn admit_append(
    namespace: &[u8],
    key: &[u8; 32],
    last: Option<&[u8]>,
    value: &[u8],
) -> Result<(), String> {
    dsm::owned_cell::admit_cell_append(namespace, key, last, value).map_err(|why| why.to_string())
}

/// A store error as the put's answer: `403` for an append its check
/// refused, `500` for anything else.
fn put_failed(what: &str, e: anyhow::Error) -> StatusCode {
    if let Some(refused) = e.downcast_ref::<crate::db::AppendRefused>() {
        log::info!("{what}: refused: {refused}");
        return StatusCode::FORBIDDEN;
    }
    log::error!("{what}: DB write failed: {e}");
    StatusCode::INTERNAL_SERVER_ERROR
}

/// Keep the body at the key, after anything already there, and answer with
/// the entry's arrival record.
async fn put_cell(
    Extension(state): Extension<Arc<AppState>>,
    Path(key): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<Response, StatusCode> {
    if body.is_empty() {
        return Err(StatusCode::BAD_REQUEST);
    }
    if body.len() > MAX_CELL_VALUE_BYTES {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let ns = namespace(&headers)?;
    let key = digest32(&key)?;
    // A single put carries no owner's proof: a cell one party owns is
    // written in a batch, whose entries carry it (owner ruling, 2026-11-19).
    let cell: [u8; 32] = key.as_slice().try_into().map_err(|e| {
        log::info!("cell put: the key is not 32 bytes: {e}");
        StatusCode::BAD_REQUEST
    })?;
    admit(&ns, &cell, body.as_ref(), &[])?;
    let (index, running_hash) =
        crate::db::put_cell(&state.db_pool, &ns, &key, body.as_ref(), &admit_append)
            .await
            .map_err(|e| put_failed("cell put", e))?;
    let record = arrival_record(&state, ns, &key, index, running_hash)?;
    Ok(octets(record.to_proto().encode_to_vec()))
}

/// The entries a batch body carries at most: every top-level field 1 it
/// holds, counted from the wire before anything is decoded. An entry the
/// decoder would build is one of these, so a count within the limit bounds
/// what decoding allocates. Counting walks the framing alone and allocates
/// nothing: a body of empty entries (two bytes each) would otherwise decode
/// into a struct of three vectors per two bytes before it could be refused.
fn batch_entry_count(mut body: &[u8]) -> Result<usize, StatusCode> {
    use prost::encoding::{decode_key, skip_field, DecodeContext};
    let mut entries = 0usize;
    while !body.is_empty() {
        let (tag, wire_type) = decode_key(&mut body).map_err(|e| {
            log::info!("cells put: the batch's framing does not decode: {e}");
            StatusCode::BAD_REQUEST
        })?;
        if tag == 1 {
            entries += 1;
            if entries > MAX_BATCH_ENTRIES {
                return Ok(entries);
            }
        }
        skip_field(wire_type, tag, &mut body, DecodeContext::default()).map_err(|e| {
            log::info!("cells put: the batch's framing does not decode: {e}");
            StatusCode::BAD_REQUEST
        })?;
    }
    Ok(entries)
}

/// A batch body as a `CellPutsV1` of 1 to [`MAX_BATCH_ENTRIES`] entries,
/// refused by its entry count before any entry is decoded.
pub fn decode_batch(body: &[u8]) -> Result<dsm::types::proto::CellPutsV1, StatusCode> {
    let count = batch_entry_count(body)?;
    if count == 0 || count > MAX_BATCH_ENTRIES {
        return Err(StatusCode::BAD_REQUEST);
    }
    dsm::types::proto::CellPutsV1::decode(body).map_err(|e| {
        log::info!("cells put: the batch does not decode: {e}");
        StatusCode::BAD_REQUEST
    })
}

/// The value a batch entry puts: `value` as sent, or, sent in parts, the
/// parts' bytes one after another (storage spec §6). A part names its bytes
/// by the address of an immutable object this member holds, so a writer
/// sends bytes that several values share once, and the members copy the
/// object to one another. The address is the object's own, so the bytes are
/// exactly the ones the writer named, and the value kept is the value it
/// would have sent whole: everything after this reads that value alone. A
/// part this member does not hold is a `424` with nothing kept; the writer
/// puts the object here and writes again.
async fn entry_value(
    state: &AppState,
    value: Vec<u8>,
    parts: Vec<dsm::types::proto::CellValuePartV1>,
) -> Result<Vec<u8>, StatusCode> {
    if parts.is_empty() {
        return Ok(value);
    }
    if !value.is_empty() || parts.len() > MAX_VALUE_PARTS {
        return Err(StatusCode::BAD_REQUEST);
    }
    let mut whole = Vec::new();
    for part in parts {
        // Exactly one of the two: bytes sent here, or an object named.
        if part.bytes.is_empty() == part.held.is_empty() {
            return Err(StatusCode::BAD_REQUEST);
        }
        let bytes = if part.held.is_empty() {
            part.bytes
        } else {
            let addr: [u8; 32] = part.held.as_slice().try_into().map_err(|e| {
                log::info!("cells put: a held part's address is not 32 bytes: {e}");
                StatusCode::BAD_REQUEST
            })?;
            let addr_b32 = text_id::encode_base32_crockford(&addr);
            match crate::db::get_immutable_object(&state.db_pool, &addr_b32).await {
                Ok(Some((_, payload))) => payload,
                Ok(None) => {
                    log::info!("cells put: the part at {addr_b32} is not held here");
                    return Err(StatusCode::FAILED_DEPENDENCY);
                }
                Err(e) => {
                    log::error!("cells put: reading the part at {addr_b32} failed: {e}");
                    return Err(StatusCode::INTERNAL_SERVER_ERROR);
                }
            }
        };
        if whole.len() + bytes.len() > MAX_CELL_VALUE_BYTES {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }
        whole.extend_from_slice(&bytes);
    }
    Ok(whole)
}

/// Keep every entry's body at its key, after anything already there, in ONE
/// local transaction: all of them or none of them. The shape of each entry
/// is checked before anything is written, so a malformed batch is a `400`
/// with nothing held, never a half.
async fn put_cells(
    Extension(state): Extension<Arc<AppState>>,
    body: Bytes,
) -> Result<Response, StatusCode> {
    let batch = decode_batch(body.as_ref())?;
    let mut entries = Vec::with_capacity(batch.entries.len());
    for mut entry in batch.entries {
        let value = entry_value(
            &state,
            std::mem::take(&mut entry.value),
            std::mem::take(&mut entry.parts),
        )
        .await?;
        if value.is_empty() {
            return Err(StatusCode::BAD_REQUEST);
        }
        if value.len() > MAX_CELL_VALUE_BYTES {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }
        let key: [u8; 32] = entry.key.as_slice().try_into().map_err(|e| {
            log::info!("cells put: a key is not 32 bytes: {e}");
            StatusCode::BAD_REQUEST
        })?;
        let ns = namespace_bytes(entry.namespace)?;
        admit(&ns, &key, &value, &entry.owner_proof)?;
        entries.push((ns, entry.key, value));
    }
    let written = crate::db::put_cells(&state.db_pool, &entries, &admit_append)
        .await
        .map_err(|e| put_failed("cells put", e))?;
    let mut records = Vec::with_capacity(written.len());
    for ((ns, key, _), (index, running_hash)) in entries.into_iter().zip(written) {
        records.push(arrival_record(&state, ns, &key, index, running_hash)?.to_proto());
    }
    Ok(octets(
        dsm::types::proto::ArrivalRecordsV1 { records }.encode_to_vec(),
    ))
}

/// `from=<arrival index>`, optional: where a cell read starts, the first
/// entry when it names none. Arrival indexes start at 1.
fn cell_query(raw: Option<&str>) -> Result<u64, StatusCode> {
    let mut from = 1u64;
    for pair in raw
        .into_iter()
        .flat_map(|q| q.split('&'))
        .filter(|p| !p.is_empty())
    {
        match pair.split_once('=') {
            Some(("from", v)) => {
                from = v.parse().map_err(|e| {
                    log::info!("cell get: from={v} is not an arrival index: {e}");
                    StatusCode::BAD_REQUEST
                })?;
            }
            _ => return Err(StatusCode::BAD_REQUEST),
        }
    }
    if from == 0 {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(from)
}

/// One page of what is held at the key, in arrival order, from the arrival
/// index the read names (storage spec §6): the page names where the next one
/// starts, or that it reaches the last entry held.
async fn get_cell(
    Extension(state): Extension<Arc<AppState>>,
    Path(key): Path<String>,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
) -> Result<Response, StatusCode> {
    let ns = namespace(&headers)?;
    let key = digest32(&key)?;
    let from = cell_query(raw.as_deref())?;
    // Arrival indexes are a signed 64-bit integer in the store: a larger
    // `from` names no entry a cell could hold, and is a request that is not
    // one, never a node that failed.
    i64::try_from(from).map_err(|e| {
        log::info!("cell get: position {from} is not an arrival index: {e}");
        StatusCode::BAD_REQUEST
    })?;
    let held = crate::db::get_cell_page(&state.db_pool, &ns, &key, from)
        .await
        .map_err(|e| {
            log::error!("cell get: DB read failed: {e}");
            StatusCode::INTERNAL_SERVER_ERROR
        })?;
    // Where the cell ends go with the page, so a reader asks for none of it
    // in a request of its own (storage spec §6): the cycle of this member's
    // latest ByteCommit, the cell's last entry it commits, and the cell's
    // last entry.
    let (closed_cycle, committed_index, last_index) =
        crate::db::cell_ends(&state.db_pool, &ns, &key)
            .await
            .map_err(|e| {
                log::error!("cell get: where the cell ends was not read: {e}");
                StatusCode::INTERNAL_SERVER_ERROR
            })?;
    let mut page = dsm::types::proto::CellValuesV1 {
        values: Vec::with_capacity(held.entries.len()),
        records: Vec::with_capacity(held.entries.len()),
        next: held.next,
        closed_cycle,
        committed_index,
        last_index,
    };
    for (value, index, running_hash) in held.entries {
        page.values.push(value);
        page.records
            .push(arrival_record(&state, ns.clone(), &key, index, running_hash)?.to_proto());
    }
    Ok(octets(page.encode_to_vec()))
}

/// Append a 32-byte content address under the locator, when this member
/// holds the object at it: anyone may append the address of an object the
/// member already holds (storage spec §7). An address this member holds no
/// object at names nothing here and is not appended (422). What the object is
/// is never read: the member checks only what it holds.
async fn append_index(
    Extension(state): Extension<Arc<AppState>>,
    Path(locator): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<StatusCode, StatusCode> {
    let ns = namespace(&headers)?;
    let locator = digest32(&locator)?;
    if body.len() != 32 {
        return Err(StatusCode::BAD_REQUEST);
    }
    let addr_b32 = dsm::utils::text_id::encode_base32_crockford(body.as_ref());
    let held = crate::db::holds_immutable_object(&state.db_pool, &addr_b32)
        .await
        .map_err(|e| {
            log::error!("index append: DB read failed: {e}");
            StatusCode::INTERNAL_SERVER_ERROR
        })?;
    if !held {
        return Err(StatusCode::UNPROCESSABLE_ENTITY);
    }
    let scoped = scoped_locator(ns, &locator);
    let seq = crate::db::append_index(&state.db_pool, &scoped, body.as_ref())
        .await
        .map_err(|e| {
            log::error!("index append: DB write failed: {e}");
            StatusCode::INTERNAL_SERVER_ERROR
        })?;
    state.spool_waits.announce_index(&scoped, seq);
    Ok(StatusCode::NO_CONTENT)
}

/// `after=<seq>&limit=<n>`, both optional, parsed without a serializer: the
/// node speaks no JSON and needs no query codec for two integers.
fn page_query(raw: Option<&str>) -> Result<(i64, i64), StatusCode> {
    let (mut after, mut limit) = (0i64, MAX_INDEX_PAGE);
    for pair in raw.unwrap_or("").split('&').filter(|p| !p.is_empty()) {
        let (k, v) = pair.split_once('=').ok_or(StatusCode::BAD_REQUEST)?;
        let n: i64 = v.parse().map_err(|_| StatusCode::BAD_REQUEST)?;
        match k {
            "after" => after = n.max(0),
            "limit" => limit = n.clamp(1, MAX_INDEX_PAGE),
            _ => return Err(StatusCode::BAD_REQUEST),
        }
    }
    Ok((after, limit))
}

/// The addresses under the locator after `after`, in append order.
async fn read_index(
    Extension(state): Extension<Arc<AppState>>,
    Path(locator): Path<String>,
    headers: HeaderMap,
    RawQuery(raw): RawQuery,
) -> Result<Response, StatusCode> {
    let ns = namespace(&headers)?;
    let locator = digest32(&locator)?;
    let scoped = scoped_locator(ns, &locator);
    let (after, limit) = page_query(raw.as_deref())?;
    let rows = crate::db::read_index(&state.db_pool, &scoped, after, limit)
        .await
        .map_err(|e| {
            log::error!("index read: DB read failed: {e}");
            StatusCode::INTERNAL_SERVER_ERROR
        })?;
    let page = dsm::types::proto::IndexPageV1 {
        entries: rows
            .into_iter()
            .map(|(seq, addr)| dsm::types::proto::IndexEntryV1 { seq, addr })
            .collect(),
    };
    Ok(octets(page.encode_to_vec()))
}
