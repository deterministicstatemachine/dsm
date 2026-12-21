// SPDX-License-Identifier: MIT OR Apache-2.0

//! A wallet's head leaves on the storage nodes, and the restore that stands on them (DSM Amendment A49; owner,
//! 2026-12-21: "Yes, publish them" and "Remove the fallbacks, all of them.").
//!
//! - **Published.** Every leaf the economic root at a position this device admitted holds, `(leaf key, leaf value,
//!   state bytes)`, once Core finds the leaves recompute that root: cut into parts, each sealed under the wallet's
//!   backup key (`dsm::wallet_backup::BackupKeys`, from its 24 words alone), bound to its locator and naming the
//!   position, its index and the count of parts, each an immutable object of its own; and a manifest naming every
//!   part's address and length and the total length, sealed the same way under its own domain, its address appended
//!   under the locator `H(DSM/economic/head-rows-locator/v2 ‖ G ‖ DevID ‖ u64be(q))`. No object holds more than one
//!   part, so no object limit bounds what a wallet restores. The prover keeps them owed until a member takes every
//!   part, the manifest and the index entry, and the device submits no claim at `q + 1` before they, its carry and
//!   its history witness at `q` are read back from the set (`econ_proof::gate`).
//! - **Restored.** The head is the highest position holding a claim this device signed, found by register key
//!   (doubling, then halving). Core validates that step one hop from its own parent (DSM Amendment A14,
//!   [`dsm::economic::peer_lineage::peer_root_at`]); the head's carry is verified with the economic engine and bound to
//!   that root and claim (Amendment A47), and stands for every step before it; the rows are taken only when they
//!   recompute that root (`ValidatedEconomicRoot::admitted_tree`). The root commits every leaf's key and value, so rows
//!   that recompute it are the head's whole state. A head whose claim is final but whose carry or rows were never
//!   published (the device lost in between) is made one step from its parent's, published before the head's claim
//!   was submitted. Nothing before the parent is read, folded or replayed, and anything else refuses the restore.

use dsm::crypto::domain::TaggedHashDomain;
use dsm::economic::lineage::{AdmittedEconomicPosition, AdmittedTree, LeafRow, ValidatedEconomicRoot};
use dsm::economic::provenance::PeerLineageFailure;
use dsm::sofi::wire::ParentClaimRef;
use dsm::types::error::DsmError;
use dsm::wallet_backup::BackupKeys;

use crate::sdk::storage_set::StorageSet;

type D32 = [u8; 32];

/// A sealed part's object namespace: each part of a head's rows is an immutable object of its own.
pub const NS_HEAD_ROWS_PART: TaggedHashDomain<'static> =
    TaggedHashDomain::from_static(b"DSM/economic/head-rows/part/v1");
/// The sealed manifest's object namespace: the manifest names every part by its address and length.
pub const NS_HEAD_ROWS_MANIFEST: TaggedHashDomain<'static> =
    TaggedHashDomain::from_static(b"DSM/economic/head-rows/manifest/v1");
/// The index namespace a manifest's address is appended under.
pub const NS_HEAD_ROWS_LOCATOR: TaggedHashDomain<'static> =
    TaggedHashDomain::from_static(b"DSM/economic/head-rows-locator/v2");
/// What a manifest is sealed to: its locator under this domain, so a manifest never opens as a part.
const NS_MANIFEST_SEAL: TaggedHashDomain<'static> =
    TaggedHashDomain::from_static(b"DSM/economic/head-rows/manifest-seal/v1");

/// A manifest's leading bytes; the count of parts, the total length and each part's address and length follow.
const MANIFEST_MAGIC: &[u8] = b"DSM/economic/head-rows/manifest/v1";

fn storage(what: &str, e: impl std::fmt::Display) -> DsmError {
    DsmError::storage(format!("head rows: {what}: {e}"), None::<std::io::Error>)
}

/// The locator of the head rows a device publishes at `position`.
pub fn locator(genesis: &D32, device: &D32, position: u64) -> D32 {
    crate::sdk::payer_carries::locator_in(NS_HEAD_ROWS_LOCATOR, genesis, device, position)
}

fn manifest_seal(locator: &D32) -> D32 {
    let mut h = dsm::crypto::blake3::dsm_domain_hasher(NS_MANIFEST_SEAL);
    h.update(locator);
    *h.finalize().as_bytes()
}

// ── the rows, sealed ────────────────────────────────────────────────────────

fn put_u32(out: &mut Vec<u8>, n: usize) -> Result<(), DsmError> {
    let n = u32::try_from(n).map_err(|e| storage("length", e))?;
    out.extend_from_slice(&n.to_be_bytes());
    Ok(())
}

/// `u32be(count)`, then each row as `key ‖ value ‖ u32be(len) ‖ state bytes`, in the order given.
fn encode_rows(rows: &[LeafRow]) -> Result<Vec<u8>, DsmError> {
    let mut out = Vec::new();
    put_u32(&mut out, rows.len())?;
    for (key, value, state) in rows {
        out.extend_from_slice(key);
        out.extend_from_slice(value);
        put_u32(&mut out, state.len())?;
        out.extend_from_slice(state);
    }
    Ok(out)
}

/// Reads `bytes` front to back, refusing a read past their end.
struct Cursor<'a>(&'a [u8]);

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        if self.0.len() < n {
            return Err(format!("{n} bytes asked, {} left", self.0.len()));
        }
        let (head, rest) = self.0.split_at(n);
        self.0 = rest;
        Ok(head)
    }

    fn u32(&mut self) -> Result<usize, String> {
        let b: [u8; 4] = self
            .take(4)?
            .try_into()
            .map_err(|e: std::array::TryFromSliceError| e.to_string())?;
        usize::try_from(u32::from_be_bytes(b)).map_err(|e| e.to_string())
    }

    fn u64(&mut self) -> Result<u64, String> {
        let b: [u8; 8] = self
            .take(8)?
            .try_into()
            .map_err(|e: std::array::TryFromSliceError| e.to_string())?;
        Ok(u64::from_be_bytes(b))
    }

    fn d32(&mut self) -> Result<D32, String> {
        self.take(32)?
            .try_into()
            .map_err(|e: std::array::TryFromSliceError| e.to_string())
    }

    fn end(&self) -> Result<(), String> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(format!("{} bytes after the end", self.0.len()))
        }
    }
}

fn decode_rows(bytes: &[u8]) -> Result<Vec<LeafRow>, String> {
    let mut c = Cursor(bytes);
    let count = c.u32()?;
    let mut rows = Vec::new();
    for _ in 0..count {
        let (key, value) = (c.d32()?, c.d32()?);
        let len = c.u32()?;
        rows.push((key, value, c.take(len)?.to_vec()));
    }
    c.end()?;
    Ok(rows)
}

/// A head's rows sealed for the storage nodes: the sealed manifest and the sealed parts it names, each an immutable
/// object of its own, none past one object's size. However many rows a head holds, no object holds more than one part.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sealed {
    pub manifest: Vec<u8>,
    pub parts: Vec<Vec<u8>>,
}

/// What a manifest names: the length of the rows' encoding, and each part's address and length, in order.
struct Manifest {
    total: u64,
    parts: Vec<(D32, usize)>,
}

/// `rows` sealed as the head rows of `position` under `locator`. The encoding is cut into chunks of at most one sealed
/// part's payload (`dsm::wallet_backup::MAX_PART`); each is sealed under the wallet's backup key, bound to `locator`
/// and naming `position`, its index and the count of parts (`BackupKeys::seal`). The manifest, `MAGIC ‖ u32be(parts)
/// ‖ u64be(total length) ‖ (address ‖ u32be(length)) per part`, is sealed the same way to `locator` under its own
/// domain, as part 0 of 1 of `position`: only this wallet's key opens it, and it opens for no other position.
pub fn seal(
    keys: &BackupKeys,
    locator: &D32,
    position: u64,
    rows: &[LeafRow],
) -> Result<Sealed, DsmError> {
    let plain = encode_rows(rows)?;
    let chunks: Vec<&[u8]> = plain.chunks(dsm::wallet_backup::MAX_PART).collect();
    let count = u32::try_from(chunks.len()).map_err(|e| storage("parts", e))?;
    let mut manifest = MANIFEST_MAGIC.to_vec();
    manifest.extend_from_slice(&count.to_be_bytes());
    manifest.extend_from_slice(
        &u64::try_from(plain.len())
            .map_err(|e| storage("length", e))?
            .to_be_bytes(),
    );
    let mut parts = Vec::with_capacity(chunks.len());
    for (i, chunk) in chunks.iter().enumerate() {
        let i = u32::try_from(i).map_err(|e| storage("part", e))?;
        let sealed = keys.seal(locator, position, i, count, chunk)?;
        manifest.extend_from_slice(&dsm::storage_object::immutable_addr(
            NS_HEAD_ROWS_PART,
            &sealed,
        ));
        put_u32(&mut manifest, sealed.len())?;
        parts.push(sealed);
    }
    let manifest = keys.seal(&manifest_seal(locator), position, 0, 1, &manifest)?;
    Ok(Sealed { manifest, parts })
}

/// The manifest `sealed` holds, when it opens under this wallet's key as the manifest of `position` at `locator`.
fn open_manifest(
    keys: &BackupKeys,
    locator: &D32,
    position: u64,
    sealed: &[u8],
) -> Result<Manifest, String> {
    let opened = keys
        .open(&manifest_seal(locator), position, 0, sealed)
        .map_err(|refusal| format!("the manifest: {refusal:?}"))?;
    let body = opened
        .chunk
        .strip_prefix(MANIFEST_MAGIC)
        .ok_or("not a head rows manifest")?;
    let mut c = Cursor(body);
    let count = c.u32()?;
    let total = c.u64()?;
    let mut parts = Vec::with_capacity(count);
    for _ in 0..count {
        let address = c.d32()?;
        parts.push((address, c.u32()?));
    }
    c.end()?;
    Ok(Manifest { total, parts })
}

/// The rows `parts` hold, when each is the part the manifest names at its index (its address and length) and opens
/// under this wallet's key as that part of `position` at `locator`.
fn open_parts(
    keys: &BackupKeys,
    locator: &D32,
    position: u64,
    manifest: &Manifest,
    parts: &[Vec<u8>],
) -> Result<Vec<LeafRow>, String> {
    let count = u32::try_from(manifest.parts.len()).map_err(|e| e.to_string())?;
    if parts.len() != manifest.parts.len() {
        return Err(format!(
            "{} parts for a manifest naming {count}",
            parts.len()
        ));
    }
    let mut plain = Vec::new();
    for (i, ((address, len), part)) in manifest.parts.iter().zip(parts).enumerate() {
        let i = u32::try_from(i).map_err(|e| e.to_string())?;
        if dsm::storage_object::immutable_addr(NS_HEAD_ROWS_PART, part) != *address
            || part.len() != *len
        {
            return Err(format!("part {i} is not the one the manifest names"));
        }
        let opened = keys
            .open(locator, position, i, part)
            .map_err(|refusal| format!("part {i}: {refusal:?}"))?;
        if opened.parts != count {
            return Err(format!(
                "part {i} names {} parts, not {count}",
                opened.parts
            ));
        }
        plain.extend_from_slice(&opened.chunk);
    }
    if u64::try_from(plain.len()).map_err(|e| e.to_string())? != manifest.total {
        return Err(format!(
            "the parts hold {} bytes, the manifest names {}",
            plain.len(),
            manifest.total
        ));
    }
    decode_rows(&plain)
}

/// `sealed` as one record of the prover's store: `u32be(1 + parts)`, then the manifest and each part, each as
/// `u32be(len) ‖ bytes`.
pub fn encode_sealed(sealed: &Sealed) -> Result<Vec<u8>, DsmError> {
    let mut out = Vec::new();
    put_u32(&mut out, sealed.parts.len() + 1)?;
    for bytes in std::iter::once(&sealed.manifest).chain(&sealed.parts) {
        put_u32(&mut out, bytes.len())?;
        out.extend_from_slice(bytes);
    }
    Ok(out)
}

pub fn decode_sealed(bytes: &[u8]) -> Result<Sealed, String> {
    let mut c = Cursor(bytes);
    let count = c.u32()?;
    let mut all = Vec::with_capacity(count);
    for _ in 0..count {
        let len = c.u32()?;
        all.push(c.take(len)?.to_vec());
    }
    c.end()?;
    let mut all = all.into_iter();
    let manifest = all.next().ok_or("a sealed rows record with no manifest")?;
    Ok(Sealed {
        manifest,
        parts: all.collect(),
    })
}

// ── publishing ──────────────────────────────────────────────────────────────

/// Every part of `sealed` put to the members, then its manifest, and the manifest's address appended under `locator`:
/// taken when a member took each part, the manifest and the index entry, the rule every record of the prover is
/// published by.
pub async fn publish(set: &StorageSet, locator: &D32, sealed: &Sealed) -> Result<(), DsmError> {
    let client = crate::sdk::storage_node_sdk::SetClient::new(set)?;
    let took = futures::future::join_all(
        sealed
            .parts
            .iter()
            .map(|part| client.put_immutable(NS_HEAD_ROWS_PART, part)),
    )
    .await;
    if let Some(i) = took.iter().position(|took| *took == 0) {
        return Err(storage(
            "publish",
            format!("no member took part {i} of {}", sealed.parts.len()),
        ));
    }
    let took_manifest = client
        .put_immutable(NS_HEAD_ROWS_MANIFEST, &sealed.manifest)
        .await;
    let address = dsm::storage_object::immutable_addr(NS_HEAD_ROWS_MANIFEST, &sealed.manifest);
    let took_index = client
        .append_index(NS_HEAD_ROWS_LOCATOR.source_bytes(), locator, &address)
        .await;
    log::info!(
        "[head rows] published parts={} bytes={} members_took_manifest={took_manifest} members_took_index={took_index}",
        sealed.parts.len(),
        sealed.parts.iter().map(Vec::len).sum::<usize>() + sealed.manifest.len()
    );
    if took_manifest == 0 || took_index == 0 {
        return Err(storage(
            "publish",
            "no member took the manifest or its index entry",
        ));
    }
    Ok(())
}

/// The head rows this device holds at its admitted head `position`, sealed: the leaf cache, once Core finds it
/// recomputes the head's root. Read in this device's own context, the head still at `position`.
#[cfg(feature = "econ-proof")]
pub(crate) fn seal_head(position: u64) -> Result<Sealed, String> {
    use crate::storage::client_db::economic_lineage;
    let admitted = economic_lineage::get_admitted()
        .map_err(|e| format!("the admitted head: {e}"))?
        .ok_or("no admitted head")?;
    if admitted.economic_position() != position {
        return Err(format!(
            "the head is at {}, not {position}",
            admitted.economic_position()
        ));
    }
    let rows = economic_lineage::load_leaf_cache().map_err(|e| format!("the leaf cache: {e}"))?;
    let root = ValidatedEconomicRoot::rehydrate_from_admitted_store(admitted)
        .map_err(|e| format!("the admitted head: {e}"))?;
    root.admitted_tree(&rows)
        .map_err(|e| format!("the leaf cache is not the head at {position}'s: {e}"))?;
    let keys =
        crate::sdk::wallet_backup_flow::keys().map_err(|e| format!("the wallet's keys: {e}"))?;
    let (genesis, device) = own_device().map_err(|e| e.to_string())?;
    seal(
        &keys,
        &locator(&genesis, &device, position),
        position,
        &rows,
    )
    .map_err(|e| e.to_string())
}

/// What one read of a position's rows found: the first answer `accept` took, or why each manifest was passed over.
pub(crate) struct FoundRows<T> {
    pub accepted: Option<T>,
    pub read: usize,
    pub reasons: Vec<String>,
}

/// The rows this wallet published at `position` of `(genesis, device)`: each manifest under the locator that opens
/// under its key, its parts fetched by the addresses it names (bytes that re-hash to them), opened and decoded, then
/// handed to `accept`; the first `accept` takes is the answer. Every candidate is passed over with its reason. `Err`
/// only when no member answered the locator's index.
pub(crate) async fn read<T>(
    set: &StorageSet,
    keys: &BackupKeys,
    genesis: &D32,
    device: &D32,
    position: u64,
    accept: impl Fn(Vec<LeafRow>) -> Result<T, String>,
) -> Result<FoundRows<T>, String> {
    let at = locator(genesis, device, position);
    let found = crate::sdk::payer_carries::read_under(set, NS_HEAD_ROWS_LOCATOR, &at)
        .await
        .map_err(|e| format!("reading the head rows at position {position}: {e}"))?;
    let client = crate::sdk::storage_node_sdk::SetClient::new(set).map_err(|e| e.to_string())?;
    let mut reasons = found.passed_over;
    for sealed in found.candidates {
        let manifest = match open_manifest(keys, &at, position, &sealed) {
            Ok(manifest) => manifest,
            Err(why) => {
                reasons.push(why);
                continue;
            }
        };
        let reads = futures::future::join_all(
            manifest
                .parts
                .iter()
                .map(|(address, _)| client.get_immutable(address)),
        )
        .await;
        let mut parts = Vec::with_capacity(reads.len());
        let mut missing = None;
        for (i, ((address, _), read)) in manifest.parts.iter().zip(&reads).enumerate() {
            match dsm::sofi::storage::judge(address, read) {
                dsm::sofi::storage::Candidate::Stored(bytes)
                | dsm::sofi::storage::Candidate::Seen(bytes) => parts.push(bytes),
                dsm::sofi::storage::Candidate::Unestablished => {
                    missing = Some(format!(
                        "part {i} of {} of the rows at position {position}: no member served its bytes",
                        manifest.parts.len()
                    ));
                    break;
                }
            }
        }
        if let Some(why) = missing {
            reasons.push(why);
            continue;
        }
        match open_parts(keys, &at, position, &manifest, &parts).and_then(&accept) {
            Ok(accepted) => {
                return Ok(FoundRows {
                    accepted: Some(accepted),
                    read: found.read,
                    reasons,
                })
            }
            Err(why) => reasons.push(why),
        }
    }
    Ok(FoundRows {
        accepted: None,
        read: found.read,
        reasons,
    })
}

/// `rows`, the leaves behind the root at a position, with the mutations of `witness`, the transition from it Core
/// validated, applied: each leaf a mutation writes put in with its post-state's value and bytes, each it leaves absent
/// taken out. The rule the admission writes its leaf cache by; the result is taken only once Core finds it recomputes
/// the next root.
pub(crate) fn rows_after(
    rows: Vec<LeafRow>,
    witness: &dsm::economic::witness::EconomicTransitionWitness,
    genesis: &D32,
    device: &D32,
) -> Result<Vec<LeafRow>, String> {
    let mut posts = Vec::with_capacity(witness.mutations.len());
    for m in &witness.mutations {
        let key = m
            .leaf_key(genesis, device)
            .map_err(|e| format!("a mutation's leaf key: {e:?}"))?;
        posts.push((key, m.post_state.clone()));
    }
    rows_with(rows, posts)
}

/// `rows` with each post state written at its key, and a key whose post is absent removed: the rule Core installs a
/// position's leaves by (`PeerResolvedAdvance::installed_leaves`, and `finish_locked` for a single-root claim).
pub(crate) fn rows_with(
    rows: Vec<LeafRow>,
    posts: Vec<(D32, Option<dsm::economic::state::EconomicLeafState>)>,
) -> Result<Vec<LeafRow>, String> {
    let mut cache: std::collections::BTreeMap<D32, (D32, Vec<u8>)> = rows
        .into_iter()
        .map(|(key, value, state)| (key, (value, state)))
        .collect();
    for (key, post) in posts {
        match post {
            Some(state) => {
                let value = state
                    .leaf_value()
                    .map_err(|e| format!("a post-state's value: {e:?}"))?;
                cache.insert(
                    key,
                    (
                        value,
                        state
                            .encode()
                            .map_err(|e| format!("a post-state's bytes: {e:?}"))?,
                    ),
                );
            }
            None => {
                cache.remove(&key);
            }
        }
    }
    Ok(cache
        .into_iter()
        .map(|(key, (value, state))| (key, value, state))
        .collect())
}

/// This device's `(genesis, device id)`.
#[cfg(feature = "econ-proof")]
fn own_device() -> Result<(D32, D32), DsmError> {
    let id32 = |v: Option<Vec<u8>>, what: &str| -> Result<D32, DsmError> {
        let bytes = v.ok_or_else(|| storage(what, "none yet"))?;
        D32::try_from(bytes.as_slice()).map_err(|e| storage(what, e))
    };
    Ok((
        id32(
            crate::sdk::app_state::AppState::get_genesis_hash(),
            "genesis",
        )?,
        id32(
            crate::sdk::app_state::AppState::get_device_id(),
            "device id",
        )?,
    ))
}

// ── the restore ─────────────────────────────────────────────────────────────

/// Where a position of this device's own register stands against its admitted head.
pub(crate) enum OwnPosition {
    /// The admitted head itself, as this device admitted it.
    Head(AdmittedEconomicPosition),
    /// A position before the head: read one hop, Core's check of that position from its own parent (DSM Amendments
    /// A14, A49), never from a kept history.
    BeforeHead,
    /// Past the head, or no head yet: not admitted.
    NotAdmitted,
}

/// Where `position` of this device's own register stands against its admitted head.
pub(crate) fn own_position(position: u64) -> Result<OwnPosition, DsmError> {
    let head = crate::storage::client_db::economic_lineage::get_admitted()
        .map_err(|e| storage("the admitted head", e))?;
    Ok(match head {
        Some(head) if head.economic_position() == position => OwnPosition::Head(head),
        Some(head) if position < head.economic_position() => OwnPosition::BeforeHead,
        _ => OwnPosition::NotAdmitted,
    })
}

/// A restored wallet's head, as [`restore_head`] established it: the position admitted there, the leaves that
/// recompute its root with the balances they hold, and the head's verified carry for the prover to keep.
pub struct RestoredHead {
    pub admitted: AdmittedEconomicPosition,
    pub tree: AdmittedTree,
    pub rows: Vec<LeafRow>,
    #[cfg(feature = "econ-proof")]
    pub carry: crate::sdk::econ_proof::recover::HeadCarry,
}

impl RestoredHead {
    /// The head's position and root.
    pub fn coordinate(&self) -> (u64, D32) {
        (
            self.admitted.economic_position(),
            self.tree.root().economic_root(),
        )
    }
}

/// Whether a member holds a claim this device signed at `position` of its register (`register_key_values` keeps only
/// a claim naming that key, under the key that derives the device).
async fn held(
    set: &StorageSet,
    genesis: &D32,
    device: &D32,
    position: u64,
) -> Result<bool, String> {
    crate::sdk::economic_registers::register_key_values(set, genesis, device, position)
        .await
        .map(|claims| !claims.is_empty())
        .map_err(|e| {
            format!("this wallet's register at position {position}: {e}; try again shortly")
        })
}

/// The highest position of `(genesis, device)`'s register holding a claim it signed, 0 when none does: doubling until
/// a position holds none, then halving between the last that holds one and the first that holds none. It bounds the
/// head from above: a position is final only where a claim is held, so the head is at or below it.
async fn top_held(set: &StorageSet, genesis: &D32, device: &D32) -> Result<u64, String> {
    let (mut low, mut high) = (0u64, 1u64);
    while held(set, genesis, device, high).await? {
        low = high;
        high = high
            .checked_mul(2)
            .ok_or("the register is past every position")?;
    }
    while high - low > 1 {
        let mid = low + (high - low) / 2;
        if held(set, genesis, device, mid).await? {
            low = mid;
        } else {
            high = mid;
        }
    }
    Ok(low)
}

/// This wallet's head as its register holds it (DSM Amendment A49): the last position Core accepts with its finality,
/// one hop from its own parent; `None` when no position is final. The head's carry verified and bound to it, and the
/// head's published rows taken only when they recompute its root. A head whose carry or rows are not published is
/// carried and filled one step from its parent's, which the device published before it submitted the head's claim
/// ([`head_from_parent`]). Anything else refuses the restore, with its reason.
pub(crate) async fn restore_head(
    set: &StorageSet,
    network_id: &[u8],
    genesis: D32,
    device: D32,
) -> Result<Option<RestoredHead>, String> {
    let top = top_held(set, &genesis, &device).await?;
    if top == 0 {
        return Ok(None);
    }
    #[cfg(not(feature = "econ-proof"))]
    {
        Err(format!(
            "the register's claims up to {top} on {} are restored only through a carry, and this build verifies none",
            String::from_utf8_lossy(network_id)
        ))
    }
    #[cfg(feature = "econ-proof")]
    {
        let keys = crate::sdk::wallet_backup_flow::keys()
            .map_err(|e| format!("the wallet's keys: {e}"))?;
        let (set, network_id) = (set.clone(), network_id.to_vec());
        let runtime = tokio::runtime::Handle::current();
        tokio::task::spawn_blocking(move || {
            let Some(located) = head_step(&set, &runtime, &network_id, genesis, device, top)?
            else {
                return Ok(None);
            };
            head_state(&set, &runtime, &network_id, &keys, genesis, device, located).map(Some)
        })
        .await
        .map_err(|e| format!("the head's check did not finish: {e}"))?
    }
}

/// The head Core's one-hop check found: its position, the root and claim entry accepted there, what this device
/// admits it as, and, for a resolved SoFi position, the claim `C_q` the register holds under that entry.
#[cfg(feature = "econ-proof")]
struct Located {
    head: u64,
    root: ValidatedEconomicRoot,
    admitted: AdmittedEconomicPosition,
    resolution_claim: Option<Vec<u8>>,
}

/// The head's state: its carry, published or carried one step from its parent's, and its rows, published or filled
/// one step from its parent's. Rows taken only when they recompute the head's root.
#[cfg(feature = "econ-proof")]
fn head_state(
    set: &StorageSet,
    runtime: &tokio::runtime::Handle,
    network_id: &[u8],
    keys: &BackupKeys,
    genesis: D32,
    device: D32,
    located: Located,
) -> Result<RestoredHead, String> {
    let Located {
        head,
        root,
        admitted,
        resolution_claim,
    } = located;
    let rows = runtime.block_on(read(set, keys, &genesis, &device, head, |rows| {
        root.admitted_tree(&rows)
            .map(|tree| (tree, rows))
            .map_err(|e| format!("rows that do not recompute the head's root: {e}"))
    }))?;
    let carry = crate::sdk::econ_proof::recover::head_carry(
        set,
        runtime,
        genesis,
        device,
        head,
        root.economic_root(),
        root.claim_entry(),
    )?;
    if let (Some(carry), Some((tree, rows))) = (&carry, &rows.accepted) {
        return Ok(RestoredHead {
            admitted,
            tree: tree.clone(),
            rows: rows.clone(),
            carry: carry.clone(),
        });
    }
    log::info!(
        "[head rows] the head {head} has {} and {}: one step from its parent",
        if carry.is_some() {
            "its carry"
        } else {
            "no carry published"
        },
        if rows.accepted.is_some() {
            "its rows"
        } else {
            "no rows that recompute its root"
        }
    );
    let step = HeadStep {
        set,
        runtime,
        network_id,
        keys,
        genesis,
        device,
        head,
        root: &root,
        resolution_claim,
    };
    let parent = step.parent()?;
    let carry = match carry {
        Some(carry) => carry,
        None => step.carry_from(&parent)?,
    };
    let (tree, rows) = match rows.accepted {
        Some(found) => found,
        None => step.rows_from(&parent, rows.reasons)?,
    };
    Ok(RestoredHead {
        admitted,
        tree,
        rows,
        carry,
    })
}

/// The parent of a head being filled one step: the activation root, or the position before the head as Core's
/// one-hop check accepts it.
#[cfg(feature = "econ-proof")]
enum Parent {
    Activation,
    Position {
        position: u64,
        root: ValidatedEconomicRoot,
        accepted: ParentClaimRef,
    },
}

#[cfg(feature = "econ-proof")]
impl Parent {
    fn root(&self) -> D32 {
        match self {
            Parent::Activation => econ_vault_step::econ::empty_root(),
            Parent::Position { root, .. } => root.economic_root(),
        }
    }
}

/// The one step from the head's parent to the head (DSM Amendment A49 with the publication rule: a device submits
/// the claim at `q + 1` only once its carry, its history witness and its rows at `q` are published and read back).
/// Its parent's carry and rows are therefore published whenever the head's claim is final; the head's are made from
/// them and from the head's own objects, which Core's one-hop check read from the storage nodes by address. One step
/// only: nothing before the parent is read, and a parent's carry or rows not published refuse the restore.
#[cfg(feature = "econ-proof")]
struct HeadStep<'a> {
    set: &'a StorageSet,
    runtime: &'a tokio::runtime::Handle,
    network_id: &'a [u8],
    keys: &'a BackupKeys,
    genesis: D32,
    device: D32,
    head: u64,
    root: &'a ValidatedEconomicRoot,
    resolution_claim: Option<Vec<u8>>,
}

#[cfg(feature = "econ-proof")]
impl HeadStep<'_> {
    fn parent(&self) -> Result<Parent, String> {
        let position = self.head.checked_sub(1).ok_or("a head at position 0")?;
        if position == 0 {
            return Ok(Parent::Activation);
        }
        let (root, accepted) = crate::sdk::economic_registers::own_root_at(
            self.set,
            self.runtime,
            self.network_id,
            &self.genesis,
            &self.device,
            position,
        )
        .map_err(|e| format!("the head's parent at {position}: {e}"))?;
        Ok(Parent::Position {
            position,
            root,
            accepted,
        })
    }

    /// The exact bytes of the claim the register holds at `position` under the entry Core accepted there.
    fn claim_at(&self, position: u64, claim_entry: &D32) -> Result<Vec<u8>, String> {
        let held = self
            .runtime
            .block_on(crate::sdk::economic_registers::register_key_values(
                self.set,
                &self.genesis,
                &self.device,
                position,
            ))
            .map_err(|e| format!("the register's claim at {position}: {e}; try again shortly"))?;
        held.iter()
            .filter_map(|bytes| dsm::route_chain::RouteEntry::decode(bytes))
            .map(|entry| entry.value)
            .find(|value| dsm::storage_cell::entry_digest(value) == *claim_entry)
            .ok_or(format!(
                "no member holds the claim Core accepted at {position}; try again shortly"
            ))
    }

    /// The head's own objects, as the claim Core accepted there names them, read from the storage nodes.
    fn own(&self, parent: &Parent) -> Result<crate::sdk::econ_proof::job::Own, String> {
        let claim = self.claim_at(self.head, &self.root.claim_entry())?;
        crate::sdk::econ_proof::job::own_fetched(
            self.set,
            self.runtime,
            self.head,
            claim,
            self.root.economic_root(),
            parent.root(),
        )
    }

    /// The head's rows: the parent's published rows, which must recompute the parent's root, with the head's
    /// mutations applied (a resolved Void position's are none), taken only when they recompute the head's root; then
    /// published under the head's locator.
    fn rows_from(
        &self,
        parent: &Parent,
        head_reasons: Vec<String>,
    ) -> Result<(AdmittedTree, Vec<LeafRow>), String> {
        let parent_rows = match parent {
            Parent::Activation => Vec::new(),
            Parent::Position { position, root, .. } => {
                let found = self.runtime.block_on(read(
                    self.set,
                    self.keys,
                    &self.genesis,
                    &self.device,
                    *position,
                    |rows| {
                        root.admitted_tree(&rows).map(|_| rows).map_err(|e| {
                            format!("rows that do not recompute the parent's root: {e}")
                        })
                    },
                ))?;
                match found.accepted {
                    Some(rows) => rows,
                    None => {
                        let mut reasons = head_reasons;
                        reasons.extend(found.reasons);
                        return Err(format!(
                            "no rows published at the head {} recompute its root, and none at its parent {position}                              recompute the parent's ({} read): {}",
                            self.head,
                            found.read,
                            reasons.join("; ")
                        ));
                    }
                }
            }
        };
        let rows = match &self.resolution_claim {
            None => rows_after(
                parent_rows,
                self.own(parent)?.witness(),
                &self.genesis,
                &self.device,
            )?,
            Some(_) if self.root.economic_root() == parent.root() => parent_rows,
            Some(held) => self.realized_rows(parent_rows, held)?,
        };
        let tree = self.root.admitted_tree(&rows).map_err(|e| {
            format!(
                "the parent's rows with the head {}'s mutations: {e}",
                self.head
            )
        })?;
        let at = locator(&self.genesis, &self.device, self.head);
        let sealed = seal(self.keys, &at, self.head, &rows)
            .map_err(|e| format!("sealing the head {}'s rows: {e}", self.head))?;
        self.runtime
            .block_on(publish(self.set, &at, &sealed))
            .map_err(|e| {
                format!(
                    "publishing the head {}'s rows: {e}; try again shortly",
                    self.head
                )
            })?;
        log::info!(
            "[head rows] the head {}'s rows filled one step from its parent's and published",
            self.head
        );
        Ok((tree, rows))
    }

    /// A Realized head's leaves, derived as Core's admission derives them (`dsm::sofi::lineage::advance_resolved`,
    /// through `trader_post_states`) and from the head's own objects only: `C_q`, which the head's root cell holds,
    /// names `P`; `P`'s `E` names `P(E)`, read under its locator `L(E)`; and each `TraderPreBalance` `P(E)`'s closure
    /// names is the parent's own balance of that token, content-addressed, so the bytes built from the parent's rows
    /// are the committed object exactly when they hash to the address `P(E)` names (Core re-hashes them). A swap
    /// reads nothing of its vaults; a close or a release reads its vault's state leaf and terms by hash
    /// ([`Self::vault_terms`]). The caller takes the rows only when they recompute the head's proven root.
    fn realized_rows(
        &self,
        parent_rows: Vec<LeafRow>,
        held: &[u8],
    ) -> Result<Vec<LeafRow>, String> {
        use dsm::economic::state::EconomicLeafState;
        use dsm::sofi::storage::Resolved;
        use dsm::sofi::wire::{AuthorizedSofiResolutionClaim, SettlementBody, TraderPreBalance};
        let head = self.head;
        let claim = AuthorizedSofiResolutionClaim::decode(held)
            .map_err(|e| format!("the head {head}'s C_q: {e:?}"))?;
        let (_, precommit) = dsm::sofi::publication::recognize_precommit(claim.precommit())
            .map_err(|e| format!("the head {head}'s P: {e:?}"))?;
        let preimage = match self
            .runtime
            .block_on(crate::sdk::sofi_publish::fetch_preimage(self.set, precommit.external_commitment()))
            .map_err(|e| format!("the head {head}'s P(E): {e}; try again shortly"))?
        {
            Resolved::Kept(preimage) => preimage,
            Resolved::None | Resolved::Unavailable => {
                return Err(format!(
                    "the head {head} is a Realized SoFi position whose rows are not published, and no member serves \
                     its settlement preimage P(E) under its locator; try again shortly"
                ))
            }
        };
        // A swap names its tokens in `P(E)`; a close or a release credits the tokens its vault's terms name.
        let (vault_leaves, terms) = match preimage.settlement() {
            SettlementBody::Swap { .. } => (
                std::collections::BTreeMap::new(),
                std::collections::BTreeMap::new(),
            ),
            SettlementBody::Close { vault_id, .. } | SettlementBody::Release { vault_id, .. } => {
                self.vault_terms(&preimage, vault_id)?
            }
        };
        let named: std::collections::BTreeSet<D32> =
            dsm::sofi::validation::named_pre_balances(&preimage)
                .into_iter()
                .collect();
        let mut objects = std::collections::BTreeMap::new();
        for (_, _, bytes) in &parent_rows {
            let state = dsm::economic::decode::decode_leaf_state(bytes).map_err(|e| {
                format!("the parent's rows hold a leaf that does not decode: {e:?}")
            })?;
            let EconomicLeafState::Balance(balance) = state else {
                continue;
            };
            let object = TraderPreBalance::new(
                self.genesis,
                self.device,
                balance.policy_commit,
                balance.amount,
            )
            .map_err(|e| format!("the parent's balance as a TraderPreBalance: {e:?}"))?;
            let address = dsm::sofi::derive::trader_pre_balance_addr(&object);
            if named.contains(&address) {
                objects.insert(address, object.encode());
            }
        }
        objects.extend(terms);
        let evidence = dsm::sofi::validation::Evidence {
            objects,
            vault_leaves,
            setups: std::collections::BTreeMap::new(),
            token_policies: std::collections::BTreeMap::new(),
            setup_lineages: std::collections::BTreeMap::new(),
        };
        let posts = dsm::sofi::validation::trader_post_states(&precommit, &preimage, &evidence)
            .map_err(|e| {
                format!("the head {head}'s leaves from P(E) and the parent's balances: {e:?}")
            })?;
        rows_with(parent_rows, posts)
    }

    /// What a realized close or release of `vault_id` credits by: the vault's state leaf and the terms its slots
    /// name, each authenticated by hash against what the head's `P(E)` commits, never through the vault's chain.
    /// The state leaf is the one whose value is the pre value `P(E)`'s core of the vault states at the state key;
    /// Core folded that core's path to the leg's parent root `P` names when it admitted the position, so the value
    /// binds the leaf to that root. It is the state of the vault's genesis, read under the genesis locator, when
    /// that root is the genesis root (always for an escrow vault's release); past the genesis the state is the
    /// vault's own records', and the restore refuses, naming it. Each policy or terms object
    /// is read by the content address the state names, and Core re-addresses it before it decodes it
    /// (`Evidence::policy_bytes`, `Evidence::terms_bytes`). The vault leaves are Core's own reading of the core
    /// over that state (`vault_leaves_from_core`). No attempt cell, no vault head, no walk.
    fn vault_terms(
        &self,
        preimage: &dsm::sofi::wire::SettlementPreimage,
        vault_id: &D32,
    ) -> Result<
        (
            dsm::sofi::resolve::VaultLeaves,
            std::collections::BTreeMap<D32, Vec<u8>>,
        ),
        String,
    > {
        use dsm::sofi::wire::{CoreEntry, VaultGenesisPreimage};
        let head = self.head;
        let vault = crate::util::text_id::encode_base32_crockford(&vault_id[..5]);
        let core = preimage
            .dlv_cores()
            .iter()
            .find(|core| core.vault_id() == vault_id)
            .ok_or(format!(
                "the head {head}'s P(E) states no core of vault {vault}"
            ))?;
        let state_key = dsm::sofi::derive::vault_state_key(vault_id);
        let value = match core.entries().iter().find(|entry| entry.key() == state_key) {
            Some(CoreEntry::Mutation { pre, .. }) => *pre,
            Some(CoreEntry::Read { value, .. }) => *value,
            Some(CoreEntry::Relationship { .. }) | None => {
                return Err(format!(
                    "the head {head}'s P(E) states no state leaf of vault {vault}"
                ))
            }
        };
        if value == dsm::economic::tree::ABSENT_LEAF {
            return Err(format!(
                "the head {head}'s P(E) states vault {vault}'s state leaf absent"
            ));
        }
        // The vault's genesis, as its owner's creation published it under the vault's genesis locator: taken only
        // when its state is the leaf `P(E)` states, by that leaf's value.
        let geneses = self
            .runtime
            .block_on(crate::sdk::storage_io::resolve_locator_all(
                self.set,
                dsm::common::domain_tags::TAG_DSM_SOFI_VAULT_GENESIS_LOCATOR.source_bytes(),
                &dsm::sofi::derive::vault_genesis_locator(vault_id),
                crate::sdk::sofi_publish::LOCATOR_BUDGET,
                |bytes| match VaultGenesisPreimage::decode(bytes) {
                    Ok(preimage) => Some((
                        dsm::sofi::derive::vault_genesis_locator(&preimage.vault_id()),
                        preimage,
                    )),
                    Err(..) => None,
                },
            ))
            .map_err(|e| format!("vault {vault}'s genesis: {e}; try again shortly"))?;
        let geneses = match geneses {
            dsm::sofi::storage::Discovered::Complete(found)
            | dsm::sofi::storage::Discovered::Partial(found) => found,
        };
        let served = geneses.len();
        let state = geneses
            .into_iter()
            .map(|preimage| preimage.state)
            .find(|state| matches!(dsm::sofi::derive::vault_state_leaf_value(state), Ok(derived) if derived == value))
            .ok_or(match served {
                0 => format!("no member serves vault {vault}'s genesis; try again shortly"),
                _ => format!(
                    "the head {head} is a realized close or release of vault {vault} past its genesis whose rows are \
                     not published: the vault's state there is held only by the vault's own records, not by the \
                     head's objects"
                ),
            })?;
        let mut terms = std::collections::BTreeMap::new();
        for (class, address) in dsm::sofi::validation::EvidenceNeeds::policies_of(&state) {
            let bytes = self
                .runtime
                .block_on(crate::sdk::storage_io::read_stored_bytes_kept(self.set, &address))
                .map_err(|e| format!("vault {vault}'s terms (class {class:#06x}): {e}; try again shortly"))?
                .ok_or(format!(
                    "no member serves vault {vault}'s terms (class {class:#06x}) its state names; try again shortly"
                ))?;
            terms.insert(address, bytes);
        }
        Ok((
            dsm::sofi::validation::vault_leaves_from_core(core, &state),
            terms,
        ))
    }

    /// The head's carry, proven once from the parent's published carry and the head's own objects, then published
    /// with the history witness for the next position.
    fn carry_from(
        &self,
        parent: &Parent,
    ) -> Result<crate::sdk::econ_proof::recover::HeadCarry, String> {
        use crate::sdk::econ_proof::recover;
        let parent_carry = match parent {
            Parent::Activation => None,
            Parent::Position { position, root, .. } => Some(
                recover::head_carry(
                    self.set,
                    self.runtime,
                    self.genesis,
                    self.device,
                    *position,
                    root.economic_root(),
                    root.claim_entry(),
                )?
                .ok_or(format!(
                    "the head {}'s carry is not published, nor is its parent {position}'s, which the device \
                     publishes before it submits the head's claim",
                    self.head
                ))?,
            ),
        };
        let at = recover::Step {
            set: self.set,
            runtime: self.runtime,
            network_id: self.network_id,
            genesis: self.genesis,
            device: self.device,
            head: self.head,
            root: self.root.economic_root(),
            claim_entry: self.root.claim_entry(),
            parent: parent_carry.as_ref(),
        };
        match &self.resolution_claim {
            None => recover::carry_single_root(&at, self.own(parent)?),
            Some(held) => {
                let parent_envelope = match parent {
                    Parent::Position {
                        position,
                        root,
                        accepted: ParentClaimRef::SingleRoot { .. },
                    } => Some(self.claim_at(*position, &root.claim_entry())?),
                    Parent::Position {
                        accepted: ParentClaimRef::Conditional { .. },
                        ..
                    } => None,
                    Parent::Activation => {
                        return Err(
                            "a resolved SoFi position at the register's first position".into()
                        )
                    }
                };
                recover::carry_resolved(&at, held.clone(), parent_envelope)
            }
        }
    }
}

/// The register's head at or below `top`, the highest position holding a claim: the last position Core accepts with
/// its finality, one hop from its own parent (DSM Amendment A14), with the root and claim it accepted there. `None`
/// when no position is final.
///
/// Final positions are a prefix of the register: a claim is final only at the cell routed from its parent's root.
/// A position Core's reads establish holds no final claim (`NotFinal`) is past the head; that is what the head is,
/// not a step back. Reads that do not decide it (`Incomplete`: a seat that did not answer, a read that did not
/// finish) and any other failure (invalid, quarantined, or a SoFi position not resolved yet) refuse the restore.
/// The top held position, then the one below it, are tried first: a register holds at most one position past its
/// head. Called off the async runtime.
#[cfg(feature = "econ-proof")]
fn head_step(
    set: &StorageSet,
    runtime: &tokio::runtime::Handle,
    network_id: &[u8],
    genesis: D32,
    device: D32,
    top: u64,
) -> Result<Option<Located>, String> {
    let final_at =
        |position: u64| -> Result<Option<(ValidatedEconomicRoot, ParentClaimRef)>, String> {
            match crate::sdk::economic_registers::own_root_at(set, runtime, network_id, &genesis, &device, position) {
            Ok(accepted) => Ok(Some(accepted)),
            // Past the head only where the reads establish no claim is final at `position`; reads that do
            // not decide it refuse the restore, which never installs a head below one it could not rule out.
            Err(PeerLineageFailure::NotFinal(_)) => Ok(None),
            Err(PeerLineageFailure::Incomplete(why)) => Err(format!(
                "the register at {position}: the storage nodes' reads do not decide whether a claim is final \
                 there: {why}; try again shortly"
            )),
            Err(PeerLineageFailure::Unresolved(why)) => Err(format!(
                "the register at {position} is a SoFi position not resolved yet: {why}; try again shortly"
            )),
            Err(other) => Err(format!("the register at {position}: {other}")),
        }
        };
    // `low` is final (0, the activation root, by definition), `high` is not.
    let (mut low, mut high) = (0u64, top + 1);
    let mut at_low = None;
    while high - low > 1 {
        let mid = if high > top.saturating_sub(1) {
            high - 1
        } else {
            low + (high - low) / 2
        };
        match final_at(mid)? {
            Some(accepted) => {
                low = mid;
                at_low = Some(accepted);
            }
            None => high = mid,
        }
    }
    // `top` bounds the head only from the members that answered (`top_held`); the position past it was
    // never read. It must be established not final too, or the head found could be below a final claim.
    // It is read at its cell, routed from the head's own root: a key no member reported holding decides
    // nothing about finality.
    if high == top + 1 {
        if let Some((root, _)) = at_low.as_ref() {
            if root.economic_position() + 1 != high {
                return Err(format!(
                    "the head found is at {}, not at {top}, below the position {high} it must rule out",
                    root.economic_position()
                ));
            }
            match crate::sdk::economic_registers::own_cell_after(set, runtime, network_id, &genesis, &device, root) {
                Err(PeerLineageFailure::NotFinal(_)) => {}
                Ok(_) => {
                    return Err(format!(
                        "the register holds a final claim at {high}, past the highest position its members \
                         answered for; try again shortly"
                    ))
                }
                Err(why) => {
                    return Err(format!(
                        "the register at {high}: the storage nodes' reads do not decide whether a claim is \
                         final there: {why}; try again shortly"
                    ))
                }
            }
        }
    }
    let Some((root, accepted)) = at_low else {
        return Ok(None);
    };
    let head = low;
    let (admitted, resolution_claim) = match accepted {
        ParentClaimRef::SingleRoot { claim_ref } => (
            AdmittedEconomicPosition::SingleRoot {
                economic_position: head,
                economic_root: root.economic_root(),
                claim_ref,
                claim_entry: root.claim_entry(),
            },
            None,
        ),
        // A resolved SoFi position: Core accepted the `C_q` held under the entry `claim_entry` there. Its claim
        // reference is `C_q`'s own (`derive::claim_ref` of the resolution claim F and P derive), from the value
        // the register holds under that entry, recognized by Core.
        ParentClaimRef::Conditional {
            fulfillment_id,
            claim_entry,
        } => {
            let held = runtime
                .block_on(crate::sdk::economic_registers::register_key_values(
                    set, &genesis, &device, head,
                ))
                .map_err(|e| {
                    format!("the register's claim at its head {head}: {e}; try again shortly")
                })?;
            let c_q = held
                .iter()
                .filter_map(|bytes| dsm::route_chain::RouteEntry::decode(bytes))
                .find(|entry| dsm::storage_cell::entry_digest(&entry.value) == claim_entry)
                .ok_or(format!(
                    "no member holds the claim Core accepted at the head {head}; try again shortly"
                ))?;
            let authorized = dsm::sofi::signature::authorized_resolution_claim(&c_q.value)
                .map_err(|e| format!("the claim at the head {head}: {e:?}"))?;
            if dsm::sofi::derive::fulfillment_id(&authorized.fulfillment.body) != fulfillment_id {
                return Err(format!(
                    "the claim at the head {head} names another fulfillment than Core accepted"
                ));
            }
            (
                AdmittedEconomicPosition::ResolvedSofi {
                    economic_position: head,
                    selected_root: root.economic_root(),
                    fulfillment_id,
                    claim_ref: dsm::sofi::derive::claim_ref(&authorized.claim.encode()),
                    claim_entry,
                },
                Some(c_q.value),
            )
        }
    };
    Ok(Some(Located {
        head,
        root,
        admitted,
        resolution_claim,
    }))
}

#[cfg(all(test, feature = "econ-proof"))]
mod tests {
    use super::*;
    use crate::test_support::two_device::Pair;
    use dsm::economic::state::{EconomicBalanceState, EconomicLeafState};

    /// `count` balance leaves of `(genesis, device)`, one per token, and the root they recompute, as Core admits it.
    fn rows_of(genesis: &D32, device: &D32, count: u32) -> (Vec<LeafRow>, ValidatedEconomicRoot) {
        let mut tree = dsm::economic::tree::EconomicSmt::new();
        let mut rows = Vec::new();
        for i in 1..=count {
            let mut policy_commit = [0x5Au8; 32];
            policy_commit[..4].copy_from_slice(&i.to_be_bytes());
            let state = EconomicLeafState::Balance(EconomicBalanceState {
                policy_commit,
                amount: u64::from(i),
            });
            let key = state.leaf_key(genesis, device);
            let value = state.leaf_value().expect("a balance's value");
            tree.insert(key, value);
            rows.push((key, value, state.encode().expect("a balance's bytes")));
        }
        let root = ValidatedEconomicRoot::rehydrate_from_admitted_store(
            AdmittedEconomicPosition::SingleRoot {
                economic_position: 7,
                economic_root: tree.root(),
                claim_ref: [0x11; 32],
                claim_entry: [0x22; 32],
            },
        )
        .expect("a single-root position");
        (rows, root)
    }

    /// ROWS PAST ONE OBJECT ARE PUBLISHED AND RESTORED IN PARTS. A wallet whose head holds 12,000 leaves (over
    /// 1 MiB of rows, past one immutable object's limit) publishes them as sealed parts, each its own object, and a
    /// manifest naming them; read back under its words' key they open and recompute the root. With one part never
    /// stored, the manifest opens and the read refuses, naming the part no member served.
    /// MUTATION CONTROL: the single-object rows record this replaced refused anything past 1 MiB to seal at all.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[serial_test::serial]
    async fn rows_past_one_object_are_published_and_restored_in_parts() {
        let pair = Pair::boot(100, 0).await;
        pair.a.enter();
        let set = crate::sdk::storage_set::canonical_set(crate::economic_fixtures::NETWORK)
            .expect("the set");
        let keys = crate::sdk::wallet_backup_flow::keys().expect("A's keys");
        let (genesis, device) = (pair.a.genesis, pair.a.device_id);
        let (rows, root) = rows_of(&genesis, &device, 12_000);
        let position = 1_000_007;
        let at = locator(&genesis, &device, position);
        let sealed = seal(&keys, &at, position, &rows).expect("sealed");
        let bytes: usize = sealed.parts.iter().map(Vec::len).sum();
        assert!(
            bytes > dsm::storage_object::MAX_IMMUTABLE_PAYLOAD_BYTES,
            "{bytes} bytes of rows"
        );
        assert!(sealed.parts.len() > 3, "{} parts", sealed.parts.len());
        assert!(sealed
            .parts
            .iter()
            .all(|p| p.len() <= dsm::wallet_backup::MAX_SEALED_PART));
        publish(&set, &at, &sealed).await.expect("published");
        let found = read(&set, &keys, &genesis, &device, position, |rows| {
            root.admitted_tree(&rows)
                .map(|_| rows)
                .map_err(|e| e.to_string())
        })
        .await
        .expect("the locator reads");
        assert_eq!(
            found.accepted.as_ref().map(Vec::len),
            Some(12_000),
            "{:?}",
            found.reasons
        );

        // Another position, one part never stored.
        let position = position + 1;
        let at = locator(&genesis, &device, position);
        let sealed = seal(&keys, &at, position, &rows).expect("sealed");
        let client = crate::sdk::storage_node_sdk::SetClient::new(&set).expect("the client");
        for part in sealed.parts.iter().skip(1) {
            assert!(client.put_immutable(NS_HEAD_ROWS_PART, part).await > 0);
        }
        assert!(
            client
                .put_immutable(NS_HEAD_ROWS_MANIFEST, &sealed.manifest)
                .await
                > 0
        );
        let address = dsm::storage_object::immutable_addr(NS_HEAD_ROWS_MANIFEST, &sealed.manifest);
        assert!(
            client
                .append_index(NS_HEAD_ROWS_LOCATOR.source_bytes(), &at, &address)
                .await
                > 0
        );
        let found = read(&set, &keys, &genesis, &device, position, Ok)
            .await
            .expect("the locator reads");
        assert!(
            found.accepted.is_none(),
            "rows with a part missing are not taken"
        );
        assert!(
            found
                .reasons
                .iter()
                .any(|why| why.contains("part 0 of") && why.contains("no member served its bytes")),
            "{:?}",
            found.reasons
        );
    }
}
