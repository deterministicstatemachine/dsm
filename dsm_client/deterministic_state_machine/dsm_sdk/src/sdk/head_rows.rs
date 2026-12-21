// SPDX-License-Identifier: MIT OR Apache-2.0

//! A wallet's head leaves on the storage nodes, and the restore that stands on them (DSM Amendment A49; owner,
//! 2026-12-21: "Yes, publish them" and "Remove the fallbacks, all of them.").
//!
//! - **Published.** Every leaf the economic root at this device's admitted head holds, `(leaf key, leaf value, state
//!   bytes)`, is sealed under the wallet's backup key (`dsm::wallet_backup::BackupKeys`, from its 24 words alone),
//!   bound to its locator and position, and published beside the head's carry and history witness, under the locator
//!   `H(DSM/economic/head-rows-locator/v1 ‖ G ‖ DevID ‖ u64be(q))`. Only the newest head's are needed: a witness of a
//!   position that is no longer the head publishes nothing.
//! - **Restored.** The head is the highest position holding a claim this device signed, found by register key
//!   (doubling, then halving). Core validates that step one hop from its own parent (DSM Amendment A14,
//!   [`dsm::economic::peer_lineage::peer_root_at`]); the head's carry is verified with the economic engine and bound to
//!   that root and claim (Amendment A47), and stands for every step before it; the rows are taken only when they
//!   recompute that root (`ValidatedEconomicRoot::admitted_tree`). The root commits every leaf's key and value, so rows
//!   that recompute it are the head's whole state. Nothing before the head is read, folded or replayed, and anything
//!   else refuses the restore.

use dsm::crypto::domain::TaggedHashDomain;
use dsm::economic::lineage::{AdmittedEconomicPosition, AdmittedTree, LeafRow, ValidatedEconomicRoot};
use dsm::economic::provenance::PeerLineageFailure;
use dsm::sofi::wire::ParentClaimRef;
use dsm::types::error::DsmError;
use dsm::wallet_backup::BackupKeys;

use crate::sdk::storage_set::StorageSet;

type D32 = [u8; 32];

/// The sealed head rows record's object namespace.
pub const NS_HEAD_ROWS: TaggedHashDomain<'static> = TaggedHashDomain::from_static(b"DSM/economic/head-rows/v1");
/// The index namespace a head rows record's address is appended under.
pub const NS_HEAD_ROWS_LOCATOR: TaggedHashDomain<'static> =
    TaggedHashDomain::from_static(b"DSM/economic/head-rows-locator/v1");

/// A head rows record's leading bytes; the sealed parts follow.
const MAGIC: &[u8] = b"DSM/economic/head-rows/record/v1";

fn storage(what: &str, e: impl std::fmt::Display) -> DsmError {
    DsmError::storage(format!("head rows: {what}: {e}"), None::<std::io::Error>)
}

/// The locator of the head rows a device publishes at `position`.
pub fn locator(genesis: &D32, device: &D32, position: u64) -> D32 {
    crate::sdk::payer_carries::locator_in(NS_HEAD_ROWS_LOCATOR, genesis, device, position)
}

// ── the record ──────────────────────────────────────────────────────────────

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
        let b: [u8; 4] = self.take(4)?.try_into().map_err(|e: std::array::TryFromSliceError| e.to_string())?;
        usize::try_from(u32::from_be_bytes(b)).map_err(|e| e.to_string())
    }

    fn d32(&mut self) -> Result<D32, String> {
        self.take(32)?.try_into().map_err(|e: std::array::TryFromSliceError| e.to_string())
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

/// `rows` sealed as the head rows of `position` under `locator`: `MAGIC ‖ u32be(parts)`, then each part as
/// `u32be(len) ‖ sealed`, every part sealed under the wallet's backup key, bound to `locator` and naming `position`,
/// its index and the count of parts (`BackupKeys::seal`).
fn seal(keys: &BackupKeys, locator: &D32, position: u64, rows: &[LeafRow]) -> Result<Vec<u8>, DsmError> {
    let plain = encode_rows(rows)?;
    let chunks: Vec<&[u8]> = plain.chunks(dsm::wallet_backup::MAX_PART).collect();
    let parts = u32::try_from(chunks.len()).map_err(|e| storage("parts", e))?;
    let mut record = MAGIC.to_vec();
    record.extend_from_slice(&parts.to_be_bytes());
    for (i, chunk) in chunks.iter().enumerate() {
        let i = u32::try_from(i).map_err(|e| storage("part", e))?;
        let sealed = keys.seal(locator, position, i, parts, chunk)?;
        put_u32(&mut record, sealed.len())?;
        record.extend_from_slice(&sealed);
    }
    if record.len() > dsm::storage_object::MAX_IMMUTABLE_PAYLOAD_BYTES {
        return Err(storage(
            "size",
            format!("{} bytes is past one object's {}", record.len(), dsm::storage_object::MAX_IMMUTABLE_PAYLOAD_BYTES),
        ));
    }
    Ok(record)
}

/// The rows `record` holds, when every part opens under this wallet's key as that part of `position` at `locator`.
fn open(keys: &BackupKeys, locator: &D32, position: u64, record: &[u8]) -> Result<Vec<LeafRow>, String> {
    let body = record.strip_prefix(MAGIC).ok_or("not a head rows record")?;
    let mut c = Cursor(body);
    let parts = c.u32()?;
    let count = u32::try_from(parts).map_err(|e| e.to_string())?;
    let mut plain = Vec::new();
    for part in 0..count {
        let len = c.u32()?;
        let opened = keys
            .open(locator, position, part, c.take(len)?)
            .map_err(|refusal| format!("part {part}: {refusal:?}"))?;
        if opened.parts != count {
            return Err(format!("part {part} names {} parts, not {count}", opened.parts));
        }
        plain.extend_from_slice(&opened.chunk);
    }
    c.end()?;
    decode_rows(&plain)
}

// ── publishing ──────────────────────────────────────────────────────────────

/// Beside the history witness published under `witness_locator`: when that is the witness locator of this device's
/// admitted head, the head's rows, once Core finds they recompute the head's root, sealed and published under their
/// locator. A witness of an earlier position publishes nothing: only the newest head's rows are needed.
#[cfg(feature = "econ-proof")]
pub async fn publish_beside_witness(set: &StorageSet, witness_locator: &D32) -> Result<(), DsmError> {
    use crate::storage::client_db::economic_lineage;
    let Some(admitted) = economic_lineage::get_admitted().map_err(|e| storage("the admitted head", e))? else {
        return Ok(());
    };
    let (genesis, device) = own_device()?;
    let position = admitted.economic_position();
    if crate::sdk::econ_proof::transport::witness_locator(&genesis, &device, position) != *witness_locator {
        return Ok(());
    }
    let rows = economic_lineage::load_leaf_cache().map_err(|e| storage("the leaf cache", e))?;
    let root = ValidatedEconomicRoot::rehydrate_from_admitted_store(admitted)
        .map_err(|e| storage("the admitted head", e))?;
    if let Err(e) = root.admitted_tree(&rows) {
        // The head moved between the two reads: the next head's witness publishes its rows.
        log::warn!("[head rows] the leaf cache is not the head at {position}'s ({e}): nothing published");
        return Ok(());
    }
    let keys = crate::sdk::wallet_backup_flow::keys()?;
    let at = locator(&genesis, &device, position);
    let record = seal(&keys, &at, position, &rows)?;
    let client = crate::sdk::storage_node_sdk::SetClient::new(set)?;
    let took_object = client.put_immutable(NS_HEAD_ROWS, &record).await;
    let address = dsm::storage_object::immutable_addr(NS_HEAD_ROWS, &record);
    let took_index = client.append_index(NS_HEAD_ROWS_LOCATOR.source_bytes(), &at, &address).await;
    log::info!(
        "[head rows] published position={position} rows={} bytes={} members_took_object={took_object} \
         members_took_index={took_index}",
        rows.len(),
        record.len()
    );
    if took_object == 0 || took_index == 0 {
        return Err(storage("publish", format!("no member took the rows at position {position} or their index entry")));
    }
    Ok(())
}

/// This device's `(genesis, device id)`.
#[cfg(feature = "econ-proof")]
fn own_device() -> Result<(D32, D32), DsmError> {
    let id32 = |v: Option<Vec<u8>>, what: &str| -> Result<D32, DsmError> {
        let bytes = v.ok_or_else(|| storage(what, "none yet"))?;
        D32::try_from(bytes.as_slice()).map_err(|e| storage(what, e))
    };
    Ok((
        id32(crate::sdk::app_state::AppState::get_genesis_hash(), "genesis")?,
        id32(crate::sdk::app_state::AppState::get_device_id(), "device id")?,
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
        (self.admitted.economic_position(), self.tree.root().economic_root())
    }
}

/// Whether a member holds a claim this device signed at `position` of its register (`register_key_values` keeps only
/// a claim naming that key, under the key that derives the device).
async fn held(set: &StorageSet, genesis: &D32, device: &D32, position: u64) -> Result<bool, String> {
    crate::sdk::economic_registers::register_key_values(set, genesis, device, position)
        .await
        .map(|claims| !claims.is_empty())
        .map_err(|e| format!("this wallet's register at position {position}: {e}; try again shortly"))
}

/// The highest position of `(genesis, device)`'s register holding a claim it signed, 0 when none does: doubling until
/// a position holds none, then halving between the last that holds one and the first that holds none. It bounds the
/// head from above: a position is final only where a claim is held, so the head is at or below it.
async fn top_held(set: &StorageSet, genesis: &D32, device: &D32) -> Result<u64, String> {
    let (mut low, mut high) = (0u64, 1u64);
    while held(set, genesis, device, high).await? {
        low = high;
        high = high.checked_mul(2).ok_or("the register is past every position")?;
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
/// head's published rows taken only when they recompute its root. Anything else refuses the restore, with its reason.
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
        let Some((head, root, admitted, carry)) = head_step(set, network_id.to_vec(), genesis, device, top).await?
        else {
            return Ok(None);
        };
        let keys = crate::sdk::wallet_backup_flow::keys().map_err(|e| format!("the wallet's keys: {e}"))?;
        let at = locator(&genesis, &device, head);
        let found = crate::sdk::payer_carries::read_under(set, NS_HEAD_ROWS_LOCATOR, &at)
            .await
            .map_err(|e| format!("reading the head rows at position {head}: {e}; try again shortly"))?;
        let mut reasons = found.passed_over;
        for record in found.candidates {
            let rows = match open(&keys, &at, head, &record) {
                Ok(rows) => rows,
                Err(why) => {
                    reasons.push(why);
                    continue;
                }
            };
            match root.admitted_tree(&rows) {
                Ok(tree) => return Ok(Some(RestoredHead { admitted, tree, rows, carry })),
                Err(e) => reasons.push(format!("rows that do not recompute the head's root: {e}")),
            }
        }
        Err(format!(
            "no head rows published at position {head} recompute its root ({} read): {}",
            found.read,
            reasons.join("; ")
        ))
    }
}

/// The register's head at or below `top`, the highest position holding a claim: the last position Core accepts with
/// its finality, one hop from its own parent (DSM Amendment A14), with the root and claim it accepted there and the
/// head's carry verified and bound to them. `None` when no position is final.
///
/// Final positions are a prefix of the register: a claim is final only at the cell routed from its parent's root.
/// A position Core's reads establish holds no final claim (`NotFinal`) is past the head; that is what the head is,
/// not a step back. Reads that do not decide it (`Incomplete`: a seat that did not answer, a read that did not
/// finish) and any other failure (invalid, quarantined, or a SoFi position not resolved yet) refuse the restore.
/// The top held position, then the one below it, are tried first: a register holds at most one position past its
/// head.
#[cfg(feature = "econ-proof")]
async fn head_step(
    set: &StorageSet,
    network_id: Vec<u8>,
    genesis: D32,
    device: D32,
    top: u64,
) -> Result<Option<(u64, ValidatedEconomicRoot, AdmittedEconomicPosition, crate::sdk::econ_proof::recover::HeadCarry)>, String> {
    let set = set.clone();
    let runtime = tokio::runtime::Handle::current();
    tokio::task::spawn_blocking(move || {
        let final_at = |position: u64| -> Result<Option<(ValidatedEconomicRoot, ParentClaimRef)>, String> {
            match crate::sdk::economic_registers::own_root_at(&set, &runtime, &network_id, &genesis, &device, position)
            {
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
            let mid = if high > top.saturating_sub(1) { high - 1 } else { low + (high - low) / 2 };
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
                match crate::sdk::economic_registers::own_cell_after(
                    &set, &runtime, &network_id, &genesis, &device, high, root,
                ) {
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
        let admitted = match accepted {
            ParentClaimRef::SingleRoot { claim_ref } => AdmittedEconomicPosition::SingleRoot {
                economic_position: head,
                economic_root: root.economic_root(),
                claim_ref,
                claim_entry: root.claim_entry(),
            },
            // A resolved SoFi position: Core accepted the `C_q` held under the entry `claim_entry` there. Its claim
            // reference is `C_q`'s own (`derive::claim_ref` of the resolution claim F and P derive), from the value
            // the register holds under that entry, recognized by Core.
            ParentClaimRef::Conditional { fulfillment_id, claim_entry } => {
                let held = runtime
                    .block_on(crate::sdk::economic_registers::register_key_values(&set, &genesis, &device, head))
                    .map_err(|e| format!("the register's claim at its head {head}: {e}; try again shortly"))?;
                let c_q = held
                    .iter()
                    .filter_map(|bytes| dsm::route_chain::RouteEntry::decode(bytes))
                    .find(|entry| dsm::storage_cell::entry_digest(&entry.value) == claim_entry)
                    .ok_or(format!("no member holds the claim Core accepted at the head {head}; try again shortly"))?;
                let authorized = dsm::sofi::signature::authorized_resolution_claim(&c_q.value)
                    .map_err(|e| format!("the claim at the head {head}: {e:?}"))?;
                if dsm::sofi::derive::fulfillment_id(&authorized.fulfillment.body) != fulfillment_id {
                    return Err(format!("the claim at the head {head} names another fulfillment than Core accepted"));
                }
                AdmittedEconomicPosition::ResolvedSofi {
                    economic_position: head,
                    selected_root: root.economic_root(),
                    fulfillment_id,
                    claim_ref: dsm::sofi::derive::claim_ref(&authorized.claim.encode()),
                    claim_entry,
                }
            }
        };
        let carry = crate::sdk::econ_proof::recover::head_carry(
            &set,
            &runtime,
            genesis,
            device,
            head,
            root.economic_root(),
            root.claim_entry(),
        )?;
        Ok(Some((head, root, admitted, carry)))
    })
    .await
    .map_err(|e| format!("the head's check did not finish: {e}"))?
}
