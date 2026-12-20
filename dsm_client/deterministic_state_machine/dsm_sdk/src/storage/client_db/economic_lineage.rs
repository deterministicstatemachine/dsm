// SPDX-License-Identifier: Apache-2.0

//! Operation-neutral durable state of the economic lineage: the frozen root
//! claim per position, the admitted coordinate, the producer leaf cache, and
//! the device-local memo of peer positions THIS verifier validated.
//!
//! Nothing here is faucet-specific; everything serves every admission kind.
//! The native reserve's own state lives in `native_reserve.rs`.
//!
//! The kept states are what this receiver proved of each peer (DSM Amendment
//! A36): a check of a peer's step starts from the highest state kept below
//! it, and a row is only ever added.

use anyhow::{anyhow, Result};
use rusqlite::{params, OptionalExtension, Transaction};

use dsm::economic::lineage::AdmittedEconomicPosition;

use super::get_connection;

fn digest32(v: Vec<u8>, what: &str) -> Result<[u8; 32]> {
    <[u8; 32]>::try_from(v.as_slice()).map_err(|e| anyhow!("{what} is not 32 bytes: {e}"))
}

pub fn put_frozen_root_claim(
    economic_position: u64,
    k_root: &[u8; 32],
    envelope: &[u8],
) -> Result<()> {
    let binding = get_connection()?;
    let conn = binding.lock().unwrap_or_else(|p| p.into_inner());
    conn.execute(
        "INSERT OR IGNORE INTO economic_root_claim_local
           (economic_position, k_root, envelope)
         VALUES (?1, ?2, ?3)",
        params![
            i64::try_from(economic_position).map_err(|e| anyhow!("position overflow: {e}"))?,
            k_root.as_slice(),
            envelope,
        ],
    )?;
    Ok(())
}

/// A lost position's frozen root claim, discarded with its admission inside
/// the caller's transaction: the next admission at the position signs its
/// own.
pub fn discard_frozen_root_claim_with_conn(
    conn: &rusqlite::Connection,
    economic_position: u64,
) -> Result<()> {
    conn.execute(
        "DELETE FROM economic_root_claim_local WHERE economic_position = ?1",
        params![i64::try_from(economic_position).map_err(|e| anyhow!("position overflow: {e}"))?],
    )?;
    Ok(())
}

/// The frozen root-claim envelope for one position, exact bytes.
pub fn get_frozen_root_claim(economic_position: u64) -> Result<Option<([u8; 32], Vec<u8>)>> {
    #[cfg(feature = "econ-proof")]
    crate::sdk::econ_proof::meter::own_read(economic_position, "economic_lineage::get_frozen_root_claim");
    let binding = get_connection()?;
    let conn = binding.lock().unwrap_or_else(|p| p.into_inner());
    let row = conn
        .query_row(
            "SELECT k_root, envelope FROM economic_root_claim_local
              WHERE economic_position = ?1",
            params![
                i64::try_from(economic_position).map_err(|e| anyhow!("position overflow: {e}"))?
            ],
            |r| Ok((r.get::<_, Vec<u8>>(0)?, r.get::<_, Vec<u8>>(1)?)),
        )
        .optional()?;
    row.map(|(k, e)| Ok((digest32(k, "k_root")?, e)))
        .transpose()
}

type AdmittedRow = (
    i64,
    i64,
    Option<Vec<u8>>,
    Option<Vec<u8>>,
    Option<Vec<u8>>,
    Option<Vec<u8>>,
    Option<Vec<u8>>,
);

const SELECT_ADMITTED: &str = "SELECT economic_position, claim_kind, economic_root, \
     fulfillment_id, realize_root, void_root, claim_ref FROM economic_admitted_v2 WHERE id = 1";

const SELECT_ADMITTED_AT: &str = "SELECT economic_position, claim_kind, economic_root, \
     fulfillment_id, realize_root, void_root, claim_ref FROM economic_admitted_history \
     WHERE economic_position = ?1";

fn read_admitted_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<AdmittedRow> {
    Ok((
        r.get::<_, i64>(0)?,
        r.get::<_, i64>(1)?,
        r.get::<_, Option<Vec<u8>>>(2)?,
        r.get::<_, Option<Vec<u8>>>(3)?,
        r.get::<_, Option<Vec<u8>>>(4)?,
        r.get::<_, Option<Vec<u8>>>(5)?,
        r.get::<_, Option<Vec<u8>>>(6)?,
    ))
}

/// Reconstruct the admitted position from its row.
///
/// A row whose fields do not match its own `claim_kind` is REFUSED, never
/// patched into the nearest plausible shape: this is the coordinate a restart
/// builds its whole lineage on, and a guess here is a guess about which root
/// the lineage selected.
fn admitted_from_row(row: AdmittedRow) -> Result<AdmittedEconomicPosition> {
    let (position, kind, root, fulfillment, realize, void, claim_ref) = row;
    let economic_position =
        u64::try_from(position).map_err(|e| anyhow!("position negative: {e}"))?;
    // EXACT SHAPES, both ways. A missing field for the kind was already
    // refused; an EXTRA one was silently ignored, which is the same defect
    // wearing the other face — a row carrying both a selected root and a
    // realize/void pair is two disagreeing claims about which root this
    // position holds, and picking the one the arm happens to read is exactly
    // the guess this decoder exists to refuse. The row is the coordinate a
    // restart rebuilds the whole lineage on.
    let forbid = |field: &str, present: bool| -> Result<()> {
        if present {
            return Err(anyhow!(
                "admitted claim kind {kind} carries a {field} it has no meaning for"
            ));
        }
        Ok(())
    };
    match kind {
        0 => {
            forbid("fulfillment id", fulfillment.is_some())?;
            forbid("realize root", realize.is_some())?;
            forbid("void root", void.is_some())?;
            Ok(AdmittedEconomicPosition::SingleRoot {
                economic_position,
                economic_root: digest32(
                    root.ok_or_else(|| anyhow!("single-root admission has no root"))?,
                    "economic_root",
                )?,
                claim_ref: digest32(
                    claim_ref.ok_or_else(|| anyhow!("single-root admission has no claim"))?,
                    "claim_ref",
                )?,
            })
        }
        1 => {
            forbid("realize root", realize.is_some())?;
            forbid("void root", void.is_some())?;
            Ok(AdmittedEconomicPosition::ResolvedSofi {
                economic_position,
                selected_root: digest32(
                    root.ok_or_else(|| anyhow!("resolved SoFi admission has no selected root"))?,
                    "economic_root",
                )?,
                fulfillment_id: digest32(
                    fulfillment
                        .ok_or_else(|| anyhow!("resolved SoFi admission has no fulfillment"))?,
                    "fulfillment_id",
                )?,
                claim_ref: digest32(
                    claim_ref.ok_or_else(|| anyhow!("resolved SoFi admission has no claim"))?,
                    "claim_ref",
                )?,
            })
        }
        2 => {
            // A selected root here would say the position HAS chosen, which is
            // precisely what an unresolved position has not done.
            forbid("selected root", root.is_some())?;
            forbid("accepted claim", claim_ref.is_some())?;
            Ok(AdmittedEconomicPosition::UnresolvedSofi {
                economic_position,
                fulfillment_id: digest32(
                    fulfillment
                        .ok_or_else(|| anyhow!("conditional admission has no fulfillment"))?,
                    "fulfillment_id",
                )?,
                realize_root: digest32(
                    realize.ok_or_else(|| anyhow!("conditional admission has no realize root"))?,
                    "realize_root",
                )?,
                void_root: digest32(
                    void.ok_or_else(|| anyhow!("conditional admission has no void root"))?,
                    "void_root",
                )?,
            })
        }
        other => Err(anyhow!("unknown admitted claim kind {other}")),
    }
}

/// Record, inside `tx`, an offline account a verification validated (the
/// owner's receive rule, 2026-10-22).
fn record_offline_account_in_tx(
    tx: &Transaction<'_>,
    account: &dsm::economic::peer_lineage::PeerOfflineAccount,
) -> Result<()> {
    tx.execute(
        "INSERT OR IGNORE INTO peer_offline_account(
             peer_genesis, peer_devid, bundle, economic_position, account_root, funding_chain)
         VALUES(?1, ?2, ?3, ?4, ?5, ?6)",
        params![
            account.genesis().as_slice(),
            account.device_id().as_slice(),
            account.bundle().as_slice(),
            i64::try_from(account.economic_position())
                .map_err(|e| anyhow!("position overflow: {e}"))?,
            account.account_root().as_slice(),
            account.funding_chain().as_slice(),
        ],
    )?;
    Ok(())
}

/// Record what one verification validated, in one transaction, whatever the
/// verification was for: the offline accounts the boundaries it passed left
/// (the owner's receive rule, 2026-10-22) and the EK steps it verified. A row is only ever added, so nothing recorded moves
/// back.
pub fn record_validated(
    offline_accounts: &[dsm::economic::peer_lineage::PeerOfflineAccount],
    ek_steps: &[dsm::economic::peer_acceptance::VerifiedEkStep],
    kept_states: &[dsm::economic::peer_lineage::KeptPeerState],
) -> Result<()> {
    let binding = get_connection()?;
    let mut conn = binding
        .lock()
        .map_err(|e| anyhow!("the client database lock: {e}"))?;
    let tx = conn.transaction()?;
    // Each state of a peer the check proved: the next check of that peer
    // starts from the highest of them (the owner's ruling of 2026-11-15).
    for state in kept_states {
        let (kind, reference) = match state.accepted() {
            dsm::sofi::wire::ParentClaimRef::SingleRoot { claim_ref } => (1i64, *claim_ref),
            dsm::sofi::wire::ParentClaimRef::Conditional { fulfillment_id } => {
                (2i64, *fulfillment_id)
            }
        };
        tx.execute(
            "INSERT OR IGNORE INTO peer_kept_state(
                 peer_genesis, peer_devid, economic_position, economic_root, accepted_kind,
                 accepted_ref)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                state.genesis().as_slice(),
                state.device_id().as_slice(),
                i64::try_from(state.economic_position())
                    .map_err(|e| anyhow!("position overflow: {e}"))?,
                state.economic_root().as_slice(),
                kind,
                reference.as_slice(),
            ],
        )?;
        if let Some(carry) = state.kept_carry() {
            tx.execute(
                "INSERT OR IGNORE INTO peer_kept_carry(
                     peer_genesis, peer_devid, economic_position, history, authority)
                 VALUES(?1, ?2, ?3, ?4, ?5)",
                params![
                    state.genesis().as_slice(),
                    state.device_id().as_slice(),
                    i64::try_from(state.economic_position())
                        .map_err(|e| anyhow!("position overflow: {e}"))?,
                    carry.history.as_slice(),
                    carry.authority.as_slice(),
                ],
            )?;
        }
    }
    for account in offline_accounts {
        record_offline_account_in_tx(&tx, account)?;
    }
    // The EK steps the check verified: a later check of these signers starts
    // from them and fetches only the rotations since (SA-93).
    for step in ek_steps {
        tx.execute(
            "INSERT OR IGNORE INTO peer_ek_step(signer_devid, step_addr, ek_pk)
             VALUES(?1, ?2, ?3)",
            params![step.signer.as_slice(), step.addr.as_slice(), step.ek_pk],
        )?;
    }
    tx.commit()?;
    Ok(())
}

/// The peer's offline account under `bundle` as the latest boundary this
/// receiver recorded strictly below `position` left it.
/// The state of `(peer_genesis, peer_devid)` this receiver kept at the highest
/// position strictly below `position`, or `None` when it kept none there.
pub fn kept_state_below(
    peer_genesis: &[u8; 32],
    peer_devid: &[u8; 32],
    position: u64,
) -> Result<Option<dsm::economic::peer_lineage::KeptPeerState>> {
    let binding = get_connection()?;
    let conn = binding
        .lock()
        .map_err(|e| anyhow!("the client database lock: {e}"))?;
    // Every stored position fits an i64, so a bound above that range is the
    // whole store: a walk to a peer's head asks below the largest position.
    let below = i64::try_from(position.min(i64::MAX.unsigned_abs()))
        .map_err(|e| anyhow!("position overflow: {e}"))?;
    let row = conn
        .query_row(
            "SELECT s.economic_position, s.economic_root, s.accepted_kind, s.accepted_ref,
                    c.history, c.authority
             FROM peer_kept_state s
             LEFT JOIN peer_kept_carry c
               ON c.peer_genesis = s.peer_genesis AND c.peer_devid = s.peer_devid
                  AND c.economic_position = s.economic_position
             WHERE s.peer_genesis = ?1 AND s.peer_devid = ?2 AND s.economic_position < ?3
             ORDER BY s.economic_position DESC LIMIT 1",
            params![peer_genesis.as_slice(), peer_devid.as_slice(), below],
            |r| {
                Ok((
                    (
                        r.get::<_, i64>(0)?,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, Vec<u8>>(3)?,
                    ),
                    (r.get::<_, Option<Vec<u8>>>(4)?, r.get::<_, Option<Vec<u8>>>(5)?),
                ))
            },
        )
        .optional()?;
    #[cfg(feature = "econ-proof")]
    if let Some(((at, ..), _)) = &row {
        crate::sdk::econ_proof::meter::peer_read(
            at.unsigned_abs(),
            position,
            "economic_lineage::kept_state_below",
        );
    }
    row.map(|((at, root, kind, reference), carry)| {
        let reference = digest32(reference, "kept state's accepted claim")?;
        let carry = match carry {
            (Some(history), Some(authority)) => Some(dsm::economic::peer_lineage::KeptCarry {
                history: digest32(history, "kept carry's history")?,
                authority: digest32(authority, "kept carry's authority")?,
            }),
            (None, None) => None,
            _ => return Err(anyhow!("a kept carry row holds one of its two digests")),
        };
        let accepted = match kind {
            1 => dsm::sofi::wire::ParentClaimRef::SingleRoot {
                claim_ref: reference,
            },
            2 => dsm::sofi::wire::ParentClaimRef::Conditional {
                fulfillment_id: reference,
            },
            other => return Err(anyhow!("a kept state names claim kind {other}")),
        };
        let state = dsm::economic::peer_lineage::KeptPeerState::rehydrate_kept(
            *peer_genesis,
            *peer_devid,
            u64::try_from(at).map_err(|e| anyhow!("kept state position {at}: {e}"))?,
            digest32(root, "kept state root")?,
            accepted,
        );
        Ok(match carry {
            Some(carry) => state.with_kept_carry(carry),
            None => state,
        })
    })
    .transpose()
}

/// The root and accepted claim reference Core kept of `(peer_genesis, peer_devid)` at exactly `position`, for an
/// ordinary (single-root) position; `None` when it kept none there. The econ-proof benchmark binds a payer's carry to
/// it.
#[cfg(feature = "econ-proof")]
pub fn kept_state_at(
    peer_genesis: &[u8; 32],
    peer_devid: &[u8; 32],
    position: u64,
) -> Result<Option<([u8; 32], [u8; 32])>> {
    let binding = get_connection()?;
    let conn = binding
        .lock()
        .map_err(|e| anyhow!("the client database lock: {e}"))?;
    let at = i64::try_from(position).map_err(|e| anyhow!("position overflow: {e}"))?;
    let row = conn
        .query_row(
            "SELECT economic_root, accepted_kind, accepted_ref FROM peer_kept_state
             WHERE peer_genesis = ?1 AND peer_devid = ?2 AND economic_position = ?3",
            params![peer_genesis.as_slice(), peer_devid.as_slice(), at],
            |r| {
                Ok((
                    r.get::<_, Vec<u8>>(0)?,
                    r.get::<_, i64>(1)?,
                    r.get::<_, Vec<u8>>(2)?,
                ))
            },
        )
        .optional()?;
    row.map(|(root, kind, reference)| match kind {
        1 => Ok((
            digest32(root, "kept state root")?,
            digest32(reference, "kept state's accepted claim")?,
        )),
        other => Err(anyhow!(
            "the state kept at {position} is of claim kind {other}, not a single-root claim"
        )),
    })
    .transpose()
}

pub fn offline_account_below(
    peer_genesis: &[u8; 32],
    peer_devid: &[u8; 32],
    bundle: &[u8; 32],
    position: u64,
) -> Result<Option<dsm::economic::peer_lineage::PeerOfflineAccount>> {
    let binding = get_connection()?;
    let conn = binding
        .lock()
        .map_err(|e| anyhow!("the client database lock: {e}"))?;
    let below = i64::try_from(position).map_err(|e| anyhow!("position overflow: {e}"))?;
    let row = conn
        .query_row(
            "SELECT economic_position, account_root, funding_chain FROM peer_offline_account
             WHERE peer_genesis = ?1 AND peer_devid = ?2 AND bundle = ?3
               AND economic_position < ?4
             ORDER BY economic_position DESC LIMIT 1",
            params![
                peer_genesis.as_slice(),
                peer_devid.as_slice(),
                bundle.as_slice(),
                below
            ],
            |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, Vec<u8>>(2)?,
                ))
            },
        )
        .optional()?;
    row.map(|(position, root, chain)| {
        Ok(
            dsm::economic::peer_lineage::PeerOfflineAccount::rehydrate_recorded(
                *peer_genesis,
                *peer_devid,
                u64::try_from(position)
                    .map_err(|e| anyhow!("offline account position {position}: {e}"))?,
                *bundle,
                digest32(root, "offline account root")?,
                digest32(chain, "offline account funding chain")?,
            ),
        )
    })
    .transpose()
}

/// The peer's offline account under `bundle` as this receiver last
/// validated it: the one the latest recorded boundary left. `None` when this
/// receiver has validated no boundary of that account.
pub fn latest_offline_account(
    peer_genesis: &[u8; 32],
    peer_devid: &[u8; 32],
    bundle: &[u8; 32],
) -> Result<Option<dsm::economic::peer_lineage::PeerOfflineAccount>> {
    let binding = get_connection()?;
    let conn = binding
        .lock()
        .map_err(|e| anyhow!("the client database lock: {e}"))?;
    let row = conn
        .query_row(
            "SELECT economic_position, account_root, funding_chain FROM peer_offline_account
             WHERE peer_genesis = ?1 AND peer_devid = ?2 AND bundle = ?3
             ORDER BY economic_position DESC LIMIT 1",
            params![
                peer_genesis.as_slice(),
                peer_devid.as_slice(),
                bundle.as_slice()
            ],
            |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, Vec<u8>>(2)?,
                ))
            },
        )
        .optional()?;
    row.map(|(position, root, chain)| {
        Ok(
            dsm::economic::peer_lineage::PeerOfflineAccount::rehydrate_recorded(
                *peer_genesis,
                *peer_devid,
                u64::try_from(position)
                    .map_err(|e| anyhow!("offline account position {position}: {e}"))?,
                *bundle,
                digest32(root, "offline account root")?,
                digest32(chain, "offline account funding chain")?,
            ),
        )
    })
    .transpose()
}

/// The admitted economic position, if any — WITH its claim kind.
pub fn get_admitted() -> Result<Option<AdmittedEconomicPosition>> {
    let binding = get_connection()?;
    let conn = binding.lock().unwrap_or_else(|p| p.into_inner());
    let row = conn
        .query_row(SELECT_ADMITTED, [], read_admitted_row)
        .optional()?;
    row.map(admitted_from_row).transpose()
}

/// The position this device's lineage admitted at `economic_position`, if
/// it admitted one there — WITH its claim kind.
pub fn get_admitted_at(economic_position: u64) -> Result<Option<AdmittedEconomicPosition>> {
    #[cfg(feature = "econ-proof")]
    crate::sdk::econ_proof::meter::own_read(economic_position, "economic_lineage::get_admitted_at");
    let position =
        i64::try_from(economic_position).map_err(|e| anyhow!("position overflow: {e}"))?;
    let binding = get_connection()?;
    let conn = binding.lock().unwrap_or_else(|p| p.into_inner());
    let row = conn
        .query_row(SELECT_ADMITTED_AT, params![position], read_admitted_row)
        .optional()?;
    row.map(admitted_from_row).transpose()
}

/// The admitted coordinate as a `(position, root)` pair.
///
/// TEST SUPPORT ONLY, and gated so it cannot be reached from production. The
/// pair is the shape that made a conditional position inexpressible in the
/// first place, so production reads [`get_admitted`] and matches the kind. A
/// test that wants the pair is asserting about an ordinary position, and this
/// refuses rather than inventing a root for a conditional one.
#[cfg(test)]
pub fn get_admitted_coordinate() -> Result<Option<(u64, [u8; 32])>> {
    Ok(get_admitted()?.map(|admitted| {
        let position = admitted.economic_position();
        match admitted {
            AdmittedEconomicPosition::SingleRoot { economic_root, .. } => (position, economic_root),
            AdmittedEconomicPosition::ResolvedSofi { selected_root, .. } => {
                (position, selected_root)
            }
            AdmittedEconomicPosition::UnresolvedSofi { .. } => {
                panic!("the admitted position at {position} is conditional and unresolved")
            }
        }
    }))
}

/// The admitted position, read INSIDE a caller's transaction — the CAS
/// re-assert the admission commit runs before making acceptance durable.
pub fn get_admitted_with_conn(
    conn: &rusqlite::Connection,
) -> Result<Option<AdmittedEconomicPosition>> {
    let row = conn
        .query_row(SELECT_ADMITTED, [], read_admitted_row)
        .optional()?;
    row.map(admitted_from_row).transpose()
}

/// Record admission + install the leaf cache, INSIDE the caller's transaction
/// — the same one that clears the pending admission, so "admitted" and "no
/// longer pending" cannot disagree.
///
/// The row is written in the ONE exact shape of the position's kind — the
/// shapes `admitted_from_row` refuses to read any other way. An ordinary
/// position carries its root; a resolved SoFi position carries the root the
/// route selected and the fulfillment that installed it (R13); an unresolved
/// one carries both roots it commits and no selected root.
///
/// `leaves` are `(leaf_key, leaf_value, exact state CCB bytes)` for the FULL
/// post-transition tree. Full replacement, not a delta: the cache's only
/// claim to correctness is root equality on load, and a full write is what
/// keeps a crash mid-update from leaving a plausible-but-wrong mixture.
pub fn record_admitted_with_conn(
    tx: &Transaction<'_>,
    admitted: &AdmittedEconomicPosition,
    leaves: &[([u8; 32], [u8; 32], Vec<u8>)],
) -> Result<()> {
    let (position, kind, root, fulfillment, realize, void, claim_ref) = admitted_row(admitted)?;
    tx.execute(
        "INSERT INTO economic_admitted_v2 (id, economic_position, claim_kind, economic_root, \
             fulfillment_id, realize_root, void_root, claim_ref)
         VALUES (1, ?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT(id) DO UPDATE SET
             economic_position = excluded.economic_position,
             claim_kind = excluded.claim_kind,
             economic_root = excluded.economic_root,
             fulfillment_id = excluded.fulfillment_id,
             realize_root = excluded.realize_root,
             void_root = excluded.void_root,
             claim_ref = excluded.claim_ref",
        params![position, kind, root, fulfillment, realize, void, claim_ref],
    )?;
    record_admitted_history_with_conn(tx, admitted)?;
    tx.execute("DELETE FROM economic_leaf_cache", [])?;
    for (key, value, ccb) in leaves {
        tx.execute(
            "INSERT INTO economic_leaf_cache (leaf_key, leaf_value, state_ccb)
             VALUES (?1, ?2, ?3)",
            params![key.as_slice(), value.as_slice(), ccb],
        )?;
    }
    Ok(())
}

/// Record `admitted` in this device's admitted history alone, INSIDE the
/// caller's transaction: what [`get_admitted_at`] reads. A wallet restored from
/// its phrase writes every position its register's replay proved before its
/// head this way (DSM Amendment A40), as its device recorded each when it
/// admitted it.
pub fn record_admitted_history_with_conn(
    tx: &Transaction<'_>,
    admitted: &AdmittedEconomicPosition,
) -> Result<()> {
    let (position, kind, root, fulfillment, realize, void, claim_ref) = admitted_row(admitted)?;
    tx.execute(
        "INSERT INTO economic_admitted_history (economic_position, claim_kind, economic_root, \
             fulfillment_id, realize_root, void_root, claim_ref)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
         ON CONFLICT(economic_position) DO UPDATE SET
             claim_kind = excluded.claim_kind,
             economic_root = excluded.economic_root,
             fulfillment_id = excluded.fulfillment_id,
             realize_root = excluded.realize_root,
             void_root = excluded.void_root,
             claim_ref = excluded.claim_ref",
        params![position, kind, root, fulfillment, realize, void, claim_ref],
    )?;
    Ok(())
}

/// The columns an admitted row holds: position, kind, root, fulfillment,
/// realize root, void root, claim reference.
type AdmittedColumns<'a> = (
    i64,
    i64,
    Option<&'a [u8]>,
    Option<&'a [u8]>,
    Option<&'a [u8]>,
    Option<&'a [u8]>,
    Option<&'a [u8]>,
);

/// The row `admitted` is written as, in the ONE exact shape of the position's
/// kind.
fn admitted_row(admitted: &AdmittedEconomicPosition) -> Result<AdmittedColumns<'_>> {
    let position = i64::try_from(admitted.economic_position())
        .map_err(|e| anyhow!("position overflow: {e}"))?;
    let (kind, root, fulfillment, realize, void, claim_ref): (
        i64,
        Option<&[u8]>,
        Option<&[u8]>,
        Option<&[u8]>,
        Option<&[u8]>,
        Option<&[u8]>,
    ) = match admitted {
        AdmittedEconomicPosition::SingleRoot {
            economic_root,
            claim_ref,
            ..
        } => (
            0,
            Some(economic_root.as_slice()),
            None,
            None,
            None,
            Some(claim_ref.as_slice()),
        ),
        AdmittedEconomicPosition::ResolvedSofi {
            selected_root,
            fulfillment_id,
            claim_ref,
            ..
        } => (
            1,
            Some(selected_root.as_slice()),
            Some(fulfillment_id.as_slice()),
            None,
            None,
            Some(claim_ref.as_slice()),
        ),
        AdmittedEconomicPosition::UnresolvedSofi {
            fulfillment_id,
            realize_root,
            void_root,
            ..
        } => (
            2,
            None,
            Some(fulfillment_id.as_slice()),
            Some(realize_root.as_slice()),
            Some(void_root.as_slice()),
            None,
        ),
    };
    Ok((position, kind, root, fulfillment, realize, void, claim_ref))
}

/// Load the cached leaves: `(leaf_key, leaf_value, state CCB bytes)`.
/// Never trusted: Core binds every row to its state and refuses the rows
/// unless they recompute the root they are offered for
/// (`ValidatedEconomicRoot::admitted_tree`,
/// `ResolvedAdvance::installed_leaves`).
pub fn load_leaf_cache() -> Result<Vec<([u8; 32], [u8; 32], Vec<u8>)>> {
    let binding = get_connection()?;
    let conn = binding.lock().unwrap_or_else(|p| p.into_inner());
    let mut stmt =
        conn.prepare("SELECT leaf_key, leaf_value, state_ccb FROM economic_leaf_cache")?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, Vec<u8>>(0)?,
            r.get::<_, Vec<u8>>(1)?,
            r.get::<_, Vec<u8>>(2)?,
        ))
    })?;
    let mut out = Vec::new();
    for row in rows {
        let (k, v, ccb) = row?;
        out.push((digest32(k, "leaf_key")?, digest32(v, "leaf_value")?, ccb));
    }
    Ok(out)
}

// ── q-durability memos (3.5b PR4) ──────────────────────────────────────────

/// Whether ONE exact immutable object is known Stored on the canonical
/// set. Per exact address, NEVER inferred from an economic-position
/// watermark: EK ancestry advances independently of `R_econ`.
pub fn is_addr_stored(namespace: &str, addr: &[u8; 32]) -> Result<bool> {
    let binding = get_connection()?;
    let conn = binding.lock().unwrap_or_else(|p| p.into_inner());
    let hit: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM immutable_stored_memo WHERE namespace = ?1 AND addr = ?2",
            params![namespace, addr.as_slice()],
            |r| r.get(0),
        )
        .optional()?;
    Ok(hit.is_some())
}

/// Record one exact immutable object as read back `Stored` on the canonical
/// set (storage spec §5 rule 6).
pub fn record_addr_stored(namespace: &str, addr: &[u8; 32]) -> Result<()> {
    let binding = get_connection()?;
    let conn = binding.lock().unwrap_or_else(|p| p.into_inner());
    conn.execute(
        "INSERT OR IGNORE INTO immutable_stored_memo(namespace, addr) VALUES(?1, ?2)",
        params![namespace, addr.as_slice()],
    )?;
    Ok(())
}

// ── EK step chain (3.5b PR4) ───────────────────────────────────────────────

/// The latest EK step for `(rel_key, signer)`: `(ordinal, step_addr, ek_pk)`.
/// `None` means relationship genesis — the signer's chain head is its AK.
pub fn latest_ek_step(
    rel_key: &[u8; 32],
    signer_devid: &[u8; 32],
) -> Result<Option<(u64, [u8; 32], Vec<u8>)>> {
    let binding = get_connection()?;
    let conn = binding.lock().unwrap_or_else(|p| p.into_inner());
    latest_ek_step_with_conn(&conn, rel_key, signer_devid)
}

pub fn latest_ek_step_with_conn(
    conn: &rusqlite::Connection,
    rel_key: &[u8; 32],
    signer_devid: &[u8; 32],
) -> Result<Option<(u64, [u8; 32], Vec<u8>)>> {
    let row = conn
        .query_row(
            "SELECT step_ordinal, step_addr, ek_pk FROM ek_cert_step_chain
             WHERE rel_key = ?1 AND signer_devid = ?2
             ORDER BY step_ordinal DESC LIMIT 1",
            params![rel_key.as_slice(), signer_devid.as_slice()],
            |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, Vec<u8>>(1)?,
                    r.get::<_, Vec<u8>>(2)?,
                ))
            },
        )
        .optional()?;
    Ok(match row {
        Some((ord, addr, pk)) => Some((
            u64::try_from(ord).map_err(|e| anyhow!("negative step ordinal: {e}"))?,
            <[u8; 32]>::try_from(addr.as_slice())
                .map_err(|e| anyhow!("step addr is not 32 bytes: {e}"))?,
            pk,
        )),
        None => None,
    })
}

/// The key the step at `step_addr` in `signer_devid`'s chain certified, when
/// this device holds that step: a step of one of its own relationships,
/// recorded as the bilateral step completed. `None` when it does not.
pub fn held_ek_step(signer_devid: &[u8; 32], step_addr: &[u8; 32]) -> Result<Option<Vec<u8>>> {
    let binding = get_connection()?;
    let conn = binding.lock().unwrap_or_else(|p| p.into_inner());
    // A step of one of this device's own relationships, or one a walk of this
    // device's verified and recorded with its frontier (SA-93).
    Ok(conn
        .query_row(
            "SELECT ek_pk FROM ek_cert_step_chain
             WHERE signer_devid = ?1 AND step_addr = ?2
             UNION ALL
             SELECT ek_pk FROM peer_ek_step
             WHERE signer_devid = ?1 AND step_addr = ?2
             LIMIT 1",
            params![signer_devid.as_slice(), step_addr.as_slice()],
            |r| r.get::<_, Vec<u8>>(0),
        )
        .optional()?)
}

/// The ordinal of the recorded step object `step_addr` in `signer_devid`'s
/// chain on `rel_key`, if recorded.
fn recorded_ek_step_ordinal_with_conn(
    conn: &rusqlite::Connection,
    rel_key: &[u8; 32],
    signer_devid: &[u8; 32],
    step_addr: &[u8; 32],
) -> Result<Option<u64>> {
    let ordinal: Option<i64> = conn
        .query_row(
            "SELECT step_ordinal FROM ek_cert_step_chain
             WHERE rel_key = ?1 AND signer_devid = ?2 AND step_addr = ?3",
            params![
                rel_key.as_slice(),
                signer_devid.as_slice(),
                step_addr.as_slice()
            ],
            |r| r.get(0),
        )
        .optional()?;
    match ordinal {
        Some(ordinal) => Ok(Some(
            u64::try_from(ordinal).map_err(|e| anyhow!("negative step ordinal: {e}"))?,
        )),
        None => Ok(None),
    }
}

/// The address of the step object recorded for the per-step EK `ek_pk` in
/// `signer_devid`'s chain on `rel_key`, if one is recorded: a step's object is
/// built once, from the chain as it stood before it, and taken as built
/// afterwards.
pub fn recorded_ek_step_addr(
    rel_key: &[u8; 32],
    signer_devid: &[u8; 32],
    ek_pk: &[u8],
) -> Result<Option<[u8; 32]>> {
    let binding = get_connection()?;
    let conn = binding
        .lock()
        .map_err(|e| anyhow!("the client database connection is poisoned: {e}"))?;
    let addr: Option<Vec<u8>> = conn
        .query_row(
            "SELECT step_addr FROM ek_cert_step_chain
             WHERE rel_key = ?1 AND signer_devid = ?2 AND ek_pk = ?3",
            params![rel_key.as_slice(), signer_devid.as_slice(), ek_pk],
            |r| r.get(0),
        )
        .optional()?;
    match addr {
        Some(addr) => Ok(Some(
            <[u8; 32]>::try_from(addr.as_slice())
                .map_err(|e| anyhow!("step addr is not 32 bytes: {e}"))?,
        )),
        None => Ok(None),
    }
}

/// Append one signer-chain step inside the caller's transaction. Idempotent
/// on any step already recorded (crash replay, or a step recorded ahead of the
/// one after it); a DIFFERENT addr at the same next ordinal is refused by the
/// primary key.
pub fn append_ek_step_with_conn(
    conn: &rusqlite::Connection,
    rel_key: &[u8; 32],
    signer_devid: &[u8; 32],
    step_addr: &[u8; 32],
    ek_pk: &[u8],
) -> Result<u64> {
    // A step object is content-addressed: one already recorded is recorded,
    // wherever it sits. A device that countersigned a transfer crossing its
    // own send recorded that send's step before the countersignature's
    // (owner ruling, 2026-10-29: "both settle"), and its finalization meets
    // the send's step again below the head.
    if let Some(ordinal) =
        recorded_ek_step_ordinal_with_conn(conn, rel_key, signer_devid, step_addr)?
    {
        return Ok(ordinal);
    }
    let latest = latest_ek_step_with_conn(conn, rel_key, signer_devid)?;
    let next = latest.map(|(ordinal, ..)| ordinal + 1).unwrap_or(0);
    conn.execute(
        "INSERT INTO ek_cert_step_chain(rel_key, signer_devid, step_ordinal, step_addr, ek_pk)
         VALUES(?1, ?2, ?3, ?4, ?5)",
        params![
            rel_key.as_slice(),
            signer_devid.as_slice(),
            i64::try_from(next).map_err(|e| anyhow!("step ordinal: {e}"))?,
            step_addr.as_slice(),
            ek_pk
        ],
    )?;
    Ok(next)
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)] // test asserts; a failure here is the signal
mod admitted_row_tests {
    use super::*;

    const ROOT: [u8; 32] = [0xC0; 32];
    const FID: [u8; 32] = [0xF1; 32];
    const REALIZE: [u8; 32] = [0xA1; 32];
    const VOID: [u8; 32] = [0xB1; 32];
    const CLAIM: [u8; 32] = [0xD1; 32];

    /// The columns of one admitted row, by name.
    #[derive(Clone, Copy, Default)]
    struct Columns {
        root: Option<[u8; 32]>,
        fid: Option<[u8; 32]>,
        realize: Option<[u8; 32]>,
        void: Option<[u8; 32]>,
        claim: Option<[u8; 32]>,
    }

    fn row(kind: i64, c: Columns) -> AdmittedRow {
        (
            7,
            kind,
            c.root.map(|r| r.to_vec()),
            c.fid.map(|r| r.to_vec()),
            c.realize.map(|r| r.to_vec()),
            c.void.map(|r| r.to_vec()),
            c.claim.map(|r| r.to_vec()),
        )
    }

    const SINGLE: Columns = Columns {
        root: Some(ROOT),
        fid: None,
        realize: None,
        void: None,
        claim: Some(CLAIM),
    };
    const RESOLVED: Columns = Columns {
        root: Some(ROOT),
        fid: Some(FID),
        realize: None,
        void: None,
        claim: Some(CLAIM),
    };
    const UNRESOLVED: Columns = Columns {
        root: None,
        fid: Some(FID),
        realize: Some(REALIZE),
        void: Some(VOID),
        claim: None,
    };

    /// Each kind has ONE exact shape, and a row is refused both for a missing
    /// field and for an extra one.
    ///
    /// A row carrying both a selected root and a realize/void pair makes two
    /// disagreeing claims about which root the position holds, and reading
    /// whichever the arm happens to name is the guess this decoder exists to
    /// refuse — on the coordinate a restart rebuilds the entire lineage from.
    /// An accepted claim belongs to a position that selected a root, and only
    /// to one.
    #[test]
    fn an_admitted_row_must_match_its_own_claim_kind_exactly() {
        // The three exact shapes are accepted.
        assert_eq!(
            admitted_from_row(row(0, SINGLE)).unwrap(),
            AdmittedEconomicPosition::SingleRoot {
                economic_position: 7,
                economic_root: ROOT,
                claim_ref: CLAIM,
            }
        );
        assert_eq!(
            admitted_from_row(row(1, RESOLVED)).unwrap(),
            AdmittedEconomicPosition::ResolvedSofi {
                economic_position: 7,
                selected_root: ROOT,
                fulfillment_id: FID,
                claim_ref: CLAIM,
            }
        );
        assert_eq!(
            admitted_from_row(row(2, UNRESOLVED)).unwrap(),
            AdmittedEconomicPosition::UnresolvedSofi {
                economic_position: 7,
                fulfillment_id: FID,
                realize_root: REALIZE,
                void_root: VOID,
            }
        );

        // EXTRA fields.
        let extras = [
            (
                "single-root with a fulfillment",
                row(
                    0,
                    Columns {
                        fid: Some(FID),
                        ..SINGLE
                    },
                ),
            ),
            (
                "single-root with a realize root",
                row(
                    0,
                    Columns {
                        realize: Some(REALIZE),
                        ..SINGLE
                    },
                ),
            ),
            (
                "single-root with a void root",
                row(
                    0,
                    Columns {
                        void: Some(VOID),
                        ..SINGLE
                    },
                ),
            ),
            (
                "resolved with a realize root",
                row(
                    1,
                    Columns {
                        realize: Some(REALIZE),
                        ..RESOLVED
                    },
                ),
            ),
            (
                "resolved with a void root",
                row(
                    1,
                    Columns {
                        void: Some(VOID),
                        ..RESOLVED
                    },
                ),
            ),
            // An unresolved position that also names a selected root claims
            // both to have chosen and not to have.
            (
                "unresolved with a selected root",
                row(
                    2,
                    Columns {
                        root: Some(ROOT),
                        ..UNRESOLVED
                    },
                ),
            ),
            // An unresolved position was registered but never accepted.
            (
                "unresolved with an accepted claim",
                row(
                    2,
                    Columns {
                        claim: Some(CLAIM),
                        ..UNRESOLVED
                    },
                ),
            ),
        ];
        for (name, r) in extras {
            assert!(
                admitted_from_row(r).is_err(),
                "{name}: an extra field must be refused, not ignored"
            );
        }

        // MISSING fields.
        let missing = [
            (
                "single-root with no root",
                row(
                    0,
                    Columns {
                        root: None,
                        ..SINGLE
                    },
                ),
            ),
            (
                "single-root with no claim",
                row(
                    0,
                    Columns {
                        claim: None,
                        ..SINGLE
                    },
                ),
            ),
            (
                "resolved with no fulfillment",
                row(
                    1,
                    Columns {
                        fid: None,
                        ..RESOLVED
                    },
                ),
            ),
            (
                "resolved with no root",
                row(
                    1,
                    Columns {
                        root: None,
                        ..RESOLVED
                    },
                ),
            ),
            (
                "resolved with no claim",
                row(
                    1,
                    Columns {
                        claim: None,
                        ..RESOLVED
                    },
                ),
            ),
            (
                "unresolved with no realize root",
                row(
                    2,
                    Columns {
                        realize: None,
                        ..UNRESOLVED
                    },
                ),
            ),
            (
                "unresolved with no void root",
                row(
                    2,
                    Columns {
                        void: None,
                        ..UNRESOLVED
                    },
                ),
            ),
            (
                "unresolved with no fulfillment",
                row(
                    2,
                    Columns {
                        fid: None,
                        ..UNRESOLVED
                    },
                ),
            ),
        ];
        for (name, r) in missing {
            assert!(admitted_from_row(r).is_err(), "{name}: must be refused");
        }

        // An unknown kind is refused rather than defaulted.
        assert!(admitted_from_row(row(3, SINGLE)).is_err());
    }

    /// A step this device recorded in one of its relationships is held, in
    /// its signer's chain only, with the key it certified.
    #[test]
    #[serial_test::serial]
    fn a_recorded_step_is_held_in_its_signers_chain_only() {
        crate::economic_fixtures::use_test_storage_dir();
        crate::storage::client_db::reset_database_for_tests();
        crate::storage::client_db::init_database().expect("init db");
        let (rel, signer, other) = ([0x31; 32], [0x32; 32], [0x33; 32]);
        let (first, second) = ([0x41; 32], [0x42; 32]);
        {
            let binding = get_connection().expect("connection");
            let conn = binding.lock().unwrap_or_else(|p| p.into_inner());
            append_ek_step_with_conn(&conn, &rel, &signer, &first, b"first key").expect("append");
            append_ek_step_with_conn(&conn, &rel, &signer, &second, b"second key").expect("append");
        }
        assert_eq!(
            held_ek_step(&signer, &first).expect("read"),
            Some(b"first key".to_vec())
        );
        assert_eq!(
            held_ek_step(&signer, &second).expect("read"),
            Some(b"second key".to_vec())
        );
        assert_eq!(held_ek_step(&other, &second).expect("read"), None);
        assert_eq!(held_ek_step(&signer, &[0x43; 32]).expect("read"), None);
    }

    /// SA-93. A step a check verified, once recorded, is held from then on, in
    /// its signer's chain only: a later check of that signer starts from it.
    /// MUTATION CONTROL: the held lookup not reading the recorded steps turns
    /// this red.
    #[test]
    #[serial_test::serial]
    fn a_step_a_walk_verified_is_held_once_recorded() {
        crate::economic_fixtures::use_test_storage_dir();
        crate::storage::client_db::reset_database_for_tests();
        crate::storage::client_db::init_database().expect("init db");
        let (signer, other, addr) = ([0x34; 32], [0x35; 32], [0x44; 32]);
        assert_eq!(held_ek_step(&signer, &addr).expect("read"), None);
        record_validated(
            &[],
            &[dsm::economic::peer_acceptance::VerifiedEkStep {
                signer,
                addr,
                ek_pk: b"walked key".to_vec(),
            }],
            &[],
        )
        .expect("record the walk");
        assert_eq!(
            held_ek_step(&signer, &addr).expect("read"),
            Some(b"walked key".to_vec())
        );
        assert_eq!(held_ek_step(&other, &addr).expect("read"), None);
    }

    /// A state kept with the carry it was accepted through reads back with
    /// that carry's history and authority; one kept without reads back
    /// without; the highest kept state below the asked position is the one
    /// read, with its own carry or none.
    #[test]
    #[serial_test::serial]
    fn a_kept_state_reads_back_with_the_carry_it_was_kept_with() {
        use dsm::economic::peer_lineage::{KeptCarry, KeptPeerState};
        crate::economic_fixtures::use_test_storage_dir();
        crate::storage::client_db::reset_database_for_tests();
        crate::storage::client_db::init_database().expect("init db");
        let (g, d) = ([0x51; 32], [0x52; 32]);
        let state = |position: u64, root: [u8; 32]| {
            KeptPeerState::rehydrate_kept(
                g,
                d,
                position,
                root,
                dsm::sofi::wire::ParentClaimRef::SingleRoot {
                    claim_ref: [0xC1; 32],
                },
            )
        };
        let carry = KeptCarry {
            history: [0x20; 32],
            authority: [0x24; 32],
        };
        let with = state(4, [0x04; 32]).with_kept_carry(carry);
        let without = state(6, [0x06; 32]);
        record_validated(&[], &[], &[with, without]).expect("record the kept states");
        assert_eq!(kept_state_below(&g, &d, 5).expect("read"), Some(with));
        assert_eq!(kept_state_below(&g, &d, 7).expect("read"), Some(without));
        assert_eq!(
            kept_state_below(&g, &d, 5)
                .expect("read")
                .and_then(|kept| kept.parent_carry())
                .map(|parent| (parent.position, parent.history, parent.authority)),
            Some((4, [0x20; 32], [0x24; 32]))
        );
    }

    /// A conditional head Core handed back with an `Unresolved` verdict (the
    /// position bound through its conditional carry; `NoTransition::kept`) is
    /// recorded as `resolve_peer` records it and reads back whole: the root
    /// its resolution selected, `Conditional { fulfillment_id }`, and the
    /// conditional carry's history and authority. It is the head the peer's
    /// next step is held to, above the single-root head kept before it.
    #[test]
    #[serial_test::serial]
    fn a_bound_conditional_head_is_kept_with_its_carry_and_read_back() {
        use dsm::economic::peer_lineage::{KeptCarry, KeptPeerState};
        use dsm::sofi::wire::ParentClaimRef;
        crate::economic_fixtures::use_test_storage_dir();
        crate::storage::client_db::reset_database_for_tests();
        crate::storage::client_db::init_database().expect("init db");
        let (g, d, q) = ([0x61; 32], [0x62; 32], 6);
        let before = KeptPeerState::rehydrate_kept(
            g,
            d,
            q - 1,
            [0x05; 32],
            ParentClaimRef::SingleRoot {
                claim_ref: [0xC5; 32],
            },
        )
        .with_kept_carry(KeptCarry {
            history: [0x15; 32],
            authority: [0x25; 32],
        });
        let carry = KeptCarry {
            history: [0x20; 32],
            authority: [0x24; 32],
        };
        let bound = KeptPeerState::rehydrate_kept(
            g,
            d,
            q,
            [0x06; 32],
            ParentClaimRef::Conditional {
                fulfillment_id: [0xF6; 32],
            },
        )
        .with_kept_carry(carry);
        record_validated(&[], &[], &[before]).expect("record the head at q - 1");
        record_validated(&[], &[], &[bound]).expect("record the bound conditional head");
        let read = kept_state_below(&g, &d, q + 1).expect("read").expect("a head kept");
        assert_eq!(read, bound);
        assert_eq!(read.kept_carry(), Some(&carry));
        assert_eq!(
            read.accepted(),
            &ParentClaimRef::Conditional {
                fulfillment_id: [0xF6; 32]
            }
        );
        assert_eq!(kept_state_below(&g, &d, q).expect("read"), Some(before));
    }
}
