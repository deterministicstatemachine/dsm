// SPDX-License-Identifier: MIT OR Apache-2.0
//! Transaction history persistence.

use anyhow::Result;
use log::info;
use rusqlite::{params, Connection, OptionalExtension, Row};

use super::get_connection;
use super::tokens::{upsert_balance_projection_with_conn, BalanceProjectionRecord};
use super::types::TransactionRecord;
use crate::storage::codecs::{meta_from_blob, meta_to_blob};

pub(super) fn upsert_transaction_row(conn: &Connection, tx: &TransactionRecord) -> Result<usize> {
    let affected = conn.execute(
        "INSERT INTO transactions (
            tx_id, tx_hash, from_device, to_device, amount, tx_type,
            status, commitment_hash, proof_data, metadata
        ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)
        ON CONFLICT(tx_id) DO UPDATE SET
            tx_hash = excluded.tx_hash,
            from_device = excluded.from_device,
            to_device = excluded.to_device,
            amount = excluded.amount,
            tx_type = excluded.tx_type,
            status = excluded.status,
            commitment_hash = COALESCE(transactions.commitment_hash, excluded.commitment_hash),
            proof_data = CASE
                WHEN (transactions.proof_data IS NULL OR length(transactions.proof_data) = 0)
                     AND (excluded.proof_data IS NOT NULL AND length(excluded.proof_data) > 0)
                THEN excluded.proof_data
                ELSE transactions.proof_data
            END,
            metadata = CASE
                WHEN length(excluded.metadata) > 0 THEN excluded.metadata
                ELSE transactions.metadata
            END",
        params![
            tx.tx_id,
            tx.tx_hash,
            tx.from_device,
            tx.to_device,
            tx.amount as i64,
            tx.tx_type,
            tx.status,
            tx.commitment_hash.as_deref(),
            tx.proof_data.as_deref(),
            meta_to_blob(&tx.metadata),
        ],
    )?;
    Ok(affected)
}

/// Whether `tip` is one the relationship with `counterparty` has moved past:
/// a tip a step or a tip sync left, recorded where the tip moved
/// ([`record_passed_tip_in_tx`]).
pub fn relationship_passed_tip(counterparty: &[u8; 32], tip: &[u8; 32]) -> Result<bool> {
    let binding = get_connection()?;
    let conn = binding
        .lock()
        .map_err(|e| anyhow::anyhow!("the database lock: {e}"))?;
    Ok(conn
        .query_row(
            "SELECT 1 FROM relationship_passed_tips
             WHERE counterparty_device_id = ?1 AND tip = ?2",
            params![&counterparty[..], &tip[..]],
            |_| Ok(()),
        )
        .optional()?
        .is_some())
}

/// Record `parent` as a tip the relationship with `counterparty` has moved
/// past, inside the transaction that moves the tip. A proposal made on it and
/// delivered later is an old one, never evidence of where the sender stands
/// (SA-114).
pub(crate) fn record_passed_tip_in_tx(
    conn: &Connection,
    counterparty: &[u8; 32],
    parent: &[u8; 32],
) -> Result<()> {
    conn.execute(
        "INSERT OR IGNORE INTO relationship_passed_tips (counterparty_device_id, tip)
         VALUES (?1, ?2)",
        params![&counterparty[..], &parent[..]],
    )?;
    Ok(())
}

/// How a relationship step's tip write ended when it did not refuse.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum TipAdvance {
    /// The tip moved from the step's parent to its child.
    Applied,
    /// The tip is already the step's child, moved there by this same step.
    AlreadyApplied,
}

/// Move the relationship tip with `counterparty` from `parent` to `child`,
/// recording the step `commitment` that moved it — inside `conn`, the
/// transaction the step commits in. Idempotent: when the tip is not
/// `parent`, it is read again, and a tip that is already `child` under the
/// same commitment is [`TipAdvance::AlreadyApplied`]; any other tip is a
/// conflict and nothing is written.
pub(crate) fn advance_relationship_tip_in_tx(
    conn: &Connection,
    counterparty: &[u8; 32],
    parent: &[u8; 32],
    child: &[u8; 32],
    commitment: &[u8; 32],
) -> Result<TipAdvance> {
    let moved = conn.execute(
        "UPDATE contacts SET
            previous_chain_tip = chain_tip,
            chain_tip = ?1,
            local_bilateral_chain_tip = ?1,
            chain_tip_commitment = ?2,
            observed_remote_chain_tip = NULL,
            observed_remote_tip_source = NULL,
            needs_online_reconcile = 0,
            status = CASE
                WHEN status = 'BleCapable' THEN 'BleCapable'
                ELSE 'OnlineCapable'
            END
         WHERE device_id = ?3 AND chain_tip = ?4",
        params![&child[..], &commitment[..], &counterparty[..], &parent[..]],
    )?;
    if moved == 1 {
        record_passed_tip_in_tx(conn, counterparty, parent)?;
        return Ok(TipAdvance::Applied);
    }
    let (tip, bound): (Option<Vec<u8>>, Option<Vec<u8>>) = conn
        .query_row(
            "SELECT chain_tip, chain_tip_commitment FROM contacts WHERE device_id = ?1",
            params![&counterparty[..]],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .optional()?
        .ok_or_else(|| anyhow::anyhow!("relationship tip: the counterparty is not a contact"))?;
    if tip.as_deref() == Some(&child[..]) && bound.as_deref() == Some(&commitment[..]) {
        return Ok(TipAdvance::AlreadyApplied);
    }
    Err(anyhow::anyhow!(
        "relationship tip conflict: the tip is neither this step's parent nor its child under \
         this step's commitment"
    ))
}

/// A relationship step's effects outside the device head: its tip, its
/// balance projection (a display cache) and its history row.
pub(crate) struct SettledStep<'a> {
    pub counterparty_device_id: &'a [u8; 32],
    pub parent_tip: &'a [u8; 32],
    pub child_tip: &'a [u8; 32],
    pub commitment_hash: &'a [u8; 32],
    pub tx: &'a TransactionRecord,
    pub projection: Option<&'a BalanceProjectionRecord>,
}

/// Write a step's effects inside `conn`, the transaction its canonical
/// advance commits in, so the head and the relationship cannot disagree. A
/// step already applied is refused here: in the same transaction the head
/// would otherwise take it twice.
pub(crate) fn settle_step_in_tx(conn: &Connection, step: &SettledStep<'_>) -> Result<()> {
    match advance_relationship_tip_in_tx(
        conn,
        step.counterparty_device_id,
        step.parent_tip,
        step.child_tip,
        step.commitment_hash,
    )? {
        TipAdvance::Applied => {}
        TipAdvance::AlreadyApplied => {
            return Err(anyhow::anyhow!(
                "relationship step already applied: nothing is written again"
            ))
        }
    }
    if let Some(record) = step.projection {
        upsert_balance_projection_with_conn(conn, record)?;
    }
    upsert_transaction_row(conn, step.tx)?;
    Ok(())
}

pub fn store_transaction(tx: &TransactionRecord) -> Result<()> {
    info!("Storing transaction: {}", tx.tx_id);
    let binding = get_connection()?;
    let conn = binding.lock().unwrap_or_else(|poisoned| {
        log::warn!("DB lock poisoned, recovering");
        poisoned.into_inner()
    });
    // Upsert by tx_id so we can safely backfill missing proof_data when a transaction
    // is first stored without a receipt and finalized later with stitched bytes.
    // Important: never downgrade proof_data from non-empty to empty.
    let affected = upsert_transaction_row(&conn, tx)?;
    if affected > 0 {
        info!("Transaction upserted: {}", tx.tx_id);
    } else {
        info!("Transaction unchanged after upsert: {}", tx.tx_id);
    }

    Ok(())
}

/// The receipt of the step `tx_id`, written into its history row inside `conn`
/// — the transaction its acknowledgment is recorded in. The row must exist and
/// hold no receipt yet: an offline-bearer sender's row is written with none
/// when its anchor commits, and its receiver's counter-signed receipt is the
/// one the acknowledgment brings.
pub(crate) fn backfill_transaction_proof_with_conn(
    conn: &Connection,
    tx_id: &str,
    proof_data: &[u8],
) -> Result<()> {
    let affected = conn.execute(
        "UPDATE transactions SET proof_data = ?1
         WHERE tx_id = ?2 AND (proof_data IS NULL OR length(proof_data) = 0)",
        params![proof_data, tx_id],
    )?;
    if affected != 1 {
        return Err(anyhow::anyhow!(
            "the step {tx_id} has no history row awaiting its receipt"
        ));
    }
    Ok(())
}

/// The status of a send's history row once the send can never complete.
pub const HISTORY_STATUS_FAILED: &str = "failed";
/// The metadata key a failed send's reason is kept under.
pub const HISTORY_FAILURE_KEY: &str = "failure";

/// Mark the history row of the send `tx_id` as one that can never complete,
/// for `why`: its position was lost, so its staged step was discarded and
/// nothing of it was, or will be, debited or delivered. The Send screen is answered before a send's admission is
/// finished, so the row is where a send that then cannot land says so.
pub fn record_send_cannot_complete(tx_id: &str, why: &str) -> Result<()> {
    let mut row = get_transaction(tx_id)?
        .ok_or_else(|| anyhow::anyhow!("no history row for the send {tx_id}"))?;
    row.status = HISTORY_STATUS_FAILED.to_string();
    row.metadata
        .insert(HISTORY_FAILURE_KEY.to_string(), why.as_bytes().to_vec());
    store_transaction(&row)
}

/// Backfill receipt bytes into an existing transaction record.
///
/// Only updates if the current `proof_data` is NULL or empty, so this is safe
/// to call unconditionally after receipt construction completes.
pub fn update_transaction_proof_data(tx_id: &str, proof_data: &[u8]) -> Result<()> {
    let binding = get_connection()?;
    let conn = binding.lock().unwrap_or_else(|poisoned| {
        log::warn!("DB lock poisoned, recovering");
        poisoned.into_inner()
    });
    let affected = conn.execute(
        "UPDATE transactions SET proof_data = ?1 WHERE tx_id = ?2 AND (proof_data IS NULL OR length(proof_data) = 0)",
        params![proof_data, tx_id],
    )?;
    if affected > 0 {
        info!(
            "Receipt backfilled for tx_id={} ({} bytes)",
            tx_id,
            proof_data.len()
        );
    }
    Ok(())
}

/// [`update_transaction_proof_data`] inside the caller's transaction: the
/// receipt of a payment finalized at its admission (DSM Amendment A45).
pub fn update_transaction_proof_data_with_conn(
    conn: &rusqlite::Connection,
    tx_id: &str,
    proof_data: &[u8],
) -> Result<()> {
    conn.execute(
        "UPDATE transactions SET proof_data = ?1 WHERE tx_id = ?2 AND (proof_data IS NULL OR length(proof_data) = 0)",
        params![proof_data, tx_id],
    )?;
    Ok(())
}

/// Check whether sender-side settlement already completed for a specific local device.
///
/// Sender idempotency must be scoped to the local device, not just `tx_id`.
/// In production each device has its own DB, but single-process integration
/// tests share one SQLite instance, so the receiver's completed transaction row
/// must not suppress the sender's settlement bundle.
/// True if a transaction row for this `tx_id` already exists — i.e. we already
/// applied and recorded this exact transfer. Used to recognize a stale-route
/// re-delivery of an already-accepted transition so it can be re-ACKed (releasing
/// the sender's pending online gate) instead of silently skipped and stranded.
/// Whether this device's history holds the step `tx_id`. A history that
/// cannot be read is an error, never an absent step.
pub fn transaction_exists(tx_id: &str) -> Result<bool> {
    Ok(get_transaction(tx_id)?.is_some())
}

/// This device's history row for `tx_id`, if it has one.
pub fn get_transaction(tx_id: &str) -> Result<Option<TransactionRecord>> {
    let binding = get_connection()?;
    let conn = binding
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    Ok(conn
        .query_row(
            &format!("SELECT {TRANSACTION_COLUMNS} FROM transactions WHERE tx_id = ?1"),
            params![tx_id],
            transaction_from_row,
        )
        .optional()?)
}

pub(super) const TRANSACTION_COLUMNS: &str =
    "tx_id, tx_hash, from_device, to_device, amount, tx_type, \
                                   status, commitment_hash, proof_data, metadata";

pub(super) fn transaction_from_row(row: &Row) -> rusqlite::Result<TransactionRecord> {
    let meta_blob: Vec<u8> = row.get(9)?;
    let metadata = meta_from_blob(&meta_blob).map_err(|e| {
        rusqlite::Error::FromSqlConversionFailure(
            9,
            rusqlite::types::Type::Blob,
            format!("transaction metadata: {e}").into(),
        )
    })?;
    Ok(TransactionRecord {
        tx_id: row.get(0)?,
        tx_hash: row.get(1)?,
        from_device: row.get(2)?,
        to_device: row.get(3)?,
        amount: row.get::<_, i64>(4)? as u64,
        tx_type: row.get(5)?,
        status: row.get(6)?,
        commitment_hash: row.get::<_, Option<Vec<u8>>>(7)?,
        proof_data: row.get::<_, Option<Vec<u8>>>(8)?,
        metadata,
    })
}

/// Newest first, `limit` rows (100 when none or zero is asked for) after
/// skipping the `offset` newest.
pub fn get_transaction_history(
    device_id: Option<&str>,
    limit: Option<usize>,
    offset: Option<usize>,
) -> Result<Vec<TransactionRecord>> {
    let binding = get_connection()?;
    let conn = binding.lock().unwrap_or_else(|poisoned| {
        log::warn!("DB lock poisoned, recovering");
        poisoned.into_inner()
    });
    let lim = match limit {
        Some(0) | None => 100,
        Some(n) => n,
    };
    let lim = i64::try_from(lim).map_err(|e| anyhow::anyhow!("history limit: {e}"))?;
    let off =
        i64::try_from(offset.unwrap_or(0)).map_err(|e| anyhow::anyhow!("history offset: {e}"))?;

    // Newest first, in the order this device recorded them.
    const COLS: &str = TRANSACTION_COLUMNS;
    let rows = match device_id {
        Some(d) => conn
            .prepare(&format!(
                "SELECT {COLS} FROM transactions WHERE from_device = ?1 OR to_device = ?1 \
                 ORDER BY rowid DESC LIMIT ?2 OFFSET ?3"
            ))?
            .query_map(params![d, lim, off], transaction_from_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?,
        None => conn
            .prepare(&format!(
                "SELECT {COLS} FROM transactions ORDER BY rowid DESC LIMIT ?1 OFFSET ?2"
            ))?
            .query_map(params![lim, off], transaction_from_row)?
            .collect::<rusqlite::Result<Vec<_>>>()?,
    };
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::client_db::types::TransactionRecord;
    use crate::storage::client_db::{init_database, reset_database_for_tests};
    use serial_test::serial;
    use std::collections::HashMap;

    /// Runs `f` in one transaction and commits it — as the step's advance does.
    fn in_tx<T>(f: impl FnOnce(&Connection) -> Result<T>) -> Result<T> {
        let binding = get_connection()?;
        let mut conn = binding.lock().unwrap_or_else(|p| p.into_inner());
        let tx = conn.transaction()?;
        let out = f(&tx)?;
        tx.commit()?;
        Ok(out)
    }

    fn contact_at(counterparty: [u8; 32], tip: [u8; 32]) {
        crate::storage::client_db::store_contact(&crate::storage::client_db::ContactRecord {
            contact_id: "peer".to_string(),
            device_id: counterparty.to_vec(),
            alias: "peer".to_string(),
            genesis_hash: vec![0x61u8; 32],
            public_key: vec![0x11; 32],
            kyber_public_key: vec![0x4B; 1184],
            current_chain_tip: Some(tip.to_vec()),
            verified: true,
            verification_proof: None,
            metadata: HashMap::new(),
            ble_address: None,
            status: "BleCapable".to_string(),
            needs_online_reconcile: true,
            previous_chain_tip: None,
        })
        .expect("store contact");
    }

    fn history_row(tx_id: &str) -> TransactionRecord {
        TransactionRecord {
            tx_id: tx_id.to_string(),
            tx_hash: tx_id.to_string(),
            from_device: "from".to_string(),
            to_device: "to".to_string(),
            amount: 7,
            tx_type: "bilateral_offline".to_string(),
            status: "completed".to_string(),
            commitment_hash: None,
            proof_data: None,
            metadata: HashMap::new(),
        }
    }

    /// The history pages newest first: an offset skips that many newest rows.
    #[test]
    #[serial]
    fn the_history_pages_by_offset_newest_first() {
        crate::economic_fixtures::use_test_storage_dir();
        reset_database_for_tests();
        init_database().expect("init db");
        for id in ["h1", "h2", "h3"] {
            store_transaction(&history_row(id)).expect("store");
        }
        let ids = |limit, offset| {
            get_transaction_history(None, limit, offset)
                .expect("history")
                .into_iter()
                .map(|t| t.tx_id)
                .collect::<Vec<_>>()
        };
        assert_eq!(ids(None, None), ["h3", "h2", "h1"]);
        assert_eq!(ids(Some(2), Some(1)), ["h2", "h1"]);
        assert_eq!(ids(Some(2), Some(2)), ["h1"]);
        assert!(ids(Some(2), Some(3)).is_empty());
    }

    /// A settled step moves the relationship tip from its parent to its child
    /// and writes its history row in the same transaction; the reconcile hold
    /// and a stale live-peer claim are retired with it.
    #[test]
    #[serial]
    fn a_settled_step_moves_the_tip_and_writes_its_history_together() {
        crate::economic_fixtures::use_test_storage_dir();
        reset_database_for_tests();
        init_database().expect("init db");
        let counterparty = [0x51u8; 32];
        let (parent, child, commitment) = ([0x71u8; 32], [0x91u8; 32], [0xC1u8; 32]);
        contact_at(counterparty, parent);
        crate::storage::client_db::record_observed_remote_chain_tip(
            &counterparty,
            &[0x81u8; 32],
            crate::storage::client_db::ObservedRemoteTipSource::LivePeerClaim,
        )
        .expect("record observed tip");

        let row = history_row("step-1");
        in_tx(|tx| {
            settle_step_in_tx(
                tx,
                &SettledStep {
                    counterparty_device_id: &counterparty,
                    parent_tip: &parent,
                    child_tip: &child,
                    commitment_hash: &commitment,
                    tx: &row,
                    projection: None,
                },
            )
        })
        .expect("settle the step");

        let stored = crate::storage::client_db::get_contact_by_device_id(&counterparty)
            .expect("load contact")
            .expect("contact exists");
        assert_eq!(stored.current_chain_tip, Some(child.to_vec()));
        assert!(!stored.needs_online_reconcile);
        assert_eq!(
            crate::storage::client_db::get_local_bilateral_chain_tip(&counterparty)
                .expect("read tip"),
            Some(child)
        );
        assert!(
            crate::storage::client_db::get_observed_remote_tip_record(&counterparty)
                .expect("load observed tip")
                .is_none()
        );
        assert!(transaction_exists("step-1").expect("read the history"));

        // The same step again is refused as already applied, and writes nothing.
        let again = history_row("step-1-again");
        let err = in_tx(|tx| {
            settle_step_in_tx(
                tx,
                &SettledStep {
                    counterparty_device_id: &counterparty,
                    parent_tip: &parent,
                    child_tip: &child,
                    commitment_hash: &commitment,
                    tx: &again,
                    projection: None,
                },
            )
        })
        .expect_err("a step already applied is not applied again");
        assert!(err.to_string().contains("already applied"), "{err}");
        assert!(!transaction_exists("step-1-again").expect("read the history"));
    }

    /// The tip is a compare-and-set bound to the step: it moves only from the
    /// step's parent; a replay of the same step is `AlreadyApplied`; the same
    /// child claimed under another commitment, or a parent the tip no longer
    /// holds, is a conflict and moves nothing. MUTATION CONTROL: dropping the
    /// commitment from the replay check reads the foreign step as already
    /// applied and turns this red.
    #[test]
    #[serial]
    fn the_tip_moves_only_from_the_steps_parent_and_a_replay_is_recognised() {
        crate::economic_fixtures::use_test_storage_dir();
        reset_database_for_tests();
        init_database().expect("init db");
        let counterparty = [0x52u8; 32];
        let (parent, child, commitment) = ([0x72u8; 32], [0x92u8; 32], [0xC2u8; 32]);
        contact_at(counterparty, parent);
        let advance = |p: [u8; 32], c: [u8; 32], k: [u8; 32]| {
            in_tx(|tx| advance_relationship_tip_in_tx(tx, &counterparty, &p, &c, &k))
        };

        assert_eq!(
            advance(parent, child, commitment).expect("from its parent"),
            TipAdvance::Applied
        );
        assert_eq!(
            advance(parent, child, commitment).expect("the same step again"),
            TipAdvance::AlreadyApplied
        );
        let foreign = advance(parent, child, [0xC3u8; 32])
            .expect_err("the same child under another commitment is a conflict");
        assert!(foreign.to_string().contains("conflict"), "{foreign}");
        let stale = advance([0x7Fu8; 32], [0x93u8; 32], [0xC4u8; 32])
            .expect_err("a parent the tip no longer holds is a conflict");
        assert!(stale.to_string().contains("conflict"), "{stale}");
        assert_eq!(
            crate::storage::client_db::get_contact_chain_tip(&counterparty).expect("read"),
            Some(child),
            "a refused step moved the tip"
        );
    }
}
