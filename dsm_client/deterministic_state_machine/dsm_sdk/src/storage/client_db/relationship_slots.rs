// SPDX-License-Identifier: MIT OR Apache-2.0
//! The counterparty's steps this device moved past before it read them.
//!
//! Each step of a relationship has one slot on the storage nodes, and the
//! first step in takes it (`sdk::relationship_slot`). A device that finds the
//! other side's step in the slot moves the relationship's tip past it at once,
//! without waiting for the step itself, and keeps it here until it reads it:
//! the inbox route composed on its parent stays one the device reads.

use anyhow::{anyhow, Result};
use rusqlite::{params, Connection};

use super::get_connection;

/// Whose step holds a slot this device moves past.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StepOf {
    /// The counterparty's: still to be read from this device's inbox.
    Counterparty,
    /// This device's own, which never left it: nothing will be read.
    ThisDevice,
}

/// Move the relationship with `counterparty` from `parent` past the step that
/// holds its slot to `child`, and keep a counterparty's step as one still to
/// be read. Answers whether it moved: nothing is written when the relationship
/// no longer stands at `parent`, the step having been taken in meanwhile.
pub(crate) fn pass_step(
    counterparty: &[u8; 32],
    parent: &[u8; 32],
    child: &[u8; 32],
    of: StepOf,
) -> Result<bool> {
    let binding = get_connection()?;
    let mut conn = binding
        .lock()
        .map_err(|e| anyhow!("the database lock: {e}"))?;
    let tx = conn.transaction()?;
    let moved = tx.execute(
        "UPDATE contacts SET
            previous_chain_tip = chain_tip,
            chain_tip = ?1,
            local_bilateral_chain_tip = ?1,
            chain_tip_commitment = NULL,
            needs_online_reconcile = 0
         WHERE device_id = ?2 AND chain_tip = ?3",
        params![&child[..], &counterparty[..], &parent[..]],
    )?;
    if moved == 1 {
        super::transactions::record_passed_tip_in_tx(&tx, counterparty, parent)?;
        if of == StepOf::Counterparty {
            tx.execute(
                "INSERT INTO relationship_open_steps
                   (counterparty_device_id, parent_tip, child_tip, taken_in)
                 VALUES (?1, ?2, ?3, 0)",
                params![&counterparty[..], &parent[..], &child[..]],
            )?;
        }
    }
    tx.commit()?;
    Ok(moved == 1)
}

/// The tips of `counterparty`'s steps this device moved past and has not read
/// yet: each names an inbox route the step arrives on.
pub(crate) fn open_step_parents(counterparty: &[u8; 32]) -> Result<Vec<[u8; 32]>> {
    let binding = get_connection()?;
    let conn = binding
        .lock()
        .map_err(|e| anyhow!("the database lock: {e}"))?;
    let mut stmt = conn.prepare(
        "SELECT parent_tip FROM relationship_open_steps
          WHERE counterparty_device_id = ?1 AND taken_in = 0 ORDER BY rowid",
    )?;
    let parents = stmt
        .query_map(params![&counterparty[..]], |row| row.get::<_, Vec<u8>>(0))?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    parents
        .iter()
        .map(|tip| {
            <[u8; 32]>::try_from(tip.as_slice()).map_err(|e| anyhow!("an open step's parent: {e}"))
        })
        .collect()
}

/// Record, inside the transaction that accepts it, that the step
/// `parent` → `child` this device had moved past is read. Answers
/// whether it had moved past that step.
pub(crate) fn take_in_open_step_in_tx(
    conn: &Connection,
    counterparty: &[u8; 32],
    parent: &[u8; 32],
    child: &[u8; 32],
) -> Result<bool> {
    let taken = conn.execute(
        "UPDATE relationship_open_steps SET taken_in = 1
          WHERE counterparty_device_id = ?1 AND parent_tip = ?2 AND child_tip = ?3",
        params![&counterparty[..], &parent[..], &child[..]],
    )?;
    Ok(taken == 1)
}
