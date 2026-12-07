// SPDX-License-Identifier: Apache-2.0
//! The last entry this device put at a cell's leader alone (SoFi Amendment
//! S44): a vault's header cell, whose entries a reader checks by what they
//! carry. The leader answered the put with the entry's arrival index and its
//! running hash after it; a later read of the leader's last entry starts
//! after that index and takes these bytes, which this device wrote, instead
//! of reading them back.

use anyhow::{anyhow, Result};
use rusqlite::{params, OptionalExtension};

use dsm::route_chain::RoutedCell;

use super::get_connection;

/// The last entry this device put at `cell`'s leader alone: the arrival
/// index and running hash the leader answered, and the entry's bytes.
pub fn get(cell: &RoutedCell) -> Result<Option<(u64, [u8; 32], Vec<u8>)>> {
    let binding = get_connection()?;
    let conn = binding
        .lock()
        .map_err(|e| anyhow!("own leader entry: the store is poisoned: {e}"))?;
    let row = conn
        .query_row(
            "SELECT arrival, running_hash, entry FROM own_leader_entry \
             WHERE namespace = ?1 AND cell_key = ?2 AND seed = ?3 AND set_id = ?4",
            params![
                cell.namespace(),
                cell.key().as_slice(),
                cell.seed().as_slice(),
                cell.committed_set_id().as_slice()
            ],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                ))
            },
        )
        .optional()?;
    let Some((arrival, running_hash, entry)) = row else {
        return Ok(None);
    };
    let arrival = u64::try_from(arrival).map_err(|e| anyhow!("arrival index: {e}"))?;
    let running_hash = <[u8; 32]>::try_from(running_hash.as_slice())
        .map_err(|e| anyhow!("running hash is not 32 bytes: {e}"))?;
    Ok(Some((arrival, running_hash, entry)))
}

/// Keep `entry` as the last entry this device put at `cell`'s leader alone,
/// taken at `arrival` with the leader's running hash `running_hash` after it.
/// An entry at a lower arrival than the one kept changes nothing.
pub fn keep(cell: &RoutedCell, arrival: u64, running_hash: &[u8; 32], entry: &[u8]) -> Result<()> {
    let arrival = i64::try_from(arrival).map_err(|e| anyhow!("arrival index: {e}"))?;
    let binding = get_connection()?;
    let conn = binding
        .lock()
        .map_err(|e| anyhow!("own leader entry: the store is poisoned: {e}"))?;
    conn.execute(
        "INSERT INTO own_leader_entry(namespace, cell_key, seed, set_id, arrival, running_hash, entry) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) \
         ON CONFLICT(namespace, cell_key, seed, set_id) DO UPDATE SET \
           arrival = excluded.arrival, running_hash = excluded.running_hash, entry = excluded.entry \
         WHERE excluded.arrival > own_leader_entry.arrival",
        params![
            cell.namespace(),
            cell.key().as_slice(),
            cell.seed().as_slice(),
            cell.committed_set_id().as_slice(),
            arrival,
            running_hash.as_slice(),
            entry
        ],
    )?;
    Ok(())
}
