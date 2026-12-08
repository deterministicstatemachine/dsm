// SPDX-License-Identifier: Apache-2.0
//! The objects this device published (SoFi Amendment S44): each one its put
//! answers showed `Stored` (three members took it, SoFi Amendment S43) and
//! every locator took, kept under each of its locators. A read of a locator
//! that names the object's own identity — a setup by `ρ`, a fulfillment by
//! its id — is answered from here: the identity is recomputed from the kept
//! bytes, so what is answered is the object, and this device does not scan
//! the set for what it published itself.

use anyhow::{anyhow, Result};
use rusqlite::params;

use super::get_connection;

/// Every object this device published under `(index_namespace, locator)`.
pub fn at(index_namespace: &[u8], locator: &[u8; 32]) -> Result<Vec<Vec<u8>>> {
    let binding = get_connection()?;
    let conn = binding
        .lock()
        .map_err(|e| anyhow!("own publications: the store is poisoned: {e}"))?;
    let mut statement = conn.prepare(
        "SELECT object FROM own_publication WHERE index_namespace = ?1 AND locator = ?2",
    )?;
    let rows = statement.query_map(params![index_namespace, locator.as_slice()], |row| {
        row.get::<_, Vec<u8>>(0)
    })?;
    Ok(rows.collect::<std::result::Result<_, _>>()?)
}

/// Keep `object`, at `addr`, under `(index_namespace, locator)`.
pub fn keep(
    index_namespace: &[u8],
    locator: &[u8; 32],
    addr: &[u8; 32],
    object: &[u8],
) -> Result<()> {
    let binding = get_connection()?;
    let conn = binding
        .lock()
        .map_err(|e| anyhow!("own publications: the store is poisoned: {e}"))?;
    conn.execute(
        "INSERT OR IGNORE INTO own_publication(index_namespace, locator, addr, object) \
         VALUES (?1, ?2, ?3, ?4)",
        params![index_namespace, locator.as_slice(), addr.as_slice(), object],
    )?;
    Ok(())
}
