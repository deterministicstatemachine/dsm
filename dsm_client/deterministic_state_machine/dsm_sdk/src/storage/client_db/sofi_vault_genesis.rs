// SPDX-License-Identifier: Apache-2.0
//! The vault geneses this device accepted (SoFi Amendment S43).
//!
//! A vault has one genesis: the bytes its owner's one creation at `p_create`
//! carried, which the vault id names. Once this device accepted it — the
//! walk of the owner's lineage validated that creation (A14, unchanged) and
//! Core bound the bytes to it — the device keeps the bytes, the owner's
//! creation, the finalization made for its claim and the token policy bytes
//! acceptance read. A later operation re-accepts the genesis
//! from them in Core: every check of acceptance runs again over the kept
//! bytes; only the owner's lineage is not walked again and the genesis
//! locator is not scanned.
use std::collections::BTreeMap;

use anyhow::{anyhow, Result};
use rusqlite::{params, OptionalExtension};

use dsm::economic::payer_carry::{decode_slots, encode_slots};
use dsm::sofi::lineage::KeptOwnerCreation;
use dsm::sofi::resolve::KeptGenesis;
use dsm::types::operations::Operation;

use super::get_connection;

type D32 = [u8; 32];

fn digest32(v: Vec<u8>, what: &str) -> Result<D32> {
    <D32>::try_from(v.as_slice()).map_err(|e| anyhow!("{what} is not 32 bytes: {e}"))
}

/// The genesis this device accepted for `vault_id`, or `None`.
pub fn kept(vault_id: &D32) -> Result<Option<KeptGenesis>> {
    let binding = get_connection()?;
    let conn = binding
        .lock()
        .map_err(|e| anyhow!("vault genesis: the store is poisoned: {e}"))?;
    let row = conn
        .query_row(
            "SELECT g.preimage, g.owner_genesis, g.owner_device_id, g.create_position, \
             g.owner_operation, g.owner_claim, g.owner_root_prev, g.finalization \
             FROM sofi_vault_genesis g \
             WHERE g.vault_id = ?1",
            params![vault_id.as_slice()],
            |row| {
                Ok((
                    row.get::<_, Vec<u8>>(0)?,
                    row.get::<_, Vec<u8>>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, Vec<u8>>(4)?,
                    row.get::<_, Vec<u8>>(5)?,
                    row.get::<_, Vec<u8>>(6)?,
                    row.get::<_, Vec<u8>>(7)?,
                ))
            },
        )
        .optional()?;
    let Some((preimage, genesis, device_id, position, operation, claim, root_prev, slots)) = row
    else {
        return Ok(None);
    };
    let mut statement = conn.prepare(
        "SELECT policy_commit, policy FROM sofi_vault_genesis_policy WHERE vault_id = ?1",
    )?;
    let mut token_policies = BTreeMap::new();
    for row in statement.query_map(params![vault_id.as_slice()], |row| {
        Ok((row.get::<_, Vec<u8>>(0)?, row.get::<_, Vec<u8>>(1)?))
    })? {
        let (commit, policy) = row?;
        token_policies.insert(digest32(commit, "a policy commit")?, policy);
    }
    Ok(Some(KeptGenesis {
        preimage,
        owner: KeptOwnerCreation {
            genesis: digest32(genesis, "the owner's genesis")?,
            device_id: digest32(device_id, "the owner's device id")?,
            position: u64::try_from(position).map_err(|e| anyhow!("the creation position: {e}"))?,
            claim: digest32(claim, "the owner's claim")?,
            root_prev: digest32(root_prev, "the owner's root before")?,
            operation: Operation::from_bytes(&operation)
                .map_err(|e| anyhow!("the owner's creation operation: {e}"))?,
        },
        token_policies,
        finalization: decode_slots(&slots)
            .ok_or_else(|| anyhow!("the creation's finalization does not decode"))?,
    }))
}

/// Keep the genesis this device just accepted for `vault_id`, in one
/// transaction. A vault has one accepted genesis, so a row already kept for
/// it holds the same acceptance and stays.
pub fn keep(vault_id: &D32, kept: &KeptGenesis) -> Result<()> {
    let binding = get_connection()?;
    let mut conn = binding
        .lock()
        .map_err(|e| anyhow!("vault genesis: the store is poisoned: {e}"))?;
    let tx = conn.transaction()?;
    tx.execute(
        "INSERT INTO sofi_vault_genesis \
         (vault_id, preimage, owner_genesis, owner_device_id, create_position, owner_operation, \
          owner_claim, owner_root_prev, finalization) \
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9) ON CONFLICT(vault_id) DO NOTHING",
        params![
            vault_id.as_slice(),
            kept.preimage,
            kept.owner.genesis.as_slice(),
            kept.owner.device_id.as_slice(),
            i64::try_from(kept.owner.position)
                .map_err(|e| anyhow!("the creation position: {e}"))?,
            kept.owner.operation.to_bytes(),
            kept.owner.claim.as_slice(),
            kept.owner.root_prev.as_slice(),
            encode_slots(&kept.finalization),
        ],
    )?;
    for (commit, policy) in &kept.token_policies {
        tx.execute(
            "INSERT INTO sofi_vault_genesis_policy (vault_id, policy_commit, policy) \
             VALUES (?1, ?2, ?3) ON CONFLICT(vault_id, policy_commit) DO NOTHING",
            params![vault_id.as_slice(), commit.as_slice(), policy],
        )?;
    }
    tx.commit()?;
    Ok(())
}
