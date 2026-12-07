// SPDX-License-Identifier: Apache-2.0

//! A payment staged until its economic position is final (DSM Amendment A45;
//! owner, 2026-12-07: "If admission needs the successor's commitment, B
//! should be able to construct and persist that candidate without advancing
//! its canonical head or committing the debit").
//!
//! An online payment's admission needs its successor's commitment, never a
//! committed successor: the successor evidence is the balance-free chain-tip
//! preimage and `C_dsm+`, and the balance effect is `R_econ`. So Core prepares
//! the successor once, its admission accepts exactly it, and what is kept here
//! is that candidate, the deltas it moves and the inputs its send is built
//! from. Nothing on the head moves. Once the position is final the candidate
//! is installed (`RealizedHead::install_admitted_candidate`) and its receipt,
//! EK signature and send are built, all in the admit transaction; a lost
//! position discards the row with its admission. At most one payment is
//! staged, as at most one admission is pending.

use anyhow::{anyhow, Result};
use rusqlite::{params, Connection, OptionalExtension};

use dsm::types::device_state::{BalanceDelta, BalanceDirection, RelationshipChainState};

use super::get_connection;

/// One staged payment.
#[derive(Clone, Debug)]
pub struct StagedPayment {
    pub economic_position: u64,
    pub operation_digest: [u8; 32],
    /// The successor the admission accepted, exactly as Core prepared it.
    pub candidate: RelationshipChainState,
    pub deltas: Vec<BalanceDelta>,
    /// What the payment's receipt and send are built from at finalization.
    pub send: StagedSend,
}

/// The inputs of a staged payment's send that its candidate does not carry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StagedSend {
    /// The relationship's symmetric routing tip the send was prepared at.
    pub projection_parent: [u8; 32],
    /// The transfer nonce its terms carry.
    pub nonce: Vec<u8>,
    /// The transfer's terms, exact bytes (`TransferTerms::to_bytes`).
    pub transfer_terms: Vec<u8>,
    /// The send's wallet transaction id, for its history row.
    pub tx_id: String,
    /// The ticker labelling the send's records.
    pub token_id: String,
    /// The debit's mutation in the admission's write set.
    pub debit_mutation_index: u32,
    pub sender_genesis: [u8; 32],
    pub recipient_genesis: [u8; 32],
}

const DELTA_LEN: usize = 32 + 1 + 8;

fn encode_deltas(deltas: &[BalanceDelta]) -> Vec<u8> {
    let mut out = Vec::with_capacity(deltas.len() * DELTA_LEN);
    for delta in deltas {
        out.extend_from_slice(&delta.policy_commit);
        out.push(match delta.direction {
            BalanceDirection::Credit => 0,
            BalanceDirection::Debit => 1,
        });
        out.extend_from_slice(&delta.amount.to_le_bytes());
    }
    out
}

fn decode_deltas(bytes: &[u8]) -> Result<Vec<BalanceDelta>> {
    if !bytes.len().is_multiple_of(DELTA_LEN) {
        return Err(anyhow!("staged deltas are not whole deltas"));
    }
    bytes
        .chunks(DELTA_LEN)
        .map(|chunk| {
            let policy_commit = <[u8; 32]>::try_from(&chunk[..32])?;
            let direction = match chunk[32] {
                0 => BalanceDirection::Credit,
                1 => BalanceDirection::Debit,
                other => return Err(anyhow!("staged delta direction {other}")),
            };
            let amount = u64::from_le_bytes(<[u8; 8]>::try_from(&chunk[33..])?);
            Ok(BalanceDelta {
                policy_commit,
                direction,
                amount,
            })
        })
        .collect()
}

fn digest32(v: Vec<u8>, what: &str) -> Result<[u8; 32]> {
    <[u8; 32]>::try_from(v.as_slice()).map_err(|e| anyhow!("{what} is not 32 bytes: {e}"))
}

/// Stage the candidate an admission accepted and the deltas it moves,
/// inside the caller's transaction. The send's inputs follow in the same
/// transaction ([`put_send_with_conn`]); a row without them does not read
/// back, so the stager reads it back before it commits.
pub fn put_candidate_with_conn(
    conn: &Connection,
    device_id: &[u8; 32],
    economic_position: u64,
    operation_digest: &[u8; 32],
    candidate: &RelationshipChainState,
    deltas: &[BalanceDelta],
) -> Result<()> {
    conn.execute(
        "INSERT INTO staged_advances
           (device_id, economic_position, operation_digest, candidate, deltas)
         VALUES (?1, ?2, ?3, ?4, ?5)",
        params![
            device_id.as_slice(),
            i64::try_from(economic_position).map_err(|e| anyhow!("position: {e}"))?,
            operation_digest.as_slice(),
            super::bcr::encode_rel_chain_state(candidate),
            encode_deltas(deltas),
        ],
    )?;
    Ok(())
}

/// The staged payment's send inputs, inside the transaction that stages it.
pub fn put_send_with_conn(conn: &Connection, device_id: &[u8; 32], send: &StagedSend) -> Result<()> {
    let changed = conn.execute(
        "UPDATE staged_advances
            SET projection_parent = ?2, nonce = ?3, transfer_terms = ?4, tx_id = ?5,
                token_id = ?6, debit_mutation_index = ?7, sender_genesis = ?8,
                recipient_genesis = ?9
          WHERE device_id = ?1 AND tx_id IS NULL",
        params![
            device_id.as_slice(),
            send.projection_parent.as_slice(),
            send.nonce,
            send.transfer_terms,
            send.tx_id,
            send.token_id,
            i64::from(send.debit_mutation_index),
            send.sender_genesis.as_slice(),
            send.recipient_genesis.as_slice(),
        ],
    )?;
    if changed != 1 {
        return Err(anyhow!("no staged candidate awaits this send's inputs"));
    }
    Ok(())
}

type Row = (
    i64,
    Vec<u8>,
    Vec<u8>,
    Vec<u8>,
    Vec<u8>,
    Vec<u8>,
    Vec<u8>,
    String,
    String,
    i64,
    Vec<u8>,
    Vec<u8>,
);

pub fn get_with_conn(conn: &Connection, device_id: &[u8; 32]) -> Result<Option<StagedPayment>> {
    let row: Option<Row> = conn
        .query_row(
            "SELECT economic_position, operation_digest, candidate, deltas, projection_parent,
                    nonce, transfer_terms, tx_id, token_id, debit_mutation_index,
                    sender_genesis, recipient_genesis
               FROM staged_advances WHERE device_id = ?1",
            params![device_id.as_slice()],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                    r.get(8)?,
                    r.get(9)?,
                    r.get(10)?,
                    r.get(11)?,
                ))
            },
        )
        .optional()?;
    row.map(
        |(
            position,
            digest,
            candidate,
            deltas,
            projection_parent,
            nonce,
            transfer_terms,
            tx_id,
            token_id,
            debit_index,
            sender_genesis,
            recipient_genesis,
        )| {
            let (candidate, _) = super::bcr::decode_rel_chain_state(&candidate)
                .map_err(|e| anyhow!("staged candidate: {e}"))?;
            Ok(StagedPayment {
                economic_position: u64::try_from(position)
                    .map_err(|e| anyhow!("position: {e}"))?,
                operation_digest: digest32(digest, "operation digest")?,
                candidate,
                deltas: decode_deltas(&deltas)?,
                send: StagedSend {
                    projection_parent: digest32(projection_parent, "projection parent")?,
                    nonce,
                    transfer_terms,
                    tx_id,
                    token_id,
                    debit_mutation_index: u32::try_from(debit_index)
                        .map_err(|e| anyhow!("debit mutation index: {e}"))?,
                    sender_genesis: digest32(sender_genesis, "sender genesis")?,
                    recipient_genesis: digest32(recipient_genesis, "recipient genesis")?,
                },
            })
        },
    )
    .transpose()
}

pub fn get(device_id: &[u8; 32]) -> Result<Option<StagedPayment>> {
    let binding = get_connection()?;
    let conn = binding
        .lock()
        .map_err(|e| anyhow!("the store lock: {e}"))?;
    get_with_conn(&conn, device_id)
}

pub fn delete_with_conn(conn: &Connection, device_id: &[u8; 32]) -> Result<()> {
    conn.execute(
        "DELETE FROM staged_advances WHERE device_id = ?1",
        params![device_id.as_slice()],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deltas_come_back_as_they_went_in() {
        let deltas = vec![
            BalanceDelta {
                policy_commit: [7; 32],
                direction: BalanceDirection::Debit,
                amount: 5,
            },
            BalanceDelta {
                policy_commit: [9; 32],
                direction: BalanceDirection::Credit,
                amount: u64::MAX,
            },
        ];
        assert_eq!(decode_deltas(&encode_deltas(&deltas)).expect("decodes"), deltas);
        match decode_deltas(&[0; DELTA_LEN + 1]) {
            Err(e) => assert_eq!(e.to_string(), "staged deltas are not whole deltas"),
            Ok(got) => panic!("a partial delta decoded: {got:?}"),
        }
    }
}
