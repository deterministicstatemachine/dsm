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

/// One staged debit: an online payment, or a burn (DSM Amendment A45).
#[derive(Clone, Debug)]
pub struct StagedPayment {
    pub economic_position: u64,
    pub operation_digest: [u8; 32],
    /// The successor the admission accepted, exactly as Core prepared it.
    pub candidate: RelationshipChainState,
    pub deltas: Vec<BalanceDelta>,
    /// A payment's send, built at finalization, and its intent; `None` for a
    /// step that sends nothing (a burn). Which it is follows from the
    /// candidate's own operation, never from the caller.
    pub transfer: Option<StagedTransfer>,
}

/// What a staged payment's send is built from, and the intent its gate is
/// armed under.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StagedTransfer {
    pub send: StagedSend,
    /// The payment's intent id, which names its send gate.
    pub payment_intent_id: String,
}

impl StagedPayment {
    /// The staged payment's send and intent: a staged step that sends
    /// nothing has none.
    pub fn transfer(&self) -> Result<&StagedTransfer> {
        self.transfer.as_ref().ok_or_else(|| {
            anyhow!(
                "the staged step at position {} sends nothing",
                self.economic_position
            )
        })
    }
}

/// The inputs of a staged payment's send that its candidate does not carry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StagedSend {
    /// The relationship's symmetric routing tip the send was prepared at.
    pub projection_parent: [u8; 32],
    /// The routing tip the send moves it to: its gate's target, derived at
    /// staging from the parent, the unsigned operation and the transition
    /// entropy.
    pub projection_target: [u8; 32],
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

/// A payment's intent id (DSM Amendment A45): domain-separated BLAKE3 over
/// the sender's device id, its payment sequence and the canonical operation
/// digest. It exists from staging, is the same after a restart and on every
/// retry, and names the relationship's send gate until the receipt's message
/// id is bound to it at admission.
pub fn payment_intent_id(
    device_id: &[u8; 32],
    sequence: u64,
    operation_digest: &[u8; 32],
) -> String {
    let mut preimage = Vec::with_capacity(32 + 8 + 32);
    preimage.extend_from_slice(device_id);
    preimage.extend_from_slice(&sequence.to_le_bytes());
    preimage.extend_from_slice(operation_digest);
    crate::util::text_id::encode_base32_crockford(&dsm::crypto::blake3::domain_hash_bytes(
        dsm::common::domain_tags::TAG_DSM_PAYMENT_INTENT_ID,
        &preimage,
    ))
}

/// Record the next payment intent of `device_id` for `operation_digest`, inside
/// the staging transaction: its sequence is one past the device's last, so no
/// two of its payments share an intent id. Returns the intent id.
pub fn record_payment_intent_with_conn(
    conn: &Connection,
    device_id: &[u8; 32],
    operation_digest: &[u8; 32],
) -> Result<String> {
    let last: i64 = conn.query_row(
        "SELECT COALESCE(MAX(sequence), 0) FROM payment_intents WHERE device_id = ?1",
        params![device_id.as_slice()],
        |r| r.get(0),
    )?;
    let sequence = u64::try_from(last).map_err(|e| anyhow!("payment sequence: {e}"))? + 1;
    let intent_id = payment_intent_id(device_id, sequence, operation_digest);
    conn.execute(
        "INSERT INTO payment_intents (intent_id, device_id, sequence, operation_digest)
         VALUES (?1, ?2, ?3, ?4)",
        params![
            intent_id,
            device_id.as_slice(),
            i64::try_from(sequence).map_err(|e| anyhow!("payment sequence: {e}"))?,
            operation_digest.as_slice(),
        ],
    )?;
    conn.execute(
        "UPDATE staged_advances SET payment_intent_id = ?2
          WHERE device_id = ?1 AND operation_digest = ?3 AND payment_intent_id IS NULL",
        params![device_id.as_slice(), intent_id, operation_digest.as_slice()],
    )
    .map_err(|e| anyhow!("{e}"))
    .and_then(|changed| match changed {
        1 => Ok(()),
        n => Err(anyhow!("{n} staged payments for this intent, not one")),
    })?;
    Ok(intent_id)
}

/// Bind the receipt's message id to the payment's intent, inside the admit
/// transaction: the delivery the debit authorizes is this one, once.
pub fn bind_payment_message_with_conn(
    conn: &Connection,
    intent_id: &str,
    message_id: &str,
) -> Result<()> {
    let bound = conn.execute(
        "UPDATE payment_intents SET message_id = ?2 WHERE intent_id = ?1 AND message_id IS NULL",
        params![intent_id, message_id],
    )?;
    if bound != 1 {
        return Err(anyhow!(
            "the payment intent {intent_id} is not open to a message id"
        ));
    }
    Ok(())
}

/// Whether a staged payment holds the send gate `parent` → `target`: its send
/// is written when its position is final, so the gate is not an orphan.
pub fn holds_gate_with_conn(
    conn: &Connection,
    parent: &[u8; 32],
    target: &[u8; 32],
) -> Result<bool> {
    let n: i64 = conn.query_row(
        "SELECT COUNT(*) FROM staged_advances WHERE projection_parent = ?1 AND projection_target = ?2",
        params![parent.as_slice(), target.as_slice()],
        |r| r.get(0),
    )?;
    Ok(n != 0)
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
/// inside the caller's transaction. A payment's send inputs and intent
/// follow in the same transaction ([`put_send_with_conn`],
/// [`record_payment_intent_with_conn`]); a payment's row without them does
/// not read back, so the stager reads it back before it commits. A burn
/// stages its candidate alone.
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
pub fn put_send_with_conn(
    conn: &Connection,
    device_id: &[u8; 32],
    send: &StagedSend,
) -> Result<()> {
    let changed = conn.execute(
        "UPDATE staged_advances
            SET projection_parent = ?2, nonce = ?3, transfer_terms = ?4, tx_id = ?5,
                token_id = ?6, debit_mutation_index = ?7, sender_genesis = ?8,
                recipient_genesis = ?9, projection_target = ?10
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
            send.projection_target.as_slice(),
        ],
    )?;
    if changed != 1 {
        return Err(anyhow!("no staged candidate awaits this send's inputs"));
    }
    Ok(())
}

/// Move the staged payment `send` to `payee` to step from `parent` to
/// `target`: its send inputs, its gate and the contact's local tip, together.
pub(crate) fn step_from(
    device_id: &[u8; 32],
    payee: &[u8; 32],
    send: &StagedSend,
    parent: &[u8; 32],
    target: &[u8; 32],
) -> Result<()> {
    let binding = get_connection()?;
    let mut conn = binding
        .lock()
        .map_err(|e| anyhow!("the database lock: {e}"))?;
    let tx = conn.transaction()?;
    let staged = tx.execute(
        "UPDATE staged_advances SET projection_parent = ?1, projection_target = ?2
          WHERE device_id = ?3 AND projection_parent = ?4 AND projection_target = ?5",
        params![
            &parent[..],
            &target[..],
            &device_id[..],
            &send.projection_parent[..],
            &send.projection_target[..]
        ],
    )?;
    let gate = tx.execute(
        "UPDATE pending_online_outbox SET parent_tip = ?1, next_tip = ?2
          WHERE counterparty_device_id = ?3 AND parent_tip = ?4 AND next_tip = ?5",
        params![
            &parent[..],
            &target[..],
            &payee[..],
            &send.projection_parent[..],
            &send.projection_target[..]
        ],
    )?;
    let contact = tx.execute(
        "UPDATE contacts SET local_bilateral_chain_tip = ?1
          WHERE device_id = ?2 AND chain_tip = ?3",
        params![&target[..], &payee[..], &parent[..]],
    )?;
    if (staged, gate, contact) != (1, 1, 1) {
        return Err(anyhow!(
            "the staged payment, its gate and its contact are not where it was staged \
             ({staged}, {gate}, {contact})"
        ));
    }
    tx.commit()?;
    Ok(())
}

type Row = (
    i64,
    Vec<u8>,
    Vec<u8>,
    Vec<u8>,
    Option<Vec<u8>>,
    Option<Vec<u8>>,
    Option<Vec<u8>>,
    Option<String>,
    Option<String>,
    Option<i64>,
    Option<Vec<u8>>,
    Option<Vec<u8>>,
    Option<Vec<u8>>,
    Option<String>,
);

/// Whether a staged step's own operation sends: a transfer does, a burn does
/// not.
enum Sends {
    Transfer,
    Nothing,
}

pub fn get_with_conn(conn: &Connection, device_id: &[u8; 32]) -> Result<Option<StagedPayment>> {
    let row: Option<Row> = conn
        .query_row(
            "SELECT economic_position, operation_digest, candidate, deltas, projection_parent,
                    nonce, transfer_terms, tx_id, token_id, debit_mutation_index,
                    sender_genesis, recipient_genesis, projection_target, payment_intent_id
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
                    r.get(12)?,
                    r.get(13)?,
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
            projection_target,
            payment_intent_id,
        )| {
            let (candidate, _) = super::bcr::decode_rel_chain_state(&candidate)
                .map_err(|e| anyhow!("staged candidate: {e}"))?;
            let sends = match candidate.operation {
                dsm::types::operations::Operation::Transfer { .. } => Sends::Transfer,
                _ => Sends::Nothing,
            };
            let transfer = match (
                sends,
                projection_parent,
                nonce,
                transfer_terms,
                tx_id,
                token_id,
                debit_index,
                sender_genesis,
                recipient_genesis,
                projection_target,
                payment_intent_id,
            ) {
                (
                    Sends::Transfer,
                    Some(projection_parent),
                    Some(nonce),
                    Some(transfer_terms),
                    Some(tx_id),
                    Some(token_id),
                    Some(debit_index),
                    Some(sender_genesis),
                    Some(recipient_genesis),
                    Some(projection_target),
                    Some(payment_intent_id),
                ) => Some(StagedTransfer {
                    send: StagedSend {
                        projection_parent: digest32(projection_parent, "projection parent")?,
                        projection_target: digest32(projection_target, "projection target")?,
                        nonce,
                        transfer_terms,
                        tx_id,
                        token_id,
                        debit_mutation_index: u32::try_from(debit_index)
                            .map_err(|e| anyhow!("debit mutation index: {e}"))?,
                        sender_genesis: digest32(sender_genesis, "sender genesis")?,
                        recipient_genesis: digest32(recipient_genesis, "recipient genesis")?,
                    },
                    payment_intent_id,
                }),
                (Sends::Nothing, None, None, None, None, None, None, None, None, None, None) => {
                    None
                }
                (Sends::Transfer, ..) => {
                    return Err(anyhow!(
                        "a staged payment without its send inputs and intent"
                    ))
                }
                (Sends::Nothing, ..) => {
                    return Err(anyhow!(
                        "a staged step that sends nothing carries send inputs"
                    ))
                }
            };
            Ok(StagedPayment {
                economic_position: u64::try_from(position).map_err(|e| anyhow!("position: {e}"))?,
                operation_digest: digest32(digest, "operation digest")?,
                candidate,
                deltas: decode_deltas(&deltas)?,
                transfer,
            })
        },
    )
    .transpose()
}

pub fn get(device_id: &[u8; 32]) -> Result<Option<StagedPayment>> {
    let binding = get_connection()?;
    let conn = binding.lock().map_err(|e| anyhow!("the store lock: {e}"))?;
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
        assert_eq!(
            decode_deltas(&encode_deltas(&deltas)).expect("decodes"),
            deltas
        );
        match decode_deltas(&[0; DELTA_LEN + 1]) {
            Err(e) => assert_eq!(e.to_string(), "staged deltas are not whole deltas"),
            Ok(got) => panic!("a partial delta decoded: {got:?}"),
        }
    }
}
