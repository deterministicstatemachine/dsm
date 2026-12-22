// SPDX-License-Identifier: MIT OR Apache-2.0
//! The order of a relationship's online steps, read from the storage nodes.
//!
//! Owner, 2026-12-21: "Is there not a way that you could use the STORAGE nodes
//! as the order", "I meant for the order, not as the authoritator, but just as
//! a reference on the order", "If one's committed first, then it's obvious
//! who's committed first."
//!
//! Every tip of a relationship names one slot: the application cell (DSM
//! Amendment A35) only the relationship's two devices can write. A step takes
//! the slot of the tip it steps from, and the slot carries the tip the step
//! reaches. The first write in at the cell's leader holds it, so both devices
//! read the same step there, in the same order, whether or not the other one
//! is online. A payment that finds the counterparty's step in its slot moves
//! past it to the tip that step reaches and takes the slot there: its signed
//! operation and its debit are its own chain's and do not change.
//!
//! A slot orders steps and nothing else. Whether a step is valid is decided by
//! its signatures and by Core when it is read.

use dsm::app_cell::{self, AppCell, AppCellWrite, WriterSet};
use dsm::types::device_state::RelationshipChainState;
use dsm::types::error::DsmError;

use crate::sdk::core_sdk::CoreSDK;
use crate::sdk::route_seats::{first_at_leader, write_recorded, AtLeader};
use crate::sdk::storage_set::{as_ccb_members, StorageSet};
use crate::storage::client_db::relationship_slots::{pass_step, StepOf};
use crate::storage::client_db::{self, ContactRecord};

type D32 = [u8; 32];

/// How many of the counterparty's steps one pass moves a payment past. Each
/// step passed is kept, so the next pass goes on from there.
const STEPS_PASSED_AT_ONCE: usize = 32;

/// The step holding a slot: whose it is and the tip it reaches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Holder {
    of: StepOf,
    child: D32,
}

fn refused(why: String) -> DsmError {
    DsmError::invalid_operation(why)
}

fn stored(what: &str, e: impl core::fmt::Display) -> DsmError {
    DsmError::storage(
        format!("relationship slot: {what}: {e}"),
        None::<std::io::Error>,
    )
}

/// The application every relationship slot belongs to.
fn application() -> D32 {
    dsm::crypto::blake3::domain_hash_bytes(dsm::common::domain_tags::TAG_DSM_RELATIONSHIP_SLOT, &[])
}

/// The two devices of the relationship with the contact holding `peer_key`:
/// the only writers of its slots.
fn two_devices(peer_key: &[u8]) -> Result<WriterSet, DsmError> {
    let own = crate::sdk::signing_authority::current_public_key()?;
    crate::sdk::app_cell_flow::writers(&[own, peer_key.to_vec()]).map_err(refused)
}

/// The slot of `tip` between the devices holding `keys`, as the address it is
/// read at.
#[cfg(test)]
pub(crate) fn slot_address(keys: [&[u8]; 2], tip: &D32) -> String {
    let devices = crate::sdk::app_cell_flow::writers(&keys.map(<[u8]>::to_vec))
        .expect("the relationship's two devices");
    crate::util::text_id::encode_base32_crockford(&crate::sdk::app_cell_flow::cell_of(
        &application(),
        tip,
        &devices,
    ))
}

fn routed(set: &StorageSet, key: &D32) -> Result<AppCell, DsmError> {
    AppCell::new(key, &as_ccb_members(set)?, &set.id())
        .map_err(|e| refused(format!("relationship slot: {e:?}")))
}

/// The step first at the leader of the slot of `tip`, if one is.
async fn holder(
    set: &StorageSet,
    devices: &WriterSet,
    tip: &D32,
) -> Result<Option<Holder>, DsmError> {
    let cell = routed(
        set,
        &crate::sdk::app_cell_flow::cell_of(&application(), tip, devices),
    )?;
    let Some(bytes) = first_at_leader(set, cell.routed(), &cell.recognizes()).await? else {
        return Ok(None);
    };
    let write = AppCellWrite::decode(&bytes)
        .map_err(|e| refused(format!("relationship slot: the step holding it: {e:?}")))?;
    let own = crate::sdk::signing_authority::current_public_key()?;
    let of = if write.signer().public_key() == own.as_slice() {
        StepOf::ThisDevice
    } else {
        StepOf::Counterparty
    };
    let child = D32::try_from(write.payload())
        .map_err(|e| refused(format!("relationship slot: the tip it carries: {e}")))?;
    Ok(Some(Holder { of, child }))
}

/// Put this device's step from `tip` to `child` in the slot of `tip`, and
/// answer with the step that holds it: this one, or the one that was first.
async fn take(
    set: &StorageSet,
    devices: &WriterSet,
    tip: &D32,
    child: &D32,
) -> Result<Holder, DsmError> {
    let me =
        crate::sdk::app_cell_flow::writer(&crate::sdk::signing_authority::current_public_key()?)
            .map_err(refused)?;
    let signed = app_cell::sign_write(
        application(),
        tip,
        devices.clone(),
        &me,
        &crate::sdk::signing_authority::current_secret_key()?,
        child,
    )?;
    let cell = routed(set, &signed.cell())?;
    let report = write_recorded(set, cell.routed(), &cell.recognizes(), &signed.encode()).await?;
    match report.leader() {
        AtLeader::Link => Ok(Holder {
            of: StepOf::ThisDevice,
            child: *child,
        }),
        AtLeader::Taken => holder(set, devices, tip)
            .await?
            .ok_or_else(|| stored("the step first there", "not read back from the leader")),
        AtLeader::Unanswered => Err(stored(
            "the leader did not answer",
            "the step waits for its place in the order",
        )),
    }
}

fn contact(device: &D32) -> Result<ContactRecord, DsmError> {
    client_db::get_contact_by_device_id(device)
        .map_err(|e| stored("the contact", e))?
        .ok_or_else(|| refused("relationship slot: the other device is no contact".to_string()))
}

/// The tip `step` reaches from `tip`: the one both devices compute from the
/// tip, the step's unsigned operation and its transition entropy.
fn reached_by(tip: &D32, step: &RelationshipChainState) -> Result<D32, DsmError> {
    let entropy = D32::try_from(step.entropy.as_slice())
        .map_err(|e| refused(format!("relationship slot: the step's entropy: {e}")))?;
    reached(
        tip,
        &step.operation.with_signature(Vec::new()).to_bytes(),
        &entropy,
    )
}

/// The tip a step of `operation` under `entropy` reaches from `tip`.
pub(crate) fn reached(tip: &D32, operation: &[u8], entropy: &D32) -> Result<D32, DsmError> {
    use dsm::core::bilateral_transaction_manager::{compute_precommit, compute_successor_tip};
    let sigma = compute_precommit(tip, operation, entropy)?;
    Ok(compute_successor_tip(tip, operation, entropy, &sigma))
}

/// Give this device's staged payment its place in its relationship's order,
/// once its debit is final and before its send is built. The payment takes the
/// slot of the tip the relationship stands at; a slot the counterparty's step
/// holds is moved past, and the payment takes the next one. Taking a slot
/// again after a restart finds this device's own step in it. A staged step
/// that sends nothing takes no slot.
pub(crate) async fn order_staged_payment(core: &CoreSDK, set: &StorageSet) -> Result<(), DsmError> {
    let devid = core
        .device_head()
        .ok_or_else(|| stored("the device head", "none"))?
        .devid();
    for _ in 0..STEPS_PASSED_AT_ONCE {
        let Some(staged) =
            client_db::staged_advance::get(&devid).map_err(|e| stored("the staged payment", e))?
        else {
            return Ok(());
        };
        let Some(transfer) = &staged.transfer else {
            return Ok(());
        };
        let payee = crate::sdk::payment_finalization::recipient_of(&staged)?;
        let contact = contact(&payee)?;
        let tip = crate::handlers::app_router_impl::contact_relationship_tip(&contact)
            .map_err(refused)?;
        let child = reached_by(&tip, &staged.candidate)?;
        if tip != transfer.send.projection_parent {
            client_db::staged_advance::step_from(&devid, &payee, &transfer.send, &tip, &child)
                .map_err(|e| stored("the payment's place", e))?;
        }
        let held = take(set, &two_devices(&contact.public_key)?, &tip, &child).await?;
        if held.of == StepOf::ThisDevice && held.child == child {
            return Ok(());
        }
        log::info!(
            "[relationship slot] another step came first ({:?}); this payment takes the next slot",
            held.of
        );
        pass_step(&payee, &tip, &held.child, held.of).map_err(|e| stored("the step passed", e))?;
    }
    Err(stored(
        "the other device's steps keep coming first",
        "the payment goes on from here on the next pass",
    ))
}

/// Take the slot of `tip` for a moneyless step of this device's to
/// `counterparty`, before the step is made. Refused when another step is
/// there first: the relationship moves past it, and the step is made again
/// from where it then stands.
pub(crate) async fn take_for_step(
    set: &StorageSet,
    counterparty: &D32,
    tip: &D32,
    child: &D32,
) -> Result<(), DsmError> {
    let devices = two_devices(&contact(counterparty)?.public_key)?;
    let held = take(set, &devices, tip, child).await?;
    if held.of == StepOf::ThisDevice && held.child == *child {
        return Ok(());
    }
    pass_step(counterparty, tip, &held.child, held.of).map_err(|e| stored("the step passed", e))?;
    Err(refused(
        "another step on this relationship came first; nothing was made: try again".to_string(),
    ))
}

/// Move each of `contacts` past the steps that hold the slots from its tip on,
/// so a step whose delivery is still under way, or never came, does not hold
/// up the ones after it. A relationship with a step of this device's own under
/// way is left to that step. Answers what could not be read.
pub(crate) async fn follow(set: &StorageSet, contacts: &[ContactRecord]) -> Vec<String> {
    let followed = contacts.iter().map(|contact| async move {
        follow_one(set, contact)
            .await
            .map_err(|e| format!("the order of steps with {}: {e}", contact.alias))
    });
    futures::future::join_all(followed)
        .await
        .into_iter()
        .filter_map(Result::err)
        .collect()
}

/// Whether a step of this device's own on the relationship with `device` is
/// under way: being made, or waiting for its delivery.
fn own_step_under_way(own: &D32, device: &D32) -> Result<bool, DsmError> {
    let rel_key = dsm::core::bilateral_transaction_manager::compute_smt_key(own, device);
    let gate = client_db::get_pending_online_outbox(device)
        .map_err(|e| stored("this device's step under way", e))?;
    Ok(gate.is_some() || crate::security::modal_sync_lock::is_pending_online(&rel_key))
}

async fn follow_one(set: &StorageSet, known: &ContactRecord) -> Result<(), DsmError> {
    let device = D32::try_from(known.device_id.as_slice())
        .map_err(|e| refused(format!("the contact's device id: {e}")))?;
    let own = crate::sdk::app_state::AppState::get_device_id()
        .ok_or_else(|| stored("this device's id", "none"))?;
    let own =
        D32::try_from(own.as_slice()).map_err(|e| refused(format!("this device's id: {e}")))?;
    let state =
        client_db::relationship_state(&device).map_err(|e| stored("the relationship", e))?;
    if state != client_db::RelationshipState::Established {
        return Ok(());
    }
    let devices = two_devices(&known.public_key)?;
    for _ in 0..STEPS_PASSED_AT_ONCE {
        let tip = crate::handlers::app_router_impl::contact_relationship_tip(&contact(&device)?)
            .map_err(refused)?;
        if own_step_under_way(&own, &device)? {
            return Ok(());
        }
        let Some(held) = holder(set, &devices, &tip).await? else {
            return Ok(());
        };
        // Read again after the answer: a step of this device's own begun
        // meanwhile takes its place itself. One of its own in the slot with
        // none under way was never made, and nothing will be read for it.
        if own_step_under_way(&own, &device)? {
            return Ok(());
        }
        pass_step(&device, &tip, &held.child, held.of).map_err(|e| stored("the step passed", e))?;
    }
    Ok(())
}
