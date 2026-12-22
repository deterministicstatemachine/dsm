// SPDX-License-Identifier: MIT OR Apache-2.0

//! # Core SDK Module (strict / proto-only / clockless)
//!
//! Deterministic state & crypto semantics only:
//! - No JSON
//! - No wall clocks
//! - No removed APIs
//! - No `bincode`
//!
//! All ambiguous features fail-closed with `DsmError`.

use parking_lot::Mutex;
use std::collections::{BTreeMap, HashMap};

use dsm::core::state_machine::StateMachine;
use dsm::core::token::policy::TokenPolicySystem;
use dsm::types::error::DsmError;
use dsm::types::operations::Operation as DsmOperation;
use dsm::types::state_types::{DeviceInfo, State};

use crate::storage::client_db;

use log;

/* ------------------------------- Types ---------------------------------- */

/// Operation types (binary-only; no JSON or clocks)
#[derive(Debug, Clone)]
pub enum Operation {
    Transfer {
        token_id: Vec<u8>,
        recipient: Vec<u8>,
        amount: u64,
    },
    CreateIdentity {
        device_id: Vec<u8>,
    },
    Generic {
        operation_type: String,
        data: Vec<u8>,
        message: String,
    },
}

/* ------------------------------- CoreSDK -------------------------------- */

pub struct CoreSDK {
    state_machine: Mutex<StateMachine>,
    device_info: DeviceInfo,
    policy_system: TokenPolicySystem,
    /// Device-level fused-anchor appliance (Software-Authority / Hardware-Identity; the
    /// silicon), attached on first use and kept: its down-counter + fused-anchor lineage advance
    /// across transfers. It is attached only once it is provisioned for this device
    /// ([`CoreSDK::anchor_for_this_device`]). The device's offline account is opened at the chip's
    /// enrolled origin; each bearer transfer steps the account's software counter and frontier in
    /// `DeviceState::advance` and drives PREPARE→COMMIT→EMIT→FINALIZE to match.
    anchor_appliance: Mutex<Option<AttachedAnchor>>,
}

/// An anchor appliance attached to this device, with the pin it was checked to be provisioned
/// for this device under.
struct AttachedAnchor {
    appliance: Box<dyn crate::anchor::AnchorAppliance + Send>,
    pin: crate::anchor::AnchorPin,
}

/// How many handlers that create an economic admission are running in this
/// process, per device. A pending admission no running handler holds is the
/// sync's to finish: its handler has returned, and the admission is held for
/// resume (owner ruling, 2026-10-30, amending the 2026-09-15 ruling that left
/// one created by the running process to its handler alone). An admission a
/// restored head carries has no running handler either.
static RUNNING_ADMISSION_HANDLERS: once_cell::sync::Lazy<
    std::sync::Mutex<std::collections::HashMap<[u8; 32], usize>>,
> = once_cell::sync::Lazy::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));

fn running_admission_handlers(
) -> std::sync::MutexGuard<'static, std::collections::HashMap<[u8; 32], usize>> {
    match RUNNING_ADMISSION_HANDLERS.lock() {
        Ok(running) => running,
        Err(poisoned) => poisoned.into_inner(),
    }
}

/// A running handler that creates an economic admission for one device, held
/// from before it creates the admission until it returns
/// ([`CoreSDK::admission_handler`]).
pub(crate) struct AdmissionHandler {
    device_id: [u8; 32],
}

impl Drop for AdmissionHandler {
    fn drop(&mut self) {
        let mut running = running_admission_handlers();
        if let Some(count) = running.get_mut(&self.device_id) {
            *count -= 1;
            if *count == 0 {
                running.remove(&self.device_id);
            }
        }
    }
}

/* ------------------------------- Helpers -------------------------------- */

fn u64_le(n: u64) -> [u8; 8] {
    n.to_le_bytes()
}

/// What a wallet restored from its phrase admits of its register (DSM
/// Amendment A49), inside the restore's transaction: its head, with the leaves
/// that recompute the head's root. Nothing before the head is written: a
/// position before it is read one hop when it is asked for.
fn record_restored_head(
    tx: &rusqlite::Transaction<'_>,
    head: Option<&crate::sdk::head_rows::RestoredHead>,
) -> anyhow::Result<()> {
    match head {
        Some(head) => crate::storage::client_db::economic_lineage::record_admitted_with_conn(
            tx,
            &head.admitted,
            &head.rows,
        ),
        None => Ok(()),
    }
}

/// Why `operation` may not move value out of this device now, if it may not:
/// identity recovery is in progress (spec R3), or the operation's egress
/// asset is held `LockedRecovery` until its own verified frontier reconciles
///. Fail-closed: an unreadable state refuses. An operation
/// that moves no value out is never refused here.
///
/// The canonical advance checks this under the state-machine lock, atomic
/// with its commit. A flow with an irreversible step before that commit — a
/// BLE prepare, an anchor's COMMIT — checks it before that step too, so a
/// refusal comes before anything is spent.
pub(crate) fn value_egress_refusal(
    operation: &dsm::types::operations::Operation,
) -> Option<String> {
    if !operation.is_value_egress() {
        return None;
    }
    crate::storage::client_db::recovery::value_egress_block_reason()
        .map(str::to_string)
        .or_else(|| crate::storage::client_db::recovery::asset_egress_block_reason(operation))
}

/* ------------------------------- Impl ----------------------------------- */

/// What a staged advance committed: the successor state, the advance outcome,
/// and the artifacts written in the same transaction.
pub(crate) struct StagedAdvance<A> {
    pub(crate) state: State,
    pub(crate) outcome: dsm::types::device_state::AdvanceOutcome,
    pub(crate) artifacts: A,
}

/// One economic admission riding one relationship advance — the SINGLE
/// generalized producer seam every admitted operation (faucet claim, transfer
/// debit, burn, create-token fee) goes through inside
/// `execute_on_relationship_inner`. There is deliberately no second producer
/// path.
///
/// The admitted predecessor this admission extends is DERIVED from
/// `prepared` (`position - 1` at `pre_economic_root`; position 1 extends the
/// canonical empty activation root) and is checked twice: under the
/// state-machine lock before the prepare, and re-asserted CAS-style inside
/// the commit transaction before local acceptance becomes durable.
pub struct AdmissionPlan<'a> {
    /// The Prepared admission (digest-only — acceptance coordinates are
    /// built against the REAL prepared successor).
    pub prepared: dsm::economic::admission::PendingEconomicAdmission,
    pub storage_set_id: [u8; 32],
    /// Build the acceptance coordinates + frozen artifacts from the exact
    /// prepared outcome. Runs at the staged seam: after the pure prepare,
    /// before anything durable.
    #[allow(clippy::type_complexity)]
    pub build: Box<
        dyn FnOnce(
                &dsm::types::device_state::AdvanceOutcome,
            ) -> Result<
                (
                    dsm::economic::admission::AcceptedAdmissionCoords,
                    Vec<(String, Vec<u8>, &'static str)>,
                ),
                DsmError,
            > + 'a,
    >,
    /// Receives the accepted (post-`Prepared`) admission on success.
    pub accepted_out: &'a mut Option<dsm::economic::admission::PendingEconomicAdmission>,
    /// When the advance this admission rides commits.
    pub commit: AdmissionCommit,
}

/// When the advance an admission rides commits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdmissionCommit {
    /// With the admission's pending row, as one local acceptance: the head
    /// carries the advance while the admission is finished (a faucet claim,
    /// a token's creation).
    WithAdvance,
    /// Only once the admission's position is final, in the admit transaction
    /// (an online payment and a burn, DSM Amendment A45; owner, 2026-12-07:
    /// "the debit becomes committed only when the existing DSM settlement
    /// conditions authorize it"). Until then the step is staged
    /// (`client_db::staged_advance`): the successor Core prepared, which the
    /// admission accepted, is kept with its deltas and, for a payment, its
    /// send's inputs; the head carries the admission and moves no balance or
    /// chain. Admit installs that candidate once (`install_admitted_candidate`)
    /// and, for a payment, builds its receipt and send; a lost position
    /// discards it with its admission.
    WhenFinal,
}

impl CoreSDK {
    fn restore_latest_archived_state(
        state_machine: &Mutex<StateMachine>,
        device_id: &[u8; 32],
    ) -> Result<(), DsmError> {
        if let Some(head) =
            crate::storage::client_db::load_bcr_device_head(device_id).map_err(|e| {
                DsmError::state_machine(format!(
                    "Failed to load cached device head during startup restore: {e}"
                ))
            })?
        {
            let root = head.root();
            state_machine.lock().set_device_head(head);
            log::info!(
                "[CoreSDK] restored cached device head root={} for device {}",
                crate::util::text_id::encode_base32_crockford(&root),
                crate::util::text_id::encode_base32_crockford(device_id)
            );
        }

        Ok(())
    }

    /// The fence-coupled faucet-claim advance, PREPARE-FIRST: attach the
    /// `Prepared` admission (digest only — acceptance coordinates do not
    /// exist yet), run the self-loop advance (whose accepting gate REQUIRES
    /// that admission), hand the prepared successor's `C_dsm+` to `build` —
    /// which constructs the witness, manifest, coordinates and frozen
    /// artifacts against the REAL successor — and commit head + pending row +
    /// frozen evidence in ONE transaction. This ordering is forced by the v2
    /// operation identity: the witness names WHICH successor performed the
    /// operation, so it cannot be built before the successor exists.
    ///
    /// On any failure the pending attachment is rolled off the in-memory head
    /// so the device is not left fenced by a claim that never happened.
    /// Returns the accepted admission (post-`Prepared`, coordinates
    /// installed) that is now riding the durable head.
    /// The fence-coupled faucet-claim advance — now a THIN wrapper over the
    /// generalized admission seam (self-loop relationship, single credit
    /// delta). The bespoke body this replaced was the only other producer
    /// path; deleting it is the point.
    pub(crate) fn faucet_claim_advance(
        &self,
        operation: dsm::types::operations::Operation,
        delta: &dsm::types::device_state::BalanceDelta,
        prepared: dsm::economic::admission::PendingEconomicAdmission,
        build: impl FnOnce(
            &dsm::types::device_state::RelationshipChainState,
        ) -> Result<
            (
                dsm::economic::admission::AcceptedAdmissionCoords,
                Vec<(String, Vec<u8>, &'static str)>,
            ),
            DsmError,
        >,
        storage_set_id: &[u8; 32],
        in_tx_extra: Option<
            &dyn Fn(
                &rusqlite::Transaction<'_>,
                &dsm::types::device_state::AdvanceOutcome,
            ) -> Result<(), DsmError>,
        >,
    ) -> Result<
        (
            dsm::types::device_state::AdvanceOutcome,
            dsm::economic::admission::PendingEconomicAdmission,
        ),
        DsmError,
    > {
        self.admitted_advance(
            operation,
            std::slice::from_ref(delta),
            prepared,
            build,
            storage_set_id,
            in_tx_extra,
        )
    }

    /// The generalized admission seam: a self-loop advance carrying a
    /// pending admission, with whatever balance deltas the operation's
    /// conservation rule takes — one credit for a faucet claim, one debit for
    /// a burn, NONE for a SoFi fulfillment, which moves no online balance at
    /// its transition (the claim it installs is conditional; the root a
    /// resolution selects enters through `advance_resolved`, R13).
    pub(crate) fn admitted_advance(
        &self,
        operation: dsm::types::operations::Operation,
        deltas: &[dsm::types::device_state::BalanceDelta],
        prepared: dsm::economic::admission::PendingEconomicAdmission,
        build: impl FnOnce(
            &dsm::types::device_state::RelationshipChainState,
        ) -> Result<
            (
                dsm::economic::admission::AcceptedAdmissionCoords,
                Vec<(String, Vec<u8>, &'static str)>,
            ),
            DsmError,
        >,
        storage_set_id: &[u8; 32],
        // Additional same-transaction writer (e.g. the token-registry row),
        // composed AFTER the admission's pending row + artifact freeze.
        in_tx_extra: Option<
            &dyn Fn(
                &rusqlite::Transaction<'_>,
                &dsm::types::device_state::AdvanceOutcome,
            ) -> Result<(), DsmError>,
        >,
    ) -> Result<
        (
            dsm::types::device_state::AdvanceOutcome,
            dsm::economic::admission::PendingEconomicAdmission,
        ),
        DsmError,
    > {
        let dev_id = self.device_info.device_id;
        let rel_key = dsm::core::bilateral_transaction_manager::compute_smt_key(&dev_id, &dev_id);
        // When the step commits follows from the operation itself, never the
        // caller: a burn's debit is staged and installed only once its
        // position is final (DSM Amendment A45); every other self-loop step
        // commits with its pending admission.
        let commit = match operation {
            dsm::types::operations::Operation::Burn { .. } => AdmissionCommit::WhenFinal,
            _ => AdmissionCommit::WithAdvance,
        };
        let mut accepted_out = None;
        let plan = AdmissionPlan {
            prepared,
            storage_set_id: *storage_set_id,
            build: Box::new(move |o: &dsm::types::device_state::AdvanceOutcome| {
                build(&o.new_chain_state)
            }),
            accepted_out: &mut accepted_out,
            commit,
        };
        let (_state, outcome) = self.execute_on_relationship_inner(
            rel_key,
            dev_id,
            operation,
            deltas,
            None,
            in_tx_extra,
            None,
            Some(plan),
        )?;
        let accepted = accepted_out.ok_or_else(|| {
            DsmError::internal(
                "admission advance committed without an accepted admission",
                None::<std::convert::Infallible>,
            )
        })?;
        Ok((outcome, accepted))
    }

    /// Persist a pending-admission lifecycle transition (EvidencePublished /
    /// Registered). Forward-only; the head's fence semantics are unchanged by
    /// these states (all three fence), so only the durable row moves.
    pub(crate) fn update_pending_admission_state(
        &self,
        pending: &dsm::economic::admission::PendingEconomicAdmission,
    ) -> Result<(), DsmError> {
        use crate::storage::client_db::get_connection;
        let devid = self.device_info.device_id;
        let binding = get_connection().map_err(|e| {
            DsmError::storage(format!("pending update: {e}"), None::<std::io::Error>)
        })?;
        let mut conn = binding.lock().unwrap_or_else(|p| p.into_inner());
        let tx = conn.transaction().map_err(|e| {
            DsmError::storage(format!("pending update tx: {e}"), None::<std::io::Error>)
        })?;
        crate::storage::client_db::economic_admission::put_pending_admission_with_conn(
            &tx, &devid, pending,
        )
        .map_err(|e| DsmError::storage(format!("pending update: {e}"), None::<std::io::Error>))?;
        tx.commit()
            .map_err(|e| DsmError::storage(format!("pending commit: {e}"), None::<std::io::Error>))
    }

    /// The terminal admission transaction: admitted coordinate + leaf cache +
    /// clear the pending row + persist the UNFENCED head — all or nothing, so
    /// "admitted" and "no longer pending" cannot disagree.
    ///
    /// For every admission but a resolved SoFi position, whose balances move
    /// at resolution: see [`Self::admit_resolved_sofi_position`].
    ///
    /// The position and root are those of `registered`, the root claim the
    /// verifier accepted before it was registered and which is final at its
    /// cell. A staged payment is installed against that claim.
    pub(crate) fn admit_economic_position(
        &self,
        registered: &dsm::economic::register::RegisteredEconomicRoot,
        operation_digest: &[u8; 32],
        leaves: &[([u8; 32], [u8; 32], Vec<u8>)],
        storage_set_id: &[u8; 32],
        post_admit_artifacts: &[(String, Vec<u8>, &'static str)],
    ) -> Result<(), DsmError> {
        let admitted = dsm::economic::lineage::AdmittedEconomicPosition::SingleRoot {
            economic_position: registered.economic_position(),
            economic_root: registered.post_economic_root(),
            claim_ref: registered.claim_ref(),
            claim_entry: registered.claim_entry(),
        };
        self.admit(
            Some(registered),
            &admitted,
            registered.post_economic_root(),
            operation_digest,
            leaves,
            storage_set_id,
            post_admit_artifacts,
            &[],
            None,
        )
    }

    /// The terminal admission of a SoFi position `advance_resolved` resolved:
    /// the position is admitted at the root the resolution selected with the
    /// leaves Core bound to that root, the vault heads it selected are
    /// recorded, and the unfenced head takes the trader balances that root
    /// holds — all in the one admission transaction, so the head and the
    /// admitted root cannot disagree about what this device holds. The vault
    /// heads are the advance's own, so a head and the position
    /// that chose it cannot disagree either. `held`, the claim C_q the
    /// position's root cell holds, is recorded in the same transaction, and
    /// with it `carry`, the carry record of a Realized position: its trade's
    /// own proof (SoFi Amendment S48). A Void position's is proven from its
    /// claim.
    pub(crate) fn admit_resolved_sofi_position(
        &self,
        advanced: &dsm::sofi::lineage::ResolvedAdvance,
        fulfillment_id: [u8; 32],
        operation_digest: &[u8; 32],
        leaves: &dsm::sofi::lineage::InstalledLeaves,
        storage_set_id: &[u8; 32],
        held: &[u8],
        carry: Option<&[u8]>,
    ) -> Result<(), DsmError> {
        if dsm::storage_cell::entry_digest(held) != advanced.root.claim_entry() {
            return Err(DsmError::invalid_operation(
                "admit: the resolved claim is not the claim Core accepted at the position",
            ));
        }
        let admitted = dsm::economic::lineage::AdmittedEconomicPosition::ResolvedSofi {
            economic_position: advanced.root.economic_position(),
            selected_root: advanced.root.economic_root(),
            fulfillment_id,
            claim_ref: advanced.claim.claim_ref(),
            claim_entry: advanced.root.claim_entry(),
        };
        self.admit(
            None,
            &admitted,
            advanced.root.economic_root(),
            operation_digest,
            leaves.rows(),
            storage_set_id,
            &[],
            advanced.vault_generations(),
            Some((&advanced.balances, held, carry)),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn admit(
        &self,
        // The root claim final at the position, for an admission that has one.
        registered: Option<&dsm::economic::register::RegisteredEconomicRoot>,
        admitted: &dsm::economic::lineage::AdmittedEconomicPosition,
        // The root the position holds, which the post-admit artifacts bind to.
        economic_root: [u8; 32],
        operation_digest: &[u8; 32],
        leaves: &[([u8; 32], [u8; 32], Vec<u8>)],
        storage_set_id: &[u8; 32],
        post_admit_artifacts: &[(String, Vec<u8>, &'static str)],
        vault_heads: &[dsm::sofi::validation::VaultPostState],
        // A resolved SoFi position: the balances its root holds, its claim C_q,
        // and a Realized one's carry.
        resolved: Option<(&dsm::sofi::lineage::ResolvedBalances, &[u8], Option<&[u8]>)>,
    ) -> Result<(), DsmError> {
        use crate::storage::client_db::{get_connection, update_bcr_device_head_with_conn};
        let economic_position = admitted.economic_position();
        let devid = self.device_info.device_id;
        let mut sm = self.state_machine.lock();
        let head = sm
            .device_head()
            .cloned()
            .ok_or_else(|| DsmError::storage("no head".to_string(), None::<std::io::Error>))?;
        // COMPARE-AND-ADMIT, under the state-machine lock: the head must still
        // carry exactly this admission. A stale admit writes nothing, so it can
        // neither clear a newer pending admission nor regress the admitted
        // coordinate.
        match head.pending_economic_admission() {
            Some(p)
                if p.economic_position == economic_position
                    && &p.operation_digest == operation_digest => {}
            other => {
                return Err(DsmError::invalid_operation(format!(
                    "admit: the head no longer carries the admission at position \
                     {economic_position} (it carries {}); refusing a stale admit",
                    other.map_or_else(|| "none".to_string(), |p| p.economic_position.to_string())
                )))
            }
        }
        // A staged payment is installed here and no earlier (DSM Amendment
        // A45; owner, 2026-12-07: "finalization installs an already
        // authorized state transition; it does not execute the operation
        // again"). Core installs the candidate the admission accepted, held to
        // the successor evidence the device signed and to the claim final at
        // the position, on the head as it now stands; the payment's receipt,
        // its EK signature and its send are built from that install.
        let staged = crate::storage::client_db::staged_advance::get(&devid).map_err(|e| {
            DsmError::storage(format!("admit staged payment: {e}"), None::<std::io::Error>)
        })?;
        let finalized = match staged {
            Some(staged) => {
                if staged.economic_position != economic_position
                    || &staged.operation_digest != operation_digest
                {
                    return Err(DsmError::invalid_operation(
                        "admit: the staged payment is another admission's",
                    ));
                }
                let registered = registered.ok_or_else(|| {
                    DsmError::invalid_operation(
                        "admit: a staged payment is installed only against the root claim final \
                         at its position",
                    )
                })?;
                let coords = *head
                    .pending_economic_admission()
                    .ok_or_else(|| DsmError::invalid_operation("admit: no admission on the head"))?
                    .accepted_coords()
                    .map_err(DsmError::invalid_operation)?;
                let successor = crate::sdk::economic_admission_flow::verified_frozen_successor(
                    &coords,
                    operation_digest,
                    &head.genesis_digest(),
                    &devid,
                    &crate::sdk::signing_authority::current_public_key()?,
                )?;
                let installed = sm.install_admitted_candidate(
                    registered,
                    &successor,
                    &staged.candidate,
                    &staged.deltas,
                )?;
                // A payment's send is built from the install; a burn sends
                // nothing.
                let send = match &staged.transfer {
                    Some(transfer) => Some((
                        crate::sdk::payment_finalization::finalized_send(
                            &installed, &staged, devid,
                        )?,
                        transfer.send.tx_id.clone(),
                    )),
                    None => None,
                };
                Some((installed.with_pending_economic_admission(None), send))
            }
            None => None,
        };
        let base = match &finalized {
            Some((installed, ..)) => installed.new_device_state.clone(),
            None => head,
        };
        let unfenced = match resolved {
            Some((balances, _, _)) => base.with_resolved_position(balances)?,
            None => base,
        }
        .with_pending_economic_admission(None);
        // Everything the admission makes durable, in one transaction: with a
        // staged payment, the install's own transaction (its chain state, its
        // head, its connected request) and the payment's whole send bundle,
        // so the payment, its send and its admission land together or not at
        // all. A crash before the commit leaves the payment staged as it was,
        // and the resume finalizes it afresh: nothing signed here exists
        // outside this transaction.
        let write = |tx: &rusqlite::Transaction<'_>| -> Result<(), DsmError> {
            if finalized.is_some() {
                crate::storage::client_db::staged_advance::delete_with_conn(tx, &devid).map_err(
                    |e| {
                        DsmError::storage(
                            format!("admit staged payment: {e}"),
                            None::<std::io::Error>,
                        )
                    },
                )?;
            }
            if let Some((_, Some((send, tx_id)))) = &finalized {
                crate::storage::client_db::commit_send_prerequisites_with_conn(
                    tx,
                    &send.sender_proposal,
                    &send.outbox_record,
                    &send.gate_id,
                    &send.ek_material.ek_pk,
                    &send.ek_material.ek_sk,
                    &send.ek_material.at_rest_key,
                    send.ek_material.is_init,
                    &send.extra_artifacts,
                )
                .map_err(|e| {
                    DsmError::storage(
                        format!("admit the payment's send: {e}"),
                        None::<std::io::Error>,
                    )
                })?;
                crate::storage::client_db::update_transaction_proof_data_with_conn(
                    tx,
                    tx_id,
                    &send.receipt_canonical_bytes,
                )
                .map_err(|e| {
                    DsmError::storage(
                        format!("admit the payment's receipt: {e}"),
                        None::<std::io::Error>,
                    )
                })?;
                // The receipt's message id, bound once to the intent the gate
                // was armed under: the delivery this debit authorizes.
                crate::storage::client_db::staged_advance::bind_payment_message_with_conn(
                    tx,
                    &send.gate_id,
                    &send.submission_id,
                )
                .map_err(|e| {
                    DsmError::storage(
                        format!("admit the payment's intent: {e}"),
                        None::<std::io::Error>,
                    )
                })?;
            }
            crate::storage::client_db::economic_lineage::record_admitted_with_conn(
                tx, admitted, leaves,
            )
            .map_err(|e| DsmError::storage(format!("admit record: {e}"), None::<std::io::Error>))?;
            // A resolved position's claim and a Realized one's carry land with its admission.
            if let Some((_, held, carry)) = resolved {
                crate::storage::client_db::economic_lineage::record_resolved_claim_with_conn(
                    tx,
                    economic_position,
                    held,
                    carry,
                )
                .map_err(|e| {
                    DsmError::storage(format!("admit resolved claim: {e}"), None::<std::io::Error>)
                })?;
            }
            // The record follows what Core's advance selected (MR-DSM-0331):
            // a contradicting record is replaced, and named.
            for post in vault_heads {
                if let Some(replaced) =
                    crate::storage::client_db::sofi_vault_head::record_resolved_with_conn(tx, post)
                        .map_err(|e| {
                            DsmError::storage(
                                format!("admit vault head: {e}"),
                                None::<std::io::Error>,
                            )
                        })?
                {
                    log::warn!("[sofi admit] {replaced}");
                }
            }
            crate::storage::client_db::economic_admission::clear_pending_admission_with_conn(
                tx, &devid,
            )
            .map_err(|e| DsmError::storage(format!("admit clear: {e}"), None::<std::io::Error>))?;
            update_bcr_device_head_with_conn(tx, &unfenced).map_err(|e| {
                DsmError::storage(format!("admit head: {e}"), None::<std::io::Error>)
            })?;
            // A held sender-outbox row becomes deliverable in THIS transaction
            // and no earlier: ECON_ADMITTED atomically releases the outbox.
            crate::storage::client_db::sender_outbox::promote_held_outbox_rows_with_conn(tx)
                .map_err(|e| {
                    DsmError::storage(format!("admit promote: {e}"), None::<std::io::Error>)
                })?;
            // Likewise the recipient's HELD B→A reply (carrying the release
            // address): the sender may only ever finalize on a release whose
            // admission is terminal, so the reply becomes deliverable
            // atomically with ECON_ADMITTED.
            crate::storage::client_db::recipient_receipt_fold::promote_held_replies_with_conn(tx)
                .map_err(|e| {
                DsmError::storage(
                    format!("admit promote replies: {e}"),
                    None::<std::io::Error>,
                )
            })?;
            // Post-admission artifacts (the RELEASE object): frozen in THIS
            // transaction and no earlier — the sweep may only ever publish a
            // release whose admission is terminal.
            for (key, payload, purpose) in post_admit_artifacts {
                crate::storage::client_db::frozen_publication_artifact::freeze_artifact_with_conn(
                    tx,
                    storage_set_id,
                    key,
                    payload,
                    &economic_root,
                    purpose,
                )
                .map_err(|e| {
                    DsmError::storage(format!("admit freeze {key}: {e}"), None::<std::io::Error>)
                })?;
            }
            Ok(())
        };
        match &finalized {
            Some((outcome, ..)) => Self::dual_write_advance_outcome_with_extra(
                outcome,
                Some(&|tx: &rusqlite::Transaction<'_>,
                       _: &dsm::types::device_state::AdvanceOutcome| {
                    write(tx)
                }),
            )?,
            None => {
                let binding = get_connection().map_err(|e| {
                    DsmError::storage(format!("admit: {e}"), None::<std::io::Error>)
                })?;
                let mut conn = binding.lock().unwrap_or_else(|p| p.into_inner());
                let tx = conn.transaction().map_err(|e| {
                    DsmError::storage(format!("admit tx: {e}"), None::<std::io::Error>)
                })?;
                write(&tx)?;
                tx.commit().map_err(|e| {
                    DsmError::storage(format!("admit commit: {e}"), None::<std::io::Error>)
                })?;
            }
        }
        // The head in memory is the head just made durable.
        sm.set_device_head(unfenced.clone());
        if finalized.is_some() {
            Self::reproject_committed_head(&unfenced);
        }
        Ok(())
    }

    /// A wallet restored from its phrase takes its own register's head as its
    /// admitted position (DSM Amendment A49): the head Core validated one hop,
    /// whose carry verified, its leaves (which recompute its root) as the leaf
    /// cache, and the balances they hold on the genesis head, in ONE
    /// transaction. A register holding no claim leaves the genesis head as it
    /// is. Refused unless this device holds its genesis head and nothing
    /// admitted.
    pub(crate) fn restore_admitted_head(
        &self,
        restored: Option<&crate::sdk::head_rows::RestoredHead>,
    ) -> Result<(), DsmError> {
        use crate::storage::client_db::{get_connection, update_bcr_device_head_with_conn};
        let storage = |what: &str, e: String| {
            DsmError::storage(format!("restore: {what}: {e}"), None::<std::io::Error>)
        };
        let Some(restored) = restored else {
            return Ok(());
        };
        let mut sm = self.state_machine.lock();
        let head = sm.device_head().cloned().ok_or_else(|| {
            DsmError::storage("restore: no head".to_string(), None::<std::io::Error>)
        })?;
        let admitted = crate::storage::client_db::economic_lineage::get_admitted()
            .map_err(|e| storage("the admitted position", e.to_string()))?;
        if admitted.is_some() {
            // A restore that stopped after this write and runs again finds the same head.
            if admitted.as_ref() == Some(&restored.admitted)
                && head.balances_snapshot() == restored.tree.balances()
            {
                return Ok(());
            }
            return Err(DsmError::invalid_operation(
                "restore: this device already admitted a position of its own",
            ));
        }
        let next = head.restored_from_register(&restored.tree)?;
        {
            let binding = get_connection().map_err(|e| storage("db", e.to_string()))?;
            let mut conn = binding
                .lock()
                .map_err(|poisoned| storage("db", poisoned.to_string()))?;
            let tx = conn
                .transaction()
                .map_err(|e| storage("tx", e.to_string()))?;
            record_restored_head(&tx, Some(restored))
                .map_err(|e| storage("the admitted head", e.to_string()))?;
            update_bcr_device_head_with_conn(&tx, &next)
                .map_err(|e| storage("the head", e.to_string()))?;
            tx.commit().map_err(|e| storage("commit", e.to_string()))?;
        }
        sm.set_device_head(next);
        Ok(())
    }

    /// A wallet restored from its phrase takes the latest backup it kept on the
    /// nodes (DSM Amendment A40) — its contacts, their chain state and the
    /// device head — only when that backup was taken at exactly the register
    /// position the restore established (`restored`, DSM Amendment A49), and
    /// its head holds exactly the balances the register holds there. The backup's tables, its head and the
    /// register's admitted position are written in ONE transaction. Refused,
    /// with nothing written, otherwise.
    pub(crate) fn restore_from_backup(
        &self,
        restored: Option<&crate::sdk::head_rows::RestoredHead>,
        body: &crate::sdk::wallet_backup_flow::Body,
    ) -> Result<(), DsmError> {
        use crate::storage::client_db::get_connection;
        let storage = |what: &str, e: String| {
            DsmError::storage(format!("restore: {what}: {e}"), None::<std::io::Error>)
        };
        let registered = restored.map(crate::sdk::head_rows::RestoredHead::coordinate);
        let no_balances = std::collections::BTreeMap::new();
        let balances = match restored {
            Some(restored) => restored.tree.balances(),
            None => &no_balances,
        };
        if body.admitted != registered {
            return Err(DsmError::invalid_operation(format!(
                "restore: the latest backup was taken at register position {:?}, and the \
                 register's head is at {:?}: the backup is not the wallet as it last stood",
                body.admitted.map(|(p, _)| p),
                registered.map(|(p, _)| p)
            )));
        }
        let mut sm = self.state_machine.lock();
        let current = sm.device_head().cloned().ok_or_else(|| {
            DsmError::storage("restore: no head".to_string(), None::<std::io::Error>)
        })?;
        // A head carrying an admission in flight (a staged payment's, among
        // them) is not replaced under it.
        if let Some(pending) = current.pending_economic_admission() {
            return Err(DsmError::invalid_operation(format!(
                "restore: this wallet's admission at {} is in flight",
                pending.economic_position
            )));
        }
        let head = crate::sdk::wallet_backup_flow::head_of(body, &current.devid())?;
        if head.genesis_digest() != current.genesis_digest() || head.devid() != current.devid() {
            return Err(DsmError::invalid_operation(
                "restore: the backup's head is another wallet's",
            ));
        }
        if head.balances_snapshot() != balances {
            return Err(DsmError::invalid_operation(
                "restore: the backup's head holds other balances than the register's head",
            ));
        }
        // Nothing in flight is installed. An offline account the head holds is
        // then advanced through the steps final at its origin cells, and is used
        // only when its counter and frontier are exactly its board's.
        if let Some(pending) = head.pending_economic_admission() {
            return Err(DsmError::invalid_operation(format!(
                "restore: the backup's head carries the admission at {} in flight",
                pending.economic_position
            )));
        }
        if crate::storage::client_db::economic_lineage::get_admitted()
            .map_err(|e| storage("the admitted position", e.to_string()))?
            .is_some()
        {
            return Err(DsmError::invalid_operation(
                "restore: this device already admitted a position of its own",
            ));
        }
        {
            let binding = get_connection().map_err(|e| storage("db", e.to_string()))?;
            let mut conn = binding
                .lock()
                .map_err(|poisoned| storage("db", poisoned.to_string()))?;
            let tx = conn
                .transaction()
                .map_err(|e| storage("tx", e.to_string()))?;
            crate::sdk::wallet_backup_flow::install(&tx, body)?;
            record_restored_head(&tx, restored)
                .map_err(|e| storage("the admitted head", e.to_string()))?;
            tx.commit().map_err(|e| storage("commit", e.to_string()))?;
        }
        sm.set_device_head(head);
        Ok(())
    }

    /// The offline account of `bundle` advanced by `hops`, the steps final at
    /// its origin cells after the account this head holds (DSM Amendment A40),
    /// and the steps kept as this account's own, for its next boundary to
    /// carry: one transaction. Core checks every step (`advanced_by_cells`).
    pub(crate) fn advance_offline_from_cells(
        &self,
        bundle: &[u8; 32],
        anchor: &dsm::types::offline_chain::ChainAnchor,
        hops: &[dsm::types::offline_chain::AccountHop],
    ) -> Result<(), DsmError> {
        use crate::storage::client_db::{get_connection, update_bcr_device_head_with_conn};
        let storage = |what: &str, e: String| {
            DsmError::storage(
                format!("offline restore: {what}: {e}"),
                None::<std::io::Error>,
            )
        };
        let mut sm = self.state_machine.lock();
        let head = sm
            .device_head()
            .cloned()
            .ok_or_else(|| storage("head", "none".to_string()))?;
        let next = head.advanced_by_cells(bundle, anchor, hops)?;
        {
            let binding = get_connection().map_err(|e| storage("db", e.to_string()))?;
            let mut conn = binding
                .lock()
                .map_err(|poisoned| storage("db", poisoned.to_string()))?;
            let tx = conn
                .transaction()
                .map_err(|e| storage("tx", e.to_string()))?;
            update_bcr_device_head_with_conn(&tx, &next)
                .map_err(|e| storage("head", e.to_string()))?;
            for hop in hops {
                crate::storage::client_db::offline_spends::record_own_offline_hop_in_tx(
                    &tx, bundle, hop,
                )
                .map_err(|e| storage("own step", e.to_string()))?;
            }
            tx.commit().map_err(|e| storage("commit", e.to_string()))?;
        }
        sm.set_device_head(next);
        Ok(())
    }

    /// The full seam: head + pending row + FROZEN EVIDENCE, one transaction.
    ///
    /// `artifacts` are `(object_key, exact payload bytes, purpose)` — every
    /// canonical input recovery needs to reproduce the admission evidence
    /// byte-identically. Freezing them here, in the same transaction as the
    /// value-bearing acceptance, is the durability invariant: a crash leaves
    /// either nothing, or a head + pending row + complete frozen evidence.
    /// Recovery re-signs NOTHING and asks the user for nothing.
    pub(crate) fn commit_advance_with_pending_admission_and_artifacts(
        outcome: &dsm::types::device_state::AdvanceOutcome,
        pending: &dsm::economic::admission::PendingEconomicAdmission,
        artifacts: &[(String, Vec<u8>, &'static str)],
        storage_set_id: &[u8; 32],
        // Additional same-transaction writer (send prerequisites, token
        // registry, ...) — chained AFTER the pending row + artifact freeze so
        // callers COMPOSE with the admission commit rather than replace it.
        also: Option<
            &dyn Fn(
                &rusqlite::Transaction<'_>,
                &dsm::types::device_state::AdvanceOutcome,
            ) -> Result<(), DsmError>,
        >,
    ) -> Result<(), DsmError> {
        let devid = outcome.new_device_state.devid();
        if !dsm::economic::admission::head_carries_admission(
            outcome.new_device_state.pending_economic_admission(),
            pending,
        ) {
            return Err(DsmError::invalid_operation(
                "commit_advance_with_pending_admission: the head being committed does not carry \
                 this admission — the durable head and the durable row would disagree about \
                 whether the device is fenced",
            ));
        }
        let pending = pending.clone();
        let bound_root = outcome.new_device_state.root();
        let set_id = *storage_set_id;
        let artifacts: Vec<(String, Vec<u8>, &'static str)> = artifacts.to_vec();
        Self::dual_write_advance_outcome_with_extra(
            outcome,
            Some(&move |tx: &rusqlite::Transaction<'_>,
                        o: &dsm::types::device_state::AdvanceOutcome| {
                Self::make_admission_durable_in_tx(
                    tx,
                    &devid,
                    &pending,
                    &artifacts,
                    &set_id,
                    &bound_root,
                )?;
                if let Some(also) = also {
                    also(tx, o)?;
                }
                Ok(())
            }),
        )
    }

    /// A payment staged with its admission, in ONE transaction: the
    /// admission's pending row and frozen evidence, the head carrying the
    /// admission (its balances and chain tips as they were), the candidate
    /// the admission accepted with its deltas, and the caller's writer, which
    /// adds the send's inputs. The staged payment is read back before the
    /// commit: one that could not be finalized is never staged. The head in
    /// memory then carries the admission and nothing of the payment.
    fn stage_with_pending_admission(
        sm: &mut StateMachine,
        outcome: &dsm::types::device_state::AdvanceOutcome,
        pending: &dsm::economic::admission::PendingEconomicAdmission,
        artifacts: &[(String, Vec<u8>, &'static str)],
        storage_set_id: &[u8; 32],
        deltas: &[dsm::types::device_state::BalanceDelta],
        also: Option<
            &dyn Fn(
                &rusqlite::Transaction<'_>,
                &dsm::types::device_state::AdvanceOutcome,
            ) -> Result<(), DsmError>,
        >,
    ) -> Result<(), DsmError> {
        use crate::storage::client_db::{get_connection, update_bcr_device_head_with_conn};
        let fenced = sm
            .device_head()
            .cloned()
            .ok_or_else(|| DsmError::state_machine("stage: no device head"))?
            .with_pending_economic_admission(Some(pending.clone()));
        let devid = fenced.devid();
        let storage = |what: &str, e: String| {
            DsmError::storage(format!("stage: {what}: {e}"), None::<std::io::Error>)
        };
        {
            let binding = get_connection().map_err(|e| storage("db", e.to_string()))?;
            let mut conn = binding
                .lock()
                .map_err(|poisoned| storage("db", poisoned.to_string()))?;
            let tx = conn
                .transaction()
                .map_err(|e| storage("tx", e.to_string()))?;
            Self::make_admission_durable_in_tx(
                &tx,
                &devid,
                pending,
                artifacts,
                storage_set_id,
                // The prepared successor's root: unique to this payment, so
                // its evidence is grouped with nothing else's.
                &outcome.new_device_state.root(),
            )?;
            update_bcr_device_head_with_conn(&tx, &fenced)
                .map_err(|e| storage("the head", e.to_string()))?;
            crate::storage::client_db::staged_advance::put_candidate_with_conn(
                &tx,
                &devid,
                pending.economic_position,
                &pending.operation_digest,
                &outcome.new_chain_state,
                deltas,
            )
            .map_err(|e| storage("the staged candidate", e.to_string()))?;
            if let Some(also) = also {
                also(&tx, outcome)?;
            }
            crate::storage::client_db::staged_advance::get_with_conn(&tx, &devid)
                .map_err(|e| storage("the staged payment", e.to_string()))?
                .ok_or_else(|| storage("the staged payment", "not written".to_string()))?;
            tx.commit().map_err(|e| storage("commit", e.to_string()))?;
        }
        sm.set_device_head(fenced);
        Ok(())
    }

    /// A staged payment whose position was lost, discarded (owner,
    /// 2026-12-07: "A definitively lost payment must leave the payer's
    /// balance unchanged ... and release the failed admission so later
    /// payments can proceed"). The head never carried the payment and its
    /// send was never built, so nothing of it is undone: in ONE transaction
    /// the admission's pending row, its frozen root claim for the position
    /// and the staged payment go, and the head stops carrying the admission.
    /// Answers the payment's wallet transaction id, or `None` when nothing is
    /// staged (an admission that is no payment) or the staged step sends
    /// nothing (a burn).
    pub(crate) fn discard_staged_payment(
        &self,
        pending: &dsm::economic::admission::PendingEconomicAdmission,
    ) -> Result<Option<String>, DsmError> {
        use crate::storage::client_db::{get_connection, update_bcr_device_head_with_conn};
        let storage = |what: &str, e: String| {
            DsmError::storage(format!("discard: {what}: {e}"), None::<std::io::Error>)
        };
        let mut sm = self.state_machine.lock();
        let head = sm
            .device_head()
            .cloned()
            .ok_or_else(|| DsmError::state_machine("discard: no device head"))?;
        let devid = head.devid();
        let Some(staged) = crate::storage::client_db::staged_advance::get(&devid)
            .map_err(|e| storage("the staged payment", e.to_string()))?
        else {
            return Ok(None);
        };
        // As at admit: the head carries this admission, by its position and
        // operation (its lifecycle moves forward in its row, not the head).
        let carried = head
            .pending_economic_admission()
            .map(|p| (p.economic_position, p.operation_digest));
        let this = (pending.economic_position, pending.operation_digest);
        if carried != Some(this) || (staged.economic_position, staged.operation_digest) != this {
            return Err(DsmError::invalid_operation(
                "discard: the head and the staged payment are not this admission's",
            ));
        }
        let unfenced = head.with_pending_economic_admission(None);
        {
            let binding = get_connection().map_err(|e| storage("db", e.to_string()))?;
            let mut conn = binding
                .lock()
                .map_err(|poisoned| storage("db", poisoned.to_string()))?;
            let tx = conn
                .transaction()
                .map_err(|e| storage("tx", e.to_string()))?;
            crate::storage::client_db::economic_admission::clear_pending_admission_with_conn(
                &tx, &devid,
            )
            .map_err(|e| storage("the pending admission", e.to_string()))?;
            crate::storage::client_db::economic_lineage::discard_frozen_root_claim_with_conn(
                &tx,
                pending.economic_position,
            )
            .map_err(|e| storage("the frozen root claim", e.to_string()))?;
            crate::storage::client_db::staged_advance::delete_with_conn(&tx, &devid)
                .map_err(|e| storage("the staged payment", e.to_string()))?;
            // A payment's send gate goes with it; a burn armed none.
            if let Some(transfer) = &staged.transfer {
                crate::storage::client_db::release_staged_gate_with_conn(
                    &tx,
                    &crate::sdk::payment_finalization::recipient_of(&staged)?,
                    &transfer.send.projection_parent,
                    &transfer.send.projection_target,
                )
                .map_err(|e| storage("the send gate", e.to_string()))?;
            }
            update_bcr_device_head_with_conn(&tx, &unfenced)
                .map_err(|e| storage("the head", e.to_string()))?;
            tx.commit().map_err(|e| storage("commit", e.to_string()))?;
        }
        sm.set_device_head(unfenced.clone());
        Self::reproject_committed_head(&unfenced);
        Ok(staged.transfer.map(|transfer| transfer.send.tx_id))
    }

    /// Inside the transaction that makes a local acceptance durable: re-assert
    /// the admitted predecessor the admission extends, write the pending row,
    /// and freeze the admission's evidence bound to `bound_root`. One
    /// implementation for every substrate.
    fn make_admission_durable_in_tx(
        tx: &rusqlite::Transaction<'_>,
        devid: &[u8; 32],
        pending: &dsm::economic::admission::PendingEconomicAdmission,
        artifacts: &[(String, Vec<u8>, &'static str)],
        set_id: &[u8; 32],
        bound_root: &[u8; 32],
    ) -> Result<(), DsmError> {
        // CAS re-assert of the admitted predecessor INSIDE the transaction
        // that makes local acceptance durable: the pre-lock check can go
        // stale only through this same serialized path, but the invariant is
        // cheap to restate and a violated restatement is corruption, not a
        // race.
        let admitted = crate::storage::client_db::economic_lineage::get_admitted_with_conn(tx)
            .map_err(|e| {
                DsmError::storage(
                    format!("admission predecessor CAS: {e}"),
                    None::<std::io::Error>,
                )
            })?;
        let (expect_pos, expect_root) =
            match admitted {
                Some(a) => {
                    // THE FENCE, on the commit that makes acceptance durable. It
                    // decides more than the equality below: for a resolved
                    // conditional predecessor it requires this descendant to be
                    // built on the root the route actually selected, and for an
                    // unresolved one it refuses outright.
                    dsm::sofi::lineage::descendant_fence(
                        a.predecessor_claim(),
                        &pending.pre_economic_root,
                    )
                    .map_err(|e| DsmError::invalid_operation(format!("admission commit: {e}")))?;
                    let v = dsm::economic::lineage::ValidatedEconomicRoot::
                    rehydrate_from_admitted_store(a)
                    .map_err(|e| DsmError::invalid_operation(format!("admission commit: {e}")))?;
                    (v.economic_position() + 1, v.economic_root())
                }
                None => (1, dsm::economic::tree::empty_economic_root()),
            };
        if pending.economic_position != expect_pos || pending.pre_economic_root != expect_root {
            return Err(DsmError::invalid_operation(
                "admission commit: the admitted predecessor changed under the admission — \
                 refusing to make a stale acceptance durable",
            ));
        }
        crate::storage::client_db::economic_admission::put_pending_admission_with_conn(
            tx, devid, pending,
        )
        .map_err(|e| {
            DsmError::storage(
                format!("commit pending economic admission: {e}"),
                None::<std::io::Error>,
            )
        })?;
        for (key, payload, purpose) in artifacts {
            crate::storage::client_db::frozen_publication_artifact::freeze_artifact_with_conn(
                tx, set_id, key, payload, bound_root, purpose,
            )
            .map_err(|e| {
                DsmError::storage(
                    format!("freeze admission evidence {key}: {e}"),
                    None::<std::io::Error>,
                )
            })?;
        }
        Ok(())
    }

    /// One offline boundary — a load or an unload of the offline account of
    /// `bundle` — taken by Core and made a durable local acceptance of its
    /// economic admission, all under the head lock.
    ///
    /// Core takes the boundary from the head (`cross_offline_boundary`);
    /// `prepare` builds the admission from exactly that boundary — its
    /// prepared admission, acceptance coordinates and evidence — and the head
    /// that carries the admission, the pending row and the frozen evidence
    /// commit in ONE transaction. Either the boundary never happened, or it
    /// and everything needed to finish its admission exist durably. A head
    /// already fenced by another admission takes no boundary.
    pub(crate) fn admitted_boundary(
        &self,
        bundle: &[u8; 32],
        moved: OfflineMove,
        signed: BoardSigned,
        prepare: impl FnOnce(
            &dsm::types::device_state::OfflineBoundaryOutcome,
        ) -> Result<
            (
                dsm::economic::admission::PendingEconomicAdmission,
                dsm::economic::admission::AcceptedAdmissionCoords,
                Vec<(String, Vec<u8>, &'static str)>,
            ),
            DsmError,
        >,
        storage_set_id: &[u8; 32],
    ) -> Result<
        (
            dsm::types::device_state::OfflineBoundaryOutcome,
            dsm::economic::admission::PendingEconomicAdmission,
        ),
        DsmError,
    > {
        let mut sm = self.state_machine.lock();
        let head = sm.device_head().ok_or_else(|| {
            DsmError::state_machine("offline boundary: DeviceState not initialized (genesis first)")
        })?;
        if let Some(pending) = head.pending_economic_admission() {
            return Err(DsmError::invalid_operation(format!(
                "offline boundary: the admission at position {} is still pending — finish it \
                 before moving value across the offline boundary",
                pending.economic_position
            )));
        }
        let outcome = head.cross_offline_boundary(
            bundle,
            moved.kind,
            &moved.asset,
            moved.amount,
            signed.next_frontier,
        )?;
        // The board signed the boundary over the device roots it previewed: the head must still
        // stand where it did, or the board's signature is of another boundary.
        if (outcome.pre_device_root, outcome.post_device_root) != signed.roots {
            return Err(DsmError::invalid_operation(
                "offline boundary: the head moved after the board signed the boundary",
            ));
        }
        let (prepared, coords, artifacts) = prepare(&outcome)?;
        let pending = prepared
            .into_locally_accepted(coords)
            .map_err(DsmError::invalid_operation)?;
        let new_head = outcome
            .new_device_state
            .clone()
            .with_pending_economic_admission(Some(pending.clone()));
        let devid = new_head.devid();
        let bound_root = new_head.root();
        {
            let binding = crate::storage::client_db::get_connection().map_err(|e| {
                DsmError::storage(format!("offline boundary: {e}"), None::<std::io::Error>)
            })?;
            let mut conn = binding.lock().map_err(|e| {
                DsmError::storage(
                    format!("offline boundary: the database lock is poisoned: {e}"),
                    None::<std::io::Error>,
                )
            })?;
            let tx = conn.transaction().map_err(|e| {
                DsmError::storage(format!("offline boundary tx: {e}"), None::<std::io::Error>)
            })?;
            Self::make_admission_durable_in_tx(
                &tx,
                &devid,
                &pending,
                &artifacts,
                storage_set_id,
                &bound_root,
            )?;
            crate::storage::client_db::update_bcr_device_head_with_conn(&tx, &new_head).map_err(
                |e| {
                    DsmError::storage(
                        format!("offline boundary: persist device head: {e}"),
                        None::<std::io::Error>,
                    )
                },
            )?;
            // Durable now: the board's signature of it is no longer pending.
            crate::storage::client_db::offline_spends::clear_boundary_signing_in_tx(&tx, bundle)
                .map_err(|e| {
                    DsmError::storage(
                        format!("offline boundary: the boundary being signed: {e}"),
                        None::<std::io::Error>,
                    )
                })?;
            // The boundary's body carries every step since the last boundary: they are
            // exposed with it, and the next chain starts from the account it leaves.
            crate::storage::client_db::offline_spends::expose_own_offline_hops_in_tx(&tx, bundle)
                .map_err(|e| {
                DsmError::storage(
                    format!("offline boundary: expose the steps it carries: {e}"),
                    None::<std::io::Error>,
                )
            })?;
            // What this device's contacts are told of once the boundary is admitted: durable
            // with the boundary, so a process that stops here owes the notices still.
            crate::storage::client_db::offline_boundary_notices::record_own_boundary_in_tx(
                &tx,
                pending.economic_position,
            )
            .map_err(|e| {
                DsmError::storage(
                    format!("offline boundary: record it for its contacts: {e}"),
                    None::<std::io::Error>,
                )
            })?;
            tx.commit().map_err(|e| {
                DsmError::storage(
                    format!("offline boundary: commit: {e}"),
                    None::<std::io::Error>,
                )
            })?;
        }
        sm.set_device_head(new_head.clone());
        drop(sm);
        Self::reproject_committed_head(&new_head);
        Ok((outcome, pending))
    }

    /// Take a settlement of value received offline (SA-91) as Core takes it:
    /// the head credited by the payment `receipt` records
    /// (`RealizedHead::settle_offline_receipt`), with its prepared admission, and
    /// that head, the pending row, the frozen evidence and the receipt's settled
    /// mark commit in ONE transaction. A head already fenced by another admission
    /// takes no settlement.
    pub(crate) fn admitted_settlement(
        &self,
        receipt: &crate::storage::client_db::offline_receipts::PendingOfflineReceipt,
        next_frontier: [u8; 32],
        signed_roots: ([u8; 32], [u8; 32]),
        release: &[u8],
        prepare: impl FnOnce() -> Result<
            (
                dsm::economic::admission::PendingEconomicAdmission,
                dsm::economic::admission::AcceptedAdmissionCoords,
                Vec<(String, Vec<u8>, &'static str)>,
            ),
            DsmError,
        >,
        storage_set_id: &[u8; 32],
    ) -> Result<dsm::economic::admission::PendingEconomicAdmission, DsmError> {
        let mut sm = self.state_machine.lock();
        let head = sm.device_head().ok_or_else(|| {
            DsmError::state_machine("offline settlement: DeviceState not initialized")
        })?;
        if let Some(pending) = head.pending_economic_admission() {
            return Err(DsmError::invalid_operation(format!(
                "offline settlement: the admission at position {} is still pending — finish it \
                 first",
                pending.economic_position
            )));
        }
        // The unload of the payment received (owner, 2026-11-07): out of what this device's own
        // offline account holds received, into its online balance.
        // Its board signed the unload over the device roots it previewed (DSM Amendment A39):
        // the head must still stand where it did.
        let settled = head.settle_offline_receipt(
            &receipt.receiver_bundle,
            &receipt.asset,
            receipt.amount,
            next_frontier,
        )?;
        if (settled.pre_device_root, settled.post_device_root) != signed_roots {
            return Err(DsmError::invalid_operation(
                "offline settlement: the head moved after the board signed the unload",
            ));
        }
        let settle_hop = dsm::types::offline_chain::AccountHop::Settle(
            dsm::types::offline_chain::SettleHop::new(
                release,
                settled.witness.clone(),
                receipt.asset,
                receipt.amount,
                dsm::economic::offline_boundary::settlement_id(
                    &head.genesis_digest(),
                    &head.devid(),
                    &receipt.payer_genesis,
                    &receipt.payer_device,
                    &receipt.release_message,
                ),
            )?,
        );
        let settled = settled.new_device_state;
        let (prepared, coords, artifacts) = prepare()?;
        let pending = prepared
            .into_locally_accepted(coords)
            .map_err(DsmError::invalid_operation)?;
        let new_head = settled.with_pending_economic_admission(Some(pending.clone()));
        let devid = new_head.devid();
        let bound_root = new_head.root();
        {
            let storage = |what: &str, e: &dyn std::fmt::Display| {
                DsmError::storage(
                    format!("offline settlement: {what}: {e}"),
                    None::<std::io::Error>,
                )
            };
            let binding = crate::storage::client_db::get_connection()
                .map_err(|e| storage("the store", &e))?;
            let mut conn = binding
                .lock()
                .map_err(|e| storage("the database lock is poisoned", &e))?;
            let tx = conn.transaction().map_err(|e| storage("tx", &e))?;
            Self::make_admission_durable_in_tx(
                &tx,
                &devid,
                &pending,
                &artifacts,
                storage_set_id,
                &bound_root,
            )?;
            crate::storage::client_db::update_bcr_device_head_with_conn(&tx, &new_head)
                .map_err(|e| storage("persist device head", &e))?;
            crate::storage::client_db::offline_receipts::settle_offline_receipt_in_tx(
                &tx,
                &receipt.release_message,
                pending.economic_position,
            )
            .map_err(|e| storage("the receipt settled", &e))?;
            // The account's next boundary carries this unload in its ancestry.
            crate::storage::client_db::offline_spends::record_own_offline_hop_in_tx(
                &tx,
                &receipt.receiver_bundle,
                &settle_hop,
            )
            .map_err(|e| storage("the unload, for the account's next boundary", &e))?;
            // Durable now: the board's signature of it is no longer pending.
            crate::storage::client_db::offline_spends::clear_boundary_signing_in_tx(
                &tx,
                &receipt.receiver_bundle,
            )
            .map_err(|e| storage("the unload being signed", &e))?;
            tx.commit().map_err(|e| storage("commit", &e))?;
        }
        sm.set_device_head(new_head.clone());
        drop(sm);
        Self::reproject_committed_head(&new_head);
        Ok(pending)
    }

    fn dual_write_advance_outcome_with_extra(
        outcome: &dsm::types::device_state::AdvanceOutcome,
        in_tx_extra: Option<
            &dyn Fn(
                &rusqlite::Transaction<'_>,
                &dsm::types::device_state::AdvanceOutcome,
            ) -> Result<(), DsmError>,
        >,
    ) -> Result<(), DsmError> {
        use crate::storage::client_db::{
            get_connection, store_bcr_chain_state_with_conn, update_bcr_device_head_with_conn,
        };
        let devid = outcome.new_device_state.devid();

        let binding = get_connection().map_err(|e| {
            DsmError::storage(
                format!("dual-write: get_connection failed: {e}"),
                None::<std::io::Error>,
            )
        })?;
        let mut conn = binding.lock().unwrap_or_else(|poisoned| {
            log::warn!("[CoreSDK] dual-write: DB lock poisoned, recovering");
            poisoned.into_inner()
        });

        let tx = conn.transaction().map_err(|e| {
            DsmError::storage(
                format!("dual-write: begin transaction failed: {e}"),
                None::<std::io::Error>,
            )
        })?;

        store_bcr_chain_state_with_conn(&tx, &devid, &outcome.new_chain_state, false).map_err(
            |e| {
                DsmError::storage(
                    format!("dual-write: store_bcr_chain_state failed: {e}"),
                    None::<std::io::Error>,
                )
            },
        )?;
        update_bcr_device_head_with_conn(&tx, &outcome.new_device_state).map_err(|e| {
            DsmError::storage(
                format!("dual-write: update_bcr_device_head failed: {e}"),
                None::<std::io::Error>,
            )
        })?;
        // A connected application's request this task is carrying out is
        // bound to the advance in this same transaction (SA-60).
        crate::sdk::connect::operations::bind_in_tx(&tx, outcome)?;
        // caller-injected full-state-consumption work (nonce consumption +
        // canonical apply record for the incoming-transfer apply). Same tx — an
        // Err here rolls back the state persistence too.
        if let Some(extra) = in_tx_extra {
            extra(&tx, outcome)?;
        }
        tx.commit().map_err(|e| {
            DsmError::storage(
                format!("dual-write: commit failed: {e}"),
                None::<std::io::Error>,
            )
        })?;
        Ok(())
    }

    /// Explicit head-cache write for genesis.
    ///
    /// Genesis has no `AdvanceOutcome` (no relationships exist yet), but the
    /// `bcr_device_heads` cache needs a row so restore / reader paths can
    /// locate the device. The `genesis_hash` argument is the canonical
    /// `G_A` digest from the genesis state — it populates `DeviceState.genesis`
    /// and is also used as the legacy SMT-root anchor for the
    /// initial head so `verify_state` checks against the genesis hash work
    /// before any relationship advance has fired.
    ///
    /// `genesis` is set UNCONDITIONALLY, on both branches. It used to be written
    /// only by the constructor in the `unwrap_or_else`, so a pre-existing head
    /// kept whatever root it was built with — and that is the branch genesis
    /// install always takes, because `StateMachine::set_state` materialises a
    /// head (with a `[0u8; 32]` genesis) before this runs. The result was a
    /// persisted head whose authority root was zeros while `AppState` held the
    /// correct `v3.g`, and every reader of `genesis_digest()` compared against
    /// zeros. Honouring the contract on both branches is the fix; nothing
    /// downstream is taught to tolerate a zero root.
    fn write_genesis_device_head(&self, genesis_hash: [u8; 32]) -> Result<(), DsmError> {
        use crate::storage::client_db::update_bcr_device_head;
        // A head already installed is this device's lineage: genesis under the
        // same `G` has nothing to write, and under another `G` it would rewrite
        // the device's identity, which no transition does (MR-DSM-0243).
        if let Some(existing) = self.device_head() {
            if existing.genesis_digest() == genesis_hash {
                return Ok(());
            }
            return Err(DsmError::invalid_operation(format!(
                "genesis install: this device already holds a head under genesis {}",
                crate::util::text_id::encode_base32_crockford(&existing.genesis_digest())
            )));
        }
        let head = dsm::types::device_state::DeviceState::genesis_head(
            genesis_hash,
            self.device_info.device_id,
            self.device_info.public_key.clone(),
        );
        update_bcr_device_head(&head).map_err(|e| {
            DsmError::storage(
                format!("genesis head-cache write failed: {e}"),
                None::<std::io::Error>,
            )
        })?;
        // Install it IN MEMORY as well. `StateMachine::set_state` no longer
        // manufactures a head (it does not know `G` and must not invent one), so
        // this is now the only thing that gives the state machine a head at
        // genesis — and callers read `device_head()` straight after install.
        // Creating it here is the point: this function has the canonical root.
        self.state_machine.lock().set_device_head(head);
        Ok(())
    }

    /// Initialize CoreSDK with an explicit device identity (preferred for wallet/runtime use).
    ///
    /// Passing the canonical device_id here ensures that token/accounting paths which rely on
    /// `State.device_info` use the caller's real device identifier. This keeps token balances,
    /// mint/transfer senders, and storage keys aligned with the active wallet device.
    pub fn new_with_device(device_info: DeviceInfo) -> Result<Self, DsmError> {
        log::info!(
            "Initializing CoreSDK (strict/proto-only/clockless) for device {}",
            crate::util::text_id::encode_base32_crockford(&device_info.device_id)
        );
        // Policies are registered from their committed bytes as tokens are
        // created and adopted (`register_policy_bytes`) and rehydrated from
        // the durable store on a miss. ERA's is pre-rooted in Core and
        // answered from its own bytes (SoFi Amendment S11).
        let policy_system = TokenPolicySystem::new();

        let state_machine = Mutex::new(StateMachine::new());

        Self::restore_latest_archived_state(&state_machine, &device_info.device_id)?;

        Ok(Self {
            state_machine,
            device_info,
            policy_system,
            anchor_appliance: Mutex::new(None),
        })
    }

    /// Hold this device's admission handler: a handler that creates an
    /// economic admission holds it from before it creates the admission until
    /// it returns, and the sync leaves the device's pending admission to it
    /// meanwhile.
    pub(crate) fn admission_handler(&self) -> AdmissionHandler {
        *running_admission_handlers()
            .entry(self.device_info.device_id)
            .or_insert(0) += 1;
        AdmissionHandler {
            device_id: self.device_info.device_id,
        }
    }

    /// Whether a handler that creates an economic admission is running for
    /// this device: while one is, the device's pending admission is its own.
    pub(crate) fn admission_handler_running(&self) -> bool {
        running_admission_handlers().contains_key(&self.device_info.device_id)
    }

    pub fn get_device_identity(&self) -> DeviceInfo {
        self.device_info.clone()
    }

    /// Sign a dsm `Operation` in-place using the device's SPHINCS+ secret key.
    /// Uses `with_cleared_signature()` / `to_bytes()` for the canonical payload.
    /// Returns the operation with the signature field populated.
    ///
    pub fn sign_operation_sphincs(
        &self,
        mut operation: DsmOperation,
    ) -> Result<DsmOperation, DsmError> {
        let sk = crate::sdk::signing_authority::current_secret_key()?;

        let cleared = operation.with_cleared_signature();
        let payload = cleared.to_bytes();
        let sig = dsm::crypto::sphincs::sphincs_sign(&sk, &payload).map_err(|e| {
            DsmError::crypto(
                format!("Failed to sign operation: {e}"),
                None::<std::io::Error>,
            )
        })?;

        // Set the signature on the operation
        match &mut operation {
            DsmOperation::Transfer { signature, .. }
            | DsmOperation::CreateToken { signature, .. }
            | DsmOperation::AdoptToken { signature, .. }
            | DsmOperation::Lock { signature, .. }
            | DsmOperation::Unlock { signature, .. }
            | DsmOperation::LockToken { signature, .. }
            | DsmOperation::UnlockToken { signature, .. }
            | DsmOperation::Generic { signature, .. }
            | DsmOperation::DlvCreate { signature, .. }
            | DsmOperation::DlvUnlock { signature, .. }
            | DsmOperation::DlvClaim { signature, .. }
            | DsmOperation::DlvInvalidate { signature, .. } => {
                *signature = sig;
            }
            // FAIL, never return unsigned. This arm used to `log::warn!` and hand back
            // the operation with an empty signature and an `Ok`, so a caller that asked
            // to sign a value-moving operation got a success it had no reason to doubt
            // and an operation no verifier would accept. `DlvSettle` and `DlvOwnerApply`
            // fell through here — both are `EgressAsset::Asset` — and the unsigned
            // result was committed into the canonical root, where it cannot be
            // retro-signed because the signature is inside `compute_chain_tip`.
            other => {
                return Err(DsmError::invalid_operation(format!(
                    "sign_operation_sphincs: {} carries no signature field",
                    other.get_operation_type()
                )));
            }
        }

        Ok(operation)
    }

    /// Current tip state (fail-closed if none).
    ///
    /// Returns a compatibility `State` view derived from the canonical
    /// `DeviceState`. Prefer `device_head()` for new code.
    pub fn get_current_state(&self) -> Result<State, DsmError> {
        // Delegate to StateMachine::current_state. The canonical DeviceState head
        // is the single source of truth: the compat `State` is always synthesized
        // from the head's SMT root + balances, with no override that could shadow
        // it. Pre-genesis paths return None which we surface as an explicit error.
        let sm = self.state_machine.lock();
        sm.current_state()
            .ok_or_else(|| DsmError::state_machine("No current state available"))
    }

    /// Refresh the in-memory canonical tip from the latest archived sparse-replay
    /// snapshot for this device.
    pub fn restore_latest_archived_state_for_device(&self) -> Result<(), DsmError> {
        Self::restore_latest_archived_state(&self.state_machine, &self.device_info.device_id)
    }

    /// Deterministic transition (binary payloads only)
    pub fn execute_transition(&self, operation: Operation) -> Result<State, DsmError> {
        let (op_type, data, message) = match operation {
            Operation::Transfer {
                token_id,
                recipient,
                amount,
            } => {
                if token_id.is_empty() || recipient.is_empty() || amount == 0 {
                    return Err(DsmError::invalid_operation(
                        "Transfer: invalid token/recipient/amount",
                    ));
                }
                let payload = [
                    &b"xfer"[..],
                    token_id.as_slice(),
                    recipient.as_slice(),
                    &u64_le(amount),
                ]
                .concat();
                (b"transfer".to_vec(), payload, "Transfer".to_string())
            }
            Operation::CreateIdentity { device_id } => {
                if device_id.is_empty() {
                    return Err(DsmError::invalid_operation(
                        "CreateIdentity: empty device_id",
                    ));
                }
                let payload = [&b"cid"[..], device_id.as_slice()].concat();
                (
                    b"create_identity".to_vec(),
                    payload,
                    "Create identity".to_string(),
                )
            }
            Operation::Generic {
                operation_type,
                data,
                message,
            } => {
                if operation_type.is_empty() {
                    return Err(DsmError::invalid_operation("Generic: empty operation_type"));
                }
                (operation_type.into_bytes(), data, message)
            }
        };

        let mut dsm_op = DsmOperation::Generic {
            operation_type: op_type,
            data,
            message,
            signature: vec![],
        };

        dsm_op = self.sign_operation_sphincs(dsm_op)?;

        // Route through relationship path with self-loop for generic ops
        let dev_id = self.get_current_state()?.device_info.device_id;
        let rel_key = dsm::core::bilateral_transaction_manager::compute_smt_key(&dev_id, &dev_id);
        let (state, _) = self.execute_on_relationship(rel_key, dev_id, dsm_op, &[])?;
        Ok(state)
    }

    /// Read access to the policy system, for tests that need to ask the
    /// enforcer directly whether it can see a token's policy.
    pub fn policy_system_ref(&self) -> &dsm::core::token::policy::TokenPolicySystem {
        &self.policy_system
    }

    /// Install the durable-storage resolver the policy enforcer consults when
    /// its process-local index misses. See
    /// `AppRouterImpl::install_policy_resolver` for why a miss must not be
    /// read as absence.
    pub fn set_policy_resolver(&self, resolver: dsm::core::token::policy::PolicyResolver) {
        self.policy_system.set_policy_resolver(resolver);
    }

    /// Register the policy these exact `TokenPolicyV3` bytes are with the
    /// enforcer, and answer its commitment: Core recomputes the commitment
    /// from the bytes and derives the enforcer's view from what the blob
    /// says. Must run before any balance-changing operation names the
    /// commitment.
    pub fn register_policy_bytes(&self, bytes: &[u8]) -> Result<[u8; 32], DsmError> {
        self.policy_system.register_policy(bytes)
    }

    /// What the supply cap is evaluated against: the amount the operation
    /// names. The circulating supply is derived where the chain is reachable
    /// (`enforce_policy_for_operation`), never here.
    fn insert_supply_witness(context: &mut HashMap<String, Vec<u8>>, amount: u64) {
        use dsm::core::token::policy::policy_enforcement::witness_keys;
        context.insert(
            witness_keys::AMOUNT.to_string(),
            amount.to_le_bytes().to_vec(),
        );
    }

    /// What the enforcer evaluates for `operation`: the commitment of the
    /// policy the operation names, the operation type, and what the supply
    /// cap is evaluated against. `None` for an operation no token policy
    /// gates. A token operation that names no commitment cannot be evaluated
    /// against a committed policy and is refused (§9.1: every token
    /// operation carries its `policy_commit`).
    fn build_token_policy_context(
        operation: &dsm::types::operations::Operation,
    ) -> Result<Option<([u8; 32], String, HashMap<String, Vec<u8>>)>, DsmError> {
        let mut context = HashMap::new();
        match operation {
            DsmOperation::Transfer { policy_commit, .. } => {
                Ok(Some((*policy_commit, "transfer".to_string(), context)))
            }
            DsmOperation::Burn {
                amount,
                policy_commit,
                ..
            } => {
                // Whether the holder may burn is the policy's burn flag,
                // expressed as its operation restriction (SoFi §54).
                Self::insert_supply_witness(&mut context, amount.value());
                Ok(Some((*policy_commit, "burn".to_string(), context)))
            }
            // Creation is gated by the token's own policy: the supply cap and
            // the operation restriction; who may create is the creator the
            // policy names (SoFi Amendment S8), checked at the genesis release.
            DsmOperation::CreateToken {
                initial_supply,
                policy_commit,
                ..
            } => {
                Self::insert_supply_witness(&mut context, initial_supply.value());
                Ok(Some((*policy_commit, "create_token".to_string(), context)))
            }
            DsmOperation::Lock { .. }
            | DsmOperation::Unlock { .. }
            | DsmOperation::LockToken { .. }
            | DsmOperation::UnlockToken { .. } => Err(DsmError::invalid_operation(
                "Policy enforcement rejected: a lock operation names no policy commitment, so \
                 no committed policy can be evaluated for it (§9.1)",
            )),
            _ => Ok(None),
        }
    }

    /// Whether the policy committed at the commitment `operation` names
    /// permits it. A creation's supply cap is evaluated against the
    /// circulating supply Core folds over the chain history loaded HERE,
    /// where the chain is reachable, never in the pure context builder.
    pub(crate) fn enforce_policy_for_operation(
        &self,
        operation: &dsm::types::operations::Operation,
    ) -> Result<(), DsmError> {
        use dsm::core::token::policy::policy_enforcement::{circulating_supply, witness_keys};
        let Some((policy_commit, op_type, mut context)) =
            Self::build_token_policy_context(operation)?
        else {
            return Ok(());
        };
        if context.contains_key(witness_keys::AMOUNT) {
            // Core folds the supply over this device's canonical chain
            // history. Absent, not zero, when the history is incomplete — the
            // enforcer refuses a capped creation it cannot evaluate.
            let states =
                crate::storage::client_db::get_bcr_chain_states(&self.device_info.device_id);
            if let Err(e) = &states {
                log::warn!("[supply] chain history unreadable, so no supply figure: {e}");
            }
            if let Some(circulating) = circulating_supply(
                &policy_commit,
                states
                    .as_ref()
                    .map(|states| states.iter().map(|state| &state.operation)),
            ) {
                context.insert(
                    witness_keys::CIRCULATING.to_string(),
                    circulating.to_le_bytes().to_vec(),
                );
            }
        }

        let result = if tokio::runtime::Handle::try_current().is_ok() {
            let policy_system = self.policy_system.clone();
            let op_type_for_thread = op_type.clone();
            let context_for_thread = context.clone();
            let join_res = std::thread::spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .map_err(|e| {
                        DsmError::internal(
                            format!("Failed to build runtime for policy enforcement: {e}"),
                            None::<std::convert::Infallible>,
                        )
                    })?;
                rt.block_on(async {
                    policy_system
                        .enforce_policy(&policy_commit, &op_type_for_thread, &context_for_thread)
                        .await
                })
            })
            .join();

            match join_res {
                Ok(res) => res?,
                Err(_) => {
                    return Err(DsmError::internal(
                        "Failed to join policy enforcement thread",
                        None::<std::convert::Infallible>,
                    ));
                }
            }
        } else {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| {
                    DsmError::internal(
                        format!("Failed to build runtime for policy enforcement: {e}"),
                        None::<std::convert::Infallible>,
                    )
                })?;

            rt.block_on(async {
                self.policy_system
                    .enforce_policy(&policy_commit, &op_type, &context)
                    .await
            })?
        };

        if !result.allowed {
            return Err(DsmError::policy_violation(
                crate::util::text_id::encode_base32_crockford(&policy_commit),
                result.reason,
                None::<std::convert::Infallible>,
            ));
        }

        Ok(())
    }

    /// Execute a DSM operation on a specific relationship chain.
    ///
    /// Returns `(State, AdvanceOutcome)` where the `State` is a compatibility
    /// view derived from the AdvanceOutcome's DeviceState + chain state. The
    /// `State` will be removed once all downstream readers migrate to
    /// `DeviceState`.
    /// Ordinary advance (no offline-account spend).
    pub fn execute_on_relationship(
        &self,
        rel_key: [u8; 32],
        counterparty_devid: [u8; 32],
        operation: dsm::types::operations::Operation,
        deltas: &[dsm::types::device_state::BalanceDelta],
    ) -> Result<(State, dsm::types::device_state::AdvanceOutcome), DsmError> {
        self.execute_on_relationship_inner(
            rel_key,
            counterparty_devid,
            operation,
            deltas,
            None,
            None,
            None,
            None,
        )
    }

    /// An offline bilateral step's advance. `before_commit` runs on the
    /// prepared advance under the state-machine lock, before its transaction
    /// opens (the receiver signs its receipt there, from the advance that
    /// commits); `settle` writes the step's other effects (its relationship
    /// tip, projection and history) inside the transaction that commits the
    /// head, so the head and the relationship commit together or not at all.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_offline_step(
        &self,
        rel_key: [u8; 32],
        counterparty_devid: [u8; 32],
        operation: dsm::types::operations::Operation,
        deltas: &[dsm::types::device_state::BalanceDelta],
        offline: Option<dsm::types::device_state::OfflineMove>,
        before_commit: Option<
            &dyn Fn(&dsm::types::device_state::AdvanceOutcome) -> Result<(), DsmError>,
        >,
        settle: &dyn Fn(
            &rusqlite::Transaction<'_>,
            &dsm::types::device_state::AdvanceOutcome,
        ) -> Result<(), DsmError>,
    ) -> Result<dsm::types::device_state::AdvanceOutcome, DsmError> {
        self.execute_on_relationship_inner(
            rel_key,
            counterparty_devid,
            operation,
            deltas,
            offline,
            Some(settle),
            before_commit,
            None,
        )
        .map(|(_state, outcome)| outcome)
    }

    /// A staged advance with an economic admission riding the SAME advance
    /// (see [`AdmissionPlan`]).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn execute_on_relationship_staged_with_admission<A>(
        &self,
        rel_key: [u8; 32],
        counterparty_devid: [u8; 32],
        operation: dsm::types::operations::Operation,
        deltas: &[dsm::types::device_state::BalanceDelta],
        build_artifacts: impl FnOnce(&dsm::types::device_state::AdvanceOutcome) -> Result<A, DsmError>,
        write_extra: impl Fn(
            &rusqlite::Transaction<'_>,
            &dsm::types::device_state::AdvanceOutcome,
            &A,
        ) -> Result<(), DsmError>,
        admission: Option<AdmissionPlan<'_>>,
    ) -> Result<StagedAdvance<A>, DsmError> {
        self.execute_on_relationship_staged_inner(
            rel_key,
            counterparty_devid,
            operation,
            deltas,
            build_artifacts,
            write_extra,
            admission,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn execute_on_relationship_staged_inner<A>(
        &self,
        rel_key: [u8; 32],
        counterparty_devid: [u8; 32],
        operation: dsm::types::operations::Operation,
        deltas: &[dsm::types::device_state::BalanceDelta],
        build_artifacts: impl FnOnce(&dsm::types::device_state::AdvanceOutcome) -> Result<A, DsmError>,
        write_extra: impl Fn(
            &rusqlite::Transaction<'_>,
            &dsm::types::device_state::AdvanceOutcome,
            &A,
        ) -> Result<(), DsmError>,
        admission: Option<AdmissionPlan<'_>>,
    ) -> Result<StagedAdvance<A>, DsmError> {
        // Artifacts are built once in `pre_write` (outside the transaction, so
        // signing may read the DB) and shared with the in-tx writer through a
        // cell. The in-tx closure NEVER rebuilds them — retries and the durable
        // record must carry byte-identical bytes.
        let built: std::cell::RefCell<Option<A>> = std::cell::RefCell::new(None);
        let builder: std::cell::RefCell<Option<_>> = std::cell::RefCell::new(Some(build_artifacts));

        let pre = |outcome: &dsm::types::device_state::AdvanceOutcome| -> Result<(), DsmError> {
            let f = builder.borrow_mut().take().ok_or_else(|| {
                DsmError::internal(
                    "staged advance: artifact builder already consumed",
                    None::<std::convert::Infallible>,
                )
            })?;
            *built.borrow_mut() = Some(f(outcome)?);
            Ok(())
        };

        let write = |tx: &rusqlite::Transaction<'_>,
                     outcome: &dsm::types::device_state::AdvanceOutcome|
         -> Result<(), DsmError> {
            let guard = built.borrow();
            let artifacts = guard.as_ref().ok_or_else(|| {
                DsmError::internal(
                    "staged advance: artifacts missing at write time",
                    None::<std::convert::Infallible>,
                )
            })?;
            write_extra(tx, outcome, artifacts)
        };

        let (state, outcome) = self.execute_on_relationship_inner(
            rel_key,
            counterparty_devid,
            operation,
            deltas,
            None,
            Some(&write),
            Some(&pre),
            admission,
        )?;

        let artifacts = built.borrow_mut().take().ok_or_else(|| {
            DsmError::internal(
                "staged advance committed without artifacts",
                None::<std::convert::Infallible>,
            )
        })?;
        Ok(StagedAdvance {
            state,
            outcome,
            artifacts,
        })
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn execute_on_relationship_guarded(
        &self,
        rel_key: [u8; 32],
        counterparty_devid: [u8; 32],
        operation: dsm::types::operations::Operation,
        deltas: &[dsm::types::device_state::BalanceDelta],
        in_tx_extra: Option<
            &dyn Fn(
                &rusqlite::Transaction<'_>,
                &dsm::types::device_state::AdvanceOutcome,
            ) -> Result<(), DsmError>,
        >,
        admission: Option<AdmissionPlan<'_>>,
    ) -> Result<(State, dsm::types::device_state::AdvanceOutcome), DsmError> {
        self.execute_on_relationship_inner(
            rel_key,
            counterparty_devid,
            operation,
            deltas,
            None,
            in_tx_extra,
            None,
            admission,
        )
    }

    /// Re-project every balance the just-committed `head` carries into
    /// `balance_projections` — the rows `balance.list` renders from.
    ///
    /// The projection IS the head's cache (`client_db::tokens`), so it must be
    /// brought level with the head at the commit chokepoint, not at the next
    /// startup sweep. Operations that carry their debits inside the operation
    /// rather than in a caller-supplied delta list are exactly why: a funded
    /// vault creation once left the owner's wallet showing its pre-vault
    /// balances on hardware (2026-09-13).
    /// Best-effort by design: the head is already durable when this runs, so a
    /// failure here is a stale cache the startup reconcile repairs, never a
    /// lost transition.
    fn reproject_committed_head(head: &dsm::types::device_state::DeviceState) {
        match client_db::reconcile_projections_with_head(head) {
            Ok((0, _)) => {}
            Ok((rebuilt, checked)) => log::info!(
                "[projection] {rebuilt}/{checked} balance row(s) re-projected from the committed head"
            ),
            Err(e) => log::warn!(
                "[projection] re-projection from the committed head failed (cache stale until the startup sweep): {e}"
            ),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn execute_on_relationship_inner(
        &self,
        rel_key: [u8; 32],
        counterparty_devid: [u8; 32],
        operation: dsm::types::operations::Operation,
        deltas: &[dsm::types::device_state::BalanceDelta],
        offline: Option<dsm::types::device_state::OfflineMove>,
        in_tx_extra: Option<
            &dyn Fn(
                &rusqlite::Transaction<'_>,
                &dsm::types::device_state::AdvanceOutcome,
            ) -> Result<(), DsmError>,
        >,
        // staged advance: runs AFTER the pure prepare and BEFORE the
        // durable write opens its transaction. This is the only window in
        // which a caller may do work that itself touches the database (e.g.
        // per-step EK signing, which reads cert heads) — inside the write
        // transaction the global connection mutex is held and re-entry
        // deadlocks. An Err here aborts before anything is persisted.
        pre_write: Option<
            &dyn Fn(&dsm::types::device_state::AdvanceOutcome) -> Result<(), DsmError>,
        >,
        // The economic admission riding this advance, if the operation is an
        // admitted economic write. See [`AdmissionPlan`].
        admission: Option<AdmissionPlan<'_>>,
    ) -> Result<(State, dsm::types::device_state::AdvanceOutcome), DsmError> {
        // Phase 0 fail-closed recovery gate (spec condition R3): block
        // owner-initiated value egress while identity recovery is in progress.
        // `is_value_egress` is an exhaustive classifier (dsm core), so value
        // ingress (Receive) and identity/recovery operations still advance,
        // and any new Operation variant must be consciously classified. This is
        // the canonical state-advance chokepoint, so it covers bilateral
        // transfers, token ops, and DLV ops in one place.
        // Recovery egress gate (spec R3).
        let mut sm = self.state_machine.lock();

        // Authoritative fail-closed egress gate UNDER the state-machine lock, so
        // the decision is atomic with the commit below. This closes the
        // check-before-lock TOCTOU where two concurrent egress ops could both
        // pass before either committed.
        if let Some(reason) = value_egress_refusal(&operation) {
            return Err(DsmError::invalid_operation(reason));
        }
        // A staged payment's relationship takes no other step until its
        // candidate is installed or discarded (DSM Amendment A45): the
        // candidate extends the relationship's tip as it was staged, and an
        // admission final at its position must be installable. The head says
        // which relationship that is: an accepted successor whose parent is
        // still a relationship's tip is one not installed yet. Every other
        // relationship steps as it did.
        if let Some(head) = sm.device_head() {
            if let Some(pending) = head.pending_economic_admission() {
                if let Ok(coords) = pending.accepted_coords() {
                    if let Some((parent, _)) = coords.substrate.successor() {
                        if head.chain_tip(&rel_key) == Some(parent) {
                            return Err(DsmError::invalid_operation(format!(
                                "advance: the payment at economic position {} is staged on this \
                                 relationship until its position is final or lost — this step \
                                 waits for it",
                                pending.economic_position
                            )));
                        }
                    }
                }
            }
        }

        // Enforce the token's committed policy on the operation that will
        // advance state, under the lock: registration alone gates nothing.
        if sm.device_head().is_none() {
            return Err(DsmError::state_machine(
                "no device head to execute an operation on",
            ));
        }
        self.enforce_policy_for_operation(&operation)?;
        // ── Admission serialization, UNDER the state-machine lock ──────────
        // A new admission atomically refuses an existing pending one and
        // CAS-checks the admitted predecessor it extends. A route-level
        // "resume first" cannot be the guard: two relationships can race
        // before either takes this lock; THIS is the serialization boundary.
        let admission = match admission {
            Some(plan) => {
                if sm
                    .device_head()
                    .and_then(|h| h.pending_economic_admission().cloned())
                    .is_some()
                {
                    return Err(DsmError::invalid_operation(
                        "advance: an economic admission is already pending — finish or resume \
                         it before starting another; positions are write-once and never \
                         overwritten",
                    ));
                }
                let admitted = crate::storage::client_db::economic_lineage::get_admitted()
                    .map_err(|e| {
                        DsmError::storage(
                            format!("admission predecessor read: {e}"),
                            None::<std::io::Error>,
                        )
                    })?;
                let (expected_position, expected_root) = match admitted {
                    Some(a) => {
                        // Same fence, on the advance that stages the plan.
                        dsm::sofi::lineage::descendant_fence(
                            a.predecessor_claim(),
                            &plan.prepared.pre_economic_root,
                        )
                        .map_err(|e| DsmError::invalid_operation(format!("advance: {e}")))?;
                        let v = dsm::economic::lineage::ValidatedEconomicRoot::
                            rehydrate_from_admitted_store(a)
                            .map_err(|e| DsmError::invalid_operation(format!("advance: {e}")))?;
                        (v.economic_position() + 1, v.economic_root())
                    }
                    None => (1, dsm::economic::tree::empty_economic_root()),
                };
                if plan.prepared.economic_position != expected_position
                    || plan.prepared.pre_economic_root != expected_root
                {
                    return Err(DsmError::invalid_operation(format!(
                        "advance: admission does not extend the admitted coordinate (expected \
                         position {expected_position}) — rebuild from the current admitted \
                         state rather than a stale snapshot",
                    )));
                }
                Some(plan)
            }
            None => None,
        };
        if let Some(plan) = &admission {
            sm.attach_pending_economic_admission(Some(plan.prepared.clone()));
        }
        let commit_mode = match &admission {
            Some(plan) => plan.commit,
            None => AdmissionCommit::WithAdvance,
        };
        // A staged payment keeps its deltas beside its candidate.
        let staged_deltas = match commit_mode {
            AdmissionCommit::WhenFinal => Some(deltas.to_vec()),
            AdmissionCommit::WithAdvance => None,
        };
        // Whether this advance attached an admission of its own: only that is
        // rolled off on an error. An advance with no plan can run while the
        // head carries another one's admission (a SoFi fulfillment, an online
        // step awaiting finality: the fence lets a bearer step through), and
        // clearing it on that advance's failure let the next admission take the
        // same position (SA-90).
        let attached_here = admission.is_some();
        // From here to commit, every error path must roll the attach off —
        // one restore point via the closure below, not scattered clears.
        // The admission, when there is one, travels with the storage set it
        // was built for.
        let admission_result = (|| -> Result<
            (
                dsm::types::device_state::AdvanceOutcome,
                Option<(dsm::economic::admission::PendingEconomicAdmission, [u8; 32])>,
                Vec<(String, Vec<u8>, &'static str)>,
            ),
            DsmError,
        > {

        // Phase 4.1 fail-closed pattern (§4.3 acceptance, §6.1 single-writer):
        //   1. PREPARE — derive the AdvanceOutcome (pure; no head mutation).
        //   2. WRITE  — persist `bcr_chain_states` + `bcr_device_heads` in one
        //      SQLite transaction. If this fails, the in-memory head is
        //      unchanged and the operation is observable as never-happened.
        //   3. COMMIT — install the new head only after persistence succeeded.
        // The `sm` lock is held across all three steps, so the prepare/write/
        // commit sequence is atomic with respect to other advances.
        let outcome = sm.prepare_advance_relationship(
            rel_key,
            counterparty_devid,
            operation,
            deltas,
            offline, // Some(..) moves the value through an offline account instead of the online balance
        )?;
        // The sender's signed A-side pair is deliberately NOT compared against
        // this device's own lineage here — see the doc comment on
        // `execute_on_relationship_guarded` for why such a comparison can never
        // hold between two honest devices. The local advance is authoritative
        // for the local lineage; A-side authority is enforced upstream in
        // `apply_incoming_transfer_full_state`.
        // The accepted-state index is bumped ATOMICALLY inside this transaction
        // — a frontier-changing transition can never persist without
        // the capsule being marked dirty. `in_tx_extra` (nonce consumption +
        // canonical apply record on the incoming-transfer path) runs in the SAME
        // transaction (full-state consumption).
        // Staged artifact build (signing, envelope construction) — outside the
        // write transaction, so DB reads here cannot deadlock. Failing now
        // means nothing was persisted and nothing became deliverable.
        if let Some(pre) = pre_write {
            pre(&outcome)?;
        }
            match admission {
                Some(plan) => {
                    let (coords, artifacts) = (plan.build)(&outcome)?;
                    let accepted = plan
                        .prepared
                        .into_locally_accepted(coords)
                        .map_err(|e| DsmError::invalid_operation(e.to_string()))?;
                    let outcome = outcome.with_pending_economic_admission(Some(accepted.clone()));
                    *plan.accepted_out = Some(accepted.clone());
                    Ok((outcome, Some((accepted, plan.storage_set_id)), artifacts))
                }
                None => Ok((outcome, None, Vec::new())),
            }
        })();
        let (outcome, accepted, artifacts) = match admission_result {
            Ok(v) => v,
            Err(e) => {
                // Roll off this advance's own attach (None — the pre-attach
                // check proved nothing was pending). One it did not make stays.
                if attached_here {
                    sm.attach_pending_economic_admission(None);
                }
                return Err(e);
            }
        };
        let commit_result = match (&accepted, staged_deltas) {
            // A payment: the admission is made pending and the candidate
            // staged; the head moves no balance or chain until the position
            // is final.
            (Some((accepted, set_id)), Some(deltas)) => Self::stage_with_pending_admission(
                &mut sm,
                &outcome,
                accepted,
                &artifacts,
                set_id,
                &deltas,
                in_tx_extra,
            ),
            // The caller's in-tx writer (send prerequisites / token registry /
            // canonical apply) COMPOSES with the admission commit via `also`.
            (Some((accepted, set_id)), None) => {
                Self::commit_advance_with_pending_admission_and_artifacts(
                    &outcome,
                    accepted,
                    &artifacts,
                    set_id,
                    in_tx_extra,
                )
                .map(|()| {
                    sm.commit_advance(&outcome);
                    Self::reproject_committed_head(&outcome.new_device_state);
                })
            }
            (None, _) => {
                Self::dual_write_advance_outcome_with_extra(&outcome, in_tx_extra).map(|()| {
                    sm.commit_advance(&outcome);
                    Self::reproject_committed_head(&outcome.new_device_state);
                })
            }
        };
        if let Err(e) = commit_result {
            if accepted.is_some() {
                sm.attach_pending_economic_admission(None);
            }
            return Err(e);
        }

        let balances_head = match commit_mode {
            AdmissionCommit::WhenFinal => sm
                .device_head()
                .cloned()
                .ok_or_else(|| DsmError::state_machine("advance: no device head after staging"))?,
            AdmissionCommit::WithAdvance => outcome.new_device_state.clone(),
        };
        // Build a compatibility State view from the outcome for callers that
        // still read State fields. This is a derived view, not the source of
        // truth — DeviceState IS the truth.
        let compat_state = {
            let cs = &outcome.new_chain_state;
            let mut s = State {
                hash: cs.compute_chain_tip(),
                prev_state_hash: cs.embedded_parent,
                entropy: cs.entropy.clone(),
                operation: cs.operation.clone(),
                device_info: dsm::types::state_types::DeviceInfo::new(
                    outcome.new_device_state.devid(),
                    outcome.new_device_state.public_key().to_vec(),
                ),
                ..State::default()
            };
            // Sync balances from DeviceState → legacy HashMap<String, Balance>
            // through the SAME shared helper the state machine's projection
            // uses, so the two views cannot drift. An unnameable balance is
            // omitted rather than surfaced under a `{prefix}|?` placeholder.
            // A staged payment's balances are the head's, which its step has
            // not moved: the debit is the admit's, once the position is final.
            let public_key = outcome.new_device_state.public_key();
            for (pc, val) in balances_head.balances_snapshot() {
                let Some(key) = dsm::core::token::canonical_balance_key_for_commit(pc, public_key)
                else {
                    continue;
                };
                s.token_balances.insert(
                    key,
                    dsm::types::token_types::Balance::from_state(*val, s.hash),
                );
            }
            s
        };

        Ok((compat_state, outcome))
    }

    /// Establish the relationship with `counterparty_devid` on this device's
    /// head: its leaf enters the tree at `h_0` (§26), a root advance that
    /// moves no value, persisted before it is installed. Every step on the
    /// relationship then extends a leaf the device committed. A relationship
    /// already established stays as it is.
    pub fn establish_relationship(&self, counterparty_devid: [u8; 32]) -> Result<(), DsmError> {
        let mut sm = self.state_machine.lock();
        let next = {
            let head = sm.device_head().ok_or_else(|| {
                DsmError::state_machine(
                    "establish_relationship: DeviceState not initialized (genesis first)",
                )
            })?;
            let rel_key = dsm::core::bilateral_transaction_manager::compute_smt_key(
                &head.devid(),
                &counterparty_devid,
            );
            if head.chain_tip(&rel_key).is_some() {
                return Ok(());
            }
            head.establish_relationship(counterparty_devid)?
        };
        crate::storage::client_db::update_bcr_device_head(&next).map_err(|e| {
            DsmError::storage(
                format!("establish_relationship: persist device head failed: {e}"),
                None::<std::io::Error>,
            )
        })?;
        sm.set_device_head(next);
        Ok(())
    }

    /// For tests: the relationship with `counterparty_devid` established on
    /// this device alone, its leaf at `h_0` and its ESTABLISH step applied
    /// (`DeviceState::relationship_established_by_fixture`), persisted before
    /// it is installed as [`Self::establish_relationship`] persists. Production
    /// establishes through the step both devices sign (DSM Amendment A33).
    #[cfg(test)]
    pub(crate) fn relationship_established_by_fixture(
        &self,
        counterparty_devid: [u8; 32],
    ) -> Result<(), DsmError> {
        let mut sm = self.state_machine.lock();
        let next = sm
            .device_head()
            .ok_or_else(|| {
                DsmError::state_machine(
                    "relationship_established_by_fixture: DeviceState not initialized",
                )
            })?
            .relationship_established_by_fixture(counterparty_devid)?;
        crate::storage::client_db::update_bcr_device_head(&next).map_err(|e| {
            DsmError::storage(
                format!("relationship_established_by_fixture: persist device head failed: {e}"),
                None::<std::io::Error>,
            )
        })?;
        sm.set_device_head(next);
        Ok(())
    }

    /// Where the relationship with `counterparty_devid` stands on this
    /// device's chain (DSM Amendment A33), or `None` when this device holds
    /// no leaf for it.
    pub fn relationship_lifecycle(
        &self,
        counterparty_devid: [u8; 32],
    ) -> Option<dsm::core::relationship_lifecycle::RelationshipLifecycle> {
        let sm = self.state_machine.lock();
        let head = sm.device_head()?;
        let rel_key = dsm::core::bilateral_transaction_manager::compute_smt_key(
            &head.devid(),
            &counterparty_devid,
        );
        head.relationship_lifecycle(&rel_key)
    }
}

/// A counterparty's lifecycle step as the ingestion boundary verified it
/// (Amendment A33): the signed operation, the exact bytes SIG A covers, and
/// the receipt's signed pair and transition entropy.
pub struct IncomingLifecycleStep<'a> {
    pub op: dsm::types::operations::Operation,
    pub tx_id: &'a crate::types::identifiers::TransactionId,
    pub sender_device_id: &'a str,
    pub canonical_operation_bytes: &'a [u8],
    pub signed_parent_tip: [u8; 32],
    pub signed_child_tip: [u8; 32],
    pub sender_transition_entropy: [u8; 32],
}

impl CoreSDK {
    /// Apply a counterparty's lifecycle step (DSM Amendment A33: ESTABLISH or
    /// TERMINATE) on this device's chain for the relationship, staged as a
    /// transfer is (`apply_incoming_transfer_staged`): the signed parent must
    /// be the pinned head of the sender, the signed child its successor under
    /// the signed operation; the apply identity, the nonce (the operation's
    /// own digest: a step is applied once), the sender's canonical head and
    /// the acceptance all commit in ONE transaction. Nothing economic: the
    /// step moves no value, so no admission, no deltas, no release.
    pub fn apply_incoming_lifecycle_step_staged<A>(
        &self,
        incoming: IncomingLifecycleStep<'_>,
        build_acceptance: impl FnOnce(
            &dsm::types::device_state::AdvanceOutcome,
            ([u8; 32], [u8; 32]),
        ) -> Result<A, DsmError>,
        write_acceptance: impl Fn(
            &rusqlite::Transaction<'_>,
            &dsm::types::device_state::AdvanceOutcome,
            &A,
        ) -> Result<(), DsmError>,
    ) -> Result<crate::sdk::apply_outcome::ApplyOutcome, DsmError> {
        use crate::sdk::apply_outcome::ApplyOutcome;
        use crate::storage::client_db::{
            self as cdb, CanonicalApplyInsertOutcome, CanonicalApplyLookup, CanonicalApplyRecord,
        };
        use dsm::core::relationship_lifecycle::{lifecycle_step_of, LifecycleStep};
        let IncomingLifecycleStep {
            op,
            tx_id,
            sender_device_id,
            canonical_operation_bytes,
            signed_parent_tip,
            signed_child_tip,
            sender_transition_entropy,
        } = incoming;

        if canonical_operation_bytes.is_empty() {
            return Err(DsmError::invalid_operation(
                "apply_incoming_lifecycle_step: empty canonical operation bytes",
            ));
        }
        let local_device_id_bytes = crate::sdk::app_state::AppState::get_device_id()
            .ok_or_else(|| DsmError::state_machine("missing local device_id (AppState)"))?;
        let local_arr = <[u8; 32]>::try_from(local_device_id_bytes.as_slice())
            .map_err(|e| DsmError::state_machine(format!("local device_id: {e}")))?;
        let sender_id_bytes = crate::util::text_id::decode_base32_crockford(sender_device_id)
            .ok_or_else(|| DsmError::invalid_operation("sender_device_id not valid base32"))?;
        let sender_arr = <[u8; 32]>::try_from(sender_id_bytes.as_slice()).map_err(|e| {
            DsmError::invalid_operation(format!(
                "apply_incoming_lifecycle_step: sender_device_id must decode to 32 bytes: {e}"
            ))
        })?;
        // The step names this device, by the sender.
        let step = lifecycle_step_of(&op)?.ok_or_else(|| {
            DsmError::invalid_operation(
                "apply_incoming_lifecycle_step: the operation is not a lifecycle step",
            )
        })?;
        let names_this_device = match step {
            LifecycleStep::Establish { counterparty, .. } => counterparty == local_arr,
            LifecycleStep::Terminate { from, to } => from == sender_arr && to == local_arr,
        };
        if !names_this_device {
            return Err(DsmError::invalid_operation(
                "apply_incoming_lifecycle_step: the step is not addressed to this device by its \
                 sender",
            ));
        }

        let rel_key =
            dsm::core::bilateral_transaction_manager::compute_smt_key(&local_arr, &sender_arr);
        let parent_tip = signed_parent_tip;
        let child_tip = signed_child_tip;
        let precommit_digest = dsm::core::bilateral_transaction_manager::compute_precommit(
            &parent_tip,
            canonical_operation_bytes,
            &sender_transition_entropy,
        )?;
        let operation_digest = cdb::canonical_apply_operation_digest(canonical_operation_bytes);
        // A lifecycle step carries no nonce: it is applied once by its own
        // digest, spent in this relationship as a transfer's nonce is.
        let nonce: Vec<u8> = operation_digest.to_vec();
        let nonce_hash = cdb::relationship_nonce_hash(&rel_key, &nonce);
        let canonical_apply_id = cdb::compute_canonical_apply_id(
            &rel_key,
            &parent_tip,
            &child_tip,
            &precommit_digest,
            &operation_digest,
            &sender_arr,
            &local_arr,
            &nonce_hash,
        );

        match cdb::lookup_canonical_apply_status(
            &canonical_apply_id,
            &rel_key,
            &parent_tip,
            &nonce_hash,
        )
        .map_err(|e| {
            DsmError::internal(
                format!("canonical apply lookup failed: {e}"),
                None::<std::convert::Infallible>,
            )
        })? {
            CanonicalApplyLookup::Duplicate(record) => {
                return Ok(ApplyOutcome::AlreadyAppliedSameOperation { record: *record });
            }
            CanonicalApplyLookup::Conflict => {
                return Ok(ApplyOutcome::Conflict {
                    reason: "a different operation identity already consumed this (relationship, \
                             parent) or step"
                        .to_string(),
                });
            }
            CanonicalApplyLookup::Fresh => {}
        }

        let init_tip = dsm::core::bilateral_transaction_manager::initial_chain_tip_from_device_ids(
            &local_arr,
            &sender_arr,
        );
        let pinned_a_head = match cdb::pinned_counterparty_a_head(&rel_key).map_err(|e| {
            DsmError::internal(
                format!("A-side head pin failed: {e}"),
                None::<std::convert::Infallible>,
            )
        })? {
            Some(pinned) => pinned,
            // No row is a fresh relationship: its one tip both sides derive.
            None => init_tip,
        };
        if parent_tip != pinned_a_head {
            return Ok(ApplyOutcome::Conflict {
                reason: format!(
                    "signed parent ({}..) is not the pinned counterparty A-side head ({}..) — \
                     stale, replayed, or forked sender lineage",
                    crate::util::text_id::encode_base32_crockford(&parent_tip[..4]),
                    crate::util::text_id::encode_base32_crockford(&pinned_a_head[..4]),
                ),
            });
        }
        let expected_child = successor_child_tip(
            &rel_key,
            &parent_tip,
            &local_arr,
            &op.to_bytes(),
            &sender_transition_entropy,
        );
        if child_tip != expected_child {
            return Ok(ApplyOutcome::Conflict {
                reason: format!(
                    "signed child ({}..) is not the successor of the signed parent under the \
                     signed operation and the carried transition entropy ({}..)",
                    crate::util::text_id::encode_base32_crockford(&child_tip[..4]),
                    crate::util::text_id::encode_base32_crockford(&expected_child[..4]),
                ),
            });
        }

        let tx_id_str = String::from_utf8_lossy(tx_id.as_bytes()).into_owned();
        let record_for = |outcome: &dsm::types::device_state::AdvanceOutcome| {
            let (applied_parent_tip_b, applied_child_tip_b) = outcome.relationship_pair();
            CanonicalApplyRecord {
                relationship_key: rel_key,
                parent_tip,
                child_tip,
                precommit_digest,
                operation_digest,
                sender_device: sender_arr,
                recipient_device: local_arr,
                nonce_hash,
                applied_parent_root_b: outcome.parent_r_a,
                applied_child_root_b: outcome.child_r_a,
                applied_parent_tip_b,
                applied_child_tip_b,
            }
        };
        let build = |outcome: &dsm::types::device_state::AdvanceOutcome| -> Result<A, DsmError> {
            build_acceptance(outcome, outcome.relationship_pair())
        };
        let in_tx_extra = {
            let nonce = nonce.clone();
            let tx_id_str = tx_id_str.clone();
            move |tx: &rusqlite::Transaction<'_>,
                  outcome: &dsm::types::device_state::AdvanceOutcome,
                  artifacts: &A|
                  -> Result<(), DsmError> {
                let spent = cdb::is_nonce_spent_with_conn(tx, &rel_key, &nonce).map_err(|e| {
                    DsmError::internal(
                        format!("in-tx step check failed: {e}"),
                        None::<std::convert::Infallible>,
                    )
                })?;
                if spent {
                    return Err(DsmError::invalid_operation(
                        "full-state apply race: the step was applied concurrently (fail closed)",
                    ));
                }
                cdb::mark_nonce_spent_with_conn(tx, &rel_key, &nonce, &tx_id_str, &sender_arr, 0)
                    .map_err(|e| {
                    DsmError::internal(
                        format!("in-tx step consume failed: {e}"),
                        None::<std::convert::Infallible>,
                    )
                })?;
                let record = record_for(outcome);
                match cdb::insert_canonical_apply_identity_with_conn(tx, &record).map_err(|e| {
                    DsmError::internal(
                        format!("in-tx canonical apply insert failed: {e}"),
                        None::<std::convert::Infallible>,
                    )
                })? {
                    CanonicalApplyInsertOutcome::Inserted => {}
                    CanonicalApplyInsertOutcome::DuplicateSameOperation(_)
                    | CanonicalApplyInsertOutcome::Conflict => {
                        return Err(DsmError::invalid_operation(
                            "full-state apply race: canonical apply identity inserted \
                             concurrently (fail closed)",
                        ))
                    }
                }
                match cdb::cas_advance_counterparty_canonical_head_with_conn(
                    tx,
                    &rel_key,
                    &sender_arr,
                    &parent_tip,
                    &child_tip,
                    &canonical_apply_id,
                    &init_tip,
                )
                .map_err(|e| {
                    DsmError::internal(
                        format!("in-tx counterparty canonical head CAS failed: {e}"),
                        None::<std::convert::Infallible>,
                    )
                })? {
                    cdb::CasCanonicalHeadOutcome::Advanced
                    | cdb::CasCanonicalHeadOutcome::GenesisInit
                    | cdb::CasCanonicalHeadOutcome::AlreadyAtTarget => {}
                    cdb::CasCanonicalHeadOutcome::Conflict { current } => {
                        return Err(DsmError::internal(
                            format!(
                                "counterparty canonical head moved during apply (now {}..) — \
                                 nothing committed; retry",
                                match current {
                                    Some(c) =>
                                        crate::util::text_id::encode_base32_crockford(&c[..4]),
                                    None => "none".to_string(),
                                }
                            ),
                            None::<std::convert::Infallible>,
                        ))
                    }
                }
                write_acceptance(tx, outcome, artifacts)
            }
        };

        let exec = self.execute_on_relationship_staged_with_admission(
            rel_key,
            sender_arr,
            op,
            &[],
            build,
            in_tx_extra,
            None,
        );
        match exec {
            Ok(staged) => {
                let record = record_for(&staged.outcome);
                log::info!(
                    "[apply_lifecycle_step] ✅ applied {step:?} tx={tx_id_str} (single full-state tx)"
                );
                Ok(ApplyOutcome::Applied {
                    record,
                    advance: Box::new(staged.outcome),
                })
            }
            Err(e) => match cdb::get_canonical_apply_identity_by_id(&canonical_apply_id) {
                Ok(Some(record)) => Ok(ApplyOutcome::AlreadyAppliedSameOperation { record }),
                _ => {
                    let msg = e.to_string();
                    if msg.contains("apply parent validation failed")
                        || msg.contains("apply child validation failed")
                        || msg.contains("full-state apply race")
                    {
                        Ok(ApplyOutcome::Conflict { reason: msg })
                    } else {
                        Err(e)
                    }
                }
            },
        }
    }

    /// The allocation of `asset` in the offline account of the enrolled anchor bundle `B`, if the
    /// account is open and holds one.
    pub fn offline_cash_balance(&self, anchor_bundle_b: [u8; 32], asset: [u8; 32]) -> Option<u64> {
        let sm = self.state_machine.lock();
        sm.device_head()?
            .offline_allocation(&anchor_bundle_b, &asset)
    }

    /// The pin of the anchor attached in this process, checked to be
    /// provisioned for this device; `None` while none is attached.
    pub(crate) fn attached_anchor_pin(&self) -> Option<crate::anchor::AnchorPin> {
        self.anchor_appliance
            .lock()
            .as_ref()
            .map(|attached| attached.pin.clone())
    }

    /// The offline allocation of `asset` under the bundle of the appliance
    /// attached in this process: `None` while none has been attached, before
    /// genesis, or while no account is open under its bundle, and `Some(0)`
    /// when the open account holds none of `asset`. The account is keyed by
    /// the appliance's bundle, which only the appliance states, so a device
    /// that has not attached one cannot say what it holds offline: that is
    /// unknown, not zero.
    pub fn offline_allocation_of(&self, asset: &[u8; 32]) -> Option<u64> {
        let bundle = self
            .anchor_appliance
            .lock()
            .as_ref()
            .map(|attached| attached.pin.bundle)?;
        let sm = self.state_machine.lock();
        let account = sm.device_head()?.offline_account(&bundle)?;
        // An open account keeps an entry only for an asset it holds some of: no entry is none of
        // it, which is known, not unknown. What it holds is the sum of its entries for the asset.
        Some(account.allocations().get(asset).into_iter().sum())
    }

    /// Get the canonical DeviceState head (§2.2 SMT root).
    pub fn device_head(&self) -> Option<dsm::types::device_state::RealizedHead> {
        self.state_machine.lock().device_head().cloned()
    }

    /// Prepare-only view of the canonical [`AdvanceOutcome`] for an advance
    /// that hasn't committed yet.
    ///
    /// Used by the BLE sender in `send_bilateral_confirm` to build the
    /// stitched receipt with the real post-advance SMT roots + proofs
    /// *before* the sender advances canonical state — the canonical commit
    /// happens when the anchor commits, in `commit_released_bearer_step`, via
    /// `execute_on_relationship_for_bilateral`, which re-runs prepare and
    /// then commits. Identical inputs → identical outcome, so the simulated
    /// receipt is byte-exact with the eventual canonical advance.
    #[allow(clippy::too_many_arguments)]
    pub fn simulate_advance_for_confirm(
        &self,
        rel_key: [u8; 32],
        counterparty_devid: [u8; 32],
        operation: dsm::types::operations::Operation,
        deltas: &[dsm::types::device_state::BalanceDelta],
        offline: Option<dsm::types::device_state::OfflineMove>,
    ) -> Result<dsm::types::device_state::AdvanceOutcome, DsmError> {
        let sm = self.state_machine.lock();
        sm.prepare_advance_relationship(rel_key, counterparty_devid, operation, deltas, offline)
    }

    /// Read device-level balance for a token by its 32-byte CPTA policy_commit.
    /// This reads from DeviceState directly (no string-key projection).
    pub fn get_device_balance(&self, policy_commit: &[u8; 32]) -> u64 {
        self.state_machine
            .lock()
            .device_head()
            .map(|ds| ds.balance(policy_commit))
            .unwrap_or(0)
    }

    /// Read the device's SMT root (canonical head identity per §2.2).
    pub fn device_smt_root(&self) -> Option<[u8; 32]> {
        self.state_machine.lock().device_head().map(|ds| ds.root())
    }

    /* -------------------- Proto-only, non-removed paths ---------------- */

    /// Install an already-computed canonical Genesis v2 [`GenesisState`] as the device's current
    /// state and seed the device-head cache. The caller (the `wallet.createGenesisV2` route) must
    /// construct this `CoreSDK` with the v2 `DeviceInfo` (DevID + AK public key) so the installed
    /// state + device head carry the canonical identity. Returns the installed genesis hash `G`.
    ///
    /// The GenesisState came from `create_genesis_v3_self_attested` over the
    /// unlocked wallet seed.
    pub fn install_v2_genesis(
        &self,
        genesis_state: &dsm::core::identity::genesis::GenesisState,
    ) -> Result<[u8; 32], DsmError> {
        self.write_genesis_device_head(genesis_state.hash)?;
        Ok(genesis_state.hash)
    }
}

/// The release the device fused-anchor appliance committed and emitted for one bearer transfer,
/// and the pin material the receiver admits the anchor by. The release's offline-state proof
/// fields are empty: the proofs come from the step's committed advance and are attached with
/// [`attach_offline_state_proofs`].
#[derive(Clone, Debug)]
pub struct OfflineBearerArtifacts {
    /// prost-encoded `dsm.anchor.OfflineRelease`, as the appliance emitted it.
    pub offline_release: Vec<u8>,
    /// The pin material (B, anchor_id, H0, pk_host, pk_chip) the receiver admits for this anchor.
    pub pin: crate::anchor::AnchorPin,
}

/// What an offline boundary moves: which way, which asset, how much.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OfflineMove {
    pub kind: dsm::types::device_state::OfflineBoundaryKind,
    pub asset: [u8; 32],
    pub amount: u64,
}

/// What a board signed for a step that is no payment (DSM Amendment A39): the
/// frontier it advanced to, and the device roots before and after it signed over.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BoardSigned {
    pub next_frontier: [u8; 32],
    pub roots: ([u8; 32], [u8; 32]),
}

/// `release` with the offline-state proofs `Π_i`/`Π_{i+1}` attached. They sit OUTSIDE all three
/// signatures (the receiver verifies them independently against `R_i`/`R_{i+1}`), so attaching
/// them mutates no signed bytes.
pub fn attach_offline_state_proofs(
    release: &[u8],
    offline_state_proof_before: Vec<u8>,
    offline_state_proof_after: Vec<u8>,
) -> Result<Vec<u8>, DsmError> {
    use prost::Message;
    let mut rel = anchor_core::proto::pb::OfflineRelease::decode(release).map_err(|e| {
        DsmError::serialization_error("OfflineRelease", "protobuf", Some(e.to_string()), Some(e))
    })?;
    rel.offline_state_proof_before = offline_state_proof_before;
    rel.offline_state_proof_after = offline_state_proof_after;
    Ok(rel.encode_to_vec())
}

/// A STAGED offline-bearer transition (v2 producer phase 1): the transition `Δ` and its successor
/// frontier are fully determined from the offline account's frontier and counter, which the
/// appliance's active state matches, but NOTHING has been signed or committed — the appliance is
/// untouched. The DSM layer runs its advance simulation with the spend's next frontier to
/// materialize the real device SMT roots `R_i`/`R_{i+1}` and the offline-state proofs
/// `Π_i`/`Π_{i+1}`, then feeds those into [`CoreSDK::release_offline_bearer`] so the release is
/// born with the real roots in its signed transcript.
#[derive(Clone)]
pub struct StagedBearerTransition {
    /// The fully-formed transition `Δ` (owned; `as_transition()` for the appliance call).
    pub transition: anchor_core::root_advance::OwnedTransition,
    /// The appliance frontier `h_i` this transfer consumes.
    pub appliance_prev_root: [u8; 32],
    /// The successor frontier `h_{i+1} = H(h_i ‖ D)`.
    pub appliance_next_root: [u8; 32],
    /// The pin material the receiver admits.
    pub pin: crate::anchor::AnchorPin,
}

/// Read-only snapshot of this device's anchor appliance for the `anchor.status` diagnostics route
/// (signal (c)). Purely observational: NO staging, NO counter move, NO device-state mutation.
/// A disconnected snapshot (no appliance attachable) reports `connected = false` with zeroed
/// identity — a diagnostics read must never fail the route.
#[derive(Clone, Debug, Default)]
pub struct AnchorStatusSnapshot {
    pub connected: bool,
    /// An anchor is connected and was never installed: nothing about it is permanent yet.
    pub awaiting_install: bool,
    pub anchor_id: [u8; 32],
    pub pk_chip: Vec<u8>,
    pub partition_pk: Vec<u8>,
    pub anchor_counter: u64,
    pub frontier_root: [u8; 32],
    pub enrolled_counter: u64,
    pub bundle: [u8; 32],
    pub status: String,
}

/// This device's own board carries the owner's stamp (DSM Amendment A38). Every counterparty refuses
/// a board without it, so the board is never asked to sign a release or hold a challenge for a
/// payment that cannot be made: checked before the board is driven, so nothing moves on it.
fn require_own_board_stamped(pin: &crate::anchor::AnchorPin) -> Result<(), DsmError> {
    dsm::crypto::anchor_enrollment::require_board_stamp(
        &dsm::crypto::anchor_enrollment::FusedAnchorPin {
            bundle: pin.bundle,
            anchor_id: pin.anchor_id,
            enrolled_counter: pin.enrolled_counter,
            partition_pk: pin.partition_pk.clone(),
            pk_chip: pin.pk_chip.clone(),
        },
        dsm::crypto::anchor_enrollment::StampCheck {
            stamp: &pin.board_stamp,
            keys: crate::anchor::board_stamp_keys(),
        },
    )
    .map_err(|refusal| {
        DsmError::invalid_operation(format!(
            "this phone's board pays and is paid nothing offline: {} (DSM Amendment A38)",
            refusal.reason()
        ))
    })
}

impl CoreSDK {
    /// The anchor appliance attached to this device: attached through the installed factory on
    /// first use and kept. An anchor is attached only once it is provisioned for this device. One
    /// never provisioned stays as it is: connecting does nothing permanent, and it is installed only
    /// when told to ([`Self::anchor_install`]). One provisioned for any other device, key or policy
    /// is refused. Its pin is kept with it.
    fn anchor_for_this_device<'a>(
        &self,
        slot: &'a mut Option<AttachedAnchor>,
    ) -> Result<&'a mut AttachedAnchor, DsmError> {
        if let Some(attached) = slot {
            return Ok(attached);
        }
        let mut appliance = connected_appliance()?;
        let pin = appliance.provisioned_pin()?.ok_or_else(|| {
            DsmError::invalid_operation(
                "this anchor is not installed: run its try-run and install it first",
            )
        })?;
        self.require_anchor_for_this_device(&pin)?;
        crate::storage::client_db::offline_spends::record_own_anchor(&pin).map_err(|e| {
            DsmError::storage(
                format!("keep the anchor's pin: {e}"),
                None::<std::io::Error>,
            )
        })?;
        Ok(slot.insert(AttachedAnchor { appliance, pin }))
    }

    /// Go through installing the connected anchor for this device with the permanent parts
    /// substituted, and report it. Binds nothing, and asks nothing of the wallet's state.
    pub fn anchor_try_run(&self) -> Result<crate::anchor::TryRunReport, DsmError> {
        let guard = self.anchor_appliance.lock();
        if guard.is_some() {
            return Err(DsmError::invalid_operation(
                "this anchor is already installed for this device",
            ));
        }
        connected_appliance()?.try_run(&self.anchor_provisioning()?, &self.rehearsal_owner()?)
    }

    /// The rehearsal owner a try-run's payment is authorized under: derived from this device's
    /// signing key, apart from it ([`crate::anchor::RehearsalOwner`]).
    fn rehearsal_owner(&self) -> Result<crate::anchor::RehearsalOwner, DsmError> {
        crate::anchor::RehearsalOwner::derive(&crate::sdk::signing_authority::current_secret_key()?)
    }

    /// Install the connected anchor for this device: for good, or as a trial on the trial image,
    /// which writes nothing permanent and ends at the anchor's next boot. Only ever on being told
    /// to: the anchor goes through its try-run again first and refuses, with nothing written, unless
    /// it passes. One already provisioned for anything else is refused.
    pub fn anchor_install(&self) -> Result<AnchorStatusSnapshot, DsmError> {
        let lost = {
            let mut guard = self.anchor_appliance.lock();
            if guard.is_some() {
                return Err(DsmError::invalid_operation(
                    "this anchor is already installed for this device",
                ));
            }
            let mut appliance = connected_appliance()?;
            // A board installed for good must carry the owner's stamp (DSM Amendment A38): every
            // counterparty refuses one that does not, so it is refused here, before anything is
            // made permanent on it. A trial's keys change at every boot; it is never stamped, and
            // it pays and is paid nothing offline.
            let identity = appliance.board_identity()?;
            if identity.install == anchor_core::enrollment::Install::ForGood {
                identity.require_stamped().map_err(|refusal| {
                    DsmError::invalid_operation(format!(
                        "this board is not installed: {}; every counterparty refuses a board \
                         without the owner's stamp (DSM Amendment A38)",
                        refusal.reason()
                    ))
                })?;
            }
            let pin =
                match appliance.provision(&self.anchor_provisioning()?, &self.rehearsal_owner()?) {
                    Ok(pin) => pin,
                    // The anchor's answer is what was lost, or it is refused. What the anchor now
                    // holds decides which: a burned chip is never reported as a failed install.
                    Err(why) => match pin_after_a_lost_answer(appliance.as_mut()) {
                        Some(pin) => pin,
                        None => return Err(why),
                    },
                };
            self.require_anchor_for_this_device(&pin)?;
            if identity.install == anchor_core::enrollment::Install::ForGood
                && (pin.anchor_id != identity.anchor_id
                    || pin.partition_pk != identity.partition_pk
                    || pin.pk_chip != identity.pk_chip)
            {
                return Err(DsmError::invalid_operation(
                    "the installed board names another identity than the one its stamp names",
                ));
            }
            let standing = appliance.status()?;
            let lost = self.close_the_accounts_earlier_anchors_left(&pin.bundle)?;
            // The new anchor's account opens at its origin now, so the wallet knows what it holds
            // offline from the first read: none of anything, which is known, not unknown.
            self.require_offline_account_at(&pin.bundle, &standing.root, standing.anchor_counter)?;
            guard.replace(AttachedAnchor { appliance, pin });
            lost
        };
        let mut snap = self.anchor_appliance_status();
        if !lost.is_empty() {
            snap.status = format!(
                "{} This wallet's earlier trial account is closed: a trial ends when its board \
                 restarts or another anchor is installed here. What that account held is gone: {}.",
                snap.status,
                lost_words(&lost)
            );
        }
        Ok(snap)
    }

    /// A device has one anchor. An offline account under a bundle other than the one being
    /// installed followed an earlier trial install: this anchor's, cleared at its board's next boot
    /// so that it came back born again under a new bundle at its origin, or another board's,
    /// installed here before this one. Either way the account that followed the trial stands where
    /// its last payment left it. That account is lost with the
    /// trial (owner, 2026-11-08): every such account is closed and what it held is returned, so the
    /// wallet can say it. An anchor installed for good is never born again, so nothing of its own
    /// is ever closed here; only what a trial before it left.
    fn close_the_accounts_earlier_anchors_left(
        &self,
        bundle: &[u8; 32],
    ) -> Result<BTreeMap<[u8; 32], u64>, DsmError> {
        let mut sm = self.state_machine.lock();
        let Some(ds) = sm.device_head() else {
            return Ok(BTreeMap::new());
        };
        let (closed, lost) = ds.close_offline_accounts_except(bundle)?;
        if lost.is_empty() {
            return Ok(BTreeMap::new());
        }
        let bundles: Vec<[u8; 32]> = lost.keys().copied().collect();
        let payments =
            crate::storage::client_db::offline_spends::close_offline_accounts(&closed, &bundles)
                .map_err(|e| {
                    DsmError::storage(
                        format!("offline account: persist the accounts closed at an install: {e}"),
                        None::<std::io::Error>,
                    )
                })?;
        if payments > 0 {
            log::warn!(
                "[anchor.install] {payments} payment(s) received offline into a closed account went \
                 with it"
            );
        }
        sm.set_device_head(closed);
        let mut held = BTreeMap::new();
        for (ended, allocations) in &lost {
            log::warn!(
                "[anchor.install] the account of an earlier birth of this anchor (bundle {}) is \
                 closed; what it held is gone: {}",
                crate::util::text_id::encode_base32_crockford(ended),
                lost_words(allocations)
            );
            for (asset, units) in allocations {
                *held.entry(*asset).or_insert(0) += units;
            }
        }
        Ok(held)
    }

    /// What this device provisions an anchor with: its device id, its online key, the
    /// offline-bearer policy and its genesis.
    fn anchor_provisioning(&self) -> Result<anchor_core::enrollment::Provisioning, DsmError> {
        let genesis = self
            .state_machine
            .lock()
            .device_head()
            .ok_or_else(|| {
                DsmError::state_machine("anchor provisioning: DeviceState not initialized")
            })?
            .genesis();
        Ok(anchor_core::enrollment::Provisioning {
            device_id: self.device_info.device_id,
            online_id_pk: self.device_info.public_key.clone(),
            policy_hash: dsm::types::operations::canonical_offline_bearer_policy().policy_id,
            genesis_root: genesis,
        })
    }

    /// The anchor `pin` describes is provisioned for this device: its bundle `B` recomputes from
    /// its pin keys, its birth commitment, this device's online key and id and the offline-bearer
    /// policy. An anchor provisioned for another device is never attached.
    fn require_anchor_for_this_device(
        &self,
        pin: &crate::anchor::AnchorPin,
    ) -> Result<(), DsmError> {
        dsm::crypto::anchor_enrollment::require_bundle_of(
            dsm::crypto::anchor_enrollment::PinKeys {
                bundle: &pin.bundle,
                anchor_id: &pin.anchor_id,
                pk_chip: &pin.pk_chip,
                partition_pk: &pin.partition_pk,
                enrolled_counter: pin.enrolled_counter,
            },
            dsm::crypto::anchor_enrollment::BundleOwner {
                online_key: &self.device_info.public_key,
                device_id: &self.device_info.device_id,
                policy: &dsm::types::operations::canonical_offline_bearer_policy().policy_id,
                birth_commitment: &pin.birth_commitment,
            },
        )
        .map_err(|e| {
            DsmError::invalid_operation(format!(
                "the anchor is not provisioned for this device: {e}"
            ))
        })
    }

    /// The offline account of `bundle` standing exactly where the anchor stands, at `frontier`
    /// and `counter`. The account is the authority and the chip its mirror, so nothing is ever
    /// rewritten to follow the chip: an account not yet open is opened here only at the chip's
    /// enrolled origin — a chip that has never released (`u = 0`) — and any other disagreement
    /// fails closed. A counter that moved with no account recording it, or an account standing
    /// anywhere the chip does not, is inconsistent with the software state.
    pub fn require_offline_account_at(
        &self,
        bundle: &[u8; 32],
        frontier: &[u8; 32],
        counter: u64,
    ) -> Result<(), DsmError> {
        let mut sm = self.state_machine.lock();
        let ds = sm.device_head().ok_or_else(|| {
            DsmError::state_machine("offline account: DeviceState not initialized (genesis first)")
        })?;
        match ds.offline_account(bundle) {
            Some(account) => {
                if account.counter() != counter || account.frontier() != *frontier {
                    return Err(DsmError::invalid_operation(format!(
                        "offline account: the anchor stands at counter {counter} but the offline \
                         account at {} (or at another frontier) — the software counter is the \
                         authority; recover the appliance first (fail closed)",
                        account.counter()
                    )));
                }
                Ok(())
            }
            None => {
                if counter != 0 {
                    return Err(DsmError::invalid_operation(format!(
                        "offline account: none is open, and the anchor's counter has moved to \
                         {counter} — a counter with no software record (fail closed)"
                    )));
                }
                let opened = ds.open_offline_account(bundle, *frontier, counter)?;
                crate::storage::client_db::update_bcr_device_head(&opened).map_err(|e| {
                    DsmError::storage(
                        format!("offline account: persist the opened account: {e}"),
                        None::<std::io::Error>,
                    )
                })?;
                sm.set_device_head(opened);
                Ok(())
            }
        }
    }

    /// Read-only anchor appliance snapshot for the `anchor.status` diagnostics route (signal (c)).
    /// Binds nothing: an anchor never installed is reported as awaiting its install.
    /// Attaches (and caches) the appliance via the installed factory if not already attached, then
    /// reads its cached pin and `status()`. Unlike [`stage_offline_bearer_transition`](Self::stage_offline_bearer_transition)
    /// this performs NO offline-account check and NO mutation. When no appliance can
    /// attach (no device / fail-closed) it returns a disconnected snapshot rather than an error, so
    /// the diagnostics panel can render "no anchor connected" instead of failing.
    #[must_use]
    pub fn anchor_appliance_status(&self) -> AnchorStatusSnapshot {
        let mut guard = self.anchor_appliance.lock();
        let attached = match self.anchor_for_this_device(&mut guard) {
            Ok(a) => a,
            Err(e) => {
                log::info!("[anchor.status] no anchor appliance attached: {e}");
                return unattached_status(&e.to_string(), Attachment::Never);
            }
        };
        let pin = attached.pin.clone();
        let standing = attached.appliance.status();
        match standing {
            Ok(s) => AnchorStatusSnapshot {
                connected: true,
                anchor_id: pin.anchor_id,
                pk_chip: pin.pk_chip,
                partition_pk: pin.partition_pk,
                anchor_counter: s.anchor_counter,
                frontier_root: s.root,
                enrolled_counter: pin.enrolled_counter,
                bundle: pin.bundle,
                status: match s.install {
                    anchor_core::enrollment::Install::ForGood => {
                        format!("anchor connected (counter u={})", s.anchor_counter)
                    }
                    anchor_core::enrollment::Install::ForTrial => format!(
                        "trial anchor connected (counter u={}): nothing on it is permanent, and \
                         its next boot ends the trial",
                        s.anchor_counter
                    ),
                },
                ..Default::default()
            },
            Err(e) => {
                // The attached anchor no longer answers: the board lost power, or was unplugged. A
                // trial ends at the board's next boot, so the attachment is dropped and the board
                // is read again as what it now is; an installed anchor still there is attached
                // again on the next read.
                log::warn!("[anchor.status] the attached anchor no longer answers its status: {e}");
                *guard = None;
                unattached_status(&e.to_string(), Attachment::Lost)
            }
        }
    }

    /// This device's own board carries the owner's stamp (DSM Amendment A38): checked before a
    /// bearer step is proposed, so no receiver is asked to accept a payment every receiver refuses.
    pub fn require_own_board_pays(&self) -> Result<(), DsmError> {
        let mut guard = self.anchor_appliance.lock();
        let attached = self.anchor_for_this_device(&mut guard)?;
        require_own_board_stamped(&attached.pin)
    }

    /// v2 producer phase 1 (Software-Authority / Hardware-Identity): lazily attach the appliance,
    /// check it against the offline account — the account's software counter and frontier are the
    /// authority, and the chip must stand exactly where they do — then deterministically stage the
    /// next transition: compute `D` and the successor frontier `h_{i+1} = H(h_i ‖ D)`. NO
    /// appliance mutation, NO signatures, NO counter move: the caller first simulates the DSM
    /// advance with that frontier to obtain the real device roots `R_i`/`R_{i+1}`, then calls
    /// [`release_offline_bearer`](Self::release_offline_bearer).
    #[allow(clippy::too_many_arguments)]
    pub fn stage_offline_bearer_transition(
        &self,
        relationship_id: [u8; 32],
        recipient_device_id: [u8; 32],
        object_id: [u8; 32],
        payload_hash: [u8; 32],
        authority_policy_hash: [u8; 32],
        action_type: u32,
        action_fields: Vec<u8>,
        receiver_challenge: [u8; 32],
    ) -> Result<StagedBearerTransition, DsmError> {
        use anchor_core::root_advance::{anchor_root_advance, transition_digest};

        let dev = self.device_info.device_id;
        // A receive the phone committed before its board finalized is finished first: the board
        // then stands where the account does.
        self.finalize_committed_receive()?;
        // The anchor's lock is let go before the account is checked under the state machine's:
        // a receive takes the two in the other order, inside its advance.
        let (pin, before) = {
            let mut guard = self.anchor_appliance.lock();
            // Sender-side appliance: the physical RP2350/TROPIC01 via the installed factory, attached
            // once and kept (stateful appliance), and only once it is provisioned for this device. The
            // check against the offline account is made PER stage call below.
            let attached = self.anchor_for_this_device(&mut guard)?;
            let pin = attached.pin.clone();
            // A board every counterparty refuses is never asked to sign: nothing moves on it.
            require_own_board_stamped(&pin)?;
            let app = &mut attached.appliance;

            // §26 recovery gate: NEVER stage a fresh bearer over an unsettled chip. OBSERVE recover() and
            // apply the existing host policy (`recovery_action`); anything other than Ready fails closed to
            // online recovery. This does NOT cancel or erase here — an unfinished release is settled by
            // the bilateral handler before a new step is staged (a Committed release is re-emitted as the
            // same payment, never erased, §26). A prepared record is treated as owned by a session here,
            // so stage never cancels one.
            let action = crate::anchor::recovery_action(app.recover()?, true);
            if action != crate::anchor::RecoveryAction::Ready {
                return Err(DsmError::invalid_operation(format!(
                "offline-bearer stage: appliance not Ready ({action:?}) — resolve/re-emit via recovery \
                 before staging a new transfer (fail closed to online)"
            )));
            }

            // Active state: the frontier this transfer consumes + the current counter floor.
            (pin, app.status()?)
        };
        let appliance_prev_root = before.root;

        // The account is the authority and the chip its mirror.
        self.require_offline_account_at(&pin.bundle, &before.root, before.anchor_counter)?;

        // Stage Δ°: the digest excludes `next_root`, so D is computable first and the successor
        // frontier is derived, never invented.
        let mut owned = anchor_core::root_advance::OwnedTransition {
            relationship_id,
            object_id,
            sender_device_id: dev,
            recipient_device_id,
            prev_root: appliance_prev_root,
            next_root: [0u8; 32],
            anchor_counter: before.anchor_counter,
            next_anchor_counter: before.anchor_counter + 1,
            action_type,
            action_fields,
            payload_hash,
            old_leaf_proof: Vec::new(),
            new_leaf_proof: Vec::new(),
            authority_policy_hash,
        };
        let d = transition_digest(&owned.as_transition(), &receiver_challenge);
        let appliance_next_root = anchor_root_advance(&appliance_prev_root, &d);
        owned.next_root = appliance_next_root;

        Ok(StagedBearerTransition {
            transition: owned,
            appliance_prev_root,
            appliance_next_root,
            pin,
        })
    }

    /// v2 producer phase 2, the hardware half of the one motion: drive the appliance
    /// PREPARE(t, r_R, R_i, R_{i+1}) → COMMIT → EMIT for a staged transition, with the REAL device
    /// SMT roots the caller's advance simulation produced. The caller has already recorded the
    /// software step durably as releasing; the step commits next, and only then is the appliance's
    /// frontier advanced ([`finalize_offline_bearer`](Self::finalize_offline_bearer)), so a crash
    /// anywhere between leaves a state the recovery table names.
    ///
    /// The release is emitted with those roots inside the signed transcript (σ^DSM binding is the
    /// caller's; σ^chip + σ^host are produced here), signed once over the real roots and never
    /// re-stamped.
    pub fn release_offline_bearer(
        &self,
        staged: &StagedBearerTransition,
        receiver_challenge: [u8; 32],
        sender_device_root_before: [u8; 32],
        sender_device_root_after: [u8; 32],
    ) -> Result<OfflineBearerArtifacts, DsmError> {
        let mut guard = self.anchor_appliance.lock();
        let app = &mut guard
            .as_mut()
            .ok_or_else(|| {
                DsmError::state_machine("offline-bearer: anchor appliance not attached")
            })?
            .appliance;

        // This device authorizes exactly this prepare, under the key the anchor was provisioned for:
        // the anchor signs for its owner, not for whoever holds the link to it.
        // The anchor draws the nonce this authorization binds, so the authorization serves
        // this one prepare and can never be played to the anchor again.
        let nonce = app.authorization_nonce()?;
        let digest = anchor_core::appliance::owner_authorization_digest(
            &staged.pin.bundle,
            &staged.appliance_prev_root,
            staged.transition.anchor_counter,
            &anchor_core::root_advance::transition_digest(
                &staged.transition.as_transition(),
                &receiver_challenge,
            ),
            &sender_device_root_before,
            &sender_device_root_after,
            &nonce,
        );
        let secret = crate::sdk::signing_authority::current_secret_key()?;
        let signature = dsm::crypto::sphincs::sphincs_sign(&secret, &digest)?;
        app.authorize(&digest, &signature)?;
        app.prepare(
            &staged.transition.as_transition(),
            &receiver_challenge,
            &sender_device_root_before,
            &sender_device_root_after,
        )?;
        app.commit()?;
        Ok(OfflineBearerArtifacts {
            offline_release: app.emit()?,
            pin: staged.pin.clone(),
        })
    }

    /// The board's signature of a load or an unload of its account (DSM Amendment A39):
    /// the boundary's transition `t`, built from its operation id, prepared over the
    /// device roots before and after it, committed and emitted, with the offline-state proofs
    /// attached. A board that already committed exactly this transition (a crash after its counter
    /// moved and before the boundary was durable) emits that release again; a board holding any
    /// other committed step signs nothing. The frontier is advanced only once the boundary is
    /// durable ([`Self::finalize_offline_bearer`]).
    pub fn board_signs_boundary(
        &self,
        t: &anchor_core::root_advance::OwnedTransition,
        challenge: [u8; 32],
        pre_device_root: [u8; 32],
        post_device_root: [u8; 32],
        proofs: &dsm::types::device_state::OfflineStateProofs,
    ) -> Result<Vec<u8>, DsmError> {
        use prost::Message;
        let mut guard = self.anchor_appliance.lock();
        let attached = guard.as_mut().ok_or_else(|| {
            DsmError::state_machine("offline boundary: anchor appliance not attached")
        })?;
        let bundle = attached.pin.bundle;
        let app = &mut attached.appliance;
        // What the board holds decides: a committed step is emitted again, never signed anew; a
        // board at rest signs; any other state signs nothing (§26).
        let committed = match app.recover()? {
            anchor_core::appliance::RecoverOutcome::ReemitCommitted(_) => Some(app.emit()?),
            anchor_core::appliance::RecoverOutcome::Accept(_) => None,
            other => {
                return Err(DsmError::invalid_operation(format!(
                    "offline boundary: the board is in no state to sign ({other:?}); settle its \
                     pending step first"
                )))
            }
        };
        let release = match committed {
            Some(release) => {
                let held = anchor_core::proto::pb::OfflineRelease::decode(release.as_slice())
                    .map_err(|e| {
                        DsmError::invalid_operation(format!(
                            "offline boundary: the board's release: {e}"
                        ))
                    })?
                    .to_release()
                    .map_err(|e| {
                        DsmError::invalid_operation(format!(
                            "offline boundary: the board's release: {e:?}"
                        ))
                    })?;
                if anchor_core::root_advance::enc_transition(&held.transition.as_transition())
                    != anchor_core::root_advance::enc_transition(&t.as_transition())
                {
                    return Err(DsmError::invalid_operation(
                        "offline boundary: the board holds another committed step; it signs no \
                         boundary until that step is settled",
                    ));
                }
                release
            }
            None => {
                let nonce = app.authorization_nonce()?;
                let digest = anchor_core::appliance::owner_authorization_digest(
                    &bundle,
                    &t.prev_root,
                    t.anchor_counter,
                    &anchor_core::root_advance::transition_digest(&t.as_transition(), &challenge),
                    &pre_device_root,
                    &post_device_root,
                    &nonce,
                );
                let secret = crate::sdk::signing_authority::current_secret_key()?;
                let signature = dsm::crypto::sphincs::sphincs_sign(&secret, &digest)?;
                app.authorize(&digest, &signature)?;
                app.prepare(
                    &t.as_transition(),
                    &challenge,
                    &pre_device_root,
                    &post_device_root,
                )?;
                app.commit()?;
                app.emit()?
            }
        };
        attach_offline_state_proofs(&release, proofs.parent.clone(), proofs.child.clone())
    }

    /// The committed release the appliance holds, emitted again: the same signed release, never a
    /// new one, and the counter does not move (§26). For a step recorded as releasing whose
    /// counter moved before its software side committed.
    pub fn reemit_offline_bearer(&self) -> Result<OfflineBearerArtifacts, DsmError> {
        let mut guard = self.anchor_appliance.lock();
        let attached = guard.as_mut().ok_or_else(|| {
            DsmError::state_machine("offline-bearer: anchor appliance not attached")
        })?;
        Ok(OfflineBearerArtifacts {
            offline_release: attached.appliance.emit()?,
            pin: attached.pin.clone(),
        })
    }

    /// The appliance's recovery state (§26), observed: what it holds and whether its counter moved.
    /// Attaches the appliance first when none is attached. Observes only — the caller settles the
    /// outcome against the step it recorded, by the recovery table.
    pub fn observe_offline_bearer_recovery(
        &self,
    ) -> Result<anchor_core::appliance::RecoverOutcome, DsmError> {
        let mut guard = self.anchor_appliance.lock();
        self.anchor_for_this_device(&mut guard)?.appliance.recover()
    }

    /// Advance the appliance's frontier to the committed successor, once the step that spends it
    /// is committed in software. Fails closed if the appliance's frontier is not the successor the
    /// step names.
    pub fn finalize_offline_bearer(&self, appliance_next_root: [u8; 32]) -> Result<(), DsmError> {
        let mut guard = self.anchor_appliance.lock();
        let app = &mut guard
            .as_mut()
            .ok_or_else(|| {
                DsmError::state_machine("offline-bearer: anchor appliance not attached")
            })?
            .appliance;
        let new_frontier = app.finalize()?;
        if new_frontier != appliance_next_root {
            return Err(DsmError::state_machine(
                "offline-bearer: post-finalize frontier diverged from the committed successor \
                 (fail closed)",
            ));
        }
        Ok(())
    }

    /// Cleanup: drive an ABANDONED prepared release back to `Ready` (e.g. the confirm build failed
    /// between PREPARE and COMMIT). `cancel()` discards the uncommitted record — no counter ever
    /// moved, so nothing is lost. Idempotent and best-effort: a no-op when there is no appliance or
    /// it is not `Prepared`.
    pub fn cancel_offline_bearer_release(&self) -> Result<(), DsmError> {
        let mut guard = self.anchor_appliance.lock();
        if let Some(attached) = guard.as_mut() {
            match attached.appliance.cancel() {
                Ok(()) => log::info!(
                    "[offline-bearer] cancelled an abandoned prepared bearer (appliance → Ready)"
                ),
                // `cancel()` is only valid in `Prepared`; a not-Prepared appliance is already fine.
                Err(e) => {
                    log::debug!("[offline-bearer] cancel no-op (appliance not Prepared): {e}")
                }
            }
        }
        Ok(())
    }

    /// This device's board, attached, and where it stands, for the receiver's side of an offline
    /// payment (owner, 2026-11-07): a phone with no board of its own does not receive offline. The
    /// board must hold no record (§26): a release or a receive in the middle of its motion keeps it.
    fn board_to_receive(
        &self,
    ) -> Result<(crate::anchor::AnchorPin, crate::anchor::ApplianceStatus), DsmError> {
        // A receive the phone committed before its board finalized is finished first.
        self.finalize_committed_receive()?;
        let mut guard = self.anchor_appliance.lock();
        let attached = self.anchor_for_this_device(&mut guard).map_err(|e| {
            DsmError::invalid_operation(format!("{OFFLINE_RECEIVE_NO_BOARD_MSG} ({e})"))
        })?;
        // A board every payer refuses is never asked to hold a challenge.
        require_own_board_stamped(&attached.pin)?;
        match attached.appliance.recover()? {
            anchor_core::appliance::RecoverOutcome::Accept(_) => {}
            other => {
                return Err(DsmError::invalid_operation(format!(
                    "this phone's DSM Anchor is in the middle of another offline payment \
                     ({other:?}); it receives once that one is finished"
                )))
            }
        }
        Ok((attached.pin.clone(), attached.appliance.status()?))
    }

    /// The receiver's side, first: this device's board draws the challenge the payer's release must
    /// answer, from both its hardware sources, and holds it open. The device's offline account is
    /// opened at the board's origin if it is not yet open. Answers the challenge and the board's pin.
    pub fn draw_receive_challenge(&self) -> Result<([u8; 32], crate::anchor::AnchorPin), DsmError> {
        let (pin, status) = self.board_to_receive()?;
        self.require_offline_account_at(&pin.bundle, &status.root, status.anchor_counter)?;
        let mut guard = self.anchor_appliance.lock();
        let attached = guard
            .as_mut()
            .ok_or_else(|| DsmError::state_machine("offline receive: the anchor was detached"))?;
        let challenge = attached.appliance.draw_challenge()?;
        Ok((challenge, pin))
    }

    /// Stage the receive of `paid` on this device's board, as the board will bind it: its own advance
    /// from where it stands, a receive of exactly the payer's release, under the challenge the release
    /// answered, which the board must still hold open. Nothing on the board changes. The device's
    /// offline account must stand where the board does.
    pub fn stage_offline_receive(
        &self,
        paid: &anchor_core::root_advance::OfflineRelease,
        receiver_challenge: [u8; 32],
    ) -> Result<StagedBearerTransition, DsmError> {
        use anchor_core::root_advance::{anchor_root_advance, transition_digest};
        let (pin, status) = self.board_to_receive()?;
        if status.open_challenge != Some(receiver_challenge) {
            return Err(DsmError::invalid_operation(
                "this phone's DSM Anchor no longer holds the challenge this payment answers: it \
                 drew another, or it received this payment already (fail closed)",
            ));
        }
        self.require_offline_account_at(&pin.bundle, &status.root, status.anchor_counter)?;
        let sent = &paid.transition;
        let mut owned = anchor_core::root_advance::OwnedTransition {
            relationship_id: sent.relationship_id,
            object_id: sent.object_id,
            sender_device_id: self.device_info.device_id,
            recipient_device_id: sent.sender_device_id,
            prev_root: status.root,
            next_root: status.root,
            anchor_counter: status.anchor_counter,
            next_anchor_counter: status.anchor_counter + 1,
            action_type: anchor_core::receive::ACTION_RECEIVE,
            action_fields: anchor_core::receive::receive_action_fields(
                &paid.cert.anchor_bundle,
                &paid.cert.root_advance_message,
                paid.cert.next_anchor_counter,
            ),
            payload_hash: sent.payload_hash,
            old_leaf_proof: Vec::new(),
            new_leaf_proof: Vec::new(),
            authority_policy_hash: sent.authority_policy_hash,
        };
        let d = transition_digest(&owned.as_transition(), &receiver_challenge);
        owned.next_root = anchor_root_advance(&status.root, &d);
        Ok(StagedBearerTransition {
            appliance_prev_root: status.root,
            appliance_next_root: owned.next_root,
            transition: owned,
            pin,
        })
    }

    /// The receiver's board's receive commit, the hardware half of the receive (owner, 2026-11-07):
    /// the board checks the payer's release itself, this device authorizes the receive, then
    /// PREPARE → COMMIT → EMIT of the staged receive over the device roots the receiver's advance
    /// moves between. Answers the receive's release, its certificate the acknowledgement. Takes only
    /// the anchor's lock: it runs inside the receiver's advance, under the state machine's.
    pub fn receive_offline_bearer(
        &self,
        staged: &StagedBearerTransition,
        paid: &anchor_core::root_advance::OfflineRelease,
        payer: &anchor_core::receive::PayerDisclosure,
        receiver_challenge: [u8; 32],
        device_root_before: [u8; 32],
        device_root_after: [u8; 32],
    ) -> Result<Vec<u8>, DsmError> {
        let mut guard = self.anchor_appliance.lock();
        let app = &mut guard
            .as_mut()
            .ok_or_else(|| DsmError::state_machine("offline receive: the anchor is not attached"))?
            .appliance;
        app.check_payment(paid, payer)?;
        // This device authorizes exactly this receive, under the key its board was provisioned for,
        // as it authorizes a release: the board signs for its owner, not for whoever holds the link.
        // The anchor draws the nonce this authorization binds, so the authorization serves
        // this one prepare and can never be played to the anchor again.
        let nonce = app.authorization_nonce()?;
        let digest = anchor_core::appliance::owner_authorization_digest(
            &staged.pin.bundle,
            &staged.appliance_prev_root,
            staged.transition.anchor_counter,
            &anchor_core::root_advance::transition_digest(
                &staged.transition.as_transition(),
                &receiver_challenge,
            ),
            &device_root_before,
            &device_root_after,
            &nonce,
        );
        let secret = crate::sdk::signing_authority::current_secret_key()?;
        let signature = dsm::crypto::sphincs::sphincs_sign(&secret, &digest)?;
        app.authorize(&digest, &signature)?;
        app.prepare(
            &staged.transition.as_transition(),
            &receiver_challenge,
            &device_root_before,
            &device_root_after,
        )?;
        app.commit()?;
        app.emit()
    }

    /// After a restart, finish a receive whose phone side committed before its board finalized: the
    /// board holds a committed receive whose successor frontier the device's offline account already
    /// stands at. Anything else is left as it is: a committed release is its sender session's to
    /// finish, and a receive the phone has not committed is its receiving session's. Answers the
    /// frontier the board was advanced to, when it was.
    pub fn finalize_committed_receive(&self) -> Result<Option<[u8; 32]>, DsmError> {
        use prost::Message;
        let committed = {
            let mut guard = self.anchor_appliance.lock();
            match self.anchor_for_this_device(&mut guard) {
                Ok(attached) => match attached.appliance.recover()? {
                    anchor_core::appliance::RecoverOutcome::ReemitCommitted(next) => {
                        Some((next, attached.appliance.emit()?, attached.pin.bundle))
                    }
                    _ => None,
                },
                // No board of this device's is connected: there is no receive on one to finish.
                Err(_no_board) => None,
            }
        };
        let Some((next, emitted, bundle)) = committed else {
            return Ok(None);
        };
        let release = anchor_core::proto::pb::OfflineRelease::decode(emitted.as_slice())
            .map_err(|e| DsmError::invalid_operation(format!("the committed record: {e}")))?;
        let is_receive = release
            .transition
            .as_ref()
            .is_some_and(|t| t.action_type == anchor_core::receive::ACTION_RECEIVE);
        let account_at = self.device_head().and_then(|head| {
            head.offline_account(&bundle)
                .map(|account| account.frontier())
        });
        match account_at {
            Some(at) if is_receive && at == next => {
                self.finalize_offline_bearer(next)?;
                Ok(Some(next))
            }
            _ => Ok(None),
        }
    }
}

/// Why a phone with no board of its own receives nothing offline (owner, 2026-11-07: "you have to
/// have the board, man, for it to work offline. You can't receive either.").
pub(crate) const OFFLINE_RECEIVE_NO_BOARD_MSG: &str =
    "this phone has no DSM Anchor connected, so it cannot receive offline: connect its anchor and \
     try again (fail closed)";

/* ------------------------------ Private helpers ------------------------- */

/// User-facing error when an offline-bearer send finds no anchor appliance connected. It rides the
/// `DsmError` up through the confirm-build failure into the `BilateralEventFailed` event's message,
/// where the frontend maps it to a "connect your anchor device" toast (Stage 4 Slice 3 signal a).
/// A const so the not(test) producer and the wording test share one source of truth.
pub(crate) const OFFLINE_BEARER_NO_APPLIANCE_MSG: &str =
    "offline-bearer requires the anchor appliance; connect the anchor device (Pico) and retry (fail closed)";

/// The appliance when no hardware factory is installed: none, to pay or to receive.
/// Offline-bearer requires the physical anchor device ("offline = chips").
fn hardware_appliance_or_fail() -> Result<Box<dyn crate::anchor::AnchorAppliance + Send>, DsmError>
{
    Err(DsmError::invalid_operation(OFFLINE_BEARER_NO_APPLIANCE_MSG))
}

/// The pin of an anchor whose install finished after its answer was lost. Its late answer to the
/// provisioning can still be on the wire ahead of the status, and is refused as out of step, so the
/// status is asked for again. `None` when the anchor holds no install, or does not answer.
fn pin_after_a_lost_answer(
    appliance: &mut (dyn crate::anchor::AnchorAppliance + Send),
) -> Option<crate::anchor::AnchorPin> {
    for _ask in 0..3 {
        if let Ok(found) = appliance.provisioned_pin() {
            return found;
        }
    }
    None
}

/// Whether an anchor had been attached in this process when a status read found none answering.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Attachment {
    /// None was ever attached: a board connected now is new to this wallet.
    Never,
    /// One was attached and stopped answering: its trial ended, at its board's restart or with the
    /// board taken away, and a board connected now and unprovisioned is offered its own install.
    Lost,
}

/// The status of a wallet with no anchor attached: whether the connected board, if any, awaits its
/// install, and the words for it.
fn unattached_status(why: &str, attachment: Attachment) -> AnchorStatusSnapshot {
    let awaiting_install = matches!(
        connected_appliance().and_then(|mut blank| blank.provisioned_pin()),
        Ok(None)
    );
    let status = if !awaiting_install {
        format!("no anchor appliance connected: {why}")
    } else if attachment == Attachment::Lost {
        "the trial anchor this wallet had stopped answering: a trial ends when its board restarts, \
         and what was loaded on it and not unloaded before then is gone. The board connected now is \
         offered its try-run and install."
            .to_string()
    } else {
        "a new anchor is connected. Nothing about it is permanent yet.".to_string()
    };
    AnchorStatusSnapshot {
        awaiting_install,
        status,
        ..Default::default()
    }
}

/// What an ended trial's account held, in each token's own units, for the wallet to say.
fn lost_words(lost: &BTreeMap<[u8; 32], u64>) -> String {
    lost.iter()
        .map(|(asset, units)| {
            let era = dsm::core::token::token_state_manager::era_policy_commit();
            // A token the registry cannot name is said in base units, with why.
            let named: Result<(String, u32), String> = if *asset == era {
                dsm::core::token::era_policy::era_policy()
                    .map(|policy| ("ERA".to_string(), policy.decimals))
                    .map_err(|e| e.to_string())
            } else {
                match crate::storage::client_db::token_registry::get_token_by_policy_commit(asset) {
                    Ok(Some(row)) => Ok((row.ticker, row.decimals)),
                    Ok(None) => Err("no registry entry for the token".to_string()),
                    Err(e) => Err(format!("token registry unreadable: {e}")),
                }
            };
            match named {
                Ok((ticker, decimals)) => format!(
                    "{} {ticker}",
                    crate::handlers::wallet_routes::format_base_units_for_display(*units, decimals)
                ),
                Err(why) => format!(
                    "{units} smallest units of {} ({why})",
                    crate::util::text_id::encode_base32_crockford(asset)
                ),
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

/// The anchor appliance connected to this device now, attached to nothing.
fn connected_appliance() -> Result<Box<dyn crate::anchor::AnchorAppliance + Send>, DsmError> {
    match crate::bridge::anchor_appliance_factory() {
        Some(factory) => factory(),
        None => hardware_appliance_or_fail(),
    }
}

impl CoreSDK {
    pub async fn local_genesis_hash(&self) -> Result<Vec<u8>, DsmError> {
        // Return the genesis hash `G` from the genesis_records table.
        // This MUST match the genesis hash that contacts store during pairing,
        // otherwise b0x routing addresses will diverge between sender and receiver.
        match crate::storage::client_db::get_verified_genesis_record() {
            Ok(Some(rec)) => match crate::util::text_id::decode_base32_crockford(&rec.genesis_id) {
                Some(bytes) if bytes.len() == 32 => Ok(bytes),
                _ => Err(DsmError::internal(
                    "genesis_records.genesis_id is not a valid 32-byte base32 value",
                    None::<std::convert::Infallible>,
                )),
            },
            Ok(None) => Err(DsmError::internal(
                "no genesis record found; genesis has not been created yet",
                None::<std::convert::Infallible>,
            )),
            Err(e) => Err(DsmError::internal(
                format!("failed to read genesis record: {e}"),
                None::<std::convert::Infallible>,
            )),
        }
    }

    /// Sync the balance projection of the token a transfer moved: the policy
    /// its operation commits to, under that policy's own ticker. The ticker in
    /// the transfer's terms is the sender's word and names no row (SoFi §47).
    fn sync_token_projection_best_effort(
        &self,
        local_b32: &str,
        policy_commit: &[u8; 32],
        new_state: &State,
        context: &str,
    ) {
        let canonical_token_id =
            match crate::handlers::wallet_routes::token_of_commit(policy_commit) {
                Ok((ticker, _)) => ticker,
                Err(error) => {
                    log::error!(
                        "[{context}] CRITICAL: the token the transfer moved is not named here \
                         ({error}); the projection is left for the repair sweep"
                    );
                    return;
                }
            };
        let canonical_token_id = canonical_token_id.as_str();

        let existing_locked = match client_db::get_locked_balance(local_b32, canonical_token_id) {
            Ok(value) => value,
            Err(error) => {
                log::error!(
                    "[{context}] CRITICAL: failed to read {canonical_token_id} locked balance \
                     ({error}); the projection is left for the repair sweep"
                );
                return;
            }
        };

        if let Err(error) = client_db::sync_token_projection_from_state(
            local_b32,
            canonical_token_id,
            policy_commit,
            new_state,
            existing_locked,
        ) {
            log::error!(
                "[{context}] CRITICAL: failed to sync {canonical_token_id} projection: {error}"
            );
        } else {
            log::info!("[{context}] token projection synced: {canonical_token_id}");
        }
    }

    /// The ONE production canonical apply for an inbound online transfer —
    /// STAGED (defect zero, recipient side).
    ///
    /// ```text
    /// lookup (Duplicate/Conflict return HERE, nothing built)
    ///   → pin (signed parent == pinned counterparty head)
    ///   → prepare (pure)
    ///   → build_acceptance(&AdvanceOutcome, outcome.relationship_pair())   pre-write:
    ///                                                                     DB reads + signing OK
    ///   → ONE tx { state advance, nonce, CanonicalApplyRecord (with B pair),
    ///              write_acceptance(tx, &outcome, &artifacts) }
    /// ```
    ///
    /// The builder sees the EXACT outcome that commits, so what it signs (the
    /// recipient's canonical pair) is the pair of the very advance that lands;
    /// the writer runs inside the same transaction, so a failed apply leaves no
    /// journal, no inert row and no re-sign question. `Duplicate` returns
    /// before the builder is invoked; `Conflict` never builds.
    ///
    /// `sender_transition_entropy` is the receipt's canonical field 21: the one
    /// value Core derived inside the sender's `advance` (Part VII step 3). It is
    /// what `C_pre` is computed over here, and it lets this side
    /// recompute the sender's `child_tip` from `parent_tip`, the signed
    /// operation and that value — a receipt whose child is not that successor
    /// is refused before anything is built.
    #[allow(clippy::too_many_arguments)]
    pub fn apply_incoming_transfer_staged<A>(
        &self,
        op: dsm::types::operations::Operation,
        terms: &dsm::types::operations::TransferTerms,
        tx_id: &crate::types::identifiers::TransactionId,
        sender_device_id: &str,
        canonical_operation_bytes: &[u8],
        signed_parent_tip: [u8; 32],
        signed_child_tip: [u8; 32],
        sender_transition_entropy: [u8; 32],
        build_acceptance: impl FnOnce(
            &dsm::types::device_state::AdvanceOutcome,
            ([u8; 32], [u8; 32]),
        ) -> Result<A, DsmError>,
        write_acceptance: impl Fn(
            &rusqlite::Transaction<'_>,
            &dsm::types::device_state::AdvanceOutcome,
            &A,
        ) -> Result<(), DsmError>,
        admission: Option<AdmissionPlan<'_>>,
    ) -> Result<crate::sdk::apply_outcome::ApplyOutcome, DsmError> {
        use crate::sdk::apply_outcome::ApplyOutcome;
        use crate::storage::client_db::{
            self as cdb, CanonicalApplyInsertOutcome, CanonicalApplyLookup, CanonicalApplyRecord,
        };

        // ---- validate the request (fail closed) ----
        let (amount_val, to_device_id, signed_policy_commit) = match &op {
            dsm::types::operations::Operation::Transfer {
                amount,
                to_device_id,
                policy_commit,
                ..
            } => (amount.value(), to_device_id.clone(), *policy_commit),
            _ => {
                return Err(DsmError::invalid_operation(
                    "apply_incoming_transfer_full_state: only Transfer operations are accepted",
                ))
            }
        };
        // The nonce is read from terms that open the signed commitment, and
        // from nothing else (pre-audit item 4); the token is the policy the
        // operation commits to.
        terms.open(&op).map_err(|e| {
            DsmError::invalid_operation(format!("apply_incoming_transfer_full_state: {e}"))
        })?;
        let nonce = terms.nonce.clone();
        if nonce.is_empty() {
            return Err(DsmError::invalid_operation(
                "apply_incoming_transfer_full_state: empty transfer nonce",
            ));
        }
        if amount_val == 0 {
            return Err(DsmError::invalid_operation(
                "apply_incoming_transfer_full_state: zero transfer amount",
            ));
        }
        if canonical_operation_bytes.is_empty() {
            return Err(DsmError::invalid_operation(
                "apply_incoming_transfer_full_state: empty canonical operation bytes",
            ));
        }
        let local_device_id_bytes = crate::sdk::app_state::AppState::get_device_id()
            .ok_or_else(|| DsmError::state_machine("missing local device_id (AppState)"))?;
        if local_device_id_bytes.len() != 32 {
            return Err(DsmError::state_machine(
                "local device_id must be 32 bytes (AppState corrupt)",
            ));
        }
        let local_for_check = <[u8; 32]>::try_from(local_device_id_bytes.as_slice())
            .map_err(|e| DsmError::state_machine(format!("local device_id: {e}")))?;
        if !addressed_to(&to_device_id, &local_for_check) {
            return Err(DsmError::invalid_operation(
                "apply_incoming_transfer_full_state: transfer not addressed to this device",
            ));
        }
        let sender_id_bytes = crate::util::text_id::decode_base32_crockford(sender_device_id)
            .ok_or_else(|| DsmError::invalid_operation("sender_device_id not valid base32"))?;
        if sender_id_bytes.len() != 32 {
            return Err(DsmError::invalid_operation(
                "apply_incoming_transfer_full_state: sender_device_id must decode to 32 bytes",
            ));
        }
        let mut local_arr = [0u8; 32];
        local_arr.copy_from_slice(&local_device_id_bytes);
        let mut sender_arr = [0u8; 32];
        sender_arr.copy_from_slice(&sender_id_bytes);

        // ---- derive the PRE-EXECUTION request identity (no roots) ----
        let rel_key =
            dsm::core::bilateral_transaction_manager::compute_smt_key(&local_arr, &sender_arr);
        // AUTHORITY SOURCING: the request pair comes from the SIGNED receipt's
        // ASYMMETRIC canonical tips — the same formula-space as the DeviceState
        // embedded relationship lineage this apply advances. The SYMMETRIC
        // (`compute_successor_tip`) lineage is a projection/routing space and is
        // NEVER derived or compared here (cross-space comparison was the
        // AWYPCNK8 false-conflict bug). C_pre is bound to the signed parent
        // and takes the sender's transition entropy — the one value of the
        // transition — never the transfer nonce, which stays in the
        // operation bytes where it is already hashed.
        let parent_tip = signed_parent_tip;
        let child_tip = signed_child_tip;
        let precommit_digest = dsm::core::bilateral_transaction_manager::compute_precommit(
            &parent_tip,
            canonical_operation_bytes,
            &sender_transition_entropy,
        )?;
        let operation_digest = cdb::canonical_apply_operation_digest(canonical_operation_bytes);
        // The nonce is spent in this relationship only (security pre-audit item
        // 5): another contact's transfer cannot spend it first.
        let nonce_hash = cdb::relationship_nonce_hash(&rel_key, &nonce);
        let canonical_apply_id = cdb::compute_canonical_apply_id(
            &rel_key,
            &parent_tip,
            &child_tip,
            &precommit_digest,
            &operation_digest,
            &sender_arr,
            &local_arr,
            &nonce_hash,
        );

        // ---- lookup BEFORE inspecting any mutable state or executing ----
        match cdb::lookup_canonical_apply_status(
            &canonical_apply_id,
            &rel_key,
            &parent_tip,
            &nonce_hash,
        )
        .map_err(|e| {
            DsmError::internal(
                format!("canonical apply lookup failed: {e}"),
                None::<std::convert::Infallible>,
            )
        })? {
            CanonicalApplyLookup::Duplicate(record) => {
                log::info!(
                    "[apply_full_state] duplicate of already-applied op (tx={}); returning stored record, no re-execution",
                    String::from_utf8_lossy(tx_id.as_bytes()),
                );
                return Ok(ApplyOutcome::AlreadyAppliedSameOperation { record: *record });
            }
            CanonicalApplyLookup::Conflict => {
                return Ok(ApplyOutcome::Conflict {
                    reason: "a different operation identity already consumed this (relationship, \
                             parent) or nonce"
                        .to_string(),
                });
            }
            CanonicalApplyLookup::Fresh => {}
        }

        let init_tip = dsm::core::bilateral_transaction_manager::initial_chain_tip_from_device_ids(
            &local_arr,
            &sender_arr,
        );
        // A-side head pin (the space-correct successor check).
        // The recipient cannot recompute the sender's child — chain tips are
        // per-device values — but it CAN pin the sender's asymmetric head and
        // require the signed parent to be exactly it. Before any transition has
        // been applied the pin is the spec-canonical genesis seed, the single
        // tip both sides derive identically. A stale, replayed, reordered, or
        // forked sender lineage fails closed HERE, before execution.
        let pinned_a_head = cdb::pinned_counterparty_a_head(&rel_key)
            .map_err(|e| {
                DsmError::internal(
                    format!("A-side head pin failed: {e}"),
                    None::<std::convert::Infallible>,
                )
            })?
            .unwrap_or(init_tip);
        if parent_tip != pinned_a_head {
            return Ok(ApplyOutcome::Conflict {
                reason: format!(
                    "signed parent ({}..) is not the pinned counterparty A-side head ({}..) — \
                     stale, replayed, or forked sender lineage",
                    crate::util::text_id::encode_base32_crockford(&parent_tip[..4]),
                    crate::util::text_id::encode_base32_crockford(&pinned_a_head[..4]),
                ),
            });
        }
        // §39.3: the signed child IS the v2 successor of the signed parent under
        // the signed operation and the carried transition entropy. The sender's
        // chain state hashes ITS counterparty devid (this device), the signed
        // operation bytes (signature included — `op` is byte-identical to what
        // the sender advanced, `decode_and_bind_signed` guarantees it) and the
        // entropy Core derived for that step. A receipt whose child is anything
        // else names a successor no honest advance produced.
        let expected_child = successor_child_tip(
            &rel_key,
            &parent_tip,
            &local_arr,
            &op.to_bytes(),
            &sender_transition_entropy,
        );
        if child_tip != expected_child {
            return Ok(ApplyOutcome::Conflict {
                reason: format!(
                    "signed child ({}..) is not the successor of the signed parent under the \
                     signed operation and the carried transition entropy ({}..)",
                    crate::util::text_id::encode_base32_crockford(&child_tip[..4]),
                    crate::util::text_id::encode_base32_crockford(&expected_child[..4]),
                ),
            });
        }

        // ---- fresh: execute under the global lock with the single full-state tx ----
        // The credit is in the token the SIGNED operation commits to — the same
        // policy commitment Core's write set, provenance and conservation read —
        // never a local resolution of its token id.
        let deltas = vec![dsm::types::device_state::BalanceDelta {
            policy_commit: signed_policy_commit,
            direction: dsm::types::device_state::BalanceDirection::Credit,
            amount: amount_val,
        }];
        let tx_id_str = String::from_utf8_lossy(tx_id.as_bytes()).into_owned();
        // The record every in-tx write derives from — built ONCE from the
        // outcome so the durable row and the returned value cannot drift.
        let record_for = |outcome: &dsm::types::device_state::AdvanceOutcome| {
            let (applied_parent_tip_b, applied_child_tip_b) = outcome.relationship_pair();
            CanonicalApplyRecord {
                relationship_key: rel_key,
                parent_tip,
                child_tip,
                precommit_digest,
                operation_digest,
                sender_device: sender_arr,
                recipient_device: local_arr,
                nonce_hash,
                applied_parent_root_b: outcome.parent_r_a,
                applied_child_root_b: outcome.child_r_a,
                applied_parent_tip_b,
                applied_child_tip_b,
            }
        };
        let build = |outcome: &dsm::types::device_state::AdvanceOutcome| -> Result<A, DsmError> {
            build_acceptance(outcome, outcome.relationship_pair())
        };
        let in_tx_extra = {
            let nonce = nonce.clone();
            let tx_id_str = tx_id_str.clone();
            move |tx: &rusqlite::Transaction<'_>,
                  outcome: &dsm::types::device_state::AdvanceOutcome,
                  artifacts: &A|
                  -> Result<(), DsmError> {
                // Nonce consumption INSIDE the full-state transaction.
                let spent = cdb::is_nonce_spent_with_conn(tx, &rel_key, &nonce).map_err(|e| {
                    DsmError::internal(
                        format!("in-tx nonce check failed: {e}"),
                        None::<std::convert::Infallible>,
                    )
                })?;
                if spent {
                    return Err(DsmError::invalid_operation(
                        "full-state apply race: nonce consumed concurrently (fail closed)",
                    ));
                }
                cdb::mark_nonce_spent_with_conn(
                    tx,
                    &rel_key,
                    &nonce,
                    &tx_id_str,
                    &sender_arr,
                    amount_val,
                )
                .map_err(|e| {
                    DsmError::internal(
                        format!("in-tx nonce consume failed: {e}"),
                        None::<std::convert::Infallible>,
                    )
                })?;
                // Canonical apply record with the AUTHORITATIVE applied B roots
                // and B pair from the state mutation itself.
                let record = record_for(outcome);
                match cdb::insert_canonical_apply_identity_with_conn(tx, &record).map_err(|e| {
                    DsmError::internal(
                        format!("in-tx canonical apply insert failed: {e}"),
                        None::<std::convert::Infallible>,
                    )
                })? {
                    CanonicalApplyInsertOutcome::Inserted => {}
                    CanonicalApplyInsertOutcome::DuplicateSameOperation(_)
                    | CanonicalApplyInsertOutcome::Conflict => {
                        return Err(DsmError::invalid_operation(
                            "full-state apply race: canonical apply identity inserted \
                             concurrently (fail closed)",
                        ))
                    }
                }
                // The peer's canonical head: signed parent → signed child, CAS'd
                // in THIS transaction. The pre-execution pin above read the same
                // authority outside the tx; the CAS closes that window — a head
                // that moved underneath is a retryable apply error, never a
                // sticky conflict, and nothing here commits.
                match cdb::cas_advance_counterparty_canonical_head_with_conn(
                    tx,
                    &rel_key,
                    &sender_arr,
                    &parent_tip,
                    &child_tip,
                    &canonical_apply_id,
                    &init_tip,
                )
                .map_err(|e| {
                    DsmError::internal(
                        format!("in-tx counterparty canonical head CAS failed: {e}"),
                        None::<std::convert::Infallible>,
                    )
                })? {
                    cdb::CasCanonicalHeadOutcome::Advanced
                    | cdb::CasCanonicalHeadOutcome::GenesisInit
                    | cdb::CasCanonicalHeadOutcome::AlreadyAtTarget => {}
                    cdb::CasCanonicalHeadOutcome::Conflict { current } => {
                        return Err(DsmError::internal(
                            format!(
                                "counterparty canonical head moved during apply (now {}..) — \
                                 nothing committed; retry",
                                current
                                    .map(|c| crate::util::text_id::encode_base32_crockford(&c[..4]))
                                    .unwrap_or_else(|| "none".to_string())
                            ),
                            None::<std::convert::Infallible>,
                        ))
                    }
                }
                // The recipient's acceptance artifacts (journal), same tx.
                write_acceptance(tx, outcome, artifacts)
            }
        };

        let exec = self.execute_on_relationship_staged_with_admission(
            rel_key,
            sender_arr,
            op,
            &deltas,
            build,
            in_tx_extra,
            admission,
        );

        match exec {
            Ok(staged) => {
                // Post-commit convergence (best-effort projection; NEVER invalidates
                // the committed canonical transition).
                let local_b32 = crate::util::text_id::encode_base32_crockford(&local_arr);
                self.sync_token_projection_best_effort(
                    &local_b32,
                    &signed_policy_commit,
                    &staged.state,
                    "apply_full_state",
                );
                let record = record_for(&staged.outcome);
                log::info!(
                    "[apply_full_state] ✅ applied transfer tx={} (single full-state tx)",
                    tx_id_str,
                );
                Ok(ApplyOutcome::Applied {
                    record,
                    advance: Box::new(staged.outcome),
                })
            }
            Err(e) => {
                // Losing racer / stale request classification. The DB is the
                // authority: re-lookup the exact identity first.
                match cdb::get_canonical_apply_identity_by_id(&canonical_apply_id) {
                    Ok(Some(record)) => Ok(ApplyOutcome::AlreadyAppliedSameOperation { record }),
                    _ => {
                        let msg = e.to_string();
                        if msg.contains("apply parent validation failed")
                            || msg.contains("apply child validation failed")
                            || msg.contains("full-state apply race")
                        {
                            Ok(ApplyOutcome::Conflict { reason: msg })
                        } else {
                            Err(e)
                        }
                    }
                }
            }
        }
    }
}

/* ---------------------------------- Tests ----------------------------------- */

/// Whether a signed operation's `to_device_id` is this device. The one rule
/// for "addressed here": the ingestion boundary and the canonical apply both
/// call it.
pub(crate) fn addressed_to(to_device_id: &[u8], this_device: &[u8; 32]) -> bool {
    to_device_id == this_device.as_slice()
}

/// The child tip a receipt must sign for a step: the v2 successor of the
/// signed parent under the signed operation (signature included) and the
/// sender's transition entropy. The ingestion boundary binds a
/// receipt to its transfer with it; the canonical apply checks it again.
pub(crate) fn successor_child_tip(
    relationship_key: &[u8; 32],
    parent_tip: &[u8; 32],
    this_device: &[u8; 32],
    signed_operation_bytes: &[u8],
    transition_entropy: &[u8; 32],
) -> [u8; 32] {
    dsm::types::device_state::relationship_chain_tip_v2(
        relationship_key,
        parent_tip,
        this_device,
        signed_operation_bytes,
        transition_entropy,
        None,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// This device's own board must carry the owner's stamp over its own identity to pay or be paid
    /// (DSM Amendment A38): with none, or with the stamp of another board, it is refused by name.
    /// MUTATION CONTROL: `require_own_board_stamped` answering Ok without the check turns this red.
    #[test]
    fn an_own_board_without_its_stamp_pays_and_is_paid_nothing() {
        let mut pin = crate::anchor::AnchorPin {
            bundle: [0x01; 32],
            anchor_id: [0x02; 32],
            enrolled_counter: 1_000,
            partition_pk: vec![0x03; 32],
            pk_chip: vec![0x04; 32],
            birth_commitment: [0x05; 32],
            board_stamp: Vec::new(),
        };
        let refused = super::require_own_board_stamped(&pin).expect_err("no stamp");
        assert!(
            refused.to_string().contains("carries no stamp"),
            "{refused}"
        );
        let stamp_of = |anchor_id: &[u8; 32]| {
            crate::test_support::appliance::stamp_by(
                crate::test_support::appliance::test_stamp_pair(),
                anchor_core::stamp::BoardIdentity {
                    anchor_id,
                    pk_host: &[0x03; 32],
                    pk_chip: &[0x04; 32],
                },
            )
        };
        pin.board_stamp = stamp_of(&[0x09; 32]);
        let refused = super::require_own_board_stamped(&pin).expect_err("another board's stamp");
        assert!(refused.to_string().contains("does not verify"), "{refused}");
        pin.board_stamp = stamp_of(&[0x02; 32]);
        super::require_own_board_stamped(&pin).expect("its own stamp");
    }
    use crate::economic_fixtures;
    use crate::storage::client_db;
    use crate::test_support::two_device::Pair;
    use serial_test::serial;

    fn count_for_relationship(table: &str, rel: &[u8; 32]) -> i64 {
        let binding = client_db::get_connection().expect("conn");
        let conn = binding.lock().unwrap_or_else(|p| p.into_inner());
        conn.query_row(
            &format!("SELECT COUNT(*) FROM {table} WHERE relationship_key = ?1"),
            rusqlite::params![rel.as_slice()],
            |r| r.get(0),
        )
        .expect("count")
    }

    /// Installing a wallet's genesis leaves a head whose authority root IS the
    /// canonical G, in memory and as persisted, and a second `CoreSDK` for the
    /// same device (what a router build makes) restores exactly that root.
    #[test]
    #[serial]
    fn an_installed_genesis_head_carries_the_canonical_root_across_a_restore() {
        let (identity, core) = economic_fixtures::local_device(0x61);
        assert_eq!(
            core.device_head().expect("head").genesis_digest(),
            identity.genesis
        );
        let persisted = client_db::load_bcr_device_head(&identity.device_id)
            .expect("reload")
            .expect("a persisted head");
        assert_eq!(persisted.genesis_digest(), identity.genesis);
        let restored = economic_fixtures::core_sdk_for(&identity);
        assert_eq!(
            restored
                .device_head()
                .expect("restored head")
                .genesis_digest(),
            identity.genesis,
            "a router build restores the canonical root, never a synthetic one"
        );
    }

    /// A router is built only over a device head. A device whose database was
    /// lost keeps its identity in `AppState` but has no head: the router
    /// refuses rather than start on a head it made up.
    #[test]
    #[serial]
    fn a_router_refuses_to_start_without_a_genesis_head() {
        economic_fixtures::local_device(0x62);
        client_db::reset_database_for_tests();
        client_db::init_database().expect("init db");
        let built = crate::handlers::app_router_impl::AppRouterImpl::new(crate::init::SdkConfig {
            node_id: "no-head".into(),
            storage_endpoints: Vec::new(),
            enable_offline: false,
        });
        match built {
            Err(e) => assert!(e.to_string().contains("device head"), "{e}"),
            Ok(_) => panic!("a router started with no genesis head"),
        }
    }

    /// A restart restores the head the last advance committed: the faucet
    /// admission's head, root for root, from the persisted row.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[serial]
    async fn a_restart_restores_the_head_the_last_advance_committed() {
        let d = crate::test_support::one_device::Device::funded(0x63).await;
        let live = d.core().device_head().expect("head");
        let cached = client_db::load_bcr_device_head(&d.identity.device_id)
            .expect("reload")
            .expect("a persisted head");
        assert_eq!(
            cached.root(),
            live.root(),
            "the cached head tracks the live one"
        );
        let restored = economic_fixtures::core_sdk_for(&d.identity);
        let head = restored.device_head().expect("restored head");
        assert_eq!(head.root(), live.root());
        assert_eq!(
            head.balance(&era_commit()),
            economic_fixtures::whole_era(100)
        );
    }

    fn era_commit() -> [u8; 32] {
        dsm::core::token::token_state_manager::era_policy_commit()
    }

    /// A transfer redelivered to a recipient that lost its record of having
    /// consumed it applies ONCE: the halves are still on the members, the
    /// recipient reads them again, and nothing re-executes — no second
    /// credit, no second apply, journal or reply.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[serial]
    async fn a_redelivered_transfer_applies_once_and_is_never_rebuilt() {
        let p = Pair::boot(100, 0).await;
        let rel = p.a.rel_key_with(&p.b);
        let sent = p.a.send(&p.b, 10).await;
        assert!(sent.success, "{:?}", sent.error_message);
        let applied = p.b.sync().await;
        assert!(applied.success, "{:?}", applied.errors);
        assert_eq!(p.b.era_balance(), 10);

        p.b.enter();
        let root_before = p.b.router().core_sdk.device_head().expect("head").root();
        let journal_before = count_for_relationship("acceptance_fold_journal", &rel);
        let replies_before = count_for_relationship("recipient_outbound_reply", &rel);
        assert_eq!(count_for_relationship("canonical_apply_identity", &rel), 1);
        // B's database loses its consume marks and read positions — a damaged
        // or partly restored store that kept the apply.
        {
            let binding = client_db::get_connection().expect("conn");
            let conn = binding.lock().unwrap_or_else(|p| p.into_inner());
            conn.execute_batch("DELETE FROM b0x_consumed; DELETE FROM b0x_read_position;")
                .expect("drop the consume marks");
        }

        let again = p.b.sync().await;
        assert!(again.success, "{:?}", again.errors);
        assert_eq!(p.b.era_balance(), 10, "no second credit");
        p.b.enter();
        assert_eq!(
            p.b.router().core_sdk.device_head().expect("head").root(),
            root_before,
            "nothing re-executed"
        );
        assert_eq!(count_for_relationship("canonical_apply_identity", &rel), 1);
        assert_eq!(
            count_for_relationship("acceptance_fold_journal", &rel),
            journal_before,
            "no second journal"
        );
        assert_eq!(
            count_for_relationship("recipient_outbound_reply", &rel),
            replies_before,
            "no second reply was built"
        );
    }

    /// A settled first transfer A→B, then A's next transfer of 5 and its
    /// receipt staged at B by B's poll, not yet applied.
    async fn a_pair_staged_at_b() -> Pair {
        use crate::handlers::recipient_dispatch::{
            ingest_evidence_half, ingest_transfer_half, IngestOutcome, Ingested,
        };
        let p = Pair::boot(100, 0).await;
        let sent = p.a.send(&p.b, 10).await;
        assert!(sent.success, "{:?}", sent.error_message);
        let applied = p.b.sync().await;
        assert!(applied.success, "{:?}", applied.errors);
        let finalized = p.a.sync().await;
        assert!(finalized.success, "{:?}", finalized.errors);
        let released = p.b.sync().await;
        assert!(released.success, "{:?}", released.errors);

        let sent = p.a.send(&p.b, 5).await;
        assert!(sent.success, "{:?}", sent.error_message);
        let one = crate::test_support::arrivals::the_one_transfer(&p.b, &p.fleet).await;
        p.b.enter();
        let staged = IngestOutcome {
            ingested: Ingested::Staged,
            unreadable_candidates: Vec::new(),
            unbound: Vec::new(),
        };
        assert_eq!(
            ingest_transfer_half(
                &one.transfer_bytes,
                &one.header_sender,
                &one.route,
                &one.message_id
            )
            .expect("ingest the transfer"),
            staged
        );
        assert_eq!(
            ingest_evidence_half(
                &one.evidence_bytes,
                &one.evidence_route,
                &one.evidence_message_id
            )
            .expect("ingest the evidence"),
            staged
        );
        p
    }

    /// B's projection of the relationship diverges from its canonical lineage,
    /// as the live rig's did: its tip toward A becomes B's genesis.
    fn diverge_b_projection(p: &Pair) {
        p.b.enter();
        let binding = client_db::get_connection().expect("conn");
        let conn = binding.lock().unwrap_or_else(|p| p.into_inner());
        let changed = conn
            .execute(
                "UPDATE contacts SET chain_tip = ?1 WHERE device_id = ?2",
                rusqlite::params![p.b.genesis.as_slice(), p.a.device_id.as_slice()],
            )
            .expect("diverge the projection");
        assert_eq!(changed, 1, "B holds A as a contact");
    }

    /// AWYPCNK8: the apply consults only the SIGNED canonical pair. The
    /// symmetric projection (`contacts.chain_tip`) is a different formula
    /// space. B's poll stages A's next transfer; B's projection of the
    /// relationship then diverges from its canonical lineage — as the live
    /// rig's did — and B's next sync still applies the staged pair.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[serial]
    async fn an_apply_consults_the_signed_pair_never_the_projection() {
        let p = a_pair_staged_at_b().await;
        diverge_b_projection(&p);

        let applied = p.b.sync().await;
        assert!(applied.success, "{:?}", applied.errors);
        assert_eq!(
            p.b.era_balance(),
            15,
            "a valid signed pair applies whatever the projection holds"
        );
    }

    /// The send barrier consults only the signed pair, as the apply does. A's
    /// staged receipt names a step B has not taken, so B holds its sends toward
    /// A. With B's projection diverged (AWYPCNK8) it still holds them, and B
    /// says why; B's next sync applies the pair, and the step it took holds
    /// nothing.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[serial]
    async fn the_send_barrier_consults_the_signed_pair_never_the_projection() {
        use crate::handlers::relationship_status::derive_local_send_status_for_device_id;
        use client_db::recipient_staging::has_undecided_staged_receipt_from;
        let p = a_pair_staged_at_b().await;
        p.b.enter();
        assert!(
            has_undecided_staged_receipt_from(&p.a.device_id).expect("barrier"),
            "A's staged step holds B's sends toward A"
        );

        diverge_b_projection(&p);
        assert!(
            has_undecided_staged_receipt_from(&p.a.device_id).expect("barrier"),
            "and still holds them with B's projection diverged"
        );
        let status = derive_local_send_status_for_device_id(&p.a.device_id);
        assert!(!status.send_ready, "B is not send-ready toward A");
        assert_eq!(
            status.send_block_message, "Waiting for a transfer from this peer to finish applying",
            "B says its send waits on A's transfer"
        );

        let applied = p.b.sync().await;
        assert!(applied.success, "{:?}", applied.errors);
        assert_eq!(p.b.era_balance(), 15, "the staged pair applied");
        p.b.enter();
        assert!(
            !has_undecided_staged_receipt_from(&p.a.device_id).expect("barrier"),
            "the step B took holds nothing"
        );
    }

    /// The offline-bearer "no appliance" error names the anchor device the user
    /// connects, and never the deleted v1 "Path-B" concept.
    #[test]
    fn offline_bearer_no_appliance_message_is_v2_worded() {
        assert!(OFFLINE_BEARER_NO_APPLIANCE_MSG.contains("anchor device"));
        assert!(!OFFLINE_BEARER_NO_APPLIANCE_MSG.contains("Path-B"));
    }
}

/* ---------------------------- Result Structures ------------------------- */
