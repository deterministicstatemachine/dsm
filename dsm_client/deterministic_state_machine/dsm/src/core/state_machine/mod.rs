// SPDX-License-Identifier: MIT OR Apache-2.0

//! The device's state machine: the canonical Per-Device SMT head (§2.2) and
//! the one transition path onto it, `DeviceState::advance`.

pub mod random_walk;
pub mod utils;

use crate::types::error::DsmError;
use crate::types::operations::Operation;
use crate::types::state_types::State;

pub use utils::constant_time_eq;

/// Core state machine — Per-Device SMT head (§2.2).
///
/// All transitions route through `prepare_advance_relationship`, which uses
/// `DeviceState::advance()`; `device_state` IS the canonical head.
#[derive(Clone, Debug)]
pub struct StateMachine {
    /// Canonical device state per §2.2: SMT root + device-level balances +
    /// per-relationship chain tips. This IS the device head, and only a head
    /// Core realized is ever held here.
    device_state: Option<crate::types::device_state::RealizedHead>,
}

impl StateMachine {
    /// Create a new state machine instance
    pub fn new() -> Self {
        StateMachine { device_state: None }
    }

    /// Get the canonical device state (§2.2 SMT head).
    pub fn device_head(&self) -> Option<&crate::types::device_state::RealizedHead> {
        self.device_state.as_ref()
    }

    /// Install a head Core realized (MR-DSM-0243/0244): the genesis head, a
    /// head restored from this device's persisted encoding, or the result of
    /// one of Core's transitions. A head assembled any other way is not a
    /// `RealizedHead` and does not compile here.
    pub fn set_device_head(&mut self, head: crate::types::device_state::RealizedHead) {
        self.device_state = Some(head);
    }

    /// Get a compatibility State view from DeviceState. Used by legacy
    /// callers during migration; prefer `device_head()` for new code.
    pub fn current_state(&self) -> Option<State> {
        // The canonical DeviceState head is the SOLE source of truth. There is no
        // override: the removed `legacy_state` field once let a pinned `State` win
        // over the head, which is exactly how a stale snapshot came to shadow a
        // correct canonical balance. The compat `State` is now always SYNTHESIZED
        // from the head, so it can never diverge from it.
        let ds = self.device_state.as_ref()?;
        let device_info =
            crate::types::state_types::DeviceInfo::new(ds.devid(), ds.public_key().to_vec());
        let hash = if ds.relationship_count() == 0 && ds.balances_snapshot().is_empty() {
            ds.legacy_anchor().unwrap_or_else(|| ds.root())
        } else {
            ds.root()
        };
        let mut token_balances = std::collections::HashMap::new();
        // Project DeviceState.balances (keyed by 32-byte policy_commit) into the
        // legacy `State.token_balances` format (keyed by the canonical
        // `{prefix}|{token_id}` string) so `balance.list` and other legacy
        // readers can find balances by their ticker suffix.
        //
        // A balance whose token cannot be named is OMITTED. It previously fell
        // back to a `{prefix}|?` placeholder, which surfaced every created
        // token in the wallet as "?" — a row that is present but wrong. Absent
        // is the honest failure mode; the canonical balance is unaffected
        // either way, since `policy_commit` remains its real key.
        let public_key = ds.public_key();
        for (pc, val) in ds.balances_snapshot() {
            let Some(key) = crate::core::token::canonical_balance_key_for_commit(pc, public_key)
            else {
                continue;
            };
            token_balances.insert(
                key,
                crate::types::token_types::Balance::from_state(*val, hash),
            );
        }
        Some(State {
            device_info,
            hash,
            token_balances,
            ..State::default()
        })
    }

    /// Compute the next AdvanceOutcome for a relationship without installing it.
    ///
    /// Pure prepare phase of the spec-canonical transition path (§2.2, §4.2):
    /// builds the entropy from hash-adjacency inputs, extends the chain by
    /// one state, computes the SMT-replace witness, and produces the outcome.
    /// The in-memory device head is NOT mutated. Caller must subsequently
    /// `commit_advance(&outcome)` to install it as the head.
    ///
    /// This split exists so callers can persist the outcome (e.g. BCR dual
    /// write) BEFORE installing it, enabling true fail-closed atomicity:
    /// if persistence fails, the in-memory head stays on the prior state
    /// and the failure is surfaced to the caller.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_advance_relationship(
        &self,
        rel_key: [u8; 32],
        counterparty_devid: [u8; 32],
        operation: Operation,
        deltas: &[crate::types::device_state::BalanceDelta],
        offline: Option<crate::types::device_state::OfflineMove>,
    ) -> Result<crate::types::device_state::AdvanceOutcome, DsmError> {
        let ds = self.device_state.as_ref().ok_or_else(|| {
            DsmError::state_machine(
                "DeviceState not initialized — call set_state with genesis first",
            )
        })?;

        // Core derives the transition's one entropy inside `advance`, from
        // the relationship tip (Part VII step 3). Nothing is passed in.
        ds.advance(rel_key, counterparty_devid, operation, deltas, offline)
    }

    /// The successor an admitted payment staged, installed once its
    /// admission is final: see
    /// [`crate::types::device_state::RealizedHead::install_admitted_candidate`].
    /// Pure, as [`Self::prepare_advance_relationship`] is: the caller persists
    /// the outcome, then commits it.
    pub fn install_admitted_candidate(
        &self,
        registered: &crate::economic::register::RegisteredEconomicRoot,
        successor: &crate::economic::successor_evidence::VerifiedDsmSuccessor,
        candidate: &crate::types::device_state::RelationshipChainState,
        deltas: &[crate::types::device_state::BalanceDelta],
    ) -> Result<crate::types::device_state::AdvanceOutcome, DsmError> {
        self.device_state
            .as_ref()
            .ok_or_else(|| DsmError::state_machine("install: no device head"))?
            .install_admitted_candidate(registered, successor, candidate, deltas)
    }

    /// Install a previously prepared AdvanceOutcome as the new device head.
    ///
    /// Pairs with `prepare_advance_relationship`. After this returns the
    /// in-memory head reflects the outcome.
    /// Attach or clear the pending economic admission on the CURRENT head, so
    /// the next `advance` sees it. The faucet-claim accepting gate REQUIRES a
    /// matching `Prepared` admission on the head — this is the one sanctioned
    /// way the orchestration layer puts it there. The commit seam's
    /// head-carries check then keeps the durable head and the durable pending
    /// row in agreement.
    pub fn attach_pending_economic_admission(
        &mut self,
        pending: Option<crate::economic::admission::PendingEconomicAdmission>,
    ) {
        if let Some(head) = self.device_state.take() {
            self.device_state = Some(head.with_pending_economic_admission(pending));
        }
    }

    pub fn commit_advance(&mut self, outcome: &crate::types::device_state::AdvanceOutcome) {
        self.device_state = Some(outcome.new_device_state.clone());
    }
}

impl Default for StateMachine {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod state_machine_tests {
    use super::*;

    /// REGRESSION — the 8XK incident. A pinned legacy `State` must never be able
    /// to shadow the canonical DeviceState head. The override field is gone, so
    /// `current_state()` can only ever reflect the head. If this file ever
    /// reintroduces a way to pin a `State` that wins over the head, this fails to
    /// compile or fails here — and a stale snapshot could again show the wrong
    /// balance over a correct canonical head.
    #[test]
    fn current_state_always_reflects_the_canonical_head_never_an_override() {
        let devid = [0x42u8; 32];
        // The head holds ERA through the ONLY path that produces ERA in the real
        // system: admitted faucet claims on the device's self-loop, the protocol
        // payout each. The subject here is that `current_state` reflects the
        // canonical head rather than an override — but how the head came to hold
        // a balance is not incidental: a restored, invented balance would make
        // this test pass against a head no device could ever have.
        let head =
            crate::types::device_state::DeviceState::genesis_head(devid, devid, vec![0xAAu8; 32])
                .into_head()
                .admitted_faucet_claim(0)
                .expect("faucet claim")
                .admitted_faucet_claim(1)
                .expect("faucet claim")
                .admitted_faucet_claim(2)
                .expect("faucet claim");

        let mut sm = StateMachine::new();
        sm.set_device_head(crate::types::device_state::RealizedHead::of(head.clone()));

        let cs = sm.current_state().expect("state from head");
        let era = cs
            .token_balances
            .values()
            .map(|b| b.value())
            .max()
            .unwrap_or(0);
        assert_eq!(
            era,
            3 * crate::economic::native_reserve::ERA_FAUCET_PAYOUT,
            "current_state must reflect the canonical head's balance"
        );
        assert_eq!(cs.hash, head.root(), "hash is the canonical SMT root");
    }
}
