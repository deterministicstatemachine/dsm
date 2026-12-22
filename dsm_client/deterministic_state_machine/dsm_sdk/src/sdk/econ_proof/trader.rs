// SPDX-License-Identifier: MIT OR Apache-2.0

//! The trader's own proof a trade's proof extends (SoFi Amendment S48). A trade's one proof proves its vaults' steps
//! and the trader's position together, over the trader's proof at the position before: this device's own from its
//! store ([`OwnParent`]), and, for a relay that completes another device's trade, the one that device published
//! ([`published_parent`]). Core's prover checks what it is given; nothing here accepts anything.

use dsm::sofi::vault_proof::TraderParent;

use super::engine::D32;
use super::{bind, engine, history, job, recover, store, transport};

/// Where this device's own proof before a trade comes from: its store, read once the job making it has ended.
pub struct OwnParent {
    files: store::Files,
    /// The trade's position.
    position: u64,
}

impl OwnParent {
    /// This device's proof before its trade at `position`. Captured in the device's own context.
    pub fn of(position: u64) -> Result<Self, String> {
        Ok(Self {
            files: store::Files::of_this_device()?,
            position,
        })
    }

    fn before(&self) -> Result<u64, String> {
        match self.position.checked_sub(1) {
            Some(before) if before > 0 => Ok(before),
            Some(_) | None => Err("a trade at the register's first position".into()),
        }
    }

    /// Why the proof before the trade is neither held nor being made; `None` when it is one of them.
    pub fn not_coming(&self) -> Result<Option<String>, String> {
        let before = self.before()?;
        if job::is_queued(&self.files, before) {
            return Ok(None);
        }
        Ok(match store::at(&self.files, |s| s.carry_of(before))? {
            Some(_) => None,
            None => Some(format!("no proof at position {before}")),
        })
    }

    /// The proof before the trade with the history witness for the trade's position, once its job has ended. Blocks:
    /// called off the runtime.
    pub fn wait(&self) -> Result<TraderParent, String> {
        let before = self.before()?;
        job::wait_unqueued(&self.files, before);
        let (_, node) = store::at(&self.files, |s| s.carry_of(before))?
            .ok_or(format!("no proof at position {before}"))?;
        let siblings = store::at(&self.files, |s| s.history_for(self.position))?
            .ok_or(format!("no history witness for position {}", self.position))?;
        Ok(TraderParent {
            carry: bind::encode_carry(&engine::decode_node(&node)?)?,
            history: history::from_bytes(&siblings)?,
        })
    }
}

/// The proof the device `(genesis, device)` published at `before`, where its root is `root`, with the history witness
/// for the next position: the first published proof that verifies and states them, and whose witness folds to its
/// history. `None` when none is published, each candidate's reason logged.
pub async fn published_parent(
    set: &crate::sdk::storage_set::StorageSet,
    genesis: &D32,
    device: &D32,
    before: u64,
    root: &D32,
) -> Result<Option<TraderParent>, String> {
    let mut reasons = Vec::new();
    for node in recover::published_at(set, genesis, device, before, root).await? {
        let Some(s) = engine::statement(&node).filter(|_| engine::verify(&node)) else {
            reasons.push("a published proof does not verify".to_string());
            continue;
        };
        match recover::head_witness(set, genesis, device, before, &s.history).await {
            Ok(siblings) => {
                return Ok(Some(TraderParent {
                    carry: bind::encode_carry(&node)?,
                    history: siblings,
                }))
            }
            Err(why) => reasons.push(why),
        }
    }
    log::info!(
        "[econ-proof] no proof of position {before} is published under {}: {}",
        crate::util::text_id::encode_base32_crockford(&transport::locator(genesis, device, before)),
        reasons.join("; ")
    );
    Ok(None)
}
