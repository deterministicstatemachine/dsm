// SPDX-License-Identifier: MIT OR Apache-2.0

//! A restore's head carry (24 words, the storage nodes and the device's own Pico; never another device or person). The
//! prover's store is not part of any backup: what the device's next carry rests on is read from what the device itself
//! published on the storage nodes, under its own locators, and verified before the restore installs anything (DSM
//! Amendment A49).
//!
//! - The carry at the register's head: the record under the device's locator at its head position whose carry,
//!   verified with the economic engine, owes nothing and states this device's genesis, device and register set, the
//!   head's root, and the entry digest of the claim Core's one-hop check accepted at the head. It stands for every step
//!   before the head: nothing earlier is read.
//! - The history witness for the next position: the 32 siblings of the next leaf in the register's fixed history tree,
//!   which the device published with its head carry under its witness locator. They are kept only when they fold, with
//!   the next leaf empty, to the history root the verified head carry states; that fold authenticates them. No earlier
//!   position's carry or entry is read.
//!
//! Nothing here accepts anything: acceptance stays Core's, through carries, and a kept carry is only the parent the
//! device's next carry is proven from.

use econ_aggregation::EconomicKind;

use super::bind::{self, NativeOwn};
use super::engine::{self, Node, D32};
use super::store::{self, MetricsRow, Verdict};
use super::{history, job, transport};

/// The head carry a restore verified, with the witness for the next position: what [`keep`] writes to the prover's
/// store once the restore installed the wallet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeadCarry {
    pub head: u64,
    node: Vec<u8>,
    next_history: Vec<u8>,
}

/// The carries under this device's locator at `position` that state a carry owing nothing with the root Core's
/// one-hop check accepted there, in index order. Cheap checks only: the proof is verified once, in [`head_carry`].
pub(super) async fn published_at(
    set: &crate::sdk::storage_set::StorageSet,
    genesis: &D32,
    device: &D32,
    position: u64,
    root: &D32,
) -> Result<Vec<Node>, String> {
    let found = transport::candidates(set, &transport::locator(genesis, device, position))
        .await
        .map_err(|e| format!("reading this device's locator at position {position}: {e}"))?;
    let owes_nothing = |owed: &D32| owed.iter().all(|b| *b == 0);
    Ok(found
        .records
        .into_iter()
        .map(|(node, _)| node)
        .filter(|node| {
            engine::statement(node).is_some_and(|s| {
                s.kind == EconomicKind::Carry && owes_nothing(&s.owed) && s.root == *root
            })
        })
        .collect())
}

/// The carry this device published at its register's head `head` (`root`, the root Core's one-hop check accepted
/// there, and `claim_entry`, the entry digest of the claim it accepted), verified with the economic engine and bound
/// to that head, with the history witness for the next position, which must fold to the history the carry states.
/// `None` when no published carry and witness are the head's (each candidate's reason logged); `Err` when the
/// locator could not be read.
pub fn head_carry(
    set: &crate::sdk::storage_set::StorageSet,
    runtime: &tokio::runtime::Handle,
    genesis: D32,
    device: D32,
    head: u64,
    root: D32,
    claim_entry: D32,
) -> Result<Option<HeadCarry>, String> {
    engine::init()?;
    let native = NativeOwn {
        set_id: set.id(),
        genesis,
        device,
        position: head,
        root,
        claim_entry,
    };
    let mut reasons = Vec::new();
    for node in runtime.block_on(published_at(set, &genesis, &device, head, &root))? {
        let s = match bind::check_own_carry(&node, &native) {
            Ok(s) => s,
            Err(why) => {
                reasons.push(why);
                continue;
            }
        };
        let next = match runtime.block_on(head_witness(set, &genesis, &device, head, &s.history)) {
            Ok(w) => w,
            Err(why) => {
                reasons.push(why);
                continue;
            }
        };
        return Ok(Some(HeadCarry {
            head,
            node: engine::encode_node(&node)?,
            next_history: history::to_bytes(&next),
        }));
    }
    log::info!(
        "[econ-proof] no published carry of position {head} is this device's{}",
        if reasons.is_empty() {
            String::new()
        } else {
            format!(": {}", reasons.join("; "))
        }
    );
    Ok(None)
}

/// A head whose claim is final and whose carry was never published, carried one step from its parent's: what the
/// one proof of the head reads besides the head's own objects.
pub struct Step<'a> {
    pub set: &'a crate::sdk::storage_set::StorageSet,
    pub runtime: &'a tokio::runtime::Handle,
    pub network_id: &'a [u8],
    pub genesis: D32,
    pub device: D32,
    pub head: u64,
    /// The root and claim entry Core's one-hop check accepted at the head.
    pub root: D32,
    pub claim_entry: D32,
    /// The parent's published carry, verified and bound to the parent ([`head_carry`]); none at the register's first
    /// position.
    pub parent: Option<&'a HeadCarry>,
}

impl Step<'_> {
    /// The job proving the head: the parent's carry and the witness for the head kept in this device's store first, as
    /// any job's parent is, then the head proven once, its admission established by Core's one-hop check.
    fn job(
        &self,
        own: Result<job::Own, String>,
        resolved: Option<job::ResolvedOwn>,
    ) -> Result<job::Job, String> {
        if let Some(parent) = self.parent {
            if parent.head + 1 != self.head {
                return Err(format!(
                    "the carry at {} is not the parent of the head {}",
                    parent.head, self.head
                ));
            }
            keep(parent)?;
        }
        let payer = job::payer_held(&own);
        Ok(job::Job {
            position: self.head,
            genesis: self.genesis,
            device: self.device,
            runtime: self.runtime.clone(),
            store: store::Files::of_this_device()?,
            network: self.network_id.to_vec(),
            set: self.set.clone(),
            own,
            payer,
            resolved,
            epoch: job::epoch(),
            admission: job::Admission::Established,
        })
    }

    /// The head's carry once its job passed: what the store kept of it, with the history witness for the next position.
    fn proven(&self, job: &job::Job) -> Result<HeadCarry, String> {
        job::prove_established(job)?;
        let files = store::Files::of_this_device()?;
        let (_, node) =
            store::at(&files, |s| s.carry_of(self.head))?.ok_or("the proven carry was not kept")?;
        let next_history = store::at(&files, |s| s.history_for(self.head + 1))?
            .ok_or("no history witness was kept")?;
        log::info!(
            "[econ-proof] the head {}'s carry proven one step from its parent's and published",
            self.head
        );
        Ok(HeadCarry {
            head: self.head,
            node,
            next_history,
        })
    }
}

/// A single-root head's carry, proven once from the parent's and `own`, the head's objects as the claim Core accepted
/// names them. A credit's source is the payer's step Core accepts through the payer's published carry, which the
/// credit's proof extends.
pub fn carry_single_root(step: &Step<'_>, own: job::Own) -> Result<HeadCarry, String> {
    if let [dsm::economic::credit::CreditSource::ValidatedPeerDebit(src)] =
        own.witness().credit_sources.as_slice()
    {
        let live = crate::sdk::economic_registers::LiveRegisterResolver {
            set: step.set,
            runtime: step.runtime.clone(),
            expected_network_id: step.network_id.to_vec(),
            checkpoint: crate::sdk::native_reserve::Checkpoint::Sealed,
        };
        let sofi = crate::sdk::sofi_reads::VerifierContext::new(step.set, None, None)
            .map_err(|e| format!("SoFi reads: {e}"))?;
        crate::sdk::economic_registers::resolve_peer(
            &live,
            step.network_id,
            &src.peer_genesis,
            &src.peer_devid,
            src.peer_economic_position,
            &sofi.peer_position_resolver(),
        )
        .map_err(|e| {
            format!(
                "the credit's source, the payer's step at {}: {e}",
                src.peer_economic_position
            )
        })?;
    }
    let job = step.job(Ok(own), None)?;
    step.proven(&job)
}

/// A resolved SoFi head's carry, from `held`, the claim `C_q` the register holds under the entry Core accepted there.
/// The outcome is the one Core's check selected. Realized, when the accepted root is P's realize root: the carry is
/// the trade's own proof, read with its exercise at the first leg's key. Void: proven once from the parent's, and the
/// parent's exact claim envelope when the parent is a single-root position.
pub fn carry_resolved(
    step: &Step<'_>,
    held: Vec<u8>,
    parent_envelope: Option<Vec<u8>>,
) -> Result<HeadCarry, String> {
    let decoded = dsm::sofi::wire::AuthorizedSofiResolutionClaim::decode(&held)
        .map_err(|e| format!("C_q: {e:?}"))?;
    let precommit = dsm::sofi::wire::TraderPrecommitBody::decode(decoded.precommit())
        .map_err(|e| format!("P: {e:?}"))?;
    let proof = if *precommit.realize_root() == step.root {
        job::ResolvedProof::Realized(trade_carry(step.set, &decoded, &precommit)?)
    } else {
        job::ResolvedProof::Void(engine::RawVoid {
            held,
            parent_envelope,
        })
    };
    let resolved = job::ResolvedOwn {
        proof,
        root: step.root,
        claim_entry: step.claim_entry,
    };
    let job = step.job(Err("a resolved SoFi position".into()), Some(resolved))?;
    step.proven(&job)
}

/// The carry the realized trade of `claim` (its P `precommit`) carries: read with the trade's exercise, as Core
/// recognizes it, at the key of its first leg.
fn trade_carry(
    set: &crate::sdk::storage_set::StorageSet,
    claim: &dsm::sofi::wire::AuthorizedSofiResolutionClaim,
    precommit: &dsm::sofi::wire::TraderPrecommitBody,
) -> Result<Vec<u8>, String> {
    let (_, fulfillment) = dsm::sofi::publication::recognize_fulfillment(claim.fulfillment())
        .ok_or("F in C_q is not a signed fulfillment")?;
    let leg = precommit.legs().first().ok_or("P names no leg")?;
    let attempt = fulfillment
        .body
        .attempts()
        .iter()
        .find(|a| a.vault_id == leg.vault_id)
        .ok_or("F names no attempt for P's first leg")?
        .attempt;
    let reads = crate::sdk::sofi_reads::VerifierContext::new(set, None, None)
        .map_err(|e| format!("SoFi reads: {e}"))?;
    let read = reads
        .verifier()
        .read_attempt_cell(&leg.vault_id, &leg.parent_root, attempt)
        .map_err(|e| format!("the first leg's key: {e:?}"))?
        .map_err(|missing| format!("the first leg's key is not decided yet: {missing:?}"))?;
    read.into_exercise()
        .filter(|exercise| exercise.fulfillment().body == fulfillment.body)
        .and_then(|exercise| exercise.realized_carry())
        .ok_or("the first leg's key does not hold the head's trade".into())
}

/// Keeps `carry`, which [`head_carry`] verified, in this device's prover store as the parent its next carry is proven
/// from, and records the restore's row.
pub fn keep(carry: &HeadCarry) -> Result<(), String> {
    let files = store::Files::of_this_device()?;
    store::at(&files, |st| {
        st.put_carry(carry.head, "recovered", &carry.node, &carry.next_history)
    })?;
    let mut row = MetricsRow::new("restore", carry.head);
    row.verdict = Verdict::Pass;
    store::at(&files, |s| s.record(&row))?;
    log::info!(
        "[econ-proof] kept the carry at position {} and the history witness for {} after the restore",
        carry.head,
        carry.head + 1
    );
    Ok(())
}

/// The history witness the device published with its carry at `q` (the siblings of leaf `q + 1`), the first under its
/// witness locator that folds, with that leaf empty, to `history`, the history the verified head carry states.
pub(super) async fn head_witness(
    set: &crate::sdk::storage_set::StorageSet,
    genesis: &D32,
    device: &D32,
    q: u64,
    history: &D32,
) -> Result<Vec<D32>, String> {
    let n = q.checked_add(1).ok_or("a position past every position")?;
    let found = transport::witness_candidates(set, &transport::witness_locator(genesis, device, q))
        .await
        .map_err(|e| format!("reading this device's witness locator at position {q}: {e}"))?;
    found
        .records
        .into_iter()
        .map(|(w, _)| w)
        .find(|w| econ_vault_step::history::fold(econ_vault_step::history::empty(0), n, w) == *history)
        .ok_or(format!(
            "no history witness published with the carry at position {q} folds to its history ({} read)",
            found.read
        ))
}
