// SPDX-License-Identifier: MIT OR Apache-2.0

//! What a resolved SoFi position's conditional carry is proven from, captured from this device's own objects when Core
//! admits the position (`sofi_advance::resolve_pending_position`, right after `admit_resolved_sofi_position`): the
//! claim this device registered at `K_root(q)` (F, signed, and the P it names), the exercise its resolution stood on,
//! each leg's setup as Core's evidence holds it and the claim this device registered at the setup's position, each
//! leg's vault's owner, creation position and `T` as the accepted genesis keeps them, a signed escrow release's terms
//! and the verdict holding its verdict cell as native resolution read it, and the ladder's objects from the evidence
//! Core established the facts over ([`super::sofi_enc`]). Nothing here is read from the network: the verdict cell is
//! read through the same verifier call native resolution made, whose final reads it kept.
//!
//! Proven: Realized, and Void when a signed escrow leg's verdict is on another outcome than the release's. Left
//! unproven by name: a computed escrow release (no carry: its branch is its outcome program's to decide), any other
//! Void, and an attempt above zero (AttemptLive).
//!
//! What the job adds on the prover thread ([`super::job`]): the trader's carry at P, its history entries and authority,
//! and each leg's owner's creation step fields, read by the addresses the owner's carry and manifest name, as Core's
//! `step_objects` reads them.

use dsm::sofi::exercise::RecognizedExercise;
use dsm::sofi::facts::Established;
use dsm::sofi::publication::{Publication, Signed};
use dsm::sofi::resolve::{SofiReads, Verifier};
use dsm::sofi::validation::{VaultLeafPre, VaultTerms};
use dsm::sofi::wire::{SettlementBody, TraderFulfillmentBody, TraderPrecommitBody, ValidationRef};

use super::conditional::{LadderObjects, SignedLeg};
use super::engine::D32;
use super::sofi_enc;

/// A leg of P as this device holds it, before the owner's creation step fields are read.
#[derive(Clone, Debug)]
pub struct LegCapture {
    pub vault_id: D32,
    /// The setup envelope Core's evidence holds at the leg's `ρ`, exact bytes.
    pub setup: Vec<u8>,
    /// The position the setup names (this device's), and the claim this device registered there, exact bytes.
    pub setup_position: u64,
    pub setup_claim: Vec<u8>,
    /// Whether the exercise's closure carries the setup.
    pub closure: bool,
    /// The vault's owner and creation position, from the accepted genesis this device kept.
    pub owner_genesis: D32,
    pub owner_device: D32,
    pub create_position: u64,
    /// `T`, the step statement of the owner's carry the genesis was accepted through, as kept with the genesis.
    pub statement: D32,
}

/// Everything captured at the admission of a resolved SoFi position, or why its carry is left unproven.
#[derive(Clone, Debug)]
pub struct Capture {
    pub claim: Vec<u8>,
    pub exercise: Vec<u8>,
    pub pinned: D32,
    /// P's position: the trader's carry at it is the conditional carry's parent.
    pub precommit_position: u64,
    pub legs: Vec<LegCapture>,
    pub ladder: LadderObjects,
    /// Whether Core resolved the position Realized; else Void by a signed escrow verdict on another outcome.
    pub realized: bool,
}

/// Why a resolved position's carry is not proven: a position the third program does not carry here, by name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Unproven {
    /// The release's vault is a computed escrow vault: a computed escrow position has no conditional carry (its branch
    /// is its outcome program's to decide, which no carry proves), and a receiver refuses it.
    ComputedEscrow { vault_id: D32 },
    /// Core resolved the position Void other than by a signed escrow verdict on another outcome, the one Void the
    /// third program proves.
    VoidNotByVerdict,
    /// F names an attempt above zero for a leg: AttemptLive is pending with the owner.
    AttemptAboveZero { vault_id: D32, attempt: u64 },
}

impl core::fmt::Display for Unproven {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::ComputedEscrow { .. } => f.write_str(
                "a SoFi position releasing a computed escrow vault, which has no conditional carry: its branch is its \
                 outcome program's to decide, which no carry proves",
            ),
            Self::VoidNotByVerdict => f.write_str(
                "a SoFi position Core resolved Void other than by a signed escrow verdict on another outcome, the one \
                 Void the conditional carry is proven for",
            ),
            Self::AttemptAboveZero { attempt, .. } => write!(
                f,
                "a SoFi position whose fulfillment names attempt {attempt} for a leg (AttemptLive, pending with the owner)"
            ),
        }
    }
}

/// What a job is made from: the capture, a position left unproven by name, or why the capture failed.
pub enum Made {
    Capture(Box<Capture>),
    Unproven(Unproven),
    Failed(String),
}

/// The claim this device registered at `K_root(q)`: F in its envelope and the P it names, as `install_fulfillment`
/// built it; held to the claim Core derives from P and F at `K_root(q)`.
fn registered_claim(precommit: &TraderPrecommitBody, fulfillment: &Signed<TraderFulfillmentBody>) -> Result<Vec<u8>, String> {
    let f_bytes = Publication::Fulfillment { body: &fulfillment.body, signature: &fulfillment.signature }
        .object_bytes()
        .map_err(|e| format!("F's envelope: {e}"))?;
    let claim = dsm::sofi::wire::AuthorizedSofiResolutionClaim::new(f_bytes, precommit.encode())
        .map_err(|e| format!("the claim at K_root(q): {e}"))?
        .encode();
    let own = dsm::sofi::derive::resolution_claim(precommit, &fulfillment.body);
    let k_root = dsm::economic::register::economic_root_register_key(&own.genesis, &own.device_id, own.position);
    match dsm::economic::register::root_claim_naming(&claim, &k_root) {
        Some(dsm::economic::claim_envelope::RegisteredEconomicClaim::ConditionalSofi(held)) if held == own => Ok(claim),
        _ => Err("the claim rebuilt from P and F is not the one Core derives at K_root(q)".into()),
    }
}

/// The claim this device registered at `position`, exact bytes, held to the setup's `claim_ref`.
fn setup_claim(position: u64, claim_ref: &D32) -> Result<Vec<u8>, String> {
    let (_, claim) = crate::storage::client_db::economic_lineage::get_frozen_root_claim(position)
        .map_err(|e| format!("the frozen claim at {position}: {e}"))?
        .ok_or(format!("no frozen claim at the setup's position {position}"))?;
    if dsm::economic::claim_envelope::economic_root_claim_envelope_digest(&claim) != *claim_ref {
        return Err(format!("the claim frozen at {position} is not the one the setup names"));
    }
    Ok(claim)
}

/// The capture of a position Core resolved, from the objects its resolution stood on; a computed escrow release, a
/// Void not by a signed escrow verdict on another outcome, and attempts above zero are left unproven by name.
pub fn capture<R: SofiReads + ?Sized>(
    verifier: &Verifier<'_, R>,
    pinned: D32,
    precommit: &TraderPrecommitBody,
    fulfillment: &Signed<TraderFulfillmentBody>,
    exercise: &RecognizedExercise,
    established: &Established,
    realized: bool,
) -> Made {
    if let Some(a) = fulfillment.body.attempts().iter().find(|a| a.attempt > 0) {
        return Made::Unproven(Unproven::AttemptAboveZero { vault_id: a.vault_id, attempt: a.attempt });
    }
    match capture_resolved(verifier, pinned, precommit, fulfillment, exercise, established, realized) {
        Ok(Ok(c)) => Made::Capture(Box::new(c)),
        Ok(Err(why)) => Made::Unproven(why),
        Err(why) => Made::Failed(why),
    }
}

/// The verdict holding a signed escrow release's verdict cell, through the verifier call native resolution made for
/// the release (`read_verdict_cell`): the cell it read final is kept, so nothing is read again. Its exact bytes and
/// its outcome.
fn verdict_of<R: SofiReads + ?Sized>(verifier: &Verifier<'_, R>, verdict_cell: &D32) -> Result<(Vec<u8>, Vec<u8>), String> {
    let read = verifier
        .read_verdict_cell(verdict_cell)
        .map_err(|e| format!("the verdict cell: {e:?}"))?
        .map_err(|e| format!("the verdict cell is not established: {e:?}"))?;
    let bytes = read.value().ok_or("no verdict holds the verdict cell")?.to_vec();
    let outcome = read.verdict().ok_or("no verdict holds the verdict cell")?.outcome().to_vec();
    Ok((bytes, outcome))
}

fn capture_resolved<R: SofiReads + ?Sized>(
    verifier: &Verifier<'_, R>,
    pinned: D32,
    precommit: &TraderPrecommitBody,
    fulfillment: &Signed<TraderFulfillmentBody>,
    exercise: &RecognizedExercise,
    established: &Established,
    realized: bool,
) -> Result<Result<Capture, Unproven>, String> {
    let Established::Facts(facts) = established else {
        if realized {
            return Err("a realized position whose exercise was refuted in hand".into());
        }
        return Ok(Err(Unproven::VoidNotByVerdict));
    };
    let (pe, ev) = (facts.preimage(), facts.evidence());
    let claim = registered_claim(precommit, fulfillment)?;
    let closure = pe.settlement().closure().refs();
    let release = match pe.settlement() {
        SettlementBody::Release { vault_id, verdict_cell, outcome, .. } => Some((*vault_id, *verdict_cell, outcome.clone())),
        _ => None,
    };
    let mut signed = None;
    let mut legs = Vec::with_capacity(precommit.legs().len());
    for leg in precommit.legs() {
        let setup = ev.setups.get(&leg.setup_ref).ok_or("a leg's setup is not in Core's evidence")?.clone();
        let body = econ_vault_step::sofi_setups_program::parse(&setup).ok_or("a leg's setup does not parse")?;
        let kept = crate::storage::client_db::sofi_vault_genesis::kept(&leg.vault_id)
            .map_err(|e| format!("the kept genesis: {e}"))?
            .ok_or("a leg's vault genesis is not kept on this device")?;
        let preimage = dsm::sofi::wire::VaultGenesisPreimage::decode(&kept.preimage).map_err(|e| format!("the kept genesis: {e:?}"))?;
        let state = &preimage.state;
        if (state.owner_genesis, state.owner_device_id, state.create_position)
            != (kept.owner.genesis, kept.owner.device_id, kept.owner.position)
        {
            return Err("the kept genesis names another creation than its owner's".into());
        }
        if let Some((vault_id, verdict_cell, outcome)) = release.as_ref().filter(|(v, ..)| *v == leg.vault_id) {
            let Some(VaultLeafPre::State(s)) = ev.vault_leaves.get(&(leg.vault_id, dsm::sofi::derive::vault_state_key(&leg.vault_id))) else {
                return Err("the release's vault state is not in Core's evidence".into());
            };
            match VaultTerms::resolve(ev, s).map_err(|e| format!("the release's terms: {e:?}"))? {
                VaultTerms::Computed(_) => return Ok(Err(Unproven::ComputedEscrow { vault_id: *vault_id })),
                VaultTerms::Market(_) => return Err("a release against a market vault".into()),
                VaultTerms::Escrow(_) => {}
            }
            let terms = ev.objects.get(&s.release_policy).ok_or("the release's terms object is not in Core's evidence")?.clone();
            let (verdict, held) = verdict_of(verifier, verdict_cell)?;
            if realized != (held == *outcome) {
                if realized {
                    return Err("a realized release whose verdict cell holds a verdict on another outcome".into());
                }
                return Ok(Err(Unproven::VoidNotByVerdict));
            }
            signed = Some(SignedLeg { terms, verdict, verdict_cell: *verdict_cell });
        }
        legs.push(LegCapture {
            vault_id: leg.vault_id,
            setup_claim: setup_claim(body.position, &body.claim_ref)?,
            setup_position: body.position,
            setup,
            closure: closure.contains(&ValidationRef::Setup { setup_ref: leg.setup_ref }),
            owner_genesis: kept.owner.genesis,
            owner_device: kept.owner.device_id,
            create_position: kept.owner.position,
            statement: kept.owner.statement,
        });
    }
    // A Void the third program proves is a signed escrow verdict on another outcome.
    if !realized && signed.is_none() {
        return Ok(Err(Unproven::VoidNotByVerdict));
    }
    // A resolved position's trader core folds (else Core's validation is Invalid: RealizeRootIsNotTheFold).
    let fold = dsm::sofi::validation::realize_root(pe.trader_core(), precommit.external_commitment())
        .map_err(|e| format!("the trader core's fold: {e:?}"))?;
    let (objs, tpols) = sofi_enc::ladder_objects(pe, ev)?;
    let ladder = LadderObjects {
        input: sofi_enc::input(precommit, pe, Some(fold))?,
        evidence: sofi_enc::facts(precommit, pe, ev)?,
        member: closure.contains(&precommit.parent_reference()),
        ws: sofi_enc::ws_records(pe, ev)?,
        objs,
        tpols,
        signed,
    };
    Ok(Ok(Capture {
        claim,
        exercise: exercise.bytes().to_vec(),
        pinned,
        precommit_position: precommit.position(),
        legs,
        ladder,
        realized,
    }))
}
