// SPDX-License-Identifier: MIT OR Apache-2.0

//! What a resolved SoFi position's conditional carry is proven from, captured from this device's own objects when Core
//! admits the position (`sofi_advance::resolve_pending_position`, right after `admit_resolved_sofi_position`): the
//! claim this device registered at `K_root(q)` (F, signed, and the P it names), the exercise its resolution stood on,
//! each leg's setup as Core's evidence holds it and the claim this device registered at the setup's position, each
//! leg's vault's owner, creation position and `T` as the accepted genesis keeps them, a computed escrow leg's start
//! and match occupants as native resolution read them, and the ladder's objects from the evidence Core established the
//! facts over ([`super::sofi_enc`]). Nothing here is read from the network except a computed leg's cells, through the
//! same verifier call native resolution made, whose final reads it kept.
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

use super::conditional::{Computed, LadderObjects};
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
    pub computed: Option<Computed>,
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
    /// Whether Core resolved the position Realized (a capture is made of no other).
    pub realized: bool,
}

/// Why a resolved position's carry is not proven: a position the third program does not carry here, by name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Unproven {
    /// Core resolved the position Void: only a Realized resolution is proven (the AttemptLive and Void decisions are
    /// the owner's).
    Void,
    /// F names an attempt above zero for a leg: AttemptLive is pending with the owner.
    AttemptAboveZero { vault_id: D32, attempt: u64 },
}

impl core::fmt::Display for Unproven {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Void => f.write_str("a SoFi position Core resolved Void, which the conditional carry is not proven for"),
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

/// A computed escrow leg's start and match occupants, through the verifier call native resolution made for the
/// release (`read_computed_cells`): the cells it read final are kept, so nothing is read again.
fn computed_of<R: SofiReads + ?Sized>(verifier: &Verifier<'_, R>, terms: &dsm::sofi::wire::ComputedEscrowTerms) -> Result<Computed, String> {
    let read = verifier
        .read_computed_cells(terms)
        .map_err(|e| format!("the computed cells: {e:?}"))?
        .map_err(|e| format!("the computed cells are not established: {e:?}"))?;
    let start = read.start().value().ok_or("no occupant holds the start cell")?.to_vec();
    let matched = read.matched().map(|m| m.value().map(<[u8]>::to_vec).ok_or("no occupant holds the match cell")).transpose()?;
    Ok(Computed { start, matched })
}

/// The capture of a position Core resolved, from the objects its resolution stood on; Void and attempts above zero
/// are left unproven by name.
pub fn capture<R: SofiReads + ?Sized>(
    verifier: &Verifier<'_, R>,
    pinned: D32,
    precommit: &TraderPrecommitBody,
    fulfillment: &Signed<TraderFulfillmentBody>,
    exercise: &RecognizedExercise,
    established: &Established,
    realized: bool,
) -> Made {
    if !realized {
        return Made::Unproven(Unproven::Void);
    }
    if let Some(a) = fulfillment.body.attempts().iter().find(|a| a.attempt > 0) {
        return Made::Unproven(Unproven::AttemptAboveZero { vault_id: a.vault_id, attempt: a.attempt });
    }
    match capture_realized(verifier, pinned, precommit, fulfillment, exercise, established, realized) {
        Ok(c) => Made::Capture(Box::new(c)),
        Err(why) => Made::Failed(why),
    }
}

fn capture_realized<R: SofiReads + ?Sized>(
    verifier: &Verifier<'_, R>,
    pinned: D32,
    precommit: &TraderPrecommitBody,
    fulfillment: &Signed<TraderFulfillmentBody>,
    exercise: &RecognizedExercise,
    established: &Established,
    realized: bool,
) -> Result<Capture, String> {
    let Established::Facts(facts) = established else {
        return Err("a realized position whose exercise was refuted in hand".into());
    };
    let (pe, ev) = (facts.preimage(), facts.evidence());
    let claim = registered_claim(precommit, fulfillment)?;
    let closure = pe.settlement().closure().refs();
    let release_vault = match pe.settlement() {
        SettlementBody::Release { vault_id, .. } => Some(*vault_id),
        _ => None,
    };
    let mut escrow_terms = None;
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
        let mut computed = None;
        if release_vault == Some(leg.vault_id) {
            let Some(VaultLeafPre::State(s)) = ev.vault_leaves.get(&(leg.vault_id, dsm::sofi::derive::vault_state_key(&leg.vault_id))) else {
                return Err("the release's vault state is not in Core's evidence".into());
            };
            let terms = VaultTerms::resolve(ev, s).map_err(|e| format!("the release's terms: {e:?}"))?;
            escrow_terms = Some(ev.objects.get(&s.release_policy).ok_or("the release's terms object is not in Core's evidence")?.clone());
            if let VaultTerms::Computed(t) = terms {
                computed = Some(computed_of(verifier, &t)?);
            }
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
            computed,
        });
    }
    // A realized position's trader core folds (else Core's validation is Invalid: RealizeRootIsNotTheFold).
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
        escrow_terms,
    };
    Ok(Capture {
        claim,
        exercise: exercise.bytes().to_vec(),
        pinned,
        precommit_position: precommit.position(),
        legs,
        ladder,
        realized,
    })
}
