// SPDX-License-Identifier: Apache-2.0
//! Relaying (§33), and the line it must not cross.
//!
//! **Any device may carry immutable signed protocol objects to storage. Only
//! the owning device may touch its own admission, fence, lineage and leaf
//! cache** (owner ruling). Those are two different operations and this
//! module is one of them: everything here takes a fulfillment id and a
//! committed set, holds no `CoreSDK`, reads no device head, and writes
//! nothing local but the progress of its own route writes. The owner-local
//! half — `complete_pending_fulfillment` and `resolve_pending_position` —
//! stays in `sofi_advance`.
//!
//! A relay creates nothing and decides nothing. `F` and `C_q` are signed by
//! the trader (SoFi Amendment S20), so a relayer carrying them adds no
//! authority of its own and can author neither. The exercise it carries is
//! the value Core reads as holding one of the fulfillment's leg cells, or,
//! when none holds it and the pair is registered, the exercise Core rebuilds
//! from the position's public objects (SoFi Amendment S25): a function of
//! public objects, so whoever builds it builds the trader's bytes. The
//! exercise carries the trader's signed `C_q` too, so a fulfillment whose
//! exercise holds a vault key can always be registered from that exercise's
//! bytes, whatever its trader withholds. Every write goes along its cell's
//! route from the leader (storage spec §9). Nothing here re-gates on
//! conformance: that gate is the PRODUCER's discipline before it publishes,
//! not a second opinion at every carrier.
use dsm::economic::claim_envelope::RegisteredEconomicClaim;
use dsm::economic::register::read_root_cell;
use dsm::route_chain::CellReading;
use dsm::sofi::exercise::{attempt_resolution, AttemptCell, RecognizedExercise};
use dsm::sofi::publication::{Publication, Signed};
use dsm::sofi::registration::Registration;
use dsm::sofi::storage::Resolved;
use dsm::sofi::wire::{TraderFulfillmentBody, TraderPrecommitBody};
use dsm::types::error::DsmError;

use crate::sdk::route_seats::{
    read_cell, read_cell_kept, root_claim_final, write_recorded, write_recorded_position,
    NodeSeats, WriteReport,
};
use crate::sdk::sofi_exercise::{attempt_cell, LegWrite};
use crate::sdk::sofi_publish::{fetch_fulfillment, fetch_precommit};
use crate::sdk::sofi_reads::{verifier_error, VerifierContext};
use crate::sdk::sofi_register::cells_of;
use crate::sdk::storage_set::StorageSet;

type D32 = [u8; 32];

fn refuse(what: impl std::fmt::Display) -> DsmError {
    DsmError::invalid_operation(format!("sofi relay: {what}"))
}

/// What a relay carried. Nothing here is a claim about registration or
/// resolution: those are Core's, from the cells' route chains.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Relayed {
    pub fulfillment_id: D32,
    pub position: u64,
    /// What the pair's write produced at each route position of `s(q)`,
    /// `K_ful(q)` first, then `K_root(q)`.
    pub pair: [WriteReport; 2],
    /// Every leg key the exercise was carried to. Empty when no leg cell is
    /// held by this fulfillment's exercise and it is not rebuilt yet: its
    /// pair is not registered, or an object it is built from is not in hand.
    pub legs: Vec<LegWrite>,
}

/// The two objects a relay works from, fetched by content address alone.
async fn objects(
    set: &StorageSet,
    fulfillment_id: &D32,
) -> Result<(Signed<TraderFulfillmentBody>, TraderPrecommitBody), DsmError> {
    let Resolved::Kept(fulfillment) = fetch_fulfillment(set, fulfillment_id).await? else {
        return Err(refuse(
            "the fulfillment is not Stored; there is nothing to relay",
        ));
    };
    let Resolved::Kept(precommit) = fetch_precommit(set, fulfillment.body.precommit_id()).await?
    else {
        return Err(refuse(
            "the fulfillment's P is not Stored; there is nothing to relay",
        ));
    };
    Ok((fulfillment, precommit))
}

/// The position pair of a fulfillment: `F` at `K_ful(q)`, and at `K_root(q)`
/// `F` with the `P` it names (SoFi Amendment S40), whose `C_q` is derived
/// from the two. A relayer signs nothing: `F`'s own signature is the
/// authority, so any holder of `F` and `P` carries the pair. `K_root(q)` held
/// by another claim loses `F` there, so there is no pair to carry.
async fn carry_pair(
    set: &StorageSet,
    fulfillment: &Signed<TraderFulfillmentBody>,
    precommit: &TraderPrecommitBody,
) -> Result<[WriteReport; 2], DsmError> {
    let cells = cells_of(set, precommit, &fulfillment.body)?;
    let f_bytes = Publication::Fulfillment {
        body: &fulfillment.body,
        signature: &fulfillment.signature,
    }
    .object_bytes()
    .map_err(refuse)?;
    let derived = dsm::sofi::derive::resolution_claim(precommit, &fulfillment.body);
    let seats = NodeSeats::new(set)?;
    // A claim final at K_root holds it for good: kept once read final.
    let evidence = read_cell_kept(
        &seats,
        cells.root().routed(),
        &cells.root().keeps(),
        |evidence| root_claim_final(cells.root(), evidence),
    )
    .await;
    if let Ok(CellReading::Held { object: held, .. }) = read_root_cell(cells.root(), &evidence) {
        if !matches!(&held, RegisteredEconomicClaim::ConditionalSofi(claim, _) if *claim == derived)
        {
            return Err(refuse(
                "K_root(q) holds another claim: the fulfillment is lost at its position, and \
                 there is no pair to carry",
            ));
        }
    }
    let claim =
        dsm::sofi::wire::AuthorizedSofiResolutionClaim::new(f_bytes.clone(), precommit.encode())
            .map_err(refuse)?
            .encode();
    write_recorded_position(set, &cells, &f_bytes, &claim).await
}

/// Every leg key a fulfillment names: `K^(a_j)` of `v_j` at the parent `R_j`
/// its `P` names.
fn leg_cells(
    set: &StorageSet,
    fulfillment: &Signed<TraderFulfillmentBody>,
    precommit: &TraderPrecommitBody,
) -> Result<Vec<(D32, D32, u64, AttemptCell)>, DsmError> {
    let mut cells = Vec::new();
    for attempt in fulfillment.body.attempts() {
        // An attempt naming a vault P has no leg for names no key: P gives
        // no parent for it. Core refutes such an F in hand (conformance item
        // 4), and skips the key it holds once that cell is final, so the
        // relay carries the exercise to the keys P does name. Refusing the
        // whole relay left a leader-held copy unfinished and the vault's key
        // held for good (SA-86).
        let Some(leg) = precommit
            .legs()
            .iter()
            .find(|l| l.vault_id == attempt.vault_id)
        else {
            log::info!("[sofi relay] an attempt names a vault P has no leg for; it names no key");
            continue;
        };
        cells.push((
            leg.vault_id,
            leg.parent_root,
            attempt.attempt,
            attempt_cell(set, &leg.vault_id, &leg.parent_root, attempt.attempt)?,
        ));
    }
    Ok(cells)
}

/// The exercise of `fulfillment` holding one of its leg keys, with the exact
/// bytes Core read as holding it. `None` when no leg key is held by this
/// fulfillment's exercise.
async fn held_exercise(
    set: &StorageSet,
    cells: &[(D32, D32, u64, AttemptCell)],
    fulfillment: &Signed<TraderFulfillmentBody>,
) -> Result<Option<(RecognizedExercise, Vec<u8>)>, DsmError> {
    let seats = NodeSeats::new(set)?;
    for (.., cell) in cells {
        let evidence = read_cell(&seats, cell.routed(), &cell.keeps()).await;
        let read = match attempt_resolution(cell, &evidence) {
            Ok(read) => read,
            Err(undecided) => {
                log::info!("[sofi relay] a leg cell is not decided yet: {undecided:?}");
                continue;
            }
        };
        // The exact bytes Core read as holding the cell, when the exercise
        // they are is this fulfillment's.
        if let (Some(object), Some(value)) = (read.exercise(), read.value()) {
            if object.fulfillment().body == fulfillment.body {
                return Ok(Some((object.clone(), value.to_vec())));
            }
        }
    }
    Ok(None)
}

/// `fulfillment`'s exercise, rebuilt from its public objects once its pair is
/// registered on it (SoFi Amendment S25): `F` as `K_ful(q)` holds it, the
/// `C_q` final at `K_root(q)`, `P`, `P(E)` under its locator, and the closure
/// every verifier acquires. `None` while the pair is not registered on this
/// `F` or an object is not yet in hand: nothing is carried, and nothing is
/// decided.
async fn rebuilt_exercise(
    set: &StorageSet,
    fulfillment: &Signed<TraderFulfillmentBody>,
    precommit: &TraderPrecommitBody,
) -> Result<Option<Vec<u8>>, DsmError> {
    let ctx = VerifierContext::new(set, None, None)?;
    let verifier = ctx.verifier();
    let registration = match verifier
        .read_registration(
            precommit.genesis(),
            precommit.device_id(),
            fulfillment.body.position(),
            precommit.void_root(),
        )
        .map_err(verifier_error)?
    {
        Ok(registration) => registration,
        Err(missing) => {
            log::info!("[sofi relay] the position pair is not decided yet: {missing:?}");
            return Ok(None);
        }
    };
    if !matches!(
        registration.registration(),
        Registration::Registered(held) if held.body == fulfillment.body
    ) {
        log::info!("[sofi relay] the pair is not registered on this F; no exercise is rebuilt");
        return Ok(None);
    }
    // The trade's proof extends the trader's own at the position before, which
    // the trader published before it claimed this one (SoFi Amendment S48).
    let Some(parent) = crate::sdk::econ_proof::trader::published_parent(
        set,
        precommit.genesis(),
        precommit.device_id(),
        precommit.position(),
        precommit.void_root(),
    )
    .await
    .map_err(|e| {
        DsmError::storage(
            format!("the trader's proof at the position before: {e}"),
            None::<std::io::Error>,
        )
    })?
    else {
        return Ok(None);
    };
    match verifier
        .rebuild_exercise_for_its_keys(precommit, fulfillment, parent)
        .map_err(verifier_error)?
    {
        Ok(exercise) => Ok(Some(exercise.bytes().to_vec())),
        Err(missing) => {
            log::info!("[sofi relay] the exercise is not rebuilt yet: {missing:?}");
            Ok(None)
        }
    }
}

/// Carry the exercise `bytes` to every leg key its `F` names.
async fn carry_exercise(
    set: &StorageSet,
    cells: Vec<(D32, D32, u64, AttemptCell)>,
    bytes: &[u8],
) -> Result<Vec<LegWrite>, DsmError> {
    // The one exercise names every leg's key, so the same bytes belong at
    // each of them; Core counts only an exercise naming the key it sits at,
    // so carrying it where it names nothing would carry nothing. Every key
    // is checked before anything is carried.
    for (vault_id, parent_root, attempt, _) in &cells {
        if dsm::sofi::exercise::exercise_names_key(bytes, vault_id, parent_root, *attempt).is_none()
        {
            return Err(refuse(
                "the exercise found does not name every key its F does",
            ));
        }
    }
    let recognized = dsm::sofi::exercise::recognize_exercise(bytes)
        .ok_or_else(|| refuse("the exercise found is not one operation's"))?;
    // Each leg's key is its own vault's cell on its own route: the legs are
    // carried at once, as `write_exercise` writes them, and reported in the
    // order `F` names them; the header cells follow once every key holds it
    // at its leader.
    let legs = futures::future::try_join_all(cells.into_iter().map(
        |(vault_id, parent_root, attempt, cell)| async move {
            let write = write_recorded(set, cell.routed(), &cell.keeps(), bytes).await?;
            Ok::<_, DsmError>(LegWrite {
                vault_id,
                parent_root,
                attempt,
                key: *cell.routed().key(),
                leader: write.leader(),
            })
        },
    ))
    .await?;
    crate::sdk::sofi_exercise::with_headers(set, &recognized, bytes, legs).await
}

/// §33: complete a fulfillment whose hops are not all final, from nothing
/// the trader carries.
///
/// The exercise is the value Core reads as holding one of the fulfillment's
/// leg cells, taken from that cell's reads and carried VERBATIM to every leg
/// key the fulfillment names. The position pair is carried with the trader's
/// signed `C_q`: the one `K_root(q)` holds, or the one that exercise carries.
/// When no leg cell is held by this fulfillment's exercise, the pair is
/// carried only when `K_root(q)` already holds the trader's claim, and once
/// the pair is registered the exercise is rebuilt from the position's public
/// objects (SoFi Amendment S25) and carried to every leg key. One not
/// rebuilt yet is reported rather than papered over.
pub async fn relay_fulfillment(
    set: &StorageSet,
    fulfillment_id: &D32,
) -> Result<Relayed, DsmError> {
    let (fulfillment, precommit) = objects(set, fulfillment_id).await?;
    let cells = leg_cells(set, &fulfillment, &precommit)?;
    let held = held_exercise(set, &cells, &fulfillment).await?;
    let pair = carry_pair(set, &fulfillment, &precommit).await?;
    let legs = match held {
        Some((_, bytes)) => carry_exercise(set, cells, &bytes).await?,
        None => match rebuilt_exercise(set, &fulfillment, &precommit).await? {
            Some(bytes) => carry_exercise(set, cells, &bytes).await?,
            None => Vec::new(),
        },
    };
    Ok(Relayed {
        fulfillment_id: *fulfillment_id,
        position: fulfillment.body.position(),
        pair,
        legs,
    })
}

/// Carry the exercise holding `attempt`'s key along every leg key its `F`
/// names, and nothing else. For an exercise whose pair is already decided
/// (registered, or lost to another claim) that still holds a key it has not
/// made final: Core skips or consumes a key only on a final cell, and no
/// other party finishes this one (SA-72). The pair is not written.
pub async fn carry_held_exercise(
    set: &StorageSet,
    vault_id: &D32,
    parent_root: &D32,
    attempt: u64,
) -> Result<Vec<LegWrite>, DsmError> {
    let cell = attempt_cell(set, vault_id, parent_root, attempt)?;
    let seats = NodeSeats::new(set)?;
    let evidence = read_cell(&seats, cell.routed(), &cell.keeps()).await;
    let read = attempt_resolution(&cell, &evidence)
        .map_err(|undecided| refuse(format!("the key is not decided yet: {undecided:?}")))?;
    let (Some(exercise), Some(bytes)) = (read.exercise(), read.value()) else {
        return Err(refuse(
            "no exercise holds the key; there is nothing to carry",
        ));
    };
    let cells = leg_cells(set, exercise.fulfillment(), exercise.precommit())?;
    carry_exercise(set, cells, bytes).await
}

/// Register the fulfillment whose exercise holds `vault_id`'s key
/// `K^(attempt)` at `parent_root`, from that exercise's bytes alone (SoFi
/// Amendment S20), and carry the exercise to every key its `F` names.
///
/// Everything comes from the exercise: `F` in its envelope, and `P`, whose
/// parent root routes the pair and which, with `F`, is what `K_root(q)`
/// holds (SoFi Amendment S40). Nothing is
/// fetched from the trader or by content address, so a trader that wrote its
/// exercise and withheld its pair — or never published `F` on its own —
/// cannot keep the key held: any device that reads the key completes the
/// pair.
pub async fn relay_exercise(
    set: &StorageSet,
    vault_id: &D32,
    parent_root: &D32,
    attempt: u64,
) -> Result<Relayed, DsmError> {
    let cell = attempt_cell(set, vault_id, parent_root, attempt)?;
    let seats = NodeSeats::new(set)?;
    // An exercise final at the key holds it for good: kept once read final.
    let evidence = read_cell_kept(&seats, cell.routed(), &cell.keeps(), |evidence| {
        attempt_resolution(&cell, evidence).is_ok_and(|read| {
            matches!(
                read.fact(),
                dsm::route_chain::CellFact::Held {
                    state: dsm::route_chain::ChainState::Final,
                    ..
                }
            )
        })
    })
    .await;
    let read = attempt_resolution(&cell, &evidence)
        .map_err(|undecided| refuse(format!("the key is not decided yet: {undecided:?}")))?;
    let (Some(exercise), Some(bytes)) = (read.exercise(), read.value()) else {
        return Err(refuse(
            "no exercise holds the key; there is nothing to relay",
        ));
    };
    let (fulfillment, precommit) = (exercise.fulfillment(), exercise.precommit());
    let cells = leg_cells(set, fulfillment, precommit)?;
    let pair = carry_pair(set, fulfillment, precommit).await?;
    let legs = carry_exercise(set, cells, bytes).await?;
    Ok(Relayed {
        fulfillment_id: dsm::sofi::derive::fulfillment_id(&fulfillment.body),
        position: fulfillment.body.position(),
        pair,
        legs,
    })
}
