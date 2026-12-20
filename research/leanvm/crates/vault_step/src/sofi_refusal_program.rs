//! The SoFi refusal relation (research build): that a value at a cell the ladder reads is refused by Core's recognizer
//! for that cell kind, so the ladder can let a cell's leader link pass over an earlier position-0 copy the leader holds
//! (mark 42's refusals owed) and nothing else.
//!
//! What it proves is one refusal class, the one every recognizer meets first: the value's leading bytes. Each of Core's
//! recognizers reads the value's class before anything else, from its first two bytes:
//! - the fulfillment cell (`registration::names_fulfillment_key` -> `publication::recognize_fulfillment` ->
//!   `signed_body` -> `SignedSofiObject::decode` -> `Cursor::envelope`): class 0x005C (`SOFI_SIGNED_OBJECT`);
//! - the root cell (`register::root_claim_naming`: `claim_envelope::registered_claim_coordinates` and
//!   `decode_registered_economic_claim`): class 0x007A (`SOFI_AUTHORIZED_RESOLUTION_CLAIM`), or a single-root claim,
//!   whose envelope must re-encode to exactly its bytes (`decode_and_verify_economic_root_claim`): a canonical
//!   `EconomicRootClaimV1` with its non-empty `body_ccb` (field 1) first, so its first byte is 0x0A;
//! - the attempt cell (`exercise::exercise_names_key` -> `recognize_exercise` -> `SofiExercise::decode`): 0x005E
//!   (`SOFI_EXERCISE`);
//! - the computed start cell (`computed::start_occupant`, `class_of`): 0x006B (`ESCROW_MATCH_START`);
//! - the computed match cell (`computed::match_occupant`, `class_of`): 0x0069 (`ESCROW_TRANSCRIPT_OUTCOME`) or 0x006A
//!   (`ESCROW_EQUIVOCATION_PROOF`);
//! - the verdict cell (`escrow::verdict_occupying` -> `EscrowVerdict::decode`): 0x0064 (`ESCROW_VERDICT`).
//! A value none of its kind's heads begins (empty and one-byte values included, except the root's 0x0A) is refused by
//! Core at its first step, whatever the cell's key: [`refused`] states it. A value one of the heads begins is never
//! stated refused here, whatever Core makes of the rest: that is a liveness limit (such a copy before the link still
//! blocks the cell's discharge), never a refusal taken on less than Core's own reason.
//!
//! Where it is proven: the cell reader reads each refused copy's value once, for its entry id and its leading bytes,
//! and folds both into F_cell's refusals owed (`sofi_cell_program::owed_next`). The ladder's refusal ingest
//! (`Ingest::Refusal`, `ld_refusal`, no child) takes one owed copy's id and head cell, checks the head is no head of
//! the cell kind's (`guests/sofi_refusal.py`, `rf_refused`), and folds them as F_cell does; the cell's ingest requires
//! its refusals owed to be exactly the fold taken, of its kind. One ingest per owed copy keeps each ladder node the same
//! size however many copies a leader holds.
use crate::econ::Refused;
use crate::sofi_cell_program::Owed;

/// The leading bytes a value Core's recognizer can take begins with, by cell kind (`sofi_ladder_program::CELL_*`).
pub const HEADS: [&[&[u8]]; 6] = [
    &[&[0x00, 0x5C]],
    &[&[0x0A], &[0x00, 0x7A]],
    &[&[0x00, 0x5E]],
    &[&[0x00, 0x6B]],
    &[&[0x00, 0x69], &[0x00, 0x6A]],
    &[&[0x00, 0x64]],
];

/// A refused copy at a cell of `kind`: its value's id and leading bytes, as F_cell owes it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub kind: u8,
    pub owed: Owed,
}

/// Whether `value` begins with one of `kind`'s heads.
pub fn headed(kind: u8, value: &[u8]) -> bool {
    HEADS[usize::from(kind)].iter().any(|head| value.starts_with(head))
}

/// Whether a value whose leading bytes are `head` (at most two: the value's first bytes, all of them when shorter)
/// is refused at a cell of `kind` by its first step; refused otherwise.
pub fn refused_head(kind: u8, head: &[u8]) -> Result<(), Refused> {
    if usize::from(kind) >= HEADS.len() {
        return Err(Refused("no cell kind the ladder reads"));
    }
    if head.len() > 2 {
        return Err(Refused("a head is at most two bytes"));
    }
    if headed(kind, head) {
        return Err(Refused("the value begins with a head the kind's recognizer reads on"));
    }
    Ok(())
}

/// The refusal of `value` at a cell of `kind`, when its leading bytes are no head of the kind's (Core refuses it at
/// its first step); refused otherwise: no other refusal is stated.
pub fn refused(kind: u8, value: &[u8]) -> Result<Refusal, Refused> {
    if value.len() > crate::sofi_cell_program::MAX_VALUE_LEN {
        return Err(Refused("the value is past the longest a cell holds"));
    }
    let owed = Owed::of(value);
    refused_head(kind, &owed.head)?;
    Ok(Refusal { kind, owed })
}

/// Which of a two-byte head's bytes the honest prover names as no head's (`rf_refused`'s `ld_rfd`): the second when
/// the first is a head's first byte (0x00), else the first.
pub fn named_byte(head: &[u8]) -> u64 {
    u64::from(head.first() == Some(&0))
}

/// The values of the position-0 copies `r`'s leader holds before its link, in arrival order: the values F_cell owes
/// refused (`sofi_cell_program::reading`).
pub fn owed_values(r: &crate::sofi_cell_program::Reading) -> Result<Vec<Vec<u8>>, Refused> {
    use crate::sofi_cell_program as sc;
    let seats = sc::route(&r.seed, &r.counters)?;
    let leader = r.members.get(seats[0]).ok_or(Refused("the set is not five members"))?.0.as_slice();
    Ok(r.leader.before.iter().filter_map(|e| sc::leader_copy_value(&r.namespace, &r.key, leader, e).map(<[u8]>::to_vec)).collect())
}

// ── the head check (`guests/sofi_refusal.py`), taken into the ladder's program ─────────────────────────────────

pub const SOURCE: &str = include_str!("../../../guests/sofi_refusal.py");
const FUNCTIONS: &str = "# ======================================================================== sofi refusal: functions";

/// The head check's functions for the ladder's program to take in (it has no constants).
pub fn parts() -> (String, String) {
    let (_, defs) = SOURCE.split_once(FUNCTIONS).expect("the head check's functions");
    (String::new(), format!("{FUNCTIONS}{defs}"))
}
