//! The SoFi refusal reader's relation (research build): that a value at a cell the ladder reads is refused by Core's
//! recognizer for that cell kind, stated over the value's entry id, so the ladder can let a cell's leader link pass over
//! an earlier position-0 copy the leader holds (mark 42's refusals owed) and nothing else.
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
//! F_refusal = BLAKE3(H(DSM/economic-proof/sofi-refusal/v1 || 0), BLAKE3(the kind's namespace), entry_digest(value)):
//! the namespace in F_cell's form, so the ladder compares both with the same constant.
use crate::econ::Refused;
use crate::fact;
use crate::program::cells;
use primitives::field::F128;
use crate::reference::{D32, h};
use crate::sofi_ladder_program::CELL_NAMESPACES;

pub const TAG_FACT: &[u8] = b"DSM/economic-proof/sofi-refusal/v1";
pub const MARK: u64 = 44;

/// The leading bytes a value Core's recognizer can take begins with, by cell kind (`sofi_ladder_program::CELL_*`).
pub const HEADS: [&[&[u8]]; 6] = [
    &[&[0x00, 0x5C]],
    &[&[0x0A], &[0x00, 0x7A]],
    &[&[0x00, 0x5E]],
    &[&[0x00, 0x6B]],
    &[&[0x00, 0x69], &[0x00, 0x6A]],
    &[&[0x00, 0x64]],
];

/// F_refusal: the value of `value_id` is refused at a cell of `kind`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    pub kind: u8,
    pub value_id: D32,
}

impl Refusal {
    pub fn namespace(&self) -> &'static [u8] {
        CELL_NAMESPACES[usize::from(self.kind)]
    }

    /// F_refusal's 6 cells: its key, the namespace's BLAKE3, the value's entry id.
    pub fn fact_cells(&self) -> Vec<F128> {
        let mut c = cells(&h(TAG_FACT, &[])).to_vec();
        c.extend(cells(blake3::hash(self.namespace()).as_bytes()));
        c.extend(cells(&self.value_id));
        c
    }

    pub fn fact(&self) -> D32 {
        let mut hasher = blake3::Hasher::new();
        hasher.update(&h(TAG_FACT, &[]));
        hasher.update(blake3::hash(self.namespace()).as_bytes());
        hasher.update(&self.value_id);
        *hasher.finalize().as_bytes()
    }
}

/// Whether `value` begins with one of `kind`'s heads.
pub fn headed(kind: u8, value: &[u8]) -> bool {
    HEADS[usize::from(kind)].iter().any(|head| value.starts_with(head))
}

/// F_refusal of `value` at a cell of `kind`, when its leading bytes are no head of the kind's (Core refuses it at its
/// first step); refused otherwise: this reader states no other refusal.
pub fn refused(kind: u8, value: &[u8]) -> Result<Refusal, Refused> {
    if usize::from(kind) >= HEADS.len() {
        return Err(Refused("no cell kind the ladder reads"));
    }
    if value.len() > crate::sofi_cell_program::MAX_VALUE_LEN {
        return Err(Refused("the value is past the longest a cell holds"));
    }
    if headed(kind, value) {
        return Err(Refused("the value begins with a head the kind's recognizer reads on"));
    }
    Ok(Refusal { kind, value_id: fact::entry_digest(value) })
}

/// The values of the position-0 copies `r`'s leader holds before its link, in arrival order: the values whose ids
/// F_cell owes refused (`sofi_cell_program::reading`).
pub fn owed_values(r: &crate::sofi_cell_program::Reading) -> Result<Vec<Vec<u8>>, Refused> {
    use crate::sofi_cell_program as sc;
    let seats = sc::route(&r.seed, &r.counters)?;
    let leader = r.members.get(seats[0]).ok_or(Refused("the set is not five members"))?.0.as_slice();
    Ok(r.leader.before.iter().filter_map(|e| sc::leader_copy_value(&r.namespace, &r.key, leader, e).map(<[u8]>::to_vec)).collect())
}
