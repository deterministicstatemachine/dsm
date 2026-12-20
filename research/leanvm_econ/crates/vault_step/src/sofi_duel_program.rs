//! The SoFi computed-escrow segment program (`guests/sofi_duel.py`, research build): F_duel, what a computed escrow
//! vault's match cell holds (SoFi §19.10, Amendment S22) and the label it gives, with `wildstate-duel` v1 (the one
//! outcome program the production registry runs) played in the proof.
//!
//! Core reads the match cell with `sofi::computed::match_occupant(bytes, K_match, registry)`: a `0x0069`
//! `TranscriptOutcome` (the table, the setup, both start reveals, the canonical transcript, each side's signature
//! over the head of its last entry, the program's label) or a `0x006A` `EquivocationProof` (two heads one side's
//! session key signed at one index: the other side wins). The SDK registers `wildstate-duel` v1
//! (`dsm_sdk::sdk::outcome_programs::WildstateDuel`, `DuelProgress`), whose rules are the `wildstate-duel` crate's.
//!
//! The reference here, [`resolve`], is what that accepts of the cell's bytes, and the label; it is checked against
//! Core's verdict on every row of `research/reserve_vectors/vectors/sofi_duel.bin`. `NotThisCell` is the one check
//! it leaves to the fact's reader: F_duel names the cell its `Y` and table derive (`K_match`), and the reader holds
//! it to the vault's.

use crate::econ::TAG_CELL_ENTRY;
use crate::program::{cells, gp, literal};
use crate::reference::{D32, h};
use crate::spx::{self, PK_BYTES, SIG_BYTES};
pub use crate::successor_seg_program::Streams;
use crate::successor_seg_program::{byte_cells, stream_cells};
use crate::successor_stream::Hash;
use isa::Program;
use primitives::field::F128;
use std::collections::BTreeMap;

pub const SOURCE: &str = include_str!("../../../guests/sofi_duel.py");

const CONSTANTS: &str =
    "# ======================================================================== sofi duel: constants";
const FUNCTIONS: &str =
    "# ======================================================================== sofi duel: functions";

/// `DSM/escrow/computed-table/v1`: `τ_c = H(tag || 0 || table)`.
pub const TAG_TABLE: &[u8] = b"DSM/escrow/computed-table/v1";
/// `DSM/escrow/computed-match/v1`: `K_match = H(tag || 0 || Y || τ_c)`.
pub const TAG_MATCH: &[u8] = b"DSM/escrow/computed-match/v1";
/// `DSM/escrow/computed-setup/v1`: `setup_digest = H(tag || 0 || setup)`.
pub const TAG_SETUP: &[u8] = b"DSM/escrow/computed-setup/v1";
/// `DSM/escrow/start-commit/v1`: a side's start commitment, `H(tag || 0 || r)`.
pub const TAG_START_COMMIT: &[u8] = b"DSM/escrow/start-commit/v1";
/// `DSM/escrow/transcript/v1`: `h_0 = H(tag || 0 || K_match || setup_digest)`.
pub const TAG_TRANSCRIPT: &[u8] = b"DSM/escrow/transcript/v1";
/// `DSM/escrow/transcript-step/v1`: `h_i = H(tag || 0 || h_{i-1} || entry_i)`.
pub const TAG_STEP: &[u8] = b"DSM/escrow/transcript-step/v1";
/// `DSM/escrow/transcript-head/v1`: `m_head = H(tag || 0 || K_match || u32be(i) || h_i)`.
pub const TAG_HEAD: &[u8] = b"DSM/escrow/transcript-head/v1";
/// `DSM/escrow/move-commit/v1`: a Commit's commitment, `H(tag || 0 || salt || u32be(|move|) || move)`.
pub const TAG_MOVE_COMMIT: &[u8] = b"DSM/escrow/move-commit/v1";
/// `DSM/wildstate-duel/tiebreak/v2`: the tiebreak seed.
pub const TAG_TIEBREAK: &[u8] = b"DSM/wildstate-duel/tiebreak/v2";
/// `DSM/wildstate-duel/first-actor/v1`: who acts first on a level tie.
pub const TAG_FIRST_ACTOR: &[u8] = b"DSM/wildstate-duel/first-actor/v1";
/// `K_start = H(tag ‖ K_match)`.
pub const TAG_START: &[u8] = b"DSM/escrow/computed-start/v1";
/// `m_ready = H(tag ‖ K_match)`.
pub const TAG_READY: &[u8] = b"DSM/escrow/computed-ready/v1";
/// `m_withdraw = H(tag ‖ K_start ‖ u8(2))`.
pub const TAG_START_STATEMENT: &[u8] = b"DSM/escrow/computed-start-statement/v1";

/// `P` of `wildstate-duel` v1 (`wildstate_duel::program_hash()`), the one program the production registry runs.
pub const PROGRAM: D32 = [
    0xa7, 0xa9, 0x54, 0x33, 0x03, 0x67, 0x8e, 0x69, 0x44, 0x65, 0x4c, 0x16, 0xa3, 0xb2, 0x0a, 0xad, 0x13, 0x03,
    0x9a, 0x85, 0x0d, 0xdf, 0x63, 0x66, 0x2a, 0x9c, 0xbe, 0x35, 0xd7, 0x5f, 0x7f, 0xb2,
];

/// Core's `COMPUTED_MAX_SETUP_BYTES`.
pub const MAX_SETUP_BYTES: usize = 16_384;
/// Core's `TRANSCRIPT_MAX_ENTRIES`.
pub const MAX_ENTRIES: usize = 1_024;
/// Core's `TRANSCRIPT_MAX_ENTRY_BYTES`.
pub const MAX_ENTRY_BYTES: usize = 114;
/// Core's `TRANSCRIPT_MAX_MOVE_BYTES`.
pub const MAX_MOVE_BYTES: usize = 64;
/// Core's `MAX_SIGNATURE_BYTES`.
pub const MAX_SIGNATURE_BYTES: usize = 65_536;
/// `wildstate_duel::types::MAX_SESSION_KEY_BYTES`.
pub const MAX_SESSION_KEY_BYTES: usize = 4_096;
/// The table's bytes inside an occupant: `P ‖ setup_digest ‖ key_a ‖ key_b ‖ commitment_a ‖ commitment_b`.
pub const TABLE_BYTES: usize = 32 + 32 + 2 * (2 + 4 + PK_BYTES) + 32 + 32;

/// Why the bytes are no occupant of a match cell.
pub type Refused = &'static str;

/// What an occupant is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A transcript the program decided.
    Transcript,
    /// Two heads one side's key signed at one index.
    Equivocation,
    /// A `MatchStart` Start at the start cell: both sides ready, both start reveals open; the match cell decides.
    Start,
    /// A `MatchStart` Withdraw at the start cell: the vault is `void`.
    Withdraw,
}

impl Kind {
    /// The fact's kind cell: 0 a transcript, 1 an equivocation proof, 2 a Start, 3 a Withdraw.
    pub fn code(self) -> u64 {
        match self {
            Self::Transcript => 0,
            Self::Equivocation => 1,
            Self::Start => 2,
            Self::Withdraw => 3,
        }
    }
}

/// What a match-cell or start-cell occupant Core accepts gives, as F_duel states it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resolved {
    /// The occupant's cell-entry id: what the match cell holds.
    pub entry_id: D32,
    /// `K_match`, the cell its `Y` and table derive.
    pub match_cell: D32,
    pub kind: Kind,
    /// A transcript's or an equivocation proof's winner (0 side A, `a-wins`; 1 side B, `b-wins`); a Withdraw's
    /// withdrawing side (0 A, 1 B); 0 for a Start.
    pub winner: u8,
}

impl Resolved {
    /// The label Core gives: `a-wins` or `b-wins` at the match cell (`MatchOccupant::label`), `start` or
    /// `withdraw` at the start cell (`start_label`).
    pub fn label(&self) -> &'static [u8] {
        match (self.kind, self.winner) {
            (Kind::Start, _) => b"start",
            (Kind::Withdraw, _) => b"withdraw",
            (_, 0) => b"a-wins",
            _ => b"b-wins",
        }
    }
}

/// `K_start = H(computed-start/v1 ‖ K_match)`: the start cell of the match `K_match` names.
pub fn start_cell(match_cell: &D32) -> D32 {
    h(TAG_START, &[match_cell])
}

/// Core's `Cursor`: big-endian, every read bounded.
struct Cursor<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], Refused> {
        let end = self.i.checked_add(n).filter(|&e| e <= self.b.len()).ok_or("truncated")?;
        let out = &self.b[self.i..end];
        self.i = end;
        Ok(out)
    }
    fn u8(&mut self) -> Result<u8, Refused> {
        Ok(self.take(1)?[0])
    }
    fn u16(&mut self) -> Result<u16, Refused> {
        Ok(u16::from_be_bytes(self.take(2)?.try_into().expect("2")))
    }
    fn u32(&mut self) -> Result<u32, Refused> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().expect("4")))
    }
    fn d32(&mut self) -> Result<D32, Refused> {
        Ok(self.take(32)?.try_into().expect("32"))
    }
    fn envelope(&mut self, class: u16, schema: u16) -> Result<(), Refused> {
        if self.u16()? != class || self.u16()? != schema {
            return Err("wrong class or schema");
        }
        Ok(())
    }
    /// A count in `min..=max`.
    fn count(&mut self, min: usize, max: usize) -> Result<usize, Refused> {
        let n = self.u32()? as usize;
        if n < min || n > max {
            return Err("a count outside its bounds");
        }
        Ok(n)
    }
    /// `u32be(n) ‖ n bytes`, n in `min..=max`.
    fn part(&mut self, min: usize, max: usize) -> Result<&'a [u8], Refused> {
        let n = self.count(min, max)?;
        self.take(n)
    }
    fn end(&self) -> Result<(), Refused> {
        if self.i == self.b.len() { Ok(()) } else { Err("trailing bytes") }
    }
}

/// The computed table, as an occupant carries it.
struct Table<'a> {
    bytes: &'a [u8],
    program: D32,
    setup_digest: D32,
    keys: [[u8; PK_BYTES]; 2],
    commitments: [D32; 2],
}

/// Core's `ComputedTable::at`: two SPX256f keys (alg 0x0002, 64 bytes), and not one key for both sides.
fn table<'a>(c: &mut Cursor<'a>) -> Result<Table<'a>, Refused> {
    let at = c.i;
    let program = c.d32()?;
    let setup_digest = c.d32()?;
    let mut keys = [[0u8; PK_BYTES]; 2];
    for k in &mut keys {
        if c.u16()? != 0x0002 || c.u32()? != PK_BYTES as u32 {
            return Err("not an SPX256f key");
        }
        *k = c.take(PK_BYTES)?.try_into().expect("64");
    }
    let commitments = [c.d32()?, c.d32()?];
    if keys[0] == keys[1] {
        return Err("one session key for both sides");
    }
    Ok(Table { bytes: &c.b[at..c.i], program, setup_digest, keys, commitments })
}

/// `K_match = H(computed-match/v1 ‖ Y ‖ H(computed-table/v1 ‖ table))`.
pub fn match_cell(y: &D32, table: &[u8]) -> D32 {
    h(TAG_MATCH, &[y, &h(TAG_TABLE, &[table])])
}

/// `m_head(i, h_i)`.
pub fn head_statement(cell: &D32, index: u32, head: &D32) -> D32 {
    h(TAG_HEAD, &[cell, &index.to_be_bytes(), head])
}

fn verifies(key: &[u8; PK_BYTES], m: &D32, sig: &[u8]) -> Result<(), Refused> {
    // Core's `verify_bytes` refuses an empty signature, and SPX256f verifies none of another length.
    if sig.len() != SIG_BYTES || !spx::verifies(key, m, sig) {
        return Err("a signature does not verify");
    }
    Ok(())
}

/// What Core's `match_occupant` accepts of `bytes`, and the label, but for the cell: F_duel names `K_match`.
pub fn resolve(bytes: &[u8]) -> Result<Resolved, Refused> {
    let entry_id = h(TAG_CELL_ENTRY, &[bytes]);
    let class = match bytes {
        [hi, lo, ..] => u16::from_be_bytes([*hi, *lo]),
        _ => return Err("truncated"),
    };
    let (match_cell, kind, winner) = match class {
        0x0069 => transcript(bytes)?,
        0x006A => equivocation(bytes)?,
        0x006B => match_start(bytes)?,
        _ => return Err("not an occupant class"),
    };
    Ok(Resolved { entry_id, match_cell, kind, winner })
}

/// `EquivocationProof::decode` and `equivocation_authority`.
fn equivocation(bytes: &[u8]) -> Result<(D32, Kind, u8), Refused> {
    let mut c = Cursor { b: bytes, i: 0 };
    c.envelope(0x006A, 2)?;
    let y = c.d32()?;
    let t = table(&mut c)?;
    let side = match c.u8()? {
        1 => 0usize,
        2 => 1,
        _ => return Err("not a side"),
    };
    let index = c.u32()?;
    let first = (c.d32()?, c.part(1, MAX_SIGNATURE_BYTES)?);
    let second = (c.d32()?, c.part(1, MAX_SIGNATURE_BYTES)?);
    if index == 0 {
        return Err("entry index 0");
    }
    if first.0 >= second.0 {
        return Err("the heads are not strictly ascending");
    }
    c.end()?;
    let cell = match_cell(&y, t.bytes);
    for (head, sig) in [first, second] {
        verifies(&t.keys[side], &head_statement(&cell, index, &head), sig)?;
    }
    Ok((cell, Kind::Equivocation, 1 - side as u8))
}

/// `MatchStart::decode` and `start_authority`, but for the cell (F_duel names `K_match`; `K_start` is
/// [`start_cell`] of it): a Start's readies under each side's key over `m_ready` and both reveals opening their
/// commitments, or a Withdraw's signature under the named side's key over `m_withdraw`. No program is read.
fn match_start(bytes: &[u8]) -> Result<(D32, Kind, u8), Refused> {
    let mut c = Cursor { b: bytes, i: 0 };
    c.envelope(0x006B, 2)?;
    let y = c.d32()?;
    let t = table(&mut c)?;
    let cell = match_cell(&y, t.bytes);
    match c.u8()? {
        1 => {
            let ready = [c.part(1, MAX_SIGNATURE_BYTES)?, c.part(1, MAX_SIGNATURE_BYTES)?];
            let reveals = [c.d32()?, c.d32()?];
            c.end()?;
            let m = h(TAG_READY, &[&cell]);
            for s in 0..2 {
                verifies(&t.keys[s], &m, ready[s])?;
            }
            for s in 0..2 {
                if h(TAG_START_COMMIT, &[&reveals[s]]) != t.commitments[s] {
                    return Err("a start reveal opens nothing");
                }
            }
            Ok((cell, Kind::Start, 0))
        }
        2 => {
            let side = match c.u8()? {
                1 => 0usize,
                2 => 1,
                _ => return Err("not a side"),
            };
            let sig = c.part(1, MAX_SIGNATURE_BYTES)?;
            c.end()?;
            verifies(&t.keys[side], &h(TAG_START_STATEMENT, &[&start_cell(&cell), &[2]]), sig)?;
            Ok((cell, Kind::Withdraw, side as u8))
        }
        _ => Err("not a start kind"),
    }
}

/// An opened entry, as the program sees it.
enum Opened<'a> {
    Move { index: u32, side: usize, committed_at: u32, played: &'a [u8] },
    Resign { index: u32, side: usize },
}

/// `TranscriptOutcome::decode` and `transcript_authority`, with `wildstate-duel` v1 the program.
fn transcript(bytes: &[u8]) -> Result<(D32, Kind, u8), Refused> {
    let mut c = Cursor { b: bytes, i: 0 };
    c.envelope(0x0069, 2)?;
    let y = c.d32()?;
    let t = table(&mut c)?;
    let setup = c.part(1, MAX_SETUP_BYTES)?;
    let reveals = [c.d32()?, c.d32()?];
    let n = c.count(1, MAX_ENTRIES)?;
    let mut entries = Vec::with_capacity(n);
    for _ in 0..n {
        entries.push(c.part(1, MAX_ENTRY_BYTES)?);
    }
    let m = c.count(1, 2)?;
    let mut sigs: Vec<(usize, &[u8])> = Vec::with_capacity(m);
    for _ in 0..m {
        let side = match c.u8()? {
            1 => 0usize,
            2 => 1,
            _ => return Err("not a side"),
        };
        sigs.push((side, c.part(1, MAX_SIGNATURE_BYTES)?));
    }
    if sigs.windows(2).any(|w| w[0].0 >= w[1].0) {
        return Err("the signatures are not in strictly ascending side order");
    }
    c.end()?;

    let cell = match_cell(&y, t.bytes);
    for s in 0..2 {
        if h(TAG_START_COMMIT, &[&reveals[s]]) != t.commitments[s] {
            return Err("a start reveal opens nothing");
        }
    }
    // verify_transcript.
    if h(TAG_SETUP, &[setup]) != t.setup_digest {
        return Err("not the committed setup");
    }
    let mut head = h(TAG_TRANSCRIPT, &[&cell, &t.setup_digest]);
    let mut heads = vec![head];
    let mut last_of: [Option<u32>; 2] = [None, None];
    let mut open: [Option<(u32, D32)>; 2] = [None, None];
    let mut opened = Vec::new();
    let mut resigned = false;
    for (at, e) in entries.iter().enumerate() {
        let position = at as u32 + 1;
        let mut ec = Cursor { b: e, i: 0 };
        ec.envelope(0x0068, 1)?;
        let index = ec.u32()?;
        let side = match ec.u8()? {
            1 => 0usize,
            2 => 1,
            _ => return Err("not a side"),
        };
        let kind = ec.u8()?;
        match kind {
            1 => {
                let commitment = ec.d32()?;
                ec.end()?;
                check_entry(index, position, resigned)?;
                if open[side].is_some() {
                    return Err("a commit while one is open");
                }
                open[side] = Some((position, commitment));
            }
            2 => {
                let salt = ec.d32()?;
                let played = ec.part(1, MAX_MOVE_BYTES)?;
                ec.end()?;
                check_entry(index, position, resigned)?;
                let (committed_at, commitment) = open[side].take().ok_or("nothing to reveal")?;
                if h(TAG_MOVE_COMMIT, &[&salt, &(played.len() as u32).to_be_bytes(), played]) != commitment {
                    return Err("a reveal does not open its commitment");
                }
                opened.push(Opened::Move { index: position, side, committed_at, played });
            }
            3 => {
                ec.end()?;
                check_entry(index, position, resigned)?;
                resigned = true;
                opened.push(Opened::Resign { index: position, side });
            }
            _ => return Err("not an entry kind"),
        }
        head = h(TAG_STEP, &[&head, e]);
        heads.push(head);
        last_of[side] = Some(position);
    }
    // The sides that played are the sides that signed, each over the head of its own last entry.
    let played: Vec<usize> = (0..2).filter(|s| last_of[*s].is_some()).collect();
    if played != sigs.iter().map(|s| s.0).collect::<Vec<_>>() {
        return Err("the signatures are not the sides that played");
    }
    for (side, sig) in &sigs {
        let index = last_of[*side].expect("a side that played");
        verifies(&t.keys[*side], &head_statement(&cell, index, &heads[index as usize]), sig)?;
    }
    let last_opens = match opened.last() {
        Some(Opened::Move { index, .. } | Opened::Resign { index, .. }) => *index as usize == entries.len(),
        None => false,
    };
    if !last_opens {
        return Err("the last entry opens nothing");
    }
    if t.program != PROGRAM {
        return Err("the program is not registered");
    }
    // The program: Done(label) on every opened entry. Incomplete without the last one holds whenever this does:
    // the program faults on any entry after the end.
    let winner = duel(setup, &reveals, &opened)?.ok_or("the match has not ended")?;
    Ok((cell, Kind::Transcript, winner))
}

/// `TranscriptEntry::new`'s index rule and `verify_transcript`'s order: the index is the position, and nothing
/// follows a Resign.
fn check_entry(index: u32, position: u32, resigned: bool) -> Result<(), Refused> {
    if index == 0 {
        return Err("entry index 0");
    }
    if index != position {
        return Err("an index out of order");
    }
    if resigned {
        return Err("an entry after a resign");
    }
    Ok(())
}

// ── wildstate-duel v1 ──────────────────────────────────────────────────────────────────────────────────────────

const STATUS_BURN: u8 = 0;
const STATUS_ROOT: u8 = 1;
const STATUS_STUN: u8 = 2;
const STATUS_SOAKED: u8 = 3;
/// Each status's turns once landed (burn, root, stun, soaked).
const STATUS_TURNS: [u8; 4] = [2, 1, 1, 2];

const FIRE: u8 = 0;
const GRASS: u8 = 1;
const WATER: u8 = 2;
const ELECTRIC: u8 = 3;
const NONE: u8 = 4;

/// What a move does.
#[derive(Clone, Copy, Debug)]
pub enum Effect {
    Damage { power: u8, status: Option<u8> },
    Guard,
    Heal { amount: u8 },
}

/// A move: its element, its effect, its base charges (0: none needed).
#[derive(Clone, Copy, Debug)]
pub struct MoveDef {
    pub element: u8,
    pub effect: Effect,
    pub max: u8,
}

const fn dmg(element: u8, power: u8, max: u8) -> MoveDef {
    MoveDef { element, effect: Effect::Damage { power, status: None }, max }
}
const fn dmg_status(element: u8, power: u8, max: u8, status: u8) -> MoveDef {
    MoveDef { element, effect: Effect::Damage { power, status: Some(status) }, max }
}
const fn guard(max: u8) -> MoveDef {
    MoveDef { element: NONE, effect: Effect::Guard, max }
}
const fn heal(amount: u8, max: u8) -> MoveDef {
    MoveDef { element: NONE, effect: Effect::Heal { amount }, max }
}

/// The species, by table index: element and four moves (`wildstate_duel::TABLES`).
pub const SPECIES: [(u8, [MoveDef; 4]); 7] = [
    (FIRE, [dmg(NONE, 8, 0), dmg(FIRE, 14, 5), dmg_status(FIRE, 9, 3, STATUS_BURN), guard(2)]),
    (GRASS, [dmg(NONE, 8, 0), dmg(GRASS, 12, 5), dmg_status(GRASS, 6, 3, STATUS_ROOT), heal(12, 1)]),
    (WATER, [dmg(NONE, 8, 0), dmg(WATER, 12, 5), dmg_status(WATER, 7, 3, STATUS_SOAKED), guard(2)]),
    (ELECTRIC, [dmg(NONE, 8, 0), dmg(ELECTRIC, 12, 5), dmg_status(ELECTRIC, 7, 3, STATUS_STUN), guard(2)]),
    (GRASS, [dmg(NONE, 8, 0), dmg(GRASS, 12, 5), dmg_status(GRASS, 6, 3, STATUS_ROOT), guard(2)]),
    (WATER, [dmg(NONE, 8, 0), dmg(WATER, 12, 5), dmg_status(WATER, 6, 3, STATUS_STUN), guard(2)]),
    (WATER, [dmg(NONE, 8, 0), dmg(WATER, 12, 5), dmg_status(WATER, 7, 3, STATUS_SOAKED), guard(2)]),
];

/// `min(10, 1 + ⌊xp / 20⌋)`.
pub fn level(xp: u32) -> u8 {
    let raw = 1 + xp / 20;
    if raw >= 10 { 10 } else { raw as u8 }
}

/// `40 + 4 · (level − 1)`.
pub fn max_hp(xp: u32) -> u16 {
    40 + 4 * (u16::from(level(xp)) - 1)
}

/// A charged move's maximum: its base and one more for each of levels 4 and 7 reached.
pub fn max_charges(m: &MoveDef, level: u8) -> u8 {
    if m.max == 0 { 0 } else { m.max + u8::from(level >= 4) + u8::from(level >= 7) }
}

fn beats(a: u8, d: u8) -> bool {
    matches!((a, d), (FIRE, GRASS) | (GRASS, WATER) | (GRASS, ELECTRIC) | (WATER, FIRE) | (ELECTRIC, WATER))
}

/// The element multiplier ×4: 6 strong, 2 weak, else 4.
pub fn multiplier_x4(attack: u8, defend: u8) -> u16 {
    if beats(attack, defend) {
        6
    } else if beats(defend, attack) {
        2
    } else {
        4
    }
}

/// A creature in battle.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Fighter {
    anchor: D32,
    species: u8,
    xp: u32,
    hp: u16,
    charges: [u8; 4],
    guard: bool,
    statuses: Vec<(u8, u8)>,
}

impl Fighter {
    fn level(&self) -> u8 {
        level(self.xp)
    }
    fn element(&self) -> u8 {
        SPECIES[self.species as usize].0
    }
    fn has(&self, id: u8) -> bool {
        self.statuses.iter().any(|s| s.0 == id)
    }
    fn held(&self) -> bool {
        self.has(STATUS_ROOT) || self.has(STATUS_STUN)
    }
    fn tick(&mut self) -> u16 {
        let mut burn = 0;
        for s in &mut self.statuses {
            s.1 = s.1.saturating_sub(1);
            if s.0 == STATUS_BURN {
                burn += 3;
            }
        }
        self.statuses.retain(|s| s.1 > 0);
        burn
    }
    fn apply_status(&mut self, id: u8) {
        if id == STATUS_SOAKED {
            self.statuses.retain(|s| s.0 != STATUS_BURN);
        }
        if !self.has(id) {
            self.statuses.push((id, STATUS_TURNS[id as usize]));
        }
    }
    fn heal(&mut self, amount: u16) {
        self.hp = max_hp(self.xp).min(self.hp + amount);
    }
    fn lose(&mut self, n: u16) {
        self.hp = self.hp.saturating_sub(n);
    }
}

/// Damage ×4: `(power + level − 1) · M`, the soaked penalty (−8, floor 4), the guard's halving.
pub fn damage_x4(power: u8, level: u8, mult_x4: u16, soaked: bool, guarded: bool) -> u16 {
    let mut d = (u16::from(power) + u16::from(level).saturating_sub(1)) * mult_x4;
    if soaked {
        d = d.saturating_sub(8).max(4);
    }
    if guarded {
        d /= 2;
    }
    d
}

fn strike(attacker: &Fighter, target: &mut Fighter, power: u8, element: u8) -> u16 {
    let mult = multiplier_x4(element, target.element());
    let guarded = target.guard;
    let d = damage_x4(power, attacker.level(), mult, attacker.has(STATUS_SOAKED), guarded);
    target.guard = false;
    (d + 2) / 4
}

/// A move as the rules play it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Move {
    Move(u8),
    Item(u8, u8),
    Pass,
    Resign,
}

/// `DuelMoveV1::played`: the move bytes are the canonical encoding of, a pass for any other bytes.
fn played(b: &[u8]) -> Move {
    match b {
        [0x57, 0x04, 0x00, 0x01, 0x00, i] => Move::Move(*i),
        [0x57, 0x04, 0x00, 0x01, 0x01, item, team] => Move::Item(*item, *team),
        [0x57, 0x04, 0x00, 0x01, 0x03] => Move::Resign,
        _ => Move::Pass,
    }
}

/// What a side plays once checked.
#[derive(Clone, Copy, Debug)]
enum Act {
    Move(u8, MoveDef),
    Item(u8, u8),
    Pass,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SideState {
    items: [u8; 2],
    active: u8,
    ko: u8,
    team: Vec<Fighter>,
}

impl SideState {
    fn total_hp(&self) -> u32 {
        self.team.iter().map(|f| u32::from(f.hp)).sum()
    }
    fn checked(&self, mv: Move) -> Act {
        match mv {
            Move::Move(index) => {
                let f = &self.team[self.active as usize];
                match SPECIES[f.species as usize].1.get(index as usize) {
                    Some(def) if def.max == 0 || f.charges[index as usize] > 0 => Act::Move(index, *def),
                    _ => Act::Pass,
                }
            }
            Move::Item(item, team_index) => {
                let stocked = self.items.get(item as usize).is_some_and(|n| *n > 0);
                let standing = self.team.get(team_index as usize).is_some_and(|f| f.hp > 0);
                if stocked && standing { Act::Item(item, team_index) } else { Act::Pass }
            }
            Move::Pass | Move::Resign => Act::Pass,
        }
    }
    fn use_item(&mut self, act: Act) {
        if let Act::Item(item, team_index) = act {
            self.items[item as usize] -= 1;
            let t = &mut self.team[team_index as usize];
            if item == 0 {
                t.heal(15);
            } else {
                let l = t.level();
                for (slot, m) in t.charges.iter_mut().zip(SPECIES[t.species as usize].1.iter()) {
                    *slot = max_charges(m, l);
                }
            }
        }
    }
    /// Replaces a fainted active creature; false when none stands.
    fn replace_fainted(&mut self) -> bool {
        if self.team[self.active as usize].hp > 0 {
            return true;
        }
        self.ko += 1;
        match self.team.iter().position(|f| f.hp > 0) {
            Some(i) => {
                self.active = i as u8;
                true
            }
            None => false,
        }
    }
}

fn exchange(first: &mut Fighter, first_act: Act, second: &mut Fighter, second_act: Act) {
    if let Act::Move(index, def) = first_act {
        let skip = first.held();
        if def.max > 0 && !skip {
            first.charges[index as usize] -= 1;
        }
        if !skip {
            match def.effect {
                Effect::Guard => first.guard = true,
                Effect::Heal { amount } => first.heal(u16::from(amount)),
                Effect::Damage { power, status } => {
                    let dmg = strike(first, second, power, def.element);
                    second.lose(dmg);
                    if let Some(st) = status {
                        if second.hp > 0 {
                            second.apply_status(st);
                        }
                    }
                }
            }
        }
    }
    let skip_second = second.held();
    let burn = if second.hp > 0 { second.tick() } else { 0 };
    second.lose(burn);
    if second.hp == 0 {
        return;
    }
    let mut landed = None;
    if let Act::Move(index, def) = second_act {
        if def.max > 0 && !skip_second {
            second.charges[index as usize] = second.charges[index as usize].saturating_sub(1);
        }
        if !skip_second {
            match def.effect {
                Effect::Guard => second.guard = true,
                Effect::Heal { amount } => second.heal(u16::from(amount)),
                Effect::Damage { power, status } => {
                    let dmg = strike(second, first, power, def.element);
                    if let Some(st) = status {
                        if first.hp > dmg {
                            landed = Some(st);
                        }
                    }
                    first.lose(dmg);
                }
            }
        }
    }
    let burn = if first.hp > 0 { first.tick() } else { 0 };
    first.lose(burn);
    if let Some(st) = landed {
        if first.hp > 0 {
            first.apply_status(st);
        }
    }
}

/// The duel state between turns.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Duel {
    nonce: D32,
    seed: D32,
    turn: u16,
    /// The winner, and how (`End::code`: 0 knockouts, 1 resign, 2 HP, 3 tiebreak).
    winner: Option<(u8, u8)>,
    sides: [SideState; 2],
}

impl Duel {
    fn decide_by_hp(&self) -> (u8, u8) {
        let (ha, hb) = (self.sides[0].total_hp(), self.sides[1].total_hp());
        if ha > hb {
            (0, 2)
        } else if hb > ha {
            (1, 2)
        } else {
            (self.seed[31] & 1, 3)
        }
    }
    fn first_to_act(&self) -> usize {
        let la = self.sides[0].team[self.sides[0].active as usize].level();
        let lb = self.sides[1].team[self.sides[1].active as usize].level();
        if la != lb {
            return if la > lb { 0 } else { 1 };
        }
        (h(TAG_FIRST_ACTOR, &[&self.seed, &self.turn.to_be_bytes()])[0] & 1) as usize
    }
    /// `DuelState::step`: refuses a turn after the end.
    fn step(&mut self, moves: [Move; 2]) -> Result<(), Refused> {
        if self.winner.is_some() {
            return Err("a turn after the end of the match");
        }
        let first = self.first_to_act();
        self.turn += 1;
        let resigned: Vec<usize> = (0..2).filter(|s| moves[*s] == Move::Resign).collect();
        match resigned.as_slice() {
            [only] => {
                self.winner = Some((1 - *only as u8, 1));
                return Ok(());
            }
            [_, _] => {
                self.winner = Some(self.decide_by_hp());
                return Ok(());
            }
            _ => {}
        }
        let second = 1 - first;
        let fa = self.sides[first].checked(moves[first]);
        let sa = self.sides[second].checked(moves[second]);
        self.sides[first].use_item(fa);
        self.sides[second].use_item(sa);
        let [a, b] = &mut self.sides;
        let (fs, ss) = if first == 0 { (a, b) } else { (b, a) };
        let (fi, si) = (fs.active as usize, ss.active as usize);
        exchange(&mut fs.team[fi], fa, &mut ss.team[si], sa);
        for side in [second, first] {
            if !self.sides[side].replace_fainted() {
                self.winner = Some((1 - side as u8, 0));
                return Ok(());
            }
        }
        if self.turn >= 60 {
            self.winner = Some(self.decide_by_hp());
        }
        Ok(())
    }
}

/// `DuelSetupV2::decode` (canonical by construction), pinning `wildstate-duel` v1, `match_of` on the reveals: the
/// duel before turn 0.
fn start(setup: &[u8], reveals: &[D32; 2]) -> Result<Duel, Refused> {
    start_as(setup, reveals, true)
}

/// `start`, or with `checked` false the setup's decode alone (the planner's, for a setup the rules refuse: the program
/// is then the one that refuses it).
fn start_as(setup: &[u8], reveals: &[D32; 2], checked: bool) -> Result<Duel, Refused> {
    let mut c = Cursor { b: setup, i: 0 };
    c.envelope(0x5703, 2)?;
    let program = c.d32()?;
    let nonce = c.d32()?;
    let turn_cap = c.u16()?;
    let commitments = [c.d32()?, c.d32()?];
    let mut keys: Vec<&[u8]> = Vec::new();
    let mut sides = Vec::new();
    for _ in 0..2 {
        c.d32()?;
        c.d32()?;
        keys.push(c.part(1, MAX_SESSION_KEY_BYTES)?);
        let items = [c.u8()?, c.u8()?];
        let n = c.count(1, 3)?;
        let mut team = Vec::new();
        for _ in 0..n {
            c.envelope(0x5701, 1)?;
            let anchor = c.d32()?;
            let species = c.u8()?;
            let xp = c.u32()?;
            let hp = c.u16()?;
            if checked && species as usize >= SPECIES.len() {
                return Err("an unknown species");
            }
            if c.u32()? != 4 && checked {
                return Err("not one charge count per move");
            }
            let charges: [u8; 4] = c.take(4)?.try_into().expect("4");
            if checked && hp > max_hp(xp) {
                return Err("hp above the level's maximum");
            }
            for (m, ch) in SPECIES.get(species as usize).map_or(&[][..], |s| &s.1[..]).iter().zip(charges.iter()) {
                if checked && *ch > max_charges(m, level(xp)) {
                    return Err("charges above the move's maximum");
                }
            }
            team.push(Fighter { anchor, species, xp, hp, charges, guard: false, statuses: Vec::new() });
        }
        sides.push(SideState { items, active: 0, ko: 0, team });
    }
    if checked {
        c.end()?;
    }
    if !checked {
        let len = |k: &[u8]| (k.len() as u32).to_be_bytes();
        let seed = h(TAG_TIEBREAK, &[&nonce, &reveals[0], &reveals[1], &len(keys[0]), keys[0], &len(keys[1]), keys[1]]);
        let [a, b]: [SideState; 2] = sides.try_into().expect("two sides");
        return Ok(Duel { nonce, seed, turn: 0, winner: None, sides: [a, b] });
    }
    if turn_cap != 60 {
        return Err("not the table's turn cap");
    }
    if sides.iter().flat_map(|s| s.team.iter()).any(|f| f.hp == 0) {
        return Err("a fielded creature has fainted");
    }
    let mut anchors: Vec<D32> = sides.iter().flat_map(|s| s.team.iter().map(|f| f.anchor)).collect();
    anchors.sort();
    if anchors.windows(2).any(|w| w[0] == w[1]) {
        return Err("a creature anchor fielded twice");
    }
    if program != PROGRAM {
        return Err("the setup pins another program");
    }
    for s in 0..2 {
        if h(TAG_START_COMMIT, &[&reveals[s]]) != commitments[s] {
            return Err("a start reveal does not open the setup's commitment");
        }
    }
    let len = |k: &[u8]| (k.len() as u32).to_be_bytes();
    let seed = h(
        TAG_TIEBREAK,
        &[&nonce, &reveals[0], &reveals[1], &len(keys[0]), keys[0], &len(keys[1]), keys[1]],
    );
    let [a, b]: [SideState; 2] = sides.try_into().expect("two sides");
    Ok(Duel { nonce, seed, turn: 0, winner: None, sides: [a, b] })
}

/// `WildstateDuel::outcome` (`DuelProgress::start` and `apply` on every opened entry): the winner once the match
/// ended, none while it has not.
fn duel(setup: &[u8], reveals: &[D32; 2], opened: &[Opened]) -> Result<Option<u8>, Refused> {
    let mut d = start(setup, reveals)?;
    // Each side's revealed move of the turn in play: committed at, revealed at, the move.
    let mut pending: [Option<(u32, u32, Move)>; 2] = [None, None];
    let mut floor = 0u32;
    for o in opened {
        if d.winner.is_some() {
            return Err("an entry after the end of the match");
        }
        match *o {
            Opened::Move { index, side, committed_at, played: bytes } => {
                if committed_at <= floor {
                    return Err("a move committed before the last turn was revealed");
                }
                if pending[side].is_some() {
                    return Err("a side's second move of one turn");
                }
                if let Some(other) = pending[1 - side] {
                    if committed_at > other.1 {
                        return Err("a move committed after the other side's reveal");
                    }
                }
                pending[side] = Some((committed_at, index, played(bytes)));
                if let [Some(a), Some(b)] = pending {
                    if a.0 > b.1 || b.0 > a.1 {
                        return Err("a commitment of this turn follows a reveal of it");
                    }
                    d.step([a.2, b.2])?;
                    pending = [None, None];
                    floor = a.1.max(b.1);
                }
            }
            Opened::Resign { index, side } => {
                let other = pending[1 - side].map_or(Move::Pass, |p| p.2);
                let mut moves = [other, other];
                moves[side] = Move::Resign;
                d.step(moves)?;
                pending = [None, None];
                floor = index;
            }
        }
    }
    Ok(d.winner.map(|w| w.0))
}

impl Duel {
    /// `DuelStateV1`'s canonical bytes (`wildstate_duel::DuelState::encode`).
    fn encode(&self) -> Vec<u8> {
        let mut out = vec![0x57, 0x06, 0x00, 0x01];
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.seed);
        out.extend_from_slice(&60u16.to_be_bytes());
        out.extend_from_slice(&self.turn.to_be_bytes());
        match self.winner {
            None => out.push(0),
            Some((side, end)) => out.extend_from_slice(&[1, side, end]),
        }
        for s in &self.sides {
            out.extend_from_slice(&[s.items[0], s.items[1], s.active, s.ko]);
            out.extend_from_slice(&(s.team.len() as u32).to_be_bytes());
            for f in &s.team {
                out.extend_from_slice(&[0x57, 0x01, 0x00, 0x01]);
                out.extend_from_slice(&f.anchor);
                out.push(f.species);
                out.extend_from_slice(&f.xp.to_be_bytes());
                out.extend_from_slice(&f.hp.to_be_bytes());
                out.extend_from_slice(&4u32.to_be_bytes());
                out.extend_from_slice(&f.charges);
                out.push(u8::from(f.guard));
                out.extend_from_slice(&(f.statuses.len() as u32).to_be_bytes());
                for st in &f.statuses {
                    out.extend_from_slice(&[st.0, st.1]);
                }
            }
        }
        out
    }
}

/// The duel `setup` describes, started on `reveals`, played turn by turn on whole turns of opened move bytes: the
/// `DuelStateV1` bytes before the first turn and after each (for checking the port against the crate's own rules).
pub fn play_turns(setup: &[u8], reveals: &[D32; 2], turns: &[[&[u8]; 2]]) -> Result<Vec<Vec<u8>>, Refused> {
    let mut d = start(setup, reveals)?;
    let mut out = vec![d.encode()];
    for t in turns {
        d.step([played(t[0]), played(t[1])])?;
        out.push(d.encode());
    }
    Ok(out)
}

// ── the program's side ─────────────────────────────────────────────────────────────────────────────────────────

/// The duel's cells (`guests/sofi_duel.py`, SD_W).
pub const DUEL_CELLS: usize = 92;
/// The duel's constants block before its first-actor stream (`KD_FA0`): the move table, the species' elements, the
/// multipliers, the charge bonuses, the statuses' turns.
pub const TABLE_CELLS: usize = 187;

fn cell_list(c: &[F128]) -> String {
    format!("[{}]", c.iter().map(|c| literal(*c)).collect::<Vec<_>>().join(", "))
}

/// The duel's tables as the program's constants block holds them (`KD_*`).
pub fn table_cells() -> Vec<F128> {
    let mut c = Vec::with_capacity(TABLE_CELLS);
    for (_, moves) in SPECIES.iter() {
        for m in moves {
            let (kind, power, status) = match m.effect {
                Effect::Damage { power, status } => (0, power, status.unwrap_or(4)),
                Effect::Guard => (1, 0, 4),
                Effect::Heal { amount } => (2, amount, 4),
            };
            for v in [m.element, kind, power, status, m.max] {
                c.push(gp(u64::from(v)));
            }
        }
    }
    for (element, _) in SPECIES.iter() {
        c.push(gp(u64::from(*element)));
    }
    for a in 0..5 {
        for d in 0..5 {
            c.push(gp(u64::from(multiplier_x4(a, d))));
        }
    }
    for l in 0..=10u8 {
        c.push(gp(u64::from(u8::from(l >= 4) + u8::from(l >= 7))));
    }
    for t in STATUS_TURNS {
        c.push(gp(u64::from(t)));
    }
    debug_assert_eq!(c.len(), TABLE_CELLS);
    c
}

/// The program's constants and functions for another program to take in.
pub fn parts() -> (String, String) {
    let (_, own) = SOURCE.split_once(CONSTANTS).expect("this program's constants");
    let (consts, defs) = own.split_once(FUNCTIONS).expect("this program's functions");
    (format!("{CONSTANTS}{consts}"), format!("{FUNCTIONS}{defs}"))
}

/// The program's own placeholders.
pub fn placeholders() -> BTreeMap<String, String> {
    let mut out: BTreeMap<String, String> = BTreeMap::new();
    out.insert("SD_FA0_PLACEHOLDER".into(), cell_list(&stream_cells(&Hash::tagged(TAG_FIRST_ACTOR))));
    out.insert("SD_TABLE_PLACEHOLDER".into(), cell_list(&table_cells()));
    let mut lvl: Vec<F128> = (0..256u32).map(|b| gp(u64::from(level(b)))).collect();
    lvl.extend((0..=10u16).map(|l| gp(u64::from(40 + 4 * l.saturating_sub(1)))));
    out.insert("SD_LVL_PLACEHOLDER".into(), cell_list(&lvl));
    let streams: Vec<F128> = STREAM_TAGS.iter().flat_map(|t| stream_cells(&Hash::tagged(t))).collect();
    out.insert("DQ_STREAMS_PLACEHOLDER".into(), cell_list(&streams));
    let pair = |name: &str, v: &D32| {
        let [a, b] = cells(v);
        [(format!("{name}0_PLACEHOLDER"), literal(a)), (format!("{name}1_PLACEHOLDER"), literal(b))]
    };
    out.extend(pair("DQ_PROG", &PROGRAM));
    out.extend(pair("DQ_STATE", &h(TAG_STATE, &[])));
    out.extend(pair("DQ_START", &start_digest()));
    out.extend(pair("DQ_KFACT", &h(TAG_FACT, &[])));
    out
}

/// The source of a program of this file's functions with `main`, and the placeholders it is parsed with: the release
/// segment program's source (the successor program's streams, the SPX256f check, `as_take`, `as_at`) with this file's
/// constants and functions after its own.
pub fn source_with(main: &str) -> (String, BTreeMap<String, String>) {
    let (base, mut map) = crate::release_seg_program::source_with(main);
    let (consts, defs) = parts();
    let main_at = base.find("\ndef main():").expect("the main");
    let fn_at = base.find("# ======================================================================== spx256f: functions").expect("the functions");
    let source = format!("{}\n{consts}\n{}\n{defs}\n{}", &base[..fn_at], &base[fn_at..main_at], &base[main_at..]);
    map.extend(placeholders());
    (source, map)
}

pub fn program_with(main: &str) -> Program {
    let (source, map) = source_with(main);
    let ast = zkdsl_compiler::parse_with_replacements(&source, &map).expect("the SoFi duel program parses");
    Program::from(zkdsl_compiler::compile(&ast))
}

impl Duel {
    /// The duel's cells as the program holds them (`guests/sofi_duel.py`, SD_*).
    fn cells(&self) -> Vec<F128> {
        let z = F128::new(0, 0);
        let bit = |b: bool| F128::new(u64::from(b), 0);
        let mut c = cells(&self.seed).to_vec();
        c.push(bit(self.seed[31] & 1 == 1));
        c.push(gp(u64::from(self.turn)));
        c.push(bit(self.winner.is_some()));
        c.push(bit(self.winner.is_some_and(|w| w.0 == 1)));
        for s in &self.sides {
            c.extend([gp(u64::from(s.items[0])), gp(u64::from(s.items[1])), gp(u64::from(s.active)), z]);
            for f in 0..3 {
                match s.team.get(f) {
                    Some(f) => {
                        let max = max_hp(f.xp);
                        c.extend([gp(u64::from(f.species)), gp(u64::from(f.level())), gp(u64::from(f.hp)), gp(u64::from(max))]);
                        c.extend(f.charges.iter().map(|n| gp(u64::from(*n))));
                        c.push(bit(f.guard));
                        for id in 0..4u8 {
                            c.push(gp(u64::from(f.statuses.iter().find(|s| s.0 == id).map_or(0, |s| s.1))));
                        }
                    }
                    None => {
                        c.extend([gp(0); 8]);
                        c.push(z);
                        c.extend([gp(0); 4]);
                    }
                }
            }
        }
        debug_assert_eq!(c.len(), DUEL_CELLS);
        c
    }
}

/// A move's cells as the program reads it: g^kind (0 a move, 1 an item, 2 a pass, 3 a resignation), g^a, g^b.
fn move_cells(m: Move) -> [F128; 3] {
    match m {
        Move::Move(i) => [gp(0), gp(u64::from(i)), gp(0)],
        Move::Item(i, t) => [gp(1), gp(u64::from(i)), gp(u64::from(t))],
        Move::Pass => [gp(2), gp(0), gp(0)],
        Move::Resign => [gp(3), gp(0), gp(0)],
    }
}

/// One turn as the program plays it: the duel's cells before, both moves' cells, the duel's cells after.
pub type TurnCase = (Vec<F128>, [F128; 3], [F128; 3], Vec<F128>);

/// The turns of the duel `setup` describes, started on `reveals`, on whole turns of opened move bytes, each as the
/// program plays it (`sd_turn`).
pub fn turn_cases(setup: &[u8], reveals: &[D32; 2], turns: &[[&[u8]; 2]]) -> Result<Vec<TurnCase>, Refused> {
    let mut d = start(setup, reveals)?;
    let mut out = Vec::new();
    for t in turns {
        let before = d.cells();
        let m = [played(t[0]), played(t[1])];
        d.step(m)?;
        out.push((before, move_cells(m[0]), move_cells(m[1]), d.cells()));
    }
    Ok(out)
}

// ── the read of the occupant ───────────────────────────────────────────────────────────────────────────────────

/// The tag of a state's digest.
pub const TAG_STATE: &[u8] = b"DSM/economic-proof/sofi-duel-stream/state/v1";
/// The fact's key: `H(tag || 0)`.
pub const TAG_FACT: &[u8] = b"DSM/economic-proof/sofi-duel/v1";
/// The occupant's first byte in M (the cell-entry tag and its zero byte first).
pub const M_OFF: u64 = TAG_CELL_ENTRY.len() as u64 + 1;
/// The state's cells (`guests/sofi_duel.py`, DQ_STW).
pub const STATE_CELLS: usize = 174;
/// The streams of the read's constants block after their tags (`DC_ID0` on), in its order.
pub const STREAM_TAGS: [&[u8]; 13] =
    [TAG_CELL_ENTRY, TAG_TABLE, TAG_MATCH, TAG_SETUP, TAG_START_COMMIT, TAG_TIEBREAK, TAG_TRANSCRIPT, TAG_STEP, TAG_MOVE_COMMIT, TAG_HEAD, TAG_START, TAG_READY, TAG_START_STATEMENT];

/// The arms of a step (`dq_steps`).
pub mod arm {
    pub const THEAD: u64 = 0;
    pub const SIDE_A: u64 = 1;
    pub const SIDE_B: u64 = 2;
    pub const REVEALS: u64 = 3;
    pub const COMMIT: u64 = 4;
    pub const REVEAL: u64 = 5;
    pub const RESIGN: u64 = 6;
    pub const SIGHEAD: u64 = 7;
    pub const SIG: u64 = 8;
    pub const EHEAD: u64 = 9;
    pub const ESIG: u64 = 10;
    pub const SHEAD: u64 = 11;
    pub const SSIG: u64 = 12;
    pub const SREV: u64 = 13;
}

/// What the next step reads (`DT_*`).
pub mod at {
    pub const HEAD: u8 = 0;
    pub const SIDE_A: u8 = 1;
    pub const SIDE_B: u8 = 2;
    pub const REVEALS: u8 = 3;
    pub const ENTRY: u8 = 4;
    pub const SIGHEAD: u8 = 5;
    pub const SIG: u8 = 6;
    pub const ESIG1: u8 = 7;
    pub const ESIG2: u8 = 8;
    pub const DONE: u8 = 9;
    pub const SSIG: u8 = 10;
    pub const SREV: u8 = 11;
}

/// The duel's side cells (`SD_SIDE`, `SD_SW`).
const SD_SIDE: usize = 6;
const SD_SW: usize = 43;

mod sq {
    pub const K: usize = 10;
    pub const SDT: usize = 12;
    pub const CA: usize = 14;
    pub const KEY: usize = 18;
    pub const RV: usize = 26;
    pub const SE: usize = 30;
    pub const AN: usize = 32;
    pub const E: usize = 44;
    pub const H: usize = 45;
    pub const LO: usize = 47;
    pub const HS: usize = 49;
    pub const OP: usize = 53;
    pub const RES: usize = 61;
    pub const LOPEN: usize = 62;
    pub const FL: usize = 63;
    pub const PD: usize = 64;
    pub const SGN: usize = 76;
    pub const FS: usize = 77;
    pub const EQS: usize = 78;
    pub const IDX: usize = 79;
    pub const EQH: usize = 80;
    pub const DU: usize = 82;
}

fn cell_bytes(c: &F128) -> [u8; 16] {
    let mut b = [0u8; 16];
    b[..8].copy_from_slice(&c.c0.to_le_bytes());
    b[8..].copy_from_slice(&c.c1.to_le_bytes());
    b
}

fn state_digest(c: &[F128], streams: &[Hash; 3]) -> D32 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&h(TAG_STATE, &[]));
    for x in c {
        hasher.update(&cell_bytes(x));
    }
    for s in streams {
        for x in stream_cells(s) {
            hasher.update(&cell_bytes(&x));
        }
    }
    *hasher.finalize().as_bytes()
}

/// The start state's cells (`dq_segment`'s first segment), its stream pointers as zero.
fn start_cells() -> Vec<F128> {
    let z = F128::new(0, 0);
    let one = gp(0);
    let mut c = vec![z; STATE_CELLS];
    c[0] = gp(M_OFF);
    c[1] = one;
    c[2] = one;
    c[3] = gp(M_OFF);
    c[5] = one;
    c[7] = one;
    c[sq::LO] = one;
    c[sq::LO + 1] = one;
    c[sq::OP + 1] = one;
    c[sq::OP + 5] = one;
    c[sq::FL] = one;
    c[sq::SGN] = one;
    for i in sq::PD..sq::PD + 12 {
        c[i] = if i == sq::PD || i == sq::PD + 6 { z } else { one };
    }
    c
}

fn start_streams() -> [Hash; 3] {
    [Hash::tagged(TAG_CELL_ENTRY), Hash::tagged(TAG_SETUP), Hash::tagged(TAG_TIEBREAK)]
}

/// The digest of the start state, as `dq_digest` hashes it.
pub fn start_digest() -> D32 {
    state_digest(&start_cells(), &start_streams())
}

impl Resolved {
    /// F_duel's 8 cells, as `dq_segment` writes them after its zero cell: the key, the cell-entry id, K_match, the
    /// kind ([`Kind::code`]), the side ([`Resolved::winner`]: a winner, a Withdraw's side, 0 for a Start).
    pub fn fact_cells(&self) -> Vec<F128> {
        let mut c = cells(&h(TAG_FACT, &[])).to_vec();
        c.extend(cells(&self.entry_id));
        c.extend(cells(&self.match_cell));
        c.push(F128::new(self.kind.code(), 0));
        c.push(F128::new(u64::from(self.winner), 0));
        c
    }

    /// F_duel: the plain BLAKE3 of its cells' bytes.
    pub fn fact(&self) -> D32 {
        let mut hasher = blake3::Hasher::new();
        for c in self.fact_cells() {
            hasher.update(&cell_bytes(&c));
        }
        *hasher.finalize().as_bytes()
    }
}

/// The state between two steps, at a segment's end (every stream has taken every byte to the position).
#[derive(Clone, Debug)]
pub struct Image {
    pub p: u64,
    pub at: u8,
    pub run: u64,
    /// The cells from DQ_IF on as the program holds them (the stream pointers as zero); 0..3 rewritten by `cells`.
    c: Vec<F128>,
    streams: [Hash; 3],
    /// Whether the setup's digest is taking bytes.
    sd_taking: bool,
    duel: Option<Duel>,
    pending: [Option<(u32, u32, Move)>; 2],
    open: [Option<u32>; 2],
    floor: u32,
    entry: u32,
    /// The setup's bytes [setup_from, setup_to) of the occupant.
    setup_from: u64,
    setup_to: u64,
}

/// One step: its arm.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Step {
    pub arm: u64,
}

fn byte(c: &[u8], i: u64) -> u8 {
    c.get(i as usize).copied().unwrap_or(0)
}

fn span(c: &[u8], from: u64, n: u64) -> Vec<u8> {
    (from..from + n).map(|i| byte(c, i)).collect()
}

fn d32(c: &[u8], at: u64) -> D32 {
    span(c, at, 32).try_into().expect("32 bytes")
}

fn be32(c: &[u8], at: u64) -> u64 {
    u64::from(u32::from_be_bytes(span(c, at, 4).try_into().expect("4")))
}

fn cell16(c: &[u8], at: u64) -> F128 {
    crate::program::cell(&span(c, at, 16))
}

impl Image {
    pub fn start() -> Self {
        Image {
            p: 0,
            at: at::HEAD,
            run: 0,
            c: start_cells(),
            streams: start_streams(),
            sd_taking: false,
            duel: None,
            pending: [None, None],
            open: [None, None],
            floor: 0,
            entry: 1,
            setup_from: 0,
            setup_to: 0,
        }
    }

    /// The state's cells (DQ_*), its stream pointers as zero.
    pub fn cells(&self) -> Vec<F128> {
        let mut c = self.c.clone();
        c[0] = gp(M_OFF + self.p);
        c[1] = gp(u64::from(self.at));
        c[2] = gp(self.run);
        c[3] = gp(M_OFF + self.p);
        c[4] = F128::new(0, 0);
        c[5] = if self.sd_taking { gp(M_OFF + self.p) } else { gp(0) };
        c[6] = F128::new(0, 0);
        c[7] = gp(0);
        c[8] = F128::new(0, 0);
        c
    }

    pub fn stream_cells(&self) -> Vec<F128> {
        self.streams.iter().flat_map(stream_cells).collect()
    }

    pub fn digest(&self) -> D32 {
        state_digest(&self.cells(), &self.streams)
    }

    fn put(&mut self, at: usize, v: &D32) {
        let [a, b] = cells(v);
        self.c[at] = a;
        self.c[at + 1] = b;
    }

    fn duel_cells(&mut self, from: usize, to: usize) {
        let dc = self.duel.as_ref().expect("the duel").cells();
        self.c[sq::DU + from..sq::DU + to].copy_from_slice(&dc[from..to]);
    }

    /// The program's next step over the occupant `o`; `None` at its end. Hints go to `hints`.
    pub fn step(&mut self, o: &[u8], hints: Option<&mut Streams>) -> Option<Step> {
        let p = self.p;
        let mut out: Vec<(String, Vec<F128>)> = Vec::new();
        let bit = |x: bool| F128::new(u64::from(x), 0);
        let arm = match self.at {
            at::DONE => return None,
            at::HEAD if byte(o, 1) == 0x69 => {
                let s = p + 308;
                let ls = be32(o, p + 304);
                out.push(self.table(o, p));
                self.c[9] = F128::new(0, 0);
                let ra = d32(o, s + ls);
                let rb = d32(o, s + ls + 32);
                let mut rv = cells(&ra).to_vec();
                rv.extend(cells(&rb));
                out.push(("dq_rv".into(), rv.clone()));
                self.c[sq::RV..sq::RV + 4].copy_from_slice(&rv);
                self.c[sq::SE] = gp(M_OFF + s + ls);
                self.setup_from = s;
                self.setup_to = s + ls;
                self.streams[2] = Hash::tagged(TAG_TIEBREAK);
                self.streams[2].absorb(&span(o, s + 36, 32));
                self.streams[2].absorb(&ra);
                self.streams[2].absorb(&rb);
                self.streams[1] = Hash::tagged(TAG_SETUP);
                self.sd_taking = true;
                let setup = span(o, s, ls);
                self.duel = start_as(&setup, &[ra, rb], false).ok();
                self.absorb(o, p, s + 134);
                self.at = at::SIDE_A;
                arm::THEAD
            }
            at::SIDE_A | at::SIDE_B => {
                let sd = usize::from(self.at - at::SIDE_A);
                let k = be32(o, p + 64);
                self.streams[2].absorb(&span(o, p + 64, 4 + k));
                let q = p + 68 + k;
                let n = be32(o, q + 2);
                let c = q + 6;
                for f in 0..3u64 {
                    let a = if f < n { d32(o, c + 51 * f + 4) } else { [0; 32] };
                    self.put(sq::AN + 6 * sd + 2 * f as usize, &a);
                }
                if sd == 1 {
                    let an = |k: usize| [self.c[sq::AN + 2 * k], self.c[sq::AN + 2 * k + 1]];
                    for i in 0..6 {
                        for j in i + 1..6 {
                            out.push(("dq_ne".into(), vec![gp(u64::from(an(i)[0] == an(j)[0]))]));
                        }
                    }
                }
                let base = SD_SIDE + SD_SW * sd;
                self.duel_cells(base, base + SD_SW);
                self.absorb(o, p, c + 51 * n);
                self.at += 1;
                if sd == 0 { arm::SIDE_A } else { arm::SIDE_B }
            }
            at::REVEALS => {
                let n = be32(o, p + 64);
                self.absorb(o, p, p);
                self.sd_taking = false;
                let k: D32 = [self.c[sq::K], self.c[sq::K + 1]].iter().flat_map(cell_bytes).collect::<Vec<_>>().try_into().expect("32");
                let sdt: D32 = [self.c[sq::SDT], self.c[sq::SDT + 1]].iter().flat_map(cell_bytes).collect::<Vec<_>>().try_into().expect("32");
                let h0 = h(TAG_TRANSCRIPT, &[&k, &sdt]);
                self.c[sq::E] = gp(1);
                self.put(sq::H, &h0);
                self.duel_cells(0, SD_SIDE);
                self.absorb(o, p, p + 68);
                self.run = n;
                self.at = at::ENTRY;
                arm::REVEALS
            }
            at::ENTRY => self.entry_step(o, p),
            at::SIGHEAD => {
                let m = be32(o, p);
                let pa = self.c[sq::LO] != gp(0);
                self.c[sq::SGN] = if pa { gp(0) } else { gp(1) };
                self.absorb(o, p, p + 4);
                self.run = m;
                self.at = at::SIG;
                arm::SIGHEAD
            }
            at::SIG => {
                let (key, m, at) = self.signature(o).expect("a signature");
                let sig = span(o, at, SIG_BYTES as u64);
                signature_hints(&key, &m, &sig, &mut |n, v| out.push((n.to_string(), v)));
                self.absorb(o, p, p + 5 + SIG_BYTES as u64);
                self.c[sq::SGN] = gp(1);
                self.run -= 1;
                self.at = if self.run == 0 { at::DONE } else { at::SIG };
                arm::SIG
            }
            at::HEAD if byte(o, 1) == 0x6B => {
                out.push(self.table(o, p));
                if byte(o, p + 304) == 1 {
                    self.c[9] = F128::new(2, 0);
                    self.c[sq::FS] = bit(false);
                    self.c[sq::EQS] = bit(false);
                    self.absorb(o, p, p + 305);
                } else {
                    let side = byte(o, p + 305) == 2;
                    self.c[9] = F128::new(3, 0);
                    self.c[sq::FS] = bit(side);
                    self.c[sq::EQS] = bit(side);
                    self.absorb(o, p, p + 306);
                }
                self.at = at::SSIG;
                arm::SHEAD
            }
            at::SSIG => {
                let (key, m, at) = self.signature(o).expect("a signature");
                let sig = span(o, at, SIG_BYTES as u64);
                signature_hints(&key, &m, &sig, &mut |n, v| out.push((n.to_string(), v)));
                self.absorb(o, p, at + SIG_BYTES as u64);
                let withdraw = self.c[9] == F128::new(3, 0);
                let side_b = self.c[sq::EQS] == F128::new(1, 0);
                self.at = if withdraw {
                    at::DONE
                } else if side_b {
                    at::SREV
                } else {
                    self.c[sq::EQS] = bit(true);
                    at::SSIG
                };
                arm::SSIG
            }
            at::SREV => {
                self.absorb(o, p, p + 64);
                self.at = at::DONE;
                arm::SREV
            }
            at::HEAD => {
                out.push(self.table(o, p));
                self.c[9] = F128::new(1, 0);
                self.c[sq::EQS] = bit(byte(o, p + 304) == 2);
                self.c[sq::FS] = bit(byte(o, p + 304) != 2);
                self.c[sq::IDX] = cell16(o, p + 305);
                self.put(sq::EQH, &d32(o, p + 309));
                self.absorb(o, p, p + 345);
                self.at = at::ESIG1;
                arm::EHEAD
            }
            at::ESIG1 | at::ESIG2 => {
                let (key, m, at) = self.signature(o).expect("a signature");
                let sig = span(o, at, SIG_BYTES as u64);
                signature_hints(&key, &m, &sig, &mut |n, v| out.push((n.to_string(), v)));
                let x = p + SIG_BYTES as u64;
                if self.at == at::ESIG1 {
                    self.put(sq::EQH, &d32(o, x));
                    self.absorb(o, p, x + 36);
                    self.at = at::ESIG2;
                } else {
                    self.absorb(o, p, x);
                    self.at = at::DONE;
                }
                arm::ESIG
            }
            _ => return None,
        };
        if let Some(hs) = hints {
            for (name, v) in out {
                hs.push(&name, v);
            }
        }
        Some(Step { arm })
    }

    /// The key, the signed digest and the signature's first byte of the signature the next step verifies, if it
    /// verifies one: a side's over the head of its last entry, or an equivocation proof's over a head at its index.
    pub fn signature(&self, o: &[u8]) -> Option<([u8; PK_BYTES], D32, u64)> {
        let two = |at: usize| -> D32 { self.c[at..at + 2].iter().flat_map(cell_bytes).collect::<Vec<_>>().try_into().expect("32") };
        let (side, ix, head, at) = match self.at {
            at::SIG => {
                let side = usize::from(self.c[sq::SGN] == gp(1));
                (side, self.last_of(side), two(sq::HS + 2 * side), self.p + 5)
            }
            at::ESIG1 | at::ESIG2 => {
                let side = usize::from(self.c[sq::EQS] == F128::new(1, 0));
                (side, be32(o, 305) as u32, two(sq::EQH), self.p)
            }
            at::SSIG => {
                let side = usize::from(self.c[sq::EQS] == F128::new(1, 0));
                let key: [u8; PK_BYTES] = self.c[sq::KEY + 4 * side..sq::KEY + 4 * side + 4]
                    .iter()
                    .flat_map(cell_bytes)
                    .collect::<Vec<_>>()
                    .try_into()
                    .expect("64");
                let k = two(sq::K);
                let m = if self.c[9] == F128::new(3, 0) {
                    h(TAG_START_STATEMENT, &[&start_cell(&k), &[2]])
                } else {
                    h(TAG_READY, &[&k])
                };
                return Some((key, m, self.p + 4));
            }
            _ => return None,
        };
        let key: [u8; PK_BYTES] =
            self.c[sq::KEY + 4 * side..sq::KEY + 4 * side + 4].iter().flat_map(cell_bytes).collect::<Vec<_>>().try_into().expect("64");
        Some((key, head_statement(&two(sq::K), ix, &head), at))
    }

    fn last_of(&self, side: usize) -> u32 {
        let c = self.c[sq::LO + side];
        (0..=MAX_ENTRIES as u64).find(|i| gp(*i) == c).expect("an index") as u32
    }

    /// The streams take the bytes [p, to): the cell-entry id always, the setup's digest while it is taking.
    fn absorb(&mut self, o: &[u8], p: u64, to: u64) {
        let b = span(o, p, to - p);
        self.streams[0].absorb(&b);
        if self.sd_taking {
            let s_from = p.max(self.setup_from);
            let s_to = to.min(self.setup_to);
            if s_to > s_from {
                self.streams[1].absorb(&span(o, s_from, s_to - s_from));
            }
        }
        self.p = to;
    }

    fn table(&mut self, o: &[u8], p: u64) -> (String, Vec<F128>) {
        self.put(sq::K, &match_cell(&d32(o, p + 4), &span(o, p + 36, TABLE_BYTES as u64)));
        self.put(sq::SDT, &d32(o, p + 68));
        self.put(sq::CA, &d32(o, p + 240));
        self.put(sq::CA + 2, &d32(o, p + 272));
        for (j, at) in [(0usize, p + 106), (1, p + 176)] {
            for i in 0..4 {
                self.c[sq::KEY + 4 * j + i] = cell16(o, at + 16 * i as u64);
            }
        }
        let ne = (0..4).find(|i| self.c[sq::KEY + i] != self.c[sq::KEY + 4 + i]).unwrap_or(0);
        ("dq_ne".into(), vec![gp(ne as u64)])
    }

    fn entry_step(&mut self, o: &[u8], p: u64) -> u64 {
        let ln = be32(o, p);
        let e = p + 4;
        let ix = self.entry;
        let side = usize::from(byte(o, e + 8) == 2);
        let kind = byte(o, e + 9);
        let prev: D32 = self.c[sq::H..sq::H + 2].iter().flat_map(cell_bytes).collect::<Vec<_>>().try_into().expect("32");
        let head = h(TAG_STEP, &[&prev, &span(o, e, ln)]);
        let arm = match kind {
            1 => {
                self.open[side] = Some(ix);
                self.c[sq::OP + 4 * side] = F128::new(1, 0);
                self.c[sq::OP + 4 * side + 1] = gp(u64::from(ix));
                self.put(sq::OP + 4 * side + 2, &d32(o, e + 10));
                self.c[sq::LOPEN] = F128::new(0, 0);
                arm::COMMIT
            }
            2 => {
                let ml = be32(o, e + 42);
                let cat = self.open[side].take().unwrap_or(0);
                self.c[sq::OP + 4 * side] = F128::new(0, 0);
                self.c[sq::OP + 4 * side + 1] = gp(0);
                self.c[sq::OP + 4 * side + 2] = F128::new(0, 0);
                self.c[sq::OP + 4 * side + 3] = F128::new(0, 0);
                let mv = played(&span(o, e + 46, ml));
                self.pending[side] = Some((cat, ix, mv));
                if let [Some(a), Some(b)] = self.pending {
                    if let Some(d) = self.duel.as_mut() {
                        let _ = d.step([a.2, b.2]);
                    }
                    self.pending = [None, None];
                    self.floor = ix;
                }
                self.c[sq::LOPEN] = F128::new(1, 0);
                arm::REVEAL
            }
            _ => {
                let other = self.pending[1 - side].map_or(Move::Pass, |x| x.2);
                let mut moves = [other, other];
                moves[side] = Move::Resign;
                if let Some(d) = self.duel.as_mut() {
                    let _ = d.step(moves);
                }
                self.pending = [None, None];
                self.floor = ix;
                self.c[sq::RES] = F128::new(1, 0);
                self.c[sq::LOPEN] = F128::new(1, 0);
                arm::RESIGN
            }
        };
        for j in 0..2 {
            let b = sq::PD + 6 * j;
            match self.pending[j] {
                Some((c, r, m)) => {
                    self.c[b] = F128::new(1, 0);
                    self.c[b + 1] = gp(u64::from(c));
                    self.c[b + 2] = gp(u64::from(r));
                    self.c[b + 3..b + 6].copy_from_slice(&move_cells(m));
                }
                None => {
                    self.c[b] = F128::new(0, 0);
                    for k in 1..6 {
                        self.c[b + k] = gp(0);
                    }
                }
            }
        }
        self.c[sq::FL] = gp(u64::from(self.floor));
        if kind != 1 {
            self.duel_cells(0, DUEL_CELLS);
        }
        self.c[sq::E] = gp(u64::from(ix + 1));
        self.put(sq::H, &head);
        self.c[sq::LO + side] = gp(u64::from(ix));
        self.put(sq::HS + 2 * side, &head);
        self.entry += 1;
        self.absorb(o, p, e + ln);
        self.run -= 1;
        self.at = if self.run == 0 { at::SIGHEAD } else { at::ENTRY };
        arm
    }
}

fn signature_hints(key: &[u8; PK_BYTES], digest: &D32, sig: &[u8], push: &mut dyn FnMut(&str, Vec<F128>)) {
    for (name, entries) in crate::spx::hints(key, digest, sig).0 {
        if matches!(name.as_str(), "sx_r" | "sx_fors_sk" | "sx_kids" | "sx_wots") {
            for entry in entries {
                push(&name, entry);
            }
        }
    }
}

/// One segment of a plan: the state it starts from, its steps, the state after them.
#[derive(Clone, Debug)]
pub struct Segment {
    pub from: Image,
    pub steps: Vec<Step>,
    pub to: Image,
}

/// The occupant's read in segments.
#[derive(Clone, Debug)]
pub struct Plan {
    pub segments: Vec<Segment>,
}

/// A step's weight in the planner: a signature alone in its segment; others by what they hash and play.
fn weight(arm: u64) -> usize {
    match arm {
        arm::SIG | arm::ESIG | arm::SSIG => usize::MAX / 4,
        arm::THEAD | arm::EHEAD | arm::SHEAD => 6,
        arm::SREV => 2,
        arm::SIDE_A | arm::SIDE_B => 4,
        arm::REVEALS => 3,
        arm::REVEAL | arm::RESIGN => 2,
        _ => 1,
    }
}

impl Plan {
    /// The read of `o` with at most `budget` weight in a segment, a signature's step alone in its own.
    pub fn new(o: &[u8], budget: usize) -> Plan {
        let mut s = Image::start();
        let mut steps_all = Vec::new();
        let mut probe = s.clone();
        loop {
            let p = probe.p;
            let Some(st) = probe.step(o, None) else { break };
            assert!(probe.p > p && probe.p <= o.len() as u64, "the read does not advance within the occupant");
            steps_all.push(st);
        }
        assert_eq!(probe.at, at::DONE, "the read does not end");
        let mut segments = Vec::new();
        let mut i = 0;
        while i < steps_all.len() {
            let from = s.clone();
            let mut steps = Vec::new();
            let mut load = 0;
            while i < steps_all.len() {
                let w = weight(steps_all[i].arm);
                if !steps.is_empty() && (load + w > budget || w > budget) {
                    break;
                }
                let st = s.step(o, None).expect("a step");
                steps.push(st);
                load += w;
                i += 1;
                if w > budget {
                    break;
                }
            }
            segments.push(Segment { from, steps, to: s.clone() });
        }
        Plan { segments }
    }

    pub fn planned(o: &[u8]) -> Plan {
        Plan::new(o, SEGMENT_WEIGHT)
    }

    /// The digests segment `k` starts from and ends at.
    pub fn digests(&self, k: usize, fact: &D32) -> (D32, D32) {
        let seg = &self.segments[k];
        let from = if k == 0 { start_digest() } else { seg.from.digest() };
        let to = if k + 1 == self.segments.len() { *fact } else { seg.to.digest() };
        (from, to)
    }

    /// The key, the signed digest and the signature's first byte of the signature segment `k` verifies, if any.
    pub fn signature_in(&self, o: &[u8], k: usize) -> Option<([u8; PK_BYTES], D32, usize)> {
        let seg = &self.segments[k];
        let mut s = seg.from.clone();
        for _ in &seg.steps {
            if let Some((key, m, at)) = s.signature(o) {
                return Some((key, m, at as usize));
            }
            s.step(o, None)?;
        }
        None
    }

    /// Whether segment `k` verifies a signature.
    pub fn signs(&self, k: usize) -> bool {
        self.segments[k].steps.iter().any(|s| matches!(s.arm, arm::SIG | arm::ESIG | arm::SSIG))
    }

    /// The hints of segment `k`, as `dq_segment` pops them.
    pub fn hints(&self, o: &[u8], k: usize, w: &mut Streams) {
        let seg = &self.segments[k];
        let (first, last) = (k == 0, k + 1 == self.segments.len());
        let one = |v: F128| vec![v];
        let bit = |x: bool| F128::new(u64::from(x), 0);
        let mut m = TAG_CELL_ENTRY.to_vec();
        m.push(0);
        m.extend_from_slice(o);
        let c0 = (M_OFF + seg.from.p) / 16 - 1;
        let c1 = (M_OFF + seg.to.p + 128) / 16 + 2;
        let nch = (c1 - c0).div_ceil(16);
        let mut src = vec![F128::new(0, 0); (16 * nch) as usize];
        let lo = (16 * c0) as usize;
        if lo < m.len() {
            let hi = m.len().min(lo + 16 * src.len());
            for (c, v) in byte_cells(&m[lo..hi]).into_iter().enumerate() {
                src[c] = v;
            }
        }
        w.push("dq_first", one(bit(first)));
        w.push("dq_last", one(bit(last)));
        w.push("dq_c0", one(gp(c0)));
        w.push("dq_nch", one(gp(nch)));
        w.push("dq_steps", one(gp(seg.steps.len() as u64)));
        for sixteen in src.chunks(16) {
            w.push("dq_src", sixteen.to_vec());
        }
        if !first {
            w.push("dq_s0", seg.from.cells());
            w.push("dq_sw", seg.from.stream_cells());
        }
        let mut s = seg.from.clone();
        for step in &seg.steps {
            w.push("dq_op", one(gp(step.arm)));
            s.step(o, Some(w));
        }
    }
}

/// The most weight one segment reads (a signature's step always alone).
pub const SEGMENT_WEIGHT: usize = 64;

/// A segment's statement cells: 24, 0, the digest it starts from, the digest it ends at or, the last, the fact,
/// first, last.
pub fn statement(first: bool, last: bool, from: &D32, to: &D32) -> [F128; 8] {
    let bit = |x: bool| F128::new(u64::from(x), 0);
    let ([i0, i1], [o0, o1]) = (cells(from), cells(to));
    [F128::new(24, 0), F128::new(0, 0), i0, i1, o0, o1, bit(first), bit(last)]
}
