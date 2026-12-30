// SPDX-License-Identifier: MIT OR Apache-2.0

//! Route chains — storage spec §9, DSM Amendment A6, SoFi Amendment S4.
//!
//! A cell's route is `R(K) = FisherYates(s, S) = [r0, r1, r2, r3, r4]` over the
//! committed set; `r0` is the leader. A writer writes a value to the leader
//! first, and then to every later seat at once, each copy after the leader
//! carrying the leader's record for the value. A link is the arrival record a
//! seat returned for the value; a later link commits the leader link its copy
//! carries, and nothing about the other later seats. Copies written before
//! this (SoFi Amendment S42) carry every earlier position's slot; only their
//! first slot, the leader link, counts.
//!
//! ```text
//! LeaderHeld(K, x) ⇔ x has a valid leader link at K
//! Preserved(K, x)  ⇔ x's chain has a valid leader link and ≥ 1 further valid link
//! Final(K, x)      ⇔ x's chain has a valid leader link and ≥ 2 further valid links
//! ```
//!
//! Only Core evaluates chains. A node never evaluates one: it stores the bytes
//! it takes and returns their arrival record, and only at a register,
//! application or fulfillment cell does a member decode the route entry, to
//! check the signed object it carries (`owned_cell::admit_cell_write`). A
//! receiver relies only
//! on `Final`; `Preserved` matters only for loss (§12.6) and is never
//! spendable.
//!
//! This module holds the route, the cell Core derives from committed state,
//! the entry every seat stores, the chain slots, the chain states, and the
//! evidence a verifier gathers to evaluate them.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use crate::ccb::{CcbError, StorageSetMembers};
use crate::sofi::fisher_yates::{permute, FisherYatesError};
use crate::storage_cell::{
    entry_digest, running_hash_init, running_hash_next, ArrivalRecord, ByteCommit, CellCommitProof,
    RunningHashes,
};
use crate::types::proto;

/// Every route has one position per member of the five-member set.
pub const ROUTE_LEN: usize = 5;

/// The number of links, the leader's included, at which a value is final.
pub const FINAL_LINKS: usize = 3;

/// Longest namespace a route entry may name (the proto bound).
pub const MAX_NAMESPACE_LEN: usize = 128;

/// Longest member id a route entry may name (the proto bound).
pub const MAX_MEMBER_ID_LEN: usize = 128;

/// Largest value a route entry may carry (the proto bound): the largest
/// object a cell holds, a SoFi exercise with the proof record of each of
/// its legs (`sofi::wire::MAX_EXERCISE_BYTES`, which states the measured
/// sizes it is built from).
pub const MAX_VALUE_LEN: usize = 1_114_112;
const _: () = assert!(MAX_VALUE_LEN == crate::sofi::wire::MAX_EXERCISE_BYTES);

/// A bound on everything an entry adds around its value: the cell, the seat,
/// the position, and up to four chain slots, each an arrival record with
/// bounded fields, with their protobuf framing. The largest possible entry is
/// tested to fit (`the_largest_entry_fits_the_bound`).
pub const MAX_ENTRY_OVERHEAD: usize = 4096;

/// The largest route entry, and so the largest value a node's cell must take
/// (the node's cell limit is this constant).
pub const MAX_ENTRY_BYTES: usize = MAX_VALUE_LEN + MAX_ENTRY_OVERHEAD;

/// A cell's route: the committed set's member ids in the order the seed's
/// Fisher–Yates shuffle puts them. Position 0 is the leader.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Route {
    seats: Vec<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RouteError {
    /// The committed set does not have exactly five members.
    NotFiveMembers {
        members: usize,
    },
    Shuffle(FisherYatesError),
}

impl Route {
    /// `FisherYates(s, S)` over the set committed in the state that seeds the
    /// cell. The seed comes from committed state only; availability, the
    /// caller and node ids never enter it (§9 rules 1–3). Offline members keep
    /// their positions.
    pub fn of(seed: &[u8; 32], members: &StorageSetMembers) -> Result<Self, RouteError> {
        let ids: Vec<Vec<u8>> = members
            .entries()
            .iter()
            .map(|e| e.member_id().to_vec())
            .collect();
        if ids.len() != ROUTE_LEN {
            return Err(RouteError::NotFiveMembers { members: ids.len() });
        }
        let seats = permute(seed, &ids).map_err(RouteError::Shuffle)?;
        Ok(Self { seats })
    }

    /// The seat at route position `position`, if the position exists.
    pub fn seat(&self, position: usize) -> Option<&[u8]> {
        self.seats.get(position).map(Vec::as_slice)
    }

    /// The leader, `r0`.
    pub fn leader(&self) -> &[u8] {
        &self.seats[0]
    }

    /// The seats in route order.
    pub fn seats(&self) -> &[Vec<u8>] {
        &self.seats
    }
}

/// A cell as Core derives it from committed state (§9 route rules 1–3): its
/// namespace, its key, and its route `FisherYates(s, S)` over the set the
/// seeding state commits. Built only by [`RoutedCell::new`], which refuses
/// members that are not that set, so a route never comes from a reader, a
/// writer, or a node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RoutedCell {
    namespace: Vec<u8>,
    key: [u8; 32],
    seed: [u8; 32],
    committed_set_id: [u8; 32],
    route: Route,
}

/// Why a cell could not be derived.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CellError {
    /// The members offered derive another set id than the one the seeding
    /// state commits.
    NotTheCommittedSet {
        committed: [u8; 32],
        derived: [u8; 32],
    },
    /// The members offered do not form a set id at all.
    SetId(CcbError),
    Route(RouteError),
    /// The namespace is empty or longer than [`MAX_NAMESPACE_LEN`].
    Namespace {
        len: usize,
    },
}

impl RoutedCell {
    /// The cell at `(namespace, key)` whose route is seeded by `seed` over
    /// `members`, which must re-derive `committed_set_id`, the set id the
    /// seeding state commits. The id covers every `(member id, incarnation)`
    /// pair, so equal ids mean the same members.
    pub fn new(
        namespace: &[u8],
        key: [u8; 32],
        seed: &[u8; 32],
        members: &StorageSetMembers,
        committed_set_id: &[u8; 32],
    ) -> Result<Self, CellError> {
        if namespace.is_empty() || namespace.len() > MAX_NAMESPACE_LEN {
            return Err(CellError::Namespace {
                len: namespace.len(),
            });
        }
        let derived = crate::ccb::storage_set_id(members).map_err(CellError::SetId)?;
        if derived != *committed_set_id {
            return Err(CellError::NotTheCommittedSet {
                committed: *committed_set_id,
                derived,
            });
        }
        Ok(Self {
            namespace: namespace.to_vec(),
            key,
            seed: *seed,
            committed_set_id: *committed_set_id,
            route: Route::of(seed, members).map_err(CellError::Route)?,
        })
    }

    pub fn namespace(&self) -> &[u8] {
        &self.namespace
    }

    /// The seed the route was drawn from.
    pub fn seed(&self) -> &[u8; 32] {
        &self.seed
    }

    /// The set id the seeding state commits, which the route's members
    /// re-derive.
    pub fn committed_set_id(&self) -> &[u8; 32] {
        &self.committed_set_id
    }

    pub fn key(&self) -> &[u8; 32] {
        &self.key
    }

    pub fn route(&self) -> &Route {
        &self.route
    }
}

/// One earlier position of a chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChainSlot {
    /// The seat's arrival record for this value.
    Link(ArrivalRecord),
    /// Another value's valid chain is already first at that seat, shown by
    /// the seat's arrival record for that other value's entry.
    Taken(ArrivalRecord),
    /// The seat did not answer. Recorded so the route never shortens or
    /// reorders; it proves nothing.
    NoResponse,
}

impl ChainSlot {
    pub fn to_proto(&self) -> proto::ChainSlotV1 {
        use proto::chain_slot_v1::Kind;
        let kind = match self {
            ChainSlot::Link(r) => Kind::Link(r.to_proto()),
            ChainSlot::Taken(r) => Kind::Taken(r.to_proto()),
            ChainSlot::NoResponse => Kind::NoResponse(proto::NoResponseV1 {}),
        };
        proto::ChainSlotV1 { kind: Some(kind) }
    }

    pub fn from_proto(p: &proto::ChainSlotV1) -> Option<Self> {
        use proto::chain_slot_v1::Kind;
        match p.kind.as_ref()? {
            Kind::Link(r) => Some(ChainSlot::Link(ArrivalRecord::from_proto(r)?)),
            Kind::Taken(r) => Some(ChainSlot::Taken(ArrivalRecord::from_proto(r)?)),
            Kind::NoResponse(_) => Some(ChainSlot::NoResponse),
        }
    }

    /// The arrival record the slot carries, if any.
    pub fn record(&self) -> Option<&ArrivalRecord> {
        match self {
            ChainSlot::Link(r) | ChainSlot::Taken(r) => Some(r),
            ChainSlot::NoResponse => None,
        }
    }
}

/// What a writer puts at one seat: the cell, the value, which seat and route
/// position this copy is for, and what it carries of the earlier positions:
/// nothing at the leader, and the leader's slot at every later position. A
/// copy written before SoFi Amendment S42 carries one slot per earlier
/// position instead, the leader's first.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouteEntry {
    pub namespace: Vec<u8>,
    pub key: [u8; 32],
    pub value: Vec<u8>,
    pub seat: Vec<u8>,
    pub position: usize,
    pub chain: Vec<ChainSlot>,
}

impl RouteEntry {
    /// The entry for the leader: position 0, empty chain.
    pub fn at_leader(namespace: Vec<u8>, key: [u8; 32], value: Vec<u8>, route: &Route) -> Self {
        Self {
            namespace,
            key,
            value,
            seat: route.leader().to_vec(),
            position: 0,
            chain: Vec::new(),
        }
    }

    /// The copy of this leader entry for route `position`, carrying
    /// `leader`, the leader's slot for the value. Every later copy carries
    /// the same slot and nothing else, so no copy waits for another seat
    /// than the leader (SoFi Amendment S42). `None` for the leader's own
    /// position or past the route.
    pub fn after_leader(&self, position: usize, leader: ChainSlot, route: &Route) -> Option<Self> {
        if position == 0 {
            return None;
        }
        Some(Self {
            namespace: self.namespace.clone(),
            key: self.key,
            value: self.value.clone(),
            seat: route.seat(position)?.to_vec(),
            position,
            chain: vec![leader],
        })
    }

    /// The entry for the next position, carrying this entry's chain plus the
    /// slot this position produced: a copy as written before SoFi Amendment
    /// S42, which every later copy still carried whole. `None` past the last
    /// position.
    #[cfg(test)]
    pub fn next(&self, slot: ChainSlot, route: &Route) -> Option<Self> {
        let position = self.position + 1;
        let seat = route.seat(position)?.to_vec();
        let mut chain = self.chain.clone();
        chain.push(slot);
        Some(Self {
            namespace: self.namespace.clone(),
            key: self.key,
            value: self.value.clone(),
            seat,
            position,
            chain,
        })
    }

    pub fn to_proto(&self) -> proto::RouteEntryV1 {
        proto::RouteEntryV1 {
            namespace: self.namespace.clone(),
            key: self.key.to_vec(),
            value: self.value.clone(),
            seat_member_id: self.seat.clone(),
            position: self.position as u32,
            chain: self.chain.iter().map(ChainSlot::to_proto).collect(),
        }
    }

    /// The exact bytes written to the seat. The seat's arrival record digests
    /// these bytes, so the link it returns commits the leader link the copy
    /// carries.
    pub fn encode(&self) -> Vec<u8> {
        use prost::Message;
        self.to_proto().encode_to_vec()
    }

    /// Decode bytes read from a seat. `None` unless the bytes are the one
    /// canonical encoding of a well-formed entry: bounded fields, a position
    /// on the route, no slot at the leader, and after it either the leader's
    /// slot alone or one slot per earlier position (a copy written before
    /// SoFi Amendment S42), and every carried record naming this cell. Canonical means re-encoding reproduces the
    /// bytes exactly, so no reordered, duplicated or unknown field decodes,
    /// and one entry has one byte string. Whether the entry fits a particular
    /// route is [`RouteEntry::fits`].
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        use prost::Message;
        let p = proto::RouteEntryV1::decode(bytes).ok()?;
        if p.encode_to_vec() != bytes {
            return None;
        }
        if p.namespace.is_empty()
            || p.namespace.len() > MAX_NAMESPACE_LEN
            || p.seat_member_id.is_empty()
            || p.seat_member_id.len() > MAX_MEMBER_ID_LEN
            || p.value.len() > MAX_VALUE_LEN
        {
            return None;
        }
        let position = usize::try_from(p.position).ok()?;
        let carried = p.chain.len();
        if position >= ROUTE_LEN || !(carried == position || (position > 0 && carried == 1)) {
            return None;
        }
        let key: [u8; 32] = p.key.as_slice().try_into().ok()?;
        let chain = p
            .chain
            .iter()
            .map(ChainSlot::from_proto)
            .collect::<Option<Vec<_>>>()?;
        if chain
            .iter()
            .filter_map(ChainSlot::record)
            .any(|r| r.namespace != p.namespace || r.key != key)
        {
            return None;
        }
        Some(Self {
            namespace: p.namespace,
            key,
            value: p.value,
            seat: p.seat_member_id,
            position,
            chain,
        })
    }

    /// Whether the entry names the seat the route puts at its position, and
    /// every carried record comes from the seat at that record's position.
    pub fn fits(&self, route: &Route) -> bool {
        route.seat(self.position) == Some(self.seat.as_slice())
            && self
                .chain
                .iter()
                .enumerate()
                .all(|(i, slot)| match slot.record() {
                    Some(r) => route.seat(i) == Some(r.member_id.as_slice()),
                    None => true,
                })
    }
}

/// Where a value stands at a cell. Absent means the value has no valid leader
/// link there.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ChainState {
    /// A valid leader link: the value has won the race at the cell.
    LeaderHeld,
    /// A valid leader link and one further valid link. Not final, never
    /// spendable; it matters only for loss (§12.6).
    Preserved,
    /// A valid leader link and two further valid links. The only state a
    /// receiver relies on.
    Final,
}

impl ChainState {
    /// The state of a value with a valid leader link and `further` further
    /// valid links.
    pub fn with_further_links(further: usize) -> Self {
        match further {
            0 => ChainState::LeaderHeld,
            1 => ChainState::Preserved,
            2.. => ChainState::Final,
        }
    }

    /// The state a count of valid links, the leader's included, amounts to.
    /// No state without a leader link.
    pub fn of_links(valid_links: usize) -> Option<Self> {
        valid_links.checked_sub(1).map(Self::with_further_links)
    }
}

/// The storage fact at one cell, as Core evaluated its route chains: either
/// no value has a valid leader link yet, or one has, identified the way the
/// caller's recognizer identifies values at that cell, with how far its chain
/// has gone. A storage fact, not a predicate: it says who holds the cell, not
/// whether what it holds is valid.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CellFact {
    /// No value has a valid leader link at the cell. The cell is open.
    Open,
    /// `id` names the value with the valid leader link; `state` is how far
    /// its chain has gone. Only `ChainState::Final` is relied on.
    Held { id: [u8; 32], state: ChainState },
}

/// A seat's committed state for the cell: a ByteCommit obtained from a
/// mirror, the member's previous ByteCommit as the same mirrors hold it, and
/// the seat's own proof that it commits the cell's latest entry as of that
/// cycle (§14). A link counts only once such evidence verifies — the chain
/// link and the root both (§14 rule 3).
#[derive(Debug, Clone)]
pub struct CommittedAt {
    pub commit: ByteCommit,
    /// The member's ByteCommit at `commit.cycle_index - 1`; `None` at cycle
    /// 1, whose parent is the zero digest.
    pub parent: Option<ByteCommit>,
    pub proof: CellCommitProof,
}

impl CommittedAt {
    /// §14 rule 3, the chain link: at cycle 1 the parent digest is zero;
    /// after it, the ByteCommit follows the member's previous one — same
    /// member, the next cycle, its digest as the parent. The root is checked
    /// by the proof ([`crate::storage_cell::record_is_committed`]).
    pub fn chain_link_holds(&self) -> bool {
        match &self.parent {
            None => self.commit.cycle_index == 1 && self.commit.parent_digest == [0u8; 32],
            Some(parent) => self.commit.follows(parent),
        }
    }

    /// Whether this commits `record`, against `log`: what the values read
    /// from the record's seat fold to ([`HeldLog`]).
    fn commits(&self, record: &ArrivalRecord, log: &HeldLog) -> bool {
        self.chain_link_holds()
            && crate::storage_cell::record_is_committed(record, log, &self.commit, &self.proof)
    }
}

/// One copy of the cell a [`HeldLog`] keeps: where it arrived, and the entry
/// without its value, which the log holds once for every copy carrying it.
#[derive(Debug, Clone)]
struct HeldCopy {
    index: u64,
    running_hash: [u8; 32],
    seat: Vec<u8>,
    position: usize,
    chain: Vec<ChainSlot>,
    value: usize,
}

#[cfg(test)]
thread_local! {
    /// How many entries this thread's [`HeldLog`]s have folded: what a test
    /// reads to show a verifier folds each log once (SA-137).
    static FOLDED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// What a kept copy costs a log beyond its value, before its seat and its
/// chain's records: its arrival, its position and the slots that hold them.
const HELD_COPY_COST: usize = 96;

/// A seat's arrival log at one cell as a reader read it (§6, §14), folded
/// entry by entry in arrival order: the running hash through every entry,
/// and the copies of the cell the reader keeps, each with where it arrived.
/// An entry that is no kept copy is hashed and dropped, so bytes at a seat
/// that are no recognized object naming the cell cost a reader one hash and
/// nothing it holds: they never count, and junk blocks nothing (§9 route
/// chains, rule 3).
///
/// What a verifier keeps is [`recognized_copies`]: the only copies Core's
/// evaluation can count. Evaluating a log kept that way reads exactly what
/// evaluating the seat's whole log reads.
#[derive(Debug, Clone)]
pub struct HeldLog {
    namespace: Vec<u8>,
    key: [u8; 32],
    /// How many entries were folded: the arrival index of the last.
    count: u64,
    /// The running hash after the last folded entry, `h_0` before any.
    head: [u8; 32],
    /// Indices whose running hash was asked for before the fold reached
    /// them ([`HeldLog::want`]).
    wanted: BTreeSet<u64>,
    /// The running hash at each wanted index the fold has passed.
    marks: BTreeMap<u64, [u8; 32]>,
    /// The kept copies, in arrival order.
    copies: Vec<HeldCopy>,
    /// Each distinct value a kept copy carries, once.
    values: Vec<Vec<u8>>,
    /// Where in `values` each value is, by its entry digest.
    value_at: HashMap<[u8; 32], usize>,
    /// The bytes the kept copies and their values hold.
    kept_bytes: usize,
}

impl HeldLog {
    /// A seat's log at the cell `(namespace, key)` before any entry is
    /// folded.
    pub fn new(namespace: &[u8], key: &[u8; 32]) -> Self {
        Self {
            namespace: namespace.to_vec(),
            key: *key,
            count: 0,
            head: running_hash_init(namespace, key),
            wanted: BTreeSet::new(),
            marks: BTreeMap::new(),
            copies: Vec::new(),
            values: Vec::new(),
            value_at: HashMap::new(),
            kept_bytes: 0,
        }
    }

    /// The log of `values`, the entries a seat holds at `cell` in arrival
    /// order from its first, keeping what `keep` keeps.
    pub fn of(cell: &RoutedCell, values: &[Vec<u8>], keep: &dyn Fn(&RouteEntry) -> bool) -> Self {
        let mut log = Self::new(&cell.namespace, &cell.key);
        for value in values {
            log.fold(value, keep);
        }
        log
    }

    /// Fold the seat's next entry, `bytes`, the one after the last folded.
    /// It is kept when it decodes as a route entry naming the cell
    /// ([`RouteEntry::decode`]) that `keep` keeps.
    pub fn fold(&mut self, bytes: &[u8], keep: &dyn Fn(&RouteEntry) -> bool) {
        #[cfg(test)]
        FOLDED.with(|folded| folded.set(folded.get() + 1));
        self.count = self.count.saturating_add(1);
        self.head = running_hash_next(&self.head, &entry_digest(bytes));
        if self.wanted.remove(&self.count) {
            self.marks.insert(self.count, self.head);
        }
        let Some(entry) = RouteEntry::decode(bytes) else {
            return;
        };
        if entry.namespace != self.namespace || entry.key != self.key || !keep(&entry) {
            return;
        }
        self.hold(self.count, self.head, entry);
    }

    /// Hold `entry`, a kept copy of the cell that arrived at `index` with the
    /// seat's running hash `running_hash` after it.
    fn hold(&mut self, index: u64, running_hash: [u8; 32], entry: RouteEntry) {
        let RouteEntry {
            value,
            seat,
            position,
            chain,
            ..
        } = entry;
        let digest = entry_digest(&value);
        let value = match self.value_at.get(&digest) {
            Some(&at) => at,
            None => {
                self.kept_bytes = self.kept_bytes.saturating_add(value.len());
                self.values.push(value);
                let at = self.values.len() - 1;
                self.value_at.insert(digest, at);
                at
            }
        };
        let records: usize = chain
            .iter()
            .filter_map(ChainSlot::record)
            .map(|r| HELD_COPY_COST + r.member_id.len() + r.namespace.len())
            .sum();
        self.kept_bytes = self
            .kept_bytes
            .saturating_add(HELD_COPY_COST + seat.len() + records);
        self.copies.push(HeldCopy {
            index,
            running_hash,
            seat,
            position,
            chain,
            value,
        });
    }

    /// Keep the running hash after the entry at `index` when the fold
    /// reaches it: the index a ByteCommit's proof names, asked for before
    /// the entries up to it are read.
    pub fn want(&mut self, index: u64) {
        if index > self.count {
            self.wanted.insert(index);
        }
    }

    /// The namespace of the cell the log is at.
    pub fn namespace(&self) -> &[u8] {
        &self.namespace
    }

    /// The key of the cell the log is at.
    pub fn key(&self) -> &[u8; 32] {
        &self.key
    }

    /// How many entries were folded: the arrival index of the last.
    pub fn count(&self) -> u64 {
        self.count
    }

    /// The bytes the kept copies hold: what a reader bounds.
    pub fn kept_bytes(&self) -> usize {
        self.kept_bytes
    }

    /// Every kept copy, in arrival order, with where it arrived: its index
    /// and the seat's running hash after it.
    fn arrivals(&self) -> impl Iterator<Item = (RouteEntry, (u64, [u8; 32]))> + '_ {
        self.copies.iter().map(|copy| {
            (
                RouteEntry {
                    namespace: self.namespace.clone(),
                    key: self.key,
                    value: self.values[copy.value].clone(),
                    seat: copy.seat.clone(),
                    position: copy.position,
                    chain: copy.chain.clone(),
                },
                (copy.index, copy.running_hash),
            )
        })
    }
}

/// The running hash at an index the fold kept: the last entry folded, a
/// kept copy, or an index asked for before the fold reached it. Anywhere
/// else the log holds none, which proves nothing about the seat.
impl RunningHashes for HeldLog {
    fn running_hash_at(&self, index: u64) -> Option<[u8; 32]> {
        if index == 0 {
            return None;
        }
        if index == self.count {
            return Some(self.head);
        }
        if let Some(mark) = self.marks.get(&index) {
            return Some(*mark);
        }
        let at = self.copies.partition_point(|copy| copy.index < index);
        self.copies
            .get(at)
            .filter(|copy| copy.index == index)
            .map(|copy| copy.running_hash)
    }
}

// ── reads kept with a final value ──────────────────────────────────────────

/// Why bytes are not reads of a cell a client kept.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeptReadsError {
    /// The bytes do not decode.
    Undecodable(String),
    /// The bytes decode, but are not the one canonical encoding of what
    /// they decode to.
    NotCanonical,
    /// Other than one seat per route position.
    SeatCount { got: usize },
    /// A field is out of its bounds, or a kept copy is not a copy of the
    /// cell the reader keeps.
    Malformed(String),
}

fn digest32(bytes: &[u8], what: &str) -> Result<[u8; 32], KeptReadsError> {
    <[u8; 32]>::try_from(bytes).map_err(|e| KeptReadsError::Malformed(format!("{what}: {e}")))
}

impl HeldLog {
    fn to_kept(&self) -> proto::KeptHeldLogV1 {
        proto::KeptHeldLogV1 {
            count: self.count,
            head: self.head.to_vec(),
            marks: self
                .marks
                .iter()
                .map(|(index, hash)| proto::KeptRunningHashV1 {
                    index: *index,
                    running_hash: hash.to_vec(),
                })
                .collect(),
            values: self.values.clone(),
            copies: self
                .copies
                .iter()
                .map(|copy| proto::KeptHeldCopyV1 {
                    index: copy.index,
                    running_hash: copy.running_hash.to_vec(),
                    seat: copy.seat.clone(),
                    position: copy.position as u32,
                    chain: copy.chain.iter().map(ChainSlot::to_proto).collect(),
                    value: copy.value as u32,
                })
                .collect(),
        }
    }

    /// A log kept with a final value at `cell`, read back. Each kept copy
    /// must be a well-formed copy of the cell that `keep` keeps, arriving
    /// after the copy before it and no later than the last entry folded.
    fn from_kept(
        cell: &RoutedCell,
        kept: &proto::KeptHeldLogV1,
        keep: &dyn Fn(&RouteEntry) -> bool,
    ) -> Result<Self, KeptReadsError> {
        let malformed = |what: &str| KeptReadsError::Malformed(what.to_string());
        let mut log = Self::new(&cell.namespace, &cell.key);
        log.count = kept.count;
        log.head = digest32(&kept.head, "the log's head")?;
        for mark in &kept.marks {
            if mark.index == 0 || mark.index > kept.count {
                return Err(malformed("a running hash past the log"));
            }
            log.marks
                .insert(mark.index, digest32(&mark.running_hash, "a running hash")?);
        }
        let mut last = 0u64;
        for copy in &kept.copies {
            let value_at = usize::try_from(copy.value)
                .map_err(|e| KeptReadsError::Malformed(format!("a copy's value: {e}")))?;
            let position = usize::try_from(copy.position)
                .map_err(|e| KeptReadsError::Malformed(format!("a copy's position: {e}")))?;
            let chain = copy
                .chain
                .iter()
                .map(ChainSlot::from_proto)
                .collect::<Option<Vec<_>>>()
                .ok_or_else(|| malformed("a copy's chain"))?;
            let entry = RouteEntry {
                namespace: cell.namespace.clone(),
                key: cell.key,
                value: kept
                    .values
                    .get(value_at)
                    .ok_or_else(|| malformed("a copy names no value"))?
                    .clone(),
                seat: copy.seat.clone(),
                position,
                chain,
            };
            if copy.index <= last || copy.index > kept.count {
                return Err(malformed("copies out of arrival order"));
            }
            if RouteEntry::decode(&entry.encode()).as_ref() != Some(&entry) || !keep(&entry) {
                return Err(malformed("a copy the reader does not keep at this cell"));
            }
            last = copy.index;
            log.hold(
                copy.index,
                digest32(&copy.running_hash, "a copy's running hash")?,
                entry,
            );
        }
        Ok(log)
    }
}

impl CommittedAt {
    fn to_kept(&self) -> proto::KeptCommittedV1 {
        proto::KeptCommittedV1 {
            commit: Some(self.commit.to_proto()),
            parent: self.parent.as_ref().map(ByteCommit::to_proto),
            proof: Some(self.proof.to_proto()),
        }
    }

    fn from_kept(kept: &proto::KeptCommittedV1) -> Result<Self, KeptReadsError> {
        let malformed = |what: &str| KeptReadsError::Malformed(what.to_string());
        let commit = kept
            .commit
            .as_ref()
            .and_then(ByteCommit::from_proto)
            .ok_or_else(|| malformed("a ByteCommit"))?;
        let parent = match &kept.parent {
            Some(parent) => Some(
                ByteCommit::from_proto(parent).ok_or_else(|| malformed("a parent ByteCommit"))?,
            ),
            None => None,
        };
        let proof = kept
            .proof
            .as_ref()
            .and_then(CellCommitProof::from_proto)
            .ok_or_else(|| malformed("a cell commit proof"))?;
        Ok(Self {
            commit,
            parent,
            proof,
        })
    }
}

impl CellEvidence {
    /// The reads of a cell a client keeps with a final value it memoised,
    /// as canonical bytes ([`CellEvidence::decode_kept`] reads them back),
    /// so Core can prove the value final again from what was read.
    pub fn encode_kept(&self) -> Vec<u8> {
        use prost::Message;
        proto::KeptCellReadsV1 {
            seats: self
                .seats
                .iter()
                .map(|seat| proto::KeptSeatReadsV1 {
                    values: seat.values.as_ref().map(HeldLog::to_kept),
                    committed: seat.committed.as_ref().map(CommittedAt::to_kept),
                    leader_seen: seat.leader_seen.as_ref().map(CommittedAt::to_kept),
                })
                .collect(),
        }
        .encode_to_vec()
    }

    /// Reads kept with a final value at `cell`, read back: only the one
    /// canonical encoding of reads of `cell`, one seat per route position,
    /// each kept copy a well-formed copy of the cell that `keep` keeps. What
    /// they show is Core's to evaluate, as any reads.
    pub fn decode_kept(
        cell: &RoutedCell,
        bytes: &[u8],
        keep: &dyn Fn(&RouteEntry) -> bool,
    ) -> Result<Self, KeptReadsError> {
        use prost::Message;
        let kept = proto::KeptCellReadsV1::decode(bytes)
            .map_err(|e| KeptReadsError::Undecodable(e.to_string()))?;
        if kept.seats.len() != ROUTE_LEN {
            return Err(KeptReadsError::SeatCount {
                got: kept.seats.len(),
            });
        }
        let mut seats = Vec::with_capacity(ROUTE_LEN);
        for seat in &kept.seats {
            seats.push(SeatEvidence {
                values: match &seat.values {
                    Some(log) => Some(HeldLog::from_kept(cell, log, keep)?),
                    None => None,
                },
                committed: match &seat.committed {
                    Some(at) => Some(CommittedAt::from_kept(at)?),
                    None => None,
                },
                leader_seen: match &seat.leader_seen {
                    Some(at) => Some(CommittedAt::from_kept(at)?),
                    None => None,
                },
            });
        }
        let reads = Self { seats };
        if reads.encode_kept() != bytes {
            return Err(KeptReadsError::NotCanonical);
        }
        Ok(reads)
    }
}

/// What a verifier keeps of a seat's log at `cell`: the copies of `cell` for
/// the route position they name whose value `recognized` recognizes. A
/// value holds the cell only from the leader's first recognized copy, and a
/// later link only carries that same value (§9 route chains, rules 3 and 4),
/// so no other entry can count.
///
/// Each distinct value is recognized once per keeper: the same bytes copied at
/// every seat, or written many times at one, cost one recognition and then a
/// lookup, never a signature check per copy (SA-25). The verdict is the
/// recognizer's own on those exact bytes; nothing outlives the keeper.
pub fn recognized_copies<'c>(
    cell: &'c RoutedCell,
    recognized: impl Fn(&[u8]) -> bool + Sync + 'c,
) -> impl Fn(&RouteEntry) -> bool + Sync + 'c {
    let verdicts: Verdicts = std::sync::Mutex::new(std::collections::BTreeMap::new());
    move |entry| {
        is_cell_copy_at(entry, cell, entry.position)
            && recognized_once(&verdicts, &recognized, &entry.value)
    }
}

/// The verdicts one keeper reached, by the entry digest of the exact value
/// bytes: a keeper holds 32 bytes for each value it judged, never the value.
type Verdicts = std::sync::Mutex<std::collections::BTreeMap<[u8; 32], bool>>;

/// `recognized`'s verdict on `value`, reached once per keeper. The lock is not
/// held while the recognizer runs, so seats folded in parallel recognize
/// different values in parallel.
fn recognized_once(verdicts: &Verdicts, recognized: &impl Fn(&[u8]) -> bool, value: &[u8]) -> bool {
    let digest = entry_digest(value);
    let held = match verdicts.lock() {
        Ok(verdicts) => verdicts.get(&digest).copied(),
        Err(poisoned) => poisoned.into_inner().get(&digest).copied(),
    };
    match held {
        Some(verdict) => verdict,
        None => {
            let verdict = recognized(value);
            let mut verdicts = match verdicts.lock() {
                Ok(verdicts) => verdicts,
                Err(poisoned) => poisoned.into_inner(),
            };
            verdicts.insert(digest, verdict);
            verdict
        }
    }
}

/// What a writer keeps of a seat's log: the copies that are `copy`, whose
/// arrival it recovers ([`copy_record`]).
pub fn copies_of(copy: &RouteEntry) -> impl Fn(&RouteEntry) -> bool + Sync + '_ {
    move |entry| entry == copy
}

/// Everything a verifier holds about one seat of a cell's route.
#[derive(Debug, Clone)]
pub struct SeatEvidence {
    /// The seat's arrival log at the cell as it was read, folded ([`HeldLog`]).
    /// `None` when the seat has not been read.
    pub values: Option<HeldLog>,
    /// The seat's committed state for the cell, if a ByteCommit covering it
    /// has closed and been obtained.
    pub committed: Option<CommittedAt>,
    /// This seat's own mirror of the leader's ByteCommits, with the leader's
    /// proof against the mirrored root: what rule 4 of §9 requires before a
    /// later link at this seat counts.
    pub leader_seen: Option<CommittedAt>,
}

/// Everything a verifier holds about one cell: one [`SeatEvidence`] per
/// route position of the cell, in route order. Which cell, and so which
/// route, is Core's ([`RoutedCell`]); the evidence carries only reads.
#[derive(Debug, Clone)]
pub struct CellEvidence {
    pub seats: Vec<SeatEvidence>,
}

/// What Core reads at a cell once it has evaluated the route chains: the cell
/// is open, or one recognized object holds it with a chain that has gone as
/// far as `state`. `object` is what the caller's recognizer made of the value
/// and `id` the recognizer's name for it, whose meaning is the recognizer's
/// (an entry digest at a root cell, the fulfillment id at an attempt cell). `value` is the
/// exact bytes of the leader link: whoever carries what holds the cell
/// carries these, never bytes found again by `id`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CellReading<T> {
    Open,
    Held {
        object: T,
        id: [u8; 32],
        value: Vec<u8>,
        state: ChainState,
    },
}

impl<T> CellReading<T> {
    /// The storage fact, without the object.
    pub fn fact(&self) -> CellFact {
        match self {
            CellReading::Open => CellFact::Open,
            CellReading::Held { id, state, .. } => CellFact::Held {
                id: *id,
                state: *state,
            },
        }
    }
}

/// What the evidence in hand does not yet show. Never a verdict: the
/// acquisition layer fetches it and evaluates again, and a network that never
/// delivers it is a network failure, not an answer (SoFi Amendment S7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Missing {
    /// The leader has not been read. No other seat stands in (§9 finality 4).
    LeaderUnread,
    /// The leader holds a recognized value first, but no closed ByteCommit of
    /// the leader's covering its arrival record is in hand yet (§9 rule 7).
    LeaderLinkUncommitted,
    /// A completion proof names a link at this position, and that seat has
    /// not been read.
    SeatUnread { position: usize },
    /// A completion proof names a link at this position, and no closed
    /// ByteCommit of that seat covering it is in hand yet.
    LinkUncommitted { position: usize },
    /// A completion proof names a link at this position, and that seat's own
    /// mirror of the leader's ByteCommits does not yet cover the leader link.
    LeaderLinkUnseen { position: usize },
    /// The completion proof this device keeps for the value final here was
    /// refuted by fresh reads of the seats ([`ProofInvalid`]): the value is
    /// never relied on through it. That establishes nothing about the value,
    /// the position or the trade (owner ruling 2026-10-24: failure to
    /// establish validity is not proof of invalidity).
    CompletionRefuted,
}

/// A seat's arrival log at a cell as the reader folded it ([`HeldLog`]):
/// every arrival record of the seat and every check that its ByteCommit
/// commits one reads this one fold, so evaluating a seat costs one pass over
/// its log however many copies it holds (SA-137).
struct SeatLog<'l> {
    seat: &'l [u8],
    log: &'l HeldLog,
}

impl<'l> SeatLog<'l> {
    fn of(seat: &'l [u8], log: &'l HeldLog) -> Self {
        Self { seat, log }
    }

    /// The seat's copies of `cell` for route position `position`, in arrival
    /// order, each with where it arrived.
    fn copies<'s>(
        &'s self,
        cell: &'s RoutedCell,
        position: usize,
    ) -> impl Iterator<Item = (RouteEntry, (u64, [u8; 32]))> + 's {
        self.log
            .arrivals()
            .filter(move |(entry, ..)| is_cell_copy_at(entry, cell, position))
    }

    /// The arrival record the seat returned for the value that arrived at
    /// `at`.
    fn record(&self, (index, running_hash): (u64, [u8; 32])) -> ArrivalRecord {
        ArrivalRecord {
            member_id: self.seat.to_vec(),
            namespace: self.log.namespace.clone(),
            key: self.log.key,
            index,
            running_hash,
        }
    }

    /// Whether `commit` is a ByteCommit of the seat's that commits `record`
    /// against the values read from the seat (§14).
    fn commits(&self, record: &ArrivalRecord, commit: Option<&CommittedAt>) -> bool {
        commit.is_some_and(|c| c.commits(record, self.log))
    }
}

/// The leader's arrival record for the first position-0 copy of `value` at
/// `cell`, recomputed from the leader's arrival log: the record the leader
/// returned when it took that copy. `None` when the log holds no such copy.
///
/// The leader's record is the first link and every later copy carries it, so
/// a writer whose leader took the value but whose answer was lost recovers
/// the record here. Writing the value to the leader again would add a second
/// copy, whose record is not the one a chain must begin with.
pub fn leader_copy_record(
    cell: &RoutedCell,
    value: &[u8],
    leader_log: &HeldLog,
) -> Option<ArrivalRecord> {
    let copy = leader_copy(cell, value);
    copy_record(cell.route.leader(), &copy, leader_log)
}

/// The position-0 copy of `value` at `cell`: what a writer puts at the
/// leader, and what it keeps of the leader's log to find it again.
pub fn leader_copy(cell: &RoutedCell, value: &[u8]) -> RouteEntry {
    RouteEntry::at_leader(
        cell.namespace.clone(),
        cell.key,
        value.to_vec(),
        &cell.route,
    )
}

/// `seat`'s arrival record for the first arrival of the copy `copy`,
/// recomputed from the seat's arrival log `log` at the copy's cell: the
/// record the seat returns when it takes that copy. `None` when the log
/// holds no such copy, or was not read keeping it ([`copies_of`]). A record
/// a seat returns that is not this one is not a link: carried into later
/// copies, it makes every later link invalid. An entry has one encoding
/// ([`RouteEntry::decode`]), so the copy is the bytes the writer put there.
pub fn copy_record(seat: &[u8], copy: &RouteEntry, log: &HeldLog) -> Option<ArrivalRecord> {
    if copy.namespace != log.namespace || copy.key != log.key {
        return None;
    }
    let log = SeatLog::of(seat, log);
    let arrived = log.log.arrivals().find(|(entry, ..)| entry == copy);
    arrived.map(|(_, at)| log.record(at))
}

/// Whether a route entry is this cell's copy for route position `position`:
/// same namespace and key, that position, the seat the route puts there, and
/// every carried record from the seat at its own position.
fn is_cell_copy_at(entry: &RouteEntry, cell: &RoutedCell, position: usize) -> bool {
    entry.namespace == cell.namespace
        && entry.key == cell.key
        && entry.position == position
        && entry.fits(&cell.route)
}

/// The first of `cell`'s position-0 copies in the leader's log that `pick`
/// makes something of, with where it arrived and what `pick` made of it. The
/// one rule for which value is first at the leader (§9 route chains, rule
/// 3): Core's evaluation reads it ([`leader_link`]) and so does the writer
/// ([`first_recognized_at_leader`]).
fn first_at_leader<R>(
    cell: &RoutedCell,
    log: &SeatLog<'_>,
    pick: impl Fn(&RouteEntry) -> Option<R>,
) -> Option<(RouteEntry, (u64, [u8; 32]), R)> {
    log.copies(cell, 0)
        .find_map(|(entry, at)| pick(&entry).map(|made| (entry, at, made)))
}

/// The first recognized value at `cell`'s leader, read from the leader's
/// arrival log, with the record the leader returned for its copy: the first
/// position-0 copy that `recognized` keeps, the cell's rule for what can
/// count there ([`recognized_copies`]). Once a ByteCommit of the leader's
/// commits that record it is the cell's leader link (§9 route chains, rule
/// 3), whichever value it carries. `None` while the log holds no such copy.
///
/// A writer reads this before it puts a value at the leader and again after:
/// another value first there means the cell is decided for that value, and
/// the writer records a taken empty carrying this record (§9 rule 5).
pub fn first_recognized_at_leader(
    cell: &RoutedCell,
    leader_log: &HeldLog,
    recognized: &dyn Fn(&RouteEntry) -> bool,
) -> Option<(Vec<u8>, ArrivalRecord)> {
    let log = SeatLog::of(cell.route.leader(), leader_log);
    first_at_leader(cell, &log, |entry| recognized(entry).then_some(()))
        .map(|(entry, at, ())| (entry.value, log.record(at)))
}

/// The leader link of a cell: the first recognized value in the leader's
/// arrival log, stored there as the cell's position-0 copy, with the record
/// the leader returned for it (§9 route chains, rule 3), and the leader's
/// log every later seat's mirror of the leader link is checked against.
struct LeaderLink<'l, T> {
    value: Vec<u8>,
    id: [u8; 32],
    object: T,
    record: ArrivalRecord,
    log: SeatLog<'l>,
}

/// The leader link of `cell`, or `None` when the leader holds no recognized
/// value. `Missing` when the leader is unread, or when no closed ByteCommit
/// of the leader's covers the record yet (§9 rule 7).
fn leader_link<'l, T, F>(
    cell: &'l RoutedCell,
    ev: &'l CellEvidence,
    recognize: F,
) -> Result<Option<LeaderLink<'l, T>>, Missing>
where
    F: Fn(&[u8]) -> Option<([u8; 32], T)>,
{
    let leader = ev.seats.first().ok_or(Missing::LeaderUnread)?;
    let log = SeatLog::of(
        cell.route.leader(),
        leader.values.as_ref().ok_or(Missing::LeaderUnread)?,
    );
    let Some((entry, at, (id, object))) =
        first_at_leader(cell, &log, |entry| recognize(&entry.value))
    else {
        return Ok(None);
    };
    let record = log.record(at);
    if !log.commits(&record, leader.committed.as_ref()) {
        return Err(Missing::LeaderLinkUncommitted);
    }
    Ok(Some(LeaderLink {
        value: entry.value,
        id,
        object,
        record,
        log,
    }))
}

/// One valid link after the leader: the position it holds and the record
/// its seat returned.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Link {
    position: usize,
    record: ArrivalRecord,
}

/// Whether the seat at `position` has seen the leader link: its own mirror
/// of the leader's ByteCommits covers the record (§9 route chains, rule 4).
fn leader_seen_at<T>(cell: &RoutedCell, seat: &SeatEvidence, leader: &LeaderLink<'_, T>) -> bool {
    seat.leader_seen.as_ref().is_some_and(|c| {
        c.commit.member_id.as_slice() == cell.route.leader()
            && c.commits(&leader.record, leader.log.log)
    })
}

/// The first valid link of the value holding `leader` at each later route
/// position that has one, in route order. A copy at position `i` is a link
/// only when:
///
/// - it is this cell's position-`i` copy of the same value;
/// - the first slot it carries is the leader link;
/// - its seat's ByteCommit commits its record;
/// - its seat's own mirror of the leader's ByteCommits covers the leader link.
///
/// Nothing else a copy carries counts (SoFi Amendment S42). Each link stands
/// on the leader link and its own seat's commitments alone, so whatever a
/// seat answers decides only whether its own copy is a link. A
/// seat counts once, by its first link in arrival order.
fn valid_links<T>(cell: &RoutedCell, ev: &CellEvidence, leader: &LeaderLink<'_, T>) -> Vec<Link> {
    let leader_slot = ChainSlot::Link(leader.record.clone());
    let mut links: Vec<Link> = Vec::new();
    for (position, seat_id) in cell.route.seats().iter().enumerate().skip(1) {
        let Some(seat) = ev.seats.get(position) else {
            continue;
        };
        let Some(log) = seat.values.as_ref() else {
            continue;
        };
        if !leader_seen_at(cell, seat, leader) {
            continue;
        }
        let log = SeatLog::of(seat_id, log);
        let first = log.copies(cell, position).find_map(|(entry, at)| {
            if entry.value != leader.value || entry.chain.first() != Some(&leader_slot) {
                return None;
            }
            let record = log.record(at);
            log.commits(&record, seat.committed.as_ref())
                .then_some(record)
        });
        if let Some(record) = first {
            links.push(Link { position, record });
        }
    }
    links
}

/// Evaluate `cell`'s route chains (storage spec §9) over the reads in `ev`,
/// one per route position of `cell`. `recognize` returns the id of a value
/// that is a recognized object naming the cell, with what it recognized, and
/// `None` for anything else; unrecognized bytes never count, wherever they
/// arrived.
///
/// The value holding the cell is the one with the leader link: the first
/// recognized value in the leader's arrival log, once the leader's
/// ByteCommit commits its record. Its state is the number of links of its
/// longest chain ([`valid_links`]): the leader link alone is `LeaderHeld`,
/// one further link `Preserved`, two or more `Final` (§9 rule 7), each at
/// its own route position (SoFi Amendment S42).
pub fn evaluate<T, F>(
    cell: &RoutedCell,
    ev: &CellEvidence,
    recognize: F,
) -> Result<CellReading<T>, Missing>
where
    F: Fn(&[u8]) -> Option<([u8; 32], T)>,
{
    let Some(leader) = leader_link(cell, ev, recognize)? else {
        return Ok(CellReading::Open);
    };
    let further = valid_links(cell, ev, &leader).len();
    Ok(CellReading::Held {
        object: leader.object,
        id: leader.id,
        value: leader.value,
        state: ChainState::with_further_links(further),
    })
}

/// The route positions after the leader whose seat `ev` holds no read of: each may hold a further link of the value
/// holding the cell that the reads in hand do not show. A value whose shown further links and these together are
/// fewer than finality's two is not final at the reads' time, whatever those seats would answer; otherwise the reads
/// do not decide whether it is final.
pub fn unread_after_leader(cell: &RoutedCell, ev: &CellEvidence) -> usize {
    (1..cell.route.seats().len())
        .filter(|&position| {
            matches!(
                ev.seats.get(position).map(|seat| seat.values.as_ref()),
                None | Some(None)
            )
        })
        .count()
}

/// A completion proof (storage spec §9): the value it proves final, and one
/// slot per route position from 0 through the second later link: the leader
/// link first, two later links, and an empty at every other position, in
/// route order (SoFi Amendment S42).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompletionProof {
    pub value: Vec<u8>,
    pub slots: Vec<ChainSlot>,
}

/// Why a completion proof is not the prefix of one chain of the value holding
/// the cell. Each is provable from the reads in hand.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProofInvalid {
    /// The proof does not begin with a link, end with a link, hold exactly
    /// three links, and fit the route.
    NotThreeLinks,
    /// The proof's value is not the value holding the cell.
    NotTheValueHoldingTheCell,
    /// The proof's first link is not the cell's leader link.
    NotTheLeaderLink,
    /// The seat at `position` answered and holds no valid copy of the value
    /// that returned the proof's record there while carrying exactly the
    /// proof's earlier positions.
    NoSuchLink { position: usize },
}

/// Why a completion proof is not accepted: the reads in hand do not show it
/// yet (a network status, retried), or they show it is not a proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProofRefusal {
    Missing(Missing),
    Invalid(ProofInvalid),
}

impl CompletionProof {
    /// Whether the proof has the shape of a completion proof: at most one
    /// slot per route position, a link first and last, three links in all.
    fn well_formed(&self) -> bool {
        let links = self
            .slots
            .iter()
            .filter(|slot| matches!(slot, ChainSlot::Link(..)))
            .count();
        self.slots.len() <= ROUTE_LEN
            && links == FINAL_LINKS
            && matches!(self.slots.first(), Some(ChainSlot::Link(..)))
            && matches!(self.slots.last(), Some(ChainSlot::Link(..)))
    }
}

/// The completion proof of the value holding `cell`, built from the reads in
/// `ev`, with what `recognize` made of the value; `None` while it has fewer
/// than two later links. The proof names the two lowest later positions
/// holding a link, each by its first link in that seat's arrival order.
pub fn completion_proof<T, F>(
    cell: &RoutedCell,
    ev: &CellEvidence,
    recognize: F,
) -> Result<Option<(T, CompletionProof)>, Missing>
where
    F: Fn(&[u8]) -> Option<([u8; 32], T)>,
{
    let Some(leader) = leader_link(cell, ev, recognize)? else {
        return Ok(None);
    };
    let links = valid_links(cell, ev, &leader);
    let Some(last) = links.get(FINAL_LINKS - 2).map(|link| link.position) else {
        return Ok(None);
    };
    let mut slots = vec![ChainSlot::NoResponse; last + 1];
    slots[0] = ChainSlot::Link(leader.record.clone());
    for link in links.into_iter().take(FINAL_LINKS - 1) {
        slots[link.position] = ChainSlot::Link(link.record);
    }
    Ok(Some((
        leader.object,
        CompletionProof {
            value: leader.value,
            slots,
        },
    )))
}

/// Check a completion proof against the reads in `ev` (storage spec §9, the
/// completion proof). The proof is accepted only if its first link is the
/// cell's leader link, and at every later position that holds a link the
/// seat returned that record for a copy of the same value whose first slot
/// is the leader link, is committed by the seat's ByteCommit, and was made
/// after the seat saw the leader link (SoFi Amendment S42). Returns what
/// `recognize` made of the value.
pub fn check_completion_proof<T, F>(
    cell: &RoutedCell,
    ev: &CellEvidence,
    proof: &CompletionProof,
    recognize: F,
) -> Result<T, ProofRefusal>
where
    F: Fn(&[u8]) -> Option<([u8; 32], T)>,
{
    if !proof.well_formed() {
        return Err(ProofRefusal::Invalid(ProofInvalid::NotThreeLinks));
    }
    let leader = leader_link(cell, ev, recognize)
        .map_err(ProofRefusal::Missing)?
        .ok_or(ProofRefusal::Invalid(
            ProofInvalid::NotTheValueHoldingTheCell,
        ))?;
    if proof.value != leader.value {
        return Err(ProofRefusal::Invalid(
            ProofInvalid::NotTheValueHoldingTheCell,
        ));
    }
    if proof.slots.first() != Some(&ChainSlot::Link(leader.record.clone())) {
        return Err(ProofRefusal::Invalid(ProofInvalid::NotTheLeaderLink));
    }
    for (position, slot) in proof.slots.iter().enumerate().skip(1) {
        let ChainSlot::Link(record) = slot else {
            continue;
        };
        let seat = ev
            .seats
            .get(position)
            .ok_or(ProofRefusal::Missing(Missing::SeatUnread { position }))?;
        let log = seat
            .values
            .as_ref()
            .ok_or(ProofRefusal::Missing(Missing::SeatUnread { position }))?;
        let seat_id = cell
            .route
            .seat(position)
            .ok_or(ProofRefusal::Invalid(ProofInvalid::NotThreeLinks))?;
        let log = SeatLog::of(seat_id, log);
        let returned_here = log.copies(cell, position).any(|(entry, at)| {
            entry.value == leader.value
                && entry.chain.first() == proof.slots.first()
                && log.record(at) == *record
        });
        if !returned_here {
            return Err(ProofRefusal::Invalid(ProofInvalid::NoSuchLink { position }));
        }
        if !log.commits(record, seat.committed.as_ref()) {
            return Err(ProofRefusal::Missing(Missing::LinkUncommitted { position }));
        }
        if !leader_seen_at(cell, seat, &leader) {
            return Err(ProofRefusal::Missing(Missing::LeaderLinkUnseen {
                position,
            }));
        }
    }
    Ok(leader.object)
}

/// The completion digest of a proof at `cell` (storage spec §9, the
/// completion proof), computed from the proof's fields:
///
/// `c = H_dom(DSM/storage/route-completion/v1, len(N) ‖ N ‖ K ‖ d_x ‖ n ‖ s_0 ‖ … ‖ s_(n−1))`
///
/// with `d_x = H_dom(DSM/storage/route-value/v1, x)`, a link encoded
/// `0x01 ‖ i ‖ h_i` and an empty `0x00`. The ByteCommits that make the links
/// checkable are not part of it, so every verifier of the same proof
/// computes the same digest.
pub fn completion_digest(
    cell: &RoutedCell,
    proof: &CompletionProof,
) -> Result<[u8; 32], ProofInvalid> {
    if !proof.well_formed() {
        return Err(ProofInvalid::NotThreeLinks);
    }
    // Exact: `RoutedCell::new` bounds the namespace by MAX_NAMESPACE_LEN and
    // `well_formed` bounds the slots by ROUTE_LEN.
    let namespace_len = cell.namespace.len() as u16;
    let slot_count = proof.slots.len() as u8;
    let mut h = crate::crypto::blake3::dsm_domain_hasher(
        crate::common::domain_tags::TAG_DSM_STORAGE_ROUTE_COMPLETION_V1,
    );
    h.update(&namespace_len.to_be_bytes());
    h.update(&cell.namespace);
    h.update(&cell.key);
    h.update(&crate::crypto::blake3::domain_hash_bytes(
        crate::common::domain_tags::TAG_DSM_STORAGE_ROUTE_VALUE_V1,
        &proof.value,
    ));
    h.update(&[slot_count]);
    for slot in &proof.slots {
        match slot {
            ChainSlot::Link(record) => {
                h.update(&[0x01]);
                h.update(&record.index.to_be_bytes());
                h.update(&record.running_hash);
            }
            ChainSlot::Taken(..) | ChainSlot::NoResponse => {
                h.update(&[0x00]);
            }
        }
    }
    Ok(*h.finalize().as_bytes())
}

/// A cell written the way storage spec §9 describes, for tests across Core:
/// real arrival logs at each seat, the arrival records a node returns, and
/// each seat's ByteCommit over the cell with its inclusion proof.
#[cfg(test)]
pub(crate) mod fixtures {
    use super::*;

    /// The five-member committed set every fixture route is drawn over.
    pub(crate) fn committed_set() -> StorageSetMembers {
        let ids = [
            "dsm-node-1",
            "dsm-node-2",
            "dsm-node-3",
            "dsm-node-4",
            "dsm-node-5",
        ];
        let entries: Vec<(&[u8], [u8; 32])> =
            ids.iter().map(|m| (m.as_bytes(), [7u8; 32])).collect();
        StorageSetMembers::new(&entries).expect("five members")
    }

    /// The id of [`committed_set`].
    pub(crate) fn committed_set_id() -> [u8; 32] {
        crate::ccb::storage_set_id(&committed_set()).expect("set id")
    }

    /// The arrival record a seat returns for the last value of `log`, its
    /// arrival order through that value.
    pub(crate) fn record_of(
        seat: &[u8],
        namespace: &[u8],
        key: &[u8; 32],
        log: &[Vec<u8>],
    ) -> ArrivalRecord {
        let (index, running_hash) = *crate::storage_cell::replay(namespace, key, log)
            .last()
            .expect("the seat holds a value");
        ArrivalRecord {
            member_id: seat.to_vec(),
            namespace: namespace.to_vec(),
            key: *key,
            index,
            running_hash,
        }
    }

    /// One cell across its five seats.
    #[derive(Clone)]
    pub(crate) struct Cell {
        pub(crate) namespace: Vec<u8>,
        pub(crate) key: [u8; 32],
        pub(crate) seed: [u8; 32],
        pub(crate) committed_set_id: [u8; 32],
        pub(crate) route: Route,
        /// Each seat's arrival log at the cell, by route position.
        pub(crate) logs: Vec<Vec<Vec<u8>>>,
    }

    impl Cell {
        /// The cell at `(namespace, key)` routed by `seed` over the fixture set.
        pub(crate) fn new(namespace: &[u8], key: [u8; 32], seed: [u8; 32]) -> Self {
            Self::at(
                &RoutedCell::new(namespace, key, &seed, &committed_set(), &committed_set_id())
                    .expect("a cell over the fixture set"),
            )
        }

        /// Empty seats at a cell Core derived.
        pub(crate) fn at(cell: &RoutedCell) -> Self {
            Self {
                namespace: cell.namespace().to_vec(),
                key: *cell.key(),
                seed: *cell.seed(),
                committed_set_id: *cell.committed_set_id(),
                route: cell.route().clone(),
                logs: vec![Vec::new(); ROUTE_LEN],
            }
        }

        /// The cell as Core derives it.
        pub(crate) fn routed(&self) -> RoutedCell {
            RoutedCell {
                namespace: self.namespace.clone(),
                key: self.key,
                seed: self.seed,
                committed_set_id: self.committed_set_id,
                route: self.route.clone(),
            }
        }

        /// Store `bytes` at the seat at `position`, as a node does, and
        /// return the arrival record the node gives for them.
        pub(crate) fn put(&mut self, position: usize, bytes: Vec<u8>) -> ArrivalRecord {
            self.logs[position].push(bytes);
            record_of(
                &self.route.seats()[position],
                &self.namespace,
                &self.key,
                &self.logs[position],
            )
        }

        /// Write `value` through position `last` as a writer does (SoFi
        /// Amendment S42): the leader first, then every later position, each
        /// copy carrying the leader's slot. A position in `silent` does not
        /// answer: nothing is stored there, and a silent leader leaves the
        /// later copies carrying no response.
        pub(crate) fn write(&mut self, value: &[u8], last: usize, silent: &[usize]) {
            let leader = RouteEntry::at_leader(
                self.namespace.clone(),
                self.key,
                value.to_vec(),
                &self.route,
            );
            let leader_slot = if silent.contains(&0) {
                ChainSlot::NoResponse
            } else {
                ChainSlot::Link(self.put(0, leader.encode()))
            };
            for position in 1..=last {
                if silent.contains(&position) {
                    continue;
                }
                let copy = leader
                    .after_leader(position, leader_slot.clone(), &self.route)
                    .expect("a later route position");
                self.put(position, copy.encode());
            }
        }

        /// Write `value` through position `last` as a writer did before SoFi
        /// Amendment S42: each copy carrying the chain built so far, one slot
        /// per earlier position. A position in `silent` does not answer.
        pub(crate) fn write_chained(&mut self, value: &[u8], last: usize, silent: &[usize]) {
            let mut entry = RouteEntry::at_leader(
                self.namespace.clone(),
                self.key,
                value.to_vec(),
                &self.route,
            );
            for position in 0..=last {
                let slot = if silent.contains(&position) {
                    ChainSlot::NoResponse
                } else {
                    ChainSlot::Link(self.put(position, entry.encode()))
                };
                if position < last {
                    entry = entry.next(slot, &self.route).expect("a route position");
                }
            }
        }

        /// The arrival record the seat at `position` gave its `index`-th
        /// value (1-based).
        pub(crate) fn record_at(&self, position: usize, index: usize) -> ArrivalRecord {
            record_of(
                &self.route.seats()[position],
                &self.namespace,
                &self.key,
                &self.logs[position][..index],
            )
        }

        /// Write the later copies of `value`, whose leader copy is the
        /// leader's `leader_index`-th value, through position `last`, each
        /// carrying that leader link: any party may continue a value's write
        /// along its route (§9 rule 8).
        pub(crate) fn continue_chain(&mut self, value: &[u8], leader_index: usize, last: usize) {
            let leader_link = ChainSlot::Link(self.record_at(0, leader_index));
            let leader = RouteEntry::at_leader(
                self.namespace.clone(),
                self.key,
                value.to_vec(),
                &self.route,
            );
            for position in 1..=last {
                let copy = leader
                    .after_leader(position, leader_link.clone(), &self.route)
                    .expect("a later route position");
                self.put(position, copy.encode());
            }
        }

        /// The ByteCommit the seat at `position` closes now, committing the
        /// cell's latest entry, with its proof. `None` while the seat holds
        /// nothing at the cell.
        pub(crate) fn commit(&self, position: usize) -> Option<CommittedAt> {
            let log = &self.logs[position];
            if log.is_empty() {
                return None;
            }
            let seat = &self.route.seats()[position];
            let latest = record_of(seat, &self.namespace, &self.key, log);
            let tree = crate::storage_cell::cell_tree([(
                self.namespace.as_slice(),
                &self.key,
                latest.index,
                &latest.running_hash,
            )]);
            let proof = CellCommitProof::from_tree(
                &tree,
                &self.namespace,
                &self.key,
                latest.index,
                latest.running_hash,
            )
            .expect("an inclusion proof for a leaf the tree holds");
            Some(CommittedAt {
                commit: ByteCommit {
                    member_id: seat.clone(),
                    cycle_index: 1,
                    smt_root: *tree.root(),
                    bytes_used: log.iter().map(|v| v.len() as u64).sum(),
                    parent_digest: [0u8; 32],
                },
                parent: None,
                proof,
            })
        }

        /// What a verifier holds once it has read every seat and obtained
        /// every seat's ByteCommit, each seat having mirrored the leader's
        /// latest one.
        ///
        /// Each log keeps every copy of the cell, recognized or not, so a
        /// test sees evaluation pass over what a verifier's own read would
        /// not have kept ([`recognized_copies`]).
        pub(crate) fn evidence(&self) -> CellEvidence {
            let leader = self.commit(0);
            let cell = self.routed();
            let every_copy = |entry: &RouteEntry| is_cell_copy_at(entry, &cell, entry.position);
            CellEvidence {
                seats: (0..ROUTE_LEN)
                    .map(|position| SeatEvidence {
                        values: Some(HeldLog::of(&cell, &self.logs[position], &every_copy)),
                        committed: self.commit(position),
                        leader_seen: leader.clone(),
                    })
                    .collect(),
            }
        }
    }

    /// A test recognizer: a value is a recognized object when it begins with
    /// `ok`; its id is its entry digest and the object is its bytes.
    pub(crate) fn recognize_ok(bytes: &[u8]) -> Option<([u8; 32], Vec<u8>)> {
        bytes
            .starts_with(b"ok")
            .then(|| (crate::storage_cell::entry_digest(bytes), bytes.to_vec()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every seat after the leader a read holds an answer from is read; a seat with no log, or none in the
    /// evidence at all, is not.
    #[test]
    fn the_unread_seats_are_those_with_no_answer() {
        let cell = fixtures::Cell::new(b"ns", [0x11; 32], [0x22; 32]);
        let mut ev = cell.evidence();
        assert_eq!(
            unread_after_leader(&cell.routed(), &ev),
            0,
            "every seat answered"
        );
        ev.seats[2].values = None;
        assert_eq!(
            unread_after_leader(&cell.routed(), &ev),
            1,
            "one seat with no log"
        );
        ev.seats.truncate(ROUTE_LEN - 1);
        assert_eq!(
            unread_after_leader(&cell.routed(), &ev),
            2,
            "and one seat absent from the evidence"
        );
        ev.seats[0].values = None;
        assert_eq!(
            unread_after_leader(&cell.routed(), &ev),
            2,
            "the leader is not counted"
        );
    }

    fn set(ids: &[&str]) -> StorageSetMembers {
        let entries: Vec<(&[u8], [u8; 32])> =
            ids.iter().map(|m| (m.as_bytes(), [7u8; 32])).collect();
        StorageSetMembers::new(&entries).expect("set")
    }

    fn five() -> StorageSetMembers {
        set(&[
            "dsm-node-1",
            "dsm-node-2",
            "dsm-node-3",
            "dsm-node-4",
            "dsm-node-5",
        ])
    }

    fn record(member: &[u8], ns: &[u8], key: [u8; 32], index: u64) -> ArrivalRecord {
        ArrivalRecord {
            member_id: member.to_vec(),
            namespace: ns.to_vec(),
            key,
            index,
            running_hash: [index as u8; 32],
        }
    }

    #[test]
    fn a_route_is_the_fisher_yates_permutation_of_the_committed_set() {
        let seed = [3u8; 32];
        let route = Route::of(&seed, &five()).expect("route");
        let ids: Vec<Vec<u8>> = five()
            .entries()
            .iter()
            .map(|e| e.member_id().to_vec())
            .collect();
        assert_eq!(
            route.seats(),
            permute(&seed, &ids).expect("permute").as_slice()
        );
        assert_eq!(route.leader(), route.seats()[0].as_slice());
        assert_ne!(
            Route::of(&[4u8; 32], &five()).expect("route"),
            route,
            "the seed decides"
        );
    }

    /// Route rule 3: a cell's route is over the set its seeding state
    /// commits. Members that re-derive another set id give no cell.
    #[test]
    fn a_cell_is_routed_only_over_the_committed_set() {
        let committed = crate::ccb::storage_set_id(&five()).expect("id");
        assert!(RoutedCell::new(b"DSM/c", [1; 32], &[2; 32], &five(), &committed).is_ok());
        let other = set(&["m1", "m2", "m3", "m4", "m5"]);
        let derived = crate::ccb::storage_set_id(&other).expect("id");
        assert_eq!(
            RoutedCell::new(b"DSM/c", [1; 32], &[2; 32], &other, &committed),
            Err(CellError::NotTheCommittedSet { committed, derived })
        );
        let pinned = five();
        let rebuilt: Vec<(&[u8], [u8; 32])> = pinned
            .entries()
            .iter()
            .map(|e| (e.member_id(), [8u8; 32]))
            .collect();
        let rebuilt = StorageSetMembers::new(&rebuilt).expect("set");
        assert!(
            matches!(
                RoutedCell::new(b"DSM/c", [1; 32], &[2; 32], &rebuilt, &committed),
                Err(CellError::NotTheCommittedSet { .. })
            ),
            "the same member ids under other incarnations are another set"
        );
    }

    #[test]
    fn a_route_needs_exactly_five_members() {
        let four = set(&["a", "b", "c", "d"]);
        assert_eq!(
            Route::of(&[0u8; 32], &four),
            Err(RouteError::NotFiveMembers { members: 4 })
        );
    }

    #[test]
    fn an_entry_carries_one_slot_per_earlier_position_and_round_trips() {
        let route = Route::of(&[9u8; 32], &five()).expect("route");
        let ns = b"DSM/example".to_vec();
        let key = [1u8; 32];
        let e0 = RouteEntry::at_leader(ns.clone(), key, b"x".to_vec(), &route);
        let e1 = e0
            .next(ChainSlot::Link(record(route.leader(), &ns, key, 1)), &route)
            .expect("position 1");
        let e2 = e1.next(ChainSlot::NoResponse, &route).expect("position 2");
        for e in [&e0, &e1, &e2] {
            assert_eq!(RouteEntry::decode(&e.encode()).as_ref(), Some(e));
            assert!(e.fits(&route));
        }
        assert_eq!(e2.chain.len(), 2);
        let mut last = e2.clone();
        for position in 3..ROUTE_LEN {
            last = last.next(ChainSlot::NoResponse, &route).expect("next");
            assert_eq!(last.position, position);
        }
        assert!(
            last.next(ChainSlot::NoResponse, &route).is_none(),
            "no position past the route"
        );
    }

    #[test]
    fn malformed_entries_do_not_decode() {
        let route = Route::of(&[9u8; 32], &five()).expect("route");
        let ns = b"DSM/example".to_vec();
        let key = [1u8; 32];
        let good = RouteEntry::at_leader(ns.clone(), key, b"x".to_vec(), &route)
            .next(ChainSlot::Link(record(route.leader(), &ns, key, 1)), &route)
            .expect("position 1");

        let mut p = good.to_proto();
        p.chain.clear();
        assert_eq!(
            RouteEntry::decode(&prost::Message::encode_to_vec(&p)),
            None,
            "a slot missing"
        );

        let mut p = good.to_proto();
        p.position = ROUTE_LEN as u32;
        assert_eq!(
            RouteEntry::decode(&prost::Message::encode_to_vec(&p)),
            None,
            "off the route"
        );

        let mut other = record(route.leader(), &ns, key, 1);
        other.key = [2u8; 32];
        let mut p = good.to_proto();
        p.chain = vec![ChainSlot::Link(other).to_proto()];
        assert_eq!(
            RouteEntry::decode(&prost::Message::encode_to_vec(&p)),
            None,
            "another cell's record"
        );

        let mut p = good.to_proto();
        p.chain = vec![proto::ChainSlotV1 { kind: None }];
        assert_eq!(
            RouteEntry::decode(&prost::Message::encode_to_vec(&p)),
            None,
            "an empty slot"
        );

        // The same entry under another byte string: a field repeated at the
        // end (protobuf keeps the last scalar) decodes to an equal message,
        // and must still be refused.
        let mut noncanonical = good.encode();
        noncanonical.extend_from_slice(&prost::Message::encode_to_vec(&proto::RouteEntryV1 {
            position: 1,
            ..Default::default()
        }));
        assert_eq!(
            RouteEntry::decode(&noncanonical),
            None,
            "a non-canonical encoding"
        );
    }

    #[test]
    fn an_entry_fits_only_its_own_route() {
        let route = Route::of(&[9u8; 32], &five()).expect("route");
        let ns = b"DSM/example".to_vec();
        let key = [1u8; 32];
        let e1 = RouteEntry::at_leader(ns.clone(), key, b"x".to_vec(), &route)
            .next(ChainSlot::Link(record(route.leader(), &ns, key, 1)), &route)
            .expect("position 1");
        let mut wrong_seat = e1.clone();
        wrong_seat.seat = route.seats()[2].clone();
        assert!(!wrong_seat.fits(&route));
        let mut wrong_link = e1.clone();
        wrong_link.chain = vec![ChainSlot::Link(record(&route.seats()[3], &ns, key, 1))];
        assert!(!wrong_link.fits(&route));
    }

    #[test]
    fn the_largest_entry_fits_the_bound() {
        let ns = vec![b'n'; MAX_NAMESPACE_LEN];
        let key = [0xFF; 32];
        let member = |i: u8| vec![i; MAX_MEMBER_ID_LEN];
        let biggest_record = |i: u8| ArrivalRecord {
            member_id: member(i),
            namespace: ns.clone(),
            key,
            index: u64::MAX,
            running_hash: [0xFF; 32],
        };
        let entry = RouteEntry {
            namespace: ns.clone(),
            key,
            value: vec![0xFF; MAX_VALUE_LEN],
            seat: member(4),
            position: ROUTE_LEN - 1,
            chain: (0..(ROUTE_LEN - 1) as u8)
                .map(|i| ChainSlot::Taken(biggest_record(i)))
                .collect(),
        };
        let bytes = entry.encode();
        assert!(
            bytes.len() <= MAX_ENTRY_BYTES,
            "{} bytes exceed MAX_ENTRY_BYTES {}",
            bytes.len(),
            MAX_ENTRY_BYTES
        );
        assert_eq!(RouteEntry::decode(&bytes).as_ref(), Some(&entry));
    }

    #[test]
    fn three_links_are_final_two_preserved_one_leader_held() {
        assert_eq!(ChainState::of_links(0), None);
        assert_eq!(ChainState::of_links(1), Some(ChainState::LeaderHeld));
        assert_eq!(ChainState::of_links(2), Some(ChainState::Preserved));
        assert_eq!(ChainState::of_links(FINAL_LINKS), Some(ChainState::Final));
        assert_eq!(ChainState::of_links(ROUTE_LEN), Some(ChainState::Final));
    }

    // ── evaluate: storage spec §9 ──────────────────────────────────────────

    use super::fixtures::{record_of, recognize_ok, Cell};

    const NS: &[u8] = b"DSM/test-cell";

    fn cell() -> Cell {
        Cell::new(NS, [0x5A; 32], [0x3C; 32])
    }

    fn held(state: ChainState, object: &[u8]) -> Result<CellReading<Vec<u8>>, Missing> {
        Ok(CellReading::Held {
            object: object.to_vec(),
            id: crate::storage_cell::entry_digest(object),
            value: object.to_vec(),
            state,
        })
    }

    /// Finality 4: an unread leader leaves the cell waiting, however many
    /// later seats hold the value.
    #[test]
    fn an_unread_leader_is_missing_and_no_other_seat_stands_in() {
        let mut c = cell();
        c.write(b"ok-x", ROUTE_LEN - 1, &[]);
        let mut ev = c.evidence();
        ev.seats[0].values = None;
        assert_eq!(
            evaluate(&c.routed(), &ev, recognize_ok),
            Err(Missing::LeaderUnread)
        );
        ev.seats.clear();
        assert_eq!(
            evaluate(&c.routed(), &ev, recognize_ok),
            Err(Missing::LeaderUnread)
        );
    }

    #[test]
    fn a_leader_holding_no_recognized_value_leaves_the_cell_open() {
        let mut c = cell();
        c.write(b"junk", ROUTE_LEN - 1, &[]);
        c.put(0, b"not a route entry".to_vec());
        assert_eq!(
            evaluate(&c.routed(), &c.evidence(), recognize_ok),
            Ok(CellReading::Open)
        );
    }

    /// Rule 3: bytes that are not a recognized object naming the cell never
    /// count, so junk written to the leader first blocks nothing.
    #[test]
    fn junk_first_at_the_leader_blocks_nothing() {
        let mut c = cell();
        c.put(0, b"not a route entry".to_vec());
        c.write(b"junk", 0, &[]);
        c.write(b"ok-x", ROUTE_LEN - 1, &[]);
        assert_eq!(
            evaluate(&c.routed(), &c.evidence(), recognize_ok),
            held(ChainState::Final, b"ok-x")
        );
    }

    /// SA-67. What a verifier keeps of each seat's log, the copies its
    /// reading can count ([`recognized_copies`]), reads exactly what the
    /// whole log reads: the same holder, state and completion proof, over
    /// junk, copies of values nothing recognizes, a second recognized value
    /// behind the first, and repeated copies at later seats. Nothing that is
    /// no copy of a recognized value is held: junk at a seat costs a reader
    /// a hash and none of what it holds.
    /// MUTATION CONTROL: keeping only copies of the leader's own position in
    /// `recognized_copies` (dropping the later seats' copies) leaves the
    /// kept read short of Final and turns this red.
    #[test]
    fn a_log_kept_by_what_can_count_reads_what_the_whole_log_reads() {
        let mut c = cell();
        for n in 0..64u8 {
            c.put(0, vec![n; 1024]);
        }
        c.write(b"junk", 2, &[]);
        c.write(b"ok-x", ROUTE_LEN - 1, &[1]);
        c.write(b"ok-y", ROUTE_LEN - 1, &[]);
        let leader = ChainSlot::Link(c.record_at(0, 66));
        for _ in 0..8 {
            put_copy(
                &mut c,
                b"ok-x",
                2,
                vec![leader.clone(), ChainSlot::NoResponse],
            );
        }
        let routed = c.routed();
        let whole = c.evidence();
        let keep = recognized_copies(&routed, |value: &[u8]| recognize_ok(value).is_some());
        let mut kept = c.evidence();
        for (position, seat) in kept.seats.iter_mut().enumerate() {
            seat.values = Some(HeldLog::of(&routed, &c.logs[position], &keep));
        }
        let reading = evaluate(&routed, &whole, recognize_ok);
        assert_eq!(reading, held(ChainState::Final, b"ok-x"));
        assert_eq!(evaluate(&routed, &kept, recognize_ok), reading);
        let proof = completion_proof(&routed, &whole, recognize_ok);
        assert_eq!(completion_proof(&routed, &kept, recognize_ok), proof);
        let (_, proof) = proof.expect("read").expect("final");
        assert_eq!(
            check_completion_proof(&routed, &kept, &proof, recognize_ok),
            Ok(b"ok-x".to_vec())
        );
        let leader_log = kept.seats[0].values.as_ref().expect("read");
        assert_eq!(leader_log.count(), 64 + 3, "every entry is folded");
        assert!(
            leader_log.kept_bytes() < 1024,
            "the junk is not held: {} bytes kept",
            leader_log.kept_bytes()
        );
    }

    /// Rule 3 and finality 2: the first recognized value at the leader holds
    /// the cell. A later value's copies carry its own leader record, which
    /// is not the leader link, so its chain never counts.
    #[test]
    fn the_first_recognized_value_at_the_leader_holds_the_cell() {
        let mut c = cell();
        c.write(b"ok-a", 0, &[]);
        c.write(b"ok-b", ROUTE_LEN - 1, &[]);
        assert_eq!(
            evaluate(&c.routed(), &c.evidence(), recognize_ok),
            held(ChainState::LeaderHeld, b"ok-a")
        );
    }

    /// MR-DSM-0216: visibility to the storage set grants no priority. Every
    /// later seat holds a copy of `ok-b` — its bytes seen across the set —
    /// before `ok-a` reaches the leader. `ok-a` is first at the leader and its
    /// chain holds the cell final; `ok-b`, written in full afterwards, holds
    /// nothing.
    ///
    /// MUTATION CONTROL: taking the first recognized value at any seat, not
    /// at the leader, turns this red.
    #[test]
    fn a_value_the_set_saw_first_holds_nothing_unless_it_is_first_at_the_leader() {
        let mut c = cell();
        let routed = c.routed();
        let seen = RouteEntry::at_leader(
            routed.namespace().to_vec(),
            *routed.key(),
            b"ok-b".to_vec(),
            routed.route(),
        );
        for position in 1..ROUTE_LEN {
            c.put(position, seen.encode());
        }
        c.write(b"ok-a", ROUTE_LEN - 1, &[]);
        c.write(b"ok-b", ROUTE_LEN - 1, &[]);
        assert_eq!(
            evaluate(&c.routed(), &c.evidence(), recognize_ok),
            held(ChainState::Final, b"ok-a")
        );
    }

    /// Rule 7: the leader link is checkable only once a ByteCommit of the
    /// leader's commits its record.
    #[test]
    fn a_leader_link_counts_only_once_a_byte_commit_commits_it() {
        let mut c = cell();
        c.put(0, b"not a route entry".to_vec());
        let before = c.commit(0);
        c.write(b"ok-x", ROUTE_LEN - 1, &[]);
        let mut ev = c.evidence();
        ev.seats[0].committed = None;
        assert_eq!(
            evaluate(&c.routed(), &ev, recognize_ok),
            Err(Missing::LeaderLinkUncommitted)
        );
        ev.seats[0].committed = before;
        assert_eq!(
            evaluate(&c.routed(), &ev, recognize_ok),
            Err(Missing::LeaderLinkUncommitted),
            "a ByteCommit closed before the value arrived commits nothing of it"
        );
    }

    /// `at` re-closed as the member's second cycle: the same root and proof,
    /// its parent the member's cycle-1 ByteCommit.
    fn at_cycle_two(at: &CommittedAt) -> CommittedAt {
        let first = ByteCommit {
            member_id: at.commit.member_id.clone(),
            cycle_index: 1,
            smt_root: [0x11; 32],
            bytes_used: 0,
            parent_digest: [0u8; 32],
        };
        CommittedAt {
            commit: ByteCommit {
                cycle_index: 2,
                parent_digest: first.digest(),
                ..at.commit.clone()
            },
            parent: Some(first),
            proof: at.proof.clone(),
        }
    }

    /// §14 rule 3: a ByteCommit backs a link only when its chain link holds.
    /// A later cycle that follows the member's previous ByteCommit backs it;
    /// the same ByteCommit with only its parent digest changed — root, cell
    /// proof, member, cycle and arrival log all still valid — backs nothing,
    /// and neither does one presented without the ByteCommit it follows.
    #[test]
    fn a_byte_commit_backs_a_link_only_when_it_follows_its_parent() {
        let mut c = cell();
        c.write(b"ok-x", ROUTE_LEN - 1, &[]);
        let mut ev = c.evidence();
        for seat in &mut ev.seats {
            seat.committed = seat.committed.as_ref().map(at_cycle_two);
            seat.leader_seen = seat.leader_seen.as_ref().map(at_cycle_two);
        }
        assert_eq!(
            evaluate(&c.routed(), &ev, recognize_ok),
            held(ChainState::Final, b"ok-x"),
            "cycle-two ByteCommits that follow their parents back every link"
        );

        let mut bent = ev.clone();
        if let Some(committed) = bent.seats[0].committed.as_mut() {
            committed.commit.parent_digest[0] ^= 0x01;
        }
        assert_eq!(
            evaluate(&c.routed(), &bent, recognize_ok),
            Err(Missing::LeaderLinkUncommitted),
            "a leader ByteCommit whose parent digest is not its parent's backs nothing"
        );

        let mut orphan = ev.clone();
        for seat in &mut orphan.seats[1..] {
            if let Some(committed) = seat.committed.as_mut() {
                committed.parent = None;
            }
        }
        assert_eq!(
            evaluate(&c.routed(), &orphan, recognize_ok),
            held(ChainState::LeaderHeld, b"ok-x"),
            "a later cycle presented without its parent backs no later link"
        );
    }

    /// Finality: the state is the count of positions with a valid link.
    #[test]
    fn the_state_is_the_count_of_valid_links() {
        for (last, state) in [
            (0, ChainState::LeaderHeld),
            (1, ChainState::Preserved),
            (2, ChainState::Final),
            (ROUTE_LEN - 1, ChainState::Final),
        ] {
            let mut c = cell();
            c.write(b"ok-x", last, &[]);
            assert_eq!(
                evaluate(&c.routed(), &c.evidence(), recognize_ok),
                held(state, b"ok-x"),
                "written through position {last}"
            );
        }
    }

    /// Rule 4: a later link counts only when its seat's own mirror of the
    /// leader's ByteCommits covers the leader link.
    #[test]
    fn a_later_link_needs_its_seats_mirror_of_the_leader_link() {
        let mut c = cell();
        c.put(0, b"not a route entry".to_vec());
        let stale = c.commit(0);
        c.write(b"ok-x", ROUTE_LEN - 1, &[]);
        let mut ev = c.evidence();
        for seat in ev.seats.iter_mut().skip(1) {
            seat.leader_seen = None;
        }
        assert_eq!(
            evaluate(&c.routed(), &ev, recognize_ok),
            held(ChainState::LeaderHeld, b"ok-x")
        );
        for seat in ev.seats.iter_mut().skip(1) {
            seat.leader_seen = stale.clone();
        }
        assert_eq!(
            evaluate(&c.routed(), &ev, recognize_ok),
            held(ChainState::LeaderHeld, b"ok-x"),
            "a mirror older than the leader link does not cover it"
        );
    }

    /// Rules 4 and 7: a later link needs its own seat's ByteCommit, and a
    /// seat without one costs only its own link (SoFi Amendment S42): no
    /// other copy carries it.
    #[test]
    fn a_later_link_needs_its_own_byte_commit() {
        let mut c = cell();
        c.write(b"ok-x", ROUTE_LEN - 1, &[]);
        let mut ev = c.evidence();
        ev.seats[1].committed = None;
        assert_eq!(
            evaluate(&c.routed(), &ev, recognize_ok),
            held(ChainState::Final, b"ok-x"),
            "positions 2, 3 and 4 hold links of their own"
        );
        for seat in 1..ROUTE_LEN - 1 {
            ev.seats[seat].committed = None;
        }
        assert_eq!(
            evaluate(&c.routed(), &ev, recognize_ok),
            held(ChainState::Preserved, b"ok-x"),
            "only position 4 is committed"
        );
    }

    /// A copy written before SoFi Amendment S42 carries one slot per earlier
    /// position. It still decodes, and counts by the leader link it carries
    /// first: a value final under the chained rule is final under this one.
    #[test]
    fn a_copy_carrying_the_whole_chain_still_counts() {
        let mut c = cell();
        c.write_chained(b"ok-x", 2, &[]);
        assert_eq!(
            evaluate(&c.routed(), &c.evidence(), recognize_ok),
            held(ChainState::Final, b"ok-x")
        );
        let Ok(Some((_, proof))) = completion_proof(&c.routed(), &c.evidence(), recognize_ok)
        else {
            panic!("a final value has a completion proof")
        };
        assert_eq!(
            check_completion_proof(&c.routed(), &c.evidence(), &proof, recognize_ok),
            Ok(b"ok-x".to_vec())
        );
        let mut ev = c.evidence();
        ev.seats[1].committed = None;
        assert_eq!(
            evaluate(&c.routed(), &ev, recognize_ok),
            held(ChainState::Preserved, b"ok-x"),
            "seat 2's copy still counts, though the link it carries at 1 does not"
        );
    }

    /// Rule 5: an empty is never a link, and a copy that carries one still
    /// counts.
    #[test]
    fn an_empty_neither_counts_nor_invalidates() {
        for (silent, state) in [
            (vec![1], ChainState::Final),
            (vec![1, 2], ChainState::Final),
            (vec![1, 2, 3], ChainState::Preserved),
        ] {
            let mut c = cell();
            c.write(b"ok-x", ROUTE_LEN - 1, &silent);
            assert_eq!(
                evaluate(&c.routed(), &c.evidence(), recognize_ok),
                held(state, b"ok-x"),
                "silent at {silent:?}"
            );
        }
    }

    /// Rule 4: a later link's chain begins with the leader link. Copies whose
    /// chain begins with an empty never count, even when the leader holds the
    /// same value.
    #[test]
    fn a_copy_whose_chain_does_not_begin_with_the_leader_link_does_not_count() {
        let mut c = cell();
        c.write(b"ok-x", 0, &[]);
        c.write(b"ok-x", 2, &[0]);
        assert_eq!(
            evaluate(&c.routed(), &c.evidence(), recognize_ok),
            held(ChainState::LeaderHeld, b"ok-x")
        );
    }

    /// A lost leader answer is recovered from the leader's log: the record of
    /// the value's FIRST position-0 copy, which is the record a chain must
    /// begin with, whatever arrived before or after it.
    #[test]
    fn the_leader_record_of_a_value_is_recovered_from_the_leader_log() {
        let mut c = cell();
        c.put(0, b"not a route entry".to_vec());
        let copy = RouteEntry::at_leader(NS.to_vec(), c.key, b"ok-x".to_vec(), &c.route).encode();
        let first = c.put(0, copy.clone());
        c.put(0, copy);
        let routed = c.routed();
        // What a writer keeps of the leader's log: its own copy, and nothing
        // else, however much else the leader holds.
        let held = |value: &[u8], log: &[Vec<u8>]| {
            let copy = leader_copy(&routed, value);
            let log = HeldLog::of(&routed, log, &copies_of(&copy));
            log
        };
        assert_eq!(
            leader_copy_record(&routed, b"ok-x", &held(b"ok-x", &c.logs[0])),
            Some(first),
            "the first copy's record, not the second's"
        );
        assert_eq!(
            leader_copy_record(&routed, b"ok-y", &held(b"ok-y", &c.logs[0])),
            None,
            "no copy of another value"
        );
        assert_eq!(
            leader_copy_record(&routed, b"ok-x", &held(b"ok-x", &[])),
            None
        );
    }

    /// MR-STOR-0134: the writer decides which value is first at the leader by
    /// the rule Core's evaluation reads. Past junk, a copy of a value nothing
    /// recognizes, and a copy for another position, the first recognized
    /// position-0 copy is `ok-a`'s, with the record the leader gave it; a
    /// later recognized value is not first. Evaluated over the same log, Core
    /// holds the cell for that value at that record.
    #[test]
    fn the_writer_and_core_name_one_first_value_at_the_leader() {
        let mut c = cell();
        c.put(0, b"not a route entry".to_vec());
        c.write(b"junk", 0, &[]);
        let routed = c.routed();
        let later = RouteEntry::at_leader(NS.to_vec(), c.key, b"ok-b".to_vec(), &c.route)
            .next(ChainSlot::NoResponse, &c.route)
            .expect("position 1");
        c.put(0, later.encode());
        c.write(b"ok-a", 0, &[]);
        c.write(b"ok-b", 0, &[]);
        let recognized = recognized_copies(&routed, |value: &[u8]| recognize_ok(value).is_some());
        let log = HeldLog::of(&routed, &c.logs[0], &recognized);
        let first = first_recognized_at_leader(&routed, &log, &recognized);
        assert_eq!(first, Some((b"ok-a".to_vec(), c.record_at(0, 4))));
        let Ok(CellReading::Held { value, .. }) = evaluate(&routed, &c.evidence(), recognize_ok)
        else {
            panic!("the cell is held");
        };
        assert_eq!(Some(value), first.map(|(value, _)| value));
        let none = HeldLog::of(&routed, &c.logs[0][..3], &recognized);
        assert_eq!(
            first_recognized_at_leader(&routed, &none, &recognized),
            None
        );
    }

    /// SA-25. A keeper recognizes each distinct value once: one value written
    /// a dozen times at the leader costs one recognition, another value costs
    /// its own, and the verdicts are the recognizer's.
    /// MUTATION CONTROL: recognizing every copy (the verdicts bypassed) calls
    /// the recognizer once per copy: red.
    #[test]
    fn a_keeper_recognizes_each_distinct_value_once() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let mut c = cell();
        for _ in 0..12 {
            c.write(b"ok-flood", 0, &[]);
        }
        c.write(b"ok-other", 0, &[]);
        c.write(b"junk", 0, &[]);
        let routed = c.routed();
        let calls = AtomicUsize::new(0);
        let keep = recognized_copies(&routed, |value: &[u8]| {
            calls.fetch_add(1, Ordering::SeqCst);
            recognize_ok(value).is_some()
        });
        let log = HeldLog::of(&routed, &c.logs[0], &keep);
        assert_eq!(
            first_recognized_at_leader(&routed, &log, &keep).map(|(value, _)| value),
            Some(b"ok-flood".to_vec())
        );
        assert_eq!(
            calls.load(Ordering::SeqCst),
            3,
            "one recognition per distinct value, however many copies"
        );
    }

    /// Put a copy of `value` at `position` carrying `chain`, as a writer does,
    /// and return the record the seat gives for it.
    fn put_copy(
        c: &mut Cell,
        value: &[u8],
        position: usize,
        chain: Vec<ChainSlot>,
    ) -> ArrivalRecord {
        let entry = RouteEntry {
            namespace: NS.to_vec(),
            key: c.key,
            value: value.to_vec(),
            seat: c.route.seats()[position].clone(),
            position,
            chain,
        };
        c.put(position, entry.encode())
    }

    /// Rule 7 (SoFi Amendment S42): `Final` is the leader link and links at
    /// two later positions, each standing on the leader link alone. What a
    /// copy carries after the leader link counts for nothing: a link at 2
    /// written as if 1 were empty, beside the link at 1, is final.
    #[test]
    fn links_at_two_later_positions_are_final() {
        let mut c = cell();
        c.write(b"ok-x", 1, &[]);
        let leader = ChainSlot::Link(c.record_at(0, 1));
        put_copy(&mut c, b"ok-x", 2, vec![leader, ChainSlot::NoResponse]);
        assert_eq!(
            evaluate(&c.routed(), &c.evidence(), recognize_ok),
            held(ChainState::Final, b"ok-x"),
            "positions 1 and 2 each hold a link on the leader link"
        );
    }

    /// A seat counts once, however many copies it holds, and a copy's
    /// later slots are never read: one carrying a record no seat gave still
    /// counts by its leader link, and adds nothing at the position it names.
    #[test]
    fn a_seat_counts_once_and_carried_later_slots_count_for_nothing() {
        let mut c = cell();
        c.write(b"ok-x", 1, &[]);
        let leader = ChainSlot::Link(c.record_at(0, 1));
        let mut forged = c.record_at(1, 1);
        forged.index += 5;
        put_copy(&mut c, b"ok-x", 1, vec![leader.clone()]);
        assert_eq!(
            evaluate(&c.routed(), &c.evidence(), recognize_ok),
            held(ChainState::Preserved, b"ok-x"),
            "two copies at position 1 are one link"
        );
        put_copy(&mut c, b"ok-x", 2, vec![leader, ChainSlot::Link(forged)]);
        assert_eq!(
            evaluate(&c.routed(), &c.evidence(), recognize_ok),
            held(ChainState::Final, b"ok-x"),
            "position 2 counts by its leader link; the record it carries is never read"
        );
    }

    /// Run `work`, and count the values this thread's folds hashed while it
    /// ran.
    fn folds<R>(work: impl FnOnce() -> R) -> (R, usize) {
        FOLDED.with(|folded| folded.set(0));
        let done = work();
        (done, FOLDED.with(|folded| folded.get()))
    }

    /// SA-137. A seat's log is folded from `h_0` once, as it is read, however
    /// many copies of the value the seat holds, and evaluating the cell folds
    /// nothing again: repeated copies of a chain's links cost one pass over
    /// each log, and the chain rules read them exactly as before (still
    /// `Final`, the same proof).
    /// MUTATION CONTROL: folding a seat's log up to each copy again, as
    /// evaluation once did per copy, turns the evaluation counts red.
    #[test]
    fn each_seat_log_is_folded_once_however_many_copies_it_holds() {
        const COPIES: usize = 200;
        let mut c = cell();
        c.write(b"ok-x", 2, &[]);
        let leader = ChainSlot::Link(c.record_at(0, 1));
        let first = ChainSlot::Link(c.record_at(1, 1));
        for _ in 0..COPIES {
            put_copy(&mut c, b"ok-x", 1, vec![leader.clone()]);
            put_copy(&mut c, b"ok-x", 2, vec![leader.clone(), first.clone()]);
        }
        let routed = c.routed();
        let held_values: usize = c.logs.iter().map(Vec::len).sum();
        assert_eq!(held_values, 1 + 2 * (COPIES + 1));
        let (ev, folded) = folds(|| c.evidence());
        assert_eq!(folded, held_values, "the read folds each value once");

        let (reading, folded) = folds(|| evaluate(&routed, &ev, recognize_ok));
        assert_eq!(reading, held(ChainState::Final, b"ok-x"));
        assert_eq!(folded, 0, "evaluate folded {folded} values again");

        let (built, folded) = folds(|| completion_proof(&routed, &ev, recognize_ok));
        let (_, proof) = built
            .expect("every seat read and committed")
            .expect("a chain of three links");
        assert_eq!(
            proof.slots,
            vec![leader, first, ChainSlot::Link(c.record_at(2, 1))]
        );
        assert_eq!(folded, 0, "completion_proof folded {folded} values again");

        let (checked, folded) =
            folds(|| check_completion_proof(&routed, &ev, &proof, recognize_ok));
        assert_eq!(checked, Ok(b"ok-x".to_vec()));
        assert_eq!(
            folded, 0,
            "check_completion_proof folded {folded} values again"
        );
    }

    /// The completion proof is the chain's prefix through its third link,
    /// with every position it passed as an empty in its place, and it checks
    /// against the seats it was read from.
    #[test]
    fn a_completion_proof_is_the_chain_through_its_third_link() {
        let mut c = cell();
        c.write(b"ok-x", 1, &[]);
        assert_eq!(
            completion_proof(&c.routed(), &c.evidence(), recognize_ok),
            Ok(None),
            "two links are not final: there is no completion proof yet"
        );
        let mut c = cell();
        c.write(b"ok-x", ROUTE_LEN - 1, &[1]);
        let Ok(Some((object, proof))) = completion_proof(&c.routed(), &c.evidence(), recognize_ok)
        else {
            panic!("a final value has a completion proof")
        };
        assert_eq!(object, b"ok-x".to_vec());
        assert_eq!(
            proof.slots,
            vec![
                ChainSlot::Link(c.record_at(0, 1)),
                ChainSlot::NoResponse,
                ChainSlot::Link(c.record_at(2, 1)),
                ChainSlot::Link(c.record_at(3, 1)),
            ]
        );
        assert_eq!(
            check_completion_proof(&c.routed(), &c.evidence(), &proof, recognize_ok),
            Ok(b"ok-x".to_vec())
        );
    }

    /// Every conjunct of the check: the shape, the leader link, the copy each
    /// seat returned the record for, its seat's ByteCommit, and the seat's
    /// view of the leader link. What the reads cannot show yet is missing;
    /// what they contradict is invalid.
    #[test]
    fn a_completion_proof_is_checked_against_the_seats() {
        let mut c = cell();
        c.write(b"ok-x", 2, &[]);
        let Ok(Some((object, proof))) = completion_proof(&c.routed(), &c.evidence(), recognize_ok)
        else {
            panic!("a final value has a completion proof")
        };
        assert_eq!(object, b"ok-x".to_vec());
        let check = |ev: &CellEvidence, proof: &CompletionProof| {
            check_completion_proof(&c.routed(), ev, proof, recognize_ok)
        };
        let invalid = |why| Err(ProofRefusal::Invalid(why));
        let missing = |what| Err(ProofRefusal::Missing(what));

        let mut short = proof.clone();
        short.slots.pop();
        assert_eq!(
            check(&c.evidence(), &short),
            invalid(ProofInvalid::NotThreeLinks)
        );

        let mut other_value = proof.clone();
        other_value.value = b"ok-y".to_vec();
        assert_eq!(
            check(&c.evidence(), &other_value),
            invalid(ProofInvalid::NotTheValueHoldingTheCell)
        );

        let mut other_leader = proof.clone();
        other_leader.slots[0] = ChainSlot::Link(c.record_at(1, 1));
        assert_eq!(
            check(&c.evidence(), &other_leader),
            invalid(ProofInvalid::NotTheLeaderLink)
        );

        let mut forged = proof.clone();
        let mut record = c.record_at(2, 1);
        record.index += 1;
        forged.slots[2] = ChainSlot::Link(record);
        assert_eq!(
            check(&c.evidence(), &forged),
            invalid(ProofInvalid::NoSuchLink { position: 2 })
        );

        // Any two later positions holding links make a proof, whatever the
        // positions between them hold (SoFi Amendment S42).
        let mut longer = cell();
        longer.write(b"ok-x", 3, &[]);
        let rechained = CompletionProof {
            value: b"ok-x".to_vec(),
            slots: vec![
                ChainSlot::Link(longer.record_at(0, 1)),
                ChainSlot::NoResponse,
                ChainSlot::Link(longer.record_at(2, 1)),
                ChainSlot::Link(longer.record_at(3, 1)),
            ],
        };
        assert_eq!(
            check_completion_proof(
                &longer.routed(),
                &longer.evidence(),
                &rechained,
                recognize_ok
            ),
            Ok(b"ok-x".to_vec())
        );

        let mut ev = c.evidence();
        ev.seats[2].values = None;
        assert_eq!(
            check(&ev, &proof),
            missing(Missing::SeatUnread { position: 2 })
        );

        let mut ev = c.evidence();
        ev.seats[2].committed = None;
        assert_eq!(
            check(&ev, &proof),
            missing(Missing::LinkUncommitted { position: 2 })
        );

        let mut ev = c.evidence();
        ev.seats[2].leader_seen = None;
        assert_eq!(
            check(&ev, &proof),
            missing(Missing::LeaderLinkUnseen { position: 2 })
        );

        assert_eq!(check(&c.evidence(), &proof), Ok(b"ok-x".to_vec()));
    }

    /// The completion digest is the proof's fields, byte for byte (§9): the
    /// cell, the value, and each position's link or empty.
    #[test]
    fn the_completion_digest_is_the_proofs_fields() {
        let mut c = cell();
        c.write(b"ok-x", ROUTE_LEN - 1, &[1]);
        let Ok(Some((object, proof))) = completion_proof(&c.routed(), &c.evidence(), recognize_ok)
        else {
            panic!("a final value has a completion proof")
        };
        assert_eq!(object, b"ok-x".to_vec());
        let mut h = crate::crypto::blake3::dsm_domain_hasher(
            crate::common::domain_tags::TAG_DSM_STORAGE_ROUTE_COMPLETION_V1,
        );
        h.update(&(NS.len() as u16).to_be_bytes());
        h.update(NS);
        h.update(&c.key);
        h.update(&crate::crypto::blake3::domain_hash_bytes(
            crate::common::domain_tags::TAG_DSM_STORAGE_ROUTE_VALUE_V1,
            b"ok-x",
        ));
        h.update(&[4u8]);
        for (position, slot) in proof.slots.iter().enumerate() {
            match slot {
                ChainSlot::Link(record) => {
                    assert_eq!(record, &c.record_at(position, 1));
                    h.update(&[0x01]);
                    h.update(&record.index.to_be_bytes());
                    h.update(&record.running_hash);
                }
                ChainSlot::Taken(..) | ChainSlot::NoResponse => {
                    assert_eq!(position, 1);
                    h.update(&[0x00]);
                }
            }
        }
        let digest = completion_digest(&c.routed(), &proof).expect("a proof");
        assert_eq!(digest, *h.finalize().as_bytes());
        let mut other_value = proof.clone();
        other_value.value = b"ok-y".to_vec();
        assert_ne!(
            completion_digest(&c.routed(), &other_value).expect("a proof"),
            digest,
            "the value is in the digest"
        );
        let mut short = proof.clone();
        short.slots.pop();
        assert_eq!(
            completion_digest(&c.routed(), &short),
            Err(ProofInvalid::NotThreeLinks)
        );
    }

    /// A copy counts only at its own route position and seat, and only for
    /// the value the leader link records.
    #[test]
    fn a_copy_at_another_position_or_of_another_value_does_not_count() {
        let mut c = cell();
        c.write(b"ok-x", 0, &[]);
        let leader_link = ChainSlot::Link(record_of(c.route.leader(), NS, &c.key, &c.logs[0]));
        let at_one = RouteEntry::at_leader(NS.to_vec(), c.key, b"ok-x".to_vec(), &c.route)
            .next(leader_link.clone(), &c.route)
            .expect("position 1");
        c.put(2, at_one.encode());
        let other_value = RouteEntry::at_leader(NS.to_vec(), c.key, b"ok-y".to_vec(), &c.route)
            .next(leader_link, &c.route)
            .expect("position 1");
        c.put(1, other_value.encode());
        assert_eq!(
            evaluate(&c.routed(), &c.evidence(), recognize_ok),
            held(ChainState::LeaderHeld, b"ok-x")
        );
    }

    // ── model-to-code correspondence: tla/DSM_RouteChain.tla ───────────────

    /// The state of `tla/DSM_RouteChain.tla` (`Mutation = "none"`), with
    /// seats as route positions (the model's seats are symmetric) and values
    /// as indexes into [`MODEL_VALUES`].
    #[derive(Debug, Clone, PartialEq, Eq, Hash)]
    struct RouteChainModel {
        /// The leader's arrivals, in order.
        arrivals: Vec<usize>,
        /// `copies[p]`: the values the seat at route position `p` holds a
        /// copy of (positions 1..5; position 0 is the leader's arrivals).
        copies: [std::collections::BTreeSet<usize>; ROUTE_LEN],
        /// `last[x]`: the route position x's chain has reached, as the model
        /// counts it (0: not written, 1: the leader, 5: the last seat).
        last: [usize; 2],
        /// Lost seats, by route position (at most two).
        lost: std::collections::BTreeSet<usize>,
    }

    /// The model's `Values = {v1, v2}`, as recognized bytes.
    const MODEL_VALUES: [&[u8]; 2] = [b"ok-v1", b"ok-v2"];

    impl RouteChainModel {
        fn init() -> Self {
            Self {
                arrivals: Vec::new(),
                copies: Default::default(),
                last: [0; 2],
                lost: Default::default(),
            }
        }

        fn leader_link(&self, x: usize) -> bool {
            self.arrivals.first() == Some(&x)
        }

        /// `ValidLinks(x)`.
        fn valid_links(&self, x: usize) -> usize {
            if self.leader_link(x) {
                1 + self
                    .copies
                    .iter()
                    .skip(1)
                    .filter(|held| held.contains(&x))
                    .count()
            } else {
                0
            }
        }
    }

    /// One action of the model's `Next`.
    #[derive(Debug, Clone, Copy)]
    enum RouteChainAction {
        WriteLeader(usize),
        /// `Extend(x, i)`, with `i` as a route position 1..5 (the model's 2..5).
        Extend(usize, usize),
        Lose(usize),
    }

    fn enabled(m: &RouteChainModel) -> Vec<RouteChainAction> {
        let mut out = Vec::new();
        for x in 0..MODEL_VALUES.len() {
            if !m.lost.contains(&0) && m.last[x] == 0 {
                out.push(RouteChainAction::WriteLeader(x));
            }
            for p in 1..ROUTE_LEN {
                if m.last[x] >= 1 && p + 1 > m.last[x] && !m.lost.contains(&p) && m.leader_link(x) {
                    out.push(RouteChainAction::Extend(x, p));
                }
            }
        }
        if m.lost.len() < 2 {
            for p in (0..ROUTE_LEN).filter(|p| !m.lost.contains(p)) {
                out.push(RouteChainAction::Lose(p));
            }
        }
        out
    }

    /// The writes the model's actions stand for, made the way a writer makes
    /// them: real arrival logs at each seat, each copy carrying the chain
    /// built so far, a seat passed over recorded as no response.
    #[derive(Clone)]
    struct Writes {
        cell: fixtures::Cell,
        /// Each value's entry for the next route position it would extend
        /// to, once it has reached the leader.
        next: [Option<RouteEntry>; 2],
    }

    impl Writes {
        fn new() -> Self {
            Self {
                cell: fixtures::Cell::new(b"model", [0x52; 32], [0x43; 32]),
                next: [None, None],
            }
        }

        fn apply(&mut self, action: RouteChainAction) {
            match action {
                RouteChainAction::WriteLeader(x) => {
                    let copy = RouteEntry::at_leader(
                        self.cell.namespace.clone(),
                        self.cell.key,
                        MODEL_VALUES[x].to_vec(),
                        &self.cell.route,
                    );
                    let record = self.cell.put(0, copy.encode());
                    self.next[x] = copy.next(ChainSlot::Link(record), &self.cell.route);
                }
                RouteChainAction::Extend(x, p) => {
                    let mut entry = self.next[x]
                        .clone()
                        .expect("a value extends after its leader write");
                    while entry.position < p {
                        entry = entry
                            .next(ChainSlot::NoResponse, &self.cell.route)
                            .expect("a passed-over position before the last");
                    }
                    let record = self.cell.put(p, entry.encode());
                    self.next[x] = entry.next(ChainSlot::Link(record), &self.cell.route);
                }
                RouteChainAction::Lose(_) => {}
            }
        }

        /// Core's reading of the cell over every seat's reads, and each
        /// value's chain state there.
        fn states(&self) -> [Option<ChainState>; 2] {
            let held = evaluate(
                &self.cell.routed(),
                &self.cell.evidence(),
                fixtures::recognize_ok,
            )
            .expect("every seat is read and committed");
            let mut states = [None, None];
            if let CellReading::Held { value, state, .. } = held {
                let x = MODEL_VALUES
                    .iter()
                    .position(|v| *v == value.as_slice())
                    .expect("the value holding the cell is one the model wrote");
                states[x] = Some(state);
            }
            states
        }

        /// The route positions of `x`'s valid links, the leader's included.
        fn link_positions(&self, x: usize) -> Vec<usize> {
            let cell = self.cell.routed();
            let ev = self.cell.evidence();
            let Ok(Some(leader)) = leader_link(&cell, &ev, fixtures::recognize_ok) else {
                return Vec::new();
            };
            if leader.value != MODEL_VALUES[x] {
                return Vec::new();
            }
            let mut positions = vec![0];
            positions.extend(valid_links(&cell, &ev, &leader).iter().map(|l| l.position));
            positions
        }
    }

    /// MR-DSM-0267 (G3 ruling B9, owner 2026-10-28: "Model-to-code
    /// correspondence remains in scope for active beta mechanisms. Use genuine
    /// executable tests and mutation controls"): every state of
    /// `tla/DSM_RouteChain.tla` (its checked configuration: two values, five
    /// seats, up to two lost) is reached by breadth-first search, each action
    /// applied to the model and made as real writes; in every state Core's
    /// `evaluate` gives each value exactly the model's `LeaderHeld` /
    /// `Preserved` / `Final`, and the model's invariants hold of Core's
    /// answers: one value holds the cell, a final value survives two losses,
    /// and no step takes a value's state back.
    /// MUTATION CONTROL: taking any arrival at the leader as its link, or
    /// counting a copy whose chain does not begin with the leader link, turns
    /// this red.
    #[test]
    fn route_chain_evaluation_refines_the_route_chain_model() {
        let mut seen = std::collections::HashSet::new();
        let mut frontier = vec![(RouteChainModel::init(), Writes::new())];
        let mut states = 0usize;
        while let Some((model, writes)) = frontier.pop() {
            if !seen.insert((model.clone(), writes.cell.logs.clone())) {
                continue;
            }
            states += 1;
            let core = writes.states();
            for (x, state) in core.iter().enumerate() {
                let expected = ChainState::of_links(model.valid_links(x));
                assert_eq!(*state, expected, "value {x} in {model:?}");
                if *state == Some(ChainState::Final) {
                    assert!(
                        writes
                            .link_positions(x)
                            .iter()
                            .any(|p| !model.lost.contains(p)),
                        "a final value lost every holder of its chain: {model:?}"
                    );
                }
            }
            for action in enabled(&model) {
                let mut next_model = model.clone();
                let mut next_writes = writes.clone();
                match action {
                    RouteChainAction::WriteLeader(x) => {
                        next_model.arrivals.push(x);
                        next_model.last[x] = 1;
                    }
                    RouteChainAction::Extend(x, p) => {
                        next_model.copies[p].insert(x);
                        next_model.last[x] = p + 1;
                    }
                    RouteChainAction::Lose(p) => {
                        next_model.lost.insert(p);
                    }
                }
                next_writes.apply(action);
                let after = next_writes.states();
                for (x, (before, now)) in core.iter().zip(after.iter()).enumerate() {
                    assert!(
                        before.is_none() || now >= before,
                        "{action:?} took value {x} back from {before:?} to {now:?}"
                    );
                }
                frontier.push((next_model, next_writes));
            }
        }
        assert!(states > 100, "the model's states were reached: {states}");
    }
}
