//! The SoFi cell reader's relation (mark 42, research build): Core's Final reading of one cell a SoFi position reads
//! through `rely_on_final` (the fulfillment cell, K_root(q), each leg's attempt cell, the computed start and match
//! cells, the signed verdict cell), as `route_chain::evaluate` decides it over the seats' reads, every seat's log folded
//! entry by entry as `HeldLog::fold` folds it.
//!
//! [`reading`] is Core's predicate over the reads a prover holds, with none of the three limits of
//! `econ_final::reading` (econ_final.rs 20-26):
//! - the leader link is the first position-0 copy of the cell the recognizer takes (`first_at_leader`): every entry the
//!   leader holds before it is given in full, and each is either no position-0 copy of the cell (it is not of the one
//!   canonical form `RouteEntry::decode` and `fits` admit for this cell's position 0 at the leader), or such a copy
//!   whose value the recognizer must refuse: its value's entry digest is stated as owed refused, for the value's own
//!   reader to discharge (a value the leader's copy carries is never refused: that copy would be the link);
//! - a ByteCommit opens the cell at any entry at or after the record it commits (`proof.index >= record.index`,
//!   storage_cell.rs 355): the entries between are given by their entry digests and the running hash is folded over
//!   them (`running_hash_next`), so no bytes of theirs are read;
//! - each Fisher-Yates draw is at the counter the prover gives, every word at a lower counter shown below the draw's
//!   threshold (`uniform_draw`).
//!
//! Each later seat's entries before its copy are given by their digests too: Core counts a seat by any valid link of
//! the value (`valid_links`), whatever precedes it. A later copy is the S42 copy, carrying the leader's record alone.
//!
//! What it states (F_cell): the pinned set's id (computed from the members), the cell's namespace and key, the route's
//! seed, the entry digest of the value holding the cell (the same digest the value's own reader states over the same
//! bytes, `storage_cell::entry_digest`), Final, and the refusals owed. The key, the seed and the value's id are bound to
//! the position by the ladder (`Ingest::Cell`). Each copy is hashed as Core's arrival record digests it,
//! `entry_digest(route entry)`, and the value as its id, `entry_digest(value)`: two messages, both Core's.
use crate::econ::Refused;
use crate::econ_final::set_id;
use crate::fact::{self, Commit};
use crate::reference::{D32, h};

pub const TAG_FY_PRF: &[u8] = b"DSM/sofi/fy-prf/v1";
pub const ROUTE_LEN: usize = 5;
/// `route_chain::MAX_VALUE_LEN` (= `MAX_EXERCISE_BYTES`).
pub const MAX_VALUE_LEN: usize = 1_114_112;
/// The largest counter a draw may be given here: Core's is 32 bits.
pub const MAX_COUNTER: u32 = u32::MAX;

type Checked<T> = Result<T, Refused>;

fn require(holds: bool, what: &'static str) -> Checked<()> {
    if holds { Ok(()) } else { Err(Refused(what)) }
}

/// `prf_word(s, i, ctr)`: the first 8 bytes of `H(DSM/sofi/fy-prf/v1, s ‖ u32be(i) ‖ u32be(ctr))`, big-endian.
pub fn prf_word(seed: &D32, index: u32, counter: u32) -> u64 {
    let out = h(TAG_FY_PRF, &[seed, &index.to_be_bytes(), &counter.to_be_bytes()]);
    u64::from_be_bytes(out[..8].try_into().expect("eight bytes"))
}

/// `2^64 mod range`, the least word a draw over `range` accepts.
pub fn threshold(range: u64) -> u64 {
    u64::MAX.wrapping_sub(range).wrapping_add(1) % range
}

/// The counters `uniform_draw` stops at for `i` = 4, 3, 2, 1 (what an honest prover gives).
pub fn counters(seed: &D32) -> [u32; 4] {
    let mut out = [0u32; 4];
    for (k, i) in (1..ROUTE_LEN as u32).rev().enumerate() {
        let t = threshold(u64::from(i) + 1);
        while prf_word(seed, i, out[k]) < t {
            out[k] += 1;
        }
    }
    out
}

/// `Route::of` over the members in ascending order, each draw at its given counter: the word there accepted and every
/// word at a lower counter refused. Returns the route as indices into the members.
pub fn route(seed: &D32, counters: &[u32; 4]) -> Checked<[usize; ROUTE_LEN]> {
    let mut perm = [0, 1, 2, 3, 4];
    for (k, i) in (1..ROUTE_LEN as u32).rev().enumerate() {
        let range = u64::from(i) + 1;
        let t = threshold(range);
        for c in 0..counters[k] {
            require(prf_word(seed, i, c) < t, "a draw passes over a word it accepts")?;
        }
        let w = prf_word(seed, i, counters[k]);
        require(w >= t, "a draw stops at a word it refuses")?;
        perm.swap(i as usize, (w % range) as usize);
    }
    Ok(perm)
}

fn varint(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push((v as u8) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

fn field_bytes(out: &mut Vec<u8>, number: u8, bytes: &[u8]) {
    if bytes.is_empty() {
        return;
    }
    out.push(number << 3 | 2);
    varint(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

/// A seat's arrival record at the cell (`ArrivalRecord`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub member_id: Vec<u8>,
    pub index: u64,
    pub running_hash: D32,
}

/// `RouteEntry::encode` of the cell's copy of `value` at `position`: the leader's carries nothing, a later one the
/// leader's record alone, as a link (SoFi Amendment S42).
pub fn copy_bytes(namespace: &[u8], key: &D32, value: &[u8], seat: &[u8], position: usize, leader: Option<&Record>) -> Vec<u8> {
    let mut out = Vec::new();
    field_bytes(&mut out, 1, namespace);
    field_bytes(&mut out, 2, key);
    field_bytes(&mut out, 3, value);
    field_bytes(&mut out, 4, seat);
    if position != 0 {
        out.push(5 << 3);
        varint(&mut out, position as u64);
    }
    if let Some(r) = leader {
        let mut record = Vec::new();
        field_bytes(&mut record, 1, &r.member_id);
        field_bytes(&mut record, 2, namespace);
        field_bytes(&mut record, 3, key);
        record.push(4 << 3);
        varint(&mut record, r.index);
        field_bytes(&mut record, 5, &r.running_hash);
        let mut slot = Vec::new();
        field_bytes(&mut slot, 1, &record);
        field_bytes(&mut out, 6, &slot);
    }
    out
}

/// The value of `bytes` when they are a position-0 copy of the cell at its leader `seat`: the one canonical encoding
/// `RouteEntry::decode` takes that names the cell, position 0, no slot, the leader as its seat (`fits`), the value at
/// most `MAX_VALUE_LEN` bytes. `None` for anything else.
pub fn leader_copy_value<'b>(namespace: &[u8], key: &D32, seat: &[u8], bytes: &'b [u8]) -> Option<&'b [u8]> {
    let mut head = Vec::new();
    field_bytes(&mut head, 1, namespace);
    field_bytes(&mut head, 2, key);
    let mut tail = Vec::new();
    field_bytes(&mut tail, 4, seat);
    let body = bytes.strip_prefix(head.as_slice())?.strip_suffix(tail.as_slice())?;
    if body.is_empty() {
        return Some(body);
    }
    let (&tag, mut rest) = body.split_first()?;
    if tag != (3 << 3 | 2) {
        return None;
    }
    let mut len = 0u64;
    let mut shift = 0;
    let mut length = Vec::new();
    loop {
        let (&b, after) = rest.split_first()?;
        rest = after;
        length.push(b);
        len |= u64::from(b & 0x7f) << shift;
        if b & 0x80 == 0 {
            break;
        }
        shift += 7;
        if shift > 63 {
            return None;
        }
    }
    let mut canonical = Vec::new();
    varint(&mut canonical, len);
    if canonical != length || len == 0 || len as usize != rest.len() || rest.len() > MAX_VALUE_LEN {
        return None;
    }
    Some(rest)
}

/// A ByteCommit used for the reading, with the member's previous one (`None` at cycle 1), and its opening of the
/// cell: the leaf's index and its 256 siblings, deepest first. The running hash at the leaf is the seat's at that index.
#[derive(Clone, Debug)]
pub struct Opening {
    pub commit: Commit,
    pub parent: Option<Commit>,
    pub index: u64,
    pub siblings: Vec<D32>,
}

impl Opening {
    /// `CommittedAt::commits(record, log)`: the chain link holds, the ByteCommit is the record's member's, it opens
    /// the cell at an entry at or after the record's, and the leaf there (the seat's running hash at that index)
    /// folds to its root.
    fn commits(&self, namespace: &[u8], key: &D32, record: &Record, hashes: &[D32]) -> Checked<()> {
        let link = match &self.parent {
            None => self.commit.cycle_index == 1 && self.commit.parent_digest == [0; 32],
            Some(p) => {
                self.commit.member_id == p.member_id
                    && p.cycle_index.checked_add(1) == Some(self.commit.cycle_index)
                    && self.commit.parent_digest == p.digest()
            }
        };
        require(link, "a ByteCommit does not follow its member's previous one")?;
        require(self.commit.member_id == record.member_id, "a ByteCommit is not the seat's")?;
        require(self.siblings.len() == fact::DEPTH, "a cell proof is malformed")?;
        require(self.index >= record.index, "a ByteCommit opens the cell before the entry it is used for")?;
        let at = usize::try_from(self.index).ok().and_then(|i| i.checked_sub(1)).and_then(|i| hashes.get(i));
        let running_hash = at.ok_or(Refused("a ByteCommit opens the cell past the entries given"))?;
        let leaf = fact::smt_leaf(&fact::leaf_value(self.index, running_hash));
        require(
            fact::fold(&fact::leaf_key(namespace, key), leaf, &self.siblings) == self.commit.smt_root,
            "a cell proof does not fold to its ByteCommit",
        )
    }
}

/// The leader's reads: every entry before its copy in full, the digests of the entries after it up to the last any
/// ByteCommit used here opens, and its ByteCommit.
#[derive(Clone, Debug)]
pub struct Leader {
    pub before: Vec<Vec<u8>>,
    pub after: Vec<D32>,
    pub committed: Opening,
}

/// One later seat's link: its route position, the digests of its entries before its copy and after it (up to its
/// ByteCommit's opening), its own ByteCommit, and its view of the leader's.
#[derive(Clone, Debug)]
pub struct Later {
    pub position: usize,
    pub before: Vec<D32>,
    pub after: Vec<D32>,
    pub committed: Opening,
    pub leader_seen: Opening,
}

/// What a prover holds of one cell.
#[derive(Clone, Debug)]
pub struct Reading {
    /// The pinned set, ascending by member id, with each member's register incarnation.
    pub members: Vec<(Vec<u8>, D32)>,
    pub namespace: Vec<u8>,
    pub key: D32,
    pub seed: D32,
    /// The draws' counters for `i` = 4, 3, 2, 1.
    pub counters: [u32; 4],
    /// The value holding the cell, as it arrived.
    pub value: Vec<u8>,
    pub leader: Leader,
    pub later: [Later; 2],
}

/// F_cell.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finality {
    pub set_id: D32,
    pub namespace: Vec<u8>,
    pub key: D32,
    pub seed: D32,
    /// `entry_digest(value)`.
    pub value_id: D32,
    /// The entry digests of the values of the position-0 copies the leader holds before the link, in arrival order:
    /// each must be refused by the cell's recognizer.
    pub refused_owed: Vec<D32>,
}

/// The running hashes after each entry, from `h_0` of the cell, over the entries' digests.
fn hashes(namespace: &[u8], key: &D32, digests: impl IntoIterator<Item = D32>) -> Vec<D32> {
    let mut at = fact::running_hash_init(namespace, key);
    digests
        .into_iter()
        .map(|d| {
            at = fact::running_hash_next(&at, &d);
            at
        })
        .collect()
}

/// Whether Core reads `r.value` Final at the cell: the first position-0 copy at the leader the recognizer takes,
/// committed by the leader's ByteCommit, and two valid links at two later route positions.
pub fn reading(r: &Reading) -> Checked<Finality> {
    require(r.members.len() == ROUTE_LEN, "the set is not five members")?;
    require(r.members.windows(2).all(|w| w[0].0 < w[1].0), "the set is not in ascending member order")?;
    require(!r.namespace.is_empty() && r.namespace.len() <= 128, "the namespace is out of bounds")?;
    require(!r.value.is_empty() && r.value.len() <= MAX_VALUE_LEN, "the value is out of bounds")?;
    let seats = route(&r.seed, &r.counters)?;
    let seat = |p: usize| r.members[seats[p]].0.as_slice();
    let (ns, key) = (r.namespace.as_slice(), &r.key);

    // The leader link: what precedes the copy is no copy the recognizer can take.
    let value_id = fact::entry_digest(&r.value);
    let mut refused_owed = Vec::new();
    for e in &r.leader.before {
        if let Some(v) = leader_copy_value(ns, key, seat(0), e) {
            let id = fact::entry_digest(v);
            require(id != value_id, "an earlier copy at the leader carries the value")?;
            refused_owed.push(id);
        }
    }
    let leader_copy = copy_bytes(ns, key, &r.value, seat(0), 0, None);
    let leader_hashes = hashes(
        ns,
        key,
        r.leader
            .before
            .iter()
            .map(|e| fact::entry_digest(e))
            .chain([fact::entry_digest(&leader_copy)])
            .chain(r.leader.after.iter().copied()),
    );
    let at = r.leader.before.len();
    let leader = Record { member_id: seat(0).to_vec(), index: at as u64 + 1, running_hash: leader_hashes[at] };
    r.leader.committed.commits(ns, key, &leader, &leader_hashes)?;

    // Two further links, at two later route positions.
    require(
        r.later[0].position >= 1 && r.later[0].position < r.later[1].position && r.later[1].position < ROUTE_LEN,
        "the later links are not at two later route positions",
    )?;
    for l in &r.later {
        require(l.leader_seen.commit.member_id == seat(0), "a seat's view of the leader is not the leader's")?;
        l.leader_seen.commits(ns, key, &leader, &leader_hashes)?;
        let copy = copy_bytes(ns, key, &r.value, seat(l.position), l.position, Some(&leader));
        let seat_hashes =
            hashes(ns, key, l.before.iter().copied().chain([fact::entry_digest(&copy)]).chain(l.after.iter().copied()));
        let at = l.before.len();
        let record = Record { member_id: seat(l.position).to_vec(), index: at as u64 + 1, running_hash: seat_hashes[at] };
        l.committed.commits(ns, key, &record, &seat_hashes)?;
    }
    Ok(Finality {
        set_id: set_id(&r.members),
        namespace: r.namespace.clone(),
        key: r.key,
        seed: r.seed,
        value_id,
        refused_owed,
    })
}

/// One seat's log as a cell vector keeps it (`reserve_vectors/tests/common/sofi_cell_capture.rs`): bytes, or the
/// cell's copy for the seat's position.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Kept {
    Raw(Vec<u8>),
    Copy,
}

fn take<'a>(b: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    let (head, rest) = b.split_at_checked(n)?;
    *b = rest;
    Some(head)
}

fn u64_of(b: &mut &[u8]) -> Option<u64> {
    Some(u64::from_be_bytes(take(b, 8)?.try_into().ok()?))
}

fn d32_of(b: &mut &[u8]) -> Option<D32> {
    take(b, 32)?.try_into().ok()
}

fn commit_of(b: &mut &[u8]) -> Option<Commit> {
    let n = u16::from_be_bytes(take(b, 2)?.try_into().ok()?) as usize;
    Some(Commit {
        member_id: take(b, n)?.to_vec(),
        cycle_index: u64_of(b)?,
        smt_root: d32_of(b)?,
        bytes_used: u64_of(b)?,
        parent_digest: d32_of(b)?,
    })
}

/// A kept seat log.
pub fn kept_log(mut b: &[u8]) -> Option<Vec<Kept>> {
    let n = u32::from_be_bytes(take(&mut b, 4)?.try_into().ok()?);
    let mut out = Vec::new();
    for _ in 0..n {
        match take(&mut b, 1)?[0] {
            0 => {
                let len = u32::from_be_bytes(take(&mut b, 4)?.try_into().ok()?) as usize;
                out.push(Kept::Raw(take(&mut b, len)?.to_vec()));
            }
            1 => out.push(Kept::Copy),
            _ => return None,
        }
    }
    b.is_empty().then_some(out)
}

/// A kept ByteCommit with its opening, and the running hash the vector records at the opening.
pub fn kept_opening(fields: &std::collections::BTreeMap<&str, &[u8]>, mut b: &[u8]) -> Option<(Opening, D32)> {
    let commit = commit_of(&mut b)?;
    let parent = match take(&mut b, 1)?[0] {
        0 => None,
        1 => Some(commit_of(&mut b)?),
        _ => return None,
    };
    let index = u64_of(&mut b)?;
    let running_hash = d32_of(&mut b)?;
    let id = d32_of(&mut b)?;
    let hex: String = id.iter().map(|x| format!("{x:02x}")).collect();
    let list = fields.get(format!("siblings_{hex}").as_str())?;
    let siblings = list.chunks(32).map(|c| c.try_into().ok()).collect::<Option<Vec<D32>>>()?;
    b.is_empty().then_some((Opening { commit, parent, index, siblings }, running_hash))
}

/// The pinned set a cell vector names, ascending.
pub fn kept_members(fields: &std::collections::BTreeMap<&str, &[u8]>) -> Option<Vec<(Vec<u8>, D32)>> {
    (0..ROUTE_LEN)
        .map(|i| Some((fields.get(format!("member{i}").as_str())?.to_vec(), (*fields.get(format!("incarnation{i}").as_str())?).try_into().ok()?)))
        .collect()
}

/// The reading an honest prover gives of the `variant` reads of the cell at `{cell}` (`{row}_c{n}`) of a cell vector:
/// the leader's entries before its copy in full and after it as digests up to its last opening, the first two later
/// positions holding the copy, the draws' counters `uniform_draw` stops at. `None` when the reads hold no such reading
/// (fewer than two later seats hold the copy).
pub fn vector_reading(fields: &std::collections::BTreeMap<&str, &[u8]>, cell: &str, variant: &str) -> Option<Reading> {
    let get = |name: &str| fields.get(name).copied();
    let members = kept_members(fields)?;
    let namespace = get(&format!("{cell}_namespace"))?.to_vec();
    let key: D32 = get(&format!("{cell}_key"))?.try_into().ok()?;
    let seed: D32 = get(&format!("{cell}_seed"))?.try_into().ok()?;
    let id: D32 = get(&format!("{cell}_value_id"))?.try_into().ok()?;
    let hex: String = id.iter().map(|x| format!("{x:02x}")).collect();
    let value = get(&format!("value_{hex}"))?.to_vec();
    let q = format!("{cell}_{variant}");
    let log = |s: usize| kept_log(get(&format!("{q}_s{s}_log"))?);
    let opening = |name: String| Some(kept_opening(fields, get(&name)?)?.0);
    let digest = |e: &Kept, position: usize| -> Option<D32> {
        match e {
            Kept::Raw(b) => Some(fact::entry_digest(b)),
            Kept::Copy if position == 0 => None,
            Kept::Copy => None,
        }
    };
    let split = |l: &[Kept]| -> Option<usize> { l.iter().position(|e| *e == Kept::Copy) };

    let leader_log = log(0)?;
    let at = split(&leader_log)?;
    let committed = opening(format!("{q}_s0_committed"))?;
    let mut later = Vec::new();
    for p in 1..ROUTE_LEN {
        let l = log(p)?;
        let Some(c) = split(&l) else { continue };
        let committed = opening(format!("{q}_s{p}_committed"))?;
        let leader_seen = opening(format!("{q}_s{p}_seen"))?;
        let upto = usize::try_from(committed.index).ok()?;
        later.push((p, l, c, committed, leader_seen, upto));
        if later.len() == 2 {
            break;
        }
    }
    if later.len() < 2 {
        return None;
    }
    let leader_end = later.iter().map(|x| x.4.index).chain([committed.index]).max()? as usize;
    let before = leader_log[..at].iter().map(|e| match e { Kept::Raw(b) => Some(b.clone()), Kept::Copy => None }).collect::<Option<Vec<_>>>()?;
    let after = leader_log.get(at + 1..leader_end)?.iter().map(|e| digest(e, 0)).collect::<Option<Vec<_>>>()?;
    let later: Vec<Later> = later
        .into_iter()
        .map(|(p, l, c, committed, leader_seen, upto)| {
            Some(Later {
                position: p,
                before: l[..c].iter().map(|e| digest(e, p)).collect::<Option<Vec<_>>>()?,
                after: l.get(c + 1..upto)?.iter().map(|e| digest(e, p)).collect::<Option<Vec<_>>>()?,
                committed,
                leader_seen,
            })
        })
        .collect::<Option<_>>()?;
    let [a, b]: [Later; 2] = later.try_into().ok()?;
    Some(Reading {
        members,
        namespace,
        key,
        seed,
        counters: counters(&seed),
        value,
        leader: Leader { before, after, committed },
        later: [a, b],
    })
}
