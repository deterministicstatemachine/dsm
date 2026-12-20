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
    /// The position-0 copies the leader holds before the link, in arrival order, each its value's entry digest and
    /// leading bytes: each must be refused by the cell's recognizer (the ladder's refusal ingest checks the bytes).
    pub refused_owed: Vec<Owed>,
}

/// A refused copy F_cell owes: its value's entry id and its leading bytes (at most two), the bytes every recognizer
/// reads the value's class from first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Owed {
    pub id: D32,
    pub head: Vec<u8>,
}

impl Owed {
    pub fn of(value: &[u8]) -> Self {
        Owed { id: fact::entry_digest(value), head: value[..value.len().min(2)].to_vec() }
    }

    /// The leading bytes as one cell's 16 bytes: the bytes (zero past them), their count at byte 2, zeros.
    pub fn head_bytes(&self) -> [u8; 16] {
        let mut b = [0u8; 16];
        b[..self.head.len()].copy_from_slice(&self.head);
        b[2] = self.head.len() as u8;
        b
    }

    pub fn head_cell(&self) -> F128 {
        cell(&self.head_bytes())
    }
}

/// The refusals owed after `o` and one more: `H(TAG_OWED || 0 || o || id || head bytes)`.
pub fn owed_next(o: &D32, w: &Owed) -> D32 {
    h(TAG_OWED, &[o, &w.id, &w.head_bytes()])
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
            let owed = Owed::of(v);
            require(owed.id != value_id, "an earlier copy at the leader carries the value")?;
            refused_owed.push(owed);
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

/// The leader's member id: the route's first seat.
pub fn leader_id(r: &Reading) -> Vec<u8> {
    r.members[route(&r.seed, &r.counters).expect("the route")[0]].0.clone()
}

/// Research tests: `r` with the leader's entries before its copy replaced by `before` (as many as it held, so every
/// index stays), every copy rebuilt over `r.value` and the leader's and later seats' ByteCommits re-rooted over their
/// new logs (a cycle-2 ByteCommit following the re-rooted cycle-1 one). The reading is no Core vector: a test builds
/// with it a reading the reference reads, to see the program and the ladder read it as the reference does.
pub fn with_before(r: &Reading, before: Vec<Vec<u8>>) -> Reading {
    assert_eq!(before.len(), r.leader.before.len());
    let mut x = r.clone();
    x.leader.before = before;
    let copy = copy_bytes(&x.namespace, &x.key, &x.value, &leader_id(&x), 0, None);
    let mut at = fact::running_hash_init(&x.namespace, &x.key);
    let digests = x.leader.before.iter().map(|e| fact::entry_digest(e)).chain([fact::entry_digest(&copy)]).chain(x.leader.after.iter().copied());
    let hashes: Vec<[u8; 32]> = digests
        .map(|d| {
            at = fact::running_hash_next(&at, &d);
            at
        })
        .collect();
    let lk = fact::leaf_key(&x.namespace, &x.key);
    let root = |o: &Opening| fact::fold(&lk, fact::smt_leaf(&fact::leaf_value(o.index, &hashes[o.index as usize - 1])), &o.siblings);
    // Each later copy carries the leader's record: the later seats' ByteCommits are re-rooted over their copies too.
    let seats = route(&x.seed, &x.counters).expect("the route");
    let at_copy = x.leader.before.len();
    let record = Record { member_id: leader_id(&x), index: at_copy as u64 + 1, running_hash: hashes[at_copy] };
    for l in &mut x.later {
        let copy = copy_bytes(&x.namespace, &x.key, &x.value, &x.members[seats[l.position]].0, l.position, Some(&record));
        let mut at = fact::running_hash_init(&x.namespace, &x.key);
        let seat: Vec<[u8; 32]> = l
            .before
            .iter()
            .copied()
            .chain([fact::entry_digest(&copy)])
            .chain(l.after.iter().copied())
            .map(|d| {
                at = fact::running_hash_next(&at, &d);
                at
            })
            .collect();
        let o = &mut l.committed;
        assert!(o.parent.is_none(), "a later seat's ByteCommit at cycle 1");
        o.commit.smt_root = fact::fold(&lk, fact::smt_leaf(&fact::leaf_value(o.index, &seat[o.index as usize - 1])), &o.siblings);
    }
    let [a, b] = &mut x.later;
    let mut first = None;
    for o in [&mut x.leader.committed, &mut a.leader_seen, &mut b.leader_seen] {
        if o.parent.is_none() {
            o.commit.smt_root = root(o);
            first = Some(o.commit.clone());
        }
    }
    for o in [&mut x.leader.committed, &mut a.leader_seen, &mut b.leader_seen] {
        if o.parent.is_some() {
            o.commit.smt_root = root(o);
            if let Some(c) = &first {
                o.parent = Some(c.clone());
            }
            o.commit.parent_digest = o.parent.as_ref().expect("a parent").digest();
        }
    }
    x
}

// ── the program (`guests/sofi_cell.py`) ─────────────────────────────────────────────────────────────────────────
//
// The program reads every entry the leader holds before its copy in full (the before-entry arm): each with the class
// of its proof that it is no position-0 copy of the cell, or a copy whose value's id is owed refused ([`Class`]).

use crate::program::{cell, cells, gp, literal};
pub use crate::successor_seg_program::Streams;
use crate::successor_seg_program::{byte_cells, stream_cells};
use crate::successor_stream::Hash;
use primitives::field::F128;
use std::collections::BTreeMap;

pub const SOURCE: &str = include_str!("../../../guests/sofi_cell.py");
const CONSTANTS: &str = "# ======================================================================== sofi cell: constants";
const FUNCTIONS: &str = "# ======================================================================== sofi cell: functions";
/// The tag of a state's digest.
pub const TAG_STATE: &[u8] = b"DSM/economic-proof/sofi-cell-stream/state/v1";
/// The fact's key: `H(tag || 0)`.
pub const TAG_FACT: &[u8] = b"DSM/economic-proof/sofi-cell/v1";
const TAG_ENTRY: &[u8] = b"DSM/storage/cell-entry/v1";
const TAG_RUN_INIT: &[u8] = b"DSM/storage/cell-run-init/v1";
const TAG_LEAF_KEY: &[u8] = b"DSM/storage/cell-leaf-key/v1";
const TAG_COMMIT: &[u8] = b"DSM/storage/bytecommit/v1";
/// The read's first byte in M (cell 0 zero).
pub const M_OFF: u64 = 16;
/// The tag of the refusals owed: `o_(k+1) = H(tag || 0 || o_k || id_k || head_k)` ([`owed_next`]), `o_0` zero.
pub const TAG_OWED: &[u8] = b"DSM/economic-proof/sofi-cell/refused-owed/v2";
/// The state's cells (`CE_STW`).
pub const STATE_CELLS: usize = 61;
/// The most value bytes one segment reads (two streams take each).
pub const SEGMENT_BYTES: u64 = 16_384;
/// What an earlier entry's start or end costs a segment, in value bytes.
const ENTRY_LOAD: u64 = 2_048;

fn cell_list(c: &[F128]) -> String {
    format!("[{}]", c.iter().map(|c| literal(*c)).collect::<Vec<_>>().join(", "))
}

fn part(bytes: &[u8]) -> F128 {
    let mut padded = [0u8; 16];
    padded[..bytes.len()].copy_from_slice(bytes);
    cell(&padded)
}

/// The program's constants and functions for another program to take in.
pub fn parts() -> (String, String) {
    let (_, own) = SOURCE.split_once(CONSTANTS).expect("this program's constants");
    let (consts, defs) = own.split_once(FUNCTIONS).expect("this program's functions");
    (format!("{CONSTANTS}{consts}"), format!("{FUNCTIONS}{defs}"))
}

/// The program's own placeholders.
pub fn placeholders() -> BTreeMap<String, String> {
    let pair = |name: &str, v: &D32| {
        let [a, b] = cells(v);
        [(format!("{name}0_PLACEHOLDER"), literal(a)), (format!("{name}1_PLACEHOLDER"), literal(b))]
    };
    let mut out: BTreeMap<String, String> = BTreeMap::new();
    out.extend(pair("CE_STATE", &h(TAG_STATE, &[])));
    out.extend(pair("CE_START", &Image::start().digest()));
    out.extend(pair("CE_KFACT", &h(TAG_FACT, &[])));
    for (name, tag) in [
        ("CE_EN0", TAG_ENTRY),
        ("CE_RI0", TAG_RUN_INIT),
        ("CE_LKS0", TAG_LEAF_KEY),
        ("CE_CM0", TAG_COMMIT),
        ("CE_SET0", crate::econ_final::TAG_STORAGE_SET),
        ("CE_OW0", TAG_OWED),
    ] {
        out.insert(format!("{name}_PLACEHOLDER"), cell_list(&stream_cells(&Hash::tagged(tag))));
    }
    let fy: Vec<String> = TAG_FY_PRF.iter().chain([&0u8]).map(|b| b.to_string()).collect();
    out.insert("CE_TAG_FY_PLACEHOLDER".to_string(), format!("[{}]", fy.join(", ")));
    out
}

/// The source of a program of this file's functions with `main`, and its placeholders: the policy-object reader's
/// source with the fact opening's tree functions and this file's constants and functions after its own.
pub fn source_with(main: &str) -> (String, BTreeMap<String, String>) {
    let (base, mut map) = crate::sofi_object_program::source_with(main);
    let (fo_consts, fo_defs) = {
        let functions = "# ======================================================================== fact opening: functions";
        let fmain = "# ======================================================================== fact opening: main";
        let (c, rest) = fact::SOURCE.split_once(functions).expect("the fact opening's functions");
        let (d, _) = rest.split_once(fmain).expect("the fact opening's main");
        let shared = ["from snark_lib", "Y_TOWER =", "TWO_32 =", "B3_IV0 =", "B3_IV1 =", "TAB ="];
        let c: String = c.lines().filter(|l| !shared.iter().any(|x| l.starts_with(x))).map(|l| format!("{l}\n")).collect();
        let d = if base.contains("def fo_level(") { String::new() } else { format!("{functions}{d}") };
        let c = if base.contains("FO_SMT_NODE_C0 =") { String::new() } else { c };
        (c, d)
    };
    let (consts, defs) = parts();
    let main_at = base.find("\ndef main():").expect("the main");
    let fn_at = base.find("# ======================================================================== spx256f: functions").expect("the functions");
    let source = format!("{}\n{fo_consts}\n{consts}\n{}\n{fo_defs}\n{defs}\n{}", &base[..fn_at], &base[fn_at..main_at], &base[main_at..]);
    for (k, v) in fact::placeholders(b"DSM/cell-reader/none", 10) {
        map.entry(k).or_insert(v);
    }
    map.extend(placeholders());
    (source, map)
}

pub fn program_with(main: &str) -> isa::Program {
    let (source, map) = source_with(main);
    let ast = zkdsl_compiler::parse_with_replacements(&source, &map).expect("the SoFi cell program parses");
    isa::Program::from(zkdsl_compiler::compile(&ast))
}

/// What the next step reads (`CT_*`).
pub mod at {
    pub const HEAD: u8 = 0;
    pub const VAL: u8 = 1;
    pub const BEF: u8 = 2;
    pub const LEAD: u8 = 3;
    pub const LATER: u8 = 4;
    pub const LATER2: u8 = 5;
    pub const DONE: u8 = 6;
}

/// The refusals owed over `owed` in order: zero for none, else [`owed_next`] folded.
pub fn owed_digest(owed: &[Owed]) -> D32 {
    owed.iter().fold([0; 32], |o, w| owed_next(&o, w))
}

/// F_cell's digest of a reading: BLAKE3 of the fact's key, the set's id, the namespace's BLAKE3, key, seed, the
/// value's entry id, and the refusals owed ([`owed_digest`]).
pub fn fact_of(f: &Finality) -> D32 {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&h(TAG_FACT, &[]));
    for d in [&f.set_id, blake3::hash(&f.namespace).as_bytes(), &f.key, &f.seed, &f.value_id, &owed_digest(&f.refused_owed)] {
        hasher.update(d);
    }
    *hasher.finalize().as_bytes()
}

/// The proof an earlier entry at the leader carries (its class byte in M): that it is no position-0 copy of the cell
/// at its leader, or that it is one whose value's id is owed refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    /// Shorter than head and tail together.
    Short = 0,
    /// The entry stream's digest after its first H bytes is not head's.
    Prefix = 1,
    /// BLAKE3 of its last T bytes is not tail's.
    Tail = 2,
    /// Its byte H is not 0x1a.
    Field = 3,
    /// No canonical varint of 1..3 bytes of a length in 1..MAX_VALUE_LEN follows the 0x1a.
    Varint = 4,
    /// A copy carrying a value: its id owed refused.
    Copy = 5,
    /// A copy with no value field: the id of no bytes owed refused.
    Empty = 6,
}

/// An earlier entry as M holds it and the hints its two steps pop.
#[derive(Clone, Debug)]
struct Entry {
    class: Class,
    x0: u64,
    xe: u64,
    ev: u64,
    /// Where the entry's lazily taken bytes begin.
    from: u64,
    start: Vec<(&'static str, Vec<F128>)>,
    end: Vec<(&'static str, Vec<F128>)>,
}

fn inv0(x: F128) -> F128 {
    if x.is_zero() { x } else { x.inv() }
}

/// `ce_ne2`'s hints: the cell the digests differ at and the difference's inverse there (zero when they agree, so the
/// constraint refuses).
fn ne2(out: &mut Vec<(&'static str, Vec<F128>)>, a: &D32, b: &D32) {
    let ([a0, a1], [b0, b1]) = (cells(a), cells(b));
    let (sel, d) = if a0 != b0 { (0, a0 + b0) } else { (1, a1 + b1) };
    out.push(("ce_sel", vec![F128::new(sel, 0)]));
    out.push(("ce_inv", vec![inv0(d)]));
}

/// The cell of up to three bytes as the program builds it from their patterns.
fn pattern_cell(bytes: &[u8]) -> F128 {
    bytes.iter().enumerate().fold(F128::new(0, 0), |acc, (k, &b)| acc + F128::new(u64::from(b), 0) * gp(8 * k as u64))
}

/// The class of `e`'s proof an honest prover gives: a copy's own class, else the first of Short, Prefix, Tail, Field,
/// Varint that holds of it.
fn honest_class(e: &[u8], head: &[u8], tail: &[u8], seat: &[u8], ns: &[u8], key: &D32) -> Class {
    let (hl, tl, n) = (head.len(), tail.len(), e.len());
    match leader_copy_value(ns, key, seat, e) {
        Some([]) => Class::Empty,
        Some(_) => Class::Copy,
        None if n < hl + tl => Class::Short,
        None if &e[..hl] != head => Class::Prefix,
        None if &e[n - tl..] != tail => Class::Tail,
        // n > hl + tl here: an entry of exactly head and tail is the empty copy.
        None if e[hl] != 0x1a => Class::Field,
        None => Class::Varint,
    }
}

/// The hints of `e`'s two steps for a proof of `class` (the honest values; where the claim is false, the inverse of
/// zero is given as zero, so a constraint refuses it), and where its lazily taken bytes begin, from the entry's start.
/// `None` for a copy's class over bytes of no copy.
type Hints = Vec<(&'static str, Vec<F128>)>;
fn class_hints(class: Class, e: &[u8], head: &[u8], tail: &[u8], seat: &[u8], ns: &[u8], key: &D32, vid: &D32) -> Option<(Hints, Hints, usize)> {
    let (hl, tl, n) = (head.len(), tail.len(), e.len());
    let (mut start, mut end) = (vec![], vec![]);
    let lazy = match class {
        Class::Short => 0,
        Class::Prefix => {
            let mut s = Hash::tagged(TAG_ENTRY);
            s.absorb(&e[..hl.min(n)]);
            let mut t = Hash::tagged(TAG_ENTRY);
            t.absorb(head);
            ne2(&mut start, &s.finalize(), &t.finalize());
            hl
        }
        Class::Tail => {
            ne2(&mut end, blake3::hash(&e[n.saturating_sub(tl)..]).as_bytes(), blake3::hash(tail).as_bytes());
            hl
        }
        Class::Field => {
            start.push(("ce_inv", vec![inv0(gp(u64::from(*e.get(hl)?)) + gp(0x1a))]));
            hl
        }
        Class::Varint => {
            let b = n as i64 - (hl + tl) as i64;
            for m in 1..=3i64 {
                let l = b - 1 - m;
                if l <= 0 {
                    start.push(("ce_r4", vec![gp(0)]));
                } else if l > MAX_VALUE_LEN as i64 {
                    start.push(("ce_r4", vec![gp(1)]));
                } else {
                    start.push(("ce_r4", vec![gp(2)]));
                    start.push(("ce_vi", vint_hint(l as u64)));
                    let canon = varint_bytes(l as u64);
                    let (k, mu) = (canon.len() as u64, m as u64);
                    if k != mu {
                        start.push(("ce_sel", vec![F128::new(0, 0)]));
                        start.push(("ce_inv", vec![inv0(gp(k) + gp(mu))]));
                    } else {
                        let bm = pattern_cell(e.get(hl + 1..hl + 1 + m as usize)?);
                        start.push(("ce_sel", vec![F128::new(1, 0)]));
                        start.push(("ce_inv", vec![inv0(pattern_cell(&canon) + bm)]));
                    }
                }
            }
            hl
        }
        Class::Copy | Class::Empty => {
            let v = leader_copy_value(ns, key, seat, e)?;
            if v.is_empty() != (class == Class::Empty) {
                return None;
            }
            ne2(&mut end, &fact::entry_digest(v), vid);
            if v.is_empty() {
                hl
            } else {
                let m = varint_bytes(v.len() as u64).len();
                start.push(("ce_lv", vec![gp(v.len() as u64)]));
                start.push(("ce_vi", vint_hint(v.len() as u64)));
                hl + 1 + m
            }
        }
    };
    Some((start, end, lazy))
}

fn varint_bytes(v: u64) -> Vec<u8> {
    let mut out = Vec::new();
    varint(&mut out, v);
    out
}

fn vint_hint(l: u64) -> Vec<F128> {
    vec![gp(l & 127), gp((l >> 7) & 127), gp((l >> 14) & 127)]
}

fn sibling(s: &D32) -> Vec<F128> {
    vec![part(&s[..3]), part(&s[3..19]), part(&s[19..27]), part(&s[27..])]
}

fn opening_bytes(o: &Opening) -> Option<Vec<u8>> {
    let mut out = u32::try_from(o.index).ok()?.to_be_bytes().to_vec();
    let rec = |c: &Commit, out: &mut Vec<u8>| {
        out.extend_from_slice(&c.cycle_index.to_be_bytes());
        out.extend_from_slice(&c.smt_root);
        out.extend_from_slice(&c.bytes_used.to_be_bytes());
        out.extend_from_slice(&c.parent_digest);
    };
    rec(&o.commit, &mut out);
    match &o.parent {
        None => out.push(0),
        Some(p) => {
            out.push(1);
            rec(p, &mut out);
        }
    }
    Some(out)
}

/// What the program reads of one cell: M and the values the steps derive.
#[derive(Clone, Debug)]
pub struct Cell {
    pub m: Vec<u8>,
    pv: u64,
    len: u64,
    later_at: [u64; 2],
    end: u64,
    nsl: u64,
    ns_id: D32,
    key: D32,
    seed: D32,
    set: D32,
    lk: D32,
    h0: D32,
    vid: D32,
    lrh: D32,
    perm: [usize; ROUTE_LEN],
    md: Vec<D32>,
    ml: Vec<u64>,
    positions: [usize; 2],
    prefix: Hash,
    value: Vec<u8>,
    sums: Vec<(u64, u64, u8)>,
    siblings: Vec<Vec<D32>>,
    /// head's digest in the entry stream, tail's plain digest, H.
    hf: D32,
    td: D32,
    hl: u64,
    entries: Vec<Entry>,
    /// The leader's running hash and the refusals owed after each earlier entry (index 0: before any).
    rh: Vec<D32>,
    ow: Vec<D32>,
}

fn u16_len(n: usize) -> Option<[u8; 2]> {
    Some(u16::try_from(n).ok()?.to_be_bytes())
}

/// M for `r` (with its zero cell first), or `None` when the program reads no such reading: a member id of 128 bytes or
/// more, a counter of 256 or more, more than 65,535 digests in a list or entries before the leader's copy, M of 2^21
/// bytes or more.
pub fn read_bytes(r: &Reading) -> Option<Cell> {
    read_bytes_as(r, None)
}

/// M for `r` with the earlier entries' classes given (`None`: an honest prover's), their hints for those classes.
pub fn read_bytes_as(r: &Reading, classes: Option<&[Class]>) -> Option<Cell> {
    if classes.is_some_and(|c| c.len() != r.leader.before.len()) {
        return None;
    }
    if r.counters.iter().any(|&c| c >= 256) || r.members.len() != ROUTE_LEN {
        return None;
    }
    if r.members.iter().any(|(id, _)| id.is_empty() || id.len() >= 128) || r.namespace.is_empty() || r.namespace.len() > 128 {
        return None;
    }
    if r.value.is_empty() || r.value.len() > MAX_VALUE_LEN {
        return None;
    }
    // The route at the counters given, unchecked: the program checks the draws.
    let mut perm = [0, 1, 2, 3, 4];
    for (k, i) in (1..ROUTE_LEN as u32).rev().enumerate() {
        let range = u64::from(i) + 1;
        perm.swap(i as usize, (prf_word(&r.seed, i, r.counters[k]) % range) as usize);
    }
    let (ns, key) = (r.namespace.as_slice(), &r.key);
    let seat = |p: usize| r.members[perm[p]].0.as_slice();
    let mut m = vec![0u8; M_OFF as usize];
    m.push(ns.len() as u8);
    m.extend_from_slice(ns);
    m.extend_from_slice(key);
    m.extend_from_slice(&r.seed);
    m.extend(r.counters.iter().map(|&c| c as u8));
    m.extend_from_slice(&(r.value.len() as u32).to_be_bytes());
    m.extend_from_slice(&u16_len(r.leader.before.len())?);
    let pb = m.len();
    m.extend_from_slice(&0x0002u16.to_be_bytes());
    m.extend_from_slice(&3u16.to_be_bytes());
    m.extend_from_slice(&(ROUTE_LEN as u32).to_be_bytes());
    for (id, inc) in &r.members {
        m.extend_from_slice(&(id.len() as u32).to_be_bytes());
        m.extend_from_slice(id);
        m.extend_from_slice(inc);
    }
    let set = h(crate::econ_final::TAG_STORAGE_SET, &[&m[pb..]]);
    let pv = m.len() as u64;
    m.extend_from_slice(&r.value);
    // The leader's entries before its copy, each with its proof's class.
    let mut head = Vec::new();
    field_bytes(&mut head, 1, ns);
    field_bytes(&mut head, 2, key);
    let mut tail = Vec::new();
    field_bytes(&mut tail, 4, seat(0));
    let vid = fact::entry_digest(&r.value);
    let (mut entries, mut rh, mut ow) = (vec![], vec![fact::running_hash_init(ns, key)], vec![[0u8; 32]]);
    for (k, e) in r.leader.before.iter().enumerate() {
        let class = classes.map_or_else(|| honest_class(e, &head, &tail, seat(0), ns, key), |c| c[k]);
        let (start, end, lazy) = class_hints(class, e, &head, &tail, seat(0), ns, key, &vid)?;
        m.push(class as u8);
        m.extend_from_slice(&u32::try_from(e.len()).ok()?.to_be_bytes());
        let x0 = m.len() as u64;
        m.extend_from_slice(e);
        let xe = m.len() as u64;
        let ev = if class == Class::Short { xe } else { xe.checked_sub(tail.len() as u64).filter(|&v| v >= x0 + lazy as u64)? };
        entries.push(Entry { class, x0, xe, ev, from: x0 + lazy as u64, start, end });
        rh.push(fact::running_hash_next(rh.last()?, &fact::entry_digest(e)));
        let o = *ow.last()?;
        ow.push(match (class, leader_copy_value(ns, key, seat(0), e)) {
            (Class::Copy | Class::Empty, Some(v)) => owed_next(&o, &Owed::of(v)),
            _ => o,
        });
    }
    m.extend_from_slice(seat(0));
    m.extend_from_slice(&u16_len(r.leader.after.len())?);
    for d in &r.leader.after {
        m.extend_from_slice(d);
    }
    let mut siblings = vec![r.leader.committed.siblings.clone()];
    m.extend(opening_bytes(&r.leader.committed)?);
    for l in &r.later {
        m.extend(opening_bytes(&l.leader_seen)?);
        siblings.push(l.leader_seen.siblings.clone());
    }
    let mut later_at = [0; 2];
    for (k, l) in r.later.iter().enumerate() {
        later_at[k] = m.len() as u64;
        m.push(l.position as u8);
        m.extend_from_slice(seat(l.position));
        m.extend_from_slice(seat(0));
        m.extend_from_slice(ns);
        m.extend_from_slice(&u16_len(l.before.len())?);
        for d in &l.before {
            m.extend_from_slice(d);
        }
        m.extend_from_slice(&u16_len(l.after.len())?);
        for d in &l.after {
            m.extend_from_slice(d);
        }
        m.extend(opening_bytes(&l.committed)?);
        siblings.push(l.committed.siblings.clone());
    }
    let end = m.len() as u64;
    if siblings.iter().any(|s| s.len() != fact::DEPTH) || end + 512 >= 1 << 21 {
        return None;
    }
    let mut prefix = Hash::tagged(TAG_ENTRY);
    prefix.absorb(&[0x0a]);
    prefix.absorb(&varint_bytes(ns.len() as u64));
    prefix.absorb(ns);
    prefix.absorb(&[0x12, 0x20]);
    prefix.absorb(key);
    prefix.absorb(&[0x1a]);
    prefix.absorb(&varint_bytes(r.value.len() as u64));
    let leader_copy = copy_bytes(ns, key, &r.value, seat(0), 0, None);
    let h0 = fact::running_hash_init(ns, key);
    let lrh = fact::running_hash_next(rh.last()?, &fact::entry_digest(&leader_copy));
    let mut hs = Hash::tagged(TAG_ENTRY);
    hs.absorb(&head);
    let sums = (0..4)
        .map(|k| {
            let i = 4 - k as u32;
            let out = h(TAG_FY_PRF, &[&r.seed, &i.to_be_bytes(), &r.counters[k].to_be_bytes()]);
            (out[..8].iter().map(|&b| u64::from(b)).sum::<u64>(), u64::from(out[7]), 0u8)
        })
        .collect();
    Some(Cell {
        m,
        pv,
        len: r.value.len() as u64,
        later_at,
        end,
        nsl: ns.len() as u64,
        ns_id: *blake3::hash(ns).as_bytes(),
        key: *key,
        seed: r.seed,
        set,
        lk: fact::leaf_key(ns, key),
        h0,
        vid: fact::entry_digest(&r.value),
        lrh,
        perm,
        md: r.members.iter().map(|(id, _)| *blake3::hash(id).as_bytes()).collect(),
        ml: r.members.iter().map(|(id, _)| id.len() as u64).collect(),
        positions: [r.later[0].position, r.later[1].position],
        prefix,
        value: r.value.clone(),
        sums,
        siblings,
        hf: hs.finalize(),
        td: *blake3::hash(&tail).as_bytes(),
        hl: head.len() as u64,
        entries,
        rh,
        ow,
    })
}

/// The state between two steps; at a segment's end the streams have taken every value byte to the position.
#[derive(Clone, Debug)]
pub struct Image {
    pub p: u64,
    pub at: u8,
    id: Hash,
    copy: Hash,
    /// An earlier entry's stream.
    ex: Hash,
    /// The earlier entries read, and whether the next is begun.
    bd: usize,
    inside: bool,
}

impl Image {
    pub fn start() -> Self {
        Image { p: M_OFF, at: at::HEAD, id: Hash::default(), copy: Hash::default(), ex: Hash::default(), bd: 0, inside: false }
    }

    /// The state's cells (`CE_*`), the stream pointers as zero.
    pub fn cells(&self, c: Option<&Cell>) -> Vec<F128> {
        let z = F128::new(0, 0);
        let mut out = vec![z; STATE_CELLS];
        out[0] = gp(self.p);
        out[1] = gp(u64::from(self.at));
        out[2] = gp(0);
        out[3] = gp(0);
        let Some(c) = c.filter(|_| self.at != at::HEAD) else { return out };
        out[2] = gp(c.pv + c.len);
        if self.at == at::VAL || (self.at == at::BEF && self.inside) {
            out[3] = gp(self.p);
        }
        let put = |out: &mut Vec<F128>, k: usize, d: &D32| {
            let [a, b] = cells(d);
            out[k] = a;
            out[k + 1] = b;
        };
        put(&mut out, 6, &c.ns_id);
        put(&mut out, 8, &c.key);
        put(&mut out, 10, &c.seed);
        put(&mut out, 12, &c.set);
        put(&mut out, 14, &c.lk);
        put(&mut out, 16, &c.h0);
        if self.at > at::VAL {
            put(&mut out, 18, &c.vid);
        }
        if self.at > at::LEAD {
            put(&mut out, 20, &c.lrh);
        }
        for (m, d) in c.md.iter().enumerate() {
            put(&mut out, 28 + 2 * m, d);
        }
        out[22] = gp(c.nsl);
        for k in 0..ROUTE_LEN {
            out[23 + k] = gp(c.perm[k] as u64);
            out[38 + k] = gp(c.ml[k]);
        }
        if self.at == at::LATER2 {
            out[43] = gp(c.positions[0] as u64);
        } else if self.at == at::DONE {
            out[43] = gp(c.positions[1] as u64);
        }
        put(&mut out, 44, &c.hf);
        put(&mut out, 46, &c.td);
        out[48] = gp(c.hl);
        put(&mut out, 50, &c.rh[self.bd]);
        put(&mut out, 52, &c.ow[self.bd]);
        out[54] = gp((c.entries.len() - self.bd) as u64);
        out[55] = gp(self.bd as u64);
        let one = gp(0);
        out[56..60].copy_from_slice(&[one; 4]);
        if self.inside {
            let e = &c.entries[self.bd];
            out[56] = gp(e.xe);
            out[57] = gp(e.ev);
            out[58] = gp(e.class as u64);
            if matches!(e.class, Class::Copy | Class::Empty) {
                out[59] = z;
                // CE_HD: the copy's value's head cell, read at the entry's start where the value begins.
                out[60] = Owed::of(&c.m[e.from as usize..e.ev as usize]).head_cell();
            }
        }
        out
    }

    pub fn digest(&self) -> D32 {
        self.digest_of(None)
    }

    fn digest_of(&self, c: Option<&Cell>) -> D32 {
        let mut hasher = blake3::Hasher::new();
        hasher.update(&h(TAG_STATE, &[]));
        let bytes = |x: &F128| {
            let mut b = [0u8; 16];
            b[..8].copy_from_slice(&x.c0.to_le_bytes());
            b[8..].copy_from_slice(&x.c1.to_le_bytes());
            b
        };
        for x in self.cells(c) {
            hasher.update(&bytes(&x));
        }
        for x in stream_cells(&self.id).iter().chain(stream_cells(&self.copy).iter()).chain(stream_cells(&self.ex).iter()) {
            hasher.update(&bytes(x));
        }
        *hasher.finalize().as_bytes()
    }

    /// The program's next step over the cell, a value step taking bytes up to `limit` at most; `None` at the end.
    fn step(&mut self, c: &Cell, limit: u64, w: Option<&mut Streams>) -> Option<u64> {
        let mut out: Vec<(&str, Vec<F128>)> = Vec::new();
        let op = match self.at {
            at::DONE => return None,
            at::HEAD => {
                out.push(("ce_vi", vint_hint(c.nsl)));
                out.push(("ce_vi", vint_hint(c.len)));
                for (k, &(sum, last, _)) in c.sums.iter().enumerate() {
                    let range = 5 - k as u64;
                    let (j, t) = match range {
                        5 | 3 => (sum % range, sum / range),
                        _ => (last % range, last / range),
                    };
                    out.push(("ce_jt", vec![gp(j), gp(t)]));
                    if range == 5 || range == 3 {
                        out.push(("ce_inv", vec![(gp(sum) + gp(0)).inv()]));
                    }
                }
                self.p = c.pv;
                self.at = at::VAL;
                self.id = Hash::tagged(TAG_ENTRY);
                self.copy = c.prefix.clone();
                0
            }
            at::VAL => {
                let end = c.pv + c.len;
                let q = end.min(limit.max(self.p + 1));
                out.push(("ce_q", vec![gp(q)]));
                let bytes = &c.value[(self.p - c.pv) as usize..(q - c.pv) as usize];
                self.id.absorb(bytes);
                self.copy.absorb(bytes);
                self.p = q;
                if q == end {
                    self.id = Hash::default();
                    self.at = if c.entries.is_empty() { at::LEAD } else { at::BEF };
                }
                1
            }
            at::BEF if !self.inside => {
                let e = &c.entries[self.bd];
                out.extend(e.start.iter().cloned());
                if e.class == Class::Short {
                    self.next_entry(c);
                } else {
                    self.ex = Hash::tagged(TAG_ENTRY);
                    self.ex.absorb(&c.m[e.x0 as usize..e.from as usize]);
                    self.id = if matches!(e.class, Class::Copy | Class::Empty) { Hash::tagged(TAG_ENTRY) } else { Hash::default() };
                    self.p = e.from;
                    self.inside = true;
                }
                2
            }
            at::BEF => {
                let e = &c.entries[self.bd];
                let q = e.ev.min(limit.max(self.p + 1));
                out.push(("ce_q", vec![gp(q)]));
                let bytes = &c.m[self.p as usize..q as usize];
                self.ex.absorb(bytes);
                if matches!(e.class, Class::Copy | Class::Empty) {
                    self.id.absorb(bytes);
                }
                self.p = q;
                if q == e.ev {
                    out.extend(e.end.iter().cloned());
                    self.next_entry(c);
                }
                3
            }
            at::LEAD => {
                for s in &c.siblings[..3] {
                    for x in s {
                        out.push(("fo_sibling", sibling(x)));
                    }
                }
                self.p = c.later_at[0];
                self.at = at::LATER;
                4
            }
            _ => {
                let k = usize::from(self.at - at::LATER);
                let l0 = c.ml[c.perm[0]];
                let k1 = varint_bytes(c.nsl).len() as u64;
                let index = c.entries.len() as u64 + 1;
                let rec = 72 + l0 + k1 + c.nsl + varint_bytes(index).len() as u64;
                out.push(("ce_vi", vint_hint(c.nsl)));
                out.push(("ce_vi", vint_hint(index)));
                out.push(("ce_vi", vint_hint(rec)));
                out.push(("ce_vi", vint_hint(rec + 1 + varint_bytes(rec).len() as u64)));
                for x in &c.siblings[3 + k] {
                    out.push(("fo_sibling", sibling(x)));
                }
                self.p = if k == 0 { c.later_at[1] } else { c.end };
                self.at += 1;
                5
            }
        };
        if let Some(w) = w {
            w.push("ce_op", vec![gp(op)]);
            for (name, entry) in out {
                w.push(name, entry);
            }
        }
        Some(self.p)
    }

    /// An earlier entry read to its end: the next, or the leader's link.
    fn next_entry(&mut self, c: &Cell) {
        self.p = c.entries[self.bd].xe;
        self.bd += 1;
        self.inside = false;
        self.ex = Hash::default();
        self.id = Hash::default();
        self.at = if self.bd == c.entries.len() { at::LEAD } else { at::BEF };
    }
}

/// One segment of a plan: the state it starts from, its steps (each the position it ends at), the state after them.
#[derive(Clone, Debug)]
pub struct Segment {
    pub from: Image,
    pub steps: Vec<u64>,
    pub to: Image,
}

/// The cell's read in segments: the head and value bytes, the leader's link alone, the two later links together.
#[derive(Clone, Debug)]
pub struct Plan {
    pub cell: Cell,
    pub segments: Vec<Segment>,
}

impl Plan {
    pub fn new(cell: Cell, budget: u64) -> Plan {
        let mut s = Image::start();
        let mut segments = Vec::new();
        while s.at != at::DONE {
            let from = s.clone();
            let mut steps = Vec::new();
            match s.at {
                at::HEAD | at::VAL | at::BEF => {
                    let mut load = 0;
                    loop {
                        let p = s.p;
                        let (was, inside) = (s.at, s.inside);
                        let to = s.step(&cell, p + budget.saturating_sub(load).max(1), None).expect("a step");
                        steps.push(to);
                        if was == at::VAL || was == at::BEF {
                            load += to - p;
                        }
                        if was == at::BEF && (!inside || !s.inside) {
                            load += ENTRY_LOAD;
                        }
                        if !(s.at == at::VAL || s.at == at::BEF) || load >= budget {
                            break;
                        }
                    }
                }
                at::LEAD => steps.push(s.step(&cell, 0, None).expect("the leader's step")),
                _ => {
                    steps.push(s.step(&cell, 0, None).expect("a later step"));
                    steps.push(s.step(&cell, 0, None).expect("a later step"));
                }
            }
            segments.push(Segment { from, steps, to: s.clone() });
        }
        Plan { cell, segments }
    }

    pub fn planned(r: &Reading) -> Option<Plan> {
        Some(Plan::new(read_bytes(r)?, SEGMENT_BYTES))
    }

    /// The plan of `r` with its earlier entries' proofs of `classes` (a prover's claim, true or not).
    pub fn planned_as(r: &Reading, classes: &[Class]) -> Option<Plan> {
        Some(Plan::new(read_bytes_as(r, Some(classes))?, SEGMENT_BYTES))
    }

    /// The classes of the earlier entries' proofs, in arrival order.
    pub fn classes(&self) -> Vec<Class> {
        self.cell.entries.iter().map(|e| e.class).collect()
    }

    /// F_cell's digest: BLAKE3 of the fact's key, the set's id, the namespace's, key, seed, the value's entry id, and
    /// the refusals owed (zero for none), as [`fact_of`] states it of the reference's reading.
    pub fn fact(&self) -> D32 {
        let c = &self.cell;
        let mut hasher = blake3::Hasher::new();
        hasher.update(&h(TAG_FACT, &[]));
        for d in [&c.set, &c.ns_id, &c.key, &c.seed, &c.vid, c.ow.last().expect("the refusals owed")] {
            hasher.update(d);
        }
        *hasher.finalize().as_bytes()
    }

    /// The digests segment `k` starts from and ends at.
    pub fn digests(&self, k: usize) -> (D32, D32) {
        let seg = &self.segments[k];
        let from = if k == 0 { Image::start().digest() } else { seg.from.digest_of(Some(&self.cell)) };
        let to = if k + 1 == self.segments.len() { self.fact() } else { seg.to.digest_of(Some(&self.cell)) };
        (from, to)
    }

    /// The hints of segment `k`, as `ce_segment` pops them.
    pub fn hints(&self, k: usize, w: &mut Streams) {
        let seg = &self.segments[k];
        let c = &self.cell;
        let (first, last) = (k == 0, k + 1 == self.segments.len());
        let one = |v: F128| vec![v];
        let bit = |x: bool| F128::new(u64::from(x), 0);
        let c0 = seg.from.p / 16 - 1;
        let c1 = (seg.to.p + 128) / 16 + 2;
        let nch = (c1 - c0).div_ceil(16);
        let mut src = vec![F128::new(0, 0); (16 * nch) as usize];
        let lo = (16 * c0) as usize;
        if lo < c.m.len() {
            let hi = c.m.len().min(lo + 16 * src.len());
            for (i, v) in byte_cells(&c.m[lo..hi]).into_iter().enumerate() {
                src[i] = v;
            }
        }
        w.push("ce_first", one(bit(first)));
        w.push("ce_last", one(bit(last)));
        w.push("ce_c0", one(gp(c0)));
        w.push("ce_nch", one(gp(nch)));
        w.push("ce_steps", one(gp(seg.steps.len() as u64)));
        for sixteen in src.chunks(16) {
            w.push("ce_src", sixteen.to_vec());
        }
        if !first {
            w.push("ce_s0", seg.from.cells(Some(c)));
            w.push("ce_si", stream_cells(&seg.from.id));
            w.push("ce_sc", stream_cells(&seg.from.copy));
            w.push("ce_sx", stream_cells(&seg.from.ex));
        }
        let mut s = seg.from.clone();
        for &to in &seg.steps {
            let taken = s.step(c, to, Some(w)).expect("the plan's step");
            assert_eq!(taken, to);
        }
    }
}

/// A segment's statement cells: 42, 0, the digest it starts from, the digest it ends at or, the last, F_cell, first,
/// last.
pub fn statement(first: bool, last: bool, from: &D32, to: &D32) -> [F128; 8] {
    let bit = |x: bool| F128::new(u64::from(x), 0);
    let ([i0, i1], [o0, o1]) = (cells(from), cells(to));
    [F128::new(42, 0), F128::new(0, 0), i0, i1, o0, o1, bit(first), bit(last)]
}
