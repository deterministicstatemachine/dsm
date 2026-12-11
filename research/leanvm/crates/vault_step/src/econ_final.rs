//! Core's Final reading of an economic root cell, as the receiving endpoint reads the head it is given.
//!
//! No proof states this reading: the recursive proof proves the validity of a register's progression, and which claim
//! DSM accepted at the head is the endpoint's own reading of the head's cell, from the seats it reads itself, under
//! DSM's existing rules (the vault model, SoFi Amendments S39 and S41). The merge names the claim registered for the
//! step; [`head_accepted`] is the endpoint's check that the cell holds that claim Final.
//!
//! Core reads a root cell with `economic::register::read_root_cell`, which is `route_chain::evaluate` over the
//! recognizer `claim_at` (a registered claim that decodes, verifies and names the cell's key). The value holding the
//! cell is the first recognized position-0 copy in the leader's log, once a ByteCommit of the leader's commits its
//! record (`leader_link`). It is Final with two further valid links (`valid_links`): copies at two later route
//! positions, each carrying the leader's record as its first slot, each committed by its own seat's ByteCommit, and
//! each seat's own view of the leader's ByteCommit covering the leader's record (`leader_seen_at`).
//!
//! The route is Core's: `position_seed(G, DevID, q, ρ_{q−1})` seeds the Fisher-Yates order of the pinned set
//! (`sofi::fisher_yates::permute`, `route_chain::Route::of`). ρ_{q−1} is the root the parent carry proved, so a
//! reading under any other parent's route is no reading here: this is where a fork from another parent is excluded.
//!
//! What this relation proves of Core's predicate, and what it refuses rather than prove (each a liveness limit,
//! never an acceptance with fewer checks):
//! - the leader's copy is the first entry the leader holds at the cell (index 1), so nothing earlier at the leader
//!   needs to be shown unrecognized; a cell whose leader holds anything before it is refused;
//! - every ByteCommit opens the cell at the very entry it is used for (its latest entry at the cell is that copy);
//!   a later entry at the same seat and cell is refused;
//! - each Fisher-Yates draw is accepted at counter 0 (refused only when that word is below the bound's threshold,
//!   which for five members is the word 0);
//! - the claimant's signature, part of recognition, is returned as owed: (key, sign digest, signature).
use crate::econ::{self, Refused};
use crate::fact::{self, Commit};
use crate::reference::{D32, h};

pub const TAG_POSITION_SEED: &[u8] = b"DSM/economic/position-seed/v1";
pub const TAG_ROOT_KEY: &[u8] = b"DSM/trader-economic-root-register-key/v1";
pub const TAG_FY_PRF: &[u8] = b"DSM/sofi/fy-prf/v1";
pub const TAG_STORAGE_SET: &[u8] = b"DSM/storage-set";
/// The economic root register's namespace at a member: the key domain's own bytes.
pub const NAMESPACE: &[u8] = TAG_ROOT_KEY;
pub const ROUTE_LEN: usize = 5;
const CLASS_STORAGE_SET: u16 = 0x0002;
const STORAGE_SET_SCHEMA: u16 = 3;

type Checked<T> = Result<T, Refused>;

fn require(holds: bool, what: &'static str) -> Checked<()> {
    if holds { Ok(()) } else { Err(Refused(what)) }
}

/// `ccb::storage_set_id`: `H(DSM/storage-set, envelope ‖ u32be(n) ‖ (u32be(len) ‖ id ‖ incarnation)*)` over the
/// members in ascending id order.
pub fn set_id(members: &[(Vec<u8>, D32)]) -> D32 {
    let mut body = Vec::new();
    body.extend_from_slice(&CLASS_STORAGE_SET.to_be_bytes());
    body.extend_from_slice(&STORAGE_SET_SCHEMA.to_be_bytes());
    body.extend_from_slice(&(members.len() as u32).to_be_bytes());
    for (id, incarnation) in members {
        body.extend_from_slice(&(id.len() as u32).to_be_bytes());
        body.extend_from_slice(id);
        body.extend_from_slice(incarnation);
    }
    h(TAG_STORAGE_SET, &[&body])
}

/// `economic_root_register_key(G, DevID, q)`.
pub fn root_key(genesis: &D32, device: &D32, position: u64) -> D32 {
    h(TAG_ROOT_KEY, &[genesis, device, &position.to_be_bytes()])
}

/// `position_seed(G, DevID, q, ρ_{q−1})`.
pub fn position_seed(genesis: &D32, device: &D32, position: u64, parent_root: &D32) -> D32 {
    h(TAG_POSITION_SEED, &[genesis, device, &position.to_be_bytes(), parent_root])
}

/// `prf_word(s, i, 0)`: the first 8 bytes of `H(DSM/sofi/fy-prf/v1, s ‖ u32be(i) ‖ u32be(0))`, big-endian.
pub fn prf_word(seed: &D32, index: u32) -> u64 {
    let out = h(TAG_FY_PRF, &[seed, &index.to_be_bytes(), &0u32.to_be_bytes()]);
    u64::from_be_bytes(out[..8].try_into().expect("eight bytes"))
}

/// The draws `j_i` for `i` = 4, 3, 2, 1, each at counter 0.
pub fn draws(seed: &D32) -> Checked<[usize; 4]> {
    let mut out = [0usize; 4];
    for (k, i) in (1..ROUTE_LEN as u32).rev().enumerate() {
        let range = u64::from(i) + 1;
        let threshold = u64::MAX.wrapping_sub(range).wrapping_add(1) % range;
        let w = prf_word(seed, i);
        require(w >= threshold, "a route draw is rejected at counter 0")?;
        out[k] = (w % range) as usize;
    }
    Ok(out)
}

/// `Route::of`: the five member ids, sorted ascending, permuted by the draws. Returns the route as indices into the
/// sorted ids.
pub fn route(seed: &D32) -> Checked<[usize; ROUTE_LEN]> {
    let mut perm = [0, 1, 2, 3, 4];
    for (k, i) in (1..ROUTE_LEN).rev().enumerate() {
        perm.swap(i, draws(seed)?[k]);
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
    out.push(number << 3 | 2);
    varint(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

/// A seat's arrival record at the cell (`ArrivalRecordV1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    pub member_id: Vec<u8>,
    pub index: u64,
    pub running_hash: D32,
}

/// `RouteEntry::encode` of the cell's copy at `position`: the leader's carries no slot, every later copy the
/// leader's record alone (SoFi Amendment S42).
pub fn entry(key: &D32, claim: &[u8], seat: &[u8], position: usize, leader: Option<&Record>) -> Vec<u8> {
    let mut out = Vec::new();
    field_bytes(&mut out, 1, NAMESPACE);
    field_bytes(&mut out, 2, key);
    field_bytes(&mut out, 3, claim);
    field_bytes(&mut out, 4, seat);
    if position != 0 {
        out.push(5 << 3);
        varint(&mut out, position as u64);
    }
    if let Some(r) = leader {
        let mut record = Vec::new();
        field_bytes(&mut record, 1, &r.member_id);
        field_bytes(&mut record, 2, NAMESPACE);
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

/// A ByteCommit used for the reading, with the member's previous one (`None` at cycle 1), and its opening of the
/// cell: the leaf `(index, running hash)` and its 256 siblings, deepest first.
#[derive(Clone, Debug)]
pub struct Opening {
    pub commit: Commit,
    pub parent: Option<Commit>,
    pub index: u64,
    pub running_hash: D32,
    pub siblings: Vec<D32>,
}

impl Opening {
    /// `CommittedAt::commits(record, log)`, for a record at the entry the opening is at: the chain link holds, the
    /// member is the record's, and the proof folds the cell's leaf at exactly the record to the ByteCommit's root.
    fn commits(&self, key: &D32, record: &Record) -> Checked<()> {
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
        require(self.index >= 1 && self.siblings.len() == fact::DEPTH, "a cell proof is malformed")?;
        require(
            self.index == record.index && self.running_hash == record.running_hash,
            "a ByteCommit opens the cell past the entry it is used for",
        )?;
        let leaf_key = fact::leaf_key(NAMESPACE, key);
        let leaf = fact::smt_leaf(&fact::leaf_value(self.index, &self.running_hash));
        require(fact::fold(&leaf_key, leaf, &self.siblings) == self.commit.smt_root, "a cell proof does not fold to its ByteCommit")
    }
}

/// One later seat's link: its route position, the running hash before its copy and the copy's index there, its own
/// ByteCommit, and its view of the leader's.
#[derive(Clone, Debug)]
pub struct Later {
    pub position: usize,
    pub index: u64,
    pub before: D32,
    pub committed: Opening,
    pub leader_seen: Opening,
}

/// The reads an endpoint holds of one position's cell: the pinned set, and what each seat it read returned.
#[derive(Clone, Debug)]
pub struct Reading {
    /// The pinned set, ascending by member id.
    pub members: Vec<(Vec<u8>, D32)>,
    pub genesis: D32,
    pub device: D32,
    pub position: u64,
    /// ρ_{q−1}, from the parent carry.
    pub parent_root: D32,
    /// The claim envelope, as it arrived.
    pub claim: Vec<u8>,
    pub leader: Opening,
    pub later: [Later; 2],
}

/// What a Final reading establishes, for the merge.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finality {
    pub set_id: D32,
    pub key: D32,
    /// The claim's id at the cell: its entry digest, `a_q`.
    pub claim_id: D32,
    pub claim: econ::Claim,
    /// Owed: the claimant's signature of `claim.sign_digest` under `claim.key`.
    pub signature: Vec<u8>,
}

/// Whether Core reads the claim Final at its root cell under the route the parent root seeds.
pub fn reading(r: &Reading) -> Checked<Finality> {
    require(r.members.len() == ROUTE_LEN, "the set is not five members")?;
    require(r.members.windows(2).all(|w| w[0].0 < w[1].0), "the set is not in ascending member order")?;
    let (claim, signature) = econ::claim(&r.claim)?;
    let key = root_key(&r.genesis, &r.device, r.position);
    require(
        root_key(&claim.genesis, &claim.device, claim.position) == key,
        "the claim does not name the cell",
    )?;
    let seats = route(&position_seed(&r.genesis, &r.device, r.position, &r.parent_root))?;
    let seat = |p: usize| r.members[seats[p]].0.as_slice();

    // The leader link: the first entry the leader holds at the cell.
    let leader_entry = entry(&key, &r.claim, seat(0), 0, None);
    let h1 = fact::running_hash_next(&fact::running_hash_init(NAMESPACE, &key), &fact::entry_digest(&leader_entry));
    let leader = Record { member_id: seat(0).to_vec(), index: 1, running_hash: h1 };
    r.leader.commits(&key, &leader)?;

    // Two further links, at two later route positions.
    require(
        r.later[0].position >= 1 && r.later[0].position < r.later[1].position && r.later[1].position < ROUTE_LEN,
        "the later links are not at two later route positions",
    )?;
    for l in &r.later {
        require(l.leader_seen.commit.member_id == seat(0), "a seat's view of the leader is not the leader's")?;
        l.leader_seen.commits(&key, &leader)?;
        let copy = entry(&key, &r.claim, seat(l.position), l.position, Some(&leader));
        let at = Record {
            member_id: seat(l.position).to_vec(),
            index: l.index,
            running_hash: fact::running_hash_next(&l.before, &fact::entry_digest(&copy)),
        };
        require(
            l.index > 1 || l.before == fact::running_hash_init(NAMESPACE, &key),
            "a copy at index 1 does not follow the cell's initial hash",
        )?;
        l.committed.commits(&key, &at)?;
    }
    Ok(Finality {
        set_id: set_id(&r.members),
        key,
        claim_id: claim.entry_digest,
        claim,
        signature: signature.to_vec(),
    })
}

/// What a receiving endpoint is given of a register's head: the carry's register, position, the root it extends and
/// the claim it names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Head {
    pub storage_set_id: D32,
    pub genesis: D32,
    pub device: D32,
    pub position: u64,
    /// ρ_{q−1}: the root the head's step extends, which seeds the head cell's route.
    pub root_prev: D32,
    /// `a_q`: the entry digest of the claim the carry names.
    pub claim_id: D32,
}

/// The endpoint's check of a head, under DSM's existing rule: Core's reading of the head's cell `K_root(G, DevID, q)`,
/// on the route `ρ_{q−1}` seeds over the pinned set, from the seats the endpoint read itself, holds the claim the
/// carry names, Final. One cell, read now: nothing before the head is read.
pub fn head_accepted(head: &Head, reads: &Reading) -> Checked<Finality> {
    require(
        (reads.genesis, reads.device, reads.position, reads.parent_root)
            == (head.genesis, head.device, head.position, head.root_prev),
        "the reads are not of the head's cell",
    )?;
    let fin = reading(reads)?;
    require(fin.set_id == head.storage_set_id, "the set read is not the register's pinned set")?;
    require(fin.claim_id == head.claim_id, "the cell holds another claim than the carry names")?;
    Ok(fin)
}

/// The vector's reading at `q` ("q2" or "q3"), with the two later seats at `positions`.
pub fn vector_reading(fields: &std::collections::BTreeMap<&str, &[u8]>, q: &str, positions: [usize; 2]) -> Option<Reading> {
    let get = |name: &str| fields.get(name).copied();
    let d = |name: &str| -> Option<D32> { get(name)?.try_into().ok() };
    let u = |name: &str| -> Option<u64> { Some(u64::from_be_bytes(get(name)?.try_into().ok()?)) };
    let commit = |p: &str| -> Option<Commit> {
        Some(Commit {
            member_id: get(&format!("{p}_member"))?.to_vec(),
            cycle_index: u(&format!("{p}_cycle"))?,
            smt_root: d(&format!("{p}_smt_root"))?,
            bytes_used: u(&format!("{p}_bytes_used"))?,
            parent_digest: d(&format!("{p}_parent_digest"))?,
        })
    };
    // The proof bytes: key, 1, value, u32le(256), the siblings.
    let opening = |commit: Commit, seat: usize| -> Option<Opening> {
        let proof = get(&format!("{q}_seat{seat}_proof_smt"))?;
        let siblings = proof.get(69..)?.chunks(32).map(|c| c.try_into().ok()).collect::<Option<Vec<D32>>>()?;
        Some(Opening {
            commit,
            parent: None,
            index: u(&format!("{q}_seat{seat}_proof_index"))?,
            running_hash: d(&format!("{q}_seat{seat}_proof_running_hash"))?,
            siblings,
        })
    };
    let mut members: Vec<(Vec<u8>, D32)> = (0..ROUTE_LEN)
        .map(|i| Some((get(&format!("set_member_{i}"))?.to_vec(), d(&format!("set_incarnation_{i}"))?)))
        .collect::<Option<_>>()?;
    members.sort();
    let key = d(&format!("{q}_key"))?;
    let init = fact::running_hash_init(NAMESPACE, &key);
    let later = |p: usize| -> Option<Later> {
        Some(Later {
            position: p,
            index: 1,
            before: init,
            committed: opening(commit(&format!("{q}_seat{p}_commit"))?, p)?,
            leader_seen: opening(commit(&format!("{q}_seat{p}_leader_seen"))?, 0)?,
        })
    };
    Some(Reading {
        members,
        genesis: d("genesis")?,
        device: d("device")?,
        position: u(&format!("{q}_position"))?,
        parent_root: d(&format!("{q}_parent_root"))?,
        claim: get(&format!("{q}_claim"))?.to_vec(),
        leader: opening(commit(&format!("{q}_seat0_commit"))?, 0)?,
        later: [later(positions[0])?, later(positions[1])?],
    })
}
