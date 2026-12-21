// SPDX-License-Identifier: MIT OR Apache-2.0

//! What the benchmark counts per payment: every request this device sends a storage member and every local read of a
//! position's state, each split into the native flow and the proof path, and each positioned read into the current or
//! parent position and anything older (with the site that read it).
//!
//! The proof path is the econ-proof prover thread: while it runs a job, its reads (local reads on the thread itself,
//! member requests in the futures it drives with `block_on`) are the proof path's. Every other read is the native
//! flow's. Counters only grow; a payment's counts are the difference of two snapshots, which holds because the
//! benchmark sends one payment at a time.
//!
//! Nothing here reads a clock: durations come from the log's own stamps on the host.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

thread_local! {
    /// How many proof-path scopes this thread is in: above zero, its reads are the proof path's.
    static PROOF_DEPTH: Cell<u32> = const { Cell::new(0) };
    /// The position the innermost proof-path scope's job works on: what the proof path's reads of this device's own
    /// positions are measured against.
    static JOB_POSITION: Cell<u64> = const { Cell::new(0) };
}

/// The path a read belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Path {
    Native = 0,
    Proof = 1,
}

/// What a member request was, from its URL.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NodeKind {
    Cell = 0,
    Object = 1,
    Index = 2,
    Inbox = 3,
    Other = 4,
}

const KINDS: usize = 5;

/// Where a positioned local read falls against the position being worked on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Age {
    CurrentOrParent = 0,
    Older = 1,
    /// A read by content address (an object's own bytes), which names no position.
    ByAddress = 2,
}

const AGES: usize = 3;

static NODE: [[AtomicU64; KINDS]; 2] = [
    [
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicU64::new(0),
    ],
    [
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicU64::new(0),
        AtomicU64::new(0),
    ],
];
static LOCAL: [[AtomicU64; AGES]; 2] = [
    [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)],
    [AtomicU64::new(0), AtomicU64::new(0), AtomicU64::new(0)],
];
/// Core's own count of a peer check's routed reads (`[A14]`): one per position read past the state kept of the peer.
static ROUTED_READS: AtomicU64 = AtomicU64::new(0);
static REGISTER_PROBES: AtomicU64 = AtomicU64::new(0);
/// The highest economic position this device has admitted: what the native flow's reads of the device's own positions
/// are measured against. Taken from the client database at the first such read in the process (`HEAD_KNOWN`), then
/// moved by each admission the benchmark sees ([`own_head`]).
static OWN_HEAD: AtomicU64 = AtomicU64::new(0);
/// The admitted head the client database held at the first native read of the device's own positions.
static DB_HEAD: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
/// The site an own read is counted under when the admitted head could not be read: older, and visible as such.
const HEAD_UNREAD: &str = "meter::native_head: the admitted head could not be read";
/// Each older read's site, per path.
static OLDER_SITES: Mutex<[BTreeMap<&'static str, u64>; 2]> =
    Mutex::new([BTreeMap::new(), BTreeMap::new()]);

/// The path the calling thread's reads belong to now.
pub fn path() -> Path {
    if PROOF_DEPTH.with(Cell::get) > 0 {
        Path::Proof
    } else {
        Path::Native
    }
}

/// While the returned guard lives, this thread's reads are the proof path's, and its reads of the device's own
/// positions are measured against `job_position`, the position its job works on.
pub fn proof_scope(job_position: u64) -> ProofScope {
    PROOF_DEPTH.with(|d| d.set(d.get() + 1));
    let outer = JOB_POSITION.with(|j| j.replace(job_position));
    ProofScope { outer }
}

pub struct ProofScope {
    outer: u64,
}

impl Drop for ProofScope {
    fn drop(&mut self) {
        PROOF_DEPTH.with(|d| d.set(d.get().saturating_sub(1)));
        JOB_POSITION.with(|j| j.set(self.outer));
    }
}

/// The device admitted `position`: later reads of its own positions are measured against it.
pub fn own_head(position: u64) {
    OWN_HEAD.fetch_max(position, Ordering::SeqCst);
}

/// The admitted head the native flow's reads are measured against: read from the client database the first time
/// (its own query, never a metered read), so reads before this process's first admission are not all current; then
/// moved by each admission the benchmark sees. Err when the database could not be read.
fn native_head() -> Result<u64, String> {
    let db = match DB_HEAD.get() {
        Some(head) => *head,
        None => {
            let admitted = crate::storage::client_db::economic_lineage::get_admitted()
                .map_err(|e| e.to_string())?;
            *DB_HEAD.get_or_init(|| admitted.map_or(0, |a| a.economic_position()))
        }
    };
    Ok(db.max(OWN_HEAD.load(Ordering::SeqCst)))
}

/// One request this device sent a storage member, as its log line names it (`METHOD URL`).
pub fn node_request(what: &str) {
    let kind = if what.contains("/api/v2/immutable") {
        NodeKind::Object
    } else if what.contains("/api/v2/index") {
        NodeKind::Index
    } else if what.contains("/api/v2/cell") || what.contains("/api/v2/bytecommit") {
        NodeKind::Cell
    } else if what.contains("/api/v2/b0x")
        || what.contains("(inbox)")
        || what.contains("(doorbell)")
    {
        NodeKind::Inbox
    } else {
        NodeKind::Other
    };
    NODE[path() as usize][kind as usize].fetch_add(1, Ordering::SeqCst);
}

/// A local read of this device's own state at `position`.
///
/// - On the proof path, against the job's position `q`: `q` and `q - 1` are current or parent.
/// - On the native path, against the admitted head `h`: the position being admitted is `h + 1` and its parent `h`, so
///   `h` and anything above it are current or parent, and `h - 1` (the grandparent while `h + 1` is admitted) is
///   older.
pub fn own_read(position: u64, site: &'static str) {
    match path() {
        Path::Proof => positioned(
            position.saturating_add(1) >= JOB_POSITION.with(Cell::get),
            site,
        ),
        Path::Native => match native_head() {
            Ok(head) => positioned(position >= head, site),
            Err(e) => {
                log::error!("[econ-proof] the admitted head for the read counters: {e}; the read is counted older");
                older(HEAD_UNREAD)
            }
        },
    }
}

/// A local read of a peer's kept state: the row read is at `read`, for a check of the peer's step at `checked`.
pub fn peer_read(read: u64, checked: u64, site: &'static str) {
    positioned(read.saturating_add(1) >= checked, site);
}

/// A local read by content address.
pub fn addressed_read() {
    LOCAL[path() as usize][Age::ByAddress as usize].fetch_add(1, Ordering::SeqCst);
}

fn positioned(current_or_parent: bool, site: &'static str) {
    if current_or_parent {
        LOCAL[path() as usize][Age::CurrentOrParent as usize].fetch_add(1, Ordering::SeqCst);
    } else {
        older(site);
    }
}

/// An older read (or one whose age could not be told), counted with its site.
fn older(site: &'static str) {
    let p = path() as usize;
    LOCAL[p][Age::Older as usize].fetch_add(1, Ordering::SeqCst);
    let mut sites = sites_held();
    *sites[p].entry(site).or_insert(0) += 1;
}

/// The older-read sites, held: a poisoned lock still holds counts that only grow.
fn sites_held() -> std::sync::MutexGuard<'static, [BTreeMap<&'static str, u64>; 2]> {
    match OLDER_SITES.lock() {
        Ok(held) => held,
        Err(poisoned) => poisoned.into_inner(),
    }
}

/// Core's cost line for one peer check (`[A14]`).
pub fn peer_check(register_probes: u64, routed_reads: u64) {
    REGISTER_PROBES.fetch_add(register_probes, Ordering::SeqCst);
    ROUTED_READS.fetch_add(routed_reads, Ordering::SeqCst);
}

/// Every counter at one moment.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Snapshot {
    pub node: [[u64; KINDS]; 2],
    pub local: [[u64; AGES]; 2],
    pub routed_reads: u64,
    pub register_probes: u64,
    pub older_sites: [BTreeMap<&'static str, u64>; 2],
}

pub fn snapshot() -> Snapshot {
    let load = |a: &AtomicU64| a.load(Ordering::SeqCst);
    let sites = sites_held().clone();
    Snapshot {
        node: [NODE[0].each_ref().map(load), NODE[1].each_ref().map(load)],
        local: [LOCAL[0].each_ref().map(load), LOCAL[1].each_ref().map(load)],
        routed_reads: load(&ROUTED_READS),
        register_probes: load(&REGISTER_PROBES),
        older_sites: sites,
    }
}

impl Snapshot {
    /// What was counted between `earlier` and this snapshot.
    pub fn since(&self, earlier: &Snapshot) -> Snapshot {
        let mut out = self.clone();
        for p in 0..2 {
            for k in 0..KINDS {
                out.node[p][k] = self.node[p][k].saturating_sub(earlier.node[p][k]);
            }
            for a in 0..AGES {
                out.local[p][a] = self.local[p][a].saturating_sub(earlier.local[p][a]);
            }
            out.older_sites[p] = self.older_sites[p]
                .iter()
                .filter_map(|(site, n)| {
                    let before: u64 = earlier.older_sites[p].get(site).copied().into_iter().sum();
                    (*n > before).then_some((*site, n - before))
                })
                .collect();
        }
        out.routed_reads = self.routed_reads.saturating_sub(earlier.routed_reads);
        out.register_probes = self.register_probes.saturating_sub(earlier.register_probes);
        out
    }

    pub fn node_total(&self, path: Path) -> u64 {
        self.node[path as usize].iter().sum()
    }

    /// `kind:count` for each kind of member request on `path`.
    pub fn node_text(&self, path: Path) -> String {
        ["cell", "object", "index", "inbox", "other"]
            .iter()
            .zip(self.node[path as usize])
            .map(|(name, n)| format!("{name}:{n}"))
            .collect::<Vec<_>>()
            .join(",")
    }

    pub fn local_count(&self, path: Path, age: Age) -> u64 {
        self.local[path as usize][age as usize]
    }

    /// `site:count` for each older read on `path`.
    pub fn older_text(&self, path: Path) -> String {
        self.older_sites[path as usize]
            .iter()
            .map(|(site, n)| format!("{site}:{n}"))
            .collect::<Vec<_>>()
            .join(",")
    }
}
