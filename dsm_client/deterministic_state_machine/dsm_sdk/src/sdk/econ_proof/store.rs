// SPDX-License-Identifier: MIT OR Apache-2.0

//! The prover's own store, beside the wallet's database and apart from it (`econ_proof.db` in the app's storage
//! directory): this device's latest carries and its history witness for the next merge, which positions have had a
//! job, and one metrics row per job. Every later carry of this device rests on the carries kept here. The rows are
//! also appended to `econ_metrics.tsv` there, which the host pulls with
//! `adb exec-out run-as <package> cat files/...`.
//!
//! One store per device ([`Files::of_this_device`]): a file of the device's own beside its database, so test devices
//! sharing one process never read each other's carries. Native acceptance never consults it.

use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use rusqlite::{params, Connection, OptionalExtension};

use super::engine::StageRecord;
use super::meter::{Age, Path as ReadPath, Snapshot};

pub const DB_FILE: &str = "econ_proof.db";
pub const TSV_FILE: &str = "econ_metrics.tsv";

/// Own carries kept: the latest and the one before it.
const CARRIES_KEPT: u64 = 2;

/// Stores held open at once, the most recently used kept: one in the wallet; one per test device in a test process.
const STORES_OPEN: usize = 8;

pub struct Store {
    conn: Connection,
    tsv: PathBuf,
}

/// A record a job kept and the storage nodes have not taken: published again under its locator until a member takes
/// it and its index entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Owed {
    pub position: u64,
    /// [`OWED_CARRY`], [`OWED_WITNESS`] or [`OWED_OBJECTS`].
    pub what: String,
    pub locator: [u8; 32],
    pub record: Vec<u8>,
}

/// An owed carry record, published under the carry locator.
pub const OWED_CARRY: &str = "carry";
/// An owed history witness record (the siblings of the next position), published under the witness locator.
pub const OWED_WITNESS: &str = "witness";
/// An owed debit objects record, published under the objects locator.
pub const OWED_OBJECTS: &str = "objects";

/// A device's store files: its database and its TSV.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Files {
    pub db: PathBuf,
    pub tsv: PathBuf,
}

impl Files {
    /// The store of the device whose database is open: beside that database.
    pub fn of_this_device() -> Result<Self, String> {
        let db = crate::storage::client_db::device_file_path(DB_FILE).map_err(|e| format!("the store's file: {e}"))?;
        let tsv = crate::storage::client_db::device_file_path(TSV_FILE).map_err(|e| format!("the TSV's file: {e}"))?;
        Ok(Files { db, tsv })
    }
}

static STORES: Mutex<Vec<(Files, Store)>> = Mutex::new(Vec::new());

/// Runs `f` on the store of `files`, opening it if it is not open.
pub fn at<T>(files: &Files, f: impl FnOnce(&mut Store) -> Result<T, String>) -> Result<T, String> {
    let mut held = match STORES.lock() {
        Ok(held) => held,
        Err(poisoned) => poisoned.into_inner(),
    };
    let open = match held.iter().position(|(at, _)| at == files) {
        Some(i) => held.remove(i),
        None => (files.clone(), Store::open_files(&files.db, &files.tsv)?),
    };
    held.push(open);
    let over = held.len().saturating_sub(STORES_OPEN);
    held.drain(..over);
    let (_, store) = held.last_mut().ok_or("the store did not open")?;
    f(store)
}

fn sql(e: rusqlite::Error) -> String {
    format!("econ-proof store: {e}")
}

fn i64_of(n: u64) -> Result<i64, String> {
    i64::try_from(n).map_err(|e| format!("{n} past a stored integer: {e}"))
}

impl Store {
    /// The store in `dir`, under its usual file names.
    pub fn open(dir: &Path) -> Result<Self, String> {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        Self::open_files(&dir.join(DB_FILE), &dir.join(TSV_FILE))
    }

    /// The store whose database is `db`, its rows appended to `tsv`.
    pub fn open_files(db: &Path, tsv: &Path) -> Result<Self, String> {
        if let Some(dir) = db.parent() {
            std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        }
        let conn = Connection::open(db).map_err(sql)?;
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS econ_carry(
                 position INTEGER PRIMARY KEY,
                 kind TEXT NOT NULL,
                 node BLOB NOT NULL);
             CREATE TABLE IF NOT EXISTS econ_history(
                 position INTEGER PRIMARY KEY,
                 siblings BLOB NOT NULL);
             CREATE TABLE IF NOT EXISTS econ_setup(
                 position INTEGER PRIMARY KEY,
                 siblings BLOB NOT NULL);
             CREATE TABLE IF NOT EXISTS econ_job(
                 position INTEGER PRIMARY KEY,
                 verdict TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS econ_owed(
                 position INTEGER NOT NULL,
                 what TEXT NOT NULL,
                 locator BLOB NOT NULL,
                 record BLOB NOT NULL,
                 PRIMARY KEY(position, what));
             CREATE TABLE IF NOT EXISTS econ_metrics(
                 seq INTEGER PRIMARY KEY AUTOINCREMENT,
                 role TEXT NOT NULL,
                 position INTEGER NOT NULL,
                 peer_device BLOB,
                 peer_position INTEGER,
                 verdict TEXT NOT NULL,
                 reason TEXT NOT NULL,
                 stages TEXT NOT NULL,
                 proofs INTEGER NOT NULL,
                 carry_bytes INTEGER NOT NULL,
                 bundle_bytes INTEGER NOT NULL,
                 payer_carry_check TEXT,
                 own_carry_check TEXT,
                 peak_rss_kb INTEGER,
                 fetch_attempts INTEGER NOT NULL,
                 candidates_read INTEGER NOT NULL,
                 proof_node_requests TEXT NOT NULL,
                 proof_local_current INTEGER NOT NULL,
                 proof_local_older INTEGER NOT NULL,
                 proof_local_by_address INTEGER NOT NULL,
                 proof_older_sites TEXT NOT NULL,
                 native_node_requests TEXT NOT NULL,
                 native_local_current INTEGER NOT NULL,
                 native_local_older INTEGER NOT NULL,
                 native_local_by_address INTEGER NOT NULL,
                 native_older_sites TEXT NOT NULL,
                 native_routed_reads INTEGER NOT NULL,
                 native_register_probes INTEGER NOT NULL);",
        )
        .map_err(sql)?;
        Ok(Store { conn, tsv: tsv.to_path_buf() })
    }

    /// This device's carry at `position`, if it made one.
    pub fn carry_at(&self, position: u64) -> Result<Option<Vec<u8>>, String> {
        super::meter::own_read(position, "econ_proof::store::carry_at");
        self.conn
            .query_row("SELECT node FROM econ_carry WHERE position = ?1", params![i64_of(position)?], |r| r.get(0))
            .optional()
            .map_err(sql)
    }

    /// This device's carry at `position` with the kind it was kept as, if it made one.
    pub fn carry_of(&self, position: u64) -> Result<Option<(String, Vec<u8>)>, String> {
        super::meter::own_read(position, "econ_proof::store::carry_of");
        self.conn
            .query_row("SELECT kind, node FROM econ_carry WHERE position = ?1", params![i64_of(position)?], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .optional()
            .map_err(sql)
    }

    /// The siblings kept for this device's setup at `position`, under the history of its last written position
    /// ([`Store::put_carry`] brings them up to date as each later position is written).
    pub fn setup_siblings(&self, position: u64) -> Result<Option<Vec<u8>>, String> {
        self.conn
            .query_row("SELECT siblings FROM econ_setup WHERE position = ?1", params![i64_of(position)?], |r| r.get(0))
            .optional()
            .map_err(sql)
    }

    /// Lets go of the siblings kept for setups a conditional carry has read.
    pub fn release_setups(&mut self, positions: &[u64]) -> Result<(), String> {
        for p in positions {
            self.conn.execute("DELETE FROM econ_setup WHERE position = ?1", params![i64_of(*p)?]).map_err(sql)?;
        }
        Ok(())
    }

    /// The history witness for this device's merge at `position`.
    pub fn history_for(&self, position: u64) -> Result<Option<Vec<u8>>, String> {
        super::meter::own_read(position, "econ_proof::store::history_for");
        self.conn
            .query_row("SELECT siblings FROM econ_history WHERE position = ?1", params![i64_of(position)?], |r| r.get(0))
            .optional()
            .map_err(sql)
    }

    /// Keeps this device's carry at `position` and the history witness for `position + 1`, and lets go of carries
    /// and witnesses no later merge or setup reads.
    /// `path` is the nodes on `position`'s path once its leaf is written (none after a restore, which keeps no setup): every kept setup's siblings are brought up
    /// to date with it; `setup` (the leaf a setup step names, the position before it, with its siblings already brought up
    /// to date with `position`) is kept from here on. The witness this position's merge used is kept beside the next
    /// one, for a setup at the next position to name this one.
    pub fn put_carry(
        &mut self,
        position: u64,
        kind: &str,
        node: &[u8],
        next_history: &[u8],
        path: Option<&[[u8; 32]]>,
        setup: Option<(u64, &[u8])>,
    ) -> Result<(), String> {
        let tx = self.conn.transaction().map_err(sql)?;
        let kept: Vec<(i64, Vec<u8>)> = {
            let mut stmt = tx.prepare("SELECT position, siblings FROM econ_setup WHERE position < ?1").map_err(sql)?;
            let rows = stmt.query_map(params![i64_of(position)?], |r| Ok((r.get(0)?, r.get(1)?))).map_err(sql)?;
            rows.collect::<Result<_, _>>().map_err(sql)?
        };
        for (at, bytes) in &kept {
            let path = path.ok_or(format!("no path of position {position} to bring the {} kept setups up to date with", kept.len()))?;
            let at_u = u64::try_from(*at).map_err(|e| format!("a kept setup's position {at}: {e}"))?;
            let mut siblings = super::history::from_bytes(bytes)?;
            super::history::track(&mut siblings, at_u, position, path);
            tx.execute(
                "UPDATE econ_setup SET siblings = ?2 WHERE position = ?1",
                params![*at, super::history::to_bytes(&siblings)],
            )
            .map_err(sql)?;
        }
        if let Some((at, own)) = setup {
            tx.execute(
                "INSERT OR REPLACE INTO econ_setup(position, siblings) VALUES(?1, ?2)",
                params![i64_of(at)?, own],
            )
            .map_err(sql)?;
        }
        tx.execute(
            "INSERT OR REPLACE INTO econ_carry(position, kind, node) VALUES(?1, ?2, ?3)",
            params![i64_of(position)?, kind, node],
        )
        .map_err(sql)?;
        tx.execute(
            "INSERT OR REPLACE INTO econ_history(position, siblings) VALUES(?1, ?2)",
            params![i64_of(position + 1)?, next_history],
        )
        .map_err(sql)?;
        let keep_from = i64_of(position.saturating_sub(CARRIES_KEPT - 1))?;
        tx.execute("DELETE FROM econ_carry WHERE position < ?1", params![keep_from]).map_err(sql)?;
        tx.execute("DELETE FROM econ_history WHERE position < ?1", params![i64_of(position)?]).map_err(sql)?;
        tx.commit().map_err(sql)
    }

    /// A record kept at `position` that no member took yet (`what` names it: the carry, or the debit's objects), owed
    /// to the storage nodes under `locator`.
    pub fn owe(&mut self, position: u64, what: &str, locator: &[u8; 32], record: &[u8]) -> Result<(), String> {
        self.conn
            .execute(
                "INSERT OR REPLACE INTO econ_owed(position, what, locator, record) VALUES(?1, ?2, ?3, ?4)",
                params![i64_of(position)?, what, &locator[..], record],
            )
            .map(|_| ())
            .map_err(sql)
    }

    /// Every record owed to the storage nodes, oldest position first: `(position, what, locator, record)`.
    pub fn owed(&self) -> Result<Vec<Owed>, String> {
        let mut stmt =
            self.conn.prepare("SELECT position, what, locator, record FROM econ_owed ORDER BY position, what").map_err(sql)?;
        let rows = stmt
            .query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?, r.get::<_, Vec<u8>>(2)?, r.get::<_, Vec<u8>>(3)?)))
            .map_err(sql)?;
        let mut owed = Vec::new();
        for row in rows {
            let (position, what, locator, record) = row.map_err(sql)?;
            owed.push(Owed {
                position: u64::try_from(position).map_err(|e| format!("an owed record's position {position}: {e}"))?,
                what,
                locator: <[u8; 32]>::try_from(locator.as_slice()).map_err(|e| format!("an owed record's locator: {e}"))?,
                record,
            });
        }
        Ok(owed)
    }

    /// The record owed at `position` (`what`) was taken: it is owed no longer.
    pub fn paid(&mut self, position: u64, what: &str) -> Result<(), String> {
        self.conn
            .execute("DELETE FROM econ_owed WHERE position = ?1 AND what = ?2", params![i64_of(position)?, what])
            .map(|_| ())
            .map_err(sql)
    }

    /// Whether a job ran for `position` already, and what it came to.
    pub fn job_verdict(&self, position: u64) -> Result<Option<String>, String> {
        self.conn
            .query_row("SELECT verdict FROM econ_job WHERE position = ?1", params![i64_of(position)?], |r| r.get(0))
            .optional()
            .map_err(sql)
    }

    /// The role, verdict and reason of the last row recorded for `position`.
    pub fn last_row(&self, position: u64) -> Result<Option<(String, String, String)>, String> {
        self.conn
            .query_row(
                "SELECT role, verdict, reason FROM econ_metrics WHERE position = ?1 ORDER BY rowid DESC LIMIT 1",
                params![i64_of(position)?],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(sql)
    }

    /// Records one job's row (and its verdict for the position), and appends it to the TSV file.
    pub fn record(&mut self, row: &MetricsRow) -> Result<i64, String> {
        let tx = self.conn.transaction().map_err(sql)?;
        tx.execute(
            "INSERT OR REPLACE INTO econ_job(position, verdict) VALUES(?1, ?2)",
            params![i64_of(row.position)?, row.verdict.as_str()],
        )
        .map_err(sql)?;
        let r = &row.reads;
        tx.execute(
            "INSERT INTO econ_metrics(
                 role, position, peer_device, peer_position, verdict, reason, stages, proofs, carry_bytes,
                 bundle_bytes, payer_carry_check, own_carry_check, peak_rss_kb, fetch_attempts,
                 candidates_read, proof_node_requests, proof_local_current, proof_local_older,
                 proof_local_by_address, proof_older_sites, native_node_requests, native_local_current,
                 native_local_older, native_local_by_address, native_older_sites, native_routed_reads,
                 native_register_probes)
             VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21,
                    ?22, ?23, ?24, ?25, ?26, ?27)",
            params![
                row.role,
                i64_of(row.position)?,
                row.peer_device.map(|d| d.to_vec()),
                row.peer_position.map(i64_of).transpose()?,
                row.verdict.as_str(),
                row.reason,
                stages_text(&row.stages),
                i64_of(row.stages.len() as u64)?,
                i64_of(row.carry_bytes)?,
                i64_of(row.bundle_bytes)?,
                row.payer_carry_verified.map(Check::as_str),
                row.own_carry_verified.map(Check::as_str),
                row.peak_rss_kb().map(i64_of).transpose()?,
                i64_of(row.fetch_attempts)?,
                i64_of(row.candidates_read)?,
                r.node_text(ReadPath::Proof),
                i64_of(r.local_count(ReadPath::Proof, Age::CurrentOrParent))?,
                i64_of(r.local_count(ReadPath::Proof, Age::Older))?,
                i64_of(r.local_count(ReadPath::Proof, Age::ByAddress))?,
                r.older_text(ReadPath::Proof),
                row.native.node_text(ReadPath::Native),
                i64_of(row.native.local_count(ReadPath::Native, Age::CurrentOrParent))?,
                i64_of(row.native.local_count(ReadPath::Native, Age::Older))?,
                i64_of(row.native.local_count(ReadPath::Native, Age::ByAddress))?,
                row.native.older_text(ReadPath::Native),
                i64_of(row.native.routed_reads)?,
                i64_of(row.native.register_probes)?,
            ],
        )
        .map_err(sql)?;
        let seq = tx.last_insert_rowid();
        tx.commit().map_err(sql)?;
        self.append_tsv(seq, row)?;
        Ok(seq)
    }

    fn append_tsv(&self, seq: i64, row: &MetricsRow) -> Result<(), String> {
        let fresh = !self.tsv.exists();
        let mut file = std::fs::OpenOptions::new()
            .create(fresh)
            .append(!fresh)
            .write(fresh)
            .open(&self.tsv)
            .map_err(|e| format!("{}: {e}", self.tsv.display()))?;
        let mut text = String::new();
        if fresh {
            text.push_str(&MetricsRow::TSV_HEADER.join("\t"));
            text.push('\n');
        }
        text.push_str(&row.tsv_line(seq).join("\t"));
        text.push('\n');
        file.write_all(text.as_bytes()).map_err(|e| format!("{}: {e}", self.tsv.display()))
    }
}

fn stages_text(stages: &[StageRecord]) -> String {
    stages
        .iter()
        .map(|s| {
            format!(
                "{}:cycles={}:words={}:bytes={}:peak_kb={}:start_kb={}",
                s.stage.replace(' ', "_"),
                s.cycles,
                s.committed_words,
                s.proof_bytes,
                s.peak_rss_kb.map_or("unread".to_string(), |kb| kb.to_string()),
                s.start_rss_kb.map_or("unread".to_string(), |kb| kb.to_string())
            )
        })
        .collect::<Vec<_>>()
        .join(";")
}

/// What a carry check came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Check {
    Held,
    Refused,
}

impl Check {
    pub fn of<T, E>(checked: &Result<T, E>) -> Self {
        match checked {
            Ok(..) => Check::Held,
            Err(..) => Check::Refused,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Check::Held => "held",
            Check::Refused => "refused",
        }
    }
}

/// A job's outcome: PASS only when every proof was made and every check held.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Pass,
    Fail,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Verdict::Pass => "PASS",
            Verdict::Fail => "FAIL",
        }
    }
}

/// One job's metrics.
#[derive(Clone, Debug)]
pub struct MetricsRow {
    /// `payer`, `payee` or `faucet`.
    pub role: &'static str,
    pub position: u64,
    pub peer_device: Option<[u8; 32]>,
    pub peer_position: Option<u64>,
    pub verdict: Verdict,
    pub reason: String,
    pub stages: Vec<StageRecord>,
    pub carry_bytes: u64,
    pub bundle_bytes: u64,
    /// The payee's check of the payer's carry (the proof verified, then bound to the native debit), when it ran.
    pub payer_carry_verified: Option<Check>,
    /// This device's check of its own carry against its native post-state, when it ran.
    pub own_carry_verified: Option<Check>,
    pub fetch_attempts: u64,
    pub candidates_read: u64,
    /// The proof path's reads during the job.
    pub reads: Snapshot,
    /// The native flow's reads since the previous job's row (one payment, as the benchmark paces them).
    pub native: Snapshot,
}

impl MetricsRow {
    pub fn new(role: &'static str, position: u64) -> Self {
        MetricsRow {
            role,
            position,
            peer_device: None,
            peer_position: None,
            verdict: Verdict::Fail,
            reason: String::new(),
            stages: Vec::new(),
            carry_bytes: 0,
            bundle_bytes: 0,
            payer_carry_verified: None,
            own_carry_verified: None,
            fetch_attempts: 0,
            candidates_read: 0,
            reads: Snapshot::default(),
            native: Snapshot::default(),
        }
    }

    /// The highest peak any stage read.
    pub fn peak_rss_kb(&self) -> Option<u64> {
        self.stages.iter().filter_map(|s| s.peak_rss_kb).max()
    }

    pub const TSV_HEADER: [&'static str; 26] = [
        "seq",
        "role",
        "position",
        "peer_device",
        "peer_position",
        "verdict",
        "reason",
        "proofs",
        "stages",
        "carry_bytes",
        "bundle_bytes",
        "payer_carry_check",
        "own_carry_check",
        "peak_rss_kb",
        "fetch_attempts",
        "candidates_read",
        "proof_node_requests",
        "proof_local_current",
        "proof_local_older",
        "proof_local_by_address",
        "proof_older_sites",
        "native_node_requests",
        "native_local_current",
        "native_local_older",
        "native_older_sites",
        "native_routed_reads",
    ];

    fn tsv_line(&self, seq: i64) -> Vec<String> {
        let opt = |v: Option<u64>| v.map_or(String::new(), |n| n.to_string());
        let flag = |v: Option<Check>| v.map_or(String::new(), |c| c.as_str().to_string());
        let clean = |s: &str| s.replace(['\t', '\n'], " ");
        vec![
            seq.to_string(),
            self.role.to_string(),
            self.position.to_string(),
            self.peer_device.map_or(String::new(), |d| crate::util::text_id::encode_base32_crockford(&d)),
            opt(self.peer_position),
            self.verdict.as_str().to_string(),
            clean(&self.reason),
            self.stages.len().to_string(),
            stages_text(&self.stages),
            self.carry_bytes.to_string(),
            self.bundle_bytes.to_string(),
            flag(self.payer_carry_verified),
            flag(self.own_carry_verified),
            opt(self.peak_rss_kb()),
            self.fetch_attempts.to_string(),
            self.candidates_read.to_string(),
            self.reads.node_text(ReadPath::Proof),
            self.reads.local_count(ReadPath::Proof, Age::CurrentOrParent).to_string(),
            self.reads.local_count(ReadPath::Proof, Age::Older).to_string(),
            self.reads.local_count(ReadPath::Proof, Age::ByAddress).to_string(),
            self.reads.older_text(ReadPath::Proof),
            self.native.node_text(ReadPath::Native),
            self.native.local_count(ReadPath::Native, Age::CurrentOrParent).to_string(),
            self.native.local_count(ReadPath::Native, Age::Older).to_string(),
            self.native.older_text(ReadPath::Native),
            self.native.routed_reads.to_string(),
        ]
    }
}
