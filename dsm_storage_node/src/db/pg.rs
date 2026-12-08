// SPDX-License-Identifier: MIT OR Apache-2.0

//! Storage node DB layer: the Postgres schema this build serves, the
//! durable-write posture, and every query a handler makes.

use anyhow::{anyhow, bail, Result};
use deadpool_postgres::{Manager, ManagerConfig, Pool, RecyclingMethod, Runtime};
use std::sync::Arc;
use tokio_postgres_rustls::MakeRustlsConnect;

use super::committed::{CellLeaf, CommittedCells, CommittedLeaves};

/// Create a TLS connector for PostgreSQL connections using webpki root certificates.
fn create_tls_connector() -> MakeRustlsConnect {
    let root_store =
        rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let tls_config = rustls::ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth();
    MakeRustlsConnect::new(tls_config)
}

/// REFUSE TO RUN ON A SERVER THAT CANNOT KEEP WHAT IT ACKNOWLEDGES.
///
/// A member's arrival order is safe only because a value it acknowledged is
/// still held, in its place, after a restart (storage spec §3). `SET LOCAL synchronous_commit = on`
/// makes each claim transaction flush its own commit, but two server-level
/// settings can defeat that no matter what a transaction asks for: `fsync`
/// off means the server never flushes at all, and `full_page_writes` off can
/// leave a torn page after a crash. Neither is something a claim can override,
/// so a node that finds them refuses to start rather than serving a register
/// whose acknowledgements it cannot keep.
///
/// This is a startup gate, not a warning: an acknowledgement is a promise, and
/// a node that cannot keep it must not serve a seat.
pub async fn require_durable_commit_posture(pool: &Pool) -> Result<()> {
    let client = pool.get().await?;
    let mut readings = Vec::with_capacity(REQUIRED_SERVER_SETTINGS.len());
    for (setting, _) in REQUIRED_SERVER_SETTINGS {
        let row = client.query_one(&format!("SHOW {setting}"), &[]).await?;
        readings.push((*setting, row.get::<_, String>(0)));
    }
    check_durable_commit_posture(&readings)
}

/// The server-level settings a node must find before it will serve a
/// register, and the value each must have.
const REQUIRED_SERVER_SETTINGS: &[(&str, &str)] = &[("fsync", "on"), ("full_page_writes", "on")];

/// The refusal DECISION, separated from the query so it can be tested in both
/// directions. A gate whose only rejecting input needs a differently
/// configured server is a gate no test ever exercises.
fn check_durable_commit_posture(readings: &[(&str, String)]) -> Result<()> {
    for (setting, required) in REQUIRED_SERVER_SETTINGS {
        let Some((_, value)) = readings.iter().find(|(name, _)| name == setting) else {
            anyhow::bail!(
                "refusing to start: postgres did not report {setting}, so this node cannot \
                 establish that an acknowledged claim survives a restart"
            );
        };
        if !value.eq_ignore_ascii_case(required) {
            anyhow::bail!(
                "refusing to start: postgres reports {setting}={value}, but this node's \
                 one-shot registers promise that an acknowledged claim survives a restart, \
                 and {setting} must be {required} for that promise to hold"
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod durable_posture_tests {
    #![allow(clippy::disallowed_methods)] // unwrap/expect acceptable in deterministic tests
    use super::*;

    fn readings(pairs: &[(&'static str, &str)]) -> Vec<(&'static str, String)> {
        pairs.iter().map(|(k, v)| (*k, (*v).to_string())).collect()
    }

    #[test]
    fn a_fully_durable_server_is_accepted_in_any_letter_case() {
        check_durable_commit_posture(&readings(&[("fsync", "on"), ("full_page_writes", "ON")]))
            .expect("a server with both settings on is accepted");
    }

    #[test]
    fn a_weaker_posture_is_refused_and_the_refusal_names_the_setting() {
        for weak in ["off", "", "false"] {
            let err = check_durable_commit_posture(&readings(&[
                ("fsync", weak),
                ("full_page_writes", "on"),
            ]))
            .expect_err("fsync must be on");
            assert!(
                err.to_string().contains("fsync"),
                "names the setting: {err}"
            );

            let err = check_durable_commit_posture(&readings(&[
                ("fsync", "on"),
                ("full_page_writes", weak),
            ]))
            .expect_err("full_page_writes must be on");
            assert!(
                err.to_string().contains("full_page_writes"),
                "names the setting: {err}"
            );
        }
    }

    /// A server that answers nothing for a required setting is refused too —
    /// a missing reading is not a passing one.
    #[test]
    fn an_unreported_setting_is_refused_rather_than_assumed() {
        let err = check_durable_commit_posture(&readings(&[("fsync", "on")]))
            .expect_err("an unreported setting cannot be assumed durable");
        assert!(err.to_string().contains("full_page_writes"), "{err}");
    }

    /// The claim transaction SETS its durability; it does not inherit it.
    ///
    /// Stated hostilely, because the passing version of this test is
    /// worthless otherwise: the connection is first weakened at session level
    /// (`synchronous_commit = off`), which the pool's `RecyclingMethod::Fast`
    /// would carry to every later borrow of that connection, and the
    /// transaction must still report `on`. Reading `on` off a server that was
    /// already `on` would prove nothing.
    #[tokio::test]
    async fn a_claim_transaction_sets_its_own_durability_rather_than_inheriting_it() {
        let pool = crate::db::test_store::test_pool();
        let mut client = pool.get().await.expect("client");
        client
            .batch_execute("SET synchronous_commit = off")
            .await
            .expect("weaken the session");
        let weakened: String = client
            .query_one("SHOW synchronous_commit", &[])
            .await
            .expect("show")
            .get(0);
        assert_eq!(weakened, "off", "the session really is weakened");

        let tx = begin_durable_write(&mut client)
            .await
            .expect("durable write");
        let inside: String = tx
            .query_one("SHOW synchronous_commit", &[])
            .await
            .expect("show")
            .get(0);
        assert_eq!(
            inside, "on",
            "a claim transaction commits durably even on a connection whose session says otherwise"
        );
        tx.commit().await.expect("commit");

        // Leave the borrowed connection as we found it: the pool does not
        // reset session state between borrows.
        client
            .batch_execute("SET synchronous_commit = on")
            .await
            .expect("restore the session");
    }
}

/// This node's durable REGISTER INCARNATION: the identity of its register
/// history, not of the node.
///
/// Generated once, from the OS random source, and stored only here. It is
/// deliberately not derivable from the node's id, its TLS key, or any
/// seed — a node that kept its id and certificate but lost its register
/// database MUST come back with a different incarnation, because that is the
/// fact a vault needs to know. Otherwise a rebuilt member can assert "no
/// claim here" for a cell the real incarnation once held, and holding the
/// id and certificate would be the whole test.
///
/// Write-once with a same-transaction read-back, like the registers it
/// speaks for: two racing callers agree on one value rather than each
/// minting one.
pub async fn register_incarnation(pool: &Pool) -> Result<[u8; 32]> {
    let fresh: [u8; 32] = rand::random();
    let mut client = pool.get().await?;
    let tx = begin_durable_write(&mut client).await?;
    tx.execute(
        "INSERT INTO register_incarnation (only_row, incarnation) VALUES (1, $1)
         ON CONFLICT (only_row) DO NOTHING",
        &[&fresh.as_slice()],
    )
    .await?;
    let row = tx
        .query_one(
            "SELECT incarnation FROM register_incarnation WHERE only_row = 1",
            &[],
        )
        .await?;
    let held: Vec<u8> = row.get(0);
    tx.commit().await?;
    held.try_into()
        .map_err(|_| anyhow!("stored register incarnation is not 32 bytes"))
}

/// The storage layout this build creates and serves (owner ruling #3).
///
/// A database carries exactly one schema version. This build starts only on an
/// empty database, which it creates at this version, or on one already at this
/// version whose layout is exactly [`SCHEMA_LAYOUT`]. It migrates nothing: an
/// older, newer or unversioned database is refused, and is reprovisioned, not
/// transformed. The schema version is its own axis — not the protocol version,
/// and not the register incarnation, which names this node's register history.
///
/// 4: no key is kept per inbox address. Every inbox address, a relationship's
/// first included, is its route bound to the key a write carries, so the
/// check is derivation alone (DSM Amendment A37), and the `spool_key` table of
/// 3 is gone. A database at 3 is refused and reprovisioned.
///
/// 5: each device's one backup slot (DSM Amendment A40; owner, 2026-11-23:
/// "There only should be one backup per phone, per device"), in the tables
/// [`BACKUP_SLOT_DDL`] adds. A database at 4 is the one version brought up in
/// place, by adding those two tables and nothing else, so the cells it holds,
/// the board-bound accounts' among them, stay exactly as they are (owner,
/// 2026-11-23, of the backup table: "in each node's existing database. Yes,
/// that's what you're doing"). Every other version is refused as before.
pub const SCHEMA_VERSION: i32 = 5;

/// The one version a node brings up to [`SCHEMA_VERSION`] in place.
const UPGRADED_IN_PLACE: i32 = 4;

/// The DDL of [`SCHEMA_VERSION`] before its backup slots, run once, on an
/// empty database, with [`BACKUP_SLOT_DDL`], in one transaction with the
/// version row.
const SCHEMA_DDL: &str = r#"
    CREATE TABLE schema_version (
        only_row SMALLINT PRIMARY KEY CHECK (only_row = 1),
        version  INTEGER NOT NULL
    );

    CREATE TABLE register_incarnation (
        only_row    SMALLINT PRIMARY KEY CHECK (only_row = 1),
        incarnation BYTEA NOT NULL
    );

    -- Keyed cells: the member keeps EVERY value it is given for a key, in
    -- arrival order, and never replaces or compares; admission (storage spec
    -- §6 rule 6) happens in the handler before this table is reached. Which value
    -- counts is the reader's question. Each entry carries its per-key arrival
    -- index (from 1) and the member's running hash for the key after it, and,
    -- once a cycle closes over it, that cycle (storage spec §14).
    CREATE TABLE cells (
        seq             BIGSERIAL PRIMARY KEY,
        namespace       BYTEA NOT NULL,
        cell_key        BYTEA NOT NULL,
        value           BYTEA NOT NULL,
        arrival_index   BIGINT NOT NULL,
        running_hash    BYTEA NOT NULL,
        committed_cycle BIGINT
    );
    CREATE INDEX cells_by_key ON cells (namespace, cell_key, seq);
    CREATE UNIQUE INDEX cells_by_arrival ON cells (namespace, cell_key, arrival_index);
    CREATE INDEX cells_uncommitted ON cells (seq) WHERE committed_cycle IS NULL;

    -- Indexes: content addresses appended under a locator, never removed,
    -- read back in append order.
    CREATE TABLE index_entries (
        seq     BIGSERIAL PRIMARY KEY,
        locator BYTEA NOT NULL,
        addr    BYTEA NOT NULL
    );
    CREATE INDEX index_entries_by_locator ON index_entries (locator, seq);

    -- The b0x inbox spool: append-only, per spool key, read from a
    -- position. Envelopes are bytes the node never opens; nothing is
    -- deduplicated. Which messages a device has consumed is the device's own
    -- state (storage spec §8).
    CREATE TABLE inbox_spool (
        id         BIGSERIAL PRIMARY KEY,
        device_id  TEXT NOT NULL,
        envelope   BYTEA NOT NULL,
        seq_num    BIGINT NOT NULL
    );
    CREATE UNIQUE INDEX idx_inbox_spool_device_seq ON inbox_spool (device_id, seq_num);

    -- The immutable object store, keyed by the content address addr(N, P);
    -- write-once: no UPDATE and no DELETE statement exists against it.
    CREATE TABLE immutable_objects (
        addr_b32  TEXT PRIMARY KEY,
        namespace BYTEA NOT NULL,
        payload   BYTEA NOT NULL
    );

    -- This node's own ByteCommits, one per cycle (storage spec §14).
    CREATE TABLE own_bytecommits (
        cycle_index BIGINT PRIMARY KEY,
        digest      BYTEA NOT NULL,
        commit_pb   BYTEA NOT NULL
    );
    -- This node's mirror of its set-mates' ByteCommits: only what it fetched
    -- from that member itself. Every distinct ByteCommit is kept, so an
    -- equivocation shows.
    CREATE TABLE bytecommit_mirror (
        member_id   BYTEA NOT NULL,
        cycle_index BIGINT NOT NULL,
        digest      BYTEA NOT NULL,
        commit_pb   BYTEA NOT NULL,
        PRIMARY KEY (member_id, cycle_index, digest)
    );
"#;

/// The backup slots of [`SCHEMA_VERSION`]: run with [`SCHEMA_DDL`] on an empty
/// database, and alone on one at [`UPGRADED_IN_PLACE`].
const BACKUP_SLOT_DDL: &str = r#"
    -- Each device's one backup slot (DSM Amendment A40; owner, 2026-11-23).
    -- The whole backup's generation and its parts' digests, 32 bytes each in
    -- order (generation 0 and none before one is whole), and the generation
    -- and digests of the one being written, when one is. The device's cell
    -- lock signed both lists; nothing else is kept here.
    CREATE TABLE backup_slots (
        slot_key           BYTEA PRIMARY KEY,
        generation         BIGINT NOT NULL,
        part_digests       BYTEA NOT NULL,
        writing_generation BIGINT,
        writing_digests    BYTEA
    );

    -- The parts of each slot's whole backup and of the one being written,
    -- each taken only as the digest its slot names. A part of any other
    -- generation is deleted the moment it is neither.
    CREATE TABLE backup_parts (
        slot_key   BYTEA NOT NULL,
        generation BIGINT NOT NULL,
        part       INTEGER NOT NULL,
        value      BYTEA NOT NULL,
        PRIMARY KEY (slot_key, generation, part)
    );
"#;

/// A column as `information_schema.columns` reports it: name, `udt_name`,
/// nullable.
type ExpectedColumn = (&'static str, &'static str, Nullability);

/// Whether a column admits NULL, as `information_schema` says `YES` or `NO`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Nullability {
    NotNull,
    Nullable,
}

impl Nullability {
    /// Whether NULL is admitted.
    pub fn admits_null(self) -> bool {
        matches!(self, Nullability::Nullable)
    }
}

use Nullability::{NotNull, Nullable};

/// The layout of [`SCHEMA_VERSION`]: every table with its columns in order,
/// and every index. A database at this version holds exactly this — nothing
/// missing, nothing extra — or the node does not start on it.
pub const SCHEMA_LAYOUT: &[(&str, &[ExpectedColumn])] = &[
    (
        "backup_parts",
        &[
            ("slot_key", "bytea", NotNull),
            ("generation", "int8", NotNull),
            ("part", "int4", NotNull),
            ("value", "bytea", NotNull),
        ],
    ),
    (
        "backup_slots",
        &[
            ("slot_key", "bytea", NotNull),
            ("generation", "int8", NotNull),
            ("part_digests", "bytea", NotNull),
            ("writing_generation", "int8", Nullable),
            ("writing_digests", "bytea", Nullable),
        ],
    ),
    (
        "bytecommit_mirror",
        &[
            ("member_id", "bytea", NotNull),
            ("cycle_index", "int8", NotNull),
            ("digest", "bytea", NotNull),
            ("commit_pb", "bytea", NotNull),
        ],
    ),
    (
        "cells",
        &[
            ("seq", "int8", NotNull),
            ("namespace", "bytea", NotNull),
            ("cell_key", "bytea", NotNull),
            ("value", "bytea", NotNull),
            ("arrival_index", "int8", NotNull),
            ("running_hash", "bytea", NotNull),
            ("committed_cycle", "int8", Nullable),
        ],
    ),
    (
        "immutable_objects",
        &[
            ("addr_b32", "text", NotNull),
            ("namespace", "bytea", NotNull),
            ("payload", "bytea", NotNull),
        ],
    ),
    (
        "inbox_spool",
        &[
            ("id", "int8", NotNull),
            ("device_id", "text", NotNull),
            ("envelope", "bytea", NotNull),
            ("seq_num", "int8", NotNull),
        ],
    ),
    (
        "index_entries",
        &[
            ("seq", "int8", NotNull),
            ("locator", "bytea", NotNull),
            ("addr", "bytea", NotNull),
        ],
    ),
    (
        "own_bytecommits",
        &[
            ("cycle_index", "int8", NotNull),
            ("digest", "bytea", NotNull),
            ("commit_pb", "bytea", NotNull),
        ],
    ),
    (
        "register_incarnation",
        &[
            ("only_row", "int2", NotNull),
            ("incarnation", "bytea", NotNull),
        ],
    ),
    (
        "schema_version",
        &[("only_row", "int2", NotNull), ("version", "int4", NotNull)],
    ),
];

/// Every index of [`SCHEMA_VERSION`], the implicit ones of primary keys and
/// unique constraints included.
pub const SCHEMA_INDEXES: &[&str] = &[
    "backup_parts_pkey",
    "backup_slots_pkey",
    "bytecommit_mirror_pkey",
    "cells_by_arrival",
    "cells_by_key",
    "cells_pkey",
    "cells_uncommitted",
    "idx_inbox_spool_device_seq",
    "immutable_objects_pkey",
    "inbox_spool_pkey",
    "index_entries_by_locator",
    "index_entries_pkey",
    "own_bytecommits_pkey",
    "register_incarnation_pkey",
    "schema_version_pkey",
];

/// Advisory-lock key serialising schema initialisation on one database.
const INIT_DB_LOCK: i64 = 0x4453_4D49_4E49_5444;

/// Open the database at [`SCHEMA_VERSION`] or refuse. An empty database is
/// created at this version; a database at this version is checked against
/// [`SCHEMA_LAYOUT`] and [`SCHEMA_INDEXES`]; anything else — tables with no
/// version row, or another version — is refused. Initialisations of one
/// database run one at a time under a session advisory lock, released on
/// every path.
pub async fn init_db(pool: &Pool) -> Result<()> {
    let mut client = pool.get().await?;
    client
        .execute("SELECT pg_advisory_lock($1)", &[&INIT_DB_LOCK])
        .await?;
    let result = init_db_serialized(&mut client).await;
    client
        .execute("SELECT pg_advisory_unlock($1)", &[&INIT_DB_LOCK])
        .await?;
    result
}

async fn init_db_serialized(client: &mut deadpool_postgres::Object) -> Result<()> {
    let tables: Vec<String> = client
        .query(
            "SELECT table_name::text FROM information_schema.tables
              WHERE table_schema = current_schema() AND table_type = 'BASE TABLE'",
            &[],
        )
        .await?
        .iter()
        .map(|r| r.get(0))
        .collect();
    if tables.is_empty() {
        let tx = client.transaction().await?;
        tx.batch_execute(SCHEMA_DDL).await?;
        tx.batch_execute(BACKUP_SLOT_DDL).await?;
        tx.execute(
            "INSERT INTO schema_version (only_row, version) VALUES (1, $1)",
            &[&SCHEMA_VERSION],
        )
        .await?;
        tx.commit().await?;
        log::info!("storage database created at schema version {SCHEMA_VERSION}");
    } else {
        if !tables.iter().any(|t| t == "schema_version") {
            bail!(
                "the storage database holds tables but no schema version; this build \
                 starts only on an empty database or one at schema version {SCHEMA_VERSION} \
                 — reprovision the database"
            );
        }
        let held: Option<i32> = client
            .query_opt("SELECT version FROM schema_version WHERE only_row = 1", &[])
            .await?
            .map(|r| r.get(0));
        match held {
            Some(v) if v == SCHEMA_VERSION => {}
            Some(UPGRADED_IN_PLACE) => return upgrade_in_place(client).await,
            Some(v) => bail!(
                "the storage database is at schema version {v}; this build serves exactly \
                 {SCHEMA_VERSION} and brings up only {UPGRADED_IN_PLACE} in place — \
                 reprovision the database"
            ),
            None => bail!(
                "the storage database's schema_version table holds no version row — \
                 reprovision the database"
            ),
        }
    }
    verify_schema_layout(client).await
}

/// Bring a database at [`UPGRADED_IN_PLACE`] up to [`SCHEMA_VERSION`] in one
/// transaction: add the backup slot tables, stamp the version, and commit only
/// once the whole layout is exactly [`SCHEMA_VERSION`]'s. Nothing it already
/// holds is touched; a layout that is not exactly the older version's plus
/// these tables is refused, and nothing is committed.
async fn upgrade_in_place(client: &mut deadpool_postgres::Object) -> Result<()> {
    let tx = client.transaction().await?;
    tx.batch_execute(BACKUP_SLOT_DDL).await?;
    tx.execute(
        "UPDATE schema_version SET version = $1 WHERE only_row = 1",
        &[&SCHEMA_VERSION],
    )
    .await?;
    verify_schema_layout(&tx).await?;
    tx.commit().await?;
    log::info!(
        "storage database brought up from schema version {UPGRADED_IN_PLACE} to \
         {SCHEMA_VERSION} in place: the backup slot tables added, nothing else touched"
    );
    Ok(())
}

/// The database's tables, columns and indexes are exactly those of
/// [`SCHEMA_VERSION`].
async fn verify_schema_layout(client: &impl deadpool_postgres::GenericClient) -> Result<()> {
    let rows = client
        .query(
            "SELECT table_name::text, column_name::text, udt_name::text, is_nullable::text
               FROM information_schema.columns
              WHERE table_schema = current_schema()
              ORDER BY table_name, ordinal_position",
            &[],
        )
        .await?;
    let held: Vec<(String, String, String, bool)> = rows
        .iter()
        .map(|r| (r.get(0), r.get(1), r.get(2), r.get::<_, String>(3) == "YES"))
        .collect();
    let expected: Vec<(String, String, String, bool)> = SCHEMA_LAYOUT
        .iter()
        .flat_map(|(table, columns)| {
            columns.iter().map(move |(column, udt, nullable)| {
                (
                    table.to_string(),
                    column.to_string(),
                    udt.to_string(),
                    nullable.admits_null(),
                )
            })
        })
        .collect();
    if held != expected {
        let missing: Vec<_> = expected.iter().filter(|c| !held.contains(c)).collect();
        let extra: Vec<_> = held.iter().filter(|c| !expected.contains(c)).collect();
        bail!(
            "the storage database's columns are not those of schema version {SCHEMA_VERSION} \
             (missing {missing:?}, unexpected {extra:?}) — reprovision the database"
        );
    }

    let mut indexes: Vec<String> = client
        .query(
            "SELECT indexname::text FROM pg_indexes WHERE schemaname = current_schema()",
            &[],
        )
        .await?
        .iter()
        .map(|r| r.get(0))
        .collect();
    indexes.sort();
    let expected_indexes: Vec<String> = SCHEMA_INDEXES.iter().map(|s| s.to_string()).collect();
    if indexes != expected_indexes {
        bail!(
            "the storage database's indexes are not those of schema version {SCHEMA_VERSION} \
             (held {indexes:?}) — reprovision the database"
        );
    }
    Ok(())
}

/// Begin a write transaction whose commit is durable BEFORE it is
/// acknowledged.
///
/// DURABILITY IS SET HERE, NOT INHERITED. `SET LOCAL synchronous_commit = on`
/// applies to this transaction only and does not depend on the server's
/// default, the connection pool, or the image this node happens to run: a
/// write this node acknowledges has reached disk before the acknowledgement.
/// `require_durable_commit_posture` additionally refuses to
/// start a node whose server-level settings could defeat this.
///
/// Cell, index, ByteCommit, mirror, immutable and spool writes go through
/// this function.
pub(crate) async fn begin_durable_write(
    client: &mut deadpool_postgres::Client,
) -> Result<deadpool_postgres::Transaction<'_>> {
    let tx = client.build_transaction().start().await?;
    tx.batch_execute("SET LOCAL synchronous_commit = on")
        .await?;
    Ok(tx)
}

/// Outcome of [`insert_immutable_object_if_absent`]: the tuple was inserted,
/// the identical `(namespace, payload)` tuple was already held, or a different
/// tuple is held at the address and stays as it was.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImmutablePutOutcome {
    Inserted,
    AlreadyExistsIdentical,
    Conflict,
}

/// Write-once insert of an immutable object, keyed by content address.
/// Idempotence compares the stored `(namespace, payload)` TUPLE.
pub async fn insert_immutable_object_if_absent(
    pool: &Pool,
    addr_b32: &str,
    namespace: &[u8],
    payload: &[u8],
) -> Result<ImmutablePutOutcome> {
    // Read committed and idempotent: the insert takes the address only if no
    // tuple holds it, and a put that finds it held reads what is there. Two
    // puts of different objects never contend, and two puts at one address
    // wait for each other at the insert, so no put fails for having run
    // beside another (a serializable put did, under concurrent load).
    let mut client = pool.get().await?;
    let tx = begin_durable_write(&mut client).await?;
    let inserted = tx
        .execute(
            "INSERT INTO immutable_objects (addr_b32, namespace, payload)
             VALUES ($1, $2, $3) ON CONFLICT (addr_b32) DO NOTHING",
            &[&addr_b32, &namespace, &payload],
        )
        .await?;
    let outcome = if inserted == 1 {
        ImmutablePutOutcome::Inserted
    } else {
        let held = tx
            .query_one(
                "SELECT namespace, payload FROM immutable_objects WHERE addr_b32 = $1",
                &[&addr_b32],
            )
            .await?;
        let (ns, pl): (Vec<u8>, Vec<u8>) = (held.get(0), held.get(1));
        if ns == namespace && pl == payload {
            ImmutablePutOutcome::AlreadyExistsIdentical
        } else {
            ImmutablePutOutcome::Conflict
        }
    };
    tx.commit().await?;
    Ok(outcome)
}

/// Whether this member holds an immutable object at a content address.
pub async fn holds_immutable_object(pool: &Pool, addr_b32: &str) -> Result<bool> {
    let client = pool.get().await?;
    let row = client
        .query_opt(
            "SELECT 1 FROM immutable_objects WHERE addr_b32 = $1",
            &[&addr_b32],
        )
        .await?;
    Ok(row.is_some())
}

/// Return the `(namespace, payload)` tuple at a content address, or `None`.
pub async fn get_immutable_object(
    pool: &Pool,
    addr_b32: &str,
) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
    let client = pool.get().await?;
    let row = client
        .query_opt(
            "SELECT namespace, payload FROM immutable_objects WHERE addr_b32 = $1",
            &[&addr_b32],
        )
        .await?;
    Ok(row.map(|r| (r.get(0), r.get(1))))
}

// ===================== b0x inbox spool =====================

/// Append `envelope` to the inbox spool at `device_id`, whose key is its own
/// by derivation (DSM Amendments A34 and A37): no key to fix or compare. The
/// sequence number it was appended at.
pub async fn spool_append(pool: &Pool, device_id: &str, envelope: &[u8]) -> Result<i64> {
    let mut client = pool.get().await?;
    let tx = begin_durable_write(&mut client).await?;
    tx.execute("SELECT pg_advisory_xact_lock(hashtext($1))", &[&device_id])
        .await?;
    let stmt = tx
        .prepare_cached(
            "INSERT INTO inbox_spool(device_id, envelope, seq_num)
             VALUES ($1, $2, COALESCE(
               (SELECT MAX(seq_num) + 1 FROM inbox_spool WHERE device_id = $1),
               1
             ))
             RETURNING seq_num",
        )
        .await?;
    let seq_num: i64 = tx.query_one(&stmt, &[&device_id, &envelope]).await?.get(0);
    tx.commit().await?;
    Ok(seq_num)
}

/// Every envelope in a spool from a sequence number on, in order, limited.
/// The spool is append-only (storage spec §8): nothing is marked, hidden or
/// removed after a write, and which messages a device has consumed is the
/// device's own state.
pub async fn spool_list_from_seq(
    pool: &Pool,
    device_id: &str,
    from_seq: i64,
    limit: i64,
) -> Result<Vec<(Vec<u8>, i64)>> {
    let most_bytes = i64::try_from(dsm::spool::SPOOL_PAGE_BYTES)?;
    let client = pool.get().await?;
    // Lengths are summed over the page's rows alone, and only the rows the
    // page keeps are read out: at most `SPOOL_PAGE_BYTES` of envelopes, and
    // always the first.
    let stmt = client
        .prepare_cached(
            "SELECT envelope, seq_num FROM (
               SELECT envelope, seq_num,
                      SUM(octet_length(envelope)) OVER (ORDER BY seq_num) AS through,
                      ROW_NUMBER() OVER (ORDER BY seq_num) AS nth
               FROM (SELECT envelope, seq_num FROM inbox_spool
                     WHERE device_id=$1 AND seq_num >= $2
                     ORDER BY seq_num ASC LIMIT $3) first_rows
             ) page
             WHERE through <= $4 OR nth = 1
             ORDER BY seq_num ASC",
        )
        .await?;
    let rows = client
        .query(&stmt, &[&device_id, &from_seq, &limit, &most_bytes])
        .await?;
    Ok(rows
        .into_iter()
        .map(|r| (r.get::<_, Vec<u8>>(0), r.get::<_, i64>(1)))
        .collect())
}

/// The spools among `marks` that hold an entry at or after the position
/// given for each: `(spool key, position)` pairs in, spool keys out. Reads
/// only; a device waiting on its spools asks this.
pub async fn spool_ready(pool: &Pool, marks: &[(String, i64)]) -> Result<Vec<String>> {
    let (keys, positions): (Vec<&str>, Vec<i64>) = marks
        .iter()
        .map(|(key, from)| (key.as_str(), *from))
        .unzip();
    let client = pool.get().await?;
    let stmt = client
        .prepare_cached(
            "SELECT m.device_id FROM unnest($1::text[], $2::int8[]) AS m(device_id, from_seq)
             WHERE EXISTS (
               SELECT 1 FROM inbox_spool s
               WHERE s.device_id = m.device_id AND s.seq_num >= m.from_seq
             )",
        )
        .await?;
    let rows = client.query(&stmt, &[&keys, &positions]).await?;
    Ok(rows.into_iter().map(|r| r.get::<_, String>(0)).collect())
}

/// The node's connection pool type.
pub type DBPool = Pool;

/// Connections a node holds to Postgres at most. Every request that touches
/// the store shares them. A deployed node runs on a server of its own, which
/// grants them all.
pub const POOL_MAX_SIZE: usize = 32;

/// How long a request waits for one of those connections before it fails,
/// answered as a node that could not serve it rather than left waiting. A
/// transport bound, as an unreachable node is (storage spec §1 rule 4).
pub const POOL_WAIT_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// A pool of at most `max_size` connections on the Postgres database
/// `database_url` names: no more than `max_size` are ever open at once. TLS
/// is required, verified against the public web roots, unless the URL itself
/// says `sslmode=disable` — the operator's explicit statement, never inferred
/// from the host name. `sslmode=prefer` (the Postgres default) would fall
/// back to plaintext when the server offers no TLS, so every other mode is
/// held to `require`.
pub fn create_pool(database_url: &str, max_size: usize) -> anyhow::Result<DBPool> {
    use tokio_postgres::config::SslMode;

    let mut pg: tokio_postgres::Config = database_url
        .parse()
        .map_err(|e| anyhow!("the database URL does not parse: {e}"))?;
    let manager_config = ManagerConfig {
        recycling_method: RecyclingMethod::Fast,
    };
    let manager = if pg.get_ssl_mode() == SslMode::Disable {
        log::warn!("database TLS disabled: the database URL says sslmode=disable");
        Manager::from_config(pg, tokio_postgres::NoTls, manager_config)
    } else {
        pg.ssl_mode(SslMode::Require);
        Manager::from_config(pg, create_tls_connector(), manager_config)
    };
    Ok(Pool::builder(manager)
        .max_size(max_size)
        .wait_timeout(Some(POOL_WAIT_TIMEOUT))
        .runtime(Runtime::Tokio1)
        .build()?)
}

/// The connections each node's pool may hold when the nodes on the databases
/// `databases` names share one Postgres server, read over `admin`, a pool on
/// that server.
///
/// A deployed node runs on a Postgres server of its own (the sibling
/// container in `dsm_storage_node/deploy/docker-compose.node.yml`), which
/// grants every connection its pool asks for: [`POOL_MAX_SIZE`]. Nodes that
/// share a server (a developer's own set, the test harness's) ask it together
/// for more than it admits: five pools of `POOL_MAX_SIZE` ask a server that
/// admits 100 for 160. Past its limit the server refuses the connection, the
/// node answers the request it was serving with a 500, and a reader then holds
/// less evidence than the cell does: a claim final at every seat reads as not
/// final yet. Each node takes an equal share of what the server admits beyond
/// the connections other clients hold, and never more than a deployed node's
/// pool. A server with no connection for each node is an error.
pub async fn pool_share(admin: &DBPool, databases: &[String]) -> anyhow::Result<usize> {
    if databases.is_empty() {
        return Err(anyhow!("no node's database is named"));
    }
    let client = admin.get().await?;
    let row = client
        .query_one(
            "SELECT current_setting('max_connections')::bigint
                  - (SELECT COALESCE(SUM(setting::bigint), 0)::bigint FROM pg_settings
                      WHERE name IN ('superuser_reserved_connections', 'reserved_connections'))
                  - (SELECT count(*) FROM pg_stat_activity
                      WHERE backend_type = 'client backend'
                        AND NOT datname::text = ANY($1::text[]))",
            &[&databases],
        )
        .await?;
    let admits: i64 = row.get(0);
    let share = usize::try_from(admits)
        .map_err(|e| anyhow!("the server admits {admits} more connections: {e}"))?
        / databases.len();
    if share == 0 {
        return Err(anyhow!(
            "the server admits {admits} more connections: not one for each of {} nodes",
            databases.len()
        ));
    }
    Ok(share.min(POOL_MAX_SIZE))
}

// ── keyed cells and indexes: bytes in, bytes out ───────────────────────────

/// The check a member runs as it appends a value, holding the cell's lock:
/// `(namespace, key, the value it holds last at the key, the value)`. The
/// store runs it and keeps nothing it refuses; what it checks is Core's.
pub type AppendCheck<'a> =
    &'a (dyn Fn(&[u8], &[u8; 32], Option<&[u8]>, &[u8]) -> std::result::Result<(), String> + Sync);

/// An append its check refused: why. Nothing of its write was kept.
#[derive(Debug)]
pub struct AppendRefused(pub String);

impl std::fmt::Display for AppendRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the append was refused: {}", self.0)
    }
}

impl std::error::Error for AppendRefused {}

/// Keep `value` for `(namespace, key)`, after anything already held there,
/// and return its arrival record's `(index, running hash)` (storage spec
/// §6, §14), once `check` admits it after the value held last. The write is
/// durable before it is acknowledged.
pub async fn put_cell(
    pool: &Pool,
    namespace: &[u8],
    key: &[u8],
    value: &[u8],
    check: AppendCheck<'_>,
) -> Result<(u64, [u8; 32])> {
    let mut client = pool.get().await?;
    let tx = begin_durable_write(&mut client).await?;
    lock_cells(&tx, [(namespace, key)]).await?;
    let record = append_cell_entry(&tx, namespace, key, value, check).await?;
    tx.commit().await?;
    Ok(record)
}

/// Several keys in ONE durable transaction: every entry is kept after
/// anything already at its key, or none of them is. An entry that names no
/// coordinate — an empty namespace, a key that is not 32 bytes — makes the
/// whole batch nothing; it is not a value the member could refuse, it is
/// not a cell. Returns each entry's `(index, running hash)` in batch order.
pub async fn put_cells(
    pool: &Pool,
    entries: &[(Vec<u8>, Vec<u8>, Vec<u8>)],
    check: AppendCheck<'_>,
) -> Result<Vec<(u64, [u8; 32])>> {
    if entries
        .iter()
        .any(|(namespace, key, _)| namespace.is_empty() || key.len() != 32)
    {
        anyhow::bail!("batch put: an entry names no cell");
    }
    let mut client = pool.get().await?;
    let tx = begin_durable_write(&mut client).await?;
    lock_cells(
        &tx,
        entries
            .iter()
            .map(|(namespace, key, _)| (namespace.as_slice(), key.as_slice())),
    )
    .await?;
    let mut records = Vec::with_capacity(entries.len());
    for (namespace, key, value) in entries {
        records.push(append_cell_entry(&tx, namespace, key, value, check).await?);
    }
    tx.commit().await?;
    Ok(records)
}

/// Take the advisory lock of every cell a write touches, each once and in
/// ascending lock-id order, before anything is appended. The locks serialise
/// concurrent puts to one key so no two entries can claim the same arrival
/// index (the unique index is the backstop); one global order means two
/// batches over the same keys queue instead of deadlocking.
async fn lock_cells<'a>(
    tx: &deadpool_postgres::Transaction<'_>,
    cells: impl IntoIterator<Item = (&'a [u8], &'a [u8])>,
) -> Result<()> {
    let mut ids = Vec::new();
    for (namespace, key) in cells {
        let key32: [u8; 32] = key
            .try_into()
            .map_err(|_| anyhow::anyhow!("cell key is not 32 bytes"))?;
        let lock = dsm::storage_cell::leaf_key(namespace, &key32);
        ids.push(i64::from_be_bytes([
            lock[0], lock[1], lock[2], lock[3], lock[4], lock[5], lock[6], lock[7],
        ]));
    }
    ids.sort_unstable();
    ids.dedup();
    for id in ids {
        tx.execute("SELECT pg_advisory_xact_lock($1)", &[&id])
            .await?;
    }
    Ok(())
}

/// Append one entry inside `tx`, whose cell lock [`lock_cells`] already
/// holds: extend the key's running hash, insert.
async fn append_cell_entry(
    tx: &deadpool_postgres::Transaction<'_>,
    namespace: &[u8],
    key: &[u8],
    value: &[u8],
    check: AppendCheck<'_>,
) -> Result<(u64, [u8; 32])> {
    let key32: [u8; 32] = key
        .try_into()
        .map_err(|_| anyhow::anyhow!("cell key is not 32 bytes"))?;
    let last = tx
        .query_opt(
            "SELECT arrival_index, running_hash, value FROM cells
             WHERE namespace = $1 AND cell_key = $2
             ORDER BY arrival_index DESC LIMIT 1",
            &[&namespace, &key],
        )
        .await?;
    let last_value: Option<Vec<u8>> = last.as_ref().map(|row| row.get(2));
    check(namespace, &key32, last_value.as_deref(), value)
        .map_err(|why| anyhow::Error::new(AppendRefused(why)))?;
    let (prev_index, prev_hash) = match last {
        Some(row) => {
            let i: i64 = row.get(0);
            let h: Vec<u8> = row.get(1);
            let h: [u8; 32] = h
                .as_slice()
                .try_into()
                .map_err(|_| anyhow::anyhow!("stored running hash is not 32 bytes"))?;
            (u64::try_from(i)?, h)
        }
        None => (0, dsm::storage_cell::running_hash_init(namespace, &key32)),
    };
    let index = prev_index + 1;
    let running_hash =
        dsm::storage_cell::running_hash_next(&prev_hash, &dsm::storage_cell::entry_digest(value));
    tx.execute(
        "INSERT INTO cells (namespace, cell_key, value, arrival_index, running_hash)
         VALUES ($1, $2, $3, $4, $5)",
        &[
            &namespace,
            &key,
            &value,
            &i64::try_from(index)?,
            &running_hash.as_slice(),
        ],
    )
    .await?;
    Ok((index, running_hash))
}

/// Everything held for `(namespace, key)`, in the order it arrived: the
/// store's own tests read through this; nothing served does.
#[cfg(test)]
pub async fn get_cell_values(pool: &Pool, namespace: &[u8], key: &[u8]) -> Result<Vec<Vec<u8>>> {
    Ok(get_cell_entries(pool, namespace, key)
        .await?
        .into_iter()
        .map(|(v, _, _)| v)
        .collect())
}

/// One entry held at a key: its value, arrival index and running hash.
pub type CellEntry = (Vec<u8>, u64, [u8; 32]);

/// One page of a cell read (storage spec §6): the entries from the arrival
/// index read from on, and the arrival index the next page starts at, or 0
/// when this page reaches the last entry held.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CellPage {
    pub entries: Vec<CellEntry>,
    pub next: u64,
}

/// The page of `(namespace, key)` read from arrival index `from`: the entries
/// from `from` on, in arrival order, for at most
/// [`dsm::storage_cell::CELL_PAGE_VALUE_BYTES`] of values and
/// [`dsm::storage_cell::MAX_CELL_PAGE_ENTRIES`] entries, and always the first
/// of them. Only that many rows are read, so a key holding any number of
/// entries costs one page of them.
pub async fn get_cell_page(
    pool: &Pool,
    namespace: &[u8],
    key: &[u8],
    from: u64,
) -> Result<CellPage> {
    let from = i64::try_from(from)?;
    let most_bytes = i64::try_from(dsm::storage_cell::CELL_PAGE_VALUE_BYTES)?;
    let most_entries = i64::try_from(dsm::storage_cell::MAX_CELL_PAGE_ENTRIES)?;
    let client = pool.get().await?;
    let rows = client
        .query(
            "SELECT value, arrival_index, running_hash FROM (
               SELECT value, arrival_index, running_hash,
                      SUM(octet_length(value)) OVER (ORDER BY arrival_index) AS through,
                      ROW_NUMBER() OVER (ORDER BY arrival_index) AS nth
               FROM (SELECT value, arrival_index, running_hash FROM cells
                     WHERE namespace = $1 AND cell_key = $2 AND arrival_index >= $3
                     ORDER BY arrival_index LIMIT $5) first_rows
             ) page
             WHERE through <= $4 OR nth = 1
             ORDER BY arrival_index",
            &[&namespace, &key, &from, &most_bytes, &most_entries],
        )
        .await?;
    let entries = rows
        .iter()
        .map(|r| {
            let i: i64 = r.get(1);
            let h: Vec<u8> = r.get(2);
            let h: [u8; 32] = h
                .as_slice()
                .try_into()
                .map_err(|_| anyhow::anyhow!("stored running hash is not 32 bytes"))?;
            Ok((r.get::<_, Vec<u8>>(0), u64::try_from(i)?, h))
        })
        .collect::<Result<Vec<CellEntry>>>()?;
    let Some((_, last, _)) = entries.last() else {
        return Ok(CellPage { entries, next: 0 });
    };
    let more: bool = client
        .query_one(
            "SELECT EXISTS (SELECT 1 FROM cells
               WHERE namespace = $1 AND cell_key = $2 AND arrival_index > $3)",
            &[&namespace, &key, &i64::try_from(*last)?],
        )
        .await?
        .get(0);
    let next = if more { last + 1 } else { 0 };
    Ok(CellPage { entries, next })
}

/// Everything held for `(namespace, key)`, in arrival order, each with its
/// `(index, running hash)`: every page, read one after another as a reader
/// reads them.
pub async fn get_cell_entries(pool: &Pool, namespace: &[u8], key: &[u8]) -> Result<Vec<CellEntry>> {
    let mut entries = Vec::new();
    let mut from = 1;
    loop {
        let page = get_cell_page(pool, namespace, key, from).await?;
        entries.extend(page.entries);
        if page.next == 0 {
            return Ok(entries);
        }
        from = page.next;
    }
}

// ── ByteCommits (storage spec §14) ─────────────────────────────────────────

/// Close the next cycle if any cell entry has arrived since the last one:
/// stamp those entries with the new cycle, build the SMT over every cell's
/// latest committed entry, and store the ByteCommit chained to the previous
/// one — all in one durable transaction. Returns the latest ByteCommit
/// (the new one, or the existing one if nothing arrived), or `None` if this
/// node has never closed a cycle and holds no entries.
///
/// `committed` holds the node's own closer lock: a closer waits on it before
/// it takes a database connection, so closers queued behind one another hold
/// none. The advisory lock on [`CLOSE_LOCK`] still keeps closers of the same
/// database apart across processes.
///
/// The SMT is the previous cycle's with the entries this close stamps
/// written, and the bytes held are the previous cycle's cell bytes plus the
/// stamped entries' and every immutable object's: the leaf set as of the
/// latest ByteCommit is read whole from the store only when this process
/// does not hold it as of that very ByteCommit (see [`CommittedCells`]).
///
/// The leaf set held is replaced only once the new cycle is committed, and a
/// leaf set read from the store is held as soon as it is read. A close that
/// ends early — its caller went away, or its transaction failed and rolled
/// back — leaves the store at the ByteCommit the held leaf set is as of, so
/// the next close uses it instead of reading every cell again.
pub async fn close_cycle(
    pool: &Pool,
    committed: &CommittedCells,
    member_id: &[u8],
) -> Result<Option<dsm::storage_cell::ByteCommit>> {
    use prost::Message;
    if member_id.is_empty() || member_id.len() > dsm::storage_cell::MAX_MEMBER_ID_LEN {
        anyhow::bail!("member id cannot name a ByteCommit");
    }
    let mut kept = committed.closer.lock().await;
    let mut client = pool.get().await?;
    let tx = begin_durable_write(&mut client).await?;
    // One closer at a time; puts are not blocked.
    tx.execute("SELECT pg_advisory_xact_lock($1)", &[&CLOSE_LOCK])
        .await?;
    let last = tx
        .query_opt(
            "SELECT commit_pb FROM own_bytecommits ORDER BY cycle_index DESC LIMIT 1",
            &[],
        )
        .await?
        .map(|r| decode_commit(&r.get::<_, Vec<u8>>(0)))
        .transpose()?;
    let pending: bool = tx
        .query_one(
            "SELECT EXISTS (SELECT 1 FROM cells WHERE committed_cycle IS NULL)",
            &[],
        )
        .await?
        .get(0);
    // The leaf set as of `last`: the one this process holds when it is as of
    // that very ByteCommit, else read whole from the store and held at once.
    // It stays held whatever happens to this close until the new cycle is
    // committed: until then the store's latest ByteCommit is `last`.
    let base = match kept.as_ref().filter(|held| held.commit == last) {
        Some(held) => held.clone(),
        None => {
            let read = Arc::new(read_committed_leaves(&tx, last.clone()).await?);
            *kept = Some(read.clone());
            read
        }
    };
    if !pending {
        tx.commit().await?;
        if let Some(c) = &last {
            committed.keep(c.cycle_index, c.digest(), base.tree.clone());
        }
        return Ok(last);
    }
    let cycle = last.as_ref().map_or(1, |c| c.cycle_index + 1);
    let cycle_i64 = i64::try_from(cycle)?;
    // Exactly the entries that gain a cycle at or below this one: under the
    // close lock nothing else stamps an entry, and a stamp is never changed.
    let stamped = tx
        .query(
            "UPDATE cells SET committed_cycle = $1 WHERE committed_cycle IS NULL
             RETURNING namespace, cell_key, arrival_index, running_hash,
                       LENGTH(value)::BIGINT",
            &[&cycle_i64],
        )
        .await?
        .iter()
        .map(|r| Ok((row_to_leaf(r)?, u64::try_from(r.get::<_, i64>(4))?)))
        .collect::<Result<Vec<_>>>()?;
    // Writing the changed leaves is CPU work, kept off the threads that
    // serve requests.
    let mut next = tokio::task::spawn_blocking(move || base.advance(&stamped)).await??;
    let immutable_bytes: i64 = tx
        .query_one(
            "SELECT COALESCE(SUM(LENGTH(payload)), 0)::BIGINT FROM immutable_objects",
            &[],
        )
        .await?
        .get(0);
    let commit = dsm::storage_cell::ByteCommit {
        member_id: member_id.to_vec(),
        cycle_index: cycle,
        smt_root: *next.tree.root(),
        bytes_used: next
            .cell_bytes
            .checked_add(u64::try_from(immutable_bytes)?)
            .ok_or_else(|| anyhow!("the bytes this node holds overflow a u64"))?,
        parent_digest: last.as_ref().map_or([0u8; 32], |c| c.digest()),
    };
    let digest = commit.digest();
    tx.execute(
        "INSERT INTO own_bytecommits (cycle_index, digest, commit_pb) VALUES ($1, $2, $3)",
        &[
            &cycle_i64,
            &digest.as_slice(),
            &commit.to_proto().encode_to_vec(),
        ],
    )
    .await?;
    tx.commit().await?;
    committed.keep(cycle, digest, next.tree.clone());
    next.commit = Some(commit.clone());
    *kept = Some(Arc::new(next));
    Ok(Some(commit))
}

/// The leaf set committed as of `last`, read whole from the store: every
/// cell's latest entry stamped at or before its cycle, the tree over them,
/// and the bytes of every entry stamped by then.
async fn read_committed_leaves(
    tx: &deadpool_postgres::Transaction<'_>,
    last: Option<dsm::storage_cell::ByteCommit>,
) -> Result<CommittedLeaves> {
    let through = i64::try_from(last.as_ref().map_or(0, |c| c.cycle_index))?;
    let leaves = cell_leaves_tx(tx, through).await?;
    let cell_bytes: i64 = tx
        .query_one(
            "SELECT COALESCE(SUM(LENGTH(value)), 0)::BIGINT FROM cells
             WHERE committed_cycle <= $1",
            &[&through],
        )
        .await?
        .get(0);
    let cell_bytes = u64::try_from(cell_bytes)?;
    // The tree is built over every cell the node holds: CPU work, kept off
    // the threads that serve requests.
    Ok(
        tokio::task::spawn_blocking(move || CommittedLeaves::read(last, &leaves, cell_bytes))
            .await?,
    )
}

/// The advisory lock closers of one database take, so two processes on the
/// same database never close at once.
pub const CLOSE_LOCK: i64 = 0x4453_4D42_434C_4F53;

fn decode_commit(bytes: &[u8]) -> Result<dsm::storage_cell::ByteCommit> {
    use prost::Message;
    let p = dsm::types::proto::ByteCommitV4::decode(bytes)?;
    dsm::storage_cell::ByteCommit::from_proto(&p)
        .ok_or_else(|| anyhow::anyhow!("stored ByteCommit is malformed"))
}

/// Every cell's latest entry committed at or before `cycle`.
async fn cell_leaves_tx(
    tx: &deadpool_postgres::Transaction<'_>,
    cycle: i64,
) -> Result<Vec<CellLeaf>> {
    let rows = tx
        .query(
            "SELECT DISTINCT ON (namespace, cell_key)
                    namespace, cell_key, arrival_index, running_hash
             FROM cells WHERE committed_cycle <= $1
             ORDER BY namespace, cell_key, arrival_index DESC",
            &[&cycle],
        )
        .await?;
    rows.iter().map(row_to_leaf).collect()
}

fn row_to_leaf(r: &tokio_postgres::Row) -> Result<CellLeaf> {
    let key: Vec<u8> = r.get(1);
    let i: i64 = r.get(2);
    let h: Vec<u8> = r.get(3);
    Ok((
        r.get(0),
        key.as_slice()
            .try_into()
            .map_err(|_| anyhow::anyhow!("cell key is not 32 bytes"))?,
        u64::try_from(i)?,
        h.as_slice()
            .try_into()
            .map_err(|_| anyhow::anyhow!("stored running hash is not 32 bytes"))?,
    ))
}

/// Where `(namespace, key)` ends at this node, read as of one moment: the
/// cycle of the node's latest ByteCommit (0 when it has closed none: cycles
/// count from 1); the arrival index of the cell's last entry that ByteCommit
/// commits (0 when it commits none: an entry is stamped with its cycle where
/// the cycle closes); and the arrival index of the cell's last entry (0 when
/// it holds none).
pub async fn cell_ends(pool: &Pool, namespace: &[u8], key: &[u8]) -> Result<(u64, u64, u64)> {
    let client = pool.get().await?;
    let row = client
        .query_one(
            "SELECT (SELECT COALESCE(MAX(cycle_index), 0) FROM own_bytecommits),
                    (SELECT COALESCE(MAX(arrival_index), 0) FROM cells
                      WHERE namespace = $1 AND cell_key = $2
                        AND committed_cycle IS NOT NULL),
                    (SELECT COALESCE(MAX(arrival_index), 0) FROM cells
                      WHERE namespace = $1 AND cell_key = $2)",
            &[&namespace, &key],
        )
        .await?;
    Ok((
        u64::try_from(row.get::<_, i64>(0))?,
        u64::try_from(row.get::<_, i64>(1))?,
        u64::try_from(row.get::<_, i64>(2))?,
    ))
}

/// This node's ByteCommit for `cycle`, or its latest when `cycle` is `None`.
pub async fn get_own_bytecommit(
    pool: &Pool,
    cycle: Option<u64>,
) -> Result<Option<dsm::storage_cell::ByteCommit>> {
    let client = pool.get().await?;
    let row = match cycle {
        Some(t) => {
            client
                .query_opt(
                    "SELECT commit_pb FROM own_bytecommits WHERE cycle_index = $1",
                    &[&i64::try_from(t)?],
                )
                .await?
        }
        None => {
            client
                .query_opt(
                    "SELECT commit_pb FROM own_bytecommits ORDER BY cycle_index DESC LIMIT 1",
                    &[],
                )
                .await?
        }
    };
    row.map(|r| decode_commit(&r.get::<_, Vec<u8>>(0)))
        .transpose()
}

/// The proof that this node's ByteCommit for `cycle` commits `(namespace,
/// key)`'s latest entry as of that cycle. `None` if the cycle does not exist
/// or the cell had no entry committed by then.
///
/// The cell's own row is read first, so a cell the cycle does not commit is
/// answered from that one row, and never makes the node read or build
/// anything over its other cells. A cycle's leaf set never changes once it
/// closes, so its tree is built once: a tree `committed` keeps for the
/// cycle's ByteCommit answers, and a cycle whose tree is not kept (an old
/// one, or any after a restart) is built from the store and kept, one build
/// at a time ([`CommittedCells`]). A proof that needs that build while
/// [`super::TREE_BUILDS_QUEUED`] proofs already hold or wait for it is
/// refused with [`super::TreeBuildsFull`], before it waits.
pub async fn cell_commit_proof(
    pool: &Pool,
    committed: &CommittedCells,
    namespace: &[u8],
    key: &[u8; 32],
    cycle: u64,
) -> Result<Option<dsm::storage_cell::CellCommitProof>> {
    let cycle_i64 = i64::try_from(cycle)?;
    let (digest, (index, running_hash)) = {
        let mut client = pool.get().await?;
        let tx = client.build_transaction().read_only(true).start().await?;
        let Some(digest) = tx
            .query_opt(
                "SELECT digest FROM own_bytecommits WHERE cycle_index = $1",
                &[&cycle_i64],
            )
            .await?
        else {
            return Ok(None);
        };
        let digest: [u8; 32] = digest
            .get::<_, Vec<u8>>(0)
            .as_slice()
            .try_into()
            .map_err(|e| anyhow!("stored ByteCommit digest is not 32 bytes: {e}"))?;
        // The cell's latest entry as of the cycle: the leaf the cycle's tree
        // holds for it.
        let latest = tx
            .query_opt(
                "SELECT namespace, cell_key, arrival_index, running_hash FROM cells
                 WHERE namespace = $1 AND cell_key = $2 AND committed_cycle <= $3
                 ORDER BY arrival_index DESC LIMIT 1",
                &[&namespace, &key.as_slice(), &cycle_i64],
            )
            .await?
            .map(|r| row_to_leaf(&r))
            .transpose()?;
        tx.commit().await?;
        let Some((_, _, index, running_hash)) = latest else {
            return Ok(None);
        };
        (digest, (index, running_hash))
    };
    let proof_from = |tree: &dsm::merkle::sparse_merkle_tree::SparseMerkleTree| {
        dsm::storage_cell::CellCommitProof::from_tree(tree, namespace, key, index, running_hash)
    };
    if let Some(tree) = committed.tree_at(cycle, &digest) {
        return Ok(proof_from(&tree));
    }
    let _building = committed.hold_tree_build().await?;
    // The build this proof waited behind may have been for its cycle.
    if let Some(tree) = committed.tree_at(cycle, &digest) {
        return Ok(proof_from(&tree));
    }
    let leaves = {
        let mut client = pool.get().await?;
        let tx = client.transaction().await?;
        let leaves = cell_leaves_tx(&tx, cycle_i64).await?;
        tx.commit().await?;
        leaves
    };
    // The tree is built over every cell the node holds: CPU work, kept off
    // the threads that serve requests.
    let tree = tokio::task::spawn_blocking(move || {
        dsm::storage_cell::cell_tree(leaves.iter().map(|(n, k, i, h)| (n.as_slice(), k, *i, h)))
    })
    .await?;
    let proof = proof_from(&tree);
    committed.keep(cycle, digest, Arc::new(tree));
    Ok(proof)
}

/// Keep ByteCommits this node fetched from their members themselves, in one
/// durable transaction. Idempotent for identical bytes; a different
/// ByteCommit for a cycle already held is kept beside the first as evidence.
/// Returns how many were not already held.
pub async fn mirror_put(pool: &Pool, commits: &[dsm::storage_cell::ByteCommit]) -> Result<u64> {
    use prost::Message;
    let mut client = pool.get().await?;
    let tx = begin_durable_write(&mut client).await?;
    let insert = tx
        .prepare(
            "INSERT INTO bytecommit_mirror (member_id, cycle_index, digest, commit_pb)
             VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING",
        )
        .await?;
    let mut inserted = 0u64;
    for commit in commits {
        inserted += tx
            .execute(
                &insert,
                &[
                    &commit.member_id,
                    &i64::try_from(commit.cycle_index)?,
                    &commit.digest().as_slice(),
                    &commit.to_proto().encode_to_vec(),
                ],
            )
            .await?;
    }
    tx.commit().await?;
    Ok(inserted)
}

/// The cycles from `from` through `through` at which this node mirrored any
/// ByteCommit of `member_id`.
pub async fn mirror_cycles_held(
    pool: &Pool,
    member_id: &[u8],
    from: u64,
    through: u64,
) -> Result<std::collections::BTreeSet<u64>> {
    let client = pool.get().await?;
    let rows = client
        .query(
            "SELECT DISTINCT cycle_index FROM bytecommit_mirror
             WHERE member_id = $1 AND cycle_index BETWEEN $2 AND $3",
            &[&member_id, &i64::try_from(from)?, &i64::try_from(through)?],
        )
        .await?;
    rows.iter()
        .map(|r| Ok(u64::try_from(r.get::<_, i64>(0))?))
        .collect()
}

/// Every distinct ByteCommit this node mirrored for `member_id` at `cycle`.
pub async fn mirror_get(
    pool: &Pool,
    member_id: &[u8],
    cycle: u64,
) -> Result<Vec<dsm::storage_cell::ByteCommit>> {
    let client = pool.get().await?;
    let rows = client
        .query(
            "SELECT commit_pb FROM bytecommit_mirror
             WHERE member_id = $1 AND cycle_index = $2 ORDER BY digest",
            &[&member_id, &i64::try_from(cycle)?],
        )
        .await?;
    rows.iter()
        .map(|r| decode_commit(&r.get::<_, Vec<u8>>(0)))
        .collect()
}

/// Append a content address under `locator`. Never removed.
pub async fn append_index(pool: &Pool, locator: &[u8], addr: &[u8]) -> Result<()> {
    let mut client = pool.get().await?;
    let tx = begin_durable_write(&mut client).await?;
    tx.execute(
        "INSERT INTO index_entries (locator, addr) VALUES ($1, $2)",
        &[&locator, &addr],
    )
    .await?;
    tx.commit().await?;
    Ok(())
}

/// Addresses under `locator` with `seq > after`, in append order, at most
/// `limit`. Returns `(seq, addr)` so a reader can page from the last `seq`.
pub async fn read_index(
    pool: &Pool,
    locator: &[u8],
    after: i64,
    limit: i64,
) -> Result<Vec<(i64, Vec<u8>)>> {
    let client = pool.get().await?;
    let rows = client
        .query(
            "SELECT seq, addr FROM index_entries WHERE locator = $1 AND seq > $2 \
             ORDER BY seq ASC LIMIT $3",
            &[&locator, &after, &limit],
        )
        .await?;
    Ok(rows
        .iter()
        .map(|r| (r.get::<_, i64>(0), r.get::<_, Vec<u8>>(1)))
        .collect())
}
