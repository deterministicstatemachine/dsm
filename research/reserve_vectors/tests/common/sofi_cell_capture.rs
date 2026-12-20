// Every cell a row's verdict reads, kept with Core's own reading of it (`vectors/sofi_cell_keyed_trader.bin`,
// `vectors/sofi_cell_release_trader.bin`, `vectors/sofi_cell_keyed_trader_u.bin`): the input of the SoFi cell reader (mark 42, `guests/sofi_cell.py`, reference
// `vault_step::sofi_cell_program`).
//
// While a row is captured (`start` .. `take`), each cell `written` or `written_read` builds evidence for is kept with
// three readings of it, each Core's (`route_chain::evaluate` and `route_chain::completion_proof` over the reads, every
// seat's log folded by `HeldLog::of` keeping what the cell's own `keeps` keeps):
// - `honest`: the evidence the row's verdict read, byte for byte (each seat holds the cell's copy alone, every seat
//   committed at cycle 1, each later seat's view of the leader the leader's ByteCommit);
// - `busy`: the leader holds, before its copy, bytes that are no route entry, an entry of another key and a position-0
//   copy of the cell whose value the cell's recognizer refuses, and an entry after it; its ByteCommit is at cycle 2 over
//   its whole log, following its cycle-1 ByteCommit over the entries up to its copy. Each later seat holds an entry
//   before its copy and one after, its ByteCommit opening the last; seat 1 sees the leader at cycle 1, the others at
//   cycle 2. Core reads the same value Final;
// - `preserved`: one later seat holds the copy, the others an entry of no route: Core reads it Preserved, not Final.
// The recognizer the readings run is the cell's (`keeps` on the value's position-0 copy, which is the cell's recognizer
// on the value itself), and the id kept is the value's entry digest. A value the cell's recognizer refuses (a row
// Core leaves unsettled at that cell) is kept with Core's reading of it: open in all three.
use std::cell::RefCell;

use dsm::route_chain::{
    completion_proof, evaluate, leader_copy, CellEvidence, CellReading, ChainSlot, ChainState, CommittedAt, HeldLog,
    RouteEntry, RoutedCell, SeatEvidence, ROUTE_LEN,
};
use dsm::storage_cell::{cell_tree, entry_digest, replay, ByteCommit, CellCommitProof};

type D32 = [u8; 32];

/// What a seat's log holds at one arrival: bytes, or the cell's copy for the seat's own route position (the leader's
/// carrying nothing, a later seat's the leader's record alone).
#[derive(Clone)]
pub enum Entry {
    Raw(Vec<u8>),
    Copy,
}

pub struct Reading {
    pub variant: &'static str,
    pub logs: Vec<Vec<Entry>>,
    pub committed: Vec<CommittedAt>,
    pub leader_seen: Vec<Option<CommittedAt>>,
    pub state: &'static str,
    pub id: Option<D32>,
    pub proof: Option<Vec<ChainSlot>>,
}

pub struct Captured {
    pub namespace: Vec<u8>,
    pub key: D32,
    pub seed: D32,
    pub value: Vec<u8>,
    pub readings: Vec<Reading>,
}

thread_local! {
    static CAPTURE: RefCell<Option<Vec<Captured>>> = const { RefCell::new(None) };
}

/// Begin capturing a row's cells.
pub fn start() {
    CAPTURE.with(|c| *c.borrow_mut() = Some(Vec::new()));
}

/// The cells captured since `start`, in the order the verdict read them; capturing stops.
pub fn take() -> Vec<Captured> {
    CAPTURE.with(|c| c.borrow_mut().take()).unwrap_or_default()
}

fn closed(seat: &[u8], namespace: &[u8], key: &D32, log: &[Vec<u8>], cycle: u64, parent: Option<ByteCommit>, zero: D32) -> Result<CommittedAt, String> {
    let &(index, running_hash) = replay(namespace, key, log).last().ok_or("a seat with nothing at the cell")?;
    let tree = cell_tree([(namespace, key, index, &running_hash)]);
    let proof = CellCommitProof::from_tree(&tree, namespace, key, index, running_hash).ok_or("no inclusion proof")?;
    Ok(CommittedAt {
        commit: ByteCommit {
            member_id: seat.to_vec(),
            cycle_index: cycle,
            smt_root: *tree.root(),
            bytes_used: log.iter().map(Vec::len).sum::<usize>() as u64,
            parent_digest: parent.as_ref().map_or(zero, ByteCommit::digest),
        },
        parent,
        proof,
    })
}

/// The bytes of a seat's log, its copies laid out as Core's writer lays them out.
fn bytes_of(cell: &RoutedCell, value: &[u8], logs: &[Vec<Entry>]) -> Result<Vec<Vec<Vec<u8>>>, String> {
    let leader = leader_copy(cell, value);
    let leader_log: Vec<Vec<u8>> = logs[0].iter().map(|e| match e {
        Entry::Raw(b) => b.clone(),
        Entry::Copy => leader.encode(),
    }).collect();
    // The record the leader returned for its copy, whatever the cell's recognizer makes of the value (as
    // `written_read` finds it, keeping every entry).
    let all = |_: &RouteEntry| true;
    let record = dsm::route_chain::leader_copy_record(cell, value, &HeldLog::of(cell, &leader_log, &all)).ok_or("no leader record")?;
    let mut out = vec![leader_log];
    for (position, log) in logs.iter().enumerate().skip(1) {
        let copy = leader.after_leader(position, ChainSlot::Link(record.clone()), cell.route()).ok_or("no route position")?;
        out.push(log.iter().map(|e| match e {
            Entry::Raw(b) => b.clone(),
            Entry::Copy => copy.encode(),
        }).collect());
    }
    Ok(out)
}

/// What a producer checks of Core's own reader over a reading's evidence (a kind's resolution and its `passed_over`).
pub type Check<'a> = &'a dyn Fn(&CellEvidence) -> Result<(), String>;

fn read(cell: &RoutedCell, keep: &dyn Fn(&RouteEntry) -> bool, value: &[u8], variant: &'static str, logs: Vec<Vec<Entry>>, commit: &dyn Fn(usize, &[Vec<u8>]) -> Result<(CommittedAt, Option<CommittedAt>), String>) -> Result<Reading, String> {
    read_checked(cell, keep, value, variant, logs, commit, None)
}

fn read_checked(cell: &RoutedCell, keep: &dyn Fn(&RouteEntry) -> bool, value: &[u8], variant: &'static str, logs: Vec<Vec<Entry>>, commit: &dyn Fn(usize, &[Vec<u8>]) -> Result<(CommittedAt, Option<CommittedAt>), String>, check: Option<Check<'_>>) -> Result<Reading, String> {
    let bytes = bytes_of(cell, value, &logs)?;
    let mut committed = Vec::new();
    let mut leader_seen = Vec::new();
    for (position, log) in bytes.iter().enumerate() {
        let (c, seen) = commit(position, log)?;
        committed.push(c);
        leader_seen.push(seen);
    }
    // A checked reading keeps every entry in each seat's held log, so Core's reader meets each copy itself and records
    // why it passes one over (a keeper folding with `keep` drops them before the reader: passed over all the same).
    let all = |_: &RouteEntry| true;
    let ev = CellEvidence {
        seats: bytes
            .iter()
            .zip(committed.iter().cloned().zip(leader_seen.iter().cloned()))
            .map(|(log, (c, seen))| SeatEvidence { values: Some(HeldLog::of(cell, log, if check.is_some() { &all } else { keep })), committed: Some(c), leader_seen: seen })
            .collect(),
    };
    if let Some(check) = check {
        check(&ev).map_err(|m| format!("{variant}: {m}"))?;
    }
    let recognize = |bytes: &[u8]| keep(&leader_copy(cell, bytes)).then(|| (entry_digest(bytes), ()));
    let reading = evaluate(cell, &ev, recognize).map_err(|m| format!("{variant}: Core's reading is missing {m:?}"))?;
    let (state, id) = match reading {
        CellReading::Open => ("open", None),
        CellReading::Held { id, state, .. } => (
            match state {
                ChainState::Final => "final",
                ChainState::Preserved => "preserved",
                _ => "leader-held",
            },
            Some(id),
        ),
    };
    let proof = completion_proof(cell, &ev, recognize).map_err(|m| format!("{variant}: Core's completion is missing {m:?}"))?.map(|((), p)| p.slots);
    Ok(Reading { variant, logs, committed, leader_seen, state, id, proof })
}

/// Keep `value` at `cell` with Core's three readings, when a row is being captured. `zero` is the parent digest a
/// ByteCommit at cycle 1 carries.
pub fn capture(cell: &RoutedCell, keep: &dyn Fn(&RouteEntry) -> bool, value: &[u8], zero: D32) -> Result<(), String> {
    if CAPTURE.with(|c| c.borrow().is_none()) {
        return Ok(());
    }
    let (ns, key) = (cell.namespace(), cell.key());
    let seats = cell.route().seats().to_vec();
    let junk = |n: u8| Entry::Raw(format!("DSM/cell-vector/not-a-route-entry/{n}").into_bytes());
    let mut other_key = *key;
    other_key[31] ^= 1;
    let other = RouteEntry::at_leader(ns.to_vec(), other_key, b"DSM/cell-vector/other-key".to_vec(), cell.route());
    let refused = RouteEntry::at_leader(ns.to_vec(), *key, b"DSM/cell-vector/refused-value".to_vec(), cell.route());
    if keep(&refused) || keep(&other) {
        return Err("the cell's recognizer does not refuse the vector's refused entries".into());
    }
    let recognized = keep(&leader_copy(cell, value));

    let lead = closed(&seats[0], ns, key, &[leader_copy(cell, value).encode()], 1, None, zero)?;
    let honest = read(cell, keep, value, "honest", vec![vec![Entry::Copy]; ROUTE_LEN], &|position, log| {
        Ok((closed(&seats[position], ns, key, log, 1, None, zero)?, (position > 0).then(|| lead.clone())))
    })?;

    let leader_log = vec![junk(1), Entry::Raw(other.encode()), Entry::Raw(refused.encode()), Entry::Copy, junk(2)];
    let mut logs = vec![leader_log];
    for _ in 1..ROUTE_LEN {
        logs.push(vec![junk(3), Entry::Copy, junk(4)]);
    }
    let leader_bytes = bytes_of(cell, value, &logs)?.remove(0);
    let lead1 = closed(&seats[0], ns, key, &leader_bytes[..4], 1, None, zero)?;
    let lead2 = closed(&seats[0], ns, key, &leader_bytes, 2, Some(lead1.commit.clone()), zero)?;
    let busy = read(cell, keep, value, "busy", logs, &|position, log| {
        if position == 0 {
            return Ok((lead2.clone(), None));
        }
        let seen = if position == 1 { lead1.clone() } else { lead2.clone() };
        Ok((closed(&seats[position], ns, key, log, 1, None, zero)?, Some(seen)))
    })?;

    let mut logs = vec![vec![Entry::Copy], vec![Entry::Copy]];
    for _ in 2..ROUTE_LEN {
        logs.push(vec![junk(5)]);
    }
    let preserved = read(cell, keep, value, "preserved", logs, &|position, log| {
        Ok((closed(&seats[position], ns, key, log, 1, None, zero)?, (position > 0).then(|| lead.clone())))
    })?;

    let held = if recognized { ("final", "final", "preserved") } else { ("open", "open", "open") };
    if (honest.state, busy.state, preserved.state) != held
        || honest.id != recognized.then(|| entry_digest(value))
        || busy.id != honest.id
    {
        return Err(format!("Core reads the vector's cell {} / {} / {}", honest.state, busy.state, preserved.state));
    }
    CAPTURE.with(|c| {
        if let Some(cells) = c.borrow_mut().as_mut() {
            cells.push(Captured { namespace: ns.to_vec(), key: *key, seed: *cell.seed(), value: value.to_vec(), readings: vec![honest, busy, preserved] });
        }
    });
    Ok(())
}

/// The route layer (`route_chain.rs` 1131-1136 `is_cell_copy_at`, 390-400 `fits`), outside admission: `value` written at
/// `cell` (`honest`), and a reading `route` in which the leader holds, before its copy, three well-formed route entries
/// of the same namespace, key and value that Core's reader passes over for the route alone: the value's copy at
/// position 1 (carrying the honest leader record), its position-0 copy seated at route seat 1, and its position-0 copy
/// seated at a member id one byte longer than the leader's. Every seat commits once at cycle 1, each later seat seeing
/// the leader's ByteCommit. Each entry is checked as Core decodes it; the cell's own recognizer (`keep`) refuses both
/// seated copies and keeps the position-1 copy only as seat 1's (the leader read takes position 0 alone); Core reads the cell Final at the value through both readings.
pub fn route_layer(cell: &RoutedCell, keep: &dyn Fn(&RouteEntry) -> bool, value: &[u8], zero: D32) -> Result<Captured, String> {
    let (ns, key) = (cell.namespace(), cell.key());
    let route = cell.route();
    let seats = route.seats().to_vec();
    let leader = leader_copy(cell, value);
    let all = |_: &RouteEntry| true;
    let record = dsm::route_chain::leader_copy_record(cell, value, &HeldLog::of(cell, &[leader.encode()], &all)).ok_or("no leader record")?;
    let later = leader.after_leader(1, ChainSlot::Link(record), route).ok_or("no route position 1")?;
    let other_seat = RouteEntry { seat: seats[1].clone(), ..leader.clone() };
    let mut longer = seats[0].clone();
    longer.push(0);
    let longer_seat = RouteEntry { seat: longer, ..leader.clone() };
    for (what, e, position, fits) in [("position 1", &later, 1, true), ("seat 1", &other_seat, 0, false), ("a longer seat", &longer_seat, 0, false)] {
        let d = RouteEntry::decode(&e.encode()).ok_or_else(|| format!("{what}: Core does not decode the entry"))?;
        if d != *e || d.namespace != ns || d.key != *key || d.value != value || d.position != position || d.fits(route) != fits {
            return Err(format!("{what}: not the entry the route layer passes over"));
        }
        // Core's leader read takes position-0 copies only (`first_at_leader` over `log.copies(cell, 0)`); the
        // position-1 copy is the cell's copy for seat 1 (`keep` holds it there), never a leader copy. The others are
        // not the cell's copy at any position.
        if keep(e) != (position != 0) {
            return Err(format!("{what}: the cell's recognizer reads it otherwise"));
        }
    }
    before_leader(cell, keep, value, zero, "route", vec![later.encode(), other_seat.encode(), longer_seat.encode()], None)
}

/// `value` written at `cell` (`honest`), and a reading `variant` in which the leader holds `before` (raw entries, in
/// arrival order) before its copy. Every seat commits once at cycle 1, each later seat seeing the leader's ByteCommit;
/// `check` sees the evidence of `variant`. Core reads the cell Final at the value through both readings.
pub fn before_leader(cell: &RoutedCell, keep: &dyn Fn(&RouteEntry) -> bool, value: &[u8], zero: D32, variant: &'static str, before: Vec<Vec<u8>>, check: Option<Check<'_>>) -> Result<Captured, String> {
    let (ns, key) = (cell.namespace(), cell.key());
    let seats = cell.route().seats().to_vec();
    let leader = leader_copy(cell, value);
    if !keep(&leader) {
        return Err("the cell's recognizer refuses the leader's copy".into());
    }
    let lead = closed(&seats[0], ns, key, &[leader.encode()], 1, None, zero)?;
    let honest = read(cell, keep, value, "honest", vec![vec![Entry::Copy]; ROUTE_LEN], &|position, log| {
        Ok((closed(&seats[position], ns, key, log, 1, None, zero)?, (position > 0).then(|| lead.clone())))
    })?;
    let mut leader_log: Vec<Entry> = before.into_iter().map(Entry::Raw).collect();
    leader_log.push(Entry::Copy);
    let mut logs = vec![leader_log];
    for _ in 1..ROUTE_LEN {
        logs.push(vec![Entry::Copy]);
    }
    let leader_bytes = bytes_of(cell, value, &logs)?.remove(0);
    let lead1 = closed(&seats[0], ns, key, &leader_bytes, 1, None, zero)?;
    let busy = read_checked(cell, keep, value, variant, logs, &|position, log| {
        if position == 0 {
            return Ok((lead1.clone(), None));
        }
        Ok((closed(&seats[position], ns, key, log, 1, None, zero)?, Some(lead1.clone())))
    }, check)?;
    let id = Some(entry_digest(value));
    if (honest.state, busy.state) != ("final", "final") || honest.id != id || busy.id != id {
        return Err(format!("Core reads the cell {} / {}", honest.state, busy.state));
    }
    Ok(Captured { namespace: ns.to_vec(), key: *key, seed: *cell.seed(), value: value.to_vec(), readings: vec![honest, busy] })
}

fn commit_bytes(out: &mut Vec<u8>, c: &ByteCommit) {
    out.extend_from_slice(&(c.member_id.len() as u16).to_be_bytes());
    out.extend_from_slice(&c.member_id);
    out.extend_from_slice(&c.cycle_index.to_be_bytes());
    out.extend_from_slice(&c.smt_root);
    out.extend_from_slice(&c.bytes_used.to_be_bytes());
    out.extend_from_slice(&c.parent_digest);
}

/// A seat's ByteCommit with its parent and its opening of the cell: the ByteCommit, 1 and the parent or 0, the leaf's
/// index (u64) and running hash, and the id of its siblings (deepest first) in `siblings`, where each list is kept once
/// under the entry digest of its bytes.
pub fn committed_bytes(c: &CommittedAt, siblings: &mut std::collections::BTreeMap<D32, Vec<u8>>) -> Vec<u8> {
    let mut out = Vec::new();
    commit_bytes(&mut out, &c.commit);
    match &c.parent {
        Some(p) => {
            out.push(1);
            commit_bytes(&mut out, p);
        }
        None => out.push(0),
    }
    out.extend_from_slice(&c.proof.index.to_be_bytes());
    out.extend_from_slice(&c.proof.running_hash);
    let list: Vec<u8> = c.proof.smt_proof.siblings.concat();
    let id = entry_digest(&list);
    siblings.entry(id).or_insert(list);
    out.extend_from_slice(&id);
    out
}

/// A seat's log: the count (u32), then each entry: 0, its length (u32) and its bytes; or 1, the cell's copy.
pub fn log_bytes(log: &[Entry]) -> Vec<u8> {
    let mut out = (log.len() as u32).to_be_bytes().to_vec();
    for e in log {
        match e {
            Entry::Raw(b) => {
                out.push(0);
                out.extend_from_slice(&(b.len() as u32).to_be_bytes());
                out.extend_from_slice(b);
            }
            Entry::Copy => out.push(1),
        }
    }
    out
}

/// A completion proof's slots: the count (u8), each 0 (no response) or 1, the record's index (u64) and running hash.
pub fn proof_bytes(slots: &[ChainSlot]) -> Vec<u8> {
    let mut out = vec![slots.len() as u8];
    for s in slots {
        match s {
            ChainSlot::Link(r) => {
                out.push(1);
                out.extend_from_slice(&r.index.to_be_bytes());
                out.extend_from_slice(&r.running_hash);
            }
            _ => out.push(0),
        }
    }
    out
}

/// A row's captured cells as fields, through `put(name, bytes)`: `{row}_cells` (their count, u32), then for the n-th,
/// `{row}_c{n}_namespace`, `_key`, `_seed`, `_value_id` (the value is `value_{hex of its id}`, once in `values`), and
/// for each reading `{row}_c{n}_{variant}_s{seat}_log`, `_s{seat}_committed`, `_s{seat}_seen` (absent at the leader),
/// `{row}_c{n}_{variant}_state` and, when held, `_id` and, when final, `_proof`.
pub fn put_row(
    put: &mut dyn FnMut(&str, &[u8]),
    values: &mut std::collections::BTreeMap<D32, Vec<u8>>,
    siblings: &mut std::collections::BTreeMap<D32, Vec<u8>>,
    row: &str,
    cells: &[Captured],
) {
    put(&format!("{row}_cells"), &(cells.len() as u32).to_be_bytes());
    for (n, c) in cells.iter().enumerate() {
        let p = format!("{row}_c{n}");
        let id = entry_digest(&c.value);
        values.entry(id).or_insert_with(|| c.value.clone());
        put(&format!("{p}_namespace"), &c.namespace);
        put(&format!("{p}_key"), &c.key);
        put(&format!("{p}_seed"), &c.seed);
        put(&format!("{p}_value_id"), &id);
        for r in &c.readings {
            let q = format!("{p}_{}", r.variant);
            for (s, log) in r.logs.iter().enumerate() {
                put(&format!("{q}_s{s}_log"), &log_bytes(log));
                put(&format!("{q}_s{s}_committed"), &committed_bytes(&r.committed[s], siblings));
                if let Some(seen) = &r.leader_seen[s] {
                    put(&format!("{q}_s{s}_seen"), &committed_bytes(seen, siblings));
                }
            }
            put(&format!("{q}_state"), r.state.as_bytes());
            if let Some(id) = r.id {
                put(&format!("{q}_id"), &id);
            }
            if let Some(slots) = &r.proof {
                put(&format!("{q}_proof"), &proof_bytes(slots));
            }
        }
    }
}

/// The values every captured row's cells hold, once each, and the openings' sibling lists, once each: `values` and
/// `siblings` (their counts, u32), `value_{hex of id}` and `siblings_{hex of id}`.
pub fn put_values(put: &mut dyn FnMut(&str, &[u8]), values: &std::collections::BTreeMap<D32, Vec<u8>>, siblings: &std::collections::BTreeMap<D32, Vec<u8>>) {
    for (what, table) in [("value", values), ("siblings", siblings)] {
        put(if what == "value" { "values" } else { "siblings" }, &(table.len() as u32).to_be_bytes());
        for (id, v) in table {
            let hex: String = id.iter().map(|b| format!("{b:02x}")).collect();
            put(&format!("{what}_{hex}"), v);
        }
    }
}
