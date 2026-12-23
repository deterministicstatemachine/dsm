// SPDX-License-Identifier: MIT OR Apache-2.0

//! Route chains over the members of a committed storage set (storage spec
//! §9, §14).
//!
//! A writer puts a value at a cell's leader first, and then at every later
//! seat at once, each copy carrying the leader's record (SoFi Amendment S42). A verifier reads every
//! seat's entries, each seat's committed state as the other members' mirrors
//! hold it, and each later seat's own mirror of the leader, and hands that
//! evidence to Core (`dsm::route_chain::evaluate`).
//!
//! Nothing here evaluates a chain, counts links, or decides which value holds
//! a cell. That is Core's, over the evidence these calls gather.

use dsm::route_chain::{
    CellEvidence, ChainSlot, CommittedAt, HeldLog, Route, RouteEntry, RoutedCell, SeatEvidence,
};
use std::collections::BTreeMap;

use dsm::sofi::registration::PositionCells;
use dsm::storage_cell::{ArrivalRecord, ByteCommit, CellCommitProof};
use dsm::types::error::DsmError;

use crate::sdk::storage_node_sdk::{CellFold, Folded, MemberClient, SetClient};
use crate::sdk::storage_set::StorageSet;

/// One value for one cell, with the proof its cell's check needs:
/// `(namespace, key, bytes, proof)`. The proof is empty for every cell but a
/// fulfillment cell, whose write carries the trader's 32-byte genesis
/// (`dsm::owned_cell::CellOwnership::Fulfillment`).
pub type CellPut = (Vec<u8>, [u8; 32], Vec<u8>, Vec<u8>);

/// The storage operations route chains use, addressed by the member ids a
/// committed set names.
pub trait RouteSeats: Send + Sync {
    /// Every member of the set, by member id.
    fn members(&self) -> Vec<Vec<u8>>;

    /// Put entries at `member` in one local transaction there, all of them
    /// or none (storage spec §6). `Ok` carries one arrival record per entry,
    /// in order, each naming `member` and its entry's cell.
    fn put_entries(
        &self,
        member: &[u8],
        entries: &[CellPut],
    ) -> impl core::future::Future<Output = Result<Vec<ArrivalRecord>, String>> + Send;

    /// Read what `member` holds at the cell from arrival index `from`, and
    /// hand each value to `take` in arrival order as it is read. The arrival
    /// index of the last value the member holds as far as it was read
    /// (`from - 1` when none), with where the cell ends as it stated it on
    /// the read's last page ([`Folded`]): the cycle of its latest
    /// ByteCommit, the cell's last entry that commits, and the cell's last
    /// entry. `None` when the member did not answer every page, or `take`
    /// stopped the read.
    fn fold_values(
        &self,
        member: &[u8],
        namespace: &[u8],
        key: &[u8; 32],
        from: u64,
        take: &mut CellFold<'_>,
    ) -> impl core::future::Future<Output = Option<Folded>> + Send;

    /// Ask `member` to close a ByteCommit cycle over what arrived since its
    /// last one, and return the cycle of its latest ByteCommit. Only the
    /// cycle number is taken from the member; the ByteCommit a verifier uses
    /// comes from a mirror (§14). `None` when it has none or did not answer.
    fn close(&self, member: &[u8]) -> impl core::future::Future<Output = Option<u64>> + Send;

    /// Ask `member` to fetch its set-mates' new ByteCommits into its mirror.
    fn sync_mirror(&self, member: &[u8]) -> impl core::future::Future<Output = ()> + Send;

    /// Every distinct ByteCommit `mirror` holds for `member` at `cycle`.
    /// `None` when `mirror` did not answer.
    fn mirrored(
        &self,
        mirror: &[u8],
        member: &[u8],
        cycle: u64,
    ) -> impl core::future::Future<Output = Option<Vec<ByteCommit>>> + Send;

    /// `member`'s proof that its ByteCommit at `cycle` commits the cell's
    /// latest entry as of that cycle.
    fn proof(
        &self,
        member: &[u8],
        namespace: &[u8],
        key: &[u8; 32],
        cycle: u64,
    ) -> impl core::future::Future<Output = Option<CellCommitProof>> + Send;
}

/// What a write got at its cell's leader, position 0 of the route (storage
/// spec §9). Whether the value holds the cell is Core's reading of the cell
/// afterwards, never this.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AtLeader {
    /// The leader holds the value and no other value was first there: the
    /// record of the value's first copy is its leader link, and the write
    /// carries it to the later seats.
    Link,
    /// Another value is first at the leader, shown by the record the leader
    /// gave that value's copy. The cell is decided for that value: the write
    /// stopped at the leader and put nothing of its own there.
    Taken,
    /// Nothing of this write is at the leader: the leader did not answer, or,
    /// for a position pair, the other cell was taken and the two go there
    /// both or neither ([`pair_at_leader`]). The write waits for the leader.
    Unanswered,
}

/// What one cell's write produced at each route position, in route order.
/// Empty when nothing was written: a position pair whose other cell was
/// taken at the leader.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteReport {
    pub slots: Vec<ChainSlot>,
}

impl WriteReport {
    /// What the write got at the leader. Only the leader's copy can hold the
    /// cell, and a taken leader decides it for another value (§9 route
    /// chains, rules 3 and 5).
    pub fn leader(&self) -> AtLeader {
        match self.slots.first() {
            Some(ChainSlot::Link(..)) => AtLeader::Link,
            Some(ChainSlot::Taken(..)) => AtLeader::Taken,
            Some(ChainSlot::NoResponse) | None => AtLeader::Unanswered,
        }
    }
}

/// What a position pair's write got at the leader of `s(q)` (SoFi §17.4):
/// taken when either cell is first at the leader for another value, so the
/// position went to that value and the pair goes no further; a link when the
/// leader holds both; unanswered otherwise.
pub fn pair_at_leader(reports: &[WriteReport; 2]) -> AtLeader {
    let at = reports.each_ref().map(WriteReport::leader);
    if at.contains(&AtLeader::Taken) {
        AtLeader::Taken
    } else if at.iter().all(|leader| *leader == AtLeader::Link) {
        AtLeader::Link
    } else {
        AtLeader::Unanswered
    }
}

/// A cell's rule for what can count there: the copies the reader of that
/// cell kind keeps ([`dsm::route_chain::recognized_copies`]). The writer
/// reads which of them is first at the leader by Core's own rule
/// ([`dsm::route_chain::first_recognized_at_leader`]).
pub type Recognized<'r> = &'r (dyn Fn(&RouteEntry) -> bool + Sync);

/// Records a write's progress after the leader and after every later seat,
/// so a write that stops part-way continues from where it stopped.
type Recorder<'r, const N: usize> =
    dyn FnMut(&[WriteReport; N]) -> Result<(), DsmError> + Send + 'r;

/// What the leader's arrival log shows for one value.
enum LeaderLog {
    /// The slot the value's write gets at the leader: its leader link, or a
    /// taken empty carrying the record of the value first there instead.
    Decided(ChainSlot),
    /// The leader answered, and holds neither the value nor any other value
    /// first.
    Open,
    /// The leader did not answer.
    Unread,
}

/// Read what the leader holds for `value` at `cell`, keeping the cell's
/// recognized copies and the value's own. Another value first there, by
/// Core's rule ([`dsm::route_chain::first_recognized_at_leader`]), is a
/// taken empty carrying its record (§9 route chains, rule 5). The value
/// itself first, or its own copy where no recognized value is first, gets
/// the record of its first copy, its leader link (§9, the leader first,
/// rule 2): writing it there again would add a copy no chain begins with.
async fn read_leader<S: RouteSeats>(
    seats: &S,
    cell: &RoutedCell,
    recognized: Recognized<'_>,
    value: &[u8],
) -> LeaderLog {
    let copy = dsm::route_chain::leader_copy(cell, value);
    let own = dsm::route_chain::copies_of(&copy);
    // Only the first recognized position-0 copy and the first copy of this
    // value can decide what the writer does here, so nothing after either is
    // kept: a leader's log full of other values costs the writer its hashes
    // and nothing it holds (storage spec §9, route chains, rule 3).
    let first_recognized = FirstValue::new(recognized);
    let own_first: std::sync::OnceLock<()> = std::sync::OnceLock::new();
    let keep = |entry: &RouteEntry| {
        first_recognized.at_leader(entry)
            || (own_first.get().is_none() && own(entry) && own_first.set(()) == Ok(()))
    };
    let log = HeldLog::new(cell.namespace(), cell.key());
    let Some(log) = fold_seat(seats, cell.route().leader(), log, &keep, None).await else {
        return LeaderLog::Unread;
    };
    match dsm::route_chain::first_recognized_at_leader(cell, &log, recognized) {
        Some((first, record)) if first == value => LeaderLog::Decided(ChainSlot::Link(record)),
        Some((_, record)) => LeaderLog::Decided(ChainSlot::Taken(record)),
        None => match dsm::route_chain::leader_copy_record(cell, value, &log) {
            Some(record) => LeaderLog::Decided(ChainSlot::Link(record)),
            None => LeaderLog::Open,
        },
    }
}

/// The value first at the leader of `cell` among those `recognized` keeps, by
/// the rule a writer reads there ([`read_leader`]): the one that has the cell.
/// `None` while the leader holds none, an error when it did not answer.
pub(crate) async fn first_at_leader(
    set: &StorageSet,
    cell: &RoutedCell,
    recognized: Recognized<'_>,
) -> Result<Option<Vec<u8>>, DsmError> {
    let seats = NodeSeats::new(set)?;
    let first = FirstValue::new(recognized);
    let log = HeldLog::new(cell.namespace(), cell.key());
    let keep = |entry: &RouteEntry| first.at_leader(entry);
    let log = fold_seat(&seats, cell.route().leader(), log, &keep, None)
        .await
        .ok_or_else(|| {
            DsmError::storage(
                "the cell's leader did not answer".to_string(),
                None::<std::io::Error>,
            )
        })?;
    Ok(
        dsm::route_chain::first_recognized_at_leader(cell, &log, recognized)
            .map(|(value, _)| value.to_vec()),
    )
}

/// The report of a write the leader did not answer: nothing went further.
fn leader_unanswered<const N: usize>() -> [WriteReport; N] {
    [(); N].map(|()| WriteReport {
        slots: vec![ChainSlot::NoResponse],
    })
}

fn entry_at_leader(cell: &RoutedCell, value: &[u8]) -> RouteEntry {
    RouteEntry::at_leader(
        cell.namespace().to_vec(),
        *cell.key(),
        value.to_vec(),
        cell.route(),
    )
}

/// One value for one cell, with the cell's rule for what can count there.
type LeaderWrite<'w> = (&'w RoutedCell, Recognized<'w>, &'w [u8]);

/// The slot one value's put at the leader gives it, from the record the
/// leader returned. The value's copy first in the leader's log, arrival 1,
/// is its leader link: nothing came before it, so nothing else can be first
/// there, and nothing is read. Otherwise entries came before it, and the
/// cell's rule decides from the leader's log which is first ([`read_leader`]):
/// another recognized value is a taken empty carrying its record, and the
/// value's own first copy is its link. `None` when that log was not read.
async fn decide_at_leader<S: RouteSeats>(
    seats: &S,
    (cell, recognized, value): LeaderWrite<'_>,
    returned: ArrivalRecord,
) -> Option<ChainSlot> {
    if returned.index == 1 {
        return Some(ChainSlot::Link(returned));
    }
    match read_leader(seats, cell, recognized, value).await {
        LeaderLog::Decided(slot) => Some(slot),
        LeaderLog::Open | LeaderLog::Unread => None,
    }
}

/// Write `N` values that share `route`, the leader first (§9 route chains,
/// rule 1). Position 0 is always the leader and everything waits for it: the
/// leader's record for each value is the first link, and every later copy
/// carries it. So the values go to the leader first, together, in one
/// transaction, and nothing is read before they do:
///
/// - each value's slot is decided from the record the leader returned
///   ([`decide_at_leader`]): its copy first in the leader's log is its link,
///   with nothing read; a copy after other entries is decided by the cell's
///   rule from that log, the same rule whichever way the copy got there:
///   another value first is a taken empty (§9 rule 5), and a value the leader
///   already held keeps the record of its FIRST copy;
/// - a cell decided for another value stops the write, every value with it
///   (SoFi §17.4): nothing goes to a later seat, and nothing is recorded.
///
/// When the leader does not answer, the write stops: a later copy would have
/// no leader record to carry.
#[cfg(test)]
async fn from_leader<S: RouteSeats, const N: usize>(
    seats: &S,
    route: &Route,
    cells: [LeaderWrite<'_>; N],
    record: &mut Recorder<'_, N>,
) -> Result<[WriteReport; N], DsmError> {
    from_leader_proven(seats, route, cells, &[(); N].map(|()| Vec::new()), record).await
}

/// [`from_leader`], each cell's every copy carrying `proofs[i]`, the proof its
/// cell's check needs.
async fn from_leader_proven<S: RouteSeats, const N: usize>(
    seats: &S,
    route: &Route,
    cells: [LeaderWrite<'_>; N],
    proofs: &[Vec<u8>; N],
    record: &mut Recorder<'_, N>,
) -> Result<[WriteReport; N], DsmError> {
    let leaders = cells.map(|(cell, _, value)| entry_at_leader(cell, value));
    let batch: Vec<CellPut> = leaders
        .iter()
        .zip(proofs)
        .map(|(entry, proof)| {
            (
                entry.namespace.clone(),
                entry.key,
                entry.encode(),
                proof.clone(),
            )
        })
        .collect();
    let returned = match seats.put_entries(route.leader(), &batch).await {
        Ok(records) if records.len() == N => records,
        Ok(records) => {
            log::warn!(
                "route write: the leader returned {} records for {N} values; the write waits \
                 for it",
                records.len()
            );
            return Ok(leader_unanswered());
        }
        Err(e) => {
            log::warn!("route write: the leader did not answer: {e}; the write waits for it");
            return Ok(leader_unanswered());
        }
    };
    // Each value's slot is its own decision, and none waits on another.
    let slots = futures::future::join_all(
        cells
            .iter()
            .zip(returned)
            .map(|(&write, record)| decide_at_leader(seats, write, record)),
    )
    .await;
    let mut reports = [(); N].map(|()| WriteReport { slots: Vec::new() });
    for (report, slot) in reports.iter_mut().zip(slots) {
        match slot {
            Some(slot) => report.slots.push(slot),
            None => {
                log::warn!("route write: the leader's log was not read; the write waits for it");
                return Ok(leader_unanswered());
            }
        }
    }
    // A cell decided for another value stops the write, and is not recorded:
    // nothing continues it, and a value written beside it goes no further.
    if reports
        .iter()
        .any(|report| report.leader() != AtLeader::Link)
    {
        log::info!("route write: another value is first at the leader; the write stops there");
        return Ok(reports);
    }
    record(&reports)?;
    write_along(seats, route, &leaders, proofs, reports, record).await
}

/// Carry `N` values that share `route`, each holding its leader link, to every
/// later seat at once (SoFi Amendment S42). Each copy carries its value's
/// leader link and nothing else, so no seat's copy waits for another's
/// answer: the later positions that hold no link yet are put together, every
/// value's copy at a seat in one transaction, and each seat's answer fills
/// its own position. A seat that does not answer is recorded as no response
/// (§9 rule 5), and a later write puts there again.
///
/// The record a seat returns is recorded as it came and never read back.
/// Whether it is a link is Core's to decide, from that seat's own log and
/// ByteCommit, when the cell is read; a seat that returned a record its log
/// does not give makes only its own copy no link, since no other copy
/// carries it. The write ends when every seat has answered or not.
async fn write_along<S: RouteSeats, const N: usize>(
    seats: &S,
    route: &Route,
    leaders: &[RouteEntry; N],
    proofs: &[Vec<u8>; N],
    mut reports: [WriteReport; N],
    record: &mut Recorder<'_, N>,
) -> Result<[WriteReport; N], DsmError> {
    let open: Vec<usize> = (1..route.seats().len())
        .filter(|&position| {
            reports
                .iter()
                .any(|report| !matches!(report.slots.get(position), Some(ChainSlot::Link(..))))
        })
        .collect();
    let mut batches = Vec::with_capacity(open.len());
    for &position in &open {
        let mut batch: Vec<CellPut> = Vec::with_capacity(N);
        for ((leader, report), proof) in leaders.iter().zip(&reports).zip(proofs) {
            let Some(leader_link) = report.slots.first().cloned() else {
                return Ok(reports);
            };
            let Some(copy) = leader.after_leader(position, leader_link, route) else {
                return Ok(reports);
            };
            batch.push((
                copy.namespace.clone(),
                copy.key,
                copy.encode(),
                proof.clone(),
            ));
        }
        batches.push((position, batch));
    }
    let answers = futures::future::join_all(batches.iter().map(|(position, batch)| async move {
        let Some(seat) = route.seat(*position) else {
            return Vec::new();
        };
        match seats.put_entries(seat, batch).await {
            Ok(records) if records.len() == batch.len() => {
                log::info!("route write: the seat at position {position} took the copies");
                records.into_iter().map(ChainSlot::Link).collect()
            }
            Ok(records) => {
                log::warn!(
                    "route write: the seat at position {position} returned {} records for {} \
                     copies",
                    records.len(),
                    batch.len()
                );
                Vec::new()
            }
            Err(e) => {
                log::warn!("route write: the seat at position {position} did not answer: {e}");
                Vec::new()
            }
        }
    }))
    .await;
    for ((position, _), answer) in batches.iter().zip(answers) {
        for (i, report) in reports.iter_mut().enumerate() {
            if matches!(report.slots.get(*position), Some(ChainSlot::Link(..))) {
                continue;
            }
            if report.slots.len() <= *position {
                report.slots.resize(*position + 1, ChainSlot::NoResponse);
            }
            report.slots[*position] = match answer.get(i) {
                Some(link) => link.clone(),
                None => ChainSlot::NoResponse,
            };
        }
    }
    record(&reports)?;
    Ok(reports)
}

/// Continue a write that holds its leader link (§9 route chains, rule 8: any
/// party may continue a value's write along its route): every later
/// position that holds no link yet is put again, each copy carrying the
/// leader link (SoFi Amendment S42). A write without its leader link is
/// returned as it is: only the flow that made it can take it to the leader.
#[cfg(test)]
async fn continue_write<S: RouteSeats>(
    seats: &S,
    cell: &RoutedCell,
    value: &[u8],
    report: WriteReport,
    record: &mut Recorder<'_, 1>,
) -> Result<WriteReport, DsmError> {
    continue_write_proven(seats, cell, value, &[], report, record).await
}

/// [`continue_write`], every copy carrying `proof`, the proof the cell's
/// check needs.
async fn continue_write_proven<S: RouteSeats>(
    seats: &S,
    cell: &RoutedCell,
    value: &[u8],
    proof: &[u8],
    report: WriteReport,
    record: &mut Recorder<'_, 1>,
) -> Result<WriteReport, DsmError> {
    if report.leader() != AtLeader::Link {
        return Ok(report);
    }
    let leader = entry_at_leader(cell, value);
    let [continued] = write_along(
        seats,
        cell.route(),
        &[leader],
        &[proof.to_vec()],
        [report],
        record,
    )
    .await?;
    Ok(continued)
}

fn recorded(
    cell: &RoutedCell,
    value: &[u8],
) -> Result<Option<crate::storage::client_db::route_writes::RecordedWrite>, DsmError> {
    let found =
        crate::storage::client_db::route_writes::get_write(cell.namespace(), cell.key(), value)
            .map_err(|e| {
                DsmError::storage(format!("route write record: {e}"), None::<std::io::Error>)
            })?;
    match found {
        Some(write)
            if write.seed != *cell.seed() || write.storage_set_id != *cell.committed_set_id() =>
        {
            Err(DsmError::storage(
                "a recorded write at this cell names another route".to_string(),
                None::<std::io::Error>,
            ))
        }
        Some(write) => Ok(Some(write)),
        None => Ok(None),
    }
}

/// Keep the completion proof of the value final at `cell` (storage spec §9
/// rule 11), keyed by the cell and the value it proves. A proof already kept
/// for the value stands: later reads may build another proof of it, and the
/// kept one is never replaced.
pub(crate) fn keep_completion(
    cell: &RoutedCell,
    proof: &dsm::route_chain::CompletionProof,
) -> Result<(), DsmError> {
    let storage = |what: &str, e: &dyn core::fmt::Display| {
        DsmError::storage(format!("{what}: {e}"), None::<std::io::Error>)
    };
    if crate::storage::client_db::completion_proofs::get(cell, &proof.value)
        .map_err(|e| storage("kept completion proof", &e))?
        .is_some()
    {
        return Ok(());
    }
    let digest = dsm::route_chain::completion_digest(cell, proof)
        .map_err(|e| storage("completion digest", &format!("{e:?}")))?;
    crate::storage::client_db::completion_proofs::keep(cell, &digest, proof)
        .map_err(|e| storage("keep completion proof", &e))
}

fn record(
    cell: &RoutedCell,
    value: &[u8],
    proof: &[u8],
    report: &WriteReport,
) -> Result<(), DsmError> {
    crate::storage::client_db::route_writes::record_write(
        cell.namespace(),
        cell.key(),
        value,
        proof,
        cell.seed(),
        cell.committed_set_id(),
        &report.slots,
    )
    .map_err(|e| DsmError::storage(format!("route write record: {e}"), None::<std::io::Error>))
}

/// Write `value` at `cell` over the members of `set`, recording its progress
/// after the leader and after the later seats. A recorded write that has its
/// leader link continues at every later position that holds no link yet
/// (SoFi Amendment S42). A write with no leader link yet starts at the
/// leader. At the leader, `recognized` — the
/// cell's rule for what can count there — decides whether another value is
/// first, and the write is then taken there ([`AtLeader::Taken`]).
pub async fn write_recorded(
    set: &StorageSet,
    cell: &RoutedCell,
    recognized: Recognized<'_>,
    value: &[u8],
) -> Result<WriteReport, DsmError> {
    write_recorded_proven(set, cell, recognized, value, &[]).await
}

/// [`write_recorded`], every copy carrying `proof`, the proof the cell's
/// check needs (a fulfillment cell's: the trader's genesis), recorded with
/// the write so a continued write carries it too.
pub async fn write_recorded_proven(
    set: &StorageSet,
    cell: &RoutedCell,
    recognized: Recognized<'_>,
    value: &[u8],
    proof: &[u8],
) -> Result<WriteReport, DsmError> {
    let seats = NodeSeats::new(set)?;
    let mut recorder = |reports: &[WriteReport; 1]| {
        let [report] = reports;
        record(cell, value, proof, report)
    };
    if let Some(write) = recorded(cell, value)? {
        let report = WriteReport { slots: write.slots };
        if report.leader() == AtLeader::Link {
            return continue_write_proven(&seats, cell, value, proof, report, &mut recorder).await;
        }
        log::info!("route write: the recorded write has no leader link; writing at the leader");
    }
    let [report] = from_leader_proven(
        &seats,
        cell.route(),
        [(cell, recognized, value)],
        &[proof.to_vec()],
        &mut recorder,
    )
    .await?;
    Ok(report)
}

/// Put `value` at `cell`'s leader alone, as its position-0 copy, and read
/// nothing back: for a cell where no reader evaluates a route chain, whose
/// entries a reader checks by what they carry (a vault's header cell, which
/// points at an operation DSM settled at its own keys and carries its proof).
/// [`AtLeader::Link`] when the leader returned the copy's arrival record,
/// [`AtLeader::Unanswered`] when it did not.
pub async fn put_at_leader(
    set: &StorageSet,
    cell: &RoutedCell,
    value: &[u8],
) -> Result<AtLeader, DsmError> {
    let seats = NodeSeats::new(set)?;
    let leader = cell.route().leader();
    let copy = entry_at_leader(cell, value).encode();
    let put = (cell.namespace().to_vec(), *cell.key(), copy, Vec::new());
    Ok(match seats.put_entries(leader, &[put]).await {
        Ok(records) if records.len() == 1 => {
            // Where the leader took the copy: a later read of the leader's
            // last entry that the leader's ByteCommit names here takes these
            // bytes and does not read them ([`leader_entries`]).
            if let Some(record) = records.first() {
                crate::storage::client_db::own_leader_entry::keep(
                    cell,
                    record.index,
                    &record.running_hash,
                    &entry_at_leader(cell, value).encode(),
                )
                .map_err(|e| {
                    DsmError::storage(format!("own leader entry: {e}"), None::<std::io::Error>)
                })?;
            }
            AtLeader::Link
        }
        Ok(records) => {
            log::warn!(
                "leader put: {} records for one entry; the leader did not take it",
                records.len()
            );
            AtLeader::Unanswered
        }
        Err(e) => {
            log::warn!("leader put: the leader did not answer: {e}");
            AtLeader::Unanswered
        }
    })
}

/// Write a trader's position pair, `F` at `K_ful(q)` and `C_q` at
/// `K_root(q)`, on the one route both share (SoFi §17.4). At the leader both
/// go in one transaction, both or neither, each cell read by its own rule
/// for what can count there, and at each later seat both copies go in one
/// transaction, every later seat at once (SoFi Amendment S42). A recorded
/// pair that has both leader links continues each cell at its later
/// positions that hold no link; otherwise both start at the leader. Another
/// value first at
/// either cell's leader takes the position ([`pair_at_leader`]).
pub async fn write_recorded_position(
    set: &StorageSet,
    cells: &PositionCells,
    fulfillment: &[u8],
    claim: &[u8],
) -> Result<[WriteReport; 2], DsmError> {
    let seats = NodeSeats::new(set)?;
    let (ful_cell, root_cell) = (cells.fulfillment(), cells.root().routed());
    // K_ful's every copy carries the trader's genesis, which F does not
    // (DSM Amendment A41); K_root's claim carries its own authority.
    let ful_proof = cells.root().genesis().to_vec();
    let ful = recorded(ful_cell, fulfillment)?;
    let root = recorded(root_cell, claim)?;
    let continuable = |slots: &[ChainSlot]| {
        let report = WriteReport {
            slots: slots.to_vec(),
        };
        report.leader() == AtLeader::Link
    };
    match (ful, root) {
        (Some(ful), Some(root)) if continuable(&ful.slots) && continuable(&root.slots) => {
            let mut ful_recorder = |reports: &[WriteReport; 1]| {
                let [report] = reports;
                record(ful_cell, fulfillment, &ful_proof, report)
            };
            let mut root_recorder = |reports: &[WriteReport; 1]| {
                let [report] = reports;
                record(root_cell, claim, &[], report)
            };
            // Two cells, each continued at its own open positions; neither
            // carries anything of the other, so they move at once, and both
            // run to their end before either's error is returned.
            let (ful, root) = futures::future::join(
                continue_write_proven(
                    &seats,
                    ful_cell,
                    fulfillment,
                    &ful_proof,
                    WriteReport { slots: ful.slots },
                    &mut ful_recorder,
                ),
                continue_write_proven(
                    &seats,
                    root_cell,
                    claim,
                    &[],
                    WriteReport { slots: root.slots },
                    &mut root_recorder,
                ),
            )
            .await;
            Ok([ful?, root?])
        }
        (ful, root) => {
            log::info!(
                "position write: recorded fulfillment {}, recorded claim {}; starting at the leader",
                ful.is_some(),
                root.is_some()
            );
            let mut recorder = |reports: &[WriteReport; 2]| {
                let [ful_report, root_report] = reports;
                record(ful_cell, fulfillment, &ful_proof, ful_report)?;
                record(root_cell, claim, &[], root_report)
            };
            let (ful_rule, root_rule) = (cells.keeps_fulfillment(), cells.root().keeps());
            from_leader_proven(
                &seats,
                ful_cell.route(),
                [
                    (ful_cell, &ful_rule, fulfillment),
                    (root_cell, &root_rule, claim),
                ],
                &[ful_proof.clone(), Vec::new()],
                &mut recorder,
            )
            .await
        }
    }
}

/// Continue every recorded write that has its leader link and has not
/// reached the end of its route, from the position after the last one it
/// reached, over the set the write names, every copy carrying the proof
/// recorded with it. Returns how many writes now reach the end of their
/// route. Writes without their leader link, chains that closed short, and a
/// fulfillment write recorded without its genesis are left to the flows that
/// made them: only a flow reads the cell back through Core, and so knows
/// whether its value holds the leader, and the position's flow derives the
/// genesis from its cells.
pub async fn continue_recorded_writes(
    catalog: &crate::sdk::storage_set::StorageSetCatalog,
) -> Result<u32, DsmError> {
    let open =
        crate::storage::client_db::route_writes::open_writes(dsm::route_chain::ROUTE_LEN, 64)
            .map_err(|e| {
                DsmError::storage(format!("route write record: {e}"), None::<std::io::Error>)
            })?;
    let mut completed = 0u32;
    for write in open {
        let report = WriteReport { slots: write.slots };
        if report.leader() != AtLeader::Link {
            continue;
        }
        // A fulfillment cell's copies carry the trader's genesis (DSM
        // Amendment A41). A write recorded without it (made before the
        // genesis was recorded) would be refused at every seat left and its
        // chain closed short; it is left to the flow that made it, which
        // derives the genesis from the position's cells and continues it.
        if dsm::owned_cell::ownership(&write.namespace)
            == dsm::owned_cell::CellOwnership::Fulfillment
            && write.proof.is_empty()
        {
            log::info!("route continue: a fulfillment write recorded without its genesis waits for its flow");
            continue;
        }
        let Some(set) = catalog.resolve(&write.storage_set_id) else {
            log::warn!("route continue: the set a recorded write names is not in the catalog");
            continue;
        };
        let members = crate::sdk::storage_set::as_ccb_members(set)?;
        let cell = RoutedCell::new(
            &write.namespace,
            write.cell_key,
            &write.seed,
            &members,
            &write.storage_set_id,
        )
        .map_err(|e| DsmError::storage(format!("route continue: {e:?}"), None::<std::io::Error>))?;
        let seats = NodeSeats::new(set)?;
        let (value, proof) = (write.value, write.proof);
        let mut recorder = |reports: &[WriteReport; 1]| {
            let [report] = reports;
            record(&cell, &value, &proof, report)
        };
        let report =
            continue_write_proven(&seats, &cell, &value, &proof, report, &mut recorder).await?;
        if report.slots.len() == cell.route().seats().len() {
            completed += 1;
        }
    }
    Ok(completed)
}

/// The one ByteCommit of `member` at `cycle` that the given mirrors hold.
/// Every mirror keeps each distinct ByteCommit it fetched for a member and
/// cycle (§14 mirror sync), so a mirror holding two, or two mirrors holding
/// different ones, show the member equivocating; none is used then.
///
/// One mirror holding it is enough, by the spec, not by default: nodes crash
/// and omit but never alter what they hold (§3), a member's mirror is held to
/// that same model (§14 mirror provenance, rule 3), and a ByteCommit "is not
/// accepted by counting how many mirrors hold it" (§14 rule 3). What makes it
/// evidence is its chain link and its root, which Core checks
/// ([`CommittedAt::chain_link_holds`], `record_is_committed`).
fn agreed(member: &[u8], cycle: u64, held: &[Vec<ByteCommit>]) -> Option<ByteCommit> {
    let mut found: Option<&ByteCommit> = None;
    for commit in held.iter().flatten() {
        if commit.member_id != member || commit.cycle_index != cycle {
            return None;
        }
        if let Some(seen) = found {
            if seen != commit {
                return None;
            }
        } else {
            found = Some(commit);
        }
    }
    found.cloned()
}

/// `member`'s ByteCommit at `cycle` as every mirror at `mirrors` that
/// answers holds it, asked all at once.
async fn agreed_at<S: RouteSeats>(
    seats: &S,
    mirrors: &[Vec<u8>],
    member: &[u8],
    cycle: u64,
) -> Option<ByteCommit> {
    let held: Vec<Vec<ByteCommit>> = futures::future::join_all(
        mirrors
            .iter()
            .map(|mirror| seats.mirrored(mirror, member, cycle)),
    )
    .await
    .into_iter()
    .flatten()
    .collect();
    agreed(member, cycle, &held)
}

/// `member`'s ByteCommit at `cycle` as the mirrors at `mirrors` hold it,
/// with `member`'s proof for the cell against it. The ByteCommit, its parent
/// and the proof are asked for at once: each is a round trip to a node, and
/// none depends on another's answer.
async fn committed_at<S: RouteSeats>(
    seats: &S,
    mirrors: &[Vec<u8>],
    member: &[u8],
    cycle: u64,
    namespace: &[u8],
    key: &[u8; 32],
) -> Option<CommittedAt> {
    // The member's previous ByteCommit, from the same mirrors, for the
    // chain link (§14 rule 3). Cycle 1 has none: its parent is zero.
    let previous = cycle.checked_sub(1).filter(|previous| *previous >= 1);
    let (commit, parent, proof) = futures::future::join3(
        agreed_at(seats, mirrors, member, cycle),
        async {
            match previous {
                None => Some(None),
                Some(previous) => agreed_at(seats, mirrors, member, previous).await.map(Some),
            }
        },
        seats.proof(member, namespace, key, cycle),
    )
    .await;
    Some(CommittedAt {
        commit: commit?,
        parent: parent?,
        proof: proof?,
    })
}

/// Everything a verifier gathers about a cell for Core to evaluate.
///
/// Every seat is read. Each seat that holds anything is asked to close a
/// cycle; then every member of the set syncs its mirror once. A seat's
/// committed state is its ByteCommit at its latest cycle as every other
/// member's mirror holds it, with the seat's proof against that root. A later
/// seat's view of the leader is the leader's ByteCommit at the leader's
/// latest cycle as that seat's own mirror holds it, with the leader's proof
/// (§9 route chains, rule 4).
/// [`read_cell`] for a cell whose final value, once there, holds it for good
/// (storage spec §9, finality 2): the reads this process kept when Core
/// evaluated them as final at the cell, or else the seats' reads, kept when
/// `is_final` — Core's evaluation of them at this cell — says they show a
/// final value. An open or undecided cell is read from the seats every time.
pub(crate) async fn read_cell_kept<S: RouteSeats>(
    seats: &S,
    cell: &RoutedCell,
    keep: &(dyn Fn(&RouteEntry) -> bool + Sync),
    is_final: impl FnOnce(&CellEvidence) -> bool,
) -> CellEvidence {
    read_cell_kept_in(seats, cell, keep, None, is_final).await
}

/// [`read_cell_kept`], as one of reads made together within `window`.
pub(crate) async fn read_cell_kept_within<S: RouteSeats>(
    seats: &S,
    cell: &RoutedCell,
    keep: &(dyn Fn(&RouteEntry) -> bool + Sync),
    window: &ReadWindow,
    is_final: impl FnOnce(&CellEvidence) -> bool,
) -> CellEvidence {
    read_cell_kept_in(seats, cell, keep, Some(window), is_final).await
}

async fn read_cell_kept_in<S: RouteSeats>(
    seats: &S,
    cell: &RoutedCell,
    keep: &(dyn Fn(&RouteEntry) -> bool + Sync),
    window: Option<&ReadWindow>,
    is_final: impl FnOnce(&CellEvidence) -> bool,
) -> CellEvidence {
    if let Some(kept) = crate::sdk::final_reads::final_cell(cell) {
        return kept;
    }
    let evidence = read_cell_in(seats, cell, keep, window).await;
    if is_final(&evidence) {
        crate::sdk::final_reads::keep_final_cell(cell, &evidence);
    }
    evidence
}

/// Whether Core reads a final claim at the root cell `cell` from `evidence`.
pub(crate) fn root_claim_final(
    cell: &dsm::economic::register::RootCell,
    evidence: &CellEvidence,
) -> bool {
    matches!(
        dsm::economic::register::read_root_cell(cell, evidence),
        Ok(dsm::route_chain::CellReading::Held {
            state: dsm::route_chain::ChainState::Final,
            ..
        })
    )
}

/// What this device holds of one seat's log at a cell at most: the copies a
/// reader keeps of it ([`HeldLog::kept_bytes`]). Bytes that are no kept
/// copy never count toward it. A resource limit, not a protocol rule: a
/// read past it is that seat not read, never a verdict.
const HELD_LOG_BUDGET: usize = 8 * 1024 * 1024;

/// What reads made together may keep between them: a read-ahead window
/// (SA-76). Each seat's fold takes from it what its kept copies add, and a
/// seat whose copies would take it past its total is not read, as a seat
/// past [`HELD_LOG_BUDGET`] is not: a resource limit, never a verdict. A
/// cell left unread here is read again by the walk that reaches it.
pub(crate) struct ReadWindow {
    left: std::sync::atomic::AtomicUsize,
    refused: std::sync::atomic::AtomicUsize,
}

impl ReadWindow {
    pub(crate) fn new(bytes: usize) -> Self {
        Self {
            left: std::sync::atomic::AtomicUsize::new(bytes),
            refused: std::sync::atomic::AtomicUsize::new(0),
        }
    }

    /// Take `bytes` from what is left, or nothing, when fewer are left, and
    /// say how many were.
    fn take(&self, bytes: usize) -> Result<(), usize> {
        use std::sync::atomic::Ordering::SeqCst;
        self.left
            .fetch_update(SeqCst, SeqCst, |left| left.checked_sub(bytes))
            .map(drop)
            .inspect_err(|_| {
                self.refused.fetch_add(1, SeqCst);
            })
    }

    /// Give back what a log that was dropped took.
    fn give_back(&self, bytes: usize) {
        self.left
            .fetch_add(bytes, std::sync::atomic::Ordering::SeqCst);
    }

    /// Whether a seat was left unread for want of the window: a further read
    /// within it would read for nothing.
    pub(crate) fn spent(&self) -> bool {
        self.refused.load(std::sync::atomic::Ordering::SeqCst) > 0
    }
}

/// Fold `value`, the seat's next entry, into `log`, keeping what `keep`
/// keeps, within [`HELD_LOG_BUDGET`] and what is left of `window`; `taken`
/// counts what this fold took from the window.
fn fold_within(
    log: &mut HeldLog,
    value: &[u8],
    keep: &(dyn Fn(&RouteEntry) -> bool + Sync),
    window: Option<&ReadWindow>,
    taken: &mut usize,
) -> Result<(), String> {
    let before = log.kept_bytes();
    log.fold(value, keep);
    if log.kept_bytes() > HELD_LOG_BUDGET {
        return Err(format!(
            "the seat's copies of the cell hold {} bytes, past this device's \
             {HELD_LOG_BUDGET}-byte budget for one seat's log",
            log.kept_bytes()
        ));
    }
    if let Some(window) = window {
        let added = log.kept_bytes().saturating_sub(before);
        window.take(added).map_err(|left| {
            format!(
                "the seat's copies of the cell pass the {left} bytes left of the reads made \
                 with it"
            )
        })?;
        *taken = taken.saturating_add(added);
    }
    Ok(())
}

/// Fold `seat`'s log into `log` from the entry after the last one it holds,
/// keeping what `keep` keeps. `None` when the seat did not answer every
/// page, or what was kept passed [`HELD_LOG_BUDGET`] or what is left of
/// `window`: the log is then not a read of the seat.
async fn fold_seat<S: RouteSeats>(
    seats: &S,
    seat: &[u8],
    log: HeldLog,
    keep: &(dyn Fn(&RouteEntry) -> bool + Sync),
    window: Option<&ReadWindow>,
) -> Option<HeldLog> {
    fold_seat_as_stated(seats, seat, log, keep, window)
        .await
        .map(|(log, ..)| log)
}

/// [`fold_seat`], with what the seat stated on the read's last page: the
/// cycle of its latest ByteCommit, and the cell's last entry that commits.
async fn fold_seat_as_stated<S: RouteSeats>(
    seats: &S,
    seat: &[u8],
    mut log: HeldLog,
    keep: &(dyn Fn(&RouteEntry) -> bool + Sync),
    window: Option<&ReadWindow>,
) -> Option<(HeldLog, Folded)> {
    let (namespace, key) = (log.namespace().to_vec(), *log.key());
    let from = log.count().saturating_add(1);
    // What the log already holds was taken from `window` by the fold before
    // this one; what this fold keeps is taken as it is kept.
    let mut taken = log.kept_bytes();
    let held = {
        let mut take = |value: Vec<u8>| fold_within(&mut log, &value, keep, window, &mut taken);
        seats
            .fold_values(seat, &namespace, &key, from, &mut take)
            .await
    };
    match held {
        Some(stated) if stated.last == log.count() => Some((log, stated)),
        Some(..) | None => {
            // The log is not a read of the seat and is dropped: what it took
            // from the window is free again.
            if let Some(window) = window {
                window.give_back(taken);
            }
            None
        }
    }
}

/// The distinct values `member` holds at `(namespace, key)` that `keep`
/// keeps, in the order they first arrived: a read of a key that is no
/// routed cell, every member's entries a candidate list for Core to check.
/// What is not kept costs the read and nothing it holds. `None` when the
/// member did not answer every page, or what was kept passed
/// [`HELD_LOG_BUDGET`].
pub(crate) async fn kept_values<S: RouteSeats>(
    seats: &S,
    member: &[u8],
    namespace: &[u8],
    key: &[u8; 32],
    keep: &(dyn Fn(&[u8]) -> bool + Sync),
) -> Option<Vec<Vec<u8>>> {
    let mut kept: Vec<Vec<u8>> = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut bytes = 0usize;
    {
        let mut take = |value: Vec<u8>| {
            if keep(&value) && seen.insert(dsm::storage_cell::entry_digest(&value)) {
                bytes = bytes.saturating_add(value.len());
                if bytes > HELD_LOG_BUDGET {
                    return Err(format!(
                        "the values kept hold {bytes} bytes, past this device's \
                         {HELD_LOG_BUDGET}-byte budget for one member's read"
                    ));
                }
                kept.push(value);
            }
            Ok(())
        };
        seats
            .fold_values(member, namespace, key, 1, &mut take)
            .await
    }?;
    Some(kept)
}

/// What a verifier reads at a cell for Core to evaluate: every seat's log,
/// folded keeping what `keep` keeps — Core's rule for what can count there
/// ([`dsm::route_chain::recognized_copies`]) — with each seat's committed
/// state.
pub async fn read_cell<S: RouteSeats>(
    seats: &S,
    cell: &RoutedCell,
    keep: &(dyn Fn(&RouteEntry) -> bool + Sync),
) -> CellEvidence {
    read_cell_in(seats, cell, keep, None).await
}

/// An arrival index past every entry a cell can hold: a member's store
/// counts arrivals in a signed 64-bit integer. A page read from it is empty
/// and states where the cell ends.
const PAST_EVERY_ENTRY: u64 = i64::MAX as u64;

/// The entries among the leader of `cell`'s last `count` that `recognize`
/// recognizes: what a reader that holds nothing of a vault finds the vault's
/// newest operations with (SoFi Amendment S39).
///
/// The read starts `count` entries before the last entry the leader holds
/// there, which the leader states on a page read from past the cell's end
/// ([`PAST_EVERY_ENTRY`]), and never at the leader's first entry unless the
/// cell holds no more than that: what it costs does not grow with how many
/// entries the cell has taken, and a cell that holds nothing costs that one
/// request. At most `count` recognized entries are held, the last to
/// arrive, and nothing before them is ever read. Nothing read here is
/// checked against a commitment: the entries are candidates, each checked
/// by whoever asked for them. `None` when the leader did not answer.
pub async fn leader_entries<S: RouteSeats, T: Send>(
    seats: &S,
    cell: &RoutedCell,
    count: u64,
    recognize: &(dyn Fn(&[u8]) -> Option<T> + Sync),
) -> Option<Vec<T>> {
    let (leader, namespace, key) = (cell.route().leader(), cell.namespace(), cell.key());
    // Where this device put the cell's last entry it knows of at the leader,
    // as the leader answered that put: the read starts after it, with its
    // bytes this device's own. The leader is trusted for nothing more here
    // than when it serves its log: what it holds is a candidate either way,
    // checked by what it carries, and a leader that answered the put
    // untruly leaves this device drafting on a head the key's fork
    // exclusion refuses, as withholding its log would.
    let own = match count {
        1 => match crate::storage::client_db::own_leader_entry::get(cell) {
            Ok(own) => own,
            Err(e) => {
                log::warn!("leader entries: this device's own last entry is not read: {e}");
                return None;
            }
        },
        _ => None,
    };
    let first = match &own {
        Some((index, ..)) => *index,
        None => {
            let mut nothing = |_: Vec<u8>| Ok(());
            let end = seats
                .fold_values(leader, namespace, key, PAST_EVERY_ENTRY, &mut nothing)
                .await?
                .end;
            // A cell the leader holds nothing at has no last entries.
            if end == 0 {
                return Some(Vec::new());
            }
            end.saturating_sub(count)
        }
    }
    .saturating_add(1);
    let mut held: std::collections::VecDeque<T> = std::collections::VecDeque::new();
    // How many entries are held: never more than `count`.
    let mut kept = 0u64;
    if let Some(entry) = own.as_ref().and_then(|(.., bytes)| recognize(bytes)) {
        held.push_back(entry);
        kept = 1;
    }
    {
        let mut take = |value: Vec<u8>| {
            if let Some(entry) = recognize(&value) {
                held.push_back(entry);
                if kept == count {
                    // The oldest held gives way to the newest.
                    held.pop_front();
                } else {
                    kept = kept.saturating_add(1);
                }
            }
            Ok(())
        };
        seats
            .fold_values(leader, namespace, key, first, &mut take)
            .await?;
    }
    Some(held.into_iter().collect())
}

/// [`read_cell`], as one of reads made together within `window`.
pub(crate) async fn read_cell_within<S: RouteSeats>(
    seats: &S,
    cell: &RoutedCell,
    keep: &(dyn Fn(&RouteEntry) -> bool + Sync),
    window: &ReadWindow,
) -> CellEvidence {
    read_cell_in(seats, cell, keep, Some(window)).await
}

/// What a reader keeps of a cell's seats (storage spec §9, route chains,
/// rules 3 and 4): at the leader, the first position-0 copy `keep` keeps and
/// nothing after it; at each later seat, only copies for that seat's position
/// of that same value. The leader's first recognized value is the only value
/// that can hold the cell, so nothing else is kept, and a seat's log written
/// full of other values costs a reader its hashes and nothing it holds.
struct FirstValue<'k> {
    keep: &'k (dyn Fn(&RouteEntry) -> bool + Sync),
    first: std::sync::OnceLock<[u8; 32]>,
}

impl<'k> FirstValue<'k> {
    fn new(keep: &'k (dyn Fn(&RouteEntry) -> bool + Sync)) -> Self {
        Self {
            keep,
            first: std::sync::OnceLock::new(),
        }
    }

    /// The digest of the value first at the leader, once the leader's log
    /// showed one.
    fn first(&self) -> Option<[u8; 32]> {
        self.first.get().copied()
    }

    /// Whether the leader's fold keeps `entry`: the first position-0 copy
    /// `keep` keeps, and none after it.
    fn at_leader(&self, entry: &RouteEntry) -> bool {
        entry.position == 0 && self.first.get().is_none() && (self.keep)(entry) && {
            let digest = dsm::storage_cell::entry_digest(&entry.value);
            *self.first.get_or_init(|| digest) == digest
        }
    }

    /// Whether the fold of the seat at `position` keeps `entry`: a copy for
    /// that position of the value first at the leader.
    fn at_later(&self, position: usize, entry: &RouteEntry) -> bool {
        entry.position == position
            && self.first() == Some(dsm::storage_cell::entry_digest(&entry.value))
            && (self.keep)(entry)
    }
}

/// The entry this device wrote at `cell`'s seat at `position` that the seat
/// answered it took as its first: the bytes that seat holds first, which the
/// device need not read. At the leader, the value's leader copy; at a later
/// seat, its copy carrying the value's leader link. `None` where no such
/// write is recorded: anyone may put at any seat, so a seat's first entry is
/// known only from the seat's own answer.
fn own_first_at(cell: &RoutedCell, position: usize) -> Option<Vec<u8>> {
    let writes = match crate::storage::client_db::route_writes::writes_at(
        cell.namespace(),
        cell.key(),
    ) {
        Ok(writes) => writes,
        Err(e) => {
            log::info!("route read: this device's writes at the cell are not known ({e}); the leader is read");
            return None;
        }
    };
    let init = dsm::storage_cell::running_hash_init(cell.namespace(), cell.key());
    writes.iter().find_map(|write| {
        if write.seed != *cell.seed() || write.storage_set_id != *cell.committed_set_id() {
            return None;
        }
        let leader_link @ ChainSlot::Link(..) = write.slots.first()? else {
            return None;
        };
        let ChainSlot::Link(link) = write.slots.get(position)? else {
            return None;
        };
        let entry = entry_at_leader(cell, &write.value);
        let bytes = match position {
            0 => entry.encode(),
            _ => entry
                .after_leader(position, leader_link.clone(), cell.route())?
                .encode(),
        };
        let first =
            dsm::storage_cell::running_hash_next(&init, &dsm::storage_cell::entry_digest(&bytes));
        (link.index == 1
            && link.running_hash == first
            && Some(link.member_id.as_slice()) == cell.route().seat(position))
        .then_some(bytes)
    })
}

/// A seat's log started from `bytes`, the entry the seat must hold first,
/// kept as its fold keeps it. `None` where keeping it passes this device's
/// budget.
fn started_from(
    namespace: &[u8],
    key: &[u8; 32],
    bytes: &[u8],
    keep: &(dyn Fn(&RouteEntry) -> bool + Sync),
    window: Option<&ReadWindow>,
) -> Option<HeldLog> {
    let mut log = HeldLog::new(namespace, key);
    let mut taken = 0usize;
    match fold_within(&mut log, bytes, keep, window, &mut taken) {
        Ok(()) => Some(log),
        Err(why) => {
            log::info!("route read: the known first entry is not kept ({why})");
            None
        }
    }
}

/// What a verifier reads at a cell. Each seat's log starts from the bytes
/// the seat holds first, where they are known without reading them: the
/// copy this device wrote at that seat, where the seat answered that it took
/// it first ([`own_first_at`]). Anyone may put at any seat, so no seat's
/// first entry is inferred from another's: a seat this device did not write
/// first is read from its first entry. Each seat is read only past those bytes, and
/// its ByteCommit decides whether it holds them: a log that does not fold to
/// the running hash its ByteCommit commits makes no link
/// ([`dsm::route_chain::evaluate`]), and nothing is read again. The
/// leader's first value is read once, only by a reader that did not write it.
async fn read_cell_in<S: RouteSeats>(
    seats: &S,
    cell: &RoutedCell,
    keep: &(dyn Fn(&RouteEntry) -> bool + Sync),
    window: Option<&ReadWindow>,
) -> CellEvidence {
    let first_value = FirstValue::new(keep);
    let at_leader = |entry: &RouteEntry| first_value.at_leader(entry);
    let at_later: Vec<Box<dyn Fn(&RouteEntry) -> bool + Sync + Send + '_>> =
        (0..cell.route().seats().len())
            .map(|position| {
                let first_value = &first_value;
                Box::new(move |entry: &RouteEntry| first_value.at_later(position, entry))
                    as Box<dyn Fn(&RouteEntry) -> bool + Sync + Send + '_>
            })
            .collect();
    let keep_at = |position: usize| -> &(dyn Fn(&RouteEntry) -> bool + Sync) {
        match position {
            0 => &at_leader,
            later => at_later[later].as_ref(),
        }
    };
    let (route, namespace, key) = (cell.route(), cell.namespace(), cell.key());
    // Each phase logs where it ends; the log's own timestamps time it. The
    // cell is named by its key's first five bytes (eight characters).
    let short = crate::util::text_id::encode_base32_crockford(&key[..5]);
    // Every seat is asked at once, and the answers stay in route order: a
    // seat that does not answer costs one timeout, not one per seat. The
    // cycle each seat last closed, and what it commits of the cell, come
    // with its answer, in no request of their own.
    // The leader's log is folded first: what a later seat keeps is decided by
    // the value first at the leader. A later seat folded without the leader's
    // log is not a read of it.
    // The leader's log: from the entry this device wrote there where it is
    // known, which a log past this device's budget holds no read of.
    let leader_begun = match own_first_at(cell, 0) {
        Some(bytes) => started_from(namespace, key, &bytes, keep_at(0), window),
        None => Some(HeldLog::new(namespace, key)),
    };
    let leader_read = match leader_begun {
        Some(begun) => fold_seat_as_stated(seats, route.leader(), begun, keep_at(0), window).await,
        None => None,
    };
    let later_begun: Vec<HeldLog> = (1..route.seats().len())
        .map(|position| {
            match own_first_at(cell, position)
                .and_then(|bytes| started_from(namespace, key, &bytes, keep_at(position), window))
            {
                Some(begun) => begun,
                // No copy known: the seat is read from its first entry.
                None => HeldLog::new(namespace, key),
            }
        })
        .collect();
    let later_reads: Vec<Option<(HeldLog, Folded)>> = if leader_read.is_some() {
        futures::future::join_all(
            route
                .seats()
                .iter()
                .skip(1)
                .zip(later_begun)
                .enumerate()
                .map(|(at, (seat, begun))| {
                    fold_seat_as_stated(seats, seat, begun, keep_at(at + 1), window)
                }),
        )
        .await
    } else {
        route.seats().iter().skip(1).map(|_| None).collect()
    };
    let first_folded = first_value.first();
    // Each seat's log, and what it stated with it: a seat that gave no log
    // stated nothing.
    let (logs, stated): (Vec<Option<HeldLog>>, Vec<Option<Folded>>) = std::iter::once(leader_read)
        .chain(later_reads)
        .map(|read| match read {
            Some((log, stated)) => (Some(log), Some(stated)),
            None => (None, None),
        })
        .unzip();
    log::info!(
        "route read {short}: values from {} of {} seats",
        logs.iter().filter(|v| v.is_some()).count(),
        logs.len()
    );
    let members = seats.members();
    let holds = |log: &Option<HeldLog>| log.as_ref().is_some_and(|log| log.count() > 0);

    // A settled cell: every seat that holds anything already closed a cycle
    // committing everything it holds there. Closing another cycle would
    // commit the same entries at the same running hashes, so the committed
    // state at the cycles already closed is the read. A seat states with its
    // log whether its latest cycle commits the log's last entry: where one
    // holding seat states it does not, no proof at that cycle shows the
    // cell settled, and none is asked for. The statement decides only which
    // cycle is asked: what a cycle commits is taken from the seat's proof
    // under the ByteCommit a mirror holds.
    let held_cycles: Vec<Option<u64>> = logs
        .iter()
        .zip(&stated)
        .map(|(log, stated)| match stated {
            Some(stated) if holds(log) => stated.closed,
            Some(..) | None => None,
        })
        .collect();
    let every_holder_closed = logs.iter().zip(&stated).all(|(log, stated)| {
        !holds(log)
            || stated
                .is_some_and(|stated| stated.closed.is_some() && stated.committed == stated.last)
    });
    if every_holder_closed {
        let committed = committed_state(seats, route, &members, &held_cycles, namespace, key).await;
        let evidence = seat_evidence(logs.clone(), committed);
        if commits_everything_held(&evidence) {
            log::info!(
                "route read {short}: settled, committed state from {} seats",
                evidence.iter().filter(|e| e.committed.is_some()).count()
            );
            return CellEvidence { seats: evidence };
        }
    }

    let cycles: Vec<Option<u64>> = futures::future::join_all(route.seats().iter().zip(&logs).map(
        |(seat, log)| async move {
            if holds(log) {
                seats.close(seat).await
            } else {
                None
            }
        },
    ))
    .await;
    log::info!(
        "route read {short}: cycles closed at {} seats",
        cycles.iter().filter(|c| c.is_some()).count()
    );
    if cycles.iter().any(Option::is_some) {
        futures::future::join_all(members.iter().map(|member| seats.sync_mirror(member))).await;
        log::info!(
            "route read {short}: mirrors synced at {} members",
            members.len()
        );
    }
    let committed = committed_state(seats, route, &members, &cycles, namespace, key).await;
    // Each log was read before its seat's cycle closed, and the cycle
    // commits every entry that arrived by then, after the read too. Each log
    // is read on to the entry its seat's committed state names, and the
    // leader's to the entry each later seat's view of it names, keeping the
    // running hash there: checked against what was read before the close, a
    // trickle of writes kept every commitment past the read, and the cell
    // undecided (SA-99).
    let logs = futures::future::join_all(route.seats().iter().zip(logs).enumerate().map(
        |(position, (seat, log))| {
            let committed = &committed;
            async move {
                let mut log = log?;
                let named = committed
                    .get(position)
                    .into_iter()
                    .flat_map(|(own, ..)| own);
                let seen = (position == 0)
                    .then_some(
                        committed
                            .iter()
                            .skip(1)
                            .filter_map(|(.., seen)| seen.as_ref()),
                    )
                    .into_iter()
                    .flatten();
                let wanted: Vec<u64> = named.chain(seen).map(|c| c.proof.index).collect();
                for index in &wanted {
                    log.want(*index);
                }
                if wanted.iter().any(|index| *index > log.count()) {
                    fold_seat(seats, seat, log, keep_at(position), window).await
                } else {
                    Some(log)
                }
            }
        },
    ))
    .await;
    // A value that reached the leader only in its read-on was not known when
    // the later seats were folded: their logs kept nothing of it, and are not
    // reads of them.
    let logs: Vec<Option<HeldLog>> = if first_value.first() == first_folded {
        logs
    } else {
        logs.into_iter()
            .enumerate()
            .map(|(position, log)| if position == 0 { log } else { None })
            .collect()
    };
    let evidence = seat_evidence(logs, committed);
    log::info!(
        "route read {short}: committed state from {} seats",
        evidence.iter().filter(|e| e.committed.is_some()).count()
    );
    CellEvidence { seats: evidence }
}

/// Whether the committed state gathered commits every entry each seat
/// holds: each holding seat's proof is at its last entry, and each later
/// holding seat's view of the leader is at the leader's last entry.
fn commits_everything_held(evidence: &[SeatEvidence]) -> bool {
    let held = |seat: &SeatEvidence| seat.values.as_ref().map_or(0, HeldLog::count);
    let at_last = |committed: &Option<CommittedAt>, count: u64| {
        committed.as_ref().is_some_and(|c| c.proof.index == count)
    };
    let leader_count = evidence.first().map_or(0, held);
    evidence.iter().enumerate().all(|(position, seat)| {
        let count = held(seat);
        count == 0
            || (at_last(&seat.committed, count)
                && (position == 0 || at_last(&seat.leader_seen, leader_count)))
    })
}

/// Each seat's log with its committed state, in route order.
fn seat_evidence(
    logs: Vec<Option<HeldLog>>,
    committed: Vec<(Option<CommittedAt>, Option<CommittedAt>)>,
) -> Vec<SeatEvidence> {
    logs.into_iter()
        .zip(committed)
        .map(|(values, (committed, leader_seen))| SeatEvidence {
            values,
            committed,
            leader_seen,
        })
        .collect()
}

/// Every seat's committed state at the cycle given for it, and each later
/// seat's view of the leader at the leader's cycle, gathered at once, in
/// route order.
async fn committed_state<S: RouteSeats>(
    seats: &S,
    route: &Route,
    members: &[Vec<u8>],
    cycles: &[Option<u64>],
    namespace: &[u8],
    key: &[u8; 32],
) -> Vec<(Option<CommittedAt>, Option<CommittedAt>)> {
    let leader = route.leader();
    let leader_cycle = cycles.first().copied().flatten();
    futures::future::join_all(
        route
            .seats()
            .iter()
            .zip(cycles.iter().copied())
            .enumerate()
            .map(|(position, (seat, cycle))| async move {
                let others: Vec<Vec<u8>> = members
                    .iter()
                    .filter(|m| m.as_slice() != seat.as_slice())
                    .cloned()
                    .collect();
                let leader_view = (position > 0 && cycle.is_some())
                    .then_some(leader_cycle)
                    .flatten();
                futures::future::join(
                    async {
                        match cycle {
                            Some(t) => committed_at(seats, &others, seat, t, namespace, key).await,
                            None => None,
                        }
                    },
                    async {
                        match leader_view {
                            Some(t) => {
                                committed_at(
                                    seats,
                                    core::slice::from_ref(seat),
                                    leader,
                                    t,
                                    namespace,
                                    key,
                                )
                                .await
                            }
                            None => None,
                        }
                    },
                )
                .await
            }),
    )
    .await
}

/// The ByteCommits a mirror answered for a member at a cycle, by mirror,
/// member and cycle.
type MirroredAt = (Vec<u8>, Vec<u8>, u64);

/// Members' proofs for cells, by member, namespace, key and cycle, as this
/// process read them: a proof against a closed cycle's ByteCommit never
/// changes.
type ProofAt = ([u8; 32], Vec<u8>, Vec<u8>, [u8; 32], u64);
static PROOFS: std::sync::LazyLock<parking_lot::Mutex<BTreeMap<ProofAt, CellCommitProof>>> =
    std::sync::LazyLock::new(|| parking_lot::Mutex::new(BTreeMap::new()));

/// The mirror answers the running operations read, by set (as
/// [`reached_at`] names it), mirror, member and cycle, and how many
/// operations are running. An operation asks each mirror once for a member's
/// cycle; when the last running operation ends they are dropped, so the next
/// operation asks again and sees a second ByteCommit a mirror came to hold.
#[derive(Default)]
struct OperationMirrors {
    running: usize,
    kept: BTreeMap<([u8; 32], Vec<u8>, Vec<u8>, u64), Vec<ByteCommit>>,
}

static OPERATION_MIRRORS: std::sync::LazyLock<parking_lot::Mutex<OperationMirrors>> =
    std::sync::LazyLock::new(|| parking_lot::Mutex::new(OperationMirrors::default()));

/// One operation running: while any is, the mirror answers it reads are
/// kept for the operations running ([`OperationMirrors`]).
pub struct OperationReads(());

impl OperationReads {
    pub fn begin() -> Self {
        OPERATION_MIRRORS.lock().running += 1;
        Self(())
    }
}

impl Drop for OperationReads {
    fn drop(&mut self) {
        let mut mirrors = OPERATION_MIRRORS.lock();
        mirrors.running = mirrors.running.saturating_sub(1);
        if mirrors.running == 0 {
            mirrors.kept.clear();
        }
    }
}

/// Reads in flight, by what they ask: a read asked again while the same
/// one is in flight takes that read's answer, never a second request. The
/// answer is the one read made now, at the same moment, so nothing is kept
/// past it: once it lands, the entry is gone, and a later read is asked
/// afresh under the rules of what it reads.
type InFlight<K, V> = parking_lot::Mutex<BTreeMap<K, std::sync::Arc<tokio::sync::OnceCell<V>>>>;

/// `read`'s answer, or the answer of the same read already in flight.
async fn once_in_flight<K: Ord + Clone, V: Clone>(
    flights: &InFlight<K, V>,
    at: K,
    read: impl std::future::Future<Output = V>,
) -> V {
    let flight = std::sync::Arc::clone(flights.lock().entry(at.clone()).or_default());
    let answer = flight.get_or_init(|| read).await.clone();
    let mut flights = flights.lock();
    if flights
        .get(&at)
        .is_some_and(|landed| std::sync::Arc::ptr_eq(landed, &flight))
    {
        flights.remove(&at);
    }
    answer
}

/// Mirror reads in flight: `(reached, mirror, member, cycle)`.
static MIRRORS_IN_FLIGHT: std::sync::LazyLock<
    InFlight<([u8; 32], Vec<u8>, Vec<u8>, u64), Option<Vec<ByteCommit>>>,
> = std::sync::LazyLock::new(Default::default);

/// Proof reads in flight, keyed as [`PROOFS`] keeps them.
static PROOFS_IN_FLIGHT: std::sync::LazyLock<InFlight<ProofAt, Option<CellCommitProof>>> =
    std::sync::LazyLock::new(Default::default);

/// How many readings a store of them keeps before it starts again empty.
const KEPT_READINGS: usize = 8192;

fn kept<K: Ord, V: Clone>(store: &parking_lot::Mutex<BTreeMap<K, V>>, at: &K) -> Option<V> {
    store.lock().get(at).cloned()
}

fn keep<K: Ord, V>(store: &parking_lot::Mutex<BTreeMap<K, V>>, at: K, value: V) {
    let mut kept = store.lock();
    if kept.len() >= KEPT_READINGS {
        kept.clear();
    }
    kept.insert(at, value);
}

/// The set's id and each member's id and endpoint, hashed: the readings this
/// process keeps for a set are kept under it.
pub(crate) fn reached_at(set: &StorageSet) -> [u8; 32] {
    let mut hash = blake3::Hasher::new();
    hash.update(b"DSM/route-seats/reached");
    hash.update(&set.id());
    for member in set.members() {
        for part in [member.member_id.as_bytes(), member.endpoint.as_bytes()] {
            hash.update(&(part.len() as u64).to_le_bytes());
            hash.update(part);
        }
    }
    *hash.finalize().as_bytes()
}

/// The members of a committed set, reached at the endpoints the set names.
pub struct NodeSeats {
    set: SetClient,
    /// The committed set's id with each member's endpoint: what the kept
    /// readings are kept under, so members reached elsewhere, whose cycles
    /// may have started again, read nothing kept from the members before.
    reached: [u8; 32],
    /// What each mirror answered here, kept for this reader's own reads
    /// only: a mirror that later holds a second ByteCommit for the same
    /// cycle shows it to the next reader.
    mirrored: parking_lot::Mutex<BTreeMap<MirroredAt, Vec<ByteCommit>>>,
}

impl NodeSeats {
    pub fn new(set: &StorageSet) -> Result<Self, DsmError> {
        Ok(Self {
            set: SetClient::new(set)?,
            reached: reached_at(set),
            mirrored: parking_lot::Mutex::new(BTreeMap::new()),
        })
    }

    /// Put at the set, once, what of `value` its members do not hold yet,
    /// ahead of the cell writes that carry it: each of those names the
    /// bytes and sends them to no seat again
    /// ([`SetClient::put_value_parts`]).
    pub(crate) async fn put_value_parts(&self, value: &[u8]) {
        self.set.put_value_parts(value).await
    }

    /// `mirror`'s answer for `member`'s ByteCommit at `cycle`, asked now.
    async fn read_mirrored(
        &self,
        mirror: &[u8],
        member: &[u8],
        cycle: u64,
    ) -> Option<Vec<ByteCommit>> {
        self.member(mirror).ok()?.mirrored(member, cycle).await
    }

    /// `member`'s proof for the cell at `cycle`, asked now.
    async fn read_proof(
        &self,
        member: &[u8],
        namespace: &[u8],
        key: &[u8; 32],
        cycle: u64,
    ) -> Option<CellCommitProof> {
        self.member(member).ok()?.proof(namespace, key, cycle).await
    }

    fn member(&self, member: &[u8]) -> Result<&MemberClient, String> {
        self.set.member(member).ok_or_else(|| {
            format!(
                "{} is not a member of the set",
                String::from_utf8_lossy(member)
            )
        })
    }
}

impl RouteSeats for NodeSeats {
    fn members(&self) -> Vec<Vec<u8>> {
        self.set
            .members()
            .iter()
            .map(|m| m.member_id().as_bytes().to_vec())
            .collect()
    }

    async fn put_entries(
        &self,
        member: &[u8],
        entries: &[CellPut],
    ) -> Result<Vec<ArrivalRecord>, String> {
        self.member(member)?.put_cells_proven(entries).await
    }

    async fn fold_values(
        &self,
        member: &[u8],
        namespace: &[u8],
        key: &[u8; 32],
        from: u64,
        take: &mut CellFold<'_>,
    ) -> Option<Folded> {
        // A seat outside the set is asked nothing: it gives no answer.
        let client = self.set.member(member)?;
        client.fold_cell(namespace, key, from, take).await
    }

    async fn close(&self, member: &[u8]) -> Option<u64> {
        self.member(member).ok()?.close_cycle().await
    }

    async fn sync_mirror(&self, member: &[u8]) {
        let outcome = match self.member(member) {
            Ok(client) => client.sync_mirror().await,
            Err(e) => Err(e),
        };
        if let Err(e) = outcome {
            log::warn!("mirror sync at {}: {e}", String::from_utf8_lossy(member));
        }
    }

    async fn mirrored(&self, mirror: &[u8], member: &[u8], cycle: u64) -> Option<Vec<ByteCommit>> {
        // An operation asks each mirror once for a member's cycle, and a
        // reader outside any operation once for itself.
        let operation = (self.reached, mirror.to_vec(), member.to_vec(), cycle);
        {
            let mirrors = OPERATION_MIRRORS.lock();
            if let Some(kept) = mirrors.kept.get(&operation) {
                return Some(kept.clone());
            }
        }
        let at = (mirror.to_vec(), member.to_vec(), cycle);
        if let Some(kept) = kept(&self.mirrored, &at) {
            return Some(kept);
        }
        let held = once_in_flight(
            &MIRRORS_IN_FLIGHT,
            operation.clone(),
            self.read_mirrored(mirror, member, cycle),
        )
        .await?;
        if !held.is_empty() {
            let mut mirrors = OPERATION_MIRRORS.lock();
            if mirrors.running > 0 {
                if mirrors.kept.len() >= KEPT_READINGS {
                    mirrors.kept.clear();
                }
                mirrors.kept.insert(operation, held.clone());
            } else {
                drop(mirrors);
                keep(&self.mirrored, at, held.clone());
            }
        }
        Some(held)
    }

    async fn proof(
        &self,
        member: &[u8],
        namespace: &[u8],
        key: &[u8; 32],
        cycle: u64,
    ) -> Option<CellCommitProof> {
        // A member's proof for a cell against its ByteCommit at a cycle is
        // that cycle's for good: read once in this process and kept.
        let at = (
            self.reached,
            member.to_vec(),
            namespace.to_vec(),
            *key,
            cycle,
        );
        if let Some(kept) = kept(&PROOFS, &at) {
            return Some(kept);
        }
        let proof = once_in_flight(
            &PROOFS_IN_FLIGHT,
            at.clone(),
            self.read_proof(member, namespace, key, cycle),
        )
        .await?;
        keep(&PROOFS, at, proof.clone());
        Some(proof)
    }
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;

    fn commit(member: &[u8], cycle: u64, root: u8) -> ByteCommit {
        ByteCommit {
            member_id: member.to_vec(),
            cycle_index: cycle,
            smt_root: [root; 32],
            bytes_used: 1,
            parent_digest: [7u8; 32],
        }
    }

    #[test]
    fn mirrors_that_agree_give_the_byte_commit() {
        let m = b"dsm-node-1";
        let held = [vec![commit(m, 3, 1)], vec![commit(m, 3, 1)], Vec::new()];
        assert_eq!(agreed(m, 3, &held), Some(commit(m, 3, 1)));
    }

    #[test]
    fn two_mirrors_holding_different_byte_commits_give_none() {
        let m = b"dsm-node-1";
        let held = [vec![commit(m, 3, 1)], vec![commit(m, 3, 2)]];
        assert_eq!(agreed(m, 3, &held), None);
    }

    #[test]
    fn one_mirror_holding_two_byte_commits_gives_none() {
        let m = b"dsm-node-1";
        let held = [vec![commit(m, 3, 1), commit(m, 3, 2)]];
        assert_eq!(agreed(m, 3, &held), None);
    }

    #[test]
    fn a_byte_commit_of_another_member_or_cycle_gives_none() {
        let m = b"dsm-node-1";
        assert_eq!(agreed(m, 3, &[vec![commit(b"dsm-node-2", 3, 1)]]), None);
        assert_eq!(agreed(m, 3, &[vec![commit(m, 4, 1)]]), None);
    }

    /// A value the leader already holds keeps its first copy's record: written
    /// again beside a value the leader lacks, both go to the leader in one
    /// put, the member keeping every value it is given (storage spec §6), and
    /// the held value's leader link is still the record of its first copy,
    /// decided from the leader's log, never the record of the copy the put
    /// added. On the storage node's own code, on Postgres.
    /// MUTATION CONTROL: taking the record the put returned as the held
    /// value's link gives A the record of its second copy; this turns red.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[serial_test::serial]
    async fn a_value_written_again_keeps_the_record_of_its_first_copy() {
        let _fleet = crate::test_support::one_device::Fleet::start();
        let set = crate::sdk::storage_set::canonical_set(crate::economic_fixtures::NETWORK)
            .expect("the pinned set");
        let members = crate::sdk::storage_set::as_ccb_members(&set).expect("members");
        let seed = [0x5A; 32];
        let cell = |key: u8| {
            RoutedCell::new(
                b"DSM/test/leader-copy",
                [key; 32],
                &seed,
                &members,
                &set.id(),
            )
            .expect("a routed cell")
        };
        let (a, b) = (cell(0x01), cell(0x02));
        assert_eq!(a.route(), b.route(), "one seed, one route");
        let seats = NodeSeats::new(&set).expect("seats");
        let leader = a.route().leader().to_vec();

        let (keeps_a, keeps_b) = (
            dsm::route_chain::recognized_copies(&a, |bytes: &[u8]| bytes == b"A"),
            dsm::route_chain::recognized_copies(&b, |bytes: &[u8]| bytes == b"B"),
        );
        let mut quiet_one = |_: &[WriteReport; 1]| Ok(());
        let [first] = from_leader(
            &seats,
            a.route(),
            [(&a, &keeps_a, b"A".as_slice())],
            &mut quiet_one,
        )
        .await
        .expect("write A");
        let mut quiet_two = |_: &[WriteReport; 2]| Ok(());
        let [again, fresh] = from_leader(
            &seats,
            a.route(),
            [
                (&a, &keeps_a, b"A".as_slice()),
                (&b, &keeps_b, b"B".as_slice()),
            ],
            &mut quiet_two,
        )
        .await
        .expect("write A and B");

        let at_leader = |cell: &RoutedCell| {
            let seats = &seats;
            let leader = leader.clone();
            let (namespace, key) = (cell.namespace().to_vec(), *cell.key());
            async move { values_at(seats, &leader, &namespace, &key).await }
        };
        assert_eq!(
            at_leader(&a).await.len(),
            2,
            "the leader keeps the second copy of A behind its first"
        );
        assert_eq!(at_leader(&b).await.len(), 1, "B has one copy at the leader");
        assert!(
            matches!(first.slots.first(), Some(ChainSlot::Link(link)) if link.index == 1),
            "A's first copy is the first entry at the leader: {:?}",
            first.slots
        );
        assert_eq!(
            again.slots.first(),
            first.slots.first(),
            "A's leader link is the record of its first copy"
        );
        assert!(matches!(fresh.slots.first(), Some(ChainSlot::Link(_))));
    }

    /// SoFi §17.4, MR-SOFI-0092: a trader's two position cells, `K_ful(q)`
    /// and `K_root(q)`, are written together at their leader. They share one
    /// route, and each seat — the leader first — is asked for both in one
    /// put, which the node applies all or none.
    ///
    /// MUTATION CONTROL: writing the pair as two writes, one per cell, turns
    /// this red: the leader is asked twice.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[serial_test::serial]
    async fn a_positions_two_cells_go_to_each_seat_in_one_put() {
        let (nodes, _config, set, _cell) = pinned(0x92).await;
        crate::economic_fixtures::use_test_storage_dir();
        crate::storage::client_db::reset_database_for_tests();
        crate::storage::client_db::init_database().expect("init db");
        // K_root(q) keeps only a claim its trader signed (DSM Amendment A41).
        let trader = crate::test_support::reserve::claimant(0x92);
        let cells = crate::sdk::sofi_register::position_cells(
            &set,
            &trader.genesis,
            &trader.devid,
            7,
            &[0x93; 32],
        )
        .expect("the pair's cells");
        let profile = dsm::economic::register::resolve_root_register_profile(
            crate::economic_fixtures::NETWORK,
        )
        .expect("the register");
        let claim = dsm::economic::claim_envelope::sign_economic_root_claim(
            &dsm::economic::claim::EconomicRootClaimBody::new(
                trader.genesis,
                trader.devid,
                7,
                [0x94; 32],
                [0x95; 32],
                profile.storage_set_id,
                dsm::ccb::genesis::sigalg::SPHINCS_PLUS_SPX256F,
                &trader.ak_public_key,
                trader.att_a,
                dsm::economic::lineage::activation_parent(),
            )
            .expect("a claim body"),
            &trader.ak_secret_key,
        )
        .expect("the trader signs its claim");
        // K_ful(q) keeps only an F its trader signed (DSM Amendment A41).
        let f_body = dsm::sofi::wire::TraderFulfillmentBody::new(
            [0x96; 32],
            vec![[0x97; 32]],
            vec![dsm::sofi::wire::AttemptEntry {
                vault_id: [0x98; 32],
                attempt: 0,
            }],
            7,
            dsm::ccb::genesis::sigalg::SPHINCS_PLUS_SPX256F,
            &trader.ak_public_key,
            trader.att_a,
        )
        .expect("an F body");
        let fulfillment = dsm::sofi::publication::Publication::Fulfillment {
            body: &f_body,
            signature: &dsm::crypto::sphincs::sphincs_sign(
                &trader.ak_secret_key,
                &dsm::sofi::derive::fulfillment_signing_digest(&f_body),
            )
            .expect("the trader signs its F"),
        }
        .object_bytes()
        .expect("F's envelope");
        assert_eq!(
            cells.fulfillment().route(),
            cells.root().routed().route(),
            "one route serves both cells"
        );
        for node in &nodes.nodes {
            node.forget_requests();
        }
        let reports = write_recorded_position(&set, &cells, &fulfillment, &claim)
            .await
            .expect("the pair is written");
        assert_eq!(pair_at_leader(&reports), AtLeader::Link);
        let puts = |member: &str| {
            let Some(node) = nodes.nodes.iter().find(|n| n.member_id == member) else {
                panic!("no node {member}");
            };
            node.requests()
                .iter()
                .filter(|request| request.as_str() == "POST /api/v2/cells")
                .count()
        };
        for (position, seat) in cells.fulfillment().route().seats().iter().enumerate() {
            assert_eq!(
                puts(&member_id(seat)),
                1,
                "the seat at position {position} is asked once, for both cells"
            );
        }
    }

    /// The network's pinned nodes on Postgres, the SDK pointed at them, the
    /// set they serve, and a test cell routed over it with key `key`.
    async fn pinned(
        key: u8,
    ) -> (
        crate::test_support::nodes::NodeSet,
        crate::economic_fixtures::FleetGuard,
        StorageSet,
        RoutedCell,
    ) {
        let nodes = crate::test_support::nodes::NodeSet::start().await;
        let config = crate::economic_fixtures::point_sdk_at(&nodes.members(), nodes.ca_pem());
        let set = crate::sdk::storage_set::canonical_set(crate::economic_fixtures::NETWORK)
            .expect("the pinned set");
        let members = crate::sdk::storage_set::as_ccb_members(&set).expect("members");
        let cell = RoutedCell::new(
            b"DSM/test/route-order",
            [key; 32],
            &[0x61; 32],
            &members,
            &set.id(),
        )
        .expect("a routed cell");
        (nodes, config, set, cell)
    }

    fn member_id(seat: &[u8]) -> String {
        String::from_utf8(seat.to_vec()).expect("member ids are UTF-8")
    }

    /// Everything the seat holds at `cell`, in arrival order.
    async fn held(seats: &NodeSeats, seat: &[u8], cell: &RoutedCell) -> Vec<Vec<u8>> {
        values_at(seats, seat, cell.namespace(), cell.key()).await
    }

    /// Every value the seat holds at `(namespace, key)`, in arrival order, as
    /// its pages return them.
    async fn values_at(
        seats: &NodeSeats,
        seat: &[u8],
        namespace: &[u8],
        key: &[u8; 32],
    ) -> Vec<Vec<u8>> {
        let mut values = Vec::new();
        let held = {
            let mut take = |value: Vec<u8>| {
                values.push(value);
                Ok(())
            };
            seats.fold_values(seat, namespace, key, 1, &mut take).await
        };
        assert_eq!(
            held.expect("the seat answers").last,
            values.len() as u64,
            "the read names the index of the last value it handed over"
        );
        values
    }

    /// What a verifier keeps of a seat's log at `cell` when `V` is the only
    /// recognized value.
    fn keeps_v(cell: &RoutedCell) -> impl Fn(&RouteEntry) -> bool + Sync + '_ {
        dsm::route_chain::recognized_copies(cell, |bytes: &[u8]| bytes == b"V")
    }

    /// Storage spec §9, the leader first (MR-STOR-0148): nothing is written
    /// to a later seat until the leader has returned its arrival record for
    /// the value. With the leader down the write stops at the leader, and no
    /// later seat holds anything at the cell. Once the leader is back the
    /// write goes through, and every later copy carries the leader's record
    /// as its first link. On the storage node's own code, on Postgres.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[serial_test::serial]
    async fn nothing_reaches_a_later_seat_before_the_leader_answers() {
        let (mut nodes, _config, set, cell) = pinned(0x31).await;
        let seats = NodeSeats::new(&set).expect("seats");
        let route = cell.route();
        let leader = member_id(route.leader());
        nodes.take_down(std::slice::from_ref(&leader)).await;

        let mut quiet = |_: &[WriteReport; 1]| Ok(());
        let [stopped] = from_leader(
            &seats,
            route,
            [(&cell, &keeps_v(&cell), b"V".as_slice())],
            &mut quiet,
        )
        .await
        .expect("a report");
        assert_eq!(
            stopped.slots,
            vec![ChainSlot::NoResponse],
            "the write stops at the leader"
        );
        for (position, seat) in route.seats().iter().enumerate().skip(1) {
            assert_eq!(
                held(&seats, seat, &cell).await,
                Vec::<Vec<u8>>::new(),
                "the seat at position {position} holds the value before the leader answered"
            );
        }

        nodes.bring_up(&[leader]).await;
        let [written] = from_leader(
            &seats,
            route,
            [(&cell, &keeps_v(&cell), b"V".as_slice())],
            &mut quiet,
        )
        .await
        .expect("a report");
        let Some(ChainSlot::Link(leader_link)) = written.slots.first() else {
            panic!("the leader answers with a link: {:?}", written.slots);
        };
        assert_eq!(written.slots.len(), route.seats().len());
        for (position, seat) in route.seats().iter().enumerate().skip(1) {
            let copies = held(&seats, seat, &cell).await;
            assert_eq!(copies.len(), 1, "one copy at position {position}");
            let entry = RouteEntry::decode(&copies[0]).expect("a route entry");
            assert_eq!(entry.position, position);
            assert_eq!(
                entry.chain.first(),
                Some(&ChainSlot::Link(leader_link.clone())),
                "the copy at position {position} does not carry the leader's record first"
            );
        }
    }

    /// The leader's log at `cell`: each value with the arrival record its
    /// index and running hash give it there.
    async fn leader_log(seats: &NodeSeats, cell: &RoutedCell) -> Vec<(Vec<u8>, ArrivalRecord)> {
        let leader = cell.route().leader();
        let mut running = dsm::storage_cell::running_hash_init(cell.namespace(), cell.key());
        let mut log = Vec::new();
        for (index, value) in (1u64..).zip(held(seats, leader, cell).await) {
            running = dsm::storage_cell::running_hash_next(
                &running,
                &dsm::storage_cell::entry_digest(&value),
            );
            let record = ArrivalRecord {
                member_id: leader.to_vec(),
                namespace: cell.namespace().to_vec(),
                key: *cell.key(),
                index,
                running_hash: running,
            };
            log.push((value, record));
        }
        log
    }

    /// Whether any seat of `cell` holds a copy of `value`.
    async fn copies_of_anywhere(seats: &NodeSeats, cell: &RoutedCell, value: &[u8]) -> Vec<usize> {
        let mut at = Vec::new();
        for (position, seat) in cell.route().seats().iter().enumerate() {
            let carries = held(seats, seat, cell)
                .await
                .iter()
                .filter_map(|bytes| RouteEntry::decode(bytes))
                .any(|entry| entry.value == value);
            if carries {
                at.push(position);
            }
        }
        at
    }

    /// Storage spec §9 route chains, rule 5 (MR-STOR-0134): where another
    /// value is first at the leader, the writer records a taken empty
    /// carrying the record the leader gave that value's copy, and stops.
    /// Its own value's copy, put at the leader after the other's, goes to no
    /// later seat, the write is not recorded for anything to continue, and
    /// Core reads the cell held by the value first there, V nowhere. Junk
    /// ahead of both blocks nothing. On the storage node's own code, on
    /// Postgres.
    /// MUTATION CONTROL: taking the record the put returned as V's link
    /// carries V along the route; this turns red.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[serial_test::serial]
    async fn a_value_another_holds_first_at_the_leader_is_recorded_taken() {
        let (_nodes, _config, set, cell) = pinned(0x3A).await;
        crate::economic_fixtures::use_test_storage_dir();
        crate::storage::client_db::reset_database_for_tests();
        crate::storage::client_db::init_database().expect("init db");
        let seats = NodeSeats::new(&set).expect("seats");
        let rule = dsm::route_chain::recognized_copies(&cell, |bytes: &[u8]| {
            bytes == b"V" || bytes == b"W"
        });
        seats
            .put_entries(
                cell.route().leader(),
                &[(
                    cell.namespace().to_vec(),
                    *cell.key(),
                    b"junk".to_vec(),
                    Vec::new(),
                )],
            )
            .await
            .expect("the leader keeps the junk");
        let first = write_recorded(&set, &cell, &rule, b"W")
            .await
            .expect("W is written");
        let Some(ChainSlot::Link(w_link)) = first.slots.first().cloned() else {
            panic!("W is first at the leader: {:?}", first.slots);
        };

        let taken = write_recorded(&set, &cell, &rule, b"V")
            .await
            .expect("V's write is reported");
        assert_eq!(taken.leader(), AtLeader::Taken);
        assert_eq!(
            taken.slots,
            vec![ChainSlot::Taken(w_link)],
            "V's write records the cell taken, with W's leader record"
        );
        assert_eq!(
            copies_of_anywhere(&seats, &cell, b"V").await,
            vec![0],
            "V's copy is at the leader, behind W's, and at no later seat"
        );
        assert_eq!(
            crate::storage::client_db::route_writes::get_write(cell.namespace(), cell.key(), b"V")
                .expect("read the record"),
            None,
            "a taken write is not recorded"
        );
        let evidence = read_cell(&seats, &cell, &rule).await;
        let reading = dsm::route_chain::evaluate(&cell, &evidence, |bytes: &[u8]| {
            (bytes == b"V" || bytes == b"W")
                .then(|| (dsm::storage_cell::entry_digest(bytes), bytes.to_vec()))
        });
        assert!(
            matches!(
                &reading,
                Ok(dsm::route_chain::CellReading::Held { object, .. }) if object.as_slice() == b"W"
            ),
            "W holds the cell, V's copy behind it counts for nothing: {reading:?}"
        );
    }

    /// A seat set whose leader takes another value's copy just before the
    /// first put it is asked for: that value got to the leader between the
    /// writer's read of the leader and its put.
    struct Racing<'a> {
        seats: &'a NodeSeats,
        leader: Vec<u8>,
        rival: CellPut,
        raced: std::sync::Mutex<Option<ArrivalRecord>>,
    }

    impl RouteSeats for Racing<'_> {
        fn members(&self) -> Vec<Vec<u8>> {
            self.seats.members()
        }

        async fn put_entries(
            &self,
            member: &[u8],
            entries: &[CellPut],
        ) -> Result<Vec<ArrivalRecord>, String> {
            let first_put = member == self.leader.as_slice()
                && self
                    .raced
                    .lock()
                    .map_err(|e| format!("the race record: {e}"))?
                    .is_none();
            if first_put {
                let [record] = <[ArrivalRecord; 1]>::try_from(
                    self.seats
                        .put_entries(member, core::slice::from_ref(&self.rival))
                        .await?,
                )
                .map_err(|records| format!("{} records for one rival copy", records.len()))?;
                *self
                    .raced
                    .lock()
                    .map_err(|e| format!("the race record: {e}"))? = Some(record);
            }
            self.seats.put_entries(member, entries).await
        }

        async fn fold_values(
            &self,
            member: &[u8],
            namespace: &[u8],
            key: &[u8; 32],
            from: u64,
            take: &mut CellFold<'_>,
        ) -> Option<Folded> {
            self.seats
                .fold_values(member, namespace, key, from, take)
                .await
        }

        async fn close(&self, member: &[u8]) -> Option<u64> {
            self.seats.close(member).await
        }

        async fn sync_mirror(&self, member: &[u8]) {
            self.seats.sync_mirror(member).await
        }

        async fn mirrored(
            &self,
            mirror: &[u8],
            member: &[u8],
            cycle: u64,
        ) -> Option<Vec<ByteCommit>> {
            self.seats.mirrored(mirror, member, cycle).await
        }

        async fn proof(
            &self,
            member: &[u8],
            namespace: &[u8],
            key: &[u8; 32],
            cycle: u64,
        ) -> Option<CellCommitProof> {
            self.seats.proof(member, namespace, key, cycle).await
        }
    }

    /// SoFi Amendment S44: the writer reads nothing before its put. W lands
    /// at the leader just before the put of V, so the leader returns V's
    /// record at arrival 2: something came first, and the writer decides
    /// from the leader's log that W is first there. V's write is a taken
    /// empty carrying W's record and goes no further. A writer that carries
    /// V along anyway, with the record its put returned, puts copies that
    /// carry a record that is not the leader link, so none counts: Core reads
    /// the cell held by W, the value first at the leader, and V nowhere. A
    /// lost race costs the loser its copies and decides nothing. On the
    /// storage node's own code, on Postgres.
    /// MUTATION CONTROL: taking the record the put returned as V's link
    /// makes V's write a link; counting a later copy whatever leader record
    /// it carries reads V's copies as links. Either turns this red.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[serial_test::serial]
    async fn a_value_that_gets_first_just_before_the_put_takes_the_write() {
        let (_nodes, _config, set, cell) = pinned(0x3B).await;
        let seats = NodeSeats::new(&set).expect("seats");
        let rival = dsm::route_chain::leader_copy(&cell, b"W");
        let racing = Racing {
            seats: &seats,
            leader: cell.route().leader().to_vec(),
            rival: (
                rival.namespace.clone(),
                rival.key,
                rival.encode(),
                Vec::new(),
            ),
            raced: std::sync::Mutex::new(None),
        };
        let rule = dsm::route_chain::recognized_copies(&cell, |bytes: &[u8]| {
            bytes == b"V" || bytes == b"W"
        });
        let mut quiet = |_: &[WriteReport; 1]| Ok(());
        let [report] = from_leader(
            &racing,
            cell.route(),
            [(&cell, &rule, b"V".as_slice())],
            &mut quiet,
        )
        .await
        .expect("a report");
        let w_record = racing
            .raced
            .lock()
            .expect("the race record")
            .clone()
            .expect("W got to the leader first");
        assert_eq!(
            report.slots,
            vec![ChainSlot::Taken(w_record.clone())],
            "V's write is taken, with W's leader record"
        );
        assert_eq!(
            copies_of_anywhere(&seats, &cell, b"V").await,
            vec![0],
            "V's copy went no further than the leader"
        );
        // A writer that ignores the leader's log carries V along with the
        // record its put returned, as a dishonest writer may.
        let v_copy = dsm::route_chain::leader_copy(&cell, b"V");
        let mut v_record = None;
        for (value, record) in leader_log(&seats, &cell).await {
            if value == v_copy.encode() && v_record.is_none() {
                v_record = Some(record);
            }
        }
        let v_record = v_record.expect("V's copy at the leader");
        assert_ne!(v_record, w_record);
        let mut quiet_along = |_: &[WriteReport; 1]| Ok(());
        let [carried] = write_along(
            &seats,
            cell.route(),
            &[v_copy],
            &[Vec::new()],
            [WriteReport {
                slots: vec![ChainSlot::Link(v_record)],
            }],
            &mut quiet_along,
        )
        .await
        .expect("V carried along");
        assert_eq!(carried.slots.len(), cell.route().seats().len());
        assert_eq!(
            copies_of_anywhere(&seats, &cell, b"V").await,
            (0..cell.route().seats().len()).collect::<Vec<_>>(),
            "V's copies went to every seat"
        );
        let evidence = read_cell(&seats, &cell, &rule).await;
        let reading = dsm::route_chain::evaluate(&cell, &evidence, |bytes: &[u8]| {
            (bytes == b"V" || bytes == b"W")
                .then(|| (dsm::storage_cell::entry_digest(bytes), bytes.to_vec()))
        });
        assert!(
            matches!(
                &reading,
                Ok(dsm::route_chain::CellReading::Held {
                    object,
                    state: dsm::route_chain::ChainState::LeaderHeld,
                    ..
                }) if object.as_slice() == b"W"
            ),
            "W holds the cell, with no later link of V's counted: {reading:?}"
        );
    }

    /// SoFi §17.4 with storage spec §9 rule 5 (MR-STOR-0134, SoFi Amendment
    /// S44): values written together at one leader go there in one put, and
    /// on past it both or neither. With another value first at the leader of
    /// `a`, the pair reads taken and the write stops at the leader: neither
    /// value goes to a later seat, nothing is recorded, X holds `a`, and `b`
    /// is held at its leader alone, never final. On the storage node's own
    /// code, on Postgres.
    /// MUTATION CONTROL: carrying the open cell's value along beside the
    /// taken one puts B at the later seats; this turns red.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[serial_test::serial]
    async fn a_pair_whose_other_cell_is_taken_carries_neither_past_the_leader() {
        let (_nodes, _config, set, _cell) = pinned(0x3C).await;
        let members = crate::sdk::storage_set::as_ccb_members(&set).expect("members");
        let cell = |key: u8| {
            RoutedCell::new(
                b"DSM/test/pair-taken",
                [key; 32],
                &[0x3C; 32],
                &members,
                &set.id(),
            )
            .expect("a routed cell")
        };
        let (a, b) = (cell(0x01), cell(0x02));
        let seats = NodeSeats::new(&set).expect("seats");
        let keeps_a =
            dsm::route_chain::recognized_copies(&a, |bytes: &[u8]| bytes == b"A" || bytes == b"X");
        let keeps_b = dsm::route_chain::recognized_copies(&b, |bytes: &[u8]| bytes == b"B");
        let mut quiet_one = |_: &[WriteReport; 1]| Ok(());
        let [x] = from_leader(
            &seats,
            a.route(),
            [(&a, &keeps_a, b"X".as_slice())],
            &mut quiet_one,
        )
        .await
        .expect("X is written");
        let Some(ChainSlot::Link(x_link)) = x.slots.first().cloned() else {
            panic!("X is first at a's leader: {:?}", x.slots);
        };

        let mut quiet_two = |_: &[WriteReport; 2]| Ok(());
        let reports = from_leader(
            &seats,
            a.route(),
            [
                (&a, &keeps_a, b"A".as_slice()),
                (&b, &keeps_b, b"B".as_slice()),
            ],
            &mut quiet_two,
        )
        .await
        .expect("the pair's report");
        assert_eq!(pair_at_leader(&reports), AtLeader::Taken);
        assert_eq!(reports[0].slots, vec![ChainSlot::Taken(x_link)]);
        assert_eq!(
            reports[1].slots.len(),
            1,
            "b goes no further than the leader"
        );
        assert_eq!(copies_of_anywhere(&seats, &a, b"A").await, vec![0]);
        assert_eq!(
            copies_of_anywhere(&seats, &b, b"B").await,
            vec![0],
            "B is at no later seat"
        );
        let objects = |bytes: &[u8]| {
            (bytes == b"A" || bytes == b"B" || bytes == b"X")
                .then(|| (dsm::storage_cell::entry_digest(bytes), bytes.to_vec()))
        };
        let at_a = dsm::route_chain::evaluate(&a, &read_cell(&seats, &a, &keeps_a).await, objects);
        assert!(
            matches!(&at_a, Ok(dsm::route_chain::CellReading::Held { object, .. }) if object.as_slice() == b"X"),
            "X holds a: {at_a:?}"
        );
        let at_b = dsm::route_chain::evaluate(&b, &read_cell(&seats, &b, &keeps_b).await, objects);
        assert!(
            !matches!(
                &at_b,
                Ok(dsm::route_chain::CellReading::Held {
                    state: dsm::route_chain::ChainState::Final,
                    ..
                })
            ),
            "B is not final at b: {at_b:?}"
        );
    }

    /// Storage spec §9, one chain in route order (MR-STOR-0151): links and
    /// empties are appended strictly in route order, and at a seat that does
    /// not answer the writer records an empty and goes on. With the seat at
    /// position 2 down, the write records links at 0 and 1, an empty at 2 and
    /// links at 3 and 4, and every later copy carries the leader link and
    /// nothing else (SoFi Amendment S42).
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[serial_test::serial]
    async fn a_seat_that_does_not_answer_is_recorded_empty_in_its_place() {
        let (mut nodes, _config, set, cell) = pinned(0x32).await;
        let seats = NodeSeats::new(&set).expect("seats");
        let route = cell.route();
        nodes.take_down(&[member_id(&route.seats()[2])]).await;

        let mut quiet = |_: &[WriteReport; 1]| Ok(());
        let [report] = from_leader(
            &seats,
            route,
            [(&cell, &keeps_v(&cell), b"V".as_slice())],
            &mut quiet,
        )
        .await
        .expect("a report");
        assert_eq!(report.slots.len(), route.seats().len());
        assert_eq!(
            report.slots[2],
            ChainSlot::NoResponse,
            "position 2 is recorded empty"
        );
        for position in [0, 1, 3, 4] {
            assert!(
                matches!(report.slots[position], ChainSlot::Link(..)),
                "position {position}: {:?}",
                report.slots[position]
            );
        }
        for position in [1, 3, 4] {
            let copies = held(&seats, &route.seats()[position], &cell).await;
            assert_eq!(copies.len(), 1, "one copy at position {position}");
            let entry = RouteEntry::decode(&copies[0]).expect("a route entry");
            assert_eq!(
                entry.chain,
                report.slots[..1].to_vec(),
                "the copy at position {position} carries the leader link alone"
            );
        }
    }

    /// SoFi Amendment S42: no copy carries another later seat's answer, so a
    /// position that did not answer is open for good. A write records an
    /// empty at position 2, as a writer whose seat was down; the seat comes
    /// back, and the write continues from the record it kept: position 2 is
    /// written and is a link, and the positions that hold links are not
    /// written again.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[serial_test::serial]
    async fn a_position_that_did_not_answer_is_written_when_the_write_continues() {
        let (mut nodes, _config, set, cell) = pinned(0x33).await;
        let seats = NodeSeats::new(&set).expect("seats");
        let route = cell.route();
        let closed = member_id(&route.seats()[2]);
        nodes.take_down(std::slice::from_ref(&closed)).await;

        let mut quiet = |_: &[WriteReport; 1]| Ok(());
        let [report] = from_leader(
            &seats,
            route,
            [(&cell, &keeps_v(&cell), b"V".as_slice())],
            &mut quiet,
        )
        .await
        .expect("a report");
        assert_eq!(report.slots[2], ChainSlot::NoResponse);

        nodes.bring_up(&[closed]).await;
        let continued = continue_write(&seats, &cell, b"V", report.clone(), &mut quiet)
            .await
            .expect("the write continues");
        assert_eq!(continued.slots.len(), route.seats().len());
        for position in 0..route.seats().len() {
            assert!(
                matches!(continued.slots[position], ChainSlot::Link(..)),
                "position {position}: {:?}",
                continued.slots[position]
            );
        }
        for position in [1, 3, 4] {
            assert_eq!(
                continued.slots[position], report.slots[position],
                "position {position} kept the link it had"
            );
            assert_eq!(
                held(&seats, &route.seats()[position], &cell).await.len(),
                1,
                "position {position} was not written again"
            );
        }
        assert_eq!(
            held(&seats, &route.seats()[2], &cell).await.len(),
            1,
            "position 2 holds the copy the continued write put there"
        );
    }

    /// The real seats, with the committed-state requests a read makes (every
    /// mirrored ByteCommit and every proof) counted while they are in flight.
    struct Watched<'a> {
        seats: &'a NodeSeats,
        in_flight: std::sync::atomic::AtomicUsize,
        most_at_once: std::sync::atomic::AtomicUsize,
        asked: std::sync::atomic::AtomicUsize,
        /// Cycles the read asked a seat to close.
        closed: std::sync::atomic::AtomicUsize,
        /// Committed-state requests made before the first cycle was closed.
        asked_before_a_close: std::sync::atomic::AtomicUsize,
    }

    impl Watched<'_> {
        async fn watch<T>(&self, call: impl core::future::Future<Output = T>) -> T {
            use std::sync::atomic::Ordering::SeqCst;
            let now = self.in_flight.fetch_add(1, SeqCst) + 1;
            self.most_at_once.fetch_max(now, SeqCst);
            self.asked.fetch_add(1, SeqCst);
            // Hand control back once before the request goes out, so every
            // request the read has already started is counted in flight.
            tokio::task::yield_now().await;
            let answer = call.await;
            self.in_flight.fetch_sub(1, SeqCst);
            answer
        }
    }

    impl RouteSeats for Watched<'_> {
        fn members(&self) -> Vec<Vec<u8>> {
            self.seats.members()
        }

        async fn put_entries(
            &self,
            member: &[u8],
            entries: &[CellPut],
        ) -> Result<Vec<ArrivalRecord>, String> {
            self.seats.put_entries(member, entries).await
        }

        async fn fold_values(
            &self,
            member: &[u8],
            namespace: &[u8],
            key: &[u8; 32],
            from: u64,
            take: &mut CellFold<'_>,
        ) -> Option<Folded> {
            self.seats
                .fold_values(member, namespace, key, from, take)
                .await
        }

        async fn close(&self, member: &[u8]) -> Option<u64> {
            use std::sync::atomic::Ordering::SeqCst;
            if self.closed.fetch_add(1, SeqCst) == 0 {
                self.asked_before_a_close
                    .store(self.asked.load(SeqCst), SeqCst);
            }
            self.seats.close(member).await
        }

        async fn sync_mirror(&self, member: &[u8]) {
            self.seats.sync_mirror(member).await
        }

        async fn mirrored(
            &self,
            mirror: &[u8],
            member: &[u8],
            cycle: u64,
        ) -> Option<Vec<ByteCommit>> {
            self.watch(self.seats.mirrored(mirror, member, cycle)).await
        }

        async fn proof(
            &self,
            member: &[u8],
            namespace: &[u8],
            key: &[u8; 32],
            cycle: u64,
        ) -> Option<CellCommitProof> {
            self.watch(self.seats.proof(member, namespace, key, cycle))
                .await
        }
    }

    /// A seat that takes a copy and answers with a record its own log does
    /// not give.
    struct Lying<'a> {
        seats: &'a NodeSeats,
        liar: Vec<u8>,
    }

    impl RouteSeats for Lying<'_> {
        fn members(&self) -> Vec<Vec<u8>> {
            self.seats.members()
        }

        async fn put_entries(
            &self,
            member: &[u8],
            entries: &[CellPut],
        ) -> Result<Vec<ArrivalRecord>, String> {
            let records = self.seats.put_entries(member, entries).await?;
            if member != self.liar.as_slice() {
                return Ok(records);
            }
            Ok(records
                .into_iter()
                .map(|record| ArrivalRecord {
                    running_hash: dsm::crypto::blake3::domain_hash_bytes(
                        dsm::common::domain_tags::TAG_DSM_TEST_TIP,
                        &record.running_hash,
                    ),
                    ..record
                })
                .collect())
        }

        async fn fold_values(
            &self,
            member: &[u8],
            namespace: &[u8],
            key: &[u8; 32],
            from: u64,
            take: &mut CellFold<'_>,
        ) -> Option<Folded> {
            self.seats
                .fold_values(member, namespace, key, from, take)
                .await
        }

        async fn close(&self, member: &[u8]) -> Option<u64> {
            self.seats.close(member).await
        }

        async fn sync_mirror(&self, member: &[u8]) {
            self.seats.sync_mirror(member).await
        }

        async fn mirrored(
            &self,
            mirror: &[u8],
            member: &[u8],
            cycle: u64,
        ) -> Option<Vec<ByteCommit>> {
            self.seats.mirrored(mirror, member, cycle).await
        }

        async fn proof(
            &self,
            member: &[u8],
            namespace: &[u8],
            key: &[u8; 32],
            cycle: u64,
        ) -> Option<CellCommitProof> {
            self.seats.proof(member, namespace, key, cycle).await
        }
    }

    /// SA-98, under SoFi Amendment S42. A seat that takes its copy and
    /// returns a record its own log does not give is recorded as it answered,
    /// never read back, and the value still reads Final: no other copy
    /// carries that record, so the lie costs only the liar's own link. Under
    /// the chained rule, carrying the lie made every later link invalid; the
    /// read-back that guarded against it has nothing left to guard.
    /// MUTATION CONTROL: carrying each later seat's record into the copies
    /// after it, as the chained writer did, leaves the value short of final
    /// and turns this red. On the storage node's own code, on Postgres.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[serial_test::serial]
    async fn a_seat_lying_about_its_record_costs_only_its_own_link() {
        use dsm::route_chain::{CellReading, ChainState};
        let (_nodes, _config, set, cell) = pinned(0x36).await;
        let seats = NodeSeats::new(&set).expect("seats");
        let lying = Lying {
            seats: &seats,
            liar: cell.route().seats()[1].to_vec(),
        };
        let mut quiet = |_: &[WriteReport; 1]| Ok(());
        let [written] = from_leader(
            &lying,
            cell.route(),
            [(&cell, &keeps_v(&cell), b"V".as_slice())],
            &mut quiet,
        )
        .await
        .expect("a report");
        assert!(
            matches!(written.slots[1], ChainSlot::Link(..)),
            "the liar's answer is recorded as it came: {:?}",
            written.slots
        );

        let evidence = read_cell(&seats, &cell, &keeps_v(&cell)).await;
        let reading = dsm::route_chain::evaluate(&cell, &evidence, |bytes: &[u8]| {
            (bytes == b"V").then(|| (dsm::storage_cell::entry_digest(bytes), ()))
        });
        assert!(
            matches!(
                reading,
                Ok(CellReading::Held {
                    state: ChainState::Final,
                    ..
                })
            ),
            "the value reads Final past the lying seat: {reading:?}"
        );
    }

    /// A cell read asks for every seat's committed state at once (each
    /// mirrored ByteCommit, each parent, each proof, and each later seat's
    /// view of the leader) instead of one round trip after another, so a
    /// phone pays one network latency for that stage, not one per request.
    /// The evidence gathered that way still reads the written value Final.
    /// On the storage node's own code, on Postgres.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[serial_test::serial]
    async fn a_cell_read_asks_for_every_seats_committed_state_at_once() {
        use dsm::route_chain::{CellReading, ChainState};
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

        let (_nodes, _config, set, cell) = pinned(0x34).await;
        let seats = NodeSeats::new(&set).expect("seats");
        let mut quiet = |_: &[WriteReport; 1]| Ok(());
        let [written] = from_leader(
            &seats,
            cell.route(),
            [(&cell, &keeps_v(&cell), b"V".as_slice())],
            &mut quiet,
        )
        .await
        .expect("a report");
        assert!(
            written
                .slots
                .iter()
                .all(|slot| matches!(slot, ChainSlot::Link(..))),
            "the write reaches every seat: {:?}",
            written.slots
        );

        let watched = Watched {
            seats: &seats,
            in_flight: AtomicUsize::new(0),
            most_at_once: AtomicUsize::new(0),
            asked: AtomicUsize::new(0),
            closed: AtomicUsize::new(0),
            asked_before_a_close: AtomicUsize::new(0),
        };
        let evidence = read_cell(&watched, &cell, &keeps_v(&cell)).await;
        let asked = watched.asked.load(SeqCst);
        assert!(
            asked >= 2 * cell.route().seats().len(),
            "every seat's committed state is asked for: {asked} requests"
        );
        assert_eq!(
            watched.most_at_once.load(SeqCst),
            asked,
            "of {asked} committed-state requests, fewer were in flight together"
        );

        let reading = dsm::route_chain::evaluate(&cell, &evidence, |bytes: &[u8]| {
            (bytes == b"V").then(|| (dsm::storage_cell::entry_digest(bytes), ()))
        });
        assert!(
            matches!(
                reading,
                Ok(CellReading::Held {
                    state: ChainState::Final,
                    ..
                })
            ),
            "the value written to every seat reads Final: {reading:?}"
        );
    }

    /// SoFi Amendment S44: a reader starts each seat's log from the bytes it
    /// must hold first, where it knows them, and the seat's ByteCommit decides
    /// whether it holds them. W is first at the leader; this device's store is
    /// made to claim that the leader answered V as its first entry, as a
    /// corrupted or planted record would. No seat commits V there, so no
    /// seat's log is read from it: V is never final, whatever the store
    /// claims. On the storage node's own code, on Postgres.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[serial_test::serial]
    async fn bytes_no_byte_commit_commits_are_no_seat_whatever_this_device_recorded() {
        use dsm::route_chain::CellReading;

        crate::economic_fixtures::use_test_storage_dir();
        crate::storage::client_db::reset_database_for_tests();
        let (_nodes, _config, set, cell) = pinned(0x35).await;
        let seats = NodeSeats::new(&set).expect("seats");
        let keeps_w = dsm::route_chain::recognized_copies(&cell, |bytes: &[u8]| bytes == b"W");
        let mut quiet = |_: &[WriteReport; 1]| Ok(());
        let [written] = from_leader(
            &seats,
            cell.route(),
            [(&cell, &keeps_w, b"W".as_slice())],
            &mut quiet,
        )
        .await
        .expect("a report");
        assert!(matches!(written.slots.first(), Some(ChainSlot::Link(..))));

        // The planted record: V the leader's first entry, its record
        // consistent with V's own bytes.
        let init = dsm::storage_cell::running_hash_init(cell.namespace(), cell.key());
        let planted = ArrivalRecord {
            member_id: cell.route().leader().to_vec(),
            namespace: cell.namespace().to_vec(),
            key: *cell.key(),
            index: 1,
            running_hash: dsm::storage_cell::running_hash_next(
                &init,
                &dsm::storage_cell::entry_digest(&entry_at_leader(&cell, b"V").encode()),
            ),
        };
        crate::storage::client_db::route_writes::record_write(
            cell.namespace(),
            cell.key(),
            b"V",
            &[],
            cell.seed(),
            cell.committed_set_id(),
            &[ChainSlot::Link(planted)],
        )
        .expect("the record planted");
        assert_eq!(
            own_first_at(&cell, 0),
            Some(entry_at_leader(&cell, b"V").encode()),
            "the reader takes the planted bytes as known"
        );

        let keeps_both = dsm::route_chain::recognized_copies(&cell, |bytes: &[u8]| {
            bytes == b"V" || bytes == b"W"
        });
        let evidence = read_cell(&seats, &cell, &keeps_both).await;
        let reading = dsm::route_chain::evaluate(&cell, &evidence, |bytes: &[u8]| {
            (bytes == b"V" || bytes == b"W")
                .then(|| (dsm::storage_cell::entry_digest(bytes), bytes.to_vec()))
        });
        assert!(
            !matches!(
                &reading,
                Ok(CellReading::Held { value, .. }) if value.as_slice() == b"V"
            ),
            "V, which no seat commits, is held by no reading: {reading:?}"
        );
    }

    /// A cell every seat already committed in full is read at the cycles
    /// already closed: closing another would commit the same entries. The
    /// read closes no cycle and still reads the value Final. Once a seat
    /// holds an entry no cycle of its commits, the read closes cycles again.
    /// On the storage node's own code, on Postgres.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[serial_test::serial]
    async fn a_settled_cell_is_read_without_closing_a_cycle() {
        use dsm::route_chain::{CellReading, ChainState};
        use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

        let (_nodes, _config, set, cell) = pinned(0x35).await;
        let seats = NodeSeats::new(&set).expect("seats");
        let mut quiet = |_: &[WriteReport; 1]| Ok(());
        from_leader(
            &seats,
            cell.route(),
            [(&cell, &keeps_v(&cell), b"V".as_slice())],
            &mut quiet,
        )
        .await
        .expect("a report");
        let watched = || Watched {
            seats: &seats,
            in_flight: AtomicUsize::new(0),
            most_at_once: AtomicUsize::new(0),
            asked: AtomicUsize::new(0),
            closed: AtomicUsize::new(0),
            asked_before_a_close: AtomicUsize::new(0),
        };
        let reads_final = |evidence: &CellEvidence| {
            matches!(
                dsm::route_chain::evaluate(&cell, evidence, |bytes: &[u8]| {
                    (bytes == b"V").then(|| (dsm::storage_cell::entry_digest(bytes), ()))
                }),
                Ok(CellReading::Held {
                    state: ChainState::Final,
                    ..
                })
            )
        };

        let first = watched();
        let evidence = read_cell(&first, &cell, &keeps_v(&cell)).await;
        assert!(
            first.closed.load(SeqCst) > 0,
            "nothing was committed yet: the first read closes cycles"
        );
        assert!(reads_final(&evidence), "the first read reads V Final");

        let settled = watched();
        let evidence = read_cell(&settled, &cell, &keeps_v(&cell)).await;
        assert_eq!(
            settled.closed.load(SeqCst),
            0,
            "every seat's last cycle commits all it holds: no cycle is closed"
        );
        assert!(reads_final(&evidence), "the settled read reads V Final");

        let leader = cell.route().leader().to_vec();
        seats
            .put_entries(
                &leader,
                &[(
                    cell.namespace().to_vec(),
                    *cell.key(),
                    b"W".to_vec(),
                    Vec::new(),
                )],
            )
            .await
            .expect("the leader takes a later entry");
        let moved = watched();
        let evidence = read_cell(&moved, &cell, &keeps_v(&cell)).await;
        assert!(
            moved.closed.load(SeqCst) > 0,
            "the leader holds an entry no cycle commits: the read closes cycles"
        );
        assert_eq!(
            moved.asked_before_a_close.load(SeqCst),
            0,
            "the leader's page states the entry past its committed one: \
             no proof is asked at the older cycle first"
        );
        assert!(
            reads_final(&evidence),
            "V's chain is still Final once the later entry is committed"
        );
    }

    /// The real seats, with where each read of a seat's log started.
    struct Counting<'a> {
        seats: &'a NodeSeats,
        read_from: std::sync::Mutex<Vec<u64>>,
    }

    impl RouteSeats for Counting<'_> {
        fn members(&self) -> Vec<Vec<u8>> {
            self.seats.members()
        }

        async fn put_entries(
            &self,
            member: &[u8],
            entries: &[CellPut],
        ) -> Result<Vec<ArrivalRecord>, String> {
            self.seats.put_entries(member, entries).await
        }

        async fn fold_values(
            &self,
            member: &[u8],
            namespace: &[u8],
            key: &[u8; 32],
            from: u64,
            take: &mut CellFold<'_>,
        ) -> Option<Folded> {
            self.read_from.lock().expect("the reads").push(from);
            self.seats
                .fold_values(member, namespace, key, from, take)
                .await
        }

        async fn close(&self, member: &[u8]) -> Option<u64> {
            self.seats.close(member).await
        }

        async fn sync_mirror(&self, member: &[u8]) {
            self.seats.sync_mirror(member).await
        }

        async fn mirrored(
            &self,
            mirror: &[u8],
            member: &[u8],
            cycle: u64,
        ) -> Option<Vec<ByteCommit>> {
            self.seats.mirrored(mirror, member, cycle).await
        }

        async fn proof(
            &self,
            member: &[u8],
            namespace: &[u8],
            key: &[u8; 32],
            cycle: u64,
        ) -> Option<CellCommitProof> {
            self.seats.proof(member, namespace, key, cycle).await
        }
    }

    /// The leader's last entries are found from the end its page states
    /// (storage spec §6 rule 2, SoFi Amendment S45): a cell that holds
    /// nothing costs one request, and the last three of five entries are
    /// read without the two before them.
    /// On the storage node's own code, on Postgres.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[serial_test::serial]
    async fn the_leaders_last_entries_are_read_from_the_end_its_page_states() {
        let (_nodes, _config, set, cell) = pinned(0x3b).await;
        let seats = NodeSeats::new(&set).expect("seats");
        let counting = || Counting {
            seats: &seats,
            read_from: std::sync::Mutex::new(Vec::new()),
        };
        let whole = |bytes: &[u8]| Some(bytes.to_vec());

        let empty = counting();
        assert_eq!(
            leader_entries(&empty, &cell, 3, &whole).await,
            Some(Vec::new()),
            "a cell the leader holds nothing at has no last entries"
        );
        assert_eq!(
            *empty.read_from.lock().expect("the reads"),
            vec![PAST_EVERY_ENTRY],
            "one request, from past every entry"
        );

        let leader = cell.route().leader().to_vec();
        for n in 1u8..=5 {
            seats
                .put_entries(
                    &leader,
                    &[(
                        cell.namespace().to_vec(),
                        *cell.key(),
                        vec![n; 8],
                        Vec::new(),
                    )],
                )
                .await
                .expect("the leader takes the entry");
        }
        let held = counting();
        assert_eq!(
            leader_entries(&held, &cell, 3, &whole).await,
            Some(vec![vec![3u8; 8], vec![4u8; 8], vec![5u8; 8]]),
            "the last three entries, in arrival order"
        );
        assert_eq!(
            *held.read_from.lock().expect("the reads"),
            vec![PAST_EVERY_ENTRY, 3],
            "the end, then the read from the third entry: the first two are never read"
        );
    }

    /// A set whose seats each take one more write just before they are asked
    /// to close a cycle: a write arriving between a reader's read of a seat
    /// and the close that commits it.
    struct Trickling<'a> {
        seats: &'a NodeSeats,
        cell: &'a RoutedCell,
    }

    impl RouteSeats for Trickling<'_> {
        fn members(&self) -> Vec<Vec<u8>> {
            self.seats.members()
        }

        async fn put_entries(
            &self,
            member: &[u8],
            entries: &[CellPut],
        ) -> Result<Vec<ArrivalRecord>, String> {
            self.seats.put_entries(member, entries).await
        }

        async fn fold_values(
            &self,
            member: &[u8],
            namespace: &[u8],
            key: &[u8; 32],
            from: u64,
            take: &mut CellFold<'_>,
        ) -> Option<Folded> {
            self.seats
                .fold_values(member, namespace, key, from, take)
                .await
        }

        async fn close(&self, member: &[u8]) -> Option<u64> {
            let write = (
                self.cell.namespace().to_vec(),
                *self.cell.key(),
                b"a write after the read".to_vec(),
                Vec::new(),
            );
            self.seats
                .put_entries(member, &[write])
                .await
                .expect("the seat takes the write");
            self.seats.close(member).await
        }

        async fn sync_mirror(&self, member: &[u8]) {
            self.seats.sync_mirror(member).await
        }

        async fn mirrored(
            &self,
            mirror: &[u8],
            member: &[u8],
            cycle: u64,
        ) -> Option<Vec<ByteCommit>> {
            self.seats.mirrored(mirror, member, cycle).await
        }

        async fn proof(
            &self,
            member: &[u8],
            namespace: &[u8],
            key: &[u8; 32],
            cycle: u64,
        ) -> Option<CellCommitProof> {
            self.seats.proof(member, namespace, key, cycle).await
        }
    }

    /// Whether `evidence` shows `V` Final at `cell`.
    fn v_is_final(cell: &RoutedCell, evidence: &CellEvidence) -> bool {
        matches!(
            dsm::route_chain::evaluate(cell, evidence, |bytes: &[u8]| {
                (bytes == b"V").then(|| (dsm::storage_cell::entry_digest(bytes), ()))
            }),
            Ok(dsm::route_chain::CellReading::Held {
                state: dsm::route_chain::ChainState::Final,
                ..
            })
        )
    }

    /// SA-99. A seat's cycle closes over every write that arrived by then,
    /// those after the reader read the seat too, so each log is read on to
    /// the entry the close committed: with a write arriving at every seat
    /// between its read and its close, the value still reads Final. Checked
    /// against the read before the close, each commitment named an entry the
    /// read never held, and a trickle of writes kept the cell undecided
    /// however often it was read.
    /// MUTATION CONTROL: not reading a log on past its seat's close in
    /// `read_cell` turns this red. On the storage node's own code, on
    /// Postgres.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[serial_test::serial]
    async fn a_write_between_the_read_and_the_close_leaves_the_value_final() {
        let (_nodes, _config, set, cell) = pinned(0x37).await;
        let seats = NodeSeats::new(&set).expect("seats");
        let mut quiet = |_: &[WriteReport; 1]| Ok(());
        from_leader(
            &seats,
            cell.route(),
            [(&cell, &keeps_v(&cell), b"V".as_slice())],
            &mut quiet,
        )
        .await
        .expect("a report");
        let trickling = Trickling {
            seats: &seats,
            cell: &cell,
        };
        let evidence = read_cell(&trickling, &cell, &keeps_v(&cell)).await;
        for seat in cell.route().seats() {
            assert_eq!(
                held(&seats, seat, &cell).await.len(),
                2,
                "the seat took a write between the read and the close"
            );
        }
        assert!(
            v_is_final(&cell, &evidence),
            "V reads Final over the writes that arrived before the close"
        );
    }

    /// SA-67. Bytes at a seat that are no copy of the cell's value never
    /// count, so junk at the leader blocks nothing however much of it there
    /// is: thirty of the largest entries ahead of the value, past the 8 MiB a
    /// whole-cell read refused the leader's log at, and the value still
    /// reads Final.
    /// MUTATION CONTROL: holding a seat's log to this device's budget for a
    /// seat by every byte read, as the whole-cell read did, turns this red.
    /// On the storage node's own code, on Postgres.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[serial_test::serial]
    async fn junk_past_any_budget_at_the_leader_blocks_no_read() {
        const JUNK: usize = 30;
        let (_nodes, _config, set, cell) = pinned(0x38).await;
        let seats = NodeSeats::new(&set).expect("seats");
        let leader = cell.route().leader().to_vec();
        let junk = vec![0x76u8; dsm::route_chain::MAX_ENTRY_BYTES];
        assert!(JUNK * junk.len() > HELD_LOG_BUDGET);
        for _ in 0..JUNK {
            seats
                .put_entries(
                    &leader,
                    &[(
                        cell.namespace().to_vec(),
                        *cell.key(),
                        junk.clone(),
                        Vec::new(),
                    )],
                )
                .await
                .expect("the leader takes the junk");
        }
        let mut quiet = |_: &[WriteReport; 1]| Ok(());
        from_leader(
            &seats,
            cell.route(),
            [(&cell, &keeps_v(&cell), b"V".as_slice())],
            &mut quiet,
        )
        .await
        .expect("a report");
        let evidence = read_cell(&seats, &cell, &keeps_v(&cell)).await;
        assert_eq!(
            evidence.seats[0].values.as_ref().map(HeldLog::count),
            Some(JUNK as u64 + 1),
            "the leader's whole log was read"
        );
        assert!(
            v_is_final(&cell, &evidence),
            "V reads Final behind the junk"
        );
    }

    /// SA-76. Reads made together keep between them no more than their
    /// window. Every seat of a cell holds six distinct values the reader
    /// keeps; read within a window of two seats' copies, the seats past it
    /// are not read, never read with copies left out, and what is read fits
    /// the window. Within a window that holds them all, and on their own,
    /// every seat is read whole.
    /// MUTATION CONTROL: a fold that takes nothing from the window turns
    /// this red.
    /// On the storage node's own code, on Postgres.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[serial_test::serial]
    async fn reads_made_together_keep_no_more_than_their_window() {
        const VALUES: usize = 6;
        const VALUE_BYTES: usize = 64 * 1024;
        let (_nodes, _config, set, cell) = pinned(0x39).await;
        let seats = NodeSeats::new(&set).expect("seats");
        // Each value is written under a rule that recognizes it alone, so
        // none is taken at the leader and each reaches every seat. The
        // reader's rule below recognizes all six, and a reader keeps the
        // first at the leader and only copies of it at the later seats.
        for n in 0..VALUES {
            let mut value = vec![0x57u8; VALUE_BYTES];
            value[1] = n as u8;
            let alone = dsm::route_chain::recognized_copies(&cell, |bytes: &[u8]| bytes == value);
            let mut quiet = |_: &[WriteReport; 1]| Ok(());
            from_leader(
                &seats,
                cell.route(),
                [(&cell, &alone, value.as_slice())],
                &mut quiet,
            )
            .await
            .expect("a report");
        }
        let keep =
            dsm::route_chain::recognized_copies(&cell, |bytes: &[u8]| bytes.first() == Some(&0x57));
        let kept = |evidence: &CellEvidence| -> Vec<Option<usize>> {
            evidence
                .seats
                .iter()
                .map(|seat| seat.values.as_ref().map(HeldLog::kept_bytes))
                .collect()
        };

        let alone = kept(&read_cell(&seats, &cell, &keep).await);
        let whole: Vec<usize> = alone.iter().flatten().copied().collect();
        assert_eq!(whole.len(), alone.len(), "read alone, every seat is read");
        assert!(
            whole
                .iter()
                .all(|bytes| *bytes >= VALUE_BYTES && *bytes < 2 * VALUE_BYTES),
            "each seat keeps the leader's first value alone, not all {VALUES}"
        );
        let ample = ReadWindow::new(whole.iter().sum());
        let within_ample = read_cell_within(&seats, &cell, &keep, &ample).await;
        assert_eq!(kept(&within_ample), alone, "a window that holds every copy");
        assert!(!ample.spent());

        let budget = 2 * whole.iter().copied().max().expect("the cell has seats");
        let window = ReadWindow::new(budget);
        let within = kept(&read_cell_within(&seats, &cell, &keep, &window).await);
        let read: Vec<(usize, usize)> = within
            .iter()
            .enumerate()
            .filter_map(|(position, bytes)| bytes.map(|bytes| (position, bytes)))
            .collect();
        assert!(
            read.len() < within.len(),
            "a seat past the window is not read"
        );
        assert!(
            read.iter().map(|(_, bytes)| bytes).sum::<usize>() <= budget,
            "what is read fits the window"
        );
        for (position, bytes) in &read {
            assert_eq!(
                Some(*bytes),
                alone[*position],
                "a seat that is read is read whole"
            );
        }
        assert!(window.spent());
    }

    #[test]
    fn nothing_mirrored_gives_none() {
        let m = b"dsm-node-1";
        assert_eq!(agreed(m, 3, &[Vec::new(), Vec::new()]), None);
        assert_eq!(agreed(m, 3, &[]), None);
    }
}
