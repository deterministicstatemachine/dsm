// SPDX-License-Identifier: Apache-2.0
//! What the SoFi verifier reads, answered from the storage nodes and this
//! device's own records: the SDK's [`SofiReads`].
//!
//! Core decides what is read and what it means (`dsm::sofi::resolve`); this
//! module only answers — bytes, cells, this device's own rows — the way
//! `LiveRegisterResolver` answers the peer lineage walk. Every network read
//! runs on the SDK's multi-thread runtime from the verifier's synchronous
//! call (`block_in_place`), which is the shape the peer walk already has.

use std::collections::BTreeMap;
use std::future::Future;

use dsm::ccb::StorageSetMembers;
use dsm::common::domain_tags::{TAG_DSM_SOFI_VAULT_GENESIS_LOCATOR, TAG_DSM_SOFI_VAULT_TOKEN_LOCATOR};
use dsm::economic::lineage::{AcceptedClaim, AdmittedEconomicPosition, ValidatedEconomicRoot};
use dsm::crypto::domain::TaggedHashDomain;
use dsm::economic::peer_lineage::PeerEvidenceFetcher;
use dsm::economic::provenance::{PeerLineageFailure, ReserveReleaseWin, ValidatedPeerTransition};
use dsm::economic::register::{read_root_cell, RootCell};
use dsm::route_chain::{CellEvidence, CellReading, ChainState, CompletionProof, RoutedCell};
use dsm::sofi::derive;
use dsm::sofi::facts::ResolvedParent;
use dsm::sofi::publication::Signed;
use dsm::sofi::resolve::{
    AcceptedGeneses, JudgedKey, KeptCompletion, KeptJudgement, LocalLeaves, PeerPositionResolver,
    ReadFailure, SofiReads, Verifier, VerifierFailure,
};
use dsm::sofi::storage::{Discovered, Resolved};
use dsm::sofi::validation::VaultPostState;
use dsm::sofi::wire::{
    ParentClaimRef, SettlementPreimage, TraderFulfillmentBody, TraderPrecommitBody,
    VaultGenesisPreimage,
};
use dsm::types::error::DsmError;

use crate::sdk::economic_admission_flow::committed_network_id;
use crate::sdk::economic_registers::{
    anchored_policy_bytes, resolve_peer, resolve_peer_claim, resolve_peer_root,
    LiveRegisterResolver,
};
use crate::sdk::route_seats::{keep_completion, read_cell, NodeSeats};
use crate::sdk::sofi_publish::{fetch_fulfillment, fetch_precommit, fetch_setup_bytes, LOCATOR_BUDGET};
use crate::sdk::storage_io::{fetch_immutable, read_stored_bytes_kept, resolve_locator_all};
use crate::sdk::storage_set::{as_ccb_members, StorageSet};
use crate::storage::client_db::{completion_proofs, economic_lineage, sofi_vault_head};

type D32 = [u8; 32];

fn storage_err(what: &str, e: impl core::fmt::Display) -> DsmError {
    DsmError::storage(format!("{what}: {e}"), None::<std::io::Error>)
}

/// A verifier failure as the SDK reports it: a read that could not be made
/// is a storage error; what the reads refuted is an invalid operation.
pub fn verifier_error(failure: VerifierFailure) -> DsmError {
    match failure {
        VerifierFailure::Read(why) => storage_err("sofi verifier", why),
        VerifierFailure::Refused(why) => {
            DsmError::invalid_operation(format!("sofi verifier: {why}"))
        }
    }
}

/// The leaves of this device's validated root, from the leaf cache; the
/// cache is a cache, so its root is recomputed and must equal the validated
/// one.
pub fn local_leaves_of_validated(
    genesis: &D32,
    device_id: &D32,
    validated: &ValidatedEconomicRoot,
) -> Result<LocalLeaves, DsmError> {
    let leaves = if validated.economic_position() == 0 {
        Vec::new()
    } else {
        economic_lineage::load_leaf_cache().map_err(|e| storage_err("load leaf cache", e))?
    };
    let decoded: Vec<(D32, dsm::economic::state::EconomicLeafState)> = leaves
        .iter()
        .map(|(key, .., ccb)| {
            dsm::economic::decode::decode_leaf_state(ccb)
                .map(|state| (*key, state))
                .map_err(|e| storage_err("decode cached leaf state", e))
        })
        .collect::<Result<_, _>>()?;
    LocalLeaves::checked(*genesis, *device_id, validated.economic_root(), decoded)
        .map_err(|e| storage_err("local leaves", e))
}

/// The verifier's reads over the storage nodes of the pinned set and this
/// device's own records.
pub struct LiveSofiReads<'a> {
    set: &'a StorageSet,
    runtime: tokio::runtime::Handle,
    network: Vec<u8>,
    /// This device's `(genesis, device_id)` when it verifies as a trader:
    /// the one identity its own admitted store answers for.
    own: Option<(D32, D32)>,
    /// What a load of the native reserve does with this device's sealed
    /// checkpoint: a wallet's, or a read-only verifier's, which keeps none.
    checkpoint: crate::sdk::native_reserve::Checkpoint,
    /// What this context read and keeps for its life — one resolution, one
    /// quote, one walk — so the verifier's passes over the same cells and
    /// objects read each once ([`ReadOnce`]).
    once: std::sync::Arc<ReadOnce>,
}

/// What the contexts of one operation keep between them: the readings
/// [`ReadOnce`] keeps, and the steps, roots and claims Core established for
/// other traders during the operation. Each reading is final, and holds whatever position this device stands on, so a
/// context built after the device's own position moved (a setup admitted
/// mid-operation) stands on them too. One operation's contexts share one; a
/// new operation starts from none.
#[derive(Clone, Default)]
pub struct KeptReadings {
    once: std::sync::Arc<ReadOnce>,
}

/// The readings one context keeps: only those nothing later can change. A
/// cell's reads are kept once Core evaluated them as showing a final value
/// at the cell — a final value holds the cell for good; an object once Core
/// read it `Stored`, kept under its id, or re-hashed to its address; a
/// locator's candidates once every one was examined. An open or undecided
/// cell, and an unavailable or partial reading, is read again each time it
/// is asked for: it may have been written since.
#[derive(Default)]
struct ReadOnce {
    cells: std::sync::Mutex<BTreeMap<CellId, CellEvidence>>,
    /// Cells read ahead of the verification that asks for them
    /// ([`LiveSofiReads::read_ahead`]): each the read that verification
    /// makes of the cell, started early, and taken by its first ask.
    ahead: std::sync::Mutex<BTreeMap<CellId, CellEvidence>>,
    objects: std::sync::Mutex<BTreeMap<D32, Option<Vec<u8>>>>,
    /// The peer walks' immutable objects, by namespace and identity: bytes a
    /// member served that re-hashed to their address.
    fetched: std::sync::Mutex<BTreeMap<(Vec<u8>, D32), Vec<u8>>>,
    precommits: std::sync::Mutex<BTreeMap<D32, Resolved<TraderPrecommitBody>>>,
    fulfillments: std::sync::Mutex<BTreeMap<D32, Resolved<Signed<TraderFulfillmentBody>>>>,
    preimages: std::sync::Mutex<BTreeMap<D32, Resolved<SettlementPreimage>>>,
    setups: std::sync::Mutex<BTreeMap<D32, Resolved<Vec<u8>>>>,
    geneses: std::sync::Mutex<BTreeMap<D32, Discovered<(VaultGenesisPreimage, Vec<u8>)>>>,
    /// Each vault header's newest entry, as this operation read it once: the
    /// one proof that stands for the vault's history. Every stage of the
    /// operation takes the vault from this reading and never fetches it
    /// again.
    headers: std::sync::Mutex<BTreeMap<(CellId, u64), dsm::sofi::exercise::HeaderRead>>,
    /// Another trader's steps, roots and claims Core established during this
    /// operation, by trader and position: a vault walk asks the same trader's
    /// position for every exercise naming it, and its nested walks ask it
    /// again while the first answer stands. They are kept for the operation
    /// alone, never for the process: a second claim of the trader final at
    /// the position from another parent makes it a fork, and a verdict kept
    /// past the operation answered for it while a verifier asking afresh
    /// refused it (SA-92).
    peer_steps: std::sync::Mutex<BTreeMap<PeerAt, ValidatedPeerTransition>>,
    peer_roots: std::sync::Mutex<BTreeMap<PeerAt, (ValidatedEconomicRoot, ParentClaimRef)>>,
    peer_claims: std::sync::Mutex<BTreeMap<PeerAt, AcceptedClaim>>,
    /// The live attempt the walk at a vault's parent found for a draft, by
    /// vault and parent root, until the fulfillment built on that draft
    /// takes it: the draft's walk read the attempt key, and it is not read
    /// a second time to name the attempt. Whether the attempt holds its key
    /// is decided where the exercise is written, at the key's leader.
    live_attempts: std::sync::Mutex<BTreeMap<(D32, D32), u64>>,
}

impl ReadOnce {
    /// Keep `attempt` as the live attempt of `vault_id` at `parent_root`.
    fn keep_live_attempt(
        &self,
        vault_id: &D32,
        parent_root: &D32,
        attempt: u64,
    ) -> Result<(), DsmError> {
        self.live_attempts
            .lock()
            .map_err(|e| {
                DsmError::storage(format!("the readings kept: {e}"), None::<std::io::Error>)
            })?
            .insert((*vault_id, *parent_root), attempt);
        Ok(())
    }

    /// The live attempt kept for `vault_id` at `parent_root`, removed: it is
    /// handed to one fulfillment and to no other.
    fn take_live_attempt(
        &self,
        vault_id: &D32,
        parent_root: &D32,
    ) -> Result<Option<u64>, DsmError> {
        Ok(self
            .live_attempts
            .lock()
            .map_err(|e| {
                DsmError::storage(format!("the readings kept: {e}"), None::<std::io::Error>)
            })?
            .remove(&(*vault_id, *parent_root)))
    }
}

/// A trader's position: `(genesis, device_id, position)`.
type PeerAt = (D32, D32, u64);

/// A cell as its reading depends on it: the namespace and key it is read
/// at, and the seed and committed set its route is derived from.
type CellId = (Vec<u8>, D32, D32, D32);

fn cell_id(cell: &RoutedCell) -> CellId {
    (
        cell.namespace().to_vec(),
        *cell.key(),
        *cell.seed(),
        *cell.committed_set_id(),
    )
}

/// The kept readings could not be consulted.
struct Unkept(String);

impl From<Unkept> for ReadFailure {
    fn from(unkept: Unkept) -> Self {
        ReadFailure(format!("the readings kept: {}", unkept.0))
    }
}

impl From<Unkept> for PeerLineageFailure {
    fn from(unkept: Unkept) -> Self {
        PeerLineageFailure::Incomplete(format!("the readings kept: {}", unkept.0))
    }
}

/// `memo`'s reading under `key`, or `read` it and keep it when `complete`.
fn read_once<K: Ord, V: Clone, E: From<Unkept>>(
    memo: &std::sync::Mutex<BTreeMap<K, V>>,
    key: K,
    read: impl FnOnce() -> Result<V, E>,
    complete: impl FnOnce(&V) -> bool,
) -> Result<V, E> {
    let lock = || memo.lock().map_err(|e| Unkept(e.to_string()));
    if let Some(kept) = lock()?.get(&key) {
        return Ok(kept.clone());
    }
    let reading = read()?;
    if complete(&reading) {
        lock()?.insert(key, reading.clone());
    }
    Ok(reading)
}

/// `memo`'s answer under `key`, or what `establish` establishes, kept. Only
/// an answer is kept: a failure is asked again. The lock is not held while
/// `establish` runs, which may ask the same memo for other keys.
fn established_once<K: Ord, V: Clone, E: From<Unkept>>(
    memo: &std::sync::Mutex<BTreeMap<K, V>>,
    key: K,
    establish: impl FnOnce() -> Result<V, E>,
) -> Result<V, E> {
    let lock = || memo.lock().map_err(|e| Unkept(e.to_string()));
    if let Some(kept) = lock()?.get(&key) {
        return Ok(kept.clone());
    }
    let established = establish()?;
    lock()?.insert(key, established.clone());
    Ok(established)
}

/// Every candidate under the locator was examined.
fn discovered_all<T>(discovered: &Discovered<T>) -> bool {
    matches!(discovered, Discovered::Complete(..))
}

/// The peer step checks' reads, through the context's: a resolution that
/// checks the same trader's step twice reads its register cell and objects
/// once.
struct OnceFetcher<'r, 'a> {
    live: LiveRegisterResolver<'a>,
    once: &'r ReadOnce,
}

impl PeerEvidenceFetcher for OnceFetcher<'_, '_> {
    fn register_key_values(
        &self,
        genesis: &D32,
        device_id: &D32,
        position: u64,
    ) -> Result<Vec<Vec<u8>>, PeerLineageFailure> {
        // Discovery: read fresh, never kept. A claim that arrives later is a
        // candidate too.
        self.live.register_key_values(genesis, device_id, position)
    }

    fn register_cell(&self, cell: &RootCell) -> Result<CellEvidence, PeerLineageFailure> {
        // Kept once Core reads a final claim at the cell from them.
        read_once(
            &self.once.cells,
            cell_id(cell.routed()),
            || self.live.register_cell(cell),
            |evidence| {
                matches!(
                    read_root_cell(cell, evidence),
                    Ok(CellReading::Held {
                        state: ChainState::Final,
                        ..
                    })
                )
            },
        )
    }

    fn origin_cell(
        &self,
        cell: &dsm::offline_origin::OriginCell,
    ) -> Result<CellEvidence, PeerLineageFailure> {
        dsm::economic::peer_lineage::PeerEvidenceFetcher::origin_cell(&self.live, cell)
    }

    fn native_reserve_release(
        &self,
        reserve_id: &D32,
        generation: u64,
    ) -> Result<ReserveReleaseWin, PeerLineageFailure> {
        self.live.native_reserve_release(reserve_id, generation)
    }

    fn root_register_candidate_set(
        &self,
        network_id: &[u8],
    ) -> Result<StorageSetMembers, PeerLineageFailure> {
        self.live.root_register_candidate_set(network_id)
    }

    fn immutable(
        &self,
        namespace: TaggedHashDomain<'static>,
        addr: &D32,
    ) -> Result<Vec<u8>, PeerLineageFailure> {
        // Kept only as the object it is: bytes whose identity under
        // `namespace`, recomputed here, is `addr`.
        read_once(
            &self.once.fetched,
            (namespace.source_bytes().to_vec(), *addr),
            || self.live.immutable(namespace, addr),
            |bytes| dsm::storage_object::immutable_inner(namespace, bytes) == *addr,
        )
    }

    fn anchored_policy_bytes(&self, policy_commit: &D32) -> Result<Vec<u8>, PeerLineageFailure> {
        self.live.anchored_policy_bytes(policy_commit)
    }

    fn held_ek_step(
        &self,
        signer: &D32,
        addr: &D32,
    ) -> Result<Option<Vec<u8>>, PeerLineageFailure> {
        self.live.held_ek_step(signer, addr)
    }

    fn payer_carries(
        &self,
        genesis: &D32,
        device_id: &D32,
        position: u64,
    ) -> Result<Vec<Vec<u8>>, PeerLineageFailure> {
        // Read fresh, never kept: a carry published later is a candidate too.
        self.live.payer_carries(genesis, device_id, position)
    }
}

impl<'a> LiveSofiReads<'a> {
    /// This device's `(genesis, device_id)` when it verifies as a trader.
    pub(crate) fn own(&self) -> Option<(D32, D32)> {
        self.own
    }

    /// Keep `attempt`, the live attempt a draft's walk at `parent_root` of
    /// `vault_id` found, for the fulfillment built on that draft.
    pub(crate) fn keep_live_attempt(
        &self,
        vault_id: &D32,
        parent_root: &D32,
        attempt: u64,
    ) -> Result<(), DsmError> {
        self.once.keep_live_attempt(vault_id, parent_root, attempt)
    }

    /// Keep `operation`, the exercise final at the key of the head this
    /// operation read from `cell`, as the vault's newest entry there: the
    /// header points at it once its pointer is written, and until then the
    /// reading this operation keeps names the head it consumed. Every later
    /// context of the operation then takes the vault from it. A header this
    /// operation has not read is read when it is asked for.
    pub(crate) fn keep_newer_operation(
        &self,
        cell: &dsm::sofi::exercise::HeaderCell,
        operation: &dsm::sofi::exercise::RecognizedExercise,
    ) -> Result<(), DsmError> {
        let of = cell_id(cell.routed());
        let mut headers = self.once.headers.lock().map_err(|e| {
            DsmError::storage(format!("the readings kept: {e}"), None::<std::io::Error>)
        })?;
        for (_, read) in headers.iter_mut().filter(|((id, _), _)| *id == of) {
            read.operations.push(operation.clone());
        }
        Ok(())
    }

    /// The live attempt a draft's walk at `parent_root` of `vault_id` kept,
    /// taken: it names one fulfillment's attempt, once.
    pub(crate) fn take_live_attempt(
        &self,
        vault_id: &D32,
        parent_root: &D32,
    ) -> Result<Option<u64>, DsmError> {
        self.once.take_live_attempt(vault_id, parent_root)
    }

    pub fn new(set: &'a StorageSet, own: Option<(D32, D32)>) -> Result<Self, DsmError> {
        Self::keeping(
            set,
            own,
            &KeptReadings::default(),
            crate::sdk::native_reserve::Checkpoint::Sealed,
        )
    }

    /// [`Self::new`], keeping its readings in `kept`, which the other
    /// contexts of the same operation share.
    fn keeping(
        set: &'a StorageSet,
        own: Option<(D32, D32)>,
        kept: &KeptReadings,
        checkpoint: crate::sdk::native_reserve::Checkpoint,
    ) -> Result<Self, DsmError> {
        Ok(Self {
            set,
            runtime: tokio::runtime::Handle::current(),
            network: committed_network_id()?,
            own,
            checkpoint,
            once: kept.once.clone(),
        })
    }

    /// The peer step checks' fetcher: the live one, through this context's
    /// readings.
    fn peer_resolver(&self) -> OnceFetcher<'_, '_> {
        OnceFetcher {
            live: LiveRegisterResolver {
                set: self.set,
                runtime: self.runtime.clone(),
                expected_network_id: self.network.clone(),
                checkpoint: self.checkpoint,
            },
            once: &self.once,
        }
    }

    /// Another trader's step at `position`, validated from the state kept of
    /// that trader (DSM Amendment A36); a conditional position is resolved by Core over SoFi's
    /// public objects for that position alone (SoFi Amendment S15).
    fn peer_step(
        &self,
        genesis: &D32,
        device_id: &D32,
        position: u64,
    ) -> Result<ValidatedPeerTransition, PeerLineageFailure> {
        let members = as_ccb_members(self.set)
            .map_err(|e| PeerLineageFailure::Incomplete(format!("the storage set: {e}")))?;
        let conditional = PeerPositionResolver {
            reads: self,
            members: &members,
            set_id: self.set.id(),
            network_id: &self.network,
            programs: crate::sdk::outcome_programs::registry(),
        };
        established_once(
            &self.once.peer_steps,
            (*genesis, *device_id, position),
            || {
                resolve_peer(
                    &self.peer_resolver(),
                    &self.network,
                    genesis,
                    device_id,
                    position,
                    &conditional,
                )
            },
        )
    }

    /// Wait for `fut` from the verifier's synchronous reads, on a thread
    /// of its own (`runtime::wait_on`): never a second `block_on` on a thread
    /// that is driving a future already.
    /// Read `cells` from their seats at once, each by its own rule for what
    /// it keeps, ahead of the verification that asks for them: the read
    /// [`SofiReads::cell`] would make of each, started early and taken by its
    /// first ask. For cells none of whose reads depends on another's answer,
    /// so that none waits on another. A cell this process already holds
    /// final is not read.
    pub(crate) async fn read_ahead(
        &self,
        cells: &[(
            &RoutedCell,
            &(dyn Fn(&dsm::route_chain::RouteEntry) -> bool + Sync),
        )],
    ) -> Result<(), DsmError> {
        let held = self
            .once
            .cells
            .lock()
            .map_err(|e| storage_err("read ahead", e))?
            .keys()
            .cloned()
            .collect::<std::collections::BTreeSet<_>>();
        let wanted: Vec<_> = cells
            .iter()
            .filter(|(cell, _)| {
                !held.contains(&cell_id(cell))
                    && crate::sdk::final_reads::final_cell(cell).is_none()
            })
            .collect();
        let seats = NodeSeats::new(self.set)?;
        let reads = futures::future::join_all(
            wanted
                .iter()
                .map(|(cell, keep)| read_cell(&seats, cell, *keep)),
        )
        .await;
        let mut ahead = self
            .once
            .ahead
            .lock()
            .map_err(|e| storage_err("read ahead", e))?;
        for ((cell, _), read) in wanted.into_iter().zip(reads) {
            ahead.insert(cell_id(cell), read);
        }
        Ok(())
    }

    fn block<T: Send>(&self, fut: impl Future<Output = T> + Send) -> T {
        crate::runtime::wait_on(&self.runtime, fut)
    }

    fn read<T: Send>(
        &self,
        what: &str,
        fut: impl Future<Output = Result<T, DsmError>> + Send,
    ) -> Result<T, ReadFailure> {
        self.block(fut)
            .map_err(|e| ReadFailure(format!("{what}: {e}")))
    }
}

/// A vault genesis preimage recognized from its bytes, with those bytes:
/// bytes that do not decode as one are no candidate under either of the
/// indexes a genesis is published under.
fn recognize_genesis(bytes: &[u8]) -> Option<(VaultGenesisPreimage, Vec<u8>)> {
    let preimage = VaultGenesisPreimage::decode(bytes).ok()?;
    Some((preimage, bytes.to_vec()))
}

impl SofiReads for LiveSofiReads<'_> {
    fn cell(
        &self,
        cell: &RoutedCell,
        keep: &(dyn Fn(&dsm::route_chain::RouteEntry) -> bool + Sync),
    ) -> Result<CellEvidence, ReadFailure> {
        // The reads Core evaluated as final here are kept with the
        // completion proof ([`Self::keep_completion`]); anything else is
        // read again.
        let kept = self
            .once
            .cells
            .lock()
            .map_err(|e| ReadFailure::from(Unkept(e.to_string())))?
            .get(&cell_id(cell))
            .cloned();
        if let Some(kept) = kept {
            return Ok(kept);
        }
        // An earlier verification in this process may have read it final.
        if let Some(kept) = crate::sdk::final_reads::final_cell(cell) {
            return Ok(kept);
        }
        // This cell's read, made ahead of this ask.
        let ahead = self
            .once
            .ahead
            .lock()
            .map_err(|e| ReadFailure::from(Unkept(e.to_string())))?
            .remove(&cell_id(cell));
        if let Some(read) = ahead {
            return Ok(read);
        }
        let seats = NodeSeats::new(self.set).map_err(|e| ReadFailure(format!("seats: {e}")))?;
        Ok(self.block(read_cell(&seats, cell, keep)))
    }

    fn precommit(&self, id: &D32) -> Result<Resolved<TraderPrecommitBody>, ReadFailure> {
        read_once(
            &self.once.precommits,
            *id,
            || self.read("precommit", fetch_precommit(self.set, id)),
            |read| matches!(read, Resolved::Kept(..)),
        )
    }

    fn preimage(
        &self,
        external_commitment: &D32,
    ) -> Result<Resolved<SettlementPreimage>, ReadFailure> {
        read_once(
            &self.once.preimages,
            *external_commitment,
            || {
                self.read(
                    "preimage",
                    crate::sdk::sofi_publish::fetch_preimage(self.set, external_commitment),
                )
            },
            |read| matches!(read, Resolved::Kept(..)),
        )
    }

    fn fulfillment(
        &self,
        id: &D32,
    ) -> Result<Resolved<Signed<TraderFulfillmentBody>>, ReadFailure> {
        read_once(
            &self.once.fulfillments,
            *id,
            || self.read("fulfillment", fetch_fulfillment(self.set, id)),
            |read| matches!(read, Resolved::Kept(..)),
        )
    }

    fn setup_bytes(&self, setup_ref: &D32) -> Result<Resolved<Vec<u8>>, ReadFailure> {
        read_once(
            &self.once.setups,
            *setup_ref,
            || self.read("setup", fetch_setup_bytes(self.set, setup_ref)),
            |read| matches!(read, Resolved::Kept(..)),
        )
    }

    fn stored_bytes(&self, addr: &D32) -> Result<Option<Vec<u8>>, ReadFailure> {
        read_once(
            &self.once.objects,
            *addr,
            || self.read("stored bytes", read_stored_bytes_kept(self.set, addr)),
            Option::is_some,
        )
    }

    fn immutable_object(
        &self,
        namespace: TaggedHashDomain<'static>,
        inner: &D32,
    ) -> Result<Option<Vec<u8>>, ReadFailure> {
        // The process keeps an object once a member served bytes that
        // re-hash to its address (`fetch_immutable`).
        self.read(
            "immutable object",
            fetch_immutable(self.set, namespace, inner),
        )
    }

    fn token_policy_bytes(&self, policy_commit: &D32) -> Result<Vec<u8>, ReadFailure> {
        anchored_policy_bytes(self.set, policy_commit, &self.runtime)
            .map_err(|failure| ReadFailure(format!("token policy: {failure}")))
    }

    fn vault_genesis_candidates(
        &self,
        vault_id: &D32,
    ) -> Result<Discovered<(VaultGenesisPreimage, Vec<u8>)>, ReadFailure> {
        let locator = derive::vault_genesis_locator(vault_id);
        read_once(
            &self.once.geneses,
            *vault_id,
            || {
                self.read(
                    "vault genesis candidates",
                    resolve_locator_all(
                        self.set,
                        TAG_DSM_SOFI_VAULT_GENESIS_LOCATOR.source_bytes(),
                        &locator,
                        LOCATOR_BUDGET,
                        |bytes| {
                            recognize_genesis(bytes).map(|(preimage, bytes)| {
                                (
                                    derive::vault_genesis_locator(&preimage.vault_id()),
                                    (preimage, bytes),
                                )
                            })
                        },
                    ),
                )
            },
            discovered_all,
        )
    }

    fn vault_token_candidates(&self, token: &D32) -> Result<Discovered<D32>, ReadFailure> {
        let locator = derive::vault_token_locator(token);
        self.read(
            "vault token candidates",
            resolve_locator_all(
                self.set,
                TAG_DSM_SOFI_VAULT_TOKEN_LOCATOR.source_bytes(),
                &locator,
                LOCATOR_BUDGET,
                // Every genesis preimage under the locator is a candidate;
                // Core accepts it and checks its market (Amendment S16).
                |bytes| {
                    recognize_genesis(bytes).map(|(preimage, ..)| (locator, preimage.vault_id()))
                },
            ),
        )
    }

    fn escrow_cell_candidates(&self, verdict_cell: &D32) -> Result<Discovered<D32>, ReadFailure> {
        let locator = dsm::sofi::escrow::cell_locator(verdict_cell);
        self.read(
            "escrow cell candidates",
            resolve_locator_all(
                self.set,
                dsm::common::domain_tags::TAG_DSM_ESCROW_CELL_LOCATOR.source_bytes(),
                &locator,
                LOCATOR_BUDGET,
                // Every genesis preimage under the locator is a candidate;
                // Core accepts it and checks its terms derive the cell (SoFi
                // Amendment S21).
                |bytes| {
                    recognize_genesis(bytes).map(|(preimage, ..)| (locator, preimage.vault_id()))
                },
            ),
        )
    }

    fn vault_owner(
        &self,
        genesis: &D32,
        device_id: &D32,
        position: u64,
    ) -> Result<dsm::sofi::resolve::VaultOwner, PeerLineageFailure> {
        // T: the anchors of the owner's carry Core verified and bound to that very step when it accepted it, which
        // the accepted transition holds. Nothing is read for it, and nothing this process happens to keep is asked.
        dsm::sofi::resolve::VaultOwner::of(self.peer_step(genesis, device_id, position)?)
    }

    fn kept_genesis(
        &self,
        vault_id: &D32,
    ) -> Result<Option<dsm::sofi::resolve::KeptGenesis>, ReadFailure> {
        crate::storage::client_db::sofi_vault_genesis::kept(vault_id)
            .map_err(|e| ReadFailure(format!("kept vault genesis: {e}")))
    }

    fn keep_genesis(
        &self,
        vault_id: &D32,
        kept: &dsm::sofi::resolve::KeptGenesis,
    ) -> Result<(), ReadFailure> {
        crate::storage::client_db::sofi_vault_genesis::keep(vault_id, kept)
            .map_err(|e| ReadFailure(format!("keep vault genesis: {e}")))
    }

    fn carries(
        &self,
        genesis: &D32,
        device_id: &D32,
        position: u64,
    ) -> Result<Vec<Vec<u8>>, ReadFailure> {
        PeerEvidenceFetcher::payer_carries(&self.peer_resolver(), genesis, device_id, position)
            .map_err(|e| ReadFailure(format!("the published carries at {position}: {e}")))
    }

    fn vault_state_at(
        &self,
        vault_id: &D32,
        root: &D32,
    ) -> Result<Option<dsm::sofi::wire::VaultStateLeaf>, ReadFailure> {
        sofi_vault_head::state_at(vault_id, root)
            .map_err(|e| ReadFailure(format!("vault head: {e}")))
    }

    fn header_cell(
        &self,
        cell: &dsm::sofi::exercise::HeaderCell,
        count: u64,
    ) -> Result<dsm::sofi::exercise::HeaderRead, ReadFailure> {
        // The leader's last `count` entries, read once for the operation:
        // the read costs the same however many operations the vault has
        // taken, and every stage of the operation takes it from here.
        established_once(&self.once.headers, (cell_id(cell.routed()), count), || {
            let seats = NodeSeats::new(self.set).map_err(|e| ReadFailure(format!("seats: {e}")))?;
            let operations = self
                .block(crate::sdk::route_seats::leader_entries(
                    &seats,
                    cell.routed(),
                    count,
                    &|entry: &[u8]| cell.operation(entry),
                ))
                .ok_or_else(|| {
                    ReadFailure("the header cell's leader did not answer".to_string())
                })?;
            Ok(dsm::sofi::exercise::HeaderRead { operations })
        })
    }

    fn trader_root_at(
        &self,
        genesis: &D32,
        device_id: &D32,
        position: u64,
    ) -> Result<(ValidatedEconomicRoot, ParentClaimRef), PeerLineageFailure> {
        // Kept for this operation's contexts (`ReadOnce::peer_roots`): a
        // holdings status builds a context for every poll, and Core checks
        // the root again on each.
        let members = as_ccb_members(self.set)
            .map_err(|e| PeerLineageFailure::Incomplete(format!("the storage set: {e}")))?;
        let conditional = PeerPositionResolver {
            reads: self,
            members: &members,
            set_id: self.set.id(),
            network_id: &self.network,
            programs: crate::sdk::outcome_programs::registry(),
        };
        established_once(
            &self.once.peer_roots,
            (*genesis, *device_id, position),
            || {
                resolve_peer_root(
                    &self.peer_resolver(),
                    &self.network,
                    genesis,
                    device_id,
                    position,
                    &conditional,
                )
            },
        )
    }

    fn accepted_claim_at(
        &self,
        genesis: &D32,
        device_id: &D32,
        position: u64,
    ) -> Result<AcceptedClaim, PeerLineageFailure> {
        // This device's own head, as it admitted it; a position of its own past
        // the head was not admitted. One before the head is read one hop, as
        // any trader's is (DSM Amendment A49).
        if self.own == Some((*genesis, *device_id)) {
            match crate::sdk::head_rows::own_position(position)
                .map_err(|e| PeerLineageFailure::Incomplete(format!("the admitted head: {e}")))?
            {
                crate::sdk::head_rows::OwnPosition::Head(admitted) => {
                    return AcceptedClaim::rehydrate_from_admitted_store(
                        *genesis, *device_id, admitted,
                    )
                    .map_err(|unresolved| PeerLineageFailure::Unresolved(unresolved.to_string()));
                }
                crate::sdk::head_rows::OwnPosition::NotAdmitted => {
                    return Err(PeerLineageFailure::Incomplete(format!(
                        "no admitted position at {position}"
                    )));
                }
                crate::sdk::head_rows::OwnPosition::BeforeHead => {}
            }
        }
        // Another trader's position, or one of this device's own before its
        // head: the claim accepted there, its step validated from its
        // own parent (SoFi Amendment S15, MR-SOFI-0347) — a SoFi position's by
        // its resolution, since a setup made right after one names that claim
        // — or the check's failure in the class it gave it. This operation's
        // contexts keep each claim Core established.
        let members = as_ccb_members(self.set)
            .map_err(|e| PeerLineageFailure::Incomplete(format!("the storage set: {e}")))?;
        let conditional = PeerPositionResolver {
            reads: self,
            members: &members,
            set_id: self.set.id(),
            network_id: &self.network,
            programs: crate::sdk::outcome_programs::registry(),
        };
        established_once(
            &self.once.peer_claims,
            (*genesis, *device_id, position),
            || {
                resolve_peer_claim(
                    &self.peer_resolver(),
                    &self.network,
                    genesis,
                    device_id,
                    position,
                    &conditional,
                )
            },
        )
    }

    fn record_proven(
        &self,
        head: &dsm::sofi::vault_proof::ProvenVaultHead,
    ) -> Result<Option<dsm::sofi::resolve::ReplacedRecord>, ReadFailure> {
        sofi_vault_head::record_proven(head.vault_id(), head.generation(), head.root(), head.tree())
            .map_err(|e| ReadFailure(format!("record the proof record's state: {e}")))
    }

    fn record_generation(
        &self,
        post: &VaultPostState,
        _genesis: &dsm::sofi::lineage::AcceptedVaultGenesis,
    ) -> Result<Option<dsm::sofi::resolve::ReplacedRecord>, ReadFailure> {
        sofi_vault_head::record_walked(post)
            .map_err(|e| ReadFailure(format!("record generation: {e}")))
    }

    fn keep_completion(
        &self,
        cell: &RoutedCell,
        evidence: &CellEvidence,
        proof: &CompletionProof,
    ) -> Result<(), ReadFailure> {
        keep_completion(cell, proof).map_err(|e| ReadFailure(format!("keep completion: {e}")))?;
        crate::sdk::final_reads::keep_final_cell(cell, evidence);
        self.once
            .cells
            .lock()
            .map_err(|e| ReadFailure::from(Unkept(e.to_string())))?
            .insert(cell_id(cell), evidence.clone());
        Ok(())
    }

    fn kept_completion(
        &self,
        cell: &RoutedCell,
        value: &[u8],
    ) -> Result<KeptCompletion, ReadFailure> {
        let unreadable = |e: anyhow::Error| ReadFailure(format!("kept completion: {e}"));
        if completion_proofs::refuted(cell, value)
            .map_err(unreadable)?
            .is_some()
        {
            return Ok(KeptCompletion::Refuted);
        }
        Ok(
            match completion_proofs::get(cell, value).map_err(unreadable)? {
                Some(kept) => KeptCompletion::Kept(kept.proof),
                None => KeptCompletion::None,
            },
        )
    }

    fn kept_judgement(&self, key: &JudgedKey) -> Result<Option<KeptJudgement>, ReadFailure> {
        Ok(judgements().get(key).cloned())
    }

    fn keep_judgement(&self, key: JudgedKey, judgement: KeptJudgement) -> Result<(), ReadFailure> {
        let mut kept = judgements();
        if kept.len() >= JUDGEMENTS_MAX {
            kept.clear();
        }
        kept.insert(key, judgement);
        Ok(())
    }
}

/// The skipped keys walks judged, kept for the life of the process (see
/// `SofiReads::keep_judgement`): a vault's head is walked by every quote,
/// every `sofi.vaults` and every escrow status, and each re-read and
/// re-judged the exercises its skipped keys hold, their validation evidence
/// and the traders' lineages included. Only the walk decides what is kept.
static JUDGEMENTS: once_cell::sync::Lazy<
    std::sync::Mutex<std::collections::HashMap<JudgedKey, KeptJudgement>>,
> = once_cell::sync::Lazy::new(|| std::sync::Mutex::new(std::collections::HashMap::new()));

/// More than the skipped keys a phone's vaults hold: past it the memory
/// starts over, and the next walk judges each key again.
const JUDGEMENTS_MAX: usize = 512;

/// The kept judgements. A thread that panicked holding the lock left whole
/// entries behind (each is inserted in one step), so the map is taken as it
/// stands.
fn judgements(
) -> std::sync::MutexGuard<'static, std::collections::HashMap<JudgedKey, KeptJudgement>> {
    match JUDGEMENTS.lock() {
        Ok(kept) => kept,
        Err(poisoned) => poisoned.into_inner(),
    }
}

/// Forget every kept judgement, where a test stands in for a fresh start
/// (`final_reads::forget_everything`): tests reuse identities, and so
/// vaults and exercises, over fleets that start empty.
#[cfg(test)]
pub(crate) fn forget_judgements() {
    judgements().clear();
}

/// The judgements kept, for a test.
#[cfg(test)]
pub(crate) fn judgements_kept() -> usize {
    judgements().len()
}

/// Everything a [`Verifier`] borrows, held together: the reads over the
/// pinned set, the set's members and id, the committed network, and — when
/// the verifier is a trader — its identity and the position it resolved
/// itself.
pub struct VerifierContext<'a> {
    reads: LiveSofiReads<'a>,
    members: StorageSetMembers,
    set_id: D32,
    network: Vec<u8>,
    parent: Option<ResolvedParent>,
    /// The vault geneses this context's verifiers accepted from the network.
    accepted: AcceptedGeneses,
}

impl<'a> VerifierContext<'a> {
    /// A verifier over `set`. `own` and `parent` are this device's identity
    /// and resolved predecessor when it verifies as a trader; a relay or a
    /// reader of another trader's position brings neither.
    pub fn new(
        set: &'a StorageSet,
        own: Option<(D32, D32)>,
        parent: Option<&'a AdmittedEconomicPosition>,
    ) -> Result<Self, DsmError> {
        Self::sharing(set, own, parent, &AcceptedGeneses::default())
    }

    /// [`Self::new`], standing on the vault geneses `accepted` holds: the
    /// ones this request's other contexts accepted from the network. Every
    /// context one operation builds shares one memo, so the operation reads
    /// each vault's genesis — a locator scan and a walk of its owner's
    /// lineage — once.
    pub fn sharing(
        set: &'a StorageSet,
        own: Option<(D32, D32)>,
        parent: Option<&'a AdmittedEconomicPosition>,
        accepted: &AcceptedGeneses,
    ) -> Result<Self, DsmError> {
        Self::sharing_kept(set, own, parent, accepted, &KeptReadings::default())
    }

    /// [`Self::sharing`], keeping its readings in `kept`: every context one
    /// operation builds over the set reads a final cell, an object or another
    /// trader's verified root once between them, though the device's own
    /// position moved between the contexts.
    pub fn sharing_kept(
        set: &'a StorageSet,
        own: Option<(D32, D32)>,
        parent: Option<&'a AdmittedEconomicPosition>,
        accepted: &AcceptedGeneses,
        kept: &KeptReadings,
    ) -> Result<Self, DsmError> {
        Ok(Self {
            reads: LiveSofiReads::keeping(
                set,
                own,
                kept,
                crate::sdk::native_reserve::Checkpoint::Sealed,
            )?,
            members: as_ccb_members(set)?,
            set_id: set.id(),
            network: committed_network_id()?,
            parent: parent.and_then(ResolvedParent::of),
            accepted: accepted.clone(),
        })
    }

    /// A read-only verifier over `set`: no trader, no parent, and no wallet.
    ///
    /// It verifies what any context verifies, by the same checks: a vault's
    /// genesis against its owner's validated creation, a chain one
    /// Core-recomputed consumption at a time, another trader's lineage from
    /// the storage nodes. What differs is what it keeps of the native
    /// reserve. A wallet seals the head its walks established under a key
    /// derived from its wallet seed (DSM Amendment A26). This context holds
    /// no seed and needs none: it resumes no checkpoint, keeps none, and
    /// establishes every generation of the reserve from its genesis on each
    /// load ("Refused means verified again"). It reads no recovery phrase,
    /// derives no key, signs nothing and publishes nothing. Its network is
    /// the stored identity's, as every context's is.
    pub fn read_only(set: &'a StorageSet) -> Result<Self, DsmError> {
        Ok(Self {
            reads: LiveSofiReads::keeping(
                set,
                None,
                &KeptReadings::default(),
                crate::sdk::native_reserve::Checkpoint::Unkept,
            )?,
            members: as_ccb_members(set)?,
            set_id: set.id(),
            network: committed_network_id()?,
            parent: None,
            accepted: AcceptedGeneses::default(),
        })
    }

    /// Core's resolver of another trader's conditional position (SoFi
    /// Amendment S15), over this context's reads, for a one-hop check of that
    /// trader's step (DSM Amendment A14).
    pub fn peer_position_resolver(&self) -> PeerPositionResolver<'_, LiveSofiReads<'a>> {
        PeerPositionResolver {
            reads: &self.reads,
            members: &self.members,
            set_id: self.set_id,
            network_id: &self.network,
            programs: crate::sdk::outcome_programs::registry(),
        }
    }

    /// What this context read and keeps, for the other contexts of the same
    /// operation to share ([`Self::sharing_kept`]).
    pub(crate) fn kept(&self) -> KeptReadings {
        KeptReadings {
            once: self.reads.once.clone(),
        }
    }

    pub fn verifier(&self) -> Verifier<'_, LiveSofiReads<'a>> {
        Verifier::new(
            &self.reads,
            &self.members,
            self.set_id,
            &self.network,
            self.parent,
            self.accepted.clone(),
        )
        .with_programs(crate::sdk::outcome_programs::registry().clone())
    }
}

#[cfg(test)]
#[allow(clippy::disallowed_methods)]
mod tests {
    use super::*;
    use crate::sdk::storage_node_sdk::SetClient;
    use dsm::crypto::domain::TaggedHashDomain;
    use dsm::sofi::resolve::VaultGenesis;

    /// SoFi Amendment S45: the live attempt a draft's walk found is handed
    /// to the fulfillment built on that draft once, for that vault and that
    /// parent root and no other, so a second fulfillment walks the keys
    /// itself.
    #[test]
    fn a_kept_live_attempt_is_taken_once_for_its_own_vault_and_parent() {
        let once = ReadOnce::default();
        let (vault, other_vault) = ([0x11u8; 32], [0x12u8; 32]);
        let (parent, other_parent) = ([0x21u8; 32], [0x22u8; 32]);
        once.keep_live_attempt(&vault, &parent, 3).expect("kept");
        assert_eq!(
            once.take_live_attempt(&other_vault, &parent).expect("read"),
            None,
            "another vault at the same root"
        );
        assert_eq!(
            once.take_live_attempt(&vault, &other_parent).expect("read"),
            None,
            "the same vault at another root"
        );
        assert_eq!(
            once.take_live_attempt(&vault, &parent).expect("read"),
            Some(3)
        );
        assert_eq!(
            once.take_live_attempt(&vault, &parent).expect("read"),
            None,
            "taken once"
        );
    }

    /// MR-STOR-0021 (storage §4): a candidate under a vault's genesis locator
    /// whose bytes no member holds may be the genesis, so the scan is a
    /// network failure, never "not published"; a candidate whose bytes are
    /// held and are not a genesis is established, and nothing. On the storage
    /// node's own code, on Postgres, as a booted device: the verifier's reads
    /// are over the network this device's genesis committed, so the test
    /// establishes that device itself rather than standing on one an earlier
    /// test left behind.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    #[serial_test::serial]
    async fn an_unestablished_genesis_candidate_is_not_read_as_unpublished() {
        let device = crate::test_support::one_device::Device::start(0xE3).await;
        let set = crate::sdk::storage_set::canonical_set(crate::economic_fixtures::NETWORK)
            .expect("the pinned set");
        let client = SetClient::new(&set).expect("a client of the set");
        let index = TAG_DSM_SOFI_VAULT_GENESIS_LOCATOR.source_bytes();
        let ctx = VerifierContext::new(&set, None, None).expect("a verifier over the set");

        // Held bytes that are not a genesis: every candidate established.
        let held_vault = [0x71; 32];
        let domain = TaggedHashDomain::try_new(b"DSM/test/not-a-vault-genesis").expect("domain");
        let garbage = b"these bytes decode as no vault genesis preimage";
        assert_eq!(client.put_immutable(domain, garbage).await, 5);
        let held = dsm::storage_object::immutable_addr(domain, garbage);
        let locator = derive::vault_genesis_locator(&held_vault);
        assert_eq!(client.append_index(index, &locator, &held).await, 5);
        assert!(matches!(
            ctx.verifier().vault_genesis(&held_vault),
            Ok(VaultGenesis::NotPublished)
        ));

        // An address whose bytes no member holds, listed by a hostile member
        // (an honest one appends only what it holds): not established.
        let unknown_vault = [0x72; 32];
        let locator = derive::vault_genesis_locator(&unknown_vault);
        assert_eq!(client.append_index(index, &locator, &[0x99; 32]).await, 0);
        let hostile = device.nodes.nodes[0].member_id.clone();
        device
            .nodes
            .list_unheld(&hostile, index, &locator, &[0x99; 32])
            .await;
        assert!(
            matches!(
                ctx.verifier().vault_genesis(&unknown_vault),
                Err(VerifierFailure::Read(..))
            ),
            "a candidate nobody holds must not read as an unpublished genesis"
        );
    }
}
