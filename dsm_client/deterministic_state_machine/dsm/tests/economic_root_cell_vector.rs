// SPDX-License-Identifier: Apache-2.0

//! Amendment A46: an economic root cell Core reads as Final, as fixed bytes.
//!
//! The proof of a register step (research/leanvm) states Core's storage
//! finality predicate for an economic root claim. Its reference is pinned to
//! the bytes this test writes: the claims of positions 1, 2 and 3 of
//! `economic_debit_step.bin`, each written to all five seats of its root
//! cell as a writer writes it (the leader first, every later copy carrying
//! the leader's link, SoFi Amendment S42), each seat closing a ByteCommit at
//! cycle 1 over a one-leaf cell tree, and every later seat's mirror of the
//! leader being the leader's ByteCommit. Core's own reader,
//! [`read_root_cell`], reads each cell Final for its claim. Everything is
//! derived, nothing is random, so the bytes do not change unless an encoding
//! or a derivation does.
//!
//! Position 1 is the debit vector's faucet claim (`first_claim`) from the
//! activation root; positions 2 and 3 are its two debits.
//!
//! ## The vector
//!
//! Each field is its name's length (one byte), its name, its length (four
//! bytes, big-endian), its bytes. Integers are u64 big-endian.
//!
//! Once:
//!
//! - `network`: the network the register is pinned for.
//! - `storage_set_id`: the register's pinned set id, which every claim names.
//! - `set_member_{j}`, `set_incarnation_{j}`, `j` in 0..5: the pinned
//!   `(member id, register incarnation)` pairs in the set's committed order
//!   (ascending member id), from which `storage_set_id` and the route derive.
//! - `genesis`, `device`: the trader.
//!
//! Per position `q` in {1, 2, 3}, every name prefixed `q{q}_`:
//!
//! - `position`; `parent_root`, the root validated at `q - 1`.
//! - `claim`: the claim envelope, the value written to the cell.
//! - `namespace`, `key`, `seed`: the cell as Core derives it
//!   ([`RootCell::new`]): the root namespace, `K_root(q)`, and `s(q)`.
//! - `route_{i}`, `i` in 0..5: the member at route position `i`
//!   (`FisherYates(s(q), S)`), `route_0` the leader.
//! - Per seat `i` in 0..5, prefixed `seat{i}_`:
//!   - `entry`: the one entry of the seat's log at the cell, the encoded
//!     route entry the writer put there.
//!   - `commit_member`, `commit_cycle`, `commit_smt_root`,
//!     `commit_bytes_used`, `commit_parent_digest`: the seat's ByteCommit.
//!     Cycle 1, so it has no parent ByteCommit and its parent digest is the
//!     zero digest.
//!   - `proof_index`, `proof_running_hash`, `proof_smt`: the seat's
//!     CellCommitProof; `proof_smt` is the SMT inclusion proof's `to_bytes`.
//!     With one entry in the log, the index is 1 and the running hash is
//!     `h_1`, the seat's arrival record for the copy.
//!   - For `i` ≥ 1 only: `leader_seen_member`, `leader_seen_cycle`,
//!     `leader_seen_smt_root`, `leader_seen_bytes_used`,
//!     `leader_seen_parent_digest`: the seat's mirror of the leader's
//!     ByteCommit. Its proof is the leader's, `seat0_proof_*`. The leader's
//!     own mirror is not read, and is not in the evidence.
//! - `held_id`: the id Core's reading gives the claim, the entry digest of
//!   its exact bytes; `state`: the reading's state, `Final`.

use dsm::ccb::StorageSetMembers;
use dsm::economic::claim_envelope::decode_registered_economic_claim;
use dsm::economic::lineage::{activate, EconomicActivationSnapshot};
use dsm::economic::register::{
    pinned_root_register_members, read_root_cell, resolve_root_register_profile,
    RegisteredEconomicRoot, RootCell, BETA_NETWORK_ID,
};
use dsm::route_chain::{
    leader_copy, leader_copy_record, CellEvidence, CellReading, ChainSlot, ChainState, CommittedAt,
    HeldLog, SeatEvidence, ROUTE_LEN,
};
use dsm::storage_cell::{cell_tree, entry_digest, replay, ByteCommit, CellCommitProof};

const DEBIT_STEP_VECTOR: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/vectors/economic_debit_step.bin"
);

const ROOT_CELL_VECTOR: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/vectors/economic_root_cell_final.bin"
);

/// A ByteCommit's parent digest at cycle 1, which has no parent: the zero
/// digest (storage spec §14; Core's `CommittedAt::chain_link_holds` and
/// `ByteCommit::from_proto` require exactly these bytes there).
const CYCLE_ONE_PARENT_DIGEST: [u8; 32] = [0u8; 32];

/// The vector's container: each field its name's length, its name, its length
/// as four big-endian bytes, its bytes.
fn put(out: &mut Vec<u8>, name: &str, bytes: &[u8]) -> Result<(), String> {
    out.push(u8::try_from(name.len()).map_err(|e| format!("the name {name}: {e}"))?);
    out.extend_from_slice(name.as_bytes());
    let len = u32::try_from(bytes.len()).map_err(|e| format!("the field {name}: {e}"))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

/// The fields of a vector in the same container, in order.
fn fields(bytes: &[u8]) -> Result<Vec<(String, Vec<u8>)>, String> {
    let mut out = Vec::new();
    let mut at = 0usize;
    while at < bytes.len() {
        let name_len = usize::from(bytes[at]);
        let name_end = at + 1 + name_len;
        let name = bytes
            .get(at + 1..name_end)
            .ok_or_else(|| format!("a name past the end at {at}"))?;
        let name = String::from_utf8(name.to_vec()).map_err(|e| format!("a name: {e}"))?;
        let len: [u8; 4] = bytes
            .get(name_end..name_end + 4)
            .ok_or_else(|| format!("the length of {name} past the end"))?
            .try_into()
            .map_err(|e| format!("the length of {name}: {e}"))?;
        let value_start = name_end + 4;
        let value_end =
            value_start + usize::try_from(u32::from_be_bytes(len)).map_err(|e| format!("{e}"))?;
        let value = bytes
            .get(value_start..value_end)
            .ok_or_else(|| format!("the value of {name} past the end"))?;
        out.push((name, value.to_vec()));
        at = value_end;
    }
    Ok(out)
}

/// The one field named `name`.
fn field<'f>(fields: &'f [(String, Vec<u8>)], name: &str) -> Result<&'f [u8], String> {
    let mut found = fields.iter().filter(|(n, _)| n == name);
    let first = found
        .next()
        .ok_or_else(|| format!("the debit vector has no field {name}"))?;
    if found.next().is_some() {
        return Err(format!("the debit vector has more than one field {name}"));
    }
    Ok(&first.1)
}

fn digest32(bytes: &[u8], what: &str) -> Result<[u8; 32], String> {
    <[u8; 32]>::try_from(bytes).map_err(|e| format!("{what}: {e}"))
}

/// The ByteCommit `seat` closes at cycle 1 over its log at the cell, `log`,
/// committing the cell's latest entry in a one-leaf cell tree, with the
/// seat's proof that it does.
fn closed(
    seat: &[u8],
    namespace: &[u8],
    key: &[u8; 32],
    log: &[Vec<u8>],
) -> Result<CommittedAt, String> {
    let &(index, running_hash) = replay(namespace, key, log)
        .last()
        .ok_or_else(|| "a seat with nothing at the cell closes no commit".to_string())?;
    let tree = cell_tree([(namespace, key, index, &running_hash)]);
    let proof = CellCommitProof::from_tree(&tree, namespace, key, index, running_hash)
        .ok_or_else(|| "no inclusion proof for the leaf the tree holds".to_string())?;
    let bytes_used = log.iter().map(Vec::len).sum::<usize>();
    Ok(CommittedAt {
        commit: ByteCommit {
            member_id: seat.to_vec(),
            cycle_index: 1,
            smt_root: *tree.root(),
            bytes_used: u64::try_from(bytes_used).map_err(|e| format!("{e}"))?,
            parent_digest: CYCLE_ONE_PARENT_DIGEST,
        },
        parent: None,
        proof,
    })
}

/// One seat after the write: its log at the cell, and the ByteCommit it closed.
struct Seat {
    log: Vec<Vec<u8>>,
    committed: CommittedAt,
}

/// `claim` written to every seat of `cell` as a writer writes it: the
/// leader's copy first, then each later copy carrying the leader's arrival
/// record for it, as the writer recovers it from the leader's log.
fn written(cell: &RootCell, claim: &[u8]) -> Result<Vec<Seat>, String> {
    let routed = cell.routed();
    let route = routed.route();
    let keep = cell.keeps();
    let leader = leader_copy(routed, claim);
    let leader_log = vec![leader.encode()];
    let record = leader_copy_record(routed, claim, &HeldLog::of(routed, &leader_log, &keep))
        .ok_or_else(|| "the leader's log holds no copy of the claim".to_string())?;
    let mut logs = vec![leader_log];
    for position in 1..ROUTE_LEN {
        let copy = leader
            .after_leader(position, ChainSlot::Link(record.clone()), route)
            .ok_or_else(|| format!("no route position {position}"))?;
        logs.push(vec![copy.encode()]);
    }
    logs.into_iter()
        .zip(route.seats())
        .map(|(log, seat)| {
            let committed = closed(seat, routed.namespace(), routed.key(), &log)?;
            Ok(Seat { log, committed })
        })
        .collect()
}

/// What a verifier holds once it has read every seat: each seat's log kept as
/// Core's root-cell reader keeps it, the seat's ByteCommit, and at every later
/// seat its mirror of the leader's ByteCommit.
fn evidence(cell: &RootCell, seats: &[Seat]) -> Result<CellEvidence, String> {
    let keep = cell.keeps();
    let leader = seats
        .first()
        .ok_or_else(|| "no leader seat".to_string())?
        .committed
        .clone();
    Ok(CellEvidence {
        seats: seats
            .iter()
            .enumerate()
            .map(|(position, seat)| SeatEvidence {
                values: Some(HeldLog::of(cell.routed(), &seat.log, &keep)),
                committed: Some(seat.committed.clone()),
                leader_seen: (position > 0).then(|| leader.clone()),
            })
            .collect(),
    })
}

fn put_commit(out: &mut Vec<u8>, prefix: &str, commit: &ByteCommit) -> Result<(), String> {
    put(out, &format!("{prefix}member"), &commit.member_id)?;
    put(
        out,
        &format!("{prefix}cycle"),
        &commit.cycle_index.to_be_bytes(),
    )?;
    put(out, &format!("{prefix}smt_root"), &commit.smt_root)?;
    put(
        out,
        &format!("{prefix}bytes_used"),
        &commit.bytes_used.to_be_bytes(),
    )?;
    put(
        out,
        &format!("{prefix}parent_digest"),
        &commit.parent_digest,
    )
}

fn root_cell_vector() -> Result<Vec<u8>, String> {
    let debit = std::fs::read(DEBIT_STEP_VECTOR)
        .map_err(|e| format!("tests/vectors/economic_debit_step.bin cannot be read ({e})"))?;
    cells_vector(&debit, &[1, 2, 3])
}

/// The debit vector's field prefix for position `q`.
fn prefix_of(q: u64) -> String {
    match q {
        1 => "first_".to_string(),
        2 => String::new(),
        3 => "next_".to_string(),
        _ => format!("p{q}_"),
    }
}

/// The cells of `positions` of a register vector (the debit vector, or a longer register with the same fields),
/// each written as a writer writes it and read Final by Core's reader, under the names `q{q}_`.
fn cells_vector(debit: &[u8], positions: &[u64]) -> Result<Vec<u8>, String> {
    let debit = fields(debit)?;
    let network = field(&debit, "network")?;
    if network != BETA_NETWORK_ID {
        return Err(format!("the debit vector is for network {network:?}"));
    }
    let genesis = digest32(field(&debit, "genesis")?, "genesis")?;
    let device = digest32(field(&debit, "device")?, "device")?;
    let set_id = digest32(field(&debit, "storage_set_id")?, "storage_set_id")?;

    // The register's pinned set, as Core resolves it for the network.
    let pinned = pinned_root_register_members(BETA_NETWORK_ID).map_err(|e| format!("{e}"))?;
    let members = StorageSetMembers::new(pinned).map_err(|e| format!("{e:?}"))?;
    let profile = resolve_root_register_profile(BETA_NETWORK_ID).map_err(|e| format!("{e}"))?;
    if profile.storage_set_id != set_id {
        return Err("the debit vector names another set than the pinned register".to_string());
    }

    let mut out = Vec::new();
    put(&mut out, "network", network)?;
    put(&mut out, "storage_set_id", &set_id)?;
    for (j, entry) in members.entries().iter().enumerate() {
        put(&mut out, &format!("set_member_{j}"), entry.member_id())?;
        put(
            &mut out,
            &format!("set_incarnation_{j}"),
            &entry.register_incarnation_id(),
        )?;
    }
    put(&mut out, "genesis", &genesis)?;
    put(&mut out, "device", &device)?;

    // Position 1's parent is the activation root; each later position's is
    // the root before it, so position 2's is the debit vector's `root_prev`.
    let activation = activate(EconomicActivationSnapshot::fresh())
        .map_err(|e| format!("{e:?}"))?
        .economic_root();
    for &position in positions {
        let debit_prefix = prefix_of(position);
        let parent_root = match position {
            1 => activation,
            q => digest32(
                field(&debit, &format!("{}root", prefix_of(q - 1)))?,
                "the root before",
            )?,
        };
        if position == 2 {
            assert_eq!(
                parent_root,
                digest32(field(&debit, "root_prev")?, "root_prev")?
            );
        }
        let claim = field(&debit, &format!("{debit_prefix}claim"))?;
        let root = digest32(field(&debit, &format!("{debit_prefix}root"))?, "root")?;
        let decoded = decode_registered_economic_claim(claim).map_err(|e| format!("{e:?}"))?;
        let registered = RegisteredEconomicRoot::from_verified_single_root(
            decoded.single_root().map_err(|e| format!("{e:?}"))?,
        );
        assert_eq!(registered.trader_genesis(), genesis);
        assert_eq!(registered.trader_devid(), device);
        assert_eq!(registered.economic_position(), position);
        assert_eq!(registered.post_economic_root(), root);
        assert_eq!(registered.storage_set_id(), set_id);

        let cell = RootCell::new(&genesis, &device, position, &parent_root, &members, &set_id)
            .map_err(|e| format!("the root cell at {position}: {e:?}"))?;
        assert_eq!(*cell.routed().key(), registered.register_key());
        let seats = written(&cell, claim)?;
        let reading = read_root_cell(&cell, &evidence(&cell, &seats)?)
            .map_err(|e| format!("the reading at {position} is missing {e:?}"))?;
        let held_id = match reading {
            CellReading::Held {
                object,
                id,
                value,
                state,
            } => {
                assert_eq!(state, ChainState::Final, "position {position}");
                assert_eq!(value, claim, "position {position}");
                assert_eq!(object, decoded, "position {position}");
                assert_eq!(id, entry_digest(claim), "position {position}");
                id
            }
            CellReading::Open => return Err(format!("the cell at {position} reads open")),
        };

        let routed = cell.routed();
        let q = |name: &str| format!("q{position}_{name}");
        put(&mut out, &q("position"), &position.to_be_bytes())?;
        put(&mut out, &q("parent_root"), &parent_root)?;
        put(&mut out, &q("claim"), claim)?;
        put(&mut out, &q("namespace"), routed.namespace())?;
        put(&mut out, &q("key"), routed.key())?;
        put(&mut out, &q("seed"), routed.seed())?;
        for (i, seat) in routed.route().seats().iter().enumerate() {
            put(&mut out, &q(&format!("route_{i}")), seat)?;
        }
        let leader = &seats
            .first()
            .ok_or_else(|| "no leader seat".to_string())?
            .committed
            .commit;
        for (i, seat) in seats.iter().enumerate() {
            let [entry] = seat.log.as_slice() else {
                return Err(format!("seat {i} holds other than one entry"));
            };
            let at = |name: &str| q(&format!("seat{i}_{name}"));
            put(&mut out, &at("entry"), entry)?;
            put_commit(&mut out, &at("commit_"), &seat.committed.commit)?;
            let proof = &seat.committed.proof;
            put(&mut out, &at("proof_index"), &proof.index.to_be_bytes())?;
            put(&mut out, &at("proof_running_hash"), &proof.running_hash)?;
            put(&mut out, &at("proof_smt"), &proof.smt_proof.to_bytes())?;
            if i > 0 {
                put_commit(&mut out, &at("leader_seen_"), leader)?;
            }
        }
        put(&mut out, &q("held_id"), &held_id)?;
        put(&mut out, &q("state"), b"Final")?;
    }
    Ok(out)
}

/// A position's cell does not depend on which other positions are written beside it. With
/// `DSM_REGISTER_POSITIONS=n` set, the cells of positions 2 and `n` of the longer register
/// (`economic_admission_lifecycle`'s `a_longer_register_extends_the_pinned_vector`) are written beside the build's
/// other test output, for the research benchmark; they are never kept in the tree.
#[test]
fn a_cell_is_written_alone_as_beside_others() -> Result<(), String> {
    let debit = std::fs::read(DEBIT_STEP_VECTOR).map_err(|e| format!("{e}"))?;
    let all = fields(&cells_vector(&debit, &[1, 2, 3])?)?;
    let alone = fields(&cells_vector(&debit, &[3])?)?;
    for (name, bytes) in alone.iter().filter(|(n, _)| n.starts_with("q3_")) {
        assert_eq!(field(&all, name)?, bytes.as_slice(), "{name}");
    }
    if let Ok(n) = std::env::var("DSM_REGISTER_POSITIONS") {
        let n: u64 = n
            .parse()
            .map_err(|e| format!("DSM_REGISTER_POSITIONS: {e}"))?;
        let register = format!("{}/economic_register_{n}.bin", env!("CARGO_TARGET_TMPDIR"));
        let bytes = std::fs::read(&register).map_err(|e| format!("{register}: {e}"))?;
        let path = format!(
            "{}/economic_register_{n}_cells.bin",
            env!("CARGO_TARGET_TMPDIR")
        );
        std::fs::write(&path, cells_vector(&bytes, &[2, n])?)
            .map_err(|e| format!("{path}: {e}"))?;
        eprintln!("the cells of positions 2 and {n} are in {path}");
    }
    Ok(())
}

#[test]
fn an_economic_root_cell_read_final_is_the_vector_the_step_proof_is_pinned_to() -> Result<(), String>
{
    let made = root_cell_vector()?;
    let found = match std::fs::read(ROOT_CELL_VECTOR) {
        Ok(kept) if kept == made => return Ok(()),
        Ok(kept) => format!("holds {} other bytes", kept.len()),
        Err(e) => format!("cannot be read ({e})"),
    };
    // The bytes as this build makes them, beside the build's other test
    // output, for whoever changed an encoding to compare and to keep.
    let fresh = concat!(env!("CARGO_TARGET_TMPDIR"), "/economic_root_cell_final.bin");
    std::fs::write(fresh, &made).map_err(|e| format!("{fresh} cannot be written ({e})"))?;
    Err(format!(
        "tests/vectors/economic_root_cell_final.bin {found}: an encoding or a derivation \
         moved, and the step proof's reference (research/leanvm) moves with it. This \
         build's {} bytes are in {fresh}",
        made.len()
    ))
}
