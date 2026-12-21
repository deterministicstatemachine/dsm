//! Research build: a payment's one proof (`EconomicWork::Transition`): its committed words at economic positions across
//! Core's position type.
//!
//! A payment at position q is proven over its parent carry at q - 1, and a carry at position 2^32 stands on 2^32 carries
//! before it (the recursion is the history), so no payment at such a position can be proven from Core's vectors: none
//! holds a carry there. What changes with the position is the history append alone (`hx_fixed`, which the payment's
//! merge runs): `es_debit` reads the position as sixteen digits at every position, the claim's signature is not
//! verified in the payment, and every other part of the node (the parent's verification, the successor evidence's
//! read, the owed fact) reads nothing of the position. So the node's words at a far position are its words at
//! position 2 with the history append's own difference between the two added, row by row:
//!
//! - the payment node at position 2 of Core's register (`economic_debit_step.bin`: K_1 proven from its faucet claim,
//!   the payment at 2) is proven, and its rows and memory read;
//! - the history append program (`vault_step::history::program`, the same `hx_fixed`) is run on that step's entry at 2
//!   and on each of Core's debits of `position_range.bin` (2^32 - 1 in the tree of 32 levels, 2^32 widening it,
//!   2^32 + 1, 2^63 and 2^64 - 1 in the tree of 64 levels), and the difference of rows and memory added to the
//!   node's;
//! - the words are taken through the prover's own layout, and held under the gate.

use aggregation::{
    AggregateProof, EconomicClaims, EconomicKind, EconomicStepKind, EconomicTransition, EconomicWork, aggregate_economic_work,
};
use isa::{Prover, Stats};
use lean_vm_core::StableProver;
use lean_vm_core::cpu::execute;
use vault_step::econ::{self, StepInputs};
use vault_step::econ_final_program as efp;

type D32 = [u8; 32];
type Fields = std::collections::BTreeMap<&'static str, &'static [u8]>;
type Proven = (EconomicClaims, AggregateProof);

const REGISTER: &[u8] = include_bytes!("../../../../../dsm_client/deterministic_state_machine/dsm/tests/vectors/economic_debit_step.bin");
const POSITIONS: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/position_range.bin");
/// A transition's one proof's trace: 2^25 (owner, 2026-12-21: "one 2^25 proof").
const GATE: usize = 1 << 25;

fn fields(vector: &'static [u8]) -> Fields {
    econ::vector_fields(vector).expect("a vector of named fields")
}

fn d32(bytes: &[u8]) -> D32 {
    bytes.try_into().expect("32 bytes")
}

fn work_stats(what: &str, children: &[Proven], w: EconomicWork<'_>) -> (Proven, Stats) {
    let (claims, proof, stats) = aggregate_economic_work::<StableProver>(children, 1, w).unwrap_or_else(|e| panic!("{what}: {e}"));
    assert!(proof.verify_economic(&claims), "{what}: the proof verifies");
    assert!(stats.total_committed < GATE, "{what}: {} committed words", stats.total_committed);
    ((claims, proof), stats)
}

fn entry_of(c: &aggregation::EconomicStatement) -> vault_step::history::Entry {
    vault_step::history::Entry { network: c.network, genesis: c.genesis, device: c.device, position: c.position, claim: c.claim, root: c.root }
}

/// The committed words the prover's layout gives for `rows` and `memory` (`measure_payments::committed_of`).
fn committed_of(memory: usize, rows: [usize; 7]) -> usize {
    let l = lean_vm_core::cpu::layout_of(19, memory.next_power_of_two().trailing_zeros() as usize, rows);
    l.placements.iter().filter(|p| p.n_vars != usize::MAX).map(|p| 1usize << p.n_vars).sum()
}

/// Core's register of `economic_debit_step.bin` at position 1: K_1 in its one proof over RC_1, its history after
/// position 1 and the root position 1 leaves.
fn register_at_1() -> (Proven, vault_step::history::Fixed, D32) {
    StableProver::init();
    let f = fields(REGISTER);
    let (first, release) = econ::vector_first(&f).expect("position 1");
    let faucet = econ::faucet_step(&first, release).unwrap_or_else(|e| panic!("the step reference: {}", e.0));
    let root = faucet.witness.root;
    let (rc1, _) = aggregation::reserve::extend::<StableProver>(None, release, &vault_step::history::Fixed::default().siblings(1))
        .unwrap_or_else(|e| panic!("RC_1: {e:?}"));
    let mut history = vault_step::history::Fixed::default();
    let t = EconomicTransition {
        owed: efp::Owed::of_faucet(&faucet),
        step: EconomicStepKind::Faucet(faucet),
        position_prev: 0,
        root_prev: first.root_prev,
        claim: first.claim,
        history: history.siblings(1),
        successor: first.successor,
        source: Some(0),
    };
    let (k1, _) = work_stats("the faucet claim", &[rc1], EconomicWork::Transition(&t));
    let s1 = k1.0.economic.expect("K_1");
    assert_eq!((s1.kind, s1.position, s1.owed), (EconomicKind::Carry, 1, [0; 32]), "K_1");
    history.append(&entry_of(&s1));
    (k1, history, root)
}

/// The history append program alone writing `entry` (Core's claim at its position) under the history before, given as
/// its roots before and after and the siblings of the entry's leaf: its cycles, rows and memory used.
fn history_run(entry: &vault_step::history::Entry, before: &D32, after: &D32, siblings: &[D32]) -> (usize, [usize; 7], usize) {
    use vault_step::history::{AppendWitness, Kind, hints, program};
    let q = entry.position;
    let (w, public) = hints(entry, before, after, &AppendWitness::Fixed(siblings.to_vec()));
    let run = execute(&program(Kind::Fixed), &w, public).unwrap_or_else(|e| panic!("the history append at {q}: {e:?}"));
    assert!(run.unconstrained_reads.is_empty(), "cells read before anything wrote them");
    (run.cycles, run.rows(), run.mem_used)
}

/// The history entry Core's claim `claim` writes for its register.
fn claim_entry(i: &StepInputs<'_>) -> vault_step::history::Entry {
    let (c, _) = econ::claim(i.claim).expect("Core's claim");
    vault_step::history::Entry { network: i.storage_set_id, genesis: i.genesis, device: i.device, position: c.position, claim: c.entry_digest, root: c.root }
}

fn stand_in(l: usize) -> D32 {
    vault_step::reference::h(b"test/history/subtree", &[&(l as u64).to_le_bytes()])
}

/// The payment node's words at every far position of `position_range.bin`, held under the gate.
#[test]
fn the_payment_node_holds_every_position_under_the_gate() {
    let (k1, history, root_1) = register_at_1();
    let f = fields(REGISTER);
    let steps = econ::vector_steps(&f).expect("the register's steps");
    let i2 = steps.iter().find(|s| s.position_prev == 1).expect("the step at 2");
    assert_eq!(i2.root_prev, root_1);
    let debit = econ::debit_step(i2).unwrap_or_else(|e| panic!("the step reference: {}", e.0));
    let payment = EconomicTransition {
        owed: efp::Owed::of(&debit),
        step: EconomicStepKind::Debit(debit),
        position_prev: 1,
        root_prev: i2.root_prev,
        claim: i2.claim,
        history: history.siblings(2),
        successor: i2.successor,
        source: None,
    };
    let (_, node) = work_stats("the payment at 2", std::slice::from_ref(&k1), EconomicWork::Transition(&payment));
    let node_at_2 = committed_of(node.memory_used, node.table_heights);
    eprintln!(
        "POS-NODE payment at 2: committed={} layout={node_at_2} margin={} rows={:?} memory={}",
        node.total_committed,
        GATE - node_at_2,
        node.table_heights,
        node.memory_used
    );
    let e2 = claim_entry(i2);
    let mut h2 = history.clone();
    h2.append(&e2);
    let (c2, r2, m2) = history_run(&e2, &history.root(), &h2.root(), &history.siblings(2));

    let p = fields(POSITIONS);
    let mut worst = node_at_2;
    for name in std::str::from_utf8(p["rows"]).expect("names").split(',') {
        let g = |k: &str| -> &'static [u8] { p[format!("{name}_{k}").as_str()] };
        if g("kind") != b"debit" {
            continue;
        }
        assert_eq!(g("verdict"), b"accepted", "{name}: Core's verdict");
        let i = StepInputs {
            network: p["network"],
            storage_set_id: d32(p["storage_set_id"]),
            genesis: d32(g("genesis")),
            device: d32(g("device")),
            position_prev: u64::from_be_bytes(g("position_prev").try_into().expect("a position")),
            root_prev: d32(g("root_prev")),
            claim: g("claim"),
            manifest: g("manifest"),
            witness: g("witness"),
            successor: g("successor"),
            authority: g("authority"),
        };
        let q = i.position_prev + 1;
        let mut t = vault_step::history::Frontier::with_subtrees(i.position_prev - 1, stand_in);
        let kept = vault_step::reference::h(b"test/history/kept", &[&i.position_prev.to_le_bytes()]);
        t.append(&vault_step::history::Entry {
            network: i.storage_set_id,
            genesis: i.genesis,
            device: i.device,
            position: i.position_prev,
            claim: kept,
            root: kept,
        });
        let e = claim_entry(&i);
        let mut after = t.clone();
        after.append(&e);
        let (c, r, m) = history_run(&e, &t.root(), &after.root(), &t.siblings());
        let rows: [usize; 7] = std::array::from_fn(|k| (node.table_heights[k] + r[k]).checked_sub(r2[k]).expect("rows"));
        let memory = node.memory_used + m - m2;
        let words = committed_of(memory, rows);
        assert!(words < GATE, "{name} at {q}: {words} committed words");
        worst = worst.max(words);
        eprintln!(
            "POS-NODE payment {name} at {q}: history append cycles {c} (at 2: {c2}), rows {r:?} (at 2: {r2:?}), memory {m} \
             (at 2: {m2}); node rows {rows:?}, memory {memory}; words={words} margin={}",
            GATE - words
        );
    }
    eprintln!("POS-NODE worst {worst}, margin {}", GATE - worst);
}
