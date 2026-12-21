//! Research build: the merge node's committed words at economic positions across Core's position type, at Core's
//! signature bound.
//!
//! A carry at position 2^32 stands on 2^32 carries before it (the recursion is the history), so no node at such a
//! position is proven here. What changes with the position is the merge's history append alone: the step program's run
//! is the same at every position (`vault_step/tests/position_range.rs` prints it: 163,836 cycles for each of Core's
//! debits at 2^32 - 1 to 2^64 - 1), and every other part of a merge node (the child's verification, the claim's
//! signature, the owed list) reads nothing of the position. So the node's words at a far position are its words at
//! position 2 with the merge program's own difference between the two added, row by row:
//!
//! - the merge node at position 2 of Core's register (`economic_debit_step.bin`: K_1 proven from its faucet claim, the
//!   step at 2, the merge) is proven, and its rows and memory read;
//! - the merge program (`econ_final_program`, the merge alone) is run on the same step at 2 and on each of Core's
//!   debits of `position_range.bin` (2^32 - 1 in the tree of 32 levels, 2^32 widening it, 2^32 + 1, 2^63 and
//!   2^64 - 1 in the tree of 64 levels), and the difference of rows and memory added to the node's;
//! - the words are taken at Core's signature bound for the far claim's signature (`long_successor::at_bound`), through
//!   the prover's own layout, and held under 2^24.

use aggregation::{
    AggregateProof, EconomicClaims, EconomicDischarge, EconomicFacts, EconomicKind, EconomicMerge, EconomicStep,
    EconomicStepKind, EconomicWork, OutputClaims, aggregate_economic, aggregate_economic_work,
};
use isa::{Prover, Stats};
use lean_vm_core::StableProver;
use lean_vm_core::cpu::execute;
use vault_step::econ::{self, StepInputs};
use vault_step::econ_final_program as efp;
use vault_step::spx::PK_BYTES;
use vault_step::successor_stream as stream;

type D32 = [u8; 32];
type Fields = std::collections::BTreeMap<&'static str, &'static [u8]>;
type Proven = (EconomicClaims, AggregateProof);

const REGISTER: &[u8] = include_bytes!("../../../../../dsm_client/deterministic_state_machine/dsm/tests/vectors/economic_debit_step.bin");
const POSITIONS: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/position_range.bin");
const GATE: usize = 1 << 24;
/// Core's SPX256f bound on a signature's WOTS chain steps: 17 layers of 990.
const STEP_BOUND: u32 = 16_830;

fn fields(vector: &'static [u8]) -> Fields {
    econ::vector_fields(vector).expect("a vector of named fields")
}

fn d32(bytes: &[u8]) -> D32 {
    bytes.try_into().expect("32 bytes")
}

fn leaf_of() -> EconomicFacts {
    EconomicFacts {
        kids: vec![],
        authority: None,
        successor: None,
        credit_successor: None,
        faucet_successor: None,
        release_run: None,
        source: None,
        reserve: None,
        successor_run: None,
    }
}

fn work_stats(what: &str, children: &[Proven], w: EconomicWork<'_>) -> (Proven, Stats) {
    let (claims, proof, stats) = aggregate_economic_work::<StableProver>(children, 1, w).unwrap_or_else(|e| panic!("{what}: {e}"));
    assert!(proof.verify_economic(&claims), "{what}: the proof verifies");
    assert!(stats.total_committed < GATE, "{what}: {} committed words", stats.total_committed);
    ((claims, proof), stats)
}

fn work(what: &str, children: &[Proven], w: EconomicWork<'_>) -> Proven {
    work_stats(what, children, w).0
}

fn entry_of(c: &aggregation::EconomicStatement) -> vault_step::history::Entry {
    vault_step::history::Entry { network: c.network, genesis: c.genesis, device: c.device, position: c.position, claim: c.claim, root: c.root }
}

/// The committed words the prover's layout gives for `rows` and `memory` (`measure_payments::committed_of`).
fn committed_of(memory: usize, rows: [usize; 7]) -> usize {
    let l = lean_vm_core::cpu::layout_of(19, memory.next_power_of_two().trailing_zeros() as usize, rows);
    l.placements.iter().filter(|p| p.n_vars != usize::MAX).map(|p| 1usize << p.n_vars).sum()
}

/// A signature's WOTS chain steps and its digits equal to 15.
fn steps_and_d15(key: &[u8; PK_BYTES], signed: &D32, signature: &[u8]) -> (u32, u32) {
    let walk = vault_step::spx::walk(key, signed, signature);
    let (mut message, mut steps, mut d15) = (walk.fors_pk, 0, 0);
    for root in &walk.roots {
        let digits = vault_step::spx::wots_digits(&message);
        steps += digits.iter().map(|d| 15 - d).sum::<u32>();
        d15 += digits.iter().filter(|&&d| d == 15).count() as u32;
        message = *root;
    }
    (steps, d15)
}

/// The words of a proof holding one signature at Core's signature bound (`long_successor::at_bound`).
fn at_bound(memory: usize, rows: [usize; 7], steps: u32, d15: u32) -> usize {
    let pad = (STEP_BOUND - steps) as usize;
    let mut r = rows;
    r[6] += pad;
    r[4] += d15 as usize;
    r[1] -= 2 * d15 as usize;
    let jump = committed_of(memory, r);
    r[1] += 2 * 1088;
    jump.max(committed_of(memory, r))
}

/// The claim's signature (S1, verified in the merge): its chain steps and digits equal to 15.
fn claim_signature(claim: &[u8]) -> (u32, u32) {
    let key: [u8; PK_BYTES] = claim[181..245].try_into().expect("the claim's key");
    let signed = vault_step::reference::h(econ::TAG_ROOT_CLAIM_SIGN, &[&claim[3..309]]);
    let at = efp::CLAIM_SIG_AT;
    steps_and_d15(&key, &signed, &claim[at..at + vault_step::spx::SIG_BYTES])
}

/// Core's register of `economic_debit_step.bin` at position 1: K_1 (as `long_successor::register_at_1`), its history
/// after position 1 and the root position 1 leaves.
fn register_at_1() -> (Proven, vault_step::history::Fixed, D32) {
    StableProver::init();
    let f = fields(REGISTER);
    let (first, release) = econ::vector_first(&f).expect("position 1");
    let faucet = econ::faucet_step(&first, release).unwrap_or_else(|e| panic!("the step reference: {}", e.0));
    let step = EconomicStep { step: EconomicStepKind::Faucet(faucet.clone()), position_prev: 0, root_prev: first.root_prev };
    let step1 = aggregate_economic::<StableProver>(&[], vec![], vec![], None, OutputClaims::All, 1, &[], Some(&step))
        .map(|(claims, proof, _)| (claims, proof))
        .expect("step 1");
    let mut history = vault_step::history::Fixed::default();
    let merge = EconomicMerge { claim: first.claim.to_vec(), owed: efp::Owed::of_faucet(&faucet), history: history.siblings(1) };
    let carry = work("merge 1", &[step1], EconomicWork::Merge(&merge));
    history.append(&entry_of(&carry.0.economic.expect("the carry")));
    let o = &faucet.owed;
    let authority = aggregation::authority::leaf_of::<StableProver>(&first).expect("the authority leaf");
    let fs = stream::faucet_successor_fact(first.successor, &first.genesis, &first.device, &o[3].key).expect("Core's claim");
    let successor = work(
        "the faucet successor leaf",
        &[],
        EconomicWork::Facts(&EconomicFacts { faucet_successor: Some((first.successor.to_vec(), o[3].key, o[3].message)), ..leaf_of() }),
    );
    let rc1 = aggregation::reserve::extend::<StableProver>(None, release, &vault_step::history::Fixed::default().siblings(1))
        .unwrap_or_else(|e| panic!("RC_1: {e:?}"))
        .carry;
    let fa = efp::authority_fact_of(first.authority).expect("Core's authority");
    let two = work("facts 1-2", &[authority, successor], EconomicWork::Facts(&EconomicFacts { kids: vec![(0, vec![fa]), (1, vec![fs])], ..leaf_of() }));
    let all = work(
        "facts 1-3",
        &[two, rc1],
        EconomicWork::Facts(&EconomicFacts { kids: vec![(0, vec![fa, fs])], reserve: Some(1), ..leaf_of() }),
    );
    let k1 = work("discharge 1", &[carry, all], EconomicWork::Discharge(&EconomicDischarge { carry: 0, facts: 1 }));
    let s1 = k1.0.economic.expect("K_1");
    assert_eq!((s1.kind, s1.position, s1.owed), (EconomicKind::Carry, 1, [0; 32]), "K_1");
    (k1, history, faucet.witness.root)
}

/// The merge program alone on a debit at `q`: its slot (the parent's fields stand-ins it copies and checks none of),
/// its history root and siblings given. Its cycles, rows and memory used.
fn merge_program_run(i: &StepInputs<'_>, history_root: &D32, siblings: &[D32]) -> (usize, [usize; 7], usize) {
    let step = econ::debit_step(i).unwrap_or_else(|e| panic!("the step reference: {}", e.0));
    let (prev, root_prev) = (i.position_prev, i.root_prev);
    let parent = |what: &str| vault_step::reference::h(b"test/parent-carry", &[what.as_bytes(), &prev.to_le_bytes()]);
    let digests: [D32; 18] = [
        step.claim.storage_set_id,
        step.claim.genesis,
        step.claim.device,
        root_prev,
        step.witness.root,
        step.claim.parent_claim_ref,
        parent("proof"),
        step.successor.operation_digest,
        step.manifest.witness_addr,
        parent("anchors"),
        step.manifest.addr,
        step.manifest.authority_position,
        parent("digest"),
        [0; 32],
        [0; 32],
        vault_step::econ_program::debit_statement(&step, prev, &root_prev),
        *history_root,
        parent("keys"),
    ];
    let slot = efp::slot(2, prev + 1, &digests);
    let digest = vault_step::reference::h(b"test/step-digest", &[&prev.to_le_bytes()]);
    let (w, public) = efp::hints(i.claim, &slot, &digest, &efp::Owed::of(&step), siblings);
    let run = execute(&efp::program(), &w, public).unwrap_or_else(|e| panic!("the merge program at {}: {e:?}", prev + 1));
    assert!(run.unconstrained_reads.is_empty(), "cells read before anything wrote them");
    (run.cycles, run.rows(), run.mem_used)
}

fn stand_in(l: usize) -> D32 {
    vault_step::reference::h(b"test/history/subtree", &[&(l as u64).to_le_bytes()])
}

/// The merge node's words at every far position of `position_range.bin`, at Core's signature bound, held under 2^24.
#[test]
fn the_merge_node_holds_every_position_under_the_gate() {
    let (k1, history, root_1) = register_at_1();
    let f = fields(REGISTER);
    let steps = econ::vector_steps(&f).expect("the register's steps");
    let i2 = steps.iter().find(|s| s.position_prev == 1).expect("the step at 2");
    assert_eq!(i2.root_prev, root_1);
    let debit = econ::debit_step(i2).unwrap_or_else(|e| panic!("the step reference: {}", e.0));
    let step2 = EconomicStep { step: EconomicStepKind::Debit(debit.clone()), position_prev: 1, root_prev: i2.root_prev };
    let step2 = aggregate_economic::<StableProver>(std::slice::from_ref(&k1), vec![], vec![], None, OutputClaims::All, 1, &[], Some(&step2))
        .map(|(claims, proof, _)| (claims, proof))
        .expect("the step at 2");
    let merge = EconomicMerge { claim: i2.claim.to_vec(), owed: efp::Owed::of(&debit), history: history.siblings(2) };
    let (_, node) = work_stats("the merge at 2", &[step2], EconomicWork::Merge(&merge));
    let (s2, d2) = claim_signature(i2.claim);
    let node_at_2 = at_bound(node.memory_used, node.table_heights, s2, d2);
    eprintln!(
        "POS-NODE merge at 2: committed={} at_bound={node_at_2} margin={} rows={:?} memory={}",
        node.total_committed,
        GATE - node_at_2,
        node.table_heights,
        node.memory_used
    );
    let (c2, r2, m2) = merge_program_run(i2, &history.root(), &history.siblings(2));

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
        let (c, r, m) = merge_program_run(&i, &t.root(), &t.siblings());
        let rows: [usize; 7] = std::array::from_fn(|k| (node.table_heights[k] + r[k]).checked_sub(r2[k]).expect("rows"));
        let memory = node.memory_used + m - m2;
        let (s, d) = claim_signature(i.claim);
        let words = at_bound(memory, rows, s, d);
        assert!(words < GATE, "{name} at {q}: {words} committed words at the signature bound");
        worst = worst.max(words);
        eprintln!(
            "POS-NODE merge {name} at {q}: program cycles {c} (at 2: {c2}), rows {r:?} (at 2: {r2:?}), memory {m} (at 2: {m2}); \
             node rows {rows:?}, memory {memory}; at_bound={words} margin={}",
            GATE - words
        );
    }
    eprintln!("POS-NODE worst at the signature bound {worst}, margin {}", GATE - worst);
}
