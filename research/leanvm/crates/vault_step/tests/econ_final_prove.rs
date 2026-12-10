//! The finality program proves Core's Final reading of the vector's root cells, and nothing else.
mod common;

use common::refused;
use lean_vm_core::cpu::{prove, verify};
use primitives::field::F128;
use std::collections::BTreeMap;
use vault_step::econ::vector_fields;
use vault_step::econ_final::{Reading, vector_reading};
use vault_step::econ_final_program::{hints, program, statement, witness as witness_of};
use vault_step::program::Witness;

const VECTOR: &[u8] =
    include_bytes!("../../../../../dsm_client/deterministic_state_machine/dsm/tests/vectors/economic_root_cell_final.bin");

fn at(q: &str, pair: [usize; 2]) -> Reading {
    let fields: BTreeMap<&str, &[u8]> = vector_fields(VECTOR).expect("the vector's fields");
    vector_reading(&fields, q, pair).expect("the vector's reading")
}

fn with(witness: &Witness, stream: &str, entry: usize, change: impl Fn(&mut Vec<F128>)) -> Witness {
    let mut w = witness.clone();
    let s = w.iter_mut().find(|(name, _)| name == stream).expect("the stream");
    change(&mut s.1[entry]);
    w
}

#[test]
fn the_finality_program_proves_cores_final_reading() {
    let p = program();
    for (q, pair) in [("q2", [1, 2]), ("q3", [2, 4])] {
        let (witness, public) = hints(&at(q, pair));
        let t = std::time::Instant::now();
        let (proof, stats) = match prove(&p, &witness, public, 1) {
            Ok(x) => x,
            Err(e) => panic!("proving failed: {e:?}"),
        };
        let prove_ms = t.elapsed().as_secs_f64() * 1e3;
        let t = std::time::Instant::now();
        verify(&p, &public, &proof).expect("verifies");
        eprintln!(
            "ECON-FINAL {q} cycles={} prove_ms={prove_ms:.0} verify_ms={:.1} rows={:?} code={} memory={}",
            stats.cycles,
            t.elapsed().as_secs_f64() * 1e3,
            stats.table_heights,
            p.prog.len(),
            stats.memory_used,
        );
    }
}

#[test]
fn the_finality_program_refuses_what_core_does_not_read_final() {
    let p = program();
    let r = at("q2", [1, 2]);
    let (witness, public) = hints(&r);
    // The controlled fork: Core's Final evidence for position 2's claim, read as the successor of another parent
    // root, with every hint an honest prover gives for that root. Its route puts other members at the seats, so the
    // run states ByteCommits that are not the ones Core read: it cannot prove the statement naming them.
    let mut fork = r.clone();
    fork.parent_root = at("q3", [1, 2]).parent_root;
    let real = vault_step::econ_final::reading(&r).expect("Core reads position 2 Final");
    let expected = statement(&real.set_id, &fork.parent_root, &real.claim_id, &real.anchors);
    refused(&p, "a reading under another parent's route", &witness_of(&fork), expected);
    // A claim byte the hashes read as a whole cell.
    let w = with(&witness, "ef_words", 0, |e| e[1000] = e[1000] + F128::new(1, 0));
    refused(&p, "a changed signature word", &w, public);
    // A claim field byte.
    let w = with(&witness, "ef_bytes", 3, |e| e[0] = e[0] + F128::new(1, 0));
    refused(&p, "a changed claim field", &w, public);
    // One seat twice.
    let w = with(&witness, "ef_gap", 1, |e| e[0] = vault_step::program::gp(0));
    let w = with(&w, "ef_positions", 0, |e| e[1] = e[0]);
    refused(&p, "one seat counted twice", &w, public);
    // A later seat's ByteCommit sibling.
    let w = with(&witness, "fo_sibling", 256 + 7, |e| e[1] = e[1] + F128::new(1, 0));
    refused(&p, "a later seat's opening that does not fold to its ByteCommit", &w, public);
    // A draw remainder.
    let w = with(&witness, "ef_draw", 0, |e| e[0] = e[0] * vault_step::program::gp(1));
    refused(&p, "a draw that is not the word's remainder", &w, public);
}
