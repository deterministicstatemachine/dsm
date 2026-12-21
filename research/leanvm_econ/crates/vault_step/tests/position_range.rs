//! Economic positions across Core's position type (a `u64`): Core's steps at 2^32 - 1, 2^32, 2^32 + 1, 2^63 and
//! 2^64 - 1 and a faucet claim at 2^32 (`research/reserve_vectors/vectors/position_range.bin`, which
//! `reserve_vectors/tests/position_range_vectors.rs` writes with Core's verdict from a receiver's kept state).
//!
//! - The step reference accepts every row Core accepts, and the step program proves each (a debit's and a faucet
//!   claim's), its statement at the position after the state it advances.
//! - The merge proves each debit's carry, writing the position's leaf into the register's history: in the tree of 32
//!   levels at 2^32 - 1, widened at 2^32, in the tree of 64 levels after. The three steps from 2^32 - 1 run as one
//!   register's history, each carry's root the next step's root before; a receiver's kept witness for 2^32 - 1 holds
//!   under every later carry's root.
//! - The history before each run is a stand-in whole subtree at each level left of the run's first position (the
//!   merge reads none of them), then the receiver's kept position with a stand-in claim and root.
//!
//! `POS_ROWS` (comma separated) restricts the rows run.
mod common;

use common::{refused, run};
use lean_vm_core::cpu::execute;
use vault_step::econ::{StepInputs, debit_step, faucet_step, vector_fields};
use vault_step::econ_final_program::{Owed, Slot, carry, hints, history_entry, program, slot, statement, witness as witness_of};
use vault_step::econ_program::{debit_statement, econ_hints, econ_program, faucet_hints};
use vault_step::history::{DEPTH, Entry, Frontier, TOP, advance_witness, fixed_holds, leaf};
use vault_step::reference::{D32, h};

const VECTOR: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/position_range.bin");

type Fields = std::collections::BTreeMap<&'static str, &'static [u8]>;

fn fields() -> Fields {
    vector_fields(VECTOR).expect("the vector's fields")
}

struct Row {
    name: String,
    kind: &'static [u8],
    inputs: StepInputs<'static>,
    release: Option<&'static [u8]>,
}

fn row(f: &Fields, name: &str) -> Row {
    let named = |k: &str| -> Option<&'static [u8]> { f.get(format!("{name}_{k}").as_str()).copied() };
    let field = |k: &str| named(k).unwrap_or_else(|| panic!("the vector has no {name}_{k}"));
    let d = |k: &str| -> D32 { field(k).try_into().expect("32 bytes") };
    assert_eq!(field("verdict"), b"accepted", "{name}: Core's verdict");
    Row {
        name: name.to_string(),
        kind: field("kind"),
        inputs: StepInputs {
            network: f["network"],
            storage_set_id: f["storage_set_id"].try_into().expect("the set"),
            genesis: d("genesis"),
            device: d("device"),
            position_prev: u64::from_be_bytes(field("position_prev").try_into().expect("a position")),
            root_prev: d("root_prev"),
            claim: field("claim"),
            manifest: field("manifest"),
            witness: field("witness"),
            successor: field("successor"),
            authority: field("authority"),
        },
        release: named("release"),
    }
}

fn rows() -> Vec<Row> {
    let f = fields();
    let only: Option<Vec<String>> = std::env::var("POS_ROWS").ok().map(|v| v.split(',').map(str::to_string).collect());
    std::str::from_utf8(f["rows"])
        .expect("names")
        .split(',')
        .filter(|n| only.as_ref().is_none_or(|o| o.iter().any(|x| x == n)))
        .map(|n| row(&f, n))
        .collect()
}

fn stand_in(l: usize) -> D32 {
    h(b"test/history/subtree", &[&(l as u64).to_le_bytes()])
}

/// The register's history to position `kept`: stand-in whole subtrees left of leaf `kept`, then `kept` with a
/// stand-in claim and root (the receiver's kept position, whose claim this vector does not hold).
fn history_to(r: &Row, kept: u64) -> Frontier {
    let mut t = Frontier::with_subtrees(kept - 1, stand_in);
    let d = |what: &str| h(b"test/history/kept", &[what.as_bytes(), &kept.to_le_bytes()]);
    t.append(&Entry {
        network: r.inputs.storage_set_id,
        genesis: r.inputs.genesis,
        device: r.inputs.device,
        position: kept,
        claim: d("claim"),
        root: d("root"),
    });
    t
}

/// The step slot a node states for Core's debit (as `econ_final_prove::step_at`), its history root `history`; the
/// parent carry's four fields are stand-ins the merge copies and checks none of.
fn debit_slot(r: &Row, history: &D32) -> (Slot, Owed) {
    let step = debit_step(&r.inputs).unwrap_or_else(|e| panic!("{}: the step reference: {}", r.name, e.0));
    let (prev, root_prev) = (r.inputs.position_prev, r.inputs.root_prev);
    let parent = |what: &str| h(b"test/parent-carry", &[what.as_bytes(), r.name.as_bytes()]);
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
        debit_statement(&step, prev, &root_prev),
        *history,
        parent("keys"),
    ];
    (slot(2, prev + 1, &digests), Owed::of(&step))
}

fn step_digest(r: &Row) -> D32 {
    h(b"test/step-digest", &[r.name.as_bytes()])
}

/// Every row Core accepts, the step reference accepts, and the step program proves at its position.
#[test]
fn the_step_program_proves_cores_steps_at_every_position() {
    let p = econ_program();
    for r in rows() {
        let q = r.inputs.position_prev + 1;
        let (witness, public) = match r.kind {
            b"debit" => {
                let step = debit_step(&r.inputs).unwrap_or_else(|e| panic!("{}: the step reference: {}", r.name, e.0));
                assert_eq!(step.claim.position, q);
                econ_hints(&step, r.inputs.position_prev, &r.inputs.root_prev)
            }
            b"faucet" => {
                let release = r.release.expect("the claim's release");
                let step = faucet_step(&r.inputs, release).unwrap_or_else(|e| panic!("{}: the step reference: {}", r.name, e.0));
                assert_eq!((step.claim.position, step.release.recipient_position), (q, q));
                faucet_hints(&step)
            }
            other => panic!("a row of kind {}", String::from_utf8_lossy(other)),
        };
        let run_ = execute(&p, &witness, public).unwrap_or_else(|e| panic!("{}: {e:?}", r.name));
        let t = std::time::Instant::now();
        run(&p, &witness, public).unwrap_or_else(|e| panic!("{} at {q}: {e}", r.name));
        eprintln!(
            "POS-STEP {} ({}) at {q}: cycles={} rows={:?} memory={} prove+verify_ms={}",
            r.name,
            String::from_utf8_lossy(r.kind),
            run_.cycles,
            run_.rows(),
            run_.mem.len(),
            t.elapsed().as_millis()
        );
    }
}

/// The merge proves each debit's carry at its position; a run's steps are one history, each carry's root the next
/// step's root before; a kept witness for the run's first position advances and holds under each later root.
#[test]
fn the_merge_proves_cores_carries_at_every_position() {
    let p = program();
    let all = rows();
    let mut by_run: Vec<Vec<&Row>> = Vec::new();
    for r in all.iter().filter(|r| r.kind == b"debit") {
        match by_run.last_mut() {
            Some(run) if run.last().is_some_and(|l| l.inputs.position_prev + 1 == r.inputs.position_prev) => run.push(r),
            _ => by_run.push(vec![r]),
        }
    }
    for steps in by_run {
        let first = steps[0];
        let mut t = history_to(first, first.inputs.position_prev);
        let mut kept: Option<(u64, Entry, Vec<D32>)> = None;
        for r in steps {
            let q = r.inputs.position_prev + 1;
            let (claim, _) = vault_step::econ::claim(r.inputs.claim).expect("a single-root claim");
            let (step, owed) = debit_slot(r, &t.root());
            let sib = t.siblings();
            assert_eq!(sib.len(), if q >> DEPTH == 0 { DEPTH } else { TOP }, "{}: the tree's height at {q}", r.name);
            let digest = step_digest(r);
            let (witness, public) = hints(r.inputs.claim, &step, &digest, &owed, &sib);
            let ran = execute(&p, &witness, public).unwrap_or_else(|e| panic!("{}: {e:?}", r.name));
            let clock = std::time::Instant::now();
            run(&p, &witness, public).unwrap_or_else(|e| panic!("{} at {q}: {e}", r.name));
            eprintln!(
                "POS-MERGE {} at {q}: cycles={} rows={:?} memory={} prove+verify_ms={}",
                r.name,
                ran.cycles,
                ran.rows(),
                ran.mem.len(),
                clock.elapsed().as_millis()
            );
            let entry = history_entry(&step, &claim);
            let c = carry(&step, &digest, &owed, &claim, &sib);
            t.append(&entry);
            let root = t.root();
            assert_eq!(c[34..36], vault_step::program::cells(&root), "{}: the carry's history root", r.name);
            assert!(fixed_holds(&root, &entry, &sib), "{}: its own leaf under its carry", r.name);
            kept = match kept {
                None => Some((q, entry, sib.clone())),
                Some((k, e, w)) => {
                    let w = advance_witness(&w, k, q, &leaf(&entry), &sib);
                    assert!(fixed_holds(&root, &e, &w), "{}: the kept position {k} under the carry at {q}", r.name);
                    Some((k, e, w))
                }
            };
            // A changed sibling at the top of the tree, the carry it would make stated: no proof.
            let mut other = sib.clone();
            let top = other.len() - 1;
            other[top][0] ^= 1;
            refused(
                &p,
                &format!("{} at {q}: a changed history sibling at level {top}", r.name),
                &witness_of(r.inputs.claim, &step, &digest, &owed, &other),
                statement(&carry(&step, &digest, &owed, &claim, &other)),
            );
        }
    }
}

/// The merge's statement at 2^32 is the widened tree's: the carry stating the 32-level fold of its leaf (what the
/// tree would be had it not widened) does not prove.
#[test]
fn the_merge_at_two_to_the_32_widens_the_tree() {
    let p = program();
    let r = rows().into_iter().find(|r| r.name == "q32").expect("the row at 2^32");
    let t = history_to(&r, r.inputs.position_prev);
    let (claim, _) = vault_step::econ::claim(r.inputs.claim).expect("a single-root claim");
    let (step, owed) = debit_slot(&r, &t.root());
    let sib = t.siblings();
    assert_eq!(sib[DEPTH], t.root(), "the whole tree before, left of leaf 2^32");
    let digest = step_digest(&r);
    let (witness, _) = hints(r.inputs.claim, &step, &digest, &owed, &sib);
    let mut narrow = carry(&step, &digest, &owed, &claim, &sib);
    narrow[34..36].copy_from_slice(&vault_step::program::cells(&vault_step::history::fold(
        leaf(&history_entry(&step, &claim)),
        1 << 32,
        &sib[..DEPTH],
    )));
    refused(&p, "2^32: the carry stating the 32-level fold", &witness, statement(&narrow));
}
