//! The setups program (`guests/sofi_setups.py`) against Core's verdicts (`reserve_vectors/vectors/sofi_setups.bin`):
//! each row's setup fetched under P's leg, and the claim the trader's lineage accepted at the setup's position read
//! against a history root holding it. Every row Core resolves has a proof, its fact what the reference states; every
//! row Core refuses has none. `SU_ROWS` (comma separated) runs only those rows.
use std::sync::OnceLock;
use std::time::Instant;

use lean_vm_core::cpu::execute;
use primitives::field::F128;
use vault_step::econ::vector_fields;
use vault_step::history::{Entry, Fixed};
use vault_step::reference::{D32, h};
use vault_step::program::cells;
use vault_step::sofi_claim_program as cp;
use vault_step::sofi_exercise_program as ex;
use vault_step::sofi_setups_program::{self as su, LegFetch, Plan, Streams, Trader, program_with, statement};

const VECTOR: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_setups.bin");
const NETWORK: D32 = [0x4E; 32];
/// The trader's positions its history holds (P's parent claim's is 5).
const LAST: u64 = 5;

/// The trader's history root and the setup position's witness. Below 2^32: the fixed tree of positions 1 .. LAST.
/// From 2^32 (a history of 64 levels, which no test can fill position by position): the tree holding the setup
/// position's entry alone, its siblings the empty subtrees.
fn witness(t: &Fixed, setup_pos: u64, entry: Entry) -> (D32, Vec<D32>) {
    if setup_pos < 1 << 32 {
        return (t.root(), t.siblings(setup_pos));
    }
    let sib: Vec<D32> = (0..vault_step::history::TOP).map(vault_step::history::empty).collect();
    (vault_step::history::fold(vault_step::history::leaf(&entry), setup_pos, &sib), sib)
}

const MAIN: &str = r#"
def main():
    w = HeapBuf(8)
    o = HeapBuf(8)
    hint_witness(w[0:8], "t_io")
    su_statement(o)
    for i in unroll(0, 8):
        assert o[GEN ** i] == w[GEN ** i]
    return
"#;

fn program() -> &'static isa::Program {
    static P: OnceLock<isa::Program> = OnceLock::new();
    P.get_or_init(|| {
        if let Ok(path) = std::env::var("SU_DUMP") {
            std::fs::write(path, su::source_with(MAIN).0).expect("the dump");
        }
        program_with(MAIN)
    })
}

struct Row {
    name: String,
    claim: cp::Resolved,
    setup: Vec<u8>,
    setup_pos: u64,
    setup_claim: Option<Vec<u8>>,
    verdict: String,
}

fn rows() -> Vec<Row> {
    let f = vector_fields(VECTOR).expect("the vector's fields");
    let names = std::str::from_utf8(f["rows"]).expect("names").split(',').map(str::to_string);
    let only: Option<Vec<String>> = std::env::var("SU_ROWS").ok().map(|v| v.split(',').map(str::to_string).collect());
    names
        .filter(|n| only.as_ref().is_none_or(|o| o.contains(n)))
        .map(|name| {
            let g = |k: &str| f[format!("{name}_{k}").as_str()];
            Row {
                claim: cp::resolve(g("claim")).expect("the row's claim is one Core accepts"),
                setup: g("setup").to_vec(),
                setup_pos: u64::from_be_bytes(g("setup_pos").try_into().expect("a u64")),
                setup_claim: Some(g("setup_claim").to_vec()).filter(|c| !c.is_empty()),
                verdict: String::from_utf8_lossy(g("verdict")).to_string(),
                name,
            }
        })
        .collect()
}

/// The trader's history: positions 1 .. LAST, the claim at the setup's position when the lineage holds one there
/// (its cell-entry id and root), another claim at every other position.
fn history(row: &Row) -> Fixed {
    let mut t = Fixed::default();
    for q in 1..=LAST {
        let (claim, root) = match (&row.setup_claim, q == row.setup_pos) {
            (Some(c), true) => (h(vault_step::econ::TAG_CELL_ENTRY, &[c]), leaf_root(c)),
            _ => (h(b"another claim", &[&q.to_be_bytes()]), [q as u8; 32]),
        };
        t.append(&Entry { network: NETWORK, genesis: row.claim.genesis, device: row.claim.device, position: q, claim, root });
    }
    t
}

fn fetch(row: &Row, claim: Option<Vec<u8>>, closure: bool) -> (Trader, Vec<LegFetch>) {
    let t = history(row);
    let c = &row.claim;
    let (claim_id, root) = row
        .setup_claim
        .as_ref()
        .map(|b| (h(vault_step::econ::TAG_CELL_ENTRY, &[b]), leaf_root(b)))
        .unwrap_or(([0; 32], [0; 32]));
    let at = Entry { network: NETWORK, genesis: c.genesis, device: c.device, position: row.setup_pos, claim: claim_id, root };
    let (root, siblings) = witness(&t, row.setup_pos, at);
    let p = Trader {
        network: NETWORK,
        genesis: c.genesis,
        device: c.device,
        position: c.precommit_position,
        key: c.key,
        history: root,
        z: cells(&c.fulfillment_id)[0],
        al: cells(&c.fulfillment_id)[1],
    };
    let legs = c
        .legs
        .iter()
        .map(|l| LegFetch {
            vault_id: l.vault_id,
            parent_root: l.parent_root,
            setup: row.setup.clone(),
            claim: claim.clone(),
            siblings: siblings.clone(),
            closure,
        })
        .collect();
    (p, legs)
}

#[derive(Debug)]
struct Cost {
    cycles: usize,
    memory: usize,
}

fn run(w: Streams, io: [F128; 8]) -> Result<Cost, String> {
    let mut w = w.into_entries();
    w.insert("t_io".to_string(), vec![io.to_vec()]);
    let witness: Vec<(String, Vec<Vec<F128>>)> = w.into_iter().collect();
    let run = execute(program(), &witness, [F128::new(0, 0); 2]).map_err(|e| format!("{e:?}"))?;
    if !run.unconstrained_reads.is_empty() {
        return Err(format!("{} cells read before anything wrote them", run.unconstrained_reads.len()));
    }
    Ok(Cost { cycles: run.cycles, memory: run.mem.len() })
}

/// Every segment of the plan of `legs` read as `reads`, ending at `fact`.
fn run_plan(p: &Trader, legs: &[LegFetch], reads: &[su::LegRead], fact: &D32) -> Result<Vec<Cost>, String> {
    let plan = Plan::new(p, legs, reads);
    (0..plan.segments())
        .map(|k| {
            let mut w = Streams::default();
            plan.hints(k, legs, reads, &mut w);
            let (from, to) = plan.digests(k, fact);
            run(w, statement(k == 0, k + 1 == plan.segments(), &from, &to)).map_err(|e| format!("segment {k}: {e}"))
        })
        .collect()
}

/// Each row Core resolves: (conformance invalid, validation invalid), as Core's checks name them.
fn expected(name: &str) -> Option<(bool, bool)> {
    match name {
        "u_honest" => Some((false, false)),
        "u_other_claim" => Some((false, true)),
        "u_other_vault" => Some((true, true)),
        "u_other_key" => Some((false, true)),
        "u_other_trader" => Some((true, true)),
        "u_late" => Some((true, false)),
        "u_high" => Some((false, false)),
        "u_sofi" => Some((false, false)),
        "u_sofi_other_claim" => Some((false, true)),
        _ => None,
    }
}

/// Each row Core refuses, and why the reference refuses it.
fn refused(name: &str) -> Option<&'static str> {
    match name {
        "x_setup_sig" => Some("the setup is not recognized"),
        "x_no_lineage" => Some("the claim is not the one the history holds at the setup's position"),
        "x_body_class" | "x_body_schema" | "x_key_alg" | "x_key_len" | "x_trailing" | "x_env_alg" | "x_env_schema"
        | "x_sig_len" => Some("the setup is not recognized"),
        _ => None,
    }
}

#[test]
fn every_row_core_resolves_proves_and_every_row_it_refuses_does_not() {
    let honest_claim = rows_all().into_iter().find(|r| r.name == "u_honest").and_then(|r| r.setup_claim).expect("u_honest's claim");
    for row in rows() {
        let t0 = Instant::now();
        if let Some((conf, val)) = expected(&row.name) {
            assert!(row.verdict.starts_with("realized") || row.verdict.starts_with("invalid"), "{}: {}", row.name, row.verdict);
            assert_eq!(row.verdict.starts_with("invalid"), conf || val, "{}: Core's verdict {}", row.name, row.verdict);
            let (p, legs) = fetch(&row, row.setup_claim.clone(), false);
            let r = su::resolve(&p, &legs).unwrap_or_else(|e| panic!("{}: the reference refuses: {e}", row.name));
            assert_eq!((r.conformance_invalid, r.validation_invalid), (conf, val), "{}", row.name);
            assert_eq!(r.binds(&row.claim), Ok(()), "{}", row.name);
            let costs = run_plan(&p, &legs, &r.reads, &r.fact()).unwrap_or_else(|e| panic!("{}: no proof: {e}", row.name));
            for (k, c) in costs.iter().enumerate() {
                eprintln!("SU {} segment {k}: {} cycles, {} memory cells", row.name, c.cycles, c.memory);
            }
            // Another fact (the bits flipped) has no proof.
            let mut other = r.clone();
            other.validation_invalid = !other.validation_invalid;
            assert!(run_plan(&p, &legs, &r.reads, &other.fact()).is_err(), "{}: a proof of another fact", row.name);
            assert_eq!(r.setups_fingerprint, F128::new(1, 0), "{}: no setup the closure carries", row.name);
            // The same fetch, the closure carrying every leg's setup: the exercise verified and hashed it, this
            // reader takes its fields into the fingerprint, which is the exercise's over the same setups.
            let (p, legs) = fetch(&row, row.setup_claim.clone(), true);
            let rc = su::resolve(&p, &legs).unwrap_or_else(|e| panic!("{}: the reference refuses the closure's: {e}", row.name));
            assert_eq!((rc.conformance_invalid, rc.validation_invalid), (conf, val), "{} (closure)", row.name);
            assert_eq!(rc.setups_fingerprint, exercise_fingerprint(&p, &legs), "{} (closure)", row.name);
            let costs = run_plan(&p, &legs, &rc.reads, &rc.fact()).unwrap_or_else(|e| panic!("{} (closure): no proof: {e}", row.name));
            for (k, c) in costs.iter().enumerate() {
                eprintln!("SU {} (closure) segment {k}: {} cycles, {} memory cells", row.name, c.cycles, c.memory);
            }
            let mut other = rc.clone();
            other.setups_fingerprint = other.setups_fingerprint * (p.z + F128::new(1, 0));
            assert!(run_plan(&p, &legs, &rc.reads, &other.fact()).is_err(), "{} (closure): a proof of another fingerprint", row.name);
        } else {
            let why = refused(&row.name).unwrap_or_else(|| panic!("{}: a row this test does not know", row.name));
            assert!(row.verdict.starts_with("refused"), "{}: Core's verdict {}", row.name, row.verdict);
            // The prover gives the claim the lineage holds or, holding none, the setup's own claim.
            let (p, legs) = fetch(&row, row.setup_claim.clone().or(Some(honest_claim.clone())), false);
            assert_eq!(su::resolve(&p, &legs).map(|_| ()), Err(why), "{}", row.name);
            let reads: Vec<_> = legs.iter().map(|l| su::prover_read(&p, l).expect("a prover's read")).collect();
            let fact = su::resolved_of(&p, &legs, reads.clone()).fact();
            let got = run_plan(&p, &legs, &reads, &fact);
            assert!(got.is_err(), "{}: a proof of a fetch Core refuses", row.name);
            eprintln!("SU {}: no proof ({})", row.name, got.err().unwrap_or_default());
        }
        eprintln!("SU {}: {:.1} s", row.name, t0.elapsed().as_secs_f64());
    }
}

fn rows_all() -> Vec<Row> {
    let f = vector_fields(VECTOR).expect("the vector's fields");
    std::str::from_utf8(f["rows"])
        .expect("names")
        .split(',')
        .map(|name| {
            let g = |k: &str| f[format!("{name}_{k}").as_str()];
            Row {
                claim: cp::resolve(g("claim")).expect("a claim"),
                setup: g("setup").to_vec(),
                setup_pos: u64::from_be_bytes(g("setup_pos").try_into().expect("a u64")),
                setup_claim: Some(g("setup_claim").to_vec()).filter(|c| !c.is_empty()),
                verdict: String::from_utf8_lossy(g("verdict")).to_string(),
                name: name.to_string(),
            }
        })
        .collect()
}

/// The exercise's closure setups' fingerprint, its closure carrying each distinct setup of `legs` once: each verified
/// by the exercise's own reader (`setup_object`), its element `setup_element` to the power of the legs naming it.
fn exercise_fingerprint(p: &Trader, legs: &[LegFetch]) -> F128 {
    let mut carried: Vec<&Vec<u8>> = legs.iter().map(|l| &l.setup).collect();
    carried.dedup();
    carried.iter().fold(F128::new(1, 0), |fp, env| {
        let rho = ex::setup_object(env).expect("a setup the exercise's reader accepts");
        let m = legs.iter().filter(|l| &&l.setup == env).count() as u64;
        fp * ex::pow(p.z + ex::setup_element(p.al, &env[10..10 + su::SETUP_BODY], &rho), m)
    })
}

/// Two legs naming one setup the closure carries once (Core allows it; the second leg's vault is not the setup's, so
/// validation is Invalid): the fetch takes both from the closure, and its product is the exercise's, the setup's
/// factor squared.
#[test]
fn two_legs_naming_one_closure_setup_match_the_exercises_square() {
    let row = rows_all().into_iter().find(|r| r.name == "u_honest").expect("u_honest");
    let (p, mut legs) = fetch(&row, row.setup_claim.clone(), true);
    let mut second = legs[0].clone();
    second.vault_id[31] ^= 1;
    legs.push(second);
    let r = su::resolve(&p, &legs).expect("the fetch");
    assert_eq!((r.conformance_invalid, r.validation_invalid), (true, true));
    assert_eq!(r.setups_fingerprint, exercise_fingerprint(&p, &legs));
    run_plan(&p, &legs, &r.reads, &r.fact()).unwrap_or_else(|e| panic!("no proof: {e}"));
}

/// The fetch's hint differing from the exercise's setup in one field (rho kept as the exercise's): the program proves
/// it, its fingerprint is another than the exercise's, so the carry's comparison leaves it no proof.
#[test]
fn a_closure_leg_hint_differing_from_the_exercises_setup_is_caught_by_the_fingerprint() {
    let row = rows_all().into_iter().find(|r| r.name == "u_honest").expect("u_honest");
    let (p, legs) = fetch(&row, row.setup_claim.clone(), true);
    let honest = su::resolve(&p, &legs).expect("the honest fetch");
    let want = exercise_fingerprint(&p, &legs);
    assert_eq!(honest.setups_fingerprint, want);
    // Each field's body offset and length: G, DevID, the position, the vault, the claim reference, the key.
    let fields: [(&str, usize, usize); 6] =
        [("genesis", 4, 32), ("device", 36, 32), ("position", 68, 8), ("vault", 76, 32), ("claim_ref", 108, 32), ("key", 178, 64)];
    let mut caught = vec![];
    for (name, at, n) in fields {
        let mut legs = legs.clone();
        for l in &mut legs {
            // The position past P's (late, so no claim is read there); every other field's last byte flipped.
            if name == "position" {
                l.setup[10 + at..10 + at + n].copy_from_slice(&(p.position + 1).to_be_bytes());
            } else {
                l.setup[10 + at + n - 1] ^= 1;
            }
        }
        let mut reads: Vec<_> = legs.iter().map(|l| su::prover_read(&p, l).expect("a prover's read")).collect();
        for (r, h) in reads.iter_mut().zip(&honest.reads) {
            r.rho = h.rho;
        }
        let got = su::resolved_of(&p, &legs, reads.clone());
        run_plan(&p, &legs, &reads, &got.fact()).unwrap_or_else(|e| panic!("{name}: the program refuses the hint itself: {e}"));
        if got.setups_fingerprint != want {
            caught.push(name);
        }
    }
    // rho alone the prover's.
    let mut reads = honest.reads.clone();
    for r in &mut reads {
        r.rho[31] ^= 1;
    }
    let got = su::resolved_of(&p, &legs, reads.clone());
    run_plan(&p, &legs, &reads, &got.fact()).unwrap_or_else(|e| panic!("rho: the program refuses the hint itself: {e}"));
    if got.setups_fingerprint != want {
        caught.push("rho");
    }
    assert_eq!(caught, ["genesis", "device", "position", "vault", "claim_ref", "key", "rho"]);
}

/// The root the history leaf at the setup's position holds: a single-root claim's, or at a resolved SoFi position the
/// one it selected (the producer's rows realize).
fn leaf_root(c: &[u8]) -> D32 {
    if vault_step::sofi_setups_program::is_sofi_claim(c) {
        cp::resolve(c).expect("a 0x007A claim Core accepts").realize_root
    } else {
        vault_step::econ::claim(c).expect("a claim").0.root
    }
}

/// A setup at a resolved SoFi position: the 0x007A claim its K_root holds read across segments (cut inside F's
/// lists, before F's signature and inside P), its lazy streams carried between them, C_q derived as Core derives it.
/// What has no proof: another 0x007A claim than the one the history holds, the leaf's other root (the one q did not
/// select), C_q's bytes differing from the claim's in any field, another reference comparison than the bytes give.
#[test]
fn a_sofi_setup_position_reads_its_claim_across_segments_and_refuses_what_core_would_not_derive() {
    let all = rows_all();
    let row = all.iter().find(|r| r.name == "u_sofi").expect("u_sofi");
    let other = all.iter().find(|r| r.name == "u_sofi_other_claim").expect("u_sofi_other_claim");
    let (p, legs) = fetch(row, row.setup_claim.clone(), false);
    let r = su::resolve(&p, &legs).expect("the honest fetch");
    assert_eq!((r.conformance_invalid, r.validation_invalid), (false, false));
    let claim = legs[0].claim.clone().expect("the claim");
    let cuts = [60, 400, claim.len() as u64 - 200];
    let cut = |c: &[u8]| cp::Plan::new(c, &cuts);
    let plan = Plan::with_claim_plans(&p, &legs, &r.reads, &cut);
    assert!(plan.segments() >= 4, "{} segments", plan.segments());
    let run_cut = |legs: &[LegFetch], reads: &[su::LegRead], fact: &D32| -> Result<usize, String> {
        let plan = Plan::with_claim_plans(&p, legs, reads, &cut);
        for k in 0..plan.segments() {
            let mut w = Streams::default();
            plan.hints(k, legs, reads, &mut w);
            let (from, to) = plan.digests(k, fact);
            run(w, statement(k == 0, k + 1 == plan.segments(), &from, &to)).map_err(|e| format!("segment {k}: {e}"))?;
        }
        Ok(plan.segments())
    };
    let n = run_cut(&legs, &r.reads, &r.fact()).unwrap_or_else(|e| panic!("no proof of the honest read: {e}"));
    eprintln!("SU u_sofi cut: {n} segments");
    let mut refused = vec![];
    // Another 0x007A claim than the history holds at q (the other row's, with this history).
    let mut wrong = legs.clone();
    wrong[0].claim = other.setup_claim.clone();
    assert_eq!(su::resolve(&p, &wrong).map(|_| ()), Err("the claim is not the one the history holds at the setup's position"));
    let reads: Vec<_> = wrong.iter().map(|l| su::prover_read(&p, l).expect("a read")).collect();
    if run_cut(&wrong, &reads, &su::resolved_of(&p, &wrong, reads.clone()).fact()).is_err() {
        refused.push("another claim");
    }
    // The leaf's other root.
    let mut reads = r.reads.clone();
    let c = cp::resolve(&claim).expect("the claim");
    reads[0].claim_root = Some(c.void_root);
    if run_cut(&legs, &reads, &r.fact()).is_err() {
        refused.push("the root q did not select");
    }
    // C_q's bytes differing in each field: class, G, DevID, position, F's identity, the realize root, the void root.
    for (name, at) in [("class", 1), ("genesis", 4), ("device", 36), ("position", 75), ("fulfillment", 76), ("realize", 108), ("void", 140)] {
        let mut reads = r.reads.clone();
        reads[0].resolution_claim.as_mut().expect("C_q")[at] ^= 1;
        if run_cut(&legs, &reads, &r.fact()).is_err() {
            refused.push(name);
        }
    }
    // The comparison stated the other way.
    let mut flipped = r.clone();
    flipped.validation_invalid = true;
    if run_cut(&legs, &r.reads, &flipped.fact()).is_err() {
        refused.push("another comparison");
    }
    assert_eq!(
        refused,
        ["another claim", "the root q did not select", "class", "genesis", "device", "position", "fulfillment", "realize", "void", "another comparison"]
    );
}
