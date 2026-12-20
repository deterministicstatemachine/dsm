//! Research build: the SoFi cell reader's program (`guests/sofi_cell.py`, mark 42) over every cell T's and U's
//! positions read (`reserve_vectors/vectors/sofi_cell_*.bin`), each segment run by the executor.
//!
//! Every honest and every busy reading proves, segment by segment, to F_cell over the reference's reading (set id,
//! namespace, key, seed, the value's entry id, the refusals owed): a busy leader holds three entries before its copy
//! (bytes of no route entry, an entry of another key, a position-0 copy of the cell with a refused value), read in full
//! by the before-entry arm, the refused copy's value id owed. Readings whose earlier entries take each other class of
//! proof are built from a busy vector reading with the leader's ByteCommits re-rooted over them (the reference reads
//! them; they are no Core vectors). Forged reads, their hints the forged reading's own, are refused by a constraint of
//! the program.
//!
//! `CE_CELLS=file:cell,..` runs only those cells.
use std::collections::BTreeMap;
use std::sync::OnceLock;

use primitives::field::F128;
use vault_step::econ::vector_fields;
use vault_step::fact;
use vault_step::sofi_cell_program::{self as sc, Class, Plan, Reading, Streams, fact_of, reading, statement, vector_reading};

const VECTORS: [(&str, &[u8]); 3] = [
    ("keyed_trader", include_bytes!("../../../../reserve_vectors/vectors/sofi_cell_keyed_trader.bin")),
    ("release_trader", include_bytes!("../../../../reserve_vectors/vectors/sofi_cell_release_trader.bin")),
    ("keyed_trader_u", include_bytes!("../../../../reserve_vectors/vectors/sofi_cell_keyed_trader_u.bin")),
];

const SEG_MAIN: &str = r#"
def main():
    w = HeapBuf(8)
    o = HeapBuf(8)
    hint_witness(w[0:8], "t_io")
    o[1] = 42
    fi, la, i0, i1, o0, o1 = ce_segment()
    o[GEN] = 0
    o[GEN ** 2] = i0
    o[GEN ** 3] = i1
    o[GEN ** 4] = o0
    o[GEN ** 5] = o1
    o[GEN ** 6] = fi
    o[GEN ** 7] = la
    for i in unroll(0, 8):
        assert o[GEN ** i] == w[GEN ** i]
    return
"#;

fn program() -> &'static isa::Program {
    static P: OnceLock<isa::Program> = OnceLock::new();
    P.get_or_init(|| {
        if let Ok(path) = std::env::var("CE_DUMP") {
            std::fs::write(path, sc::source_with(SEG_MAIN).0).expect("the dump");
        }
        sc::program_with(SEG_MAIN)
    })
}

fn run_segment(plan: &Plan, k: usize, io: [F128; 8]) -> Result<(usize, usize), String> {
    let mut w = Streams::default();
    plan.hints(k, &mut w);
    let mut w = w.into_entries();
    w.insert("t_io".to_string(), vec![io.to_vec()]);
    let witness: Vec<(String, Vec<Vec<F128>>)> = w.into_iter().collect();
    let run = lean_vm_core::cpu::execute(program(), &witness, [F128::new(0, 0); 2]).map_err(|e| format!("{e:?}"))?;
    if !run.unconstrained_reads.is_empty() {
        return Err(format!("{} cells read before anything wrote them", run.unconstrained_reads.len()));
    }
    Ok((run.cycles, run.mem_used))
}

/// Every segment of the plan run; Err at the first refused.
fn run_plan(plan: &Plan) -> Result<(usize, usize), String> {
    let n = plan.segments.len();
    let (mut cycles, mut mem) = (0, 0);
    for k in 0..n {
        let (from, to) = plan.digests(k);
        let (c, m) = run_segment(plan, k, statement(k == 0, k + 1 == n, &from, &to)).map_err(|e| format!("segment {k}: {e}"))?;
        cycles = cycles.max(c);
        mem = mem.max(m);
    }
    Ok((cycles, mem))
}

fn cells(f: &std::collections::BTreeMap<&str, &[u8]>) -> Vec<String> {
    let rows = std::str::from_utf8(f["rows"]).expect("rows");
    let mut out = Vec::new();
    for row in rows.split(',') {
        let n = u32::from_be_bytes(f[format!("{row}_cells").as_str()].try_into().expect("a count"));
        for c in 0..n {
            out.push(format!("{row}_c{c}"));
        }
    }
    out
}

fn refused_value() -> vault_step::sofi_cell_program::Owed {
    vault_step::sofi_cell_program::Owed::of(b"DSM/cell-vector/refused-value")
}

#[test]
fn every_cell_proves_to_f_cell() {
    let only: Option<Vec<String>> = std::env::var("CE_CELLS").ok().map(|v| v.split(',').map(str::to_string).collect());
    let mut proven = BTreeMap::new();
    for (file, bytes) in VECTORS {
        let f = vector_fields(bytes).expect("the vector's fields");
        for cell in cells(&f) {
            let name = format!("{file}:{cell}");
            if only.as_ref().is_some_and(|o| !o.contains(&name)) {
                continue;
            }
            let mut honest = None;
            for variant in ["honest", "busy"] {
                let r = vector_reading(&f, &cell, variant).expect("a reading");
                let fin = reading(&r).expect("the reference reads it Final");
                let plan = Plan::planned(&r).unwrap_or_else(|| panic!("{name} {variant}: the program reads it"));
                assert_eq!(plan.fact(), fact_of(&fin), "{name} {variant}: F_cell is the reference's");
                if variant == "honest" {
                    assert!(fin.refused_owed.is_empty(), "{name}: no refusal owed");
                    honest = Some(fin.clone());
                } else {
                    let h = honest.as_ref().expect("the honest reading first");
                    assert_eq!(r.leader.before.len(), 3, "{name}: the busy leader holds three entries before its copy");
                    assert_eq!(fin.refused_owed, vec![refused_value()], "{name}: the busy leader's refused copy is owed");
                    assert_eq!(sc::Finality { refused_owed: vec![], ..fin.clone() }, *h, "{name}: the busy reading is the honest one's");
                }
                let (cycles, mem) = run_plan(&plan).unwrap_or_else(|e| panic!("{name} {variant}: {e}"));
                eprintln!("CE {name:40} {variant:6} segments={} cycles={cycles} mem={mem}", plan.segments.len());
                *proven.entry(variant).or_insert(0) += 1;
            }
        }
    }
    if only.is_none() {
        assert_eq!(proven, BTreeMap::from([("busy", 55), ("honest", 55)]), "every reading proves");
    }
}

fn busy() -> Reading {
    let f = vector_fields(VECTORS[1].1).expect("fields");
    vector_reading(&f, "r_a_wins_c0", "busy").expect("r_a_wins' start cell, busy")
}

fn leader_id(r: &Reading) -> Vec<u8> {
    sc::leader_id(r)
}

fn with_before(r: &Reading, before: Vec<Vec<u8>>) -> Reading {
    sc::with_before(r, before)
}

#[test]
fn every_class_of_earlier_entry_proves() {
    let r = busy();
    let id = leader_id(&r);
    let (ns, key) = (r.namespace.clone(), r.key);
    let field = |n: u8, b: &[u8]| {
        let mut o = vec![n << 3 | 2];
        let mut l = b.len();
        while l >= 0x80 {
            o.push(l as u8 | 0x80);
            l >>= 7;
        }
        o.push(l as u8);
        o.extend_from_slice(b);
        o
    };
    let head = [field(1, &ns), field(2, &key)].concat();
    let tail = field(4, &id);
    let wrap = |body: &[u8]| [head.as_slice(), body, tail.as_slice()].concat();
    let mut other_key = key;
    other_key[0] ^= 1;
    let mut other_seat = id.clone();
    other_seat[0] ^= 1;
    let big = vec![0x5au8; 40_000];
    let cases: Vec<(Vec<Vec<u8>>, Vec<Class>, Vec<&[u8]>)> = vec![
        // Short (none and one byte), Prefix (a 40 KB entry of another key, segmented).
        (vec![vec![], b"x".to_vec(), sc::copy_bytes(&ns, &other_key, &big, &id, 0, None)], vec![Class::Short, Class::Short, Class::Prefix], vec![]),
        // Tail (another seat's copy; the leader's copy at position 1), Field.
        (
            vec![sc::copy_bytes(&ns, &key, b"abc", &other_seat, 0, None), sc::copy_bytes(&ns, &key, b"abc", &id, 1, None), wrap(&[0x2a, 0x01, 0x07])],
            vec![Class::Tail, Class::Tail, Class::Field],
            vec![],
        ),
        // Varint: a non-canonical length, a length the body does not have, no varint ending within three bytes.
        (
            vec![wrap(&[0x1a, 0x83, 0x00, 1, 2, 3]), wrap(&[0x1a, 0x05, 1, 2, 3]), wrap(&[0x1a, 0x80, 0x80, 0x80, 0x01, 9])],
            vec![Class::Varint, Class::Varint, Class::Varint],
            vec![],
        ),
        // Copy (a 40 KB value, segmented), Empty, Copy.
        (
            vec![sc::copy_bytes(&ns, &key, &big, &id, 0, None), wrap(&[]), sc::copy_bytes(&ns, &key, b"refused", &id, 0, None)],
            vec![Class::Copy, Class::Empty, Class::Copy],
            vec![&big, b"", b"refused"],
        ),
        // Copies of one byte, of two, of one again (the head cell's three counts with Empty above).
        (
            vec![sc::copy_bytes(&ns, &key, b"r", &id, 0, None), sc::copy_bytes(&ns, &key, &[0x00, 0x5D], &id, 0, None), sc::copy_bytes(&ns, &key, &[0x0A], &id, 0, None)],
            vec![Class::Copy, Class::Copy, Class::Copy],
            vec![b"r", &[0x00, 0x5D], &[0x0A]],
        ),
    ];
    for (before, classes, owed) in cases {
        let x = with_before(&r, before);
        let fin = reading(&x).expect("the reference reads it Final");
        assert_eq!(fin.refused_owed, owed.iter().map(|v| sc::Owed::of(v)).collect::<Vec<_>>(), "{classes:?}: the refusals owed");
        let plan = Plan::planned(&x).expect("the program reads it");
        assert_eq!(plan.classes(), classes);
        assert_eq!(plan.fact(), fact_of(&fin));
        let (cycles, mem) = run_plan(&plan).unwrap_or_else(|e| panic!("{classes:?}: {e}"));
        eprintln!("CE classes {classes:?} segments={} cycles={cycles} mem={mem}", plan.segments.len());
    }
}

fn honest() -> Reading {
    let f = vector_fields(VECTORS[1].1).expect("fields");
    vector_reading(&f, "r_a_wins_c0", "honest").expect("r_a_wins' start cell")
}

#[track_caller]
fn refused(r: &Reading) {
    let plan = Plan::planned(r).expect("the program reads it");
    assert!(run_plan(&plan).is_err(), "a forged reading proves at {}", std::panic::Location::caller());
}

#[test]
fn forged_refusals_are_refused_by_constraint() {
    let r = busy();
    let plan = Plan::planned(&r).expect("read");
    assert_eq!(plan.classes(), vec![Class::Short, Class::Prefix, Class::Copy]);
    run_plan(&plan).expect("the busy reading proves");
    // An earlier entry dropped.
    let mut x = r.clone();
    x.leader.before.remove(2);
    assert!(reading(&x).is_err());
    refused(&x);
    // One dropped with its digest in its place in the leader's log.
    let mut x = r.clone();
    let dropped = x.leader.before.remove(2);
    x.leader.after.insert(0, fact::entry_digest(&dropped));
    assert!(reading(&x).is_err());
    refused(&x);
    // An earlier copy carrying the value.
    let mut x = r.clone();
    x.leader.before[2] = sc::copy_bytes(&r.namespace, &r.key, &r.value, &leader_id(&r), 0, None);
    assert!(reading(&x).is_err());
    refused(&x);
    // The refused copy claimed no copy, by each other proof.
    for class in [Class::Short, Class::Prefix, Class::Tail, Class::Field, Class::Varint] {
        let plan = Plan::planned_as(&r, &[Class::Short, Class::Prefix, class]).expect("planned");
        assert!(run_plan(&plan).is_err(), "the refused copy claimed {class:?} proves");
    }
}

#[test]
fn forged_reads_are_refused_by_constraint() {
    let r = honest();
    assert!(reading(&r).is_ok());
    run_plan(&Plan::planned(&r).expect("read")).expect("the honest reading proves");
    // A draw past an accepted word.
    let mut x = r.clone();
    x.counters[0] += 1;
    refused(&x);
    // Another value.
    let mut x = r.clone();
    x.value[0] ^= 1;
    refused(&x);
    // A later link at another seat's position.
    let mut x = r.clone();
    let (a, b) = (x.later[0].position, x.later[1].position);
    x.later[0].position = b;
    x.later[1].position = if b + 1 < sc::ROUTE_LEN { b + 1 } else { a };
    if x.later[0].position < x.later[1].position {
        refused(&x);
    }
    // An altered digest after a later copy, before one.
    let mut x = r.clone();
    x.later[0].after.push([7; 32]);
    x.later[0].committed.index += 1;
    refused(&x);
    let mut x = r.clone();
    x.later[1].before.push([7; 32]);
    refused(&x);
    // An opening past the entries given, before the record.
    let mut x = r.clone();
    x.later[0].committed.index += 1;
    refused(&x);
    let mut x = r.clone();
    x.leader.committed.index = 0;
    refused(&x);
    // A broken chain link.
    let mut x = r.clone();
    x.leader.committed.commit.parent_digest[0] ^= 1;
    refused(&x);
    // A view of the leader by another seat's ByteCommit.
    let mut x = r.clone();
    x.later[0].leader_seen = x.later[0].committed.clone();
    refused(&x);
}

/// The route layer (Core's `is_cell_copy_at`, `route_chain.rs` 1131-1136, and `RouteEntry::fits`, 390-400), outside
/// admission at every kind: Core-built entries of the cell's own namespace, key and value at the leader before its
/// copy, which Core's reader passes over for the route alone (`vectors/sofi_cell_route_layer.bin`, Core reads the cell
/// Final at the value through them): the value's copy at position 1, its position-0 copy seated at route seat 1, and
/// its position-0 copy seated at a longer member id. The cell reader's non-copy classes cover each (its tail is not
/// the leader's), so none is owed refused and the reading is the honest one's.
#[test]
fn copies_off_the_route_are_non_copies_owing_nothing() {
    let f = vector_fields(include_bytes!("../../../../reserve_vectors/vectors/sofi_cell_route_layer.bin")).expect("the vector's fields");
    let honest = reading(&vector_reading(&f, "route_layer_c0", "honest").expect("the honest reading")).expect("the reference reads it Final");
    let r = vector_reading(&f, "route_layer_c0", "route").expect("the route reading");
    assert_eq!(r.leader.before.len(), 3, "the leader holds the three entries off the route before its copy");
    let fin = reading(&r).expect("the reference reads it Final");
    assert!(fin.refused_owed.is_empty(), "nothing off the route is owed refused");
    assert_eq!(fin, honest, "the route reading is the honest one's");
    let plan = Plan::planned(&r).expect("the program reads it");
    assert_eq!(plan.classes(), vec![Class::Tail, Class::Tail, Class::Tail]);
    assert_eq!(plan.fact(), fact_of(&fin));
    let (cycles, mem) = run_plan(&plan).unwrap_or_else(|e| panic!("route layer: {e}"));
    eprintln!("CE route layer segments={} cycles={cycles} mem={mem}", plan.segments.len());
}

/// Copies Core's signed verdict reader passes over for a deep refusal, one per reason (`vectors/sofi_verdict_passed_over.bin`,
/// Core's `passed_over` recorded per row: DoesNotDecode, NotThisCell, OutcomeNotInTable, NotTheOutcomesSigners,
/// Signature), each written at o6's K_verdict leader before `s_a_win`'s verdict. The cell reader reads each as Core does
/// up to the value: the copy is owed refused (its id and its head 00 64) and the cell is Final at `s_a_win`'s verdict,
/// the honest reading's F_cell but for the owed copy. The head-only refusal (`sofi_refusal_program::refused_head`)
/// cannot discharge any of them, since 00 64 is the verdict's own head: until the deep refusal is built, a carry over
/// such a cell does not discharge (the liveness limit recorded with the refusal statements), never more than Core
/// accepts.
#[test]
fn verdict_copies_core_passes_over_deeply_are_owed_and_not_head_refused() {
    let f = vector_fields(include_bytes!("../../../../reserve_vectors/vectors/sofi_verdict_passed_over.bin")).expect("the vector's fields");
    let reasons = [
        ("does_not_decode", "DoesNotDecode(TrailingBytes { extra: 1 })"),
        ("not_this_cell", "NotThisCell"),
        ("outcome_not_in_table", "OutcomeNotInTable"),
        ("not_the_outcomes_signers", "NotTheOutcomesSigners"),
        ("signature", "Signature(DoesNotVerify { what: \"EscrowVerdict\" })"),
    ];
    assert_eq!(std::str::from_utf8(f["rows"]).expect("rows"), reasons.map(|r| r.0).join(","));
    for (row, reason) in reasons {
        assert_eq!(std::str::from_utf8(f[format!("{row}_passed_over").as_str()]).expect("a reason"), reason, "{row}: Core's reason");
        let cell = format!("{row}_c0");
        let honest = reading(&vector_reading(&f, &cell, "honest").expect("honest")).expect("the reference reads it Final");
        let r = vector_reading(&f, &cell, "deep").expect("the deep reading");
        let fin = reading(&r).expect("the reference reads it Final");
        let refused = f[format!("{row}_refused").as_str()];
        assert_eq!(fin.refused_owed, vec![sc::Owed::of(refused)], "{row}: the passed-over copy is owed refused");
        assert_eq!(sc::Finality { refused_owed: vec![], ..fin.clone() }, honest, "{row}: the honest reading's F_cell but for the owed copy");
        let kind = vault_step::sofi_ladder_program::cell_kind(&r.namespace).expect("the verdict cell's kind");
        assert!(vault_step::sofi_refusal_program::refused_head(kind, &fin.refused_owed[0].head).is_err(), "{row}: 00 64 is the verdict's own head");
        let plan = Plan::planned(&r).expect("the program reads it");
        assert_eq!(plan.classes(), vec![Class::Copy], "{row}");
        assert_eq!(plan.fact(), fact_of(&fin), "{row}");
        let (cycles, mem) = run_plan(&plan).unwrap_or_else(|e| panic!("{row}: {e}"));
        eprintln!("CE verdict passed over {row:26} segments={} cycles={cycles} mem={mem}", plan.segments.len());
    }
}

/// A refused copy whose value spans a segment boundary, its bytes not uniform: the head the refusals owed fold is the
/// value's first bytes, read at the entry's start (state cell CE_HD), never where the value-id stream resumes in a
/// later segment. Over o6's verdict cell (Core's reading) with copies of `not_this_cell`'s refused verdict cut to
/// lengths across the boundary, and of mixed content (its first 1,000 bytes then 0x5a, and the reverse); each
/// proves to the reference's F_cell. Before the fix the head was read at the segment's resumption point, so these
/// failed, and a prover choosing where a segment ends could have stated a recognized copy's head as any later bytes
/// of its value.
#[test]
fn a_refused_copy_across_segments_owes_its_own_head() {
    let f = vector_fields(include_bytes!("../../../../reserve_vectors/vectors/sofi_verdict_passed_over.bin")).expect("the vector's fields");
    let r = vector_reading(&f, "not_this_cell_c0", "deep").expect("the deep reading");
    let id = leader_id(&r);
    let refused = f["not_this_cell_refused"].to_vec();
    let mut cases: Vec<(String, Vec<u8>)> = [8_000usize, 14_000, 16_000, 30_000, 50_000].iter().map(|&n| (format!("refused[..{n}]"), refused[..n].to_vec())).collect();
    let mut a = vec![0x5au8; 16_000];
    a[..1000].copy_from_slice(&refused[..1000]);
    cases.push(("its head then 0x5a".into(), a));
    let mut a = refused[..16_000].to_vec();
    a[..1000].fill(0x5a);
    cases.push(("0x5a then its bytes".into(), a));
    let mut spanning = 0;
    for (what, v) in cases {
        let x = with_before(&r, vec![sc::copy_bytes(&r.namespace, &r.key, &v, &id, 0, None)]);
        let fin = reading(&x).expect("the reference reads it Final");
        assert_eq!(fin.refused_owed, vec![sc::Owed::of(&v)], "{what}: owed with its own head");
        let plan = Plan::planned(&x).expect("the program reads it");
        assert_eq!(plan.fact(), fact_of(&fin), "{what}");
        if plan.segments.iter().any(|g| g.from.cells(Some(&plan.cell))[60] != F128::new(0, 0)) {
            spanning += 1;
        }
        run_plan(&plan).unwrap_or_else(|e| panic!("{what}: {e}"));
    }
    assert!(spanning >= 6, "the copies span a segment boundary");
}

/// The head a segment resumes with is the one the segment before it ended with: a segment starting inside a refused
/// copy, its start state's head cell hinted otherwise (the bytes at the resumption point), states another digest than
/// the previous segment's end, so the read does not chain (the guest refuses the planned statement).
#[test]
fn a_head_hinted_at_resumption_is_refused_by_constraint() {
    let f = vector_fields(include_bytes!("../../../../reserve_vectors/vectors/sofi_verdict_passed_over.bin")).expect("the vector's fields");
    let r = vector_reading(&f, "not_this_cell_c0", "deep").expect("the deep reading");
    let id = leader_id(&r);
    let mut v = vec![0x5au8; 16_000];
    v[..1000].copy_from_slice(&f["not_this_cell_refused"][..1000]);
    let x = with_before(&r, vec![sc::copy_bytes(&r.namespace, &r.key, &v, &id, 0, None)]);
    let plan = Plan::planned(&x).expect("the program reads it");
    let k = plan.segments.iter().position(|g| g.from.cells(Some(&plan.cell))[60] != F128::new(0, 0)).expect("a segment resuming inside the copy");
    assert_eq!(plan.segments[k].from.cells(Some(&plan.cell))[60], sc::Owed::of(&v).head_cell());
    let mut w = Streams::default();
    plan.hints(k, &mut w);
    let mut w = w.into_entries();
    w.get_mut("ce_s0").expect("a start state")[0][60] = sc::Owed::of(&[0x5a, 0x5a]).head_cell();
    let (from, to) = plan.digests(k);
    w.insert("t_io".to_string(), vec![statement(false, k + 1 == plan.segments.len(), &from, &to).to_vec()]);
    let witness: Vec<(String, Vec<Vec<F128>>)> = w.into_iter().collect();
    assert!(lean_vm_core::cpu::execute(program(), &witness, [F128::new(0, 0); 2]).is_err(), "a forged head at resumption chains");
}
