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

fn refused_value() -> [u8; 32] {
    fact::entry_digest(b"DSM/cell-vector/refused-value")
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
    r.members[sc::route(&r.seed, &r.counters).expect("the route")[0]].0.clone()
}

/// `r` with the leader's entries before its copy replaced by `before` (as many as it held, so every index stays), the
/// leader's ByteCommits re-rooted over its new log (a cycle-2 ByteCommit following the re-rooted cycle-1 one).
fn with_before(r: &Reading, before: Vec<Vec<u8>>) -> Reading {
    assert_eq!(before.len(), r.leader.before.len());
    let mut x = r.clone();
    x.leader.before = before;
    let copy = sc::copy_bytes(&x.namespace, &x.key, &x.value, &leader_id(&x), 0, None);
    let mut at = fact::running_hash_init(&x.namespace, &x.key);
    let digests = x.leader.before.iter().map(|e| fact::entry_digest(e)).chain([fact::entry_digest(&copy)]).chain(x.leader.after.iter().copied());
    let hashes: Vec<[u8; 32]> = digests
        .map(|d| {
            at = fact::running_hash_next(&at, &d);
            at
        })
        .collect();
    let lk = fact::leaf_key(&x.namespace, &x.key);
    let root = |o: &sc::Opening| fact::fold(&lk, fact::smt_leaf(&fact::leaf_value(o.index, &hashes[o.index as usize - 1])), &o.siblings);
    // Each later copy carries the leader's record: the later seats' ByteCommits are re-rooted over their copies too.
    let seats = sc::route(&x.seed, &x.counters).expect("the route");
    let at_copy = x.leader.before.len();
    let record = sc::Record { member_id: leader_id(&x), index: at_copy as u64 + 1, running_hash: hashes[at_copy] };
    for l in &mut x.later {
        let copy = sc::copy_bytes(&x.namespace, &x.key, &x.value, &x.members[seats[l.position]].0, l.position, Some(&record));
        let mut at = fact::running_hash_init(&x.namespace, &x.key);
        let seat: Vec<[u8; 32]> = l
            .before
            .iter()
            .copied()
            .chain([fact::entry_digest(&copy)])
            .chain(l.after.iter().copied())
            .map(|d| {
                at = fact::running_hash_next(&at, &d);
                at
            })
            .collect();
        let o = &mut l.committed;
        assert!(o.parent.is_none(), "a later seat's ByteCommit at cycle 1");
        o.commit.smt_root = fact::fold(&lk, fact::smt_leaf(&fact::leaf_value(o.index, &seat[o.index as usize - 1])), &o.siblings);
    }
    let [a, b] = &mut x.later;
    let mut first = None;
    for o in [&mut x.leader.committed, &mut a.leader_seen, &mut b.leader_seen] {
        if o.parent.is_none() {
            o.commit.smt_root = root(o);
            first = Some(o.commit.clone());
        }
    }
    for o in [&mut x.leader.committed, &mut a.leader_seen, &mut b.leader_seen] {
        if o.parent.is_some() {
            o.commit.smt_root = root(o);
            if let Some(c) = &first {
                o.parent = Some(c.clone());
            }
            o.commit.parent_digest = o.parent.as_ref().expect("a parent").digest();
        }
    }
    x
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
    ];
    for (before, classes, owed) in cases {
        let x = with_before(&r, before);
        let fin = reading(&x).expect("the reference reads it Final");
        assert_eq!(fin.refused_owed, owed.iter().map(|v| fact::entry_digest(v)).collect::<Vec<_>>(), "{classes:?}: the refusals owed");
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
