//! The refusal reader's relation (`sofi_refusal_program`) against Core's recognizers (`sofi_refusal.bin`): every value
//! it states refused at a cell kind is one Core's recognizer for that kind refuses (each two-byte head with the cell
//! vectors' refused tail, the empty value, every one-byte value), and it states refused every probe none of the kind's
//! heads begins. Over the cells Core read for T's and U's positions (`sofi_cell_*.bin`): every value Core reads Final
//! begins with its kind's head (so no refusal of it can be stated), and every refused copy a busy leader holds before
//! its link is stated refused, over the id F_cell owes.
use vault_step::econ::{Refused, vector_fields};
use vault_step::sofi_cell_program as sc;
use vault_step::sofi_ladder_program as ld;
use vault_step::sofi_refusal_program as rf;

const REFUSALS: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_refusal.bin");
const CELLS: [&[u8]; 3] = [
    include_bytes!("../../../../reserve_vectors/vectors/sofi_cell_keyed_trader.bin"),
    include_bytes!("../../../../reserve_vectors/vectors/sofi_cell_release_trader.bin"),
    include_bytes!("../../../../reserve_vectors/vectors/sofi_cell_keyed_trader_u.bin"),
];
const TAIL: &[u8] = b"DSM/cell-vector/refused-value";

fn bit(b: &[u8], i: usize) -> bool {
    b[i / 8] >> (i % 8) & 1 == 1
}

#[test]
fn every_refusal_stated_is_cores() {
    let f = vector_fields(REFUSALS).expect("the refusal vector");
    for kind in 0u8..6 {
        let (heads, short) = (f[format!("k{kind}_heads").as_str()], f[format!("k{kind}_short").as_str()]);
        let (mut stated, mut limit) = (0, 0);
        let mut check = |v: &[u8], core_takes: bool| match rf::refused(kind, v) {
            Ok(r) => {
                assert!(!core_takes, "kind {kind}: {v:02x?} stated refused, Core takes it");
                assert_eq!(r.value_id, vault_step::fact::entry_digest(v));
                stated += 1;
            }
            Err(why) => {
                assert_eq!(why, Refused("the value begins with a head the kind's recognizer reads on"), "kind {kind}");
                assert!(rf::headed(kind, v), "kind {kind}: {v:02x?} not stated, not headed");
                limit += 1;
            }
        };
        for h in 0..=u16::MAX {
            let mut v = h.to_be_bytes().to_vec();
            v.extend_from_slice(TAIL);
            check(&v, bit(heads, usize::from(h)));
        }
        check(&[], bit(short, 0));
        for b in 0..=u8::MAX {
            check(&[b], bit(short, 1 + usize::from(b)));
        }
        assert!(f[format!("k{kind}_tail").as_str()].starts_with(b"refused: "), "kind {kind}: Core refuses the cell vectors' refused value");
        assert!(rf::refused(kind, TAIL).is_ok(), "kind {kind}: the cell vectors' refused value is stated refused");
        // Headed probes Core refuses too (their tails are no object): the reader states none of them (a liveness limit).
        let want_limit = rf::HEADS[usize::from(kind)].iter().map(|h| if h.len() == 1 { 256 + 1 } else { 1 }).sum::<usize>();
        assert_eq!(limit, want_limit, "kind {kind}: the headed probes");
        assert_eq!(stated + limit, 65536 + 257, "kind {kind}: every probe");
        eprintln!("RF kind {kind}: {stated} probes stated refused (Core refuses each), {limit} headed probes not stated");
    }
    assert!(rf::refused(6, TAIL).is_err(), "no seventh kind");
}

#[test]
fn cells_core_reads_are_headed_and_busy_copies_refused() {
    let mut n = 0;
    for b in CELLS {
        let f = vector_fields(b).expect("a cell vector");
        let names: Vec<String> = f
            .iter()
            .filter_map(|(k, v)| k.strip_suffix("_cells").map(|row| (row, u32::from_be_bytes((*v).try_into().expect("a count")))))
            .flat_map(|(row, n)| (0..n).map(move |c| format!("{row}_c{c}")))
            .collect();
        for c in &names {
            let c = c.as_str();
            let honest = sc::vector_reading(&f, c, "honest").expect("an honest reading");
            let kind = ld::cell_kind(&honest.namespace).expect("a kind the ladder reads");
            assert!(rf::headed(kind, &honest.value), "{c}: the value Core reads Final begins with its kind's head");
            assert!(rf::refused(kind, &honest.value).is_err(), "{c}: no refusal of Core's value");
            let busy = sc::vector_reading(&f, c, "busy").expect("a busy reading");
            let owed = sc::reading(&busy).expect("Final").refused_owed;
            let values = rf::owed_values(&busy).expect("the route");
            let stated: Vec<[u8; 32]> = values.iter().map(|v| rf::refused(kind, v).expect("refused").value_id).collect();
            assert_eq!(stated, owed, "{c}: each owed id stated refused, in arrival order");
            n += 1;
        }
    }
    eprintln!("RF {n} cells: Core's values headed, every busy leader's refused copy stated refused");
}

// ── the program (`guests/sofi_refusal.py`) ──────────────────────────────────────────────────────────────────────

const SEG_MAIN: &str = r#"
def main():
    w = HeapBuf(8)
    o = HeapBuf(8)
    hint_witness(w[0:8], "t_io")
    o[1] = 44
    fi, la, i0, i1, o0, o1 = rf_segment()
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

fn seg_program() -> &'static isa::Program {
    static P: std::sync::OnceLock<isa::Program> = std::sync::OnceLock::new();
    P.get_or_init(|| rf::program_with(SEG_MAIN))
}

#[derive(Debug)]
enum NoRun {
    Constraint(String),
    Other(String),
}

fn run_segment(value: &[u8], plan: &rf::Plan, k: usize, d: Option<u64>, io: [primitives::field::F128; 8]) -> Result<(usize, usize), NoRun> {
    let mut w = rf::Streams::default();
    plan.hints(value, k, d, &mut w);
    let mut w = w.into_entries();
    w.insert("t_io".to_string(), vec![io.to_vec()]);
    let witness: Vec<(String, Vec<Vec<primitives::field::F128>>)> = w.into_iter().collect();
    let run = lean_vm_core::cpu::execute(seg_program(), &witness, [primitives::field::F128::new(0, 0); 2]).map_err(|e| match e.fault {
        lean_vm_core::cpu::Fault::Witness(_) => NoRun::Other(format!("{e}")),
        _ => NoRun::Constraint(format!("{e}")),
    })?;
    if !run.unconstrained_reads.is_empty() {
        return Err(NoRun::Other(format!("{} cells read before anything wrote them", run.unconstrained_reads.len())));
    }
    Ok((run.cycles, run.mem_used))
}

/// Every segment of `value`'s plan at `kind`, the last stating `fact`: the worst cycles and memory, or the first
/// segment that does not run.
fn run_plan(kind: u8, value: &[u8], fact: &[u8; 32], d: Option<u64>) -> Result<(usize, usize, usize), (usize, NoRun)> {
    let plan = rf::Plan::planned(kind, value);
    let (mut cy, mut mem) = (0, 0);
    for k in 0..plan.ends.len() {
        let (from, to) = plan.digests(value, k, fact);
        let io = rf::statement_cells(k == 0, k + 1 == plan.ends.len(), &from, &to);
        let (c, m) = run_segment(value, &plan, k, d, io).map_err(|n| (k, n))?;
        cy = cy.max(c);
        mem = mem.max(m);
    }
    Ok((plan.ends.len(), cy, mem))
}

fn forged(kind: u8, value: &[u8]) -> rf::Refusal {
    rf::Refusal { kind, value_id: vault_step::fact::entry_digest(value) }
}

#[test]
fn refusals_prove_and_forged_refusals_do_not() {
    // Every value the reference states refused runs to its F_refusal: the cell vectors' refused copy at each kind, the
    // empty value, one byte, a value past three segments, Core's largest.
    let mut big = vec![0x44u8; 3 * rf::SEGMENT_BYTES as usize + 77];
    big[1] = 0x5C;
    let maxv = vec![0xFFu8; vault_step::sofi_cell_program::MAX_VALUE_LEN];
    for kind in 0u8..6 {
        let values: Vec<(&str, Vec<u8>)> = vec![
            ("tail", TAIL.to_vec()),
            ("empty", vec![]),
            ("one", vec![0x00]),
            ("00 5D", vec![0x00, 0x5D, 1, 2, 3]),
            ("big", big.clone()),
        ];
        for (name, v) in values {
            let r = rf::refused(kind, &v).expect("stated refused");
            let (n, cy, mem) = run_plan(kind, &v, &r.fact(), None).unwrap_or_else(|(k, e)| panic!("kind {kind} {name}: segment {k}: {e:?}"));
            eprintln!("RFG kind {kind} {name:6} {} bytes: {n} segments, worst {cy} cycles, memory {mem}", v.len());
        }
    }
    let r = rf::refused(5, &maxv).expect("stated refused");
    let (n, cy, mem) = run_plan(5, &maxv, &r.fact(), None).expect("Core's largest value runs");
    eprintln!("RFG kind 5 max    {} bytes: {n} segments, worst {cy} cycles, memory {mem}", maxv.len());

    // A forged refusal of a value its kind's head begins (Core's honest values, the bare heads): refused by a
    // constraint, whichever byte the prover names.
    for b in CELLS {
        let f = vector_fields(b).expect("a cell vector");
        let row = f.keys().find_map(|k| k.strip_suffix("_cells")).expect("a row");
        let n = u32::from_be_bytes(f[format!("{row}_cells").as_str()].try_into().expect("a count"));
        for c in 0..n {
            let honest = sc::vector_reading(&f, &format!("{row}_c{c}"), "honest").expect("an honest reading");
            let kind = ld::cell_kind(&honest.namespace).expect("a kind");
            if honest.value.len() > 2 * rf::SEGMENT_BYTES as usize {
                continue;
            }
            for d in [0, 1] {
                match run_plan(kind, &honest.value, &forged(kind, &honest.value).fact(), Some(d)) {
                    Err((0, NoRun::Constraint(_))) => {}
                    other => panic!("{row}_c{c}: a forged refusal of Core's value (d {d}): {other:?}"),
                }
            }
        }
    }
    for kind in 0u8..6 {
        for head in rf::HEADS[usize::from(kind)] {
            let mut v = head.to_vec();
            v.extend_from_slice(TAIL);
            for d in [0, 1] {
                match run_plan(kind, &v, &forged(kind, &v).fact(), Some(d)) {
                    Err((0, NoRun::Constraint(_))) => {}
                    other => panic!("kind {kind} head {head:02x?} (d {d}): {other:?}"),
                }
            }
        }
    }
    // The root's one byte 0A.
    match run_plan(1, &[0x0A], &forged(1, &[0x0A]).fact(), None) {
        Err((0, NoRun::Constraint(_))) => {}
        other => panic!("the root's 0A: {other:?}"),
    }
    // A refusal stated at another kind or over another id than the bytes read: refused at the statement.
    let r = rf::refused(0, TAIL).expect("refused");
    match run_plan(0, TAIL, &rf::Refusal { kind: 1, ..r.clone() }.fact(), None) {
        Err((0, NoRun::Constraint(_))) => {}
        other => panic!("another kind's fact: {other:?}"),
    }
    match run_plan(0, TAIL, &rf::Refusal { value_id: [7; 32], ..r }.fact(), None) {
        Err((0, NoRun::Constraint(_))) => {}
        other => panic!("another id's fact: {other:?}"),
    }
}
