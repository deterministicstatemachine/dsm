//! Research build: the refusal reader (`aggregation::sofi::refusal`, mark 44, `guests/sofi_refusal.py`) proven through
//! the third program's node in segments to F_refusal, the run's statement: the cell vectors' refused copy (the value
//! every busy leader holds before its link) at each cell kind, the empty value, one byte, a value of four segments, and
//! the longest value a cell holds. No signature, so the words are the same at Core's 16,830-step signature bound; each
//! proof is held at least 1,500,000 words under 2^24 committed words. A forged refusal of a value its kind's head begins
//! (Core's own values' heads) is refused by a constraint of the program: no proof.
use isa::Prover;
use lean_vm_core::StableProver;
use vault_step::sofi_refusal_program as rf;

const GATE: usize = 1 << 24;
const MARGIN: usize = 1_500_000;
const TAIL: &[u8] = b"DSM/cell-vector/refused-value";

#[test]
fn refusals_prove_to_f_refusal() {
    StableProver::init();
    let mut four = vec![0x44u8; 3 * rf::SEGMENT_BYTES as usize + 77];
    four[1] = 0x5C;
    let longest = vec![0xFFu8; vault_step::sofi_cell_program::MAX_VALUE_LEN];
    let mut rows: Vec<(String, u8, Vec<u8>)> = Vec::new();
    for kind in 0u8..6 {
        rows.push((format!("k{kind} refused copy"), kind, TAIL.to_vec()));
    }
    rows.push(("k1 empty".into(), 1, vec![]));
    rows.push(("k1 one byte 00".into(), 1, vec![0x00]));
    rows.push(("k0 four segments".into(), 0, four));
    rows.push(("k5 longest".into(), 5, longest));
    let (mut worst_all, mut mem_all) = (0, 0);
    for (name, kind, value) in &rows {
        let started = std::time::Instant::now();
        let (r, plan, out) = aggregation::sofi::refusal::<StableProver>(*kind, value).unwrap_or_else(|e| panic!("{name}: {e}"));
        let ms = started.elapsed().as_millis();
        for (claims, proof) in &out.proofs {
            assert!(proof.verify_sofi(claims), "{name} verifies");
        }
        let (mut worst, mut mem) = (0, 0);
        for (s, _) in &out.stats {
            worst = worst.max(s.total_committed);
            mem = mem.max(s.memory_used);
        }
        assert!(worst + MARGIN <= GATE, "{name}: {worst} committed words");
        let run = out.run().0.economic.expect("a run's statement");
        assert_eq!((run.device[0], run.device[16]), (1, 1), "{name}: the run is the whole read");
        assert_eq!(run.genesis, r.fact(), "{name}: the run states F_refusal");
        assert_eq!(plan.ends.len(), out.proofs.len(), "{name}: a proof a segment");
        eprintln!("RF {name:20} {} bytes proofs={} worst={worst} margin={} memory={mem} ms={ms}", value.len(), out.proofs.len(), GATE - worst);
        worst_all = worst_all.max(worst);
        mem_all = mem_all.max(mem);
    }
    eprintln!("RF worst={worst_all} margin={} memory={mem_all}", GATE - worst_all);

    // Forged refusals, the prover naming either byte: of each head a kind's values begin with, and stated at another
    // kind than the bytes read.
    for kind in 0u8..6 {
        for head in rf::HEADS[usize::from(kind)] {
            let mut v = head.to_vec();
            v.extend_from_slice(TAIL);
            let fact = rf::Refusal { kind, value_id: vault_step::fact::entry_digest(&v) }.fact();
            for d in [0, 1] {
                let out = aggregation::sofi::refusal_claimed::<StableProver>(kind, &v, fact, Some(d));
                assert!(matches!(out, Err(aggregation::AggregateError::ProvingFailed)), "kind {kind} head {head:02x?} d {d}: {:?}", out.err());
            }
        }
    }
    let r = rf::refused(0, TAIL).expect("refused");
    let out = aggregation::sofi::refusal_claimed::<StableProver>(0, TAIL, rf::Refusal { kind: 1, ..r }.fact(), None);
    assert!(matches!(out, Err(aggregation::AggregateError::ProvingFailed)), "another kind's fact: {:?}", out.err());
    assert!(aggregation::sofi::refusal::<StableProver>(0, &[0x00, 0x5C, 1]).is_err(), "the reference states no refusal of a headed value");
    eprintln!("RF forged refusals of every head, either byte named, and of another kind: refused by constraint");
}
