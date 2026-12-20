//! The refusal relation (`sofi_refusal_program`) against Core's recognizers (`sofi_refusal.bin`): every value
//! it states refused at a cell kind is one Core's recognizer for that kind refuses (each two-byte head with the cell
//! vectors' refused tail, the empty value, every one-byte value), and it states refused every probe none of the kind's
//! heads begins. Over the cells Core read for T's and U's positions (`sofi_cell_*.bin`): every value Core reads Final
//! begins with its kind's head (so no refusal of it can be stated), and every refused copy a busy leader holds before
//! its link is stated refused, over the id and head F_cell owes. A refusal is decided by the head alone: the same for
//! every value with those leading bytes.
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
                assert_eq!(r.owed, sc::Owed::of(v));
                assert_eq!(rf::refused_head(kind, &r.owed.head), Ok(()));
                stated += 1;
            }
            Err(why) => {
                assert_eq!(why, Refused("the value begins with a head the kind's recognizer reads on"), "kind {kind}");
                assert!(rf::headed(kind, v), "kind {kind}: {v:02x?} not stated, not headed");
                assert_eq!(rf::refused_head(kind, &sc::Owed::of(v).head), Err(why), "kind {kind}: {v:02x?}, its head");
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
            let stated: Vec<sc::Owed> = values.iter().map(|v| rf::refused(kind, v).expect("refused").owed).collect();
            assert_eq!(stated, owed, "{c}: each owed copy stated refused, in arrival order");
            n += 1;
        }
    }
    eprintln!("RF {n} cells: Core's values headed, every busy leader's refused copy stated refused");
}

/// The head cell's bytes: the leading bytes, zero past them, their count at byte 2, zeros; the byte the honest prover
/// names.
#[test]
fn head_cells_and_named_bytes() {
    let o = |v: &[u8]| sc::Owed::of(v).head_bytes();
    let mut want = [0u8; 16];
    assert_eq!(o(&[]), want);
    want[0] = 0x0A;
    want[2] = 1;
    assert_eq!(o(&[0x0A]), want);
    want[1] = 0x7A;
    want[2] = 2;
    assert_eq!(o(&[0x0A, 0x7A, 0x33]), want);
    assert_eq!(sc::Owed::of(&[0x0A, 0x7A, 0x33]).head, vec![0x0A, 0x7A]);
    assert_eq!((rf::named_byte(&[0x00, 0x5D]), rf::named_byte(&[0x44, 0x5C])), (1, 0));
    assert_eq!(rf::refused_head(1, &[0x00, 0x7A, 0x01]), Err(Refused("a head is at most two bytes")));
    assert_eq!(rf::refused_head(6, &[]), Err(Refused("no cell kind the ladder reads")));
}
