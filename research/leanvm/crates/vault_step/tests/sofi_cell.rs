//! The SoFi cell reader's relation (`vault_step::sofi_cell_program::reading`) against Core's own reading of every cell
//! T's and U's positions read (`reserve_vectors/vectors/sofi_cell_*.bin`, each cell with Core's `route_chain::evaluate`
//! and `completion_proof` over three sets of reads: honest, busy, preserved).
//!
//! On every cell and every set of reads: where Core reads the value Final, the relation reads it Final with Core's id
//! (the value's entry digest), the pinned set's id, the cell's key and seed, the leader's record and both later links'
//! records Core's completion proof names (when the proof's later positions are the first two holding the copy), and
//! the refusals owed: none with honest reads, the one refused copy the busy leader holds before its link. Where Core
//! reads it Preserved, the reads hold no reading. Where Core reads the cell open because the cell's recognizer refuses
//! the value (r_x_cell, r_r_cell, r_w_cell at the start cell, s_wrong_signer at the verdict cell), the relation reads
//! the storage Final: what refuses it is the value's own reader, whose id the ladder binds (named below).
//!
//! Forged reads, each refused by the relation by name: a draw stopped early or late, a dropped earlier entry at the
//! leader, an earlier copy carrying the value, a later copy at the wrong seat, an opening past the entries given or
//! before the record, another value, a broken ByteCommit chain link, a view of the leader by another seat.
use std::collections::BTreeMap;

use vault_step::econ::{Refused, vector_fields};
use vault_step::fact;
use vault_step::sofi_cell_program::{self as sc, Reading, counters, reading, route, vector_reading};

const VECTORS: [(&str, &[u8]); 3] = [
    ("keyed_trader", include_bytes!("../../../../reserve_vectors/vectors/sofi_cell_keyed_trader.bin")),
    ("release_trader", include_bytes!("../../../../reserve_vectors/vectors/sofi_cell_release_trader.bin")),
    ("keyed_trader_u", include_bytes!("../../../../reserve_vectors/vectors/sofi_cell_keyed_trader_u.bin")),
];

/// The cells Core reads open because the cell's recognizer refuses the value: the value's own reader refuses it.
const REFUSED_BY_THE_VALUES_READER: [&str; 4] =
    ["release_trader:r_x_cell_c0", "release_trader:r_r_cell_c0", "release_trader:r_w_cell_c0", "release_trader:s_wrong_signer_c0"];

fn cells(f: &BTreeMap<&str, &[u8]>) -> Vec<String> {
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

/// Core's completion proof's records, by route position.
fn proof_records(b: &[u8]) -> BTreeMap<usize, (u64, [u8; 32])> {
    let mut out = BTreeMap::new();
    let mut at = 1;
    for p in 0..b[0] as usize {
        if b[at] == 1 {
            out.insert(p, (u64::from_be_bytes(b[at + 1..at + 9].try_into().expect("8")), b[at + 9..at + 41].try_into().expect("32")));
            at += 41;
        } else {
            at += 1;
        }
    }
    out
}

fn refused_value() -> vault_step::sofi_cell_program::Owed {
    vault_step::sofi_cell_program::Owed::of(b"DSM/cell-vector/refused-value")
}

#[test]
fn every_cell_reads_as_core_reads_it() {
    let mut seen = BTreeMap::new();
    for (file, bytes) in VECTORS {
        let f = vector_fields(bytes).expect("the vector's fields");
        for cell in cells(&f) {
            let name = format!("{file}:{cell}");
            for variant in ["honest", "busy", "preserved"] {
                let core = std::str::from_utf8(f[format!("{cell}_{variant}_state").as_str()]).expect("a state");
                let r = vector_reading(&f, &cell, variant);
                if variant == "preserved" {
                    assert!(r.is_none(), "{name}: one later seat holds the copy, the reads hold no reading");
                    assert!(core == "preserved" || (core == "open" && REFUSED_BY_THE_VALUES_READER.contains(&name.as_str())), "{name}: {core}");
                    *seen.entry(core).or_insert(0) += 1;
                    continue;
                }
                match core {
                    "final" | "open" => {
                        let r = r.unwrap_or_else(|| panic!("{name} {variant}: no reading of reads Core decides"));
                        let fin = reading(&r).unwrap_or_else(|e| panic!("{name} {variant}: {e:?}"));
                        assert_eq!(fin.value_id.as_slice(), f[format!("{cell}_value_id").as_str()], "{name}");
                        assert_eq!(fin.set_id.as_slice(), f["set_id"], "{name}: the pinned set");
                        assert_eq!(fin.key.as_slice(), f[format!("{cell}_key").as_str()], "{name}");
                        assert_eq!(fin.seed.as_slice(), f[format!("{cell}_seed").as_str()], "{name}");
                        let owed = if variant == "busy" { vec![refused_value()] } else { vec![] };
                        assert_eq!(fin.refused_owed, owed, "{name} {variant}: the refusals owed");
                        if core == "final" {
                            assert_eq!(f[format!("{cell}_{variant}_id").as_str()], fin.value_id.as_slice(), "{name}: Core's id");
                            // The leader's record and the later links' records are Core's.
                            let proof = proof_records(f[format!("{cell}_{variant}_proof").as_str()]);
                            assert_eq!(proof.get(&0).map(|x| x.0), Some(r.leader.before.len() as u64 + 1), "{name} {variant}: the leader's record");
                            for l in &r.later {
                                if let Some((index, _)) = proof.get(&l.position) {
                                    assert_eq!(*index, l.before.len() as u64 + 1, "{name} {variant}: a later link's record");
                                }
                            }
                        } else {
                            assert!(REFUSED_BY_THE_VALUES_READER.contains(&name.as_str()), "{name}: Core reads it open");
                            assert!(f.get(format!("{cell}_{variant}_id").as_str()).is_none());
                        }
                        *seen.entry(core).or_insert(0) += 1;
                    }
                    other => panic!("{name} {variant}: Core's state {other}"),
                }
            }
        }
    }
    // 2 + 10 + 1 rows, 8 + 43 + 4 = 55 cells, 4 of them refused by the value's reader: honest and busy reads Final at 51
    // cells and open at 4, preserved reads Preserved at 51 and open at 4.
    assert_eq!(seen, BTreeMap::from([("final", 102), ("open", 12), ("preserved", 51)]));
}

fn honest() -> Reading {
    let f = vector_fields(VECTORS[1].1).expect("fields");
    vector_reading(&f, "r_a_wins_c0", "busy").expect("r_a_wins' start cell")
}

#[track_caller]
fn refused(r: &Reading, why: &str) {
    assert_eq!(reading(r).err().map(|Refused(e)| e), Some(why), "{why} at {}", std::panic::Location::caller());
}

#[test]
fn forged_reads_are_refused() {
    let r = honest();
    assert!(reading(&r).is_ok());
    assert_eq!(r.leader.before.len(), 3, "the busy leader holds three entries before its copy");

    // The draws.
    let mut x = r.clone();
    x.counters[0] += 1;
    refused(&x, "a draw passes over a word it accepts");
    assert!(route(&r.seed, &counters(&r.seed)).is_ok());

    // An earlier entry at the leader dropped, or swapped for a copy carrying the value.
    let mut x = r.clone();
    x.leader.before.remove(2);
    refused(&x, "a ByteCommit opens the cell past the entries given");
    let mut x = r.clone();
    x.leader.before.remove(2);
    x.leader.after.push(fact::entry_digest(b"DSM/cell-vector/refused-value"));
    refused(&x, "a cell proof does not fold to its ByteCommit");
    let mut x = r.clone();
    x.leader.before[2] = sc::copy_bytes(&r.namespace, &r.key, &r.value, &r.members[route(&r.seed, &r.counters).unwrap()[0]].0, 0, None);
    refused(&x, "an earlier copy at the leader carries the value");

    // Another value.
    let mut x = r.clone();
    x.value[0] ^= 1;
    refused(&x, "a cell proof does not fold to its ByteCommit");

    // The later links.
    let mut x = r.clone();
    x.later[0].position = x.later[1].position;
    refused(&x, "the later links are not at two later route positions");
    let mut x = r.clone();
    let (a, b) = (x.later[0].position, x.later[1].position);
    x.later[0].position = b;
    x.later[1].position = if b + 1 < sc::ROUTE_LEN { b + 1 } else { a };
    if x.later[0].position < x.later[1].position {
        refused(&x, "a ByteCommit is not the seat's");
    }
    let mut x = r.clone();
    x.later[0].after[0] = [7; 32];
    refused(&x, "a cell proof does not fold to its ByteCommit");
    let mut x = r.clone();
    x.later[1].before[0] = [7; 32];
    refused(&x, "a cell proof does not fold to its ByteCommit");
    let mut x = r.clone();
    x.later[0].after.clear();
    refused(&x, "a ByteCommit opens the cell past the entries given");
    let mut x = r.clone();
    x.later[0].leader_seen = x.later[0].committed.clone();
    refused(&x, "a seat's view of the leader is not the leader's");

    // The leader's ByteCommit chain link.
    let mut x = r.clone();
    x.leader.committed.commit.parent_digest[0] ^= 1;
    refused(&x, "a ByteCommit does not follow its member's previous one");
    let mut x = r.clone();
    x.leader.committed.index = 1;
    refused(&x, "a ByteCommit opens the cell before the entry it is used for");
}
