//! The transfer request decode against prost, the decoder Core uses (`OnlineTransferRequest::decode`): on random
//! encodings (fields in any order, repeats, unknown fields of every wire type, nested groups, non-minimal varints,
//! truncations, bad wire types and keys) both accept the same bytes and give the same SIG A and operation.

use rand::{Rng, SeedableRng, rngs::StdRng};
use vault_step::acceptance::request;

#[derive(Clone, PartialEq, prost::Message)]
struct OnlineTransferRequest {
    #[prost(bytes = "vec", tag = "5")]
    signature: Vec<u8>,
    #[prost(bytes = "vec", tag = "11")]
    canonical_operation_bytes: Vec<u8>,
    #[prost(uint64, tag = "13")]
    sender_economic_position: u64,
    #[prost(uint32, tag = "14")]
    sender_debit_mutation_index: u32,
    #[prost(bytes = "vec", tag = "15")]
    transfer_terms: Vec<u8>,
}

fn varint(out: &mut Vec<u8>, mut v: u64, r: &mut StdRng) {
    loop {
        if v < 0x80 {
            // Sometimes non-minimal: pad with continuation bytes and a zero, up to ten bytes in all.
            if r.random_ratio(1, 6) && out.len() < usize::MAX {
                out.push(v as u8 | 0x80);
                out.push(0);
            } else {
                out.push(v as u8);
            }
            return;
        }
        out.push((v as u8 & 0x7F) | 0x80);
        v >>= 7;
    }
}

fn key(out: &mut Vec<u8>, number: u32, wire: u8, r: &mut StdRng) {
    varint(out, (u64::from(number) << 3) | u64::from(wire), r);
}

const NAMED: [u32; 5] = [5, 11, 13, 14, 15];

fn field(out: &mut Vec<u8>, r: &mut StdRng, depth: u32) {
    let number = if r.random_ratio(2, 3) { NAMED[r.random_range(0..5)] } else { r.random_range(1..40) };
    let wire = match r.random_range(0..20) {
        0 => r.random_range(0..8) as u8,
        _ if matches!(number, 5 | 11 | 15) => 2,
        _ if matches!(number, 13 | 14) => 0,
        _ => [0u8, 1, 2, 3, 5][r.random_range(0..5)],
    };
    key(out, number, wire, r);
    match wire {
        0 => varint(out, r.random::<u64>() >> r.random_range(0..64), r),
        1 => out.extend((0..8).map(|_| r.random::<u8>())),
        5 => out.extend((0..4).map(|_| r.random::<u8>())),
        2 => {
            let n = r.random_range(0..40);
            varint(out, n, r);
            out.extend((0..n).map(|_| r.random::<u8>()));
        }
        3 if depth < 3 => {
            for _ in 0..r.random_range(0..3) {
                field(out, r, depth + 1);
            }
            let end = if r.random_ratio(1, 8) { number + 1 } else { number };
            key(out, end, 4, r);
        }
        _ => {}
    }
}

fn outcome(bytes: &[u8]) -> (Option<(Vec<u8>, Vec<u8>)>, Option<(Vec<u8>, Vec<u8>)>) {
    let ours = request(bytes).ok().map(|(s, o)| (s.to_vec(), o.to_vec()));
    let core = <OnlineTransferRequest as prost::Message>::decode(bytes)
        .ok()
        .map(|m| (m.signature, m.canonical_operation_bytes));
    (ours, core)
}

#[test]
fn the_request_decodes_as_prost_decodes_it() {
    let mut r = StdRng::seed_from_u64(0x5A11);
    let (mut accepted, mut refused) = (0, 0);
    for _ in 0..200_000 {
        let mut bytes = Vec::new();
        for _ in 0..r.random_range(0..7) {
            field(&mut bytes, &mut r, 0);
        }
        match r.random_range(0..10) {
            0 if !bytes.is_empty() => {
                let cut = r.random_range(0..bytes.len());
                bytes.truncate(cut);
            }
            1 if !bytes.is_empty() => {
                let at = r.random_range(0..bytes.len());
                bytes[at] = r.random();
            }
            _ => {}
        }
        let (ours, core) = outcome(&bytes);
        assert_eq!(ours, core, "bytes {bytes:02x?}");
        if core.is_some() { accepted += 1 } else { refused += 1 }
    }
    assert!(accepted > 10_000 && refused > 10_000, "both outcomes exercised: {accepted} accepted, {refused} refused");
}

#[test]
fn edge_encodings_decode_as_prost_decodes_them() {
    let cases: Vec<Vec<u8>> = vec![
        vec![],
        vec![0x2A, 0x01, 0x07, 0x2A, 0x01, 0x08],                     // field 5 twice: the last
        vec![0x5A, 0x00],                                             // field 11 empty
        vec![0x28, 0x01],                                             // field 5 as a varint
        vec![0x68, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01], // ten-byte varint, last 1
        vec![0x68, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x02], // ten-byte varint, last 2
        vec![0x68, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00], // eleven bytes
        vec![0x80, 0x80, 0x80, 0x80, 0x10, 0x00],                     // key above u32::MAX
        vec![0x00],                                                   // field number 0
        vec![0x0E],                                                   // wire type 6
        vec![0x0C],                                                   // a lone end group
        vec![0x0B, 0x0C],                                             // empty group 1
        vec![0x0B, 0x14],                                             // group 1 closed by group 2
        (0..101).flat_map(|_| [0x0B]).chain((0..101).flat_map(|_| [0x0C])).collect(), // 101 nested groups
        (0..100).flat_map(|_| [0x0B]).chain((0..100).flat_map(|_| [0x0C])).collect(), // 100 nested groups
        (0..99).flat_map(|_| [0x0B]).chain((0..99).flat_map(|_| [0x0C])).collect(),   // 99 nested groups
        vec![0x5A, 0x05, 1, 2],                                       // a length past the end
        vec![0x09, 1, 2, 3, 4, 5, 6, 7],                              // fixed64 one short
    ];
    for bytes in cases {
        let (ours, core) = outcome(&bytes);
        assert_eq!(ours, core, "bytes {bytes:02x?}");
    }
}
