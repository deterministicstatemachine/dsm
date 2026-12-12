//! The receipt's step writes against Core's decode: prost's `StepWriteSet` decode, each write through Core's
//! `ReceiptWrite::from_proto` checks (mirrored here on prost's values: a leaf named, the offline witnesses' 32-byte
//! digests, every path by `smt_path::decode::<DeviceSmtHashes>`), and the re-encoding equal to the bytes. On random
//! write sets, canonical and mutated, the reference accepts exactly the bytes Core accepts.

use prost::Message;
use rand::{Rng, SeedableRng, rngs::StdRng};
use vault_step::acceptance::{device_defaults, step_writes};

#[derive(Clone, PartialEq, Message)]
struct StepWriteSet {
    #[prost(message, repeated, tag = "1")]
    writes: Vec<StepWrite>,
}
#[derive(Clone, PartialEq, Message)]
struct StepWrite {
    #[prost(bytes = "vec", tag = "4")]
    path_heights: Vec<u8>,
    #[prost(bytes = "vec", tag = "5")]
    path_siblings: Vec<u8>,
    #[prost(oneof = "Leaf", tags = "1, 6, 7")]
    leaf: Option<Leaf>,
}
#[derive(Clone, PartialEq, prost::Oneof)]
enum Leaf {
    #[prost(message, tag = "1")]
    Relationship(Relationship),
    #[prost(message, tag = "6")]
    OfflineAccount(Account),
    #[prost(message, tag = "7")]
    OfflineReceive(Receive),
}
#[derive(Clone, PartialEq, Message)]
struct Relationship {}
#[derive(Clone, PartialEq, Message)]
struct Account {
    #[prost(bytes = "vec", tag = "1")]
    pre_account_root: Vec<u8>,
    #[prost(uint64, tag = "2")]
    pre_allocation: u64,
    #[prost(uint64, tag = "3")]
    pre_counter: u64,
    #[prost(bytes = "vec", tag = "4")]
    pre_frontier: Vec<u8>,
    #[prost(bytes = "vec", tag = "5")]
    next_frontier: Vec<u8>,
    #[prost(message, repeated, tag = "6")]
    account_paths: Vec<SmtPath>,
}
#[derive(Clone, PartialEq, Message)]
struct Receive {
    #[prost(bytes = "vec", tag = "1")]
    pre_account_root: Vec<u8>,
    #[prost(uint64, optional, tag = "2")]
    pre_received: Option<u64>,
    #[prost(uint64, tag = "3")]
    pre_counter: u64,
    #[prost(bytes = "vec", tag = "4")]
    pre_frontier: Vec<u8>,
    #[prost(bytes = "vec", tag = "5")]
    next_frontier: Vec<u8>,
    #[prost(message, repeated, tag = "6")]
    account_paths: Vec<SmtPath>,
}
#[derive(Clone, PartialEq, Message)]
struct SmtPath {
    #[prost(bytes = "vec", tag = "1")]
    heights: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    siblings: Vec<u8>,
}

/// `smt_path::decode::<DeviceSmtHashes>`, mirrored.
fn path_ok(heights: &[u8], siblings: &[u8], d: &[[u8; 32]]) -> bool {
    if heights.len() != 32 {
        return false;
    }
    let named: Vec<usize> = (0..256).filter(|&h| heights[h / 8] >> (7 - h % 8) & 1 == 1).collect();
    siblings.len() % 32 == 0
        && siblings.len() / 32 == named.len()
        && named.iter().zip(siblings.chunks(32)).all(|(h, s)| s != d[*h])
}

/// Core: prost decode, `from_proto` on each write, re-encoding equal.
fn core_accepts(bytes: &[u8], d: &[[u8; 32]]) -> bool {
    let Ok(set) = StepWriteSet::decode(bytes) else { return false };
    let paths_ok = |ps: &[SmtPath]| ps.iter().all(|p| path_ok(&p.heights, &p.siblings, d));
    let writes_ok = set.writes.iter().all(|w| {
        let leaf_ok = match &w.leaf {
            None => false,
            Some(Leaf::Relationship(_)) => true,
            Some(Leaf::OfflineAccount(a)) => {
                paths_ok(&a.account_paths)
                    && [&a.pre_account_root, &a.pre_frontier, &a.next_frontier].iter().all(|b| b.len() == 32)
            }
            Some(Leaf::OfflineReceive(a)) => {
                [&a.pre_account_root, &a.pre_frontier, &a.next_frontier].iter().all(|b| b.len() == 32)
                    && paths_ok(&a.account_paths)
            }
        };
        leaf_ok && path_ok(&w.path_heights, &w.path_siblings, d)
    });
    writes_ok && set.encode_to_vec() == bytes
}

fn digest(r: &mut StdRng) -> Vec<u8> {
    let n = if r.random_ratio(1, 12) { r.random_range(0..40) } else { 32 };
    (0..n).map(|_| r.random()).collect()
}

fn path(r: &mut StdRng, d: &[[u8; 32]]) -> (Vec<u8>, Vec<u8>) {
    let mut heights = vec![0u8; if r.random_ratio(1, 15) { 31 } else { 32 }];
    let mut siblings = Vec::new();
    for h in 0..256 {
        if r.random_ratio(1, 30) && h / 8 < heights.len() {
            heights[h / 8] |= 0x80 >> (h % 8);
            if r.random_ratio(1, 20) {
                siblings.extend_from_slice(&d[h]);
            } else {
                siblings.extend((0..32).map(|_| r.random::<u8>()));
            }
        }
    }
    if r.random_ratio(1, 20) {
        siblings.extend((0..32).map(|_| r.random::<u8>()));
    }
    (heights, siblings)
}

fn paths(r: &mut StdRng, d: &[[u8; 32]]) -> Vec<SmtPath> {
    (0..r.random_range(0..3))
        .map(|_| {
            let (heights, siblings) = path(r, d);
            SmtPath { heights, siblings }
        })
        .collect()
}

fn write(r: &mut StdRng, d: &[[u8; 32]]) -> StepWrite {
    let (path_heights, path_siblings) = path(r, d);
    let leaf = match r.random_range(0..8) {
        0 => None,
        1 | 2 => Some(Leaf::OfflineAccount(Account {
            pre_account_root: digest(r),
            pre_allocation: if r.random() { 0 } else { r.random() },
            pre_counter: if r.random() { 0 } else { r.random() },
            pre_frontier: digest(r),
            next_frontier: digest(r),
            account_paths: paths(r, d),
        })),
        3 | 4 => Some(Leaf::OfflineReceive(Receive {
            pre_account_root: digest(r),
            pre_received: match r.random_range(0..3) {
                0 => None,
                1 => Some(0),
                _ => Some(r.random()),
            },
            pre_counter: r.random(),
            pre_frontier: digest(r),
            next_frontier: digest(r),
            account_paths: paths(r, d),
        })),
        _ => Some(Leaf::Relationship(Relationship {})),
    };
    StepWrite { path_heights, path_siblings, leaf }
}

#[test]
fn step_writes_decode_as_core_decodes_them() {
    let d: Vec<[u8; 32]> = device_defaults();
    let mut r = StdRng::seed_from_u64(0x57E9);
    let (mut accepted, mut refused) = (0, 0);
    for _ in 0..60_000 {
        let set = StepWriteSet { writes: (0..r.random_range(0..4)).map(|_| write(&mut r, &d)).collect() };
        let mut bytes = set.encode_to_vec();
        match r.random_range(0..12) {
            0 if !bytes.is_empty() => {
                let at = r.random_range(0..bytes.len());
                bytes[at] = r.random();
            }
            1 if !bytes.is_empty() => {
                let cut = r.random_range(0..bytes.len());
                bytes.truncate(cut);
            }
            2 => bytes.extend_from_slice(&[0x0A, 0x00]),
            3 if bytes.len() > 4 => {
                // A field written twice, or a non-minimal length: re-encoding differs.
                let copy = bytes.clone();
                bytes.extend_from_slice(&copy[..copy.len().min(40)]);
            }
            _ => {}
        }
        let core = core_accepts(&bytes, &d);
        assert_eq!(step_writes(&bytes).is_ok(), core, "bytes {bytes:02x?}");
        if core { accepted += 1 } else { refused += 1 }
    }
    assert!(accepted > 2_000 && refused > 2_000, "both outcomes: {accepted} accepted, {refused} refused");
}
