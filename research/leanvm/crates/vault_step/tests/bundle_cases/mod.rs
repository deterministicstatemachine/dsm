//! The acceptance bundles the reference's tests use (tests/bundle_stream.rs): Core's credit bundle and that bundle
//! changed where Core reads it, as (what, bytes) pairs, for the segment program's tests.
#![allow(dead_code)]
use vault_step::acceptance::TAG_RECEIPT_COMMIT;
use vault_step::reference::h;

const CREDIT: &[u8] =
    include_bytes!("../../../../../../dsm_client/deterministic_state_machine/dsm/tests/vectors/economic_credit.bin");

pub fn bundle() -> Vec<u8> {
    let f = vault_step::econ::vector_fields(CREDIT).expect("the vector");
    let n = (0..20).find(|i| f.get(format!("obj{i}_ns").as_str()) == Some(&&b"DSM/peer-transfer-acceptance/v1"[..])).expect("the bundle");
    f[format!("obj{n}_bytes").as_str()].to_vec()
}

pub fn varint(mut n: u64) -> Vec<u8> {
    let mut out = Vec::new();
    while n >= 0x80 {
        out.push(n as u8 | 0x80);
        n >>= 7;
    }
    out.push(n as u8);
    out
}

pub fn field(number: u32, value: &[u8]) -> Vec<u8> {
    [varint(u64::from(number) << 3 | 2), varint(value.len() as u64), value.to_vec()].concat()
}

/// The bundle's fields: (number, key start, value start, value end).
pub fn fields_of(b: &[u8], base: usize) -> Vec<(u32, usize, usize, usize)> {
    let mut out = Vec::new();
    let mut p = 0;
    while p < b.len() {
        let read = |p: &mut usize| {
            let mut v = 0u64;
            let mut s = 0;
            loop {
                let c = b[*p];
                *p += 1;
                v |= u64::from(c & 0x7F) << s;
                s += 7;
                if c < 0x80 {
                    return v;
                }
            }
        };
        let k = p;
        let key = read(&mut p);
        let len = read(&mut p) as usize;
        out.push(((key >> 3) as u32, base + k, base + p, base + p + len));
        p += len;
    }
    out
}

/// The bundle with its parts replaced: request, receipt, countersign, then the rest as it was.
fn rebuild(b: &[u8], request: &[u8], receipt: &[u8], countersign: &[u8]) -> Vec<u8> {
    let top = fields_of(b, 0);
    let rest: Vec<u8> = top.iter().filter(|f| f.0 > 3).flat_map(|f| b[f.1..f.3].to_vec()).collect();
    [field(1, request), field(2, receipt), field(3, countersign), rest].concat()
}

fn parts(b: &[u8]) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
    let top = fields_of(b, 0);
    let part = |n: u32| top.iter().find(|f| f.0 == n).map(|f| b[f.2..f.3].to_vec()).expect("the part");
    (part(1), part(2), part(3))
}

/// The countersign naming the receipt's commitment (`acceptance` checks only that it does).
fn countersign_for(countersign: &[u8], receipt: &[u8]) -> Vec<u8> {
    let committed: Vec<u8> = fields_of(receipt, 0)
        .iter()
        .filter(|f| [1, 2, 3, 4, 5, 6, 7, 10, 21, 22].contains(&f.0))
        .flat_map(|f| receipt[f.1..f.3].to_vec())
        .collect();
    let c = h(TAG_RECEIPT_COMMIT, &[&committed]);
    let cs = fields_of(countersign, 0);
    cs.iter().flat_map(|f| if f.0 == 1 { field(1, &c) } else { countersign[f.1..f.3].to_vec() }).collect()
}

fn with_receipt_field(receipt: &[u8], number: u32, value: Option<&[u8]>) -> Vec<u8> {
    let mut fs: Vec<(u32, Vec<u8>)> =
        fields_of(receipt, 0).iter().map(|f| (f.0, receipt[f.1..f.3].to_vec())).filter(|f| f.0 != number).collect();
    if let Some(v) = value {
        fs.push((number, field(number, v)));
    }
    fs.sort_by_key(|f| f.0);
    fs.into_iter().flat_map(|f| f.1).collect()
}


/// Every case: (what, bytes).
pub fn cases() -> Vec<(String, Vec<u8>)> {
    let out: std::cell::RefCell<Vec<(String, Vec<u8>)>> = std::cell::RefCell::new(Vec::new());
    let agree = |what: &str, b: &[u8]| out.borrow_mut().push((what.to_string(), b.to_vec()));
    {

    let b = bundle();
    // Every header byte of the bundle, its parts and the step writes, each flipped two ways, and bytes inside values.
    let top = fields_of(&b, 0);
    let mut at: Vec<usize> = Vec::new();
    for f in &top {
        at.extend(f.1..f.2);
        if f.0 <= 3 {
            for g in fields_of(&b[f.2..f.3], f.2) {
                at.extend(g.1..g.2);
                at.extend([g.2, g.3 - 1]);
            }
        }
    }
    at.extend([0, 1, 4, 8, 100, 49_000, 49_866, 50_080, 150_160, 150_170, 150_200, 250_000, 250_223]);
    at.sort_unstable();
    at.dedup();
    for &i in &at {
        for x in [0x01u8, 0x80] {
            let mut c = b.clone();
            c[i] ^= x;
            agree(&format!("byte {i} ^ {x:#x}"), &c);
        }
    }
    // Truncated and extended.
    agree("one byte short", &b[..b.len() - 1]);
    agree("a byte more", &[b.clone(), vec![0]].concat());
    }
    {

    let b = bundle();
    let (request, receipt, countersign) = parts(&b);
    let rf = fields_of(&request, 0);
    let sig = rf.iter().find(|f| f.0 == 5).map(|f| request[f.2..f.3].to_vec()).expect("SIG A");
    let op = rf.iter().find(|f| f.0 == 11).map(|f| request[f.2..f.3].to_vec()).expect("the operation");
    let try_request = |what: &str, r: Vec<u8>| agree(what, &rebuild(&b, &r, &receipt, &countersign));
    let key = |n: u32, w: u8| varint(u64::from(n) << 3 | u64::from(w));
    try_request("the request as it is", request.clone());
    try_request("operation first", [field(11, &op), field(5, &sig)].concat());
    try_request("a signature twice, the last kept", [field(5, &[7u8; 49_856]), field(11, &op), field(5, &sig)].concat());
    try_request("a signature twice, a bad one last", [field(5, &sig), field(11, &op), field(5, &[7u8; 10])].concat());
    try_request("an operation twice", [field(5, &sig), field(11, &[1u8; 213]), field(11, &op)].concat());
    try_request("a short operation last", [field(5, &sig), field(11, &op), field(11, &op[..200])].concat());
    try_request("unknown varint, fixed64, fixed32 and bytes", [
        key(3, 0), vec![0x96, 0x01], key(4, 1), vec![0; 8], key(6, 5), vec![0; 4], field(7, b"junk"),
        field(5, &sig), field(11, &op),
    ].concat());
    try_request("fields 13 and 14 as varints, 15 as bytes", [
        key(13, 0), vec![1], key(14, 0), vec![0x80, 0x80, 0x00], field(15, b"x"), field(5, &sig), field(11, &op),
    ].concat());
    try_request("field 13 as bytes", [field(13, b"x"), field(5, &sig), field(11, &op)].concat());
    try_request("field 5 as a varint", [key(5, 0), vec![1], field(5, &sig), field(11, &op)].concat());
    try_request("a non-minimal key and length", [
        vec![0xaa, 0x00], vec![0xc0, 0x85, 0x83, 0x00], sig.clone(), field(11, &op),
    ].concat());
    let group = |n: u32, inner: Vec<u8>| [key(n, 3), inner, key(n, 4)].concat();
    try_request("a group with nested groups and fields", [
        group(9, [key(1, 0), vec![5], group(10, field(2, b"ab")), field(5, b"not SIG A")].concat()),
        field(5, &sig), field(11, &op),
    ].concat());
    try_request("an unclosed group", [field(5, &sig), field(11, &op), key(9, 3)].concat());
    try_request("an end-group at the top", [key(9, 4), field(5, &sig), field(11, &op)].concat());
    try_request("an end-group of another number", [key(9, 3), key(8, 4), field(5, &sig), field(11, &op)].concat());
    let nest = |depth: usize, inner: Vec<u8>| (0..depth).fold(inner, |acc, i| group(20 + i as u32, acc));
    try_request("groups 99 deep with a field inside", [nest(99, key(1, 0).into_iter().chain([0]).collect()), field(5, &sig), field(11, &op)].concat());
    try_request("groups 100 deep with a field inside", [nest(100, key(1, 0).into_iter().chain([0]).collect()), field(5, &sig), field(11, &op)].concat());
    try_request("groups 100 deep, empty", [nest(100, vec![]), field(5, &sig), field(11, &op)].concat());
    try_request("groups 101 deep, empty", [nest(101, vec![]), field(5, &sig), field(11, &op)].concat());
    try_request("wire type 6", [key(9, 6), field(5, &sig), field(11, &op)].concat());
    try_request("field 0", [vec![0x02, 0x00], field(5, &sig), field(11, &op)].concat());
    try_request("a ten-byte varint whose last byte is 2", [key(3, 0), vec![0x80; 9], vec![0x02], field(5, &sig), field(11, &op)].concat());
    try_request("a ten-byte varint whose last byte is 1", [key(3, 0), vec![0x80; 9], vec![0x01], field(5, &sig), field(11, &op)].concat());
    try_request("no operation", field(5, &sig));
    try_request("no signature", field(11, &op));
    }
    {

    let b = bundle();
    let (request, receipt, countersign) = parts(&b);
    let try_writes = |what: &str, writes: Option<Vec<u8>>| {
        let r = with_receipt_field(&receipt, 22, writes.as_deref());
        agree(what, &rebuild(&b, &request, &r, &countersign_for(&countersign, &r)));
    };
    let key = |n: u32, w: u8| varint(u64::from(n) << 3 | u64::from(w));
    let defaults = vault_step::acceptance::device_defaults();
    let height = |x: usize| {
        let mut hs = [0u8; 32];
        hs[x / 8] |= 0x80 >> (x % 8);
        hs
    };
    let sib = [9u8; 32];
    let write = |leaf: Vec<u8>, hs: Option<[u8; 32]>, sibs: &[[u8; 32]]| {
        let s: Vec<u8> = sibs.concat();
        let mut w = leaf;
        if let Some(hs) = hs {
            w.extend(field(4, &hs));
        }
        if !s.is_empty() {
            w.extend(field(5, &s));
        }
        field(1, &w)
    };
    let rel = field(1, &[]);
    try_writes("the writes as they are", Some(fields_of(&receipt, 0).iter().find(|f| f.0 == 22).map(|f| receipt[f.2..f.3].to_vec()).expect("22")));
    try_writes("no writes (empty)", Some(vec![]));
    try_writes("field 22 absent", None);
    try_writes("one relationship write at 251", Some(write(rel.clone(), Some(height(251)), &[sib])));
    try_writes("two writes", Some([write(rel.clone(), Some(height(3)), &[sib]), write(rel.clone(), Some([0; 32]), &[])].concat()));
    try_writes("a sibling equal to its height's default", Some(write(rel.clone(), Some(height(7)), &[defaults[7]])));
    try_writes("a sibling missing", Some(write(rel.clone(), Some({ let mut h = height(7); h[0] |= 0x80; h }), &[sib])));
    try_writes("no height set", Some(write(rel.clone(), None, &[])));
    try_writes("a short height set", Some(field(1, &[rel.clone(), field(4, &[1u8; 31])].concat())));
    try_writes("a non-empty relationship leaf", Some(write(field(1, &[0]), Some([0; 32]), &[])));
    let witness = |receive: bool, two: Option<u64>, three: Option<u64>, paths: Vec<Vec<u8>>| {
        let mut w = field(1, &[1u8; 32]);
        if let Some(v) = two {
            w.extend([key(2, 0), varint(v)].concat());
        }
        if let Some(v) = three {
            w.extend([key(3, 0), varint(v)].concat());
        }
        w.extend(field(4, &[2u8; 32]));
        w.extend(field(5, &[3u8; 32]));
        for p in paths {
            w.extend(field(6, &p));
        }
        field(if receive { 7 } else { 6 }, &w)
    };
    let path = |hs: [u8; 32], sibs: &[[u8; 32]]| {
        let s: Vec<u8> = sibs.concat();
        [field(1, &hs), if s.is_empty() { vec![] } else { field(2, &s) }].concat()
    };
    try_writes("an offline account write", Some(write(witness(false, Some(5), Some(6), vec![path(height(4), &[sib])]), Some([0; 32]), &[])));
    try_writes("an account write with a zero field 2", Some(write(witness(false, Some(0), None, vec![]), Some([0; 32]), &[])));
    try_writes("a receive write with a zero field 2", Some(write(witness(true, Some(0), None, vec![]), Some([0; 32]), &[])));
    try_writes("a witness with a zero field 3", Some(write(witness(true, None, Some(0), vec![]), Some([0; 32]), &[])));
    try_writes("a witness with two paths", Some(write(witness(true, None, None, vec![path(height(1), &[sib]), path([0; 32], &[])]), Some([0; 32]), &[])));
    try_writes("a path with a default sibling", Some(write(witness(true, None, None, vec![path(height(1), &[defaults[1]])]), Some([0; 32]), &[])));
    try_writes("two leaves in one write", Some(field(1, &[rel.clone(), witness(false, None, None, vec![]), field(4, &[0; 32])].concat())));
    try_writes("height set before the leaf", Some(field(1, &[field(4, &[0; 32]), rel.clone()].concat())));
    try_writes("a non-minimal length in a write", Some([vec![0x0a, 0xa4, 0x00], rel.clone(), field(4, &[0; 32])].concat()));
    }
    {

    let b = bundle();
    let (request, receipt, countersign) = parts(&b);
    let try_receipt = |what: &str, r: Vec<u8>| agree(what, &rebuild(&b, &request, &r, &countersign_for(&countersign, &r)));
    try_receipt("field 10 longer", with_receipt_field(&receipt, 10, Some(&[5u8; 3000])));
    try_receipt("field 10 absent", with_receipt_field(&receipt, 10, None));
    try_receipt("field 13 present", with_receipt_field(&receipt, 13, Some(&[1u8; 40])));
    try_receipt("field 17 present", with_receipt_field(&receipt, 17, Some(&[1u8; 65_535])));
    try_receipt("field 17 too long", with_receipt_field(&receipt, 17, Some(&[1u8; 65_536])));
    try_receipt("field 9 (unknown)", with_receipt_field(&receipt, 9, Some(&[1u8; 4])));
    try_receipt("field 6 short", with_receipt_field(&receipt, 6, Some(&[1u8; 31])));
    try_receipt("field 21 absent", with_receipt_field(&receipt, 21, None));
    try_receipt("field 16 (pk_a) short", with_receipt_field(&receipt, 16, Some(&[1u8; 63])));
    let cs = fields_of(&countersign, 0);
    let with_cs = |number: u32, value: Option<&[u8]>| {
        let mut fs: Vec<(u32, Vec<u8>)> = cs.iter().map(|f| (f.0, countersign[f.1..f.3].to_vec())).filter(|f| f.0 != number).collect();
        if let Some(v) = value {
            fs.push((number, field(number, v)));
        }
        fs.sort_by_key(|f| f.0);
        fs.into_iter().flat_map(|f| f.1).collect::<Vec<u8>>()
    };
    let try_cs = |what: &str, c: Vec<u8>| agree(what, &rebuild(&b, &request, &receipt, &c));
    try_cs("countersign field 9 present", with_cs(9, Some(&[1u8; 32])));
    try_cs("countersign field 6 present", with_cs(6, Some(&[1u8; 32])));
    try_cs("countersign field 2 absent", with_cs(2, None));
    try_cs("countersign field 1 another", with_cs(1, Some(&[0u8; 32])));
    }
    out.into_inner()
}
