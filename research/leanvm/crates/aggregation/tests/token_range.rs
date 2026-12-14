//! Research build: the successor evidence of token moves (transfers, credits and burns of device-created tokens and of
//! ERA), built with DSM Core's producers and given Core's verdict from a receiver's kept state
//! (`research/reserve_vectors/tests/token_range_vectors.rs`, `vectors/token_range.bin`), proven through the SDK's call
//! (`aggregation::successor::prove`): the read cut where the planner says, the carried policy parsed as Core's
//! `parse_token_policy` parses it and hashed to the operation's commit in the proofs holding its bytes, each proof
//! under 2^24 committed words, the device's signature verified in the proof holding its bytes.
//!
//! - Every accepted row whose evidence moves a token (`a3`, `a4`, `a5`, `a6`, `b4`, `c3`, `d4`, `g3` as a debit's
//!   (`g3`: a key-heavy policy built with Core's producer, the evidence at the store's cap), `b2`,
//!   `b3` as a credit's own evidence): the fact the stream reference states of it, its proofs, each one's committed
//!   words (the last at Core's signature bound, 16,830 chain steps) and the margin under 2^24, and the time.
//! - Every refused row whose evidence carries a token move (`r_*` of kind `debit` or `burn`): no proof of any fact.
//!
//! The creations (`create` rows) are proven in `token_create.rs`.

use aggregation::successor::{self as succ, Of};
use isa::{Prover, Stats};
use lean_vm_core::StableProver;
use vault_step::econ;
use vault_step::spx::PK_BYTES;
use vault_step::successor_stream as stream;

type D32 = [u8; 32];
type Fields = std::collections::BTreeMap<&'static str, &'static [u8]>;

const TOKENS: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/token_range.bin");
const GATE: usize = 1 << 24;
/// Core's SPX256f bound on a signature's WOTS chain steps: 17 layers of 990.
const STEP_BOUND: u32 = 16_830;

fn fields() -> Fields {
    econ::vector_fields(TOKENS).expect("a vector of named fields")
}

fn d32(bytes: &[u8]) -> D32 {
    bytes.try_into().expect("32 bytes")
}

/// One row's evidence and register.
struct Row {
    name: String,
    kind: String,
    verdict: String,
    evidence: &'static [u8],
    genesis: D32,
    device: D32,
    key: [u8; PK_BYTES],
}

fn rows(f: &Fields) -> Vec<Row> {
    let names = std::str::from_utf8(f["rows"]).expect("row names");
    names
        .split(',')
        .map(|row| {
            let field = |name: &str| *f.get(format!("{row}_{name}").as_str()).unwrap_or_else(|| panic!("no {row}_{name}"));
            let text = |name: &str| String::from_utf8(field(name).to_vec()).expect("text");
            Row {
                name: row.to_string(),
                kind: text("kind"),
                verdict: text("verdict"),
                evidence: field("successor"),
                genesis: d32(field("genesis")),
                device: d32(field("device")),
                key: field("ak").try_into().expect("a key"),
            }
        })
        .collect()
}

/// The evidence's protobuf fields, in order: number and bytes (every field length-delimited).
fn proto(mut bytes: &[u8]) -> Vec<(u8, &[u8])> {
    let mut out = Vec::new();
    while let Some((&tag, mut rest)) = bytes.split_first() {
        assert_eq!(tag & 7, 2, "a length-delimited field");
        let (mut len, mut shift) = (0usize, 0);
        loop {
            let (&byte, after) = rest.split_first().expect("a length");
            rest = after;
            len |= usize::from(byte & 0x7F) << shift;
            shift += 7;
            if byte & 0x80 == 0 {
                break;
            }
        }
        let (value, after) = rest.split_at(len);
        out.push((tag >> 3, value));
        bytes = after;
    }
    out
}

/// The substrate signing digest the device signed: over the evidence's C and its operation's digest, whatever the
/// operation (`econ::substrate_sign_digest`), from the evidence's own fields; the signature in the evidence verifies
/// under the row's key, so whatever the guest does with the evidence, it is not for a signature that fails.
fn signed_in(r: &Row) -> D32 {
    let fields = proto(r.evidence);
    let one = |number: u8| fields.iter().find(|(n, _)| *n == number).map(|(_, v)| *v).expect("the field");
    let operation_digest = vault_step::reference::h(econ::TAG_OPERATION_DIGEST, &[one(4)]);
    let signed = econ::substrate_sign_digest(&r.genesis, &r.device, &d32(one(7)), &operation_digest);
    assert!(vault_step::spx::verifies(&r.key, &signed, one(8)), "{}: the device signed the evidence", r.name);
    signed
}

/// The committed words the prover's layout gives for `rows` and `memory` (`measure_payments::committed_of`).
fn committed_of(memory: usize, rows: [usize; 7]) -> usize {
    let l = lean_vm_core::cpu::layout_of(19, memory.next_power_of_two().trailing_zeros() as usize, rows);
    l.placements.iter().filter(|p| p.n_vars != usize::MAX).map(|p| 1usize << p.n_vars).sum()
}

/// A signature's WOTS chain steps and its digits equal to 15.
fn steps_and_d15(key: &[u8; PK_BYTES], signed: &D32, signature: &[u8]) -> (u32, u32) {
    let walk = vault_step::spx::walk(key, signed, signature);
    let (mut message, mut steps, mut d15) = (walk.fors_pk, 0, 0);
    for root in &walk.roots {
        let digits = vault_step::spx::wots_digits(&message);
        steps += digits.iter().map(|d| 15 - d).sum::<u32>();
        d15 += digits.iter().filter(|&&d| d == 15).count() as u32;
        message = *root;
    }
    (steps, d15)
}

/// The words of a proof holding one signature at Core's signature bound: every digit 0 (the most JUMP), and every
/// message digit 15 (the most MUL, 1,088 a signature), the larger (`long_successor::at_bound`).
fn at_bound(s: &Stats, steps: u32, d15: u32) -> usize {
    let pad = (STEP_BOUND - steps) as usize;
    let mut r = s.table_heights;
    r[6] += pad;
    r[4] += d15 as usize;
    r[1] -= 2 * d15 as usize;
    let jump = committed_of(s.memory_used, r);
    r[1] += 2 * 1088;
    jump.max(committed_of(s.memory_used, r))
}

/// Which fact a row's evidence is offered for: a credit's own evidence as a credit's, any other as a debit's.
fn of(r: &Row) -> Of {
    if r.kind == "credit" { Of::Credit } else { Of::Debit }
}

/// Every accepted row moving a token: its fact proven, each proof under the gate, the last at the signature bound
/// too, and the fact the facts node states the stream reference's.
#[test]
fn every_accepted_token_move_proves_its_fact() {
    StableProver::init();
    let f = fields();
    let mut proven = Vec::new();
    for r in rows(&f) {
        if !matches!(r.kind.as_str(), "debit" | "burn" | "credit") || r.verdict != "accepted" {
            continue;
        }
        let summary = stream::read(r.evidence).unwrap_or_else(|e| panic!("{}: the reference reads it: {}", r.name, e.0));
        let expected = match of(&r) {
            Of::Credit => stream::credit_successor_fact(r.evidence, &r.genesis, &r.device, &r.key),
            _ => stream::successor_fact(r.evidence, &r.genesis, &r.device, &r.key),
        }
        .unwrap_or_else(|| panic!("{}: the reference's fact", r.name));
        let signed = signed_in(&r);
        let t = std::time::Instant::now();
        let p = succ::prove::<StableProver>(r.evidence, r.key, signed, of(&r)).unwrap_or_else(|e| panic!("{}: {e}", r.name));
        let ms = t.elapsed().as_millis();
        let (steps, d15) = steps_and_d15(&r.key, &signed, stream::signature(r.evidence, &summary));
        let mut worst = 0;
        for (k, (s, pms)) in p.stats.iter().enumerate() {
            // The device's signature is verified in the proof reading the last segment: the facts node's, the last
            // proof (`successor::prove`: segments 0..n-2 as segment nodes, the facts node reading the last itself).
            let holds_signature = k + 1 == p.stats.len();
            let bound = if holds_signature { at_bound(s, steps, d15) } else { s.total_committed };
            eprintln!(
                "TOKEN {} proof {k} of {}: committed={} at_bound={bound} margin={} prove_ms={pms} rows={:?} memory={}",
                r.name,
                p.stats.len(),
                s.total_committed,
                GATE.saturating_sub(bound),
                s.table_heights,
                s.memory_used
            );
            assert!(s.total_committed < GATE, "{} proof {k}: {} committed words", r.name, s.total_committed);
            assert!(bound < GATE, "{} proof {k}: {bound} committed words at the signature bound", r.name);
            worst = worst.max(bound);
        }
        for (k, seg) in p.segments.iter().enumerate() {
            assert!(seg.1.verify_economic(&seg.0), "{}: segment {k} verifies", r.name);
        }
        assert!(p.facts.1.verify_economic(&p.facts.0), "{}: the facts node verifies", r.name);
        let stated = p.facts.0.economic.expect("a facts node's statement").network;
        assert_eq!(stated, vault_step::facts::list(&[expected]), "{}: the reference's fact", r.name);
        eprintln!(
            "TOKEN {} ({}, {} bytes): {} proofs, cuts {:?}, worst at bound {worst}, margin {}, {ms} ms in all",
            r.name,
            r.kind,
            r.evidence.len(),
            p.stats.len(),
            p.cuts,
            GATE - worst
        );
        proven.push(r.name);
    }
    assert_eq!(proven, ["a3", "a4", "a5", "a6", "b2", "b3", "b4", "c3", "d4", "g3"]);
}

/// Every refused row whose evidence carries a token move: no proof, as a debit's or as a credit's.
#[test]
fn no_refused_token_move_has_a_proof() {
    StableProver::init();
    let f = fields();
    let mut refused = Vec::new();
    for r in rows(&f) {
        if !matches!(r.kind.as_str(), "debit" | "burn") || r.verdict == "accepted" {
            continue;
        }
        assert!(r.verdict.starts_with("refused: "), "{}: {}", r.name, r.verdict);
        let signed = signed_in(&r);
        for of in [Of::Debit, Of::Credit] {
            let p = succ::prove::<StableProver>(r.evidence, r.key, signed, of);
            assert!(p.is_err(), "{}: a proof of evidence Core refused", r.name);
        }
        eprintln!("TOKEN {} refused by Core ({}), no proof", r.name, r.verdict);
        refused.push(r.name);
    }
    assert_eq!(refused.len(), 11, "{refused:?}");
}

