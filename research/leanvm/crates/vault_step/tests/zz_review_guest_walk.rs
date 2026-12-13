//! Review tests (independent soundness review of the signature-feed change in guests/bundle_seg.py): the whole
//! segment program (bs_segment: decode, log, the address's walk, bs_feed_sig) against the reference, over
//! - every bundle of tests/bundle_cases the reference accepts (the request's signature and operation in both orders,
//!   repeated fields, groups, other receipts), cut several ways, with cuts exactly at each signature's first byte and
//!   at the byte after its last;
//! - the vector's bundle with 0..=66 bytes of an unknown request field before SIG A, which moves every signature
//!   through every alignment in a cell and every count of bytes the address's stream has waiting;
//! - and the cells a run read before anything wrote them (Execution::unconstrained_reads), which must be none.
use lean_vm_core::cpu::execute;
use primitives::field::F128;
use std::sync::OnceLock;
mod bundle_cases;

use vault_step::bundle_seg_program::{program_with, segment_hints, state_digest, Plan, Segment, Streams};
use vault_step::bundle_stream::{trace_until, Op, RunKind};
use vault_step::credit_facts::Signers;
use vault_step::program::cells;
use vault_step::reference::D32;

const CREDIT: &[u8] =
    include_bytes!("../../../../../dsm_client/deterministic_state_machine/dsm/tests/vectors/economic_credit.bin");

fn signers() -> Signers {
    let f = vault_step::econ::vector_fields(CREDIT).expect("the vector");
    vault_step::econ_program::credit_vector_signers(&f).expect("the credit's signers")
}

const SEG_MAIN: &str = r#"
def main():
    w = StackBuf(6)
    hint_witness(w, "t_io")
    fi, la, i0, i1, o0, o1 = bs_segment()
    assert fi == w[0]
    assert la == w[1]
    assert i0 == w[2]
    assert i1 == w[3]
    assert o0 == w[4]
    assert o1 == w[5]
    return
"#;

fn program() -> &'static isa::Program {
    static P: OnceLock<isa::Program> = OnceLock::new();
    P.get_or_init(|| program_with(SEG_MAIN))
}

/// Segment `k` run with the reference's digests: (cycles, cells read before written), or the refusal.
fn run_segment(b: &[u8], segs: &[Segment], k: usize, fact: &D32) -> Result<(usize, usize), String> {
    let seg = &segs[k];
    let first = k == 0;
    let last = k + 1 == segs.len();
    let mut w = Streams::default();
    let din = cells(&state_digest(&seg.from));
    let dout = if last { cells(fact) } else { cells(&state_digest(&segs[k + 1].from)) };
    let one = |x: bool| F128::new(u64::from(x), 0);
    w.push("t_io", vec![one(first), one(last), din[0], din[1], dout[0], dout[1]]);
    segment_hints(b, &seg.from, &seg.steps, seg.x1, first, last, &mut w);
    execute(program(), &w.witness(), [F128::new(0, 0); 2])
        .map(|e| (e.cycles, e.unconstrained_reads.len()))
        .map_err(|e| format!("{e:?}"))
}

/// Where each signature, certificate and operation run begins and ends (bundle offsets), from the reference's trace.
fn run_edges(b: &[u8]) -> Vec<(RunKind, u64, u64)> {
    let (trace, _, _) = trace_until(b, &signers(), &|_| None);
    trace
        .iter()
        .filter_map(|(s, op)| match op {
            Op::Run { take, .. } if s.kind != RunKind::Plain => Some((s.kind, s.p, s.p + take)),
            _ => None,
        })
        .collect()
}

/// The cut sets a bundle is run under: whole; halves; fifths; every signature's first byte; the byte after every
/// signature's last; both.
fn cut_sets(b: &[u8]) -> Vec<(String, Vec<u64>)> {
    let n = b.len() as u64;
    let edges = run_edges(b);
    let sigs: Vec<&(RunKind, u64, u64)> = edges.iter().filter(|e| e.0 != RunKind::Op).collect();
    let mut starts: Vec<u64> = sigs.iter().map(|e| e.1).collect();
    let mut ends: Vec<u64> = sigs.iter().map(|e| e.2).collect();
    starts.sort_unstable();
    ends.sort_unstable();
    let mut both: Vec<u64> = starts.iter().chain(ends.iter()).copied().collect();
    both.sort_unstable();
    both.dedup();
    vec![
        ("whole".into(), vec![]),
        ("halves".into(), vec![n / 2]),
        ("fifths".into(), (1..5).map(|i| i * n / 5).collect()),
        ("signature starts".into(), starts),
        ("signature ends".into(), ends),
        ("starts and ends".into(), both),
    ]
}

/// Every segment of `b` under `cuts` runs to the reference's digests and reads no cell before it is written.
fn agree(what: &str, b: &[u8], cuts: &[u64]) -> Result<usize, String> {
    let plan = Plan::new(b, &signers(), cuts).ok_or_else(|| "the reference refuses".to_string())?;
    let fact = plan.fact.digest();
    let mut unwritten = 0;
    for k in 0..plan.segments.len() {
        let g = &plan.segments[k];
        match run_segment(b, &plan.segments, k, &fact) {
            Ok((_, u)) => unwritten += u,
            Err(e) => {
                return Err(format!(
                    "{what}: segment {k} of {} [{}, {}): {}",
                    plan.segments.len(),
                    g.from.p,
                    g.x1,
                    &e[..e.len().min(500)]
                ))
            }
        }
    }
    Ok(unwritten)
}

#[test]
fn zz_every_accepted_case_runs_in_segments_under_every_cut() {
    let mut accepted = 0;
    let mut failures: Vec<String> = Vec::new();
    let mut unwritten_total = 0;
    for (what, b) in bundle_cases::cases() {
        if Plan::new(&b, &signers(), &[]).is_none() {
            continue;
        }
        accepted += 1;
        eprintln!("accepted: {what}");
        for (name, cuts) in cut_sets(&b) {
            match agree(&format!("{what} / {name}"), &b, &cuts) {
                Ok(u) => {
                    if u != 0 {
                        failures.push(format!("{what} / {name}: {u} cells read before written"));
                    }
                    unwritten_total += u;
                }
                Err(e) => failures.push(e),
            }
        }
    }
    eprintln!("{accepted} accepted cases, each under 6 cut sets; {unwritten_total} unwritten reads; {} failures", failures.len());
    for f in &failures {
        eprintln!("FAIL {f}");
    }
    assert!(accepted >= 10, "the cases hold accepted bundles");
    assert!(failures.is_empty(), "{} failures", failures.len());
}

/// The vector's bundle, its request led by an unknown field 7 holding `k` bytes (prost skips it): every later byte
/// of the bundle moves k + 2 (or k + 3) bytes on. The request's signature and operation, the receipt and the
/// countersign are as they were, so every signature still verifies.
fn padded(b: &[u8], k: usize) -> Vec<u8> {
    use bundle_cases::{field, fields_of};
    let top = fields_of(b, 0);
    let part = |n: u32| top.iter().find(|f| f.0 == n).map(|f| b[f.2..f.3].to_vec()).expect("the part");
    let rest: Vec<u8> = top.iter().filter(|f| f.0 > 3).flat_map(|f| b[f.1..f.3].to_vec()).collect();
    let request = [field(7, &vec![0x5a; k]), part(1)].concat();
    [field(1, &request), field(2, &part(2)), field(3, &part(3)), rest].concat()
}

#[test]
fn zz_every_alignment_of_every_signature_in_the_whole_program() {
    let base = bundle_cases::bundle();
    let mut seen_r: std::collections::BTreeSet<(u32, u64)> = std::collections::BTreeSet::new();
    let mut failures: Vec<String> = Vec::new();
    for k in 0..=66usize {
        let b = padded(&base, k);
        for e in run_edges(&b) {
            if e.0 != RunKind::Op {
                // The address's stream has (32 + start) mod 64 bytes waiting (64 for 0) when the signature begins.
                seen_r.insert((vault_step::bundle_stream::run_code(e.0), (32 + e.1) % 64));
            }
        }
        let sets = cut_sets(&b);
        // Whole, fifths, and cuts at every signature's start and end.
        for (name, cuts) in [&sets[0], &sets[2], &sets[5]] {
            match agree(&format!("pad {k} / {name}"), &b, cuts) {
                Ok(0) => {}
                Ok(u) => failures.push(format!("pad {k} / {name}: {u} cells read before written")),
                Err(e) => failures.push(e),
            }
        }
    }
    for code in 1..=5u32 {
        let rs: Vec<u64> = seen_r.iter().filter(|x| x.0 == code).map(|x| x.1).collect();
        eprintln!("run code {code}: {} of 64 waiting counts seen", rs.len());
        assert_eq!(rs.len(), 64, "run code {code}: every count of waiting bytes");
    }
    for f in &failures {
        eprintln!("FAIL {f}");
    }
    assert!(failures.is_empty(), "{} failures", failures.len());
}

#[test]
fn zz_the_bundles_cells_under_every_signature_are_free() {
    // What the change states of itself, measured: with every byte of the bundle's own cells under all five
    // signatures replaced (and the checks' streams Core's valid signatures'), every segment still states the valid
    // bundle's digests. And one byte either side of a signature is not free: the byte before its first (its
    // length's last byte) and the byte after its last (the next key, or the message's end) changed in the cells,
    // each alone, and the segment is refused.
    let b = bundle_cases::bundle();
    let n = b.len() as u64;
    let edges = run_edges(&b);
    let sigs: Vec<(RunKind, u64, u64)> = edges.iter().filter(|e| e.0 != RunKind::Op).copied().collect();
    assert_eq!(sigs.len(), 5);
    let with_src_of = |segs: &[Segment], k: usize, fact: &D32, c: &[u8]| -> Result<usize, String> {
        let g = &segs[k];
        let (first, last) = (k == 0, k + 1 == segs.len());
        let mut honest = Streams::default();
        segment_hints(&b, &g.from, &g.steps, g.x1, first, last, &mut honest);
        let mut changed = Streams::default();
        segment_hints(c, &g.from, &g.steps, g.x1, first, last, &mut changed);
        let mut w = honest.into_entries();
        w.insert("bs_src".to_string(), changed.into_entries()["bs_src"].clone());
        let din = cells(&state_digest(&g.from));
        let dout = if last { cells(fact) } else { cells(&state_digest(&segs[k + 1].from)) };
        let one = |x: bool| F128::new(u64::from(x), 0);
        w.insert("t_io".to_string(), vec![vec![one(first), one(last), din[0], din[1], dout[0], dout[1]]]);
        let wit: vault_step::program::Witness = w.into_iter().collect();
        execute(program(), &wit, [F128::new(0, 0); 2]).map(|e| e.unconstrained_reads.len()).map_err(|e| format!("{e:?}"))
    };
    for cuts in [vec![], (1..5).map(|i| i * n / 5).collect::<Vec<_>>()] {
        let plan = Plan::new(&b, &signers(), &cuts).expect("the reference accepts");
        let fact = plan.fact.digest();
        let segs = &plan.segments;
        // Every byte under every signature replaced.
        let mut c = b.clone();
        for s in &sigs {
            for i in s.1..s.2 {
                c[i as usize] = 0xa5 ^ (i as u8);
            }
        }
        for k in 0..segs.len() {
            let r = with_src_of(segs, k, &fact, &c);
            assert_eq!(r, Ok(0), "cuts {}: segment {k}: the cells under the signatures replaced", cuts.len());
        }
        // One byte either side.
        for s in &sigs {
            for at in [s.1 - 1, s.2] {
                if at >= n {
                    continue;
                }
                let mut c = b.clone();
                c[at as usize] ^= 0x10;
                let k = segs.iter().position(|g| g.from.p <= at && at < g.x1).expect("its segment");
                assert!(
                    with_src_of(segs, k, &fact, &c).is_err(),
                    "cuts {}: {:?}: bundle byte {at} beside the signature changed in the cells and the same digests",
                    cuts.len(),
                    s.0
                );
            }
        }
    }
}

#[test]
fn zz_the_bytes_beside_a_signature_are_the_addresses() {
    // A byte the decode passes over (an unknown request field's), in the same cell as SIG A's first or last bytes,
    // changed in the bundle's own cells alone: the address the segment states must change, so the unchanged
    // bundle's digests are refused. At every alignment of the signature in its cell.
    use bundle_cases::{field, fields_of};
    let base = bundle_cases::bundle();
    let top = fields_of(&base, 0);
    let part = |n: u32| top.iter().find(|f| f.0 == n).map(|f| base[f.2..f.3].to_vec()).expect("the part");
    let rest: Vec<u8> = top.iter().filter(|f| f.0 > 3).flat_map(|f| base[f.1..f.3].to_vec()).collect();
    let request = part(1);
    let rf = fields_of(&request, 0);
    let sig = rf.iter().find(|f| f.0 == 5).map(|f| request[f.2..f.3].to_vec()).expect("SIG A");
    let op = rf.iter().find(|f| f.0 == 11).map(|f| request[f.2..f.3].to_vec()).expect("the operation");
    let mut alignments = std::collections::BTreeSet::new();
    for k in 1..=17usize {
        for sig_first in [true, false] {
            let r = if sig_first {
                [field(7, &vec![0x11; k]), field(5, &sig), field(7, &[0x22; 20]), field(11, &op)].concat()
            } else {
                [field(11, &op), field(7, &vec![0x11; k]), field(5, &sig), field(7, &[0x22; 20])].concat()
            };
            let b = [field(1, &r), field(2, &part(2)), field(3, &part(3)), rest.clone()].concat();
            let plan = Plan::new(&b, &signers(), &[]).expect("the reference accepts");
            let fact = plan.fact.digest();
            assert_eq!(run_segment(&b, &plan.segments, 0, &fact).map(|x| x.1), Ok(0), "pad {k}, sig first {sig_first}: the bundle runs");
            let (_, s0, s1) = *run_edges(&b).iter().find(|e| e.0 == RunKind::RequestSig).expect("SIG A");
            alignments.insert((32 + s0) % 16);
            // The junk's last byte before the signature's key and length (4 bytes), and its first after the
            // signature's end and the next key and length (2 bytes).
            for at in [s0 - 5, s1 + 2] {
                assert!(matches!(b[at as usize], 0x11 | 0x22), "pad {k}: byte {at} is junk");
                let mut c = b.clone();
                c[at as usize] ^= 0x01;
                let g = &plan.segments[0];
                let mut honest = Streams::default();
                segment_hints(&b, &g.from, &g.steps, g.x1, true, true, &mut honest);
                let mut changed = Streams::default();
                segment_hints(&c, &g.from, &g.steps, g.x1, true, true, &mut changed);
                let mut w = honest.into_entries();
                w.insert("bs_src".to_string(), changed.into_entries()["bs_src"].clone());
                let din = cells(&state_digest(&g.from));
                let dout = cells(&fact);
                let one = F128::new(1, 0);
                w.insert("t_io".to_string(), vec![vec![one, one, din[0], din[1], dout[0], dout[1]]]);
                let wit: vault_step::program::Witness = w.into_iter().collect();
                assert!(
                    execute(program(), &wit, [F128::new(0, 0); 2]).is_err(),
                    "pad {k}, sig first {sig_first}: bundle byte {at} beside SIG A [{s0}, {s1}) changed in the cells, and the unchanged bundle's fact stated"
                );
                // The changed bundle is a bundle of its own: it runs, to another fact.
                let plan_c = Plan::new(&c, &signers(), &[]).expect("the reference accepts the changed junk");
                assert_ne!(plan_c.fact.digest(), fact, "another address");
                assert_eq!(run_segment(&c, &plan_c.segments, 0, &plan_c.fact.digest()).map(|x| x.1), Ok(0));
            }
        }
    }
    assert_eq!(alignments.len(), 16, "every alignment of SIG A in its cell");
}

#[test]
fn zz_a_changed_signature_bytes_address_is_refused_in_every_segment_the_last_too() {
    // The existing test states the changed bytes' address is refused only for a segment that is not the last
    // (`if k + 1 < segs.len()`). Here for every signature in whichever segment holds it, the last included, where
    // the lie is the acceptance fact with the address of the changed bundle. (A lie in a certificate's EK step
    // address alone is not built here.)
    let b = bundle_cases::bundle();
    let n = b.len() as u64;
    let sigs: Vec<(RunKind, u64, u64)> = run_edges(&b).into_iter().filter(|e| e.0 != RunKind::Op).collect();
    let tag = vault_step::acceptance::TAG_PEER_TRANSFER_ACCEPTANCE;
    for cuts in [vec![], (1..5).map(|i| i * n / 5).collect::<Vec<_>>()] {
        let plan = Plan::new(&b, &signers(), &cuts).expect("the reference accepts");
        let segs = &plan.segments;
        for s in &sigs {
            for off in [0u64, 1, 15, 16, 30_001, 49_855 - 64, 49_855] {
                let at = s.1 + off;
                let k = segs.iter().position(|g| g.from.p <= at && at < g.x1).expect("its segment");
                let last = k + 1 == segs.len();
                let g = &segs[k];
                let mut c = b.clone();
                c[at as usize] ^= 0x40;
                let mut honest = Streams::default();
                segment_hints(&b, &g.from, &g.steps, g.x1, k == 0, last, &mut honest);
                let mut changed = Streams::default();
                segment_hints(&c, &g.from, &g.steps, g.x1, k == 0, last, &mut changed);
                let mut w = honest.into_entries();
                w.insert("bs_src".to_string(), changed.into_entries()["bs_src"].clone());
                let din = cells(&state_digest(&g.from));
                let mut lies: Vec<D32> = Vec::new();
                if last {
                    let mut f = plan.fact.clone();
                    let mut addr = vault_step::bundle_stream::Stream::tagged(tag);
                    addr.absorb(&c);
                    f.addr = addr.finalize();
                    assert_ne!(f.addr, plan.fact.addr);
                    lies.push(f.digest());
                } else {
                    let mut next = segs[k + 1].from.clone();
                    let mut addr = vault_step::bundle_stream::Stream::tagged(tag);
                    addr.absorb(&c[..g.x1 as usize]);
                    assert_ne!(addr, next.addr);
                    next.addr = addr;
                    lies.push(state_digest(&next));
                }
                let one = |x: bool| F128::new(u64::from(x), 0);
                for lie in lies {
                    let l = cells(&lie);
                    w.insert("t_io".to_string(), vec![vec![one(k == 0), one(last), din[0], din[1], l[0], l[1]]]);
                    let wit: vault_step::program::Witness = w.clone().into_iter().collect();
                    assert!(
                        execute(program(), &wit, [F128::new(0, 0); 2]).is_err(),
                        "cuts {}: {:?} byte {off} changed: the changed bytes' address stated (segment {k}, last {last})",
                        cuts.len(),
                        s.0
                    );
                }
            }
        }
    }
}
