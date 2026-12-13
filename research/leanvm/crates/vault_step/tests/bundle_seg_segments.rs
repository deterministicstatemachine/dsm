//! The bundle segment program's segments (`guests/bundle_seg.py`, bs_segment): the bundle cut into segments, each
//! proof's work run from the digest of the state the previous one ended at, the last stating the acceptance fact
//! the reference states (credit_facts::AcceptanceFact::digest), the address and the receipt's commitment taken over
//! exactly the bundle's bytes, each of its five signatures verified in the segment holding its bytes.
use lean_vm_core::cpu::execute;
use primitives::field::F128;
use std::sync::OnceLock;

use vault_step::bundle_seg_program::{program_with, segment_hints, state_digest, Plan, Segment, Streams};
use vault_step::bundle_stream::{trace_until, RunKind};
use vault_step::credit_facts::Signers;
use vault_step::program::cells;
use vault_step::reference::D32;

const CREDIT: &[u8] =
    include_bytes!("../../../../../dsm_client/deterministic_state_machine/dsm/tests/vectors/economic_credit.bin");

fn signers() -> Signers {
    let f = vault_step::econ::vector_fields(CREDIT).expect("the vector");
    vault_step::econ_program::credit_vector_signers(&f).expect("the credit's signers")
}

fn bundle() -> Vec<u8> {
    let f = vault_step::econ::vector_fields(CREDIT).expect("the vector");
    let n = (0..20).find(|i| f.get(format!("obj{i}_ns").as_str()) == Some(&&b"DSM/peer-transfer-acceptance/v1"[..])).expect("the bundle");
    f[format!("obj{n}_bytes").as_str()].to_vec()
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

/// The bundle cut near the bundle offsets `cuts` (plain runs exactly there, anything else at the first boundary after
/// where a segment may end), and the reference's acceptance fact.
fn segments(b: &[u8], cuts: &[u64]) -> (Vec<Segment>, D32) {
    let plan = Plan::new(b, &signers(), cuts).expect("the reference accepts");
    let fact = plan.fact.digest();
    (plan.segments, fact)
}

/// Segment `k` run: Ok(cycles), or the program's refusal. `io` overrides what the test asserts it answers.
fn run_segment(b: &[u8], segs: &[Segment], k: usize, fact: &D32, io: Option<[F128; 6]>) -> Result<u64, String> {
    let seg = &segs[k];
    let first = k == 0;
    let last = k + 1 == segs.len();
    let mut w = Streams::default();
    let din = cells(&state_digest(&seg.from));
    let dout = if last { cells(fact) } else { cells(&state_digest(&segs[k + 1].from)) };
    let one = |x: bool| F128::new(u64::from(x), 0);
    let want = io.unwrap_or([one(first), one(last), din[0], din[1], dout[0], dout[1]]);
    w.push("t_io", want.to_vec());
    segment_hints(b, &seg.from, &seg.steps, seg.x1, first, last, &mut w);
    execute(program(), &w.witness(), [F128::new(0, 0); 2]).map(|e| e.cycles as u64).map_err(|e| format!("{e:?}"))
}

#[test]
fn the_bundle_in_segments_states_the_acceptance_fact() {
    let b = bundle();
    let n = b.len() as u64;
    // Whole; halves; eighths; and fifths, each segment then holding one signature (a cut inside a signature moves to
    // its end).
    for cuts in [vec![], vec![n / 2], (1..8).map(|i| i * n / 8).collect::<Vec<_>>(), (1..5).map(|i| i * n / 5).collect()] {
        let (segs, fact) = segments(&b, &cuts);
        let mut total = 0;
        for k in 0..segs.len() {
            match run_segment(&b, &segs, k, &fact, None) {
                Ok(c) => {
                    eprintln!("cuts {:?}: segment {k} [{}, {}) {} steps, {c} cycles", cuts.len(), segs[k].from.p, segs[k].x1, segs[k].steps.len());
                    total += c;
                }
                Err(e) => panic!("cuts {cuts:?}, segment {k}: {}", &e[..e.len().min(600)]),
            }
        }
        eprintln!("{} segments: {total} cycles", segs.len());
    }
}

#[test]
fn another_digest_or_fact_is_refused() {
    let b = bundle();
    let n = b.len() as u64;
    let (segs, fact) = segments(&b, &[n / 3, 2 * n / 3]);
    let one = F128::new(1, 0);
    for k in 0..segs.len() {
        let first = k == 0;
        let last = k + 1 == segs.len();
        let din = cells(&state_digest(&segs[k].from));
        let dout = if last { cells(&fact) } else { cells(&state_digest(&segs[k + 1].from)) };
        let honest = [F128::new(u64::from(first), 0), F128::new(u64::from(last), 0), din[0], din[1], dout[0], dout[1]];
        for at in 0..6 {
            let mut lie = honest;
            lie[at] = lie[at] + one;
            assert!(run_segment(&b, &segs, k, &fact, Some(lie)).is_err(), "segment {k}: a lie at {at} taken");
        }
    }
}

#[test]
fn a_changed_signature_byte_is_refused() {
    // A changed byte of each signature, in the segment holding it. With the check's streams of the changed bytes, the
    // check fails. With the streams of Core's valid signature, the segment states the valid bundle's digest, whatever
    // the bundle's own cells hold under the signature: the address takes a signature's bytes from the cells its check
    // wrote, so the bytes hashed are the bytes verified, and the digest of the address over the changed bytes is
    // refused. The reference refuses the changed bundle.
    let b = bundle();
    let n = b.len() as u64;
    let (segs, fact) = segments(&b, &(1..5).map(|i| i * n / 5).collect::<Vec<_>>());
    let whole = |k: RunKind| -> Vec<u64> {
        segs.iter().flat_map(|g| g.steps.iter()).filter(|(st, op)| st.kind == k && matches!(op, vault_step::bundle_stream::Op::Run { .. })).map(|(st, _)| st.p).collect()
    };
    use vault_step::bundle_stream::Sig;
    for kind in [RunKind::RequestSig, RunKind::Sig(Sig::CertA), RunKind::Sig(Sig::SigA), RunKind::Sig(Sig::CertB), RunKind::Sig(Sig::SigB)] {
        let at = whole(kind)[0];
        let k = segs.iter().position(|g| g.from.p <= at && at < g.x1).expect("its segment");
        eprintln!("{kind:?} at bundle byte {at} (M byte {}, {} past a cell), segment {k}", at + 32, (at + 32) % 16);
        let mut c = b.clone();
        c[(at + 30_001) as usize] ^= 1;
        assert!(trace_until(&c, &signers(), &|_| None).2.is_err(), "{kind:?}: the reference refuses");
        // The changed bytes' own streams.
        assert!(run_segment(&c, &segs, k, &fact, None).is_err(), "{kind:?}: the changed signature verified");
        // Core's valid signature's streams, the changed bytes in the segment.
        let mut honest = Streams::default();
        honest.push("t_io", vec![F128::new(0, 0); 6]);
        let g = &segs[k];
        segment_hints(&b, &g.from, &g.steps, g.x1, k == 0, k + 1 == segs.len(), &mut honest);
        let mut changed = Streams::default();
        changed.push("t_io", vec![F128::new(0, 0); 6]);
        segment_hints(&c, &g.from, &g.steps, g.x1, k == 0, k + 1 == segs.len(), &mut changed);
        let mut w = honest.into_entries();
        let cw = changed.into_entries();
        w.insert("bs_src".to_string(), cw["bs_src"].clone());
        let din = cells(&state_digest(&g.from));
        let dout = if k + 1 == segs.len() { cells(&fact) } else { cells(&state_digest(&segs[k + 1].from)) };
        let one = |x: bool| F128::new(u64::from(x), 0);
        w.insert("t_io".to_string(), vec![vec![one(k == 0), one(k + 1 == segs.len()), din[0], din[1], dout[0], dout[1]]]);
        let wit: vault_step::program::Witness = w.clone().into_iter().collect();
        assert!(
            execute(program(), &wit, [F128::new(0, 0); 2]).is_ok(),
            "{kind:?}: the valid signature's check states the valid bundle's digest"
        );
        if k + 1 < segs.len() {
            // What the next segment would start from had the address taken the changed bytes.
            let mut next = segs[k + 1].from.clone();
            let mut addr = vault_step::bundle_stream::Stream::tagged(vault_step::acceptance::TAG_PEER_TRANSFER_ACCEPTANCE);
            addr.absorb(&c[..g.x1 as usize]);
            assert_ne!(addr, next.addr, "{kind:?}: the changed byte is in the address's bytes");
            next.addr = addr;
            let lie = cells(&state_digest(&next));
            w.insert("t_io".to_string(), vec![vec![one(k == 0), one(false), din[0], din[1], lie[0], lie[1]]]);
            let wit: vault_step::program::Witness = w.into_iter().collect();
            assert!(
                execute(program(), &wit, [F128::new(0, 0); 2]).is_err(),
                "{kind:?}: the changed bytes' address stated over another signature's check"
            );
        }
    }
}

#[test]
fn a_segment_never_ends_between_the_requests_signature_and_operation() {
    // The request's signature taken, its operation not yet: a cut there is refused by the segment that ends there,
    // though each segment's steps are the reference's.
    let b = bundle();
    let (trace, last, fact) = trace_until(&b, &signers(), &|_| None);
    let fact = fact.expect("the reference accepts").digest();
    let cut = trace.iter().position(|(s, _)| s.got.request_sig.is_some() != s.got.operation_at.is_some()).expect("a state between them");
    let segs = vec![
        Segment { from: trace[0].0.clone(), steps: trace[..cut].to_vec(), x1: trace[cut].0.p },
        Segment { from: trace[cut].0.clone(), steps: trace[cut..].to_vec(), x1: last.p },
    ];
    assert!(run_segment(&b, &segs, 0, &fact, None).is_err(), "a segment ending between them");
}
