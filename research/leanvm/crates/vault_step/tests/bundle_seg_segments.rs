//! The bundle segment program's segments (`guests/bundle_seg.py`, bs_segment): the bundle cut into segments, each
//! proof's work run from the digest of the state the previous one ended at, the last stating the acceptance fact
//! the reference states (credit_facts::AcceptanceFact::digest), the address and the receipt's commitment taken over
//! exactly the bundle's bytes.
use lean_vm_core::cpu::execute;
use primitives::field::F128;
use std::sync::OnceLock;

use vault_step::bundle_seg_program::{program_with, segment_hints, state_digest, Streams};
use vault_step::bundle_stream::{trace_until, Op, State};
use vault_step::program::cells;
use vault_step::reference::D32;

const CREDIT: &[u8] =
    include_bytes!("../../../../../dsm_client/deterministic_state_machine/dsm/tests/vectors/economic_credit.bin");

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

/// A segment: the state it starts from, its steps, where it ends.
struct Segment {
    from: State,
    steps: Vec<(State, Op)>,
    x1: u64,
}

/// The bundle cut near the bundle offsets `cuts` (runs cut exactly there, fields at the first boundary after), and
/// the reference's acceptance fact.
fn segments(b: &[u8], cuts: &[u64]) -> (Vec<Segment>, D32) {
    let next_cut = |p: u64| cuts.iter().copied().find(|&c| c > p);
    let (trace, last, fact) = trace_until(b, &|p| next_cut(p).map(|c| c - p));
    let fact = fact.expect("the reference accepts").digest();
    let mut out: Vec<Segment> = Vec::new();
    let mut cur: Option<Segment> = None;
    for (s, op) in trace {
        let start_new = match &cur {
            None => true,
            Some(seg) => cuts.iter().any(|&c| c > seg.from.p && c <= s.p),
        };
        if start_new {
            if let Some(mut seg) = cur.take() {
                seg.x1 = s.p;
                out.push(seg);
            }
            cur = Some(Segment { from: s.clone(), steps: Vec::new(), x1: 0 });
        }
        if let Some(seg) = cur.as_mut() {
            seg.steps.push((s, op));
        }
    }
    let mut seg = cur.expect("a segment");
    seg.x1 = last.p;
    out.push(seg);
    (out, fact)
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
    for cuts in [vec![], vec![n / 2], (1..8).map(|i| i * n / 8).collect::<Vec<_>>()] {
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
fn a_changed_byte_changes_the_fact() {
    // The address takes every byte: a segment run over a changed byte inside a signature (which the decode only
    // passes into the signature's digest) states another fact, never the honest one.
    let b = bundle();
    let n = b.len() as u64;
    let (segs, fact) = segments(&b, &[n / 2]);
    let mut c = b.clone();
    let at = (segs[1].from.p + 1000) as usize;
    c[at] ^= 1;
    let (csegs, cfact) = segments(&c, &[n / 2]);
    assert_ne!(fact, cfact);
    // The honest fact with the changed bytes: refused.
    let last = csegs.len() - 1;
    let din = cells(&state_digest(&csegs[last].from));
    let f = cells(&fact);
    let io = [F128::new(u64::from(last == 0), 0), F128::new(1, 0), din[0], din[1], f[0], f[1]];
    assert!(run_segment(&c, &csegs, last, &cfact, Some(io)).is_err());
    assert!(run_segment(&c, &csegs, last, &cfact, None).is_ok());
}

