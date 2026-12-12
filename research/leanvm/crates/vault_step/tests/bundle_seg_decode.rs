//! The bundle segment program's decode (`guests/bundle_seg.py`) against the reference's (`bundle_stream`): run
//! over a bundle from the reference's state at its start, the program reaches the reference's state at its end,
//! cell for cell, streams included.
use lean_vm_core::cpu::execute;
use primitives::field::F128;
use std::sync::OnceLock;
use vault_step::bundle_seg_program::{
    ahead_cells, byte_cells, program_with, state_cells, step_hints, Arms, Streams, M_OFF, STATE_CELLS,
};
use vault_step::bundle_stream::{prover_ahead, trace_until, State};
use vault_step::program::gp;

const CREDIT: &[u8] =
    include_bytes!("../../../../../dsm_client/deterministic_state_machine/dsm/tests/vectors/economic_credit.bin");

fn bundle() -> Vec<u8> {
    let f = vault_step::econ::vector_fields(CREDIT).expect("the vector");
    let n = (0..20).find(|i| f.get(format!("obj{i}_ns").as_str()) == Some(&&b"DSM/peer-transfer-acceptance/v1"[..])).expect("the bundle");
    f[format!("obj{n}_bytes").as_str()].to_vec()
}

const DECODE_MAIN: &str = r#"
def main():
    nch = hint_witness("t_nch")
    assert log(nch) < 4096
    c2 = nch * nch
    c4 = c2 * c2
    c8 = c4 * c4
    src = HeapBuf(c8 * c8)
    n = hint_witness("t_steps")
    assert log(n) < 65536
    n2 = n * n
    n4 = n2 * n2
    n8 = n4 * n4
    n16 = n8 * n8
    n32 = n16 * n16
    n64 = n32 * n32
    sts = HeapBuf(n64 * n64 * GEN ** BS_STW)
    c0 = HeapBuf(BS_SW)
    c1 = HeapBuf(BS_SW)
    c2s = HeapBuf(BS_SW)
    raw = HeapBuf(BS_USED)
    want = HeapBuf(BS_USED)
    tab = bs_table()
    kb = bs_consts(tab)
    for cg in mul_range(1, nch):
        g2 = cg * cg
        g4 = g2 * g2
        g8 = g4 * g4
        g16 = g8 * g8
        hint_witness(src[g16 : g16 + 16], "t_src")
    hint_witness(raw[0:BS_USED], "t_s0")
    hint_witness(c0[0:BS_SW], "t_c0")
    hint_witness(c1[0:BS_SW], "t_c1")
    hint_witness(c2s[0:BS_SW], "t_c2")
    for i in unroll(0, BS_USED):
        if const(i == C_CPTR):
            sts[GEN ** i] = c0
        elif const(i == C_SPTR):
            sts[GEN ** i] = c1
        elif const(i == C_XPTR):
            sts[GEN ** i] = c2s
        else:
            sts[GEN ** i] = raw[GEN ** i]
    done = bs_steps(tab, src, kb, sts, n)
    f = sts * n64 * n64
    hint_witness(want[0:BS_USED], "t_want")
    for i in unroll(0, BS_USED):
        if const(i == C_CPTR):
            x = 0
        elif const(i == C_SPTR):
            x = 0
        elif const(i == C_XPTR):
            x = 0
        else:
            assert f[GEN ** i] == want[GEN ** i]
    for j in unroll(0, 3):
        ws = StackBuf(BS_SW)
        hint_witness(ws, "t_ws")
        st = f[GEN ** (C_CPTR + j)]
        for i in unroll(0, BS_SW):
            assert st[GEN ** i] == ws[i]
    return
"#;

fn decode_program() -> &'static isa::Program {
    static P: OnceLock<isa::Program> = OnceLock::new();
    P.get_or_init(|| program_with(DECODE_MAIN))
}

/// The program over the bundle from its first byte to the state after `steps` of the reference's steps (all of
/// them when None), runs cut into pieces of at most `piece` bytes.
fn run(b: &[u8], steps: Option<usize>, piece: Option<u64>) -> Result<u64, String> {
    run_lie(b, steps, piece, None)
}

/// As `run`, the expected end state changed at cell `lie` (a stream's cell past the state's: 86 + 39 j + i).
fn run_lie(b: &[u8], steps: Option<usize>, piece: Option<u64>, lie: Option<usize>) -> Result<u64, String> {
    let arms = Arms::new();
    let (trace, last, fact) = trace_until(b, &|_| piece);
    fact.map_err(|e| format!("the reference refuses: {e:?}"))?;
    let n = match steps {
        Some(k) => k.min(trace.len()),
        None => trace.len(),
    };
    let ahead = prover_ahead(b).map_err(|e| format!("{e:?}"))?;
    let start = State::start(b.len() as u64, ahead.clone());
    let end = if n < trace.len() { trace[n].0.clone() } else { last };
    let mut w = Streams::default();
    let mut m = vec![0u8; M_OFF as usize];
    m.extend_from_slice(b);
    let mut cs = byte_cells(&m);
    cs.extend(vec![F128::new(0, 0); 8]);
    let chunks = cs.len().div_ceil(16);
    cs.resize(chunks * 16, F128::new(0, 0));
    w.push("bs_ahead", ahead_cells(&ahead));
    w.push("t_nch", vec![gp(chunks as u64)]);
    for c in cs.chunks(16) {
        w.push("t_src", c.to_vec());
    }
    w.push("t_steps", vec![gp(n as u64)]);
    let (c0, st0) = state_cells(&start);
    w.push("t_s0", c0);
    for (name, st) in ["t_c0", "t_c1", "t_c2"].iter().zip(st0) {
        w.push(name, st);
    }
    for (s, op) in &trace[..n] {
        step_hints(&arms, b, s, *op, &mut w);
    }
    let (mut c1, mut st1) = state_cells(&end);
    assert_eq!(c1.len(), STATE_CELLS);
    if let Some(at) = lie {
        let one = F128::new(1, 0);
        if at < STATE_CELLS {
            c1[at] = c1[at] + one;
        } else {
            let (j, i) = ((at - STATE_CELLS) / 39, (at - STATE_CELLS) % 39);
            st1[j][i] = st1[j][i] + one;
        }
    }
    w.push("t_want", c1);
    for st in st1 {
        w.push("t_ws", st);
    }
    let e = execute(decode_program(), &w.witness(), [F128::new(0, 0); 2]).map_err(|e| format!("{e:?}"))?;
    Ok(e.cycles as u64)
}

#[test]
fn the_first_steps_reach_the_reference_state() {
    let b = bundle();
    for n in [1usize, 2, 3, 4, 6, 8, 12, 16, 24, 32, 48, 64, 96, 128, 1000] {
        match run(&b, Some(n), Some(64)) {
            Ok(c) => eprintln!("{n} steps: {c} cycles"),
            Err(e) => panic!("{n} steps: {}", &e[..e.len().min(600)]),
        }
    }
}

#[test]
fn the_whole_bundle_reaches_the_reference_state() {
    let b = bundle();
    for piece in [None, Some(4096u64), Some(777)] {
        match run(&b, None, piece) {
            Ok(c) => eprintln!("the whole bundle, runs cut at {piece:?}: {c} cycles"),
            Err(e) => panic!("{piece:?}: {}", &e[..e.len().min(600)]),
        }
    }
}

#[test]
fn another_end_state_is_refused() {
    let b = bundle();
    for n in [5usize, 40, 200] {
        for at in [0usize, 1, 3, 5, 13, 14, 15, 16, 20, 26, 50, 56, 84, 85, 86, 86 + 4, 86 + 39 + 6, 86 + 78 + 8] {
            let r = run_lie(&b, Some(n), Some(512), Some(at));
            assert!(r.is_err(), "a lie at cell {at} after {n} steps ran");
        }
    }
}
