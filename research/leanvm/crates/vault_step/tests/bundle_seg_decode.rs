//! The bundle segment program's decode (`guests/bundle_seg.py`) against the reference's (`bundle_stream`): run
//! over a bundle from the reference's state at its start, the program reaches the reference's state at its end,
//! cell for cell, streams included.
use lean_vm_core::cpu::execute;
use primitives::field::F128;
use std::sync::OnceLock;
mod bundle_cases;

use vault_step::bundle_seg_program::{
    ahead_cells, arm_hints, byte_cells, program_with, state_cells, step_hints, Arms, Streams, M_OFF, STATE_CELLS,
};
use vault_step::bundle_stream::{prover_ahead, request_lasts, trace_until, trace_with, zero_ahead, Ahead, State};
use vault_step::credit_facts::Signers;
use vault_step::program::gp;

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
    hint_witness(c2s[0:BS_SW], "t_c2")
    for i in unroll(0, BS_USED):
        if const(i == C_CPTR):
            sts[GEN ** i] = c0
        elif const(i == C_SPTR):
            sts[GEN ** i] = 0
        elif const(i == C_XPTR):
            sts[GEN ** i] = c2s
        else:
            sts[GEN ** i] = raw[GEN ** i]
    done = bs_steps(tab, src, kb, sts, n)
    f = sts * n64 * n64
    # As a segment ends: a committed stretch open at the end taken up to it (the reference's state has the commitment
    # up to date at every step).
    x1 = f[1]
    cpe = bs_coff(tab, src, f, x1)
    hint_witness(want[0:BS_USED], "t_want")
    for i in unroll(0, BS_USED):
        if const(i == C_CPTR):
            x = 0
        elif const(i == C_SPTR):
            x = 0
        elif const(i == C_XPTR):
            x = 0
        elif const(i == C_CFROM):
            assert 1 + f[GEN ** C_CON] * (x1 + 1) == want[GEN ** i]
        else:
            assert f[GEN ** i] == want[GEN ** i]
    wc = StackBuf(BS_SW)
    hint_witness(wc, "t_ws")
    for i in unroll(0, BS_SW):
        assert cpe[GEN ** i] == wc[i]
    wx = StackBuf(BS_SW)
    hint_witness(wx, "t_ws")
    sx = f[GEN ** C_XPTR]
    for i in unroll(0, BS_SW):
        assert sx[GEN ** i] == wx[i]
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

/// As `run`, the expected end state changed at cell `lie` (a stream's cell past the state's: 86 + 39 j + i, j 0 the
/// commitment's, 1 a run's).
fn run_lie(b: &[u8], steps: Option<usize>, piece: Option<u64>, lie: Option<usize>) -> Result<u64, String> {
    let arms = Arms::new();
    let (trace, last, fact) = trace_until(b, &signers(), &|_| piece);
    fact.map_err(|e| format!("the reference refuses: {e:?}"))?;
    let n = match steps {
        Some(k) => k.min(trace.len()),
        None => trace.len(),
    };
    let ahead = prover_ahead(b, &signers()).map_err(|e| format!("{e:?}"))?;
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
    for (name, st) in ["t_c0", "t_c2"].iter().zip(st0) {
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
        for at in [0usize, 1, 3, 5, 13, 14, 15, 16, 20, 26, 50, 51, 52, 56, 84, 85, 86, 86 + 4, 86 + 39 + 6] {
            let r = run_lie(&b, Some(n), Some(512), Some(at));
            assert!(r.is_err(), "a lie at cell {at} after {n} steps ran");
        }
    }
}

fn steps_program() -> &'static isa::Program {
    static P: OnceLock<isa::Program> = OnceLock::new();
    P.get_or_init(|| {
        let at = DECODE_MAIN.find("    f = sts * n64 * n64").expect("the comparison");
        program_with(&format!("{}    return\n", &DECODE_MAIN[..at]))
    })
}

/// The values given ahead as the reference's trace takes them.
fn ahead_of(b: &[u8]) -> Ahead {
    match prover_ahead(b, &signers()) {
        Ok(a) => a,
        Err(_) => zero_ahead(&signers()),
    }
}

/// The program's one step from the state s, arm `arm`, hinted as `arm_hints` hints it.
fn one_step(b: &[u8], ahead: &Ahead, s: &State, arm: u32) -> Result<(), String> {
    let arms = Arms::new();
    let mut w = Streams::default();
    let mut m = vec![0u8; M_OFF as usize];
    m.extend_from_slice(b);
    let mut cs = byte_cells(&m);
    cs.extend(vec![F128::new(0, 0); 8]);
    let chunks = cs.len().div_ceil(16);
    cs.resize(chunks * 16, F128::new(0, 0));
    w.push("bs_ahead", ahead_cells(ahead));
    w.push("t_nch", vec![gp(chunks as u64)]);
    for c in cs.chunks(16) {
        w.push("t_src", c.to_vec());
    }
    w.push("t_steps", vec![gp(1)]);
    let (c0, st0) = state_cells(s);
    w.push("t_s0", c0);
    for (name, st) in ["t_c0", "t_c2"].iter().zip(st0) {
        w.push(name, st);
    }
    arm_hints(&arms, b, s, arm, &mut w);
    execute(steps_program(), &w.witness(), [F128::new(0, 0); 2]).map(|_| ()).map_err(|e| format!("{e:?}"))
}

/// Whether the program refuses the bundle wherever the reference refuses it, with the request fields kept at
/// `lasts`: no arm takes the refused step, except a request field 5 or 11 taken as not kept, which is the
/// reference's own decode with that field not kept, and that decode must be refused in turn. Lists what is not.
fn refused_everywhere(what: &str, b: &[u8], lasts: &[u64], depth: u32, out: &mut Vec<String>) {
    let arms = Arms::new();
    let (_, at, fact) = trace_with(b, &signers(), lasts, &|_| None);
    let e = match fact {
        Ok(_) => {
            out.push(format!("{what}: accepted with the request fields kept at {lasts:?}"));
            return;
        }
        Err(e) => e,
    };
    if at.done(b.len() as u64) {
        out.push(format!("{what}: refused only at the end ({e:?})"));
        return;
    }
    let ahead = ahead_of(b);
    for arm in 0..arms.count() {
        if one_step(b, &ahead, &at, arm).is_err() {
            continue;
        }
        let not_kept = arm == arms.req() || arm == arms.req() + 2;
        if not_kept && lasts.contains(&at.p) && depth < 3 {
            let fewer: Vec<u64> = lasts.iter().copied().filter(|&q| q != at.p).collect();
            refused_everywhere(what, b, &fewer, depth + 1, out);
        } else {
            out.push(format!("{what} (refused: {e:?}): arm {arm} takes the step at {}", at.p));
        }
    }
}

#[test]
fn a_bundle_the_reference_refuses_the_program_refuses() {
    let (mut refused, mut accepted) = (0, 0);
    let mut out = Vec::new();
    for (what, b) in bundle_cases::cases() {
        let (_, _, fact) = trace_until(&b, &signers(), &|_| None);
        if fact.is_ok() {
            accepted += 1;
            continue;
        }
        refused += 1;
        refused_everywhere(&what, &b, &request_lasts(&b), 0, &mut out);
    }
    eprintln!("{accepted} accepted, {refused} refused");
    for t in &out {
        eprintln!("  {t}");
    }
    assert!(out.is_empty(), "{} refusals the program does not make", out.len());
}

#[test]
fn a_bundle_the_reference_accepts_the_program_decodes_to_its_state() {
    let mut n = 0;
    for (what, b) in bundle_cases::cases() {
        let (_, _, fact) = trace_until(&b, &signers(), &|_| None);
        if fact.is_err() {
            continue;
        }
        n += 1;
        if let Err(e) = run(&b, None, Some(30_000)) {
            panic!("{what}: {}", &e[..e.len().min(400)]);
        }
    }
    eprintln!("{n} accepted bundles decoded to the reference's state");
}

#[test]
fn program_size() {
    let at = DECODE_MAIN.find("    f = sts * n64 * n64").expect("the comparison");
    let main = format!("{}    return\n", &DECODE_MAIN[..at]);
    let (source, map) = vault_step::bundle_seg_program::source_with(&main);
    let ast = zkdsl_compiler::parse_with_replacements(&source, &map).expect("parses");
    eprintln!("the decode program: {} instructions", zkdsl_compiler::compile(&ast).prog.len());
}
