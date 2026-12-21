//! The successor read (`guests/succ_seg.py`, `ss_read`) as a transition's one proof calls it, run by the
//! interpreter: its hints as `aggregation`'s node gives them, and its fact asserted or not.
use std::collections::BTreeMap;
use std::sync::OnceLock;

use lean_vm_core::cpu::execute;
use primitives::field::F128;
use vault_step::program::cells;
use vault_step::reference::D32;
use vault_step::successor_seg_program::{Plan, Signer, Streams, program_with};
use vault_step::successor_stream::{SIG_BYTES, SLOTS};

/// The read, its fact asserted equal to the hinted `t_fact`.
const MAIN: &str = r#"
def main():
    w = HeapBuf(2)
    hint_witness(w[0:2], "t_fact")
    a0, a1 = ss_read()
    assert a0 == w[1]
    assert a1 == w[GEN]
    return
"#;

/// The read, its fact not asserted: what runs evidence a test has no fact for, so that a refusal is the read's own
/// and not a fact's mismatch.
const MAIN_ANY: &str = r#"
def main():
    a0, a1 = ss_read()
    return
"#;

pub fn program() -> &'static isa::Program {
    static P: OnceLock<isa::Program> = OnceLock::new();
    P.get_or_init(|| program_with(MAIN, SLOTS))
}

pub fn program_any() -> &'static isa::Program {
    static P: OnceLock<isa::Program> = OnceLock::new();
    P.get_or_init(|| program_with(MAIN_ANY, SLOTS))
}

/// What a run cost.
#[derive(Clone, Copy, Debug)]
pub struct Cost {
    pub cycles: usize,
    pub rows: [usize; 7],
    pub memory: usize,
}

pub type Entries = BTreeMap<String, Vec<Vec<F128>>>;

/// The read of `e` as `aggregation`'s node hints it: `Plan::transition`'s hints and the device's signature as its
/// cells (`ss_sig`). `None` when the node refuses the evidence before proving: it is shorter than a signature.
pub fn entries(e: &[u8], signer: &Signer) -> Option<Entries> {
    if e.len() < SIG_BYTES as usize {
        return None;
    }
    let mut w = Streams::default();
    Plan::transition(e).hints(e, signer, &mut w);
    let mut entries = w.into_entries();
    let sig = &e[e.len() - SIG_BYTES as usize..];
    entries.insert("ss_sig".to_string(), vec![sig.chunks(16).map(vault_step::program::cell).collect()]);
    Some(entries)
}

/// The read with the hint streams `w`, asserting the fact `fact` (or, `None`, any): its cost, or the read's refusal.
pub fn run_entries(mut w: Entries, fact: Option<&D32>) -> Result<Cost, String> {
    let program = match fact {
        Some(f) => {
            w.insert("t_fact".to_string(), vec![cells(f).to_vec()]);
            program()
        }
        None => program_any(),
    };
    let witness: Vec<(String, Vec<Vec<F128>>)> = w.into_iter().collect();
    let run = execute(program, &witness, [F128::new(0, 0); 2]).map_err(|e| format!("{e:?}"))?;
    if !run.unconstrained_reads.is_empty() {
        return Err(format!("{} cells read before anything wrote them", run.unconstrained_reads.len()));
    }
    Ok(Cost { cycles: run.cycles, rows: run.rows(), memory: run.mem.len() })
}

/// The read of `e` by `signer`, asserting `fact` (or, `None`, any).
pub fn run(e: &[u8], signer: &Signer, fact: Option<&D32>) -> Result<Cost, String> {
    run_entries(entries(e, signer).ok_or("shorter than a signature")?, fact)
}
