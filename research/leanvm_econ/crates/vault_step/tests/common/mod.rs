//! What the program tests share: an honest run, and the two ways a lie must fail.
#![allow(dead_code)]
pub mod credits;
pub mod read;
use isa::Program;
use lean_vm_core::cpu::{Tactic, prove, prove_forging, verify};
use primitives::field::F128;
use vault_step::program::Witness;

/// The first `n` bytes of a message, or all of it.
fn short(s: &str, n: usize) -> &str {
    &s[..s.len().min(n)]
}

/// Prove and verify; `Err` with the reason when either refuses.
pub fn run(p: &Program, witness: &Witness, public: [F128; 2]) -> Result<(), String> {
    let (proof, _) = prove(p, witness, public, 1).map_err(|e| format!("prove: {e:?}"))?;
    verify(p, &public, &proof)
        .map(drop)
        .map_err(|e| format!("verify: {e:?}"))
}

/// A lie must not prove; and a prover that runs past each failed check must have its proof refused by the verifier,
/// or have no trace to prove.
pub fn refused(p: &Program, what: &str, witness: &Witness, public: [F128; 2]) {
    match run(p, witness, public) {
        Ok(()) => panic!("{what}: what is not true proved and verified"),
        Err(e) => eprintln!("REFUSED {what}: {}", &e[..e.len().min(160)]),
    }
    for tactic in [Tactic::KeepFirst, Tactic::KeepLast] {
        match prove_forging(p, witness, public, 1, tactic) {
            Ok((proof, _, forged)) => {
                assert!(forged > 0, "{what}: the forging run went past no check");
                let why = match verify(p, &public, &proof) {
                    Ok(_) => panic!(
                        "{what} ({tactic:?}): the verifier accepted a proof of a run past {forged} failed checks"
                    ),
                    Err(e) => format!("{e:?}"),
                };
                eprintln!(
                    "  VERIFIER REFUSED {what} ({tactic:?}): past {forged} failed checks: {}",
                    &why[..why.len().min(120)]
                );
            }
            Err(e) => {
                let e = format!("{tactic:?}: {e:?}");
                eprintln!("  NO TRACE {what}: {}", &e[..e.len().min(200)]);
            }
        }
    }
}

/// A true statement fed a piece outside its range. The prover must refuse it, and so must the verifier when the
/// forging prover keeps the piece (`KeepFirst`). When the forging prover overwrites the piece with what the range
/// check rebuilt (`KeepLast`), the run it proves is the honest one of a statement that is true, so that proof may
/// verify: but only having gone past that one check and no other.
pub fn out_of_range(p: &Program, what: &str, witness: &Witness, public: [F128; 2]) {
    match run(p, witness, public) {
        Ok(()) => panic!("{what}: a piece outside its range proved and verified"),
        Err(e) => eprintln!("REFUSED {what}: {}", &e[..e.len().min(160)]),
    }
    match prove_forging(p, witness, public, 1, Tactic::KeepFirst) {
        Ok((proof, _, forged)) => {
            assert!(forged > 0, "{what}: the forging run went past no check");
            assert!(
                verify(p, &public, &proof).is_err(),
                "{what}: the verifier accepted a run that kept the piece, past {forged} failed checks"
            );
            eprintln!("  VERIFIER REFUSED {what} (KeepFirst): past {forged} failed checks");
        }
        Err(e) => eprintln!("  NO TRACE {what}: KeepFirst: {}", short(&format!("{e:?}"), 120)),
    }
    match prove_forging(p, witness, public, 1, Tactic::KeepLast) {
        Ok((proof, _, forged)) => match verify(p, &public, &proof) {
            Ok(_) => {
                assert_eq!(forged, 1, "{what}: a verifying run went past more than the range check");
                eprintln!("  HONEST RUN {what} (KeepLast): the piece overwritten by the check's own value");
            }
            Err(e) => eprintln!("  VERIFIER REFUSED {what} (KeepLast): {}", short(&format!("{e:?}"), 40)),
        },
        Err(e) => eprintln!("  NO TRACE {what}: KeepLast: {}", short(&format!("{e:?}"), 120)),
    }
}

pub fn stream<'a>(w: &'a mut Witness, name: &str) -> &'a mut Vec<Vec<F128>> {
    &mut w.iter_mut().find(|(n, _)| n == name).expect("stream").1
}
