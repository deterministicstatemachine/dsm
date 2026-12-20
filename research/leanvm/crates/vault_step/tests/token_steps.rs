//! Research build: the step program on token debits and burns Core made and accepted
//! (`research/reserve_vectors/vectors/token_range.bin`): each proves with the statement the reference computes (the
//! debit statement v2, naming the token and the debit's kind), and the reference refuses each move row Core refused.

use lean_vm_core::cpu::{prove, verify};
use vault_step::econ::{self, StepInputs};
use vault_step::econ_program::{econ_hints, econ_program};

const TOKENS: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/token_range.bin");

type Fields = std::collections::BTreeMap<&'static str, &'static [u8]>;

fn d32(bytes: &[u8]) -> [u8; 32] {
    bytes.try_into().expect("32 bytes")
}

fn inputs(f: &Fields, row: &str) -> StepInputs<'static> {
    let field = |name: &str| *f.get(format!("{row}_{name}").as_str()).unwrap_or_else(|| panic!("no {row}_{name}"));
    StepInputs {
        network: f["network"],
        storage_set_id: d32(f["storage_set_id"]),
        genesis: d32(field("genesis")),
        device: d32(field("device")),
        position_prev: u64::from_be_bytes(field("position_prev").try_into().expect("a position")),
        root_prev: d32(field("root_prev")),
        claim: field("claim"),
        manifest: field("manifest"),
        witness: field("witness"),
        successor: field("successor"),
        authority: field("authority"),
    }
}

fn rows(f: &Fields) -> Vec<(String, String, String)> {
    let text = |name: String| String::from_utf8(f[name.as_str()].to_vec()).expect("text");
    std::str::from_utf8(f["rows"])
        .expect("row names")
        .split(',')
        .map(|r| (r.to_string(), text(format!("{r}_kind")), text(format!("{r}_verdict"))))
        .collect()
}

/// Every accepted debit and burn row: the reference accepts the step, with the token and the kind Core's operation
/// carries, and the step program proves it.
#[test]
fn every_accepted_token_debit_and_burn_step_proves() {
    let f = econ::vector_fields(TOKENS).expect("the token vector");
    let p = econ_program();
    let mut proven = Vec::new();
    for (row, kind, verdict) in rows(&f) {
        if !matches!(kind.as_str(), "debit" | "burn") || verdict != "accepted" {
            continue;
        }
        let i = inputs(&f, &row);
        let step = econ::debit_step(&i).unwrap_or_else(|e| panic!("{row}: the reference refuses: {}", e.0));
        assert_eq!(&step.successor.policy_commit[..], f[format!("{row}_policy_commit").as_str()], "{row}: the token");
        let want = if kind == "burn" { vault_step::facts::KIND_BURN } else { vault_step::facts::KIND_TRANSFER };
        assert_eq!(step.successor.kind, want, "{row}: the kind");
        let (witness, public) = econ_hints(&step, i.position_prev, &i.root_prev);
        let t = std::time::Instant::now();
        let (proof, stats) = prove(&p, &witness, public, 1).unwrap_or_else(|e| panic!("{row}: proving failed: {e:?}"));
        verify(&p, &public, &proof).unwrap_or_else(|e| panic!("{row}: {e:?}"));
        eprintln!("TOKEN-STEP {row} ({kind}): cycles={} prove_ms={}", stats.cycles, t.elapsed().as_millis());
        proven.push(row);
    }
    assert_eq!(proven, ["a3", "a4", "a5", "a6", "b4", "c3", "d4", "g3"]);
}

/// Every refused debit and burn row: the reference refuses the step.
#[test]
fn every_refused_token_debit_and_burn_step_is_refused() {
    let f = econ::vector_fields(TOKENS).expect("the token vector");
    let mut refused = 0;
    for (row, kind, verdict) in rows(&f) {
        if !matches!(kind.as_str(), "debit" | "burn") || verdict == "accepted" {
            continue;
        }
        assert!(econ::debit_step(&inputs(&f, &row)).is_err(), "{row}: Core refused it ({verdict})");
        refused += 1;
    }
    assert_eq!(refused, 11);
}
