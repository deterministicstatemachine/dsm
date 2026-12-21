//! Research build: the step reference on token debits and burns Core made (`research/reserve_vectors/vectors/
//! token_range.bin`): it accepts each move row Core accepted, with the token and the kind the operation carries, and
//! refuses each move row Core refused.

use vault_step::econ::{self, StepInputs};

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
/// carries (its one proof is a payment's, `aggregation`'s `token_create`).
#[test]
fn every_accepted_token_debit_and_burn_step_is_the_references() {
    let f = econ::vector_fields(TOKENS).expect("the token vector");
    let mut accepted = Vec::new();
    for (row, kind, verdict) in rows(&f) {
        if !matches!(kind.as_str(), "debit" | "burn") || verdict != "accepted" {
            continue;
        }
        let i = inputs(&f, &row);
        let step = econ::debit_step(&i).unwrap_or_else(|e| panic!("{row}: the reference refuses: {}", e.0));
        assert_eq!(&step.successor.policy_commit[..], f[format!("{row}_policy_commit").as_str()], "{row}: the token");
        let want = if kind == "burn" { vault_step::facts::KIND_BURN } else { vault_step::facts::KIND_TRANSFER };
        assert_eq!(step.successor.kind, want, "{row}: the kind");
        accepted.push(row);
    }
    assert_eq!(accepted, ["a3", "a4", "a5", "a6", "b4", "c3", "d4", "g3"]);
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
