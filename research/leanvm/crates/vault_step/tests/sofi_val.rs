//! Research build: SoFi validation of a swap, a close and a release (piece 4, `vault_step::sofi_val_program`).
//!
//! The rows are `reserve_vectors/vectors/sofi_val.bin`'s, each built with Core and given Core's `validate` verdict
//! (every setup valid). The reference's rule over each row's values and facts gives Core's verdict on every row: the
//! valid ones, each invalid one with Core's first reason, and no verdict where Core's is Incomplete.
use vault_step::econ::vector_fields;
use vault_step::sofi_val_program::{ev_of, op_of, rule, Outcome};

const VECTOR: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_val.bin");

fn rows() -> Vec<(String, Vec<u8>, Vec<u8>, String)> {
    let f = vector_fields(VECTOR).expect("the vector's fields");
    let names = std::str::from_utf8(f["rows"]).expect("names");
    names
        .split(',')
        .map(|n| {
            let g = |k: &str| f[format!("{n}_{k}").as_str()].to_vec();
            (n.to_string(), g("in"), g("ev"), String::from_utf8(g("verdict")).expect("a verdict"))
        })
        .collect()
}

#[test]
fn the_rule_gives_cores_verdict_on_every_row() {
    let mut seen = (0, 0, 0);
    for (name, i, e, core) in rows() {
        let (op, ev) = (op_of(&i).expect("the row's values"), ev_of(&e).expect("the row's facts"));
        let got = rule(&op, &ev);
        match &got {
            Outcome::Valid => seen.0 += 1,
            Outcome::Invalid(_) => seen.1 += 1,
            Outcome::Missing => seen.2 += 1,
        }
        match got.verdict() {
            Some(v) => assert_eq!(v, core, "{name}"),
            None => assert!(core.starts_with("incomplete: "), "{name}: no verdict, Core's {core}"),
        }
    }
    assert_eq!(seen, (8, 28, 2));
}
