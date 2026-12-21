//! The authority evidence reference (`authority::resolve`, Core's resolver, native only: no proof reads authority
//! evidence) on Core's own authority evidence across the range Core accepts
//! (`research/reserve_vectors/vectors/authority_range.bin`, which `reserve_vectors/tests/authority_range_vectors.rs`
//! writes with Core's verdict beside each row): it agrees with Core's verdict on every row; `over` (past the store's
//! cap, which Core's resolver alone does not bound) is refused for its length.
use vault_step::authority as auth;
use vault_step::econ::vector_fields;
use vault_step::reference::D32;

const VECTOR: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/authority_range.bin");

struct Row {
    name: String,
    evidence: &'static [u8],
    genesis: D32,
    device: D32,
    position: D32,
    accepted: bool,
}

fn rows() -> Vec<Row> {
    let f = vector_fields(VECTOR).expect("the vector's fields");
    let names = std::str::from_utf8(f["rows"]).expect("names").split(',').map(str::to_string);
    names
        .map(|name| {
            let g = |k: &str| -> &'static [u8] { f[format!("{name}_{k}").as_str()] };
            let d = |k: &str| -> D32 { g(k).try_into().expect("32 bytes") };
            Row {
                evidence: g("evidence"),
                genesis: d("genesis"),
                device: d("device"),
                position: d("position"),
                accepted: g("verdict").starts_with(b"accepted"),
                name,
            }
        })
        .collect()
}

#[test]
fn the_reference_agrees_with_core_on_every_row() {
    for r in rows() {
        let got = auth::resolve(r.evidence, &r.genesis, &r.device, &r.position);
        if r.name == "over" {
            assert!(got.is_err(), "over: past the cap");
            continue;
        }
        assert_eq!(got.is_ok(), r.accepted, "{}: {:?}", r.name, got.as_ref().err());
        if let Ok(x) = got {
            println!(
                "{:8} {:>9} bytes  delegations {:2} transitions {:2}",
                r.name,
                r.evidence.len(),
                x.walk.delegations.len(),
                x.walk.transitions.len()
            );
        }
    }
}
