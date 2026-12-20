//! SoFi piece 7 proven through V3: every row of `research/reserve_vectors/vectors/sofi_balance.bin` that has a proof
//! proves, in one segment of mark 29, to the F_bal whose outcome is Core's `trader_balance_changes` verdict; the rows
//! with no proof (piece 3's and piece 4's verdicts) are refused before anything is proven. Each proof verifies, its
//! committed words under 2^24.
use isa::Prover;
use lean_vm_core::StableProver;
use vault_step::econ::vector_fields;
use vault_step::reference::D32;
use vault_step::sofi_bal_program::{Input, Outcome};
use vault_step::sofi_exercise_program as ex;
use vault_step::sofi_object_program as obj;
use vault_step::sofi_terms_program as terms;

const VECTOR: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_balance.bin");
const GATE: usize = 1 << 24;

#[test]
fn every_balance_row_proves_to_cores_verdict() {
    StableProver::init();
    let f = vector_fields(VECTOR).expect("the vector's fields");
    let names: Vec<String> = std::str::from_utf8(f["rows"]).unwrap().split(',').map(str::to_string).collect();
    assert_eq!(names.len(), 13);
    let (mut worst_all, mut refused) = (0, vec![]);
    for name in &names {
        let g = |k: &str| f.get(format!("{name}_{k}").as_str()).copied();
        let d = |k: &str| -> D32 { g(k).expect("32").try_into().expect("32") };
        let items = ex::balance_items_of(g("preimage").expect("P(E)")).expect("the items");
        let market = g("market").map(|m| obj::resolve(&obj::read_bytes(0x0007, m)).expect("a market fact"));
        let escrow = g("terms").map(|t| terms::resolve(&terms::read_bytes(t), g("outcome").expect("an outcome")).expect("a terms fact"));
        let pre: Vec<obj::Resolved> = (0..8).filter_map(|i| g(&format!("pre{i}"))).map(|b| obj::resolve(&obj::read_bytes(0x0061, b)).expect("a pre-balance")).collect();
        let input = Input::from_items(d("genesis"), d("device"), &items, market, escrow, pre).expect("the items");
        let core = String::from_utf8_lossy(g("verdict").expect("a verdict")).to_string();
        let started = std::time::Instant::now();
        let (r, out) = match aggregation::sofi::balances::<StableProver>(&input) {
            Ok(x) => x,
            Err(e) => {
                eprintln!("BL {name:16} refused: {e} Core={}", core.chars().take(60).collect::<String>());
                refused.push(name.clone());
                continue;
            }
        };
        let mut worst = 0;
        for (claims, proof) in &out.proofs {
            assert!(proof.verify_sofi(claims), "{name} verifies");
        }
        for (s, _) in &out.stats {
            assert!(s.total_committed < GATE, "{name}: {} committed words", s.total_committed);
            worst = worst.max(s.total_committed);
        }
        let run = out.run().0.economic.expect("a run's statement");
        assert_eq!(run.kind, aggregation::EconomicKind::SofiBalancesSegment);
        assert_eq!((run.device[0], run.device[16]), (1, 1), "{name}: one segment, the whole read");
        assert_eq!(run.genesis, r.fact(), "{name}: the run states F_bal");
        let agrees = match &r.outcome {
            Outcome::Changes(c) => {
                let mine: Vec<u8> = c.iter().flat_map(|c| [&c.token[..], &c.before.to_be_bytes(), &c.after.to_be_bytes()].concat()).collect();
                core.starts_with("Ok(") && g("changes") == Some(&mine[..])
            }
            Outcome::Invalid(8) => core.starts_with("Err(Invalid(WriteSetNotExact"),
            Outcome::Invalid(9) => core.starts_with("Err(Invalid(LeafPreValueMismatch"),
            Outcome::Invalid(10) => core.starts_with("Err(Invalid(LeafPostValueMismatch"),
            Outcome::Invalid(23) => core.starts_with("Err(Invalid(CheckedArithmetic"),
            Outcome::Invalid(_) => false,
        };
        assert!(agrees, "{name}: the proven F_bal gives Core's verdict ({core})");
        worst_all = worst_all.max(worst);
        eprintln!("BL {name:16} proofs={} worst={worst} margin={} ms={} {:?}", out.proofs.len(), GATE - worst, started.elapsed().as_millis(), match &r.outcome {
            Outcome::Changes(c) => format!("{} changes", c.len()),
            Outcome::Invalid(k) => format!("Invalid {k}"),
        });
    }
    assert_eq!(refused, ["bl_missing", "bl_other_trader"]);
    eprintln!("BL worst={worst_all} margin={}", GATE - worst_all);
}
