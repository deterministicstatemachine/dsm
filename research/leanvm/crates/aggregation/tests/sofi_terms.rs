//! Research build: an escrow vault's signed terms (`reserve_vectors/vectors/sofi_terms.bin`, each row Core's
//! `VaultTerms::resolve` verdict over the bytes its evidence holds, then `escrow()`, `verdict_cell_of` and
//! `EscrowKind::recipient` for a release, `market()` for a market operation), each object proven through the third
//! program's node by its content address (`aggregation::sofi::terms`, mark 26) to F_terms, the run's statement. The
//! reader's rule over the fact (`terms_rule`) gives Core's verdict on every row: the token, `K_verdict` and the branch
//! a release's outcome names (or none), `EscrowTermsDoNotDecode`, `TermsAreNotAMarket`, or no verdict where Core has
//! none (bytes under the address that do not take it prove to a fact naming another address; nothing held has no
//! fact). Each proof is held under 2^24 committed words (no signature in it).
//!
//! `ST_ROWS=a,b` proves only those rows.
use isa::Prover;
use lean_vm_core::StableProver;
use vault_step::econ::vector_fields;
use vault_step::sofi_terms_program::{self as tp, read_bytes, terms_rule};

const VECTOR: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_terms.bin");
const GATE: usize = 1 << 24;

fn hex4(d: &[u8]) -> String {
    d[..4].iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn every_terms_row_proves_to_cores_verdict() {
    StableProver::init();
    let f = vector_fields(VECTOR).expect("the vector's fields");
    let only: Option<Vec<String>> = std::env::var("ST_ROWS").ok().map(|v| v.split(',').map(str::to_string).collect());
    let names: Vec<String> = std::str::from_utf8(f["rows"]).unwrap().split(',').map(str::to_string).collect();
    assert_eq!(names.len(), 34);
    let (mut worst_all, mut unheld) = (0, vec![]);
    for name in names.iter().filter(|n| only.as_ref().is_none_or(|o| o.contains(n))) {
        let core = String::from_utf8_lossy(f[format!("{name}_verdict").as_str()]).to_string();
        let slot = |k: usize| -> [u8; 32] { f[format!("{name}_slot{k}").as_str()].try_into().expect("32") };
        let slots = [slot(0), slot(1), slot(2)];
        let query = f[format!("{name}_query").as_str()].to_vec();
        let release = f[format!("{name}_op").as_str()] == b"release";
        let started = std::time::Instant::now();
        let (mut proofs, mut worst) = (0, 0);
        let fact = match f.get(format!("{name}_obj").as_str()) {
            None => {
                unheld.push(name.clone());
                None
            }
            Some(o) => {
                let m = read_bytes(o);
                let (r, _plan, out) = aggregation::sofi::terms::<StableProver>(&m, &query).unwrap_or_else(|e| panic!("{name}: {e}"));
                for (claims, proof) in &out.proofs {
                    assert!(proof.verify_sofi(claims), "{name} verifies");
                }
                for (s, _) in &out.stats {
                    assert!(s.total_committed < GATE, "{name}: {} committed words", s.total_committed);
                    worst = worst.max(s.total_committed);
                }
                let run = out.run().0.economic.expect("a run's statement");
                assert_eq!(run.kind, aggregation::EconomicKind::SofiTermsSegment);
                assert_eq!((run.device[0], run.device[16]), (1, 1), "{name}: the run is the whole read");
                assert_eq!(run.genesis, r.fact(), "{name}: the run states F_terms");
                proofs = out.proofs.len();
                Some(r)
            }
        };
        let ours = terms_rule(slots, fact.as_ref(), release);
        let agrees = match &ours {
            Ok(Ok((token, k, (g, _)))) => core == format!("escrow: {} {} {}", hex4(token), hex4(k), hex4(g)),
            Ok(Err("OutcomeHasNoBranch")) => {
                let r = fact.as_ref().expect("a fact");
                core == format!("escrow: {} {} none", hex4(&r.token), hex4(&r.k_verdict))
            }
            Ok(Err(why)) => core == format!("invalid: {why}"),
            Err(_) => core.starts_with("refused: "),
        };
        assert!(agrees, "{name}: the reader over the proven fact gives Core's verdict ({core})");
        worst_all = worst_all.max(worst);
        eprintln!(
            "ST {name:18} proofs={proofs} worst={worst} margin={} ms={} reader={} Core={}",
            GATE - worst,
            started.elapsed().as_millis(),
            match &ours { Ok(Ok(_)) => "escrow".to_string(), Ok(Err(c)) => (*c).to_string(), Err(e) => format!("none: {e}") },
            core.split(" {").next().unwrap_or(&core)
        );
    }
    if only.is_none() {
        assert_eq!(unheld, ["r_missing"]);
    }
    eprintln!("ST worst={worst_all} margin={}", GATE - worst_all);
}
