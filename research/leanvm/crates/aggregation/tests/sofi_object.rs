//! Research build: a market vault's policy objects (`reserve_vectors/vectors/sofi_object.bin`, each row Core's
//! `VaultTerms::resolve` verdict over the objects its evidence holds), each object proven through the third program's
//! node by its content address (`aggregation::sofi::object`, mark 25) to F_obj, the run's statement. The reader's rule
//! over a vault's three facts (`vault_terms`: the fact naming the slot's address under the slot's class, Core's order)
//! gives Core's verdict on every row whose objects have proofs: market, `PolicyDoesNotDecode { class }`, or no verdict
//! where Core has none (a slot holding another object's bytes proves to a fact naming another address; a slot holding
//! nothing has no fact). The one object past 1 MiB has no proof, and its row is named. Each proof is held under 2^24
//! committed words (no signature in it).
//!
//! `r_market_past_bound` is not a case Core reaches in production: a storage node refuses a put over
//! `MAX_IMMUTABLE_PAYLOAD_BYTES` (1 MiB, `dsm/src/storage_object.rs:47`) before hashing it, and a reader refuses a
//! longer answer before holding it (`storage_node_sdk.rs` `immutable_at`). Its Invalid verdict comes from evidence the
//! vector builds directly.
//!
//! `SO_ROWS=a,b` proves only those rows.
use isa::Prover;
use lean_vm_core::StableProver;
use vault_step::econ::vector_fields;
use vault_step::sofi_object_program::{self as op, read_bytes, vault_terms, CLASSES};

const VECTOR: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_object.bin");
const GATE: usize = 1 << 24;
const SLOT_CLASS: [usize; 3] = [0, 2, 1];

#[test]
fn every_object_row_proves_to_cores_verdict() {
    StableProver::init();
    let f = vector_fields(VECTOR).expect("the vector's fields");
    let only: Option<Vec<String>> = std::env::var("SO_ROWS").ok().map(|v| v.split(',').map(str::to_string).collect());
    let names: Vec<String> = std::str::from_utf8(f["rows"]).unwrap().split(',').map(str::to_string).collect();
    assert_eq!(names.len(), 21);
    let (mut worst_all, mut unproven) = (0, vec![]);
    for name in names.iter().filter(|n| only.as_ref().is_none_or(|o| o.contains(n))) {
        let core = String::from_utf8_lossy(f[format!("{name}_verdict").as_str()]).to_string();
        let slot = |k: usize| -> [u8; 32] { f[format!("{name}_slot{k}").as_str()].try_into().expect("32") };
        let slots = [slot(0), slot(1), slot(2)];
        let mut facts: Vec<Option<op::Resolved>> = vec![];
        let started = std::time::Instant::now();
        let (mut proofs, mut worst) = (0, 0);
        for k in 0..3 {
            let Some(o) = f.get(format!("{name}_obj{k}").as_str()) else {
                facts.push(None);
                continue;
            };
            let m = read_bytes(CLASSES[SLOT_CLASS[k]].0, o);
            match aggregation::sofi::object::<StableProver>(&m) {
                Ok((r, _plan, out)) => {
                    for (claims, proof) in &out.proofs {
                        assert!(proof.verify_sofi(claims), "{name} slot {k} verifies");
                    }
                    for (s, _) in &out.stats {
                        assert!(s.total_committed < GATE, "{name} slot {k}: {} committed words", s.total_committed);
                        worst = worst.max(s.total_committed);
                    }
                    let run = out.run().0.economic.expect("a run's statement");
                    assert_eq!((run.device[0], run.device[16]), (1, 1), "{name} slot {k}: the run is the whole read");
                    assert_eq!(run.genesis, r.fact(), "{name} slot {k}: the run states F_obj");
                    proofs += out.proofs.len();
                    facts.push(Some(r));
                }
                Err(e) => {
                    eprintln!("SO {name:22} slot {k}: no proof ({e})");
                    unproven.push(format!("{name} slot {k}"));
                    facts.push(None);
                }
            }
        }
        let refs: Vec<Option<&op::Resolved>> = facts.iter().map(Option::as_ref).collect();
        let ours = vault_terms(slots, &refs);
        let agrees = match &ours {
            Ok(Ok((a, b, fee))) => core == format!("market: {:02x?} {:02x?} {fee}", &a[..4], &b[..4]),
            Ok(Err(class)) => core == format!("invalid: {class:#06x}"),
            Err(_) => core.starts_with("refused: "),
        };
        if name == "r_market_past_bound" {
            assert!(!agrees && ours.is_err(), "{name}: past the bound the reader has no verdict");
        } else {
            assert!(agrees, "{name}: the reader over the proven facts gives Core's verdict ({core})");
        }
        worst_all = worst_all.max(worst);
        eprintln!(
            "SO {name:22} proofs={proofs} worst={worst} margin={} ms={} reader={} Core={core}",
            GATE - worst,
            started.elapsed().as_millis(),
            match &ours { Ok(Ok(_)) => "market".to_string(), Ok(Err(c)) => format!("invalid {c:#06x}"), Err(e) => format!("none: {e}") }
        );
    }
    if only.is_none() {
        assert_eq!(unproven, ["r_market_past_bound slot 0"]);
    }
    eprintln!("SO worst={worst_all} margin={}", GATE - worst_all);
}

/// Research build: trader pre-balance objects (class g^3; `reserve_vectors/vectors/sofi_pre_balance.bin`, each row
/// Core's public `validate` over a swap whose closure names the row's objects), each held object proven through the
/// node to F_obj; the reader's rule over the proven facts (`op::pre_balance_rule`: the named count, held, re-addressed,
/// decoded, this trader's, keyed to exactly one present balance) gives Core's verdict on every row. `SO_ROWS` as above.
#[test]
fn every_pre_balance_row_proves_to_cores_verdict() {
    StableProver::init();
    let f = vector_fields(include_bytes!("../../../../reserve_vectors/vectors/sofi_pre_balance.bin")).expect("the vector's fields");
    let only: Option<Vec<String>> = std::env::var("SO_ROWS").ok().map(|v| v.split(',').map(str::to_string).collect());
    let names: Vec<String> = std::str::from_utf8(f["rows"]).unwrap().split(',').map(str::to_string).collect();
    assert_eq!(names.len(), 10);
    let d32s = |b: &[u8]| b.chunks(32).map(|c| c.try_into().expect("32")).collect::<Vec<[u8; 32]>>();
    let mut worst_all = 0;
    for name in names.iter().filter(|n| only.as_ref().is_none_or(|o| o.contains(n))) {
        let core = String::from_utf8_lossy(f[format!("{name}_verdict").as_str()]).to_string();
        let g: [u8; 32] = f[format!("{name}_genesis").as_str()].try_into().expect("32");
        let d: [u8; 32] = f[format!("{name}_device").as_str()].try_into().expect("32");
        let present = d32s(f[format!("{name}_present").as_str()]);
        let named = d32s(f[format!("{name}_named").as_str()]);
        let started = std::time::Instant::now();
        let (mut proofs, mut worst) = (0, 0);
        let mut facts: Vec<Option<op::Resolved>> = vec![];
        for i in 0..named.len() {
            let Some(o) = f.get(format!("{name}_held{i}").as_str()) else {
                facts.push(None);
                continue;
            };
            let m = read_bytes(0x0061, o);
            let (r, _plan, out) = aggregation::sofi::object::<StableProver>(&m).unwrap_or_else(|e| panic!("{name} object {i}: {e}"));
            for (claims, proof) in &out.proofs {
                assert!(proof.verify_sofi(claims), "{name} object {i} verifies");
            }
            for (s, _) in &out.stats {
                assert!(s.total_committed < GATE, "{name} object {i}: {} committed words", s.total_committed);
                worst = worst.max(s.total_committed);
            }
            let run = out.run().0.economic.expect("a run's statement");
            assert_eq!((run.device[0], run.device[16]), (1, 1), "{name} object {i}: the run is the whole read");
            assert_eq!(run.genesis, r.fact(), "{name} object {i}: the run states F_obj");
            proofs += out.proofs.len();
            facts.push(Some(r));
        }
        let refs: Vec<Option<&op::Resolved>> = facts.iter().map(Option::as_ref).collect();
        let ours = op::pre_balance_rule(&g, &d, &present, &named, &refs);
        let agrees = match &ours {
            Ok(Ok(_)) => core == "Ok(())",
            Ok(Err(v)) => core.starts_with(&format!("Err(Invalid({v}")),
            Err(_) => core.starts_with("Err(Incomplete("),
        };
        assert!(agrees, "{name}: the reader over the proven facts gives Core's verdict ({core})");
        worst_all = worst_all.max(worst);
        eprintln!(
            "SO {name:16} proofs={proofs} worst={worst} margin={} ms={} reader={:?} Core={}",
            GATE - worst,
            started.elapsed().as_millis(),
            ours.as_ref().map(|r| r.as_ref().map(|h| h.len())),
            &core[..core.len().min(60)]
        );
    }
    eprintln!("SO pre-balance worst={worst_all} margin={}", GATE - worst_all);
}
