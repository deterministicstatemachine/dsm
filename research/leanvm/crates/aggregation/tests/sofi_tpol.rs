//! Research build: a token's policy (`reserve_vectors/vectors/sofi_token_policy.bin`, each row Core's verdict through
//! `vault_tokens_permitted`'s checks in its order), each policy proven through the third program's node by its commit
//! (`aggregation::sofi::token_policy`, mark 27) to F_tp, the run's statement: the commit the bytes hash to under
//! `TAG_DSM_POLICY` and the transferable flag. The reader's rule over the fact (`permitted`) gives Core's verdict on
//! every row with a proof: permitted, `TokenNotTransferable`, or no verdict where Core has none (bytes held under
//! another token's commit prove to a fact naming another commit). Every policy Core does not parse has no proof. Each
//! proof is held under 2^24 committed words (no signature in it).
//!
//! `TokenPolicyDoesNotParse` and `TokenNotTransferable` cannot arise for a vault of an accepted lineage (every
//! creation parses each token's policy and requires it transferable: `economic/write_set.rs` 665-675, 762-797, 881;
//! `sofi/lineage.rs` 1096-1103, 1121, 1138-1159; slots copied unchanged, `sofi/validation.rs` 1235-1240): the `x_*`
//! rows are evidence built by hand (`vault_step::sofi_tpol_program`'s module doc).
//!
//! `TP_ROWS=a,b` proves only those rows.
use isa::Prover;
use lean_vm_core::StableProver;
use vault_step::econ::vector_fields;
use vault_step::sofi_tpol_program::permitted;

const VECTOR: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_token_policy.bin");
const GATE: usize = 1 << 24;

#[test]
fn every_token_policy_row_proves_to_cores_verdict() {
    StableProver::init();
    let f = vector_fields(VECTOR).expect("the vector's fields");
    let only: Option<Vec<String>> = std::env::var("TP_ROWS").ok().map(|v| v.split(',').map(str::to_string).collect());
    let names: Vec<String> = std::str::from_utf8(f["rows"]).unwrap().split(',').map(str::to_string).collect();
    assert_eq!(names.len(), 17);
    let (mut worst_all, mut unproven) = (0, vec![]);
    for name in names.iter().filter(|n| only.as_ref().is_none_or(|o| o.contains(n))) {
        let core = String::from_utf8_lossy(f[format!("{name}_verdict").as_str()]).to_string();
        let commit: [u8; 32] = f[format!("{name}_commit").as_str()].try_into().expect("32");
        let policy = f[format!("{name}_policy").as_str()];
        let started = std::time::Instant::now();
        let proven = std::panic::catch_unwind(|| aggregation::sofi::token_policy::<StableProver>(policy));
        let (r, out) = match proven {
            Ok(Ok((r, _plan, out))) => (r, out),
            other => {
                let why = match other {
                    Ok(Err(e)) => format!("{e}"),
                    _ => "the node's run fails".to_string(),
                };
                eprintln!("TP {name:20} no proof ({why}) Core={core}");
                assert_eq!(core, "invalid: TokenPolicyDoesNotParse", "{name}: only a policy Core does not parse has no proof");
                unproven.push(name.clone());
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
        assert_eq!((run.device[0], run.device[16]), (1, 1), "{name}: the run is the whole read");
        assert_eq!(run.genesis, r.fact(), "{name}: the run states F_tp");
        let ours = permitted(&commit, Some(&r));
        let agrees = match &ours {
            Ok(Ok(())) => core == "permitted",
            Ok(Err(v)) => core == format!("invalid: {v}"),
            Err(_) => core == "refused: NonVerifyingObject",
        };
        assert!(agrees, "{name}: the reader over the proven fact gives Core's verdict ({core})");
        worst_all = worst_all.max(worst);
        eprintln!(
            "TP {name:20} proofs={} worst={worst} margin={} ms={} reader={ours:?} Core={core}",
            out.proofs.len(),
            GATE - worst,
            started.elapsed().as_millis()
        );
    }
    if only.is_none() {
        assert_eq!(
            unproven,
            ["x_dup_signer", "x_trailing", "x_wrapper", "x_ticker", "x_bad_utf8", "x_blank_alias", "x_rule", "x_empty_blob"]
        );
    }
    eprintln!("TP worst={worst_all} margin={}", GATE - worst_all);
}
