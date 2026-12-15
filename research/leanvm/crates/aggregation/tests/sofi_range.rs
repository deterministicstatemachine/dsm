//! Research build: SoFi setups, market vault creations and escrow vault creations (DSM Core's SofiSetup,
//! SofiVaultCreate, EscrowVaultCreate) proven through the economic node, on the steps Core made and judged
//! (`research/reserve_vectors/vectors/sofi_range.bin`), each register carried from its faucet claim.
//!
//! A SoFi step is proven as every step is: the step (`es_sofi`, `guests/econ_sofi.py`) extending the register's carry,
//! the merge of the claim registered for it, the facts it owes and the discharge to a carry owing nothing. It owes,
//! after its authority's fact unless inherited, its successor fact (`facts::sofi_successor`: the evidence read as Core
//! reads it, the device's signature verified in the proof holding its bytes, the digest of the operation's head the
//! step's statement names, a market vault's funding policies and an escrow's terms read where only the evidence holds
//! them).
//!
//! `TOKEN` lines: what each proof is, its committed words (for a proof holding a signature, also at Core's signature
//! bound, 16,830 chain steps) with the margin under 2^24, and its time.
//!
//! - `register_a_…`: a1 faucet, a2 creation of T, a3 market vault of ERA and T, a4 escrow of ERA, a5 escrow of T,
//!   a6 setup with its own market vault, a7 creation of NT; then x_setup_sig and x_vault_sig, each from a7's carry.
//! - `register_b_…`: b1 faucet, b2 and b3 setups with A's market vault and A's ERA escrow vault.
//! - Refused rows: no proof of what they owe (`no_refused_sofi_step_has_a_proof`).
//! - `register_s_…` (`reserve_vectors/vectors/sofi_shared_signer.bin`): s1 faucet, s2 and s3 creations of two tokens
//!   whose policies name the same signer key, s4 a market vault of the two, both policies carried. Core parses each
//!   carried policy on its own, so the key is distinct within each policy's signer set; the successor read begins each
//!   policy's parse afresh (`guests/succ_seg.py` `ss_len`). `r_shared_dup` (the second policy naming the key twice,
//!   Core: "names a signer twice"): no proof.

include!("common/sofi_register.rs");

const TOKENS: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_range.bin");
/// The faucet releases of the vector's registers in the reserve's order (generations 1 and 2).
const RELEASES: [&str; 2] = ["a1", "b1"];

fn fields() -> Fields {
    econ::vector_fields(TOKENS).expect("a vector of named fields")
}

/// One owner's two tokens, their policies naming one signer key, funding one market vault.
const SHARED: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_shared_signer.bin");

fn carried(rows: &[&str], then: &[&str]) -> Vec<(String, Proven)> {
    carried_in(&fields(), &RELEASES, rows, then)
}

#[test]
fn register_a_is_carried_through_its_vault_creations_and_setup() {
    carried(&["a1", "a2", "a3", "a4", "a5", "a6", "a7"], &["x_setup_sig", "x_vault_sig"]);
}

#[test]
fn register_b_is_carried_through_its_setups() {
    carried(&["b1", "b2", "b3"], &[]);
}

/// Register S: its faucet claim, its two tokens' creations (one signer key in both policies) and the market vault of
/// the two carrying both policies, each proven from the carry before it to a carry owing nothing. The creation that
/// carries a second policy naming the key twice (`r_shared_dup`, refused by Core) has no proof of its successor, as a
/// debit's or a credit's, and the step reference refuses it.
#[test]
fn register_s_is_carried_through_a_vault_of_one_owners_two_tokens() {
    let f = econ::vector_fields(SHARED).expect("a vector of named fields");
    let rows: Vec<&str> = std::str::from_utf8(f["rows"]).expect("row names").split(',').collect();
    assert_eq!(rows, ["s1", "s2", "s3", "r_shared_dup", "s4"]);
    for row in ["s1", "s2", "s3", "s4"] {
        assert_eq!(field(&f, row, "verdict"), b"accepted", "{row}");
    }
    let dup = "r_shared_dup";
    let verdict = std::str::from_utf8(field(&f, dup, "verdict")).expect("words");
    assert!(verdict.starts_with("refused: ") && verdict.contains("names a signer twice"), "{dup}: {verdict}");
    let i = inputs(&f, dup);
    assert!(econ::sofi_step(&i).is_err(), "{dup}: the reference accepts a step Core refused");
    let key: [u8; PK_BYTES] = econ::claim(i.claim).expect("Core's claim").0.key;
    assert!(stream::read(i.successor).is_err(), "{dup}: the reference reads its successor");
    // The digest the device signed, of what the planner reads (it reads past the key named twice), so the refusal is
    // the read's, not the signature's.
    let plan = vault_step::successor_seg_program::Plan::new(i.successor, &[]);
    let end = &plan.segments[plan.segments.len() - 1].to;
    let signed = econ::substrate_sign_digest(&i.genesis, &i.device, &end.c_dsm_plus, &end.operation_digest);
    StableProver::init();
    for of in [Of::Debit, Of::Credit] {
        assert!(succ::prove::<StableProver>(i.successor, key, signed, of).is_err(), "{dup}: a proof of its successor");
    }
    eprintln!("TOKEN {dup}: refused by Core ({verdict}), its successor: no proof");
    let carries = carried_in(&f, &["s1"], &["s1", "s2", "s3", "s4"], &[]);
    let k = carries.last().expect("s4's carry").1 .0.economic.expect("the carry");
    assert_eq!((k.kind, k.position, k.root, k.owed), (EconomicKind::Carry, 4, d32(field(&f, "s4", "root")), [0; 32]));
}

/// Every SoFi step Core refused: no proof of what it owes. Its step program refuses it (no step proof, so nothing is
/// owed), or its objects do not decode as a SoFi step and its successor has no proof, or the successor's proof states
/// another fact than the one the step owes.
#[test]
fn no_refused_sofi_step_has_a_proof() {
    StableProver::init();
    let f = fields();
    let rows: Vec<&str> = std::str::from_utf8(f["rows"]).expect("row names").split(',').collect();
    let mut seen = Vec::new();
    for row in rows.into_iter().filter(|r| matches!(field(&f, r, "kind"), b"vault" | b"escrow" | b"setup") && field(&f, r, "verdict") != b"accepted") {
        let i = inputs(&f, row);
        assert!(econ::sofi_step(&i).is_err(), "{row}: the reference accepts a step Core refused");
        let key: [u8; PK_BYTES] = econ::claim(i.claim).expect("Core's claim").0.key;
        let signed = stream::read(i.successor).map(|s| stream::signed(&s, &i.genesis, &i.device)).unwrap_or([0; 32]);
        let step = match econ::sofi_step_decoded(&i) {
            Ok(step) => step,
            Err(e) => {
                // Nothing to owe: the step's objects do not decode as a SoFi step. Its successor read is still
                // tried. A witness that does not decode (a relationship leaf replaced) leaves the successor as Core
                // made it: its fact may prove, and the step program refuses the witness (`sofi_steps`).
                let r = succ::prove::<StableProver>(i.successor, key, signed, Of::Debit);
                let read = stream::read(i.successor).is_ok();
                assert!(read || r.is_err(), "{row}: a proof of a successor the reference does not read");
                let said = if r.is_err() { "its successor: no proof" } else { "its successor proves; the step program refuses the witness" };
                eprintln!("TOKEN {row}: does not decode ({}); {said}", e.0);
                seen.push(format!("{row}: does not decode; {said}"));
                continue;
            }
        };
        // The step program on the step's own hints (the interpreter: a step it refuses has no proof).
        let (w, public) = vault_step::econ_sofi_program::sofi_hints(&step, i.position_prev, &i.root_prev, i.witness);
        let program = vault_step::econ_sofi_program::program();
        let runs = lean_vm_core::cpu::execute(&program, &w, public).is_ok_and(|r| r.unconstrained_reads.is_empty());
        if !runs {
            assert!(econ::sofi_step_unsigned(&i).is_err(), "{row}: the program refuses a step the reference accepts");
            eprintln!("TOKEN {row}: the step program refuses it");
            seen.push(format!("{row}: step program"));
            continue;
        }
        let owed = vault_step::facts::sofi_successor(
            &step.successor.addr,
            &step.successor.c_dsm_plus,
            &step.successor.operation_digest,
            &key,
            &signed,
            &step.step_values,
        );
        let r = succ::prove::<StableProver>(i.successor, key, signed, Of::Debit).map(|p| p.facts.0.economic.expect("a list").network);
        let owed_proven = r.as_ref().ok() == Some(&vault_step::facts::list(&[owed]));
        assert!(!owed_proven, "{row}: the owed fact proven for a step Core refused");
        let said = if r.is_err() { "no proof" } else { "another fact than the owed one" };
        eprintln!("TOKEN {row}: the step program states it; its successor: {said}");
        seen.push(format!("{row}: successor {said}"));
    }
    eprintln!("TOKEN refused SoFi steps: {seen:#?}");
    // Each refused row by name and why it has no proof. The rows the step program states (`sofi_steps`:
    // r_setup_foreign, r_setup_position, r_setup_root, r_vault_position, r_vault_owner) each owe a fact their
    // successor's proof does not state.
    assert_eq!(
        seen,
        [
            "r_setup_twice: does not decode; its successor proves; the step program refuses the witness",
            "r_setup_foreign: successor another fact than the owed one",
            "r_setup_position: successor another fact than the owed one",
            "r_setup_root: successor another fact than the owed one",
            "r_vault_root: step program",
            "r_vault_amounts: does not decode; its successor: no proof",
            "r_vault_position: successor another fact than the owed one",
            "r_vault_policy: does not decode; its successor: no proof",
            "r_vault_pair: does not decode; its successor: no proof",
            "r_vault_owner: successor another fact than the owed one",
            "r_vault_funding: does not decode; its successor: no proof",
            "r_vault_unordered: does not decode; its successor: no proof",
            "r_vault_nontransferable: does not decode; its successor: no proof",
            "r_escrow_reserve_b: step program",
            "r_escrow_terms: does not decode; its successor: no proof",
            "r_escrow_token: step program",
        ],
        "the refused rows"
    );
}
