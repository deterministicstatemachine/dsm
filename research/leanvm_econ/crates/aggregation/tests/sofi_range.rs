//! Research build: SoFi setups, market vault creations and escrow vault creations (DSM Core's SofiSetup,
//! SofiVaultCreate, EscrowVaultCreate) proven through the economic node, on the steps Core made and judged
//! (`research/reserve_vectors/vectors/sofi_range.bin`), each register carried from its faucet claim.
//!
//! A SoFi step is one proof, as every transition is (`EconomicWork::Transition`): the step (`es_sofi`,
//! `guests/econ_sofi.py`) over the register's carry before it, the merge of the claim registered for it, and its
//! successor evidence read in one segment (the digest of the operation's head the step's statement names, an escrow's
//! terms), closed in one trace. A market vault's funding policies are hashed in the read, not parsed; the device's
//! signatures and its authority are not read: Core checks those natively for the current claim (owner, 2026-12-21).
//!
//! `TOKEN` lines: what each proof is, its committed words with the margin under the gate, and its time.
//!
//! - `register_a_…`: a1 faucet, a2 creation of T, a3 market vault of ERA and T, a4 escrow of ERA, a5 escrow of T,
//!   a6 setup with its own market vault, a7 creation of NT; then x_setup_sig and x_vault_sig, each from a7's carry.
//! - `register_b_…`: b1 faucet, b2 and b3 setups with A's market vault and A's ERA escrow vault.
//! - Refused rows: the predicate refusing each (`no_refused_sofi_step_has_a_proof`).
//! - `register_s_…` (`reserve_vectors/vectors/sofi_shared_signer.bin`): s1 faucet, s2 and s3 creations of two tokens
//!   whose policies name the same signer key, s4 a market vault of the two, both policies carried. `r_shared_dup`
//!   (the second policy naming the key twice, Core: "names a signer twice"): refused by the reference, Core's native
//!   policy check.

include!("common/sofi_register.rs");

use vault_step::spx::PK_BYTES;
use vault_step::successor_stream as stream;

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
    carried(
        &["a1", "a2", "a3", "a4", "a5", "a6", "a7"],
        &["x_setup_sig", "x_vault_sig"],
    );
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
    let rows: Vec<&str> = std::str::from_utf8(f["rows"])
        .expect("row names")
        .split(',')
        .collect();
    assert_eq!(rows, ["s1", "s2", "s3", "r_shared_dup", "s4"]);
    for row in ["s1", "s2", "s3", "s4"] {
        assert_eq!(field(&f, row, "verdict"), b"accepted", "{row}");
    }
    let dup = "r_shared_dup";
    let verdict = std::str::from_utf8(field(&f, dup, "verdict")).expect("words");
    assert!(
        verdict.starts_with("refused: ") && verdict.contains("names a signer twice"),
        "{dup}: {verdict}"
    );
    let i = inputs(&f, dup);
    assert!(
        econ::sofi_step(&i).is_err(),
        "{dup}: the reference accepts a step Core refused"
    );
    assert!(
        stream::read(i.successor).is_err(),
        "{dup}: the reference reads its successor"
    );
    eprintln!("TOKEN {dup}: refused by Core ({verdict}): its policy, Core's native check");
    let carries = carried_in(&f, &["s1"], &["s1", "s2", "s3", "s4"], &[]);
    let k = carries
        .last()
        .expect("s4's carry")
        .1
        .0
        .economic
        .expect("the carry");
    assert_eq!(
        (k.kind, k.position, k.root, k.owed),
        (
            EconomicKind::Carry,
            4,
            d32(field(&f, "s4", "root")),
            [0; 32]
        )
    );
}

/// Every SoFi step Core refused, and the predicate that refuses it. The reference (`econ::sofi_step`, Core's)
/// refuses each. A step whose objects do not decode as a SoFi step is printed with the reference's reason; a step the
/// step program refuses (run in the interpreter on its own hints) has no proof; a step whose successor's fact (as the
/// reference reads it) is not the one its step's values give is refused in the one proof, where the read's fact and
/// the merge's list are one value (`ec_transition`).
#[test]
fn no_refused_sofi_step_has_a_proof() {
    let f = fields();
    let rows: Vec<&str> = std::str::from_utf8(f["rows"])
        .expect("row names")
        .split(',')
        .collect();
    let mut seen = Vec::new();
    for row in rows.into_iter().filter(|r| {
        matches!(field(&f, r, "kind"), b"vault" | b"escrow" | b"setup")
            && field(&f, r, "verdict") != b"accepted"
    }) {
        let i = inputs(&f, row);
        assert!(
            econ::sofi_step(&i).is_err(),
            "{row}: the reference accepts a step Core refused"
        );
        let key: [u8; PK_BYTES] = econ::claim(i.claim).expect("Core's claim").0.key;
        let step = match econ::sofi_step_decoded(&i) {
            Ok(step) => step,
            Err(e) => {
                eprintln!("TOKEN {row}: does not decode ({})", e.0);
                seen.push(format!("{row}: does not decode"));
                continue;
            }
        };
        let (w, public) = vault_step::econ_sofi_program::sofi_hints(
            &step,
            i.position_prev,
            &i.root_prev,
            i.witness,
        );
        let program = vault_step::econ_sofi_program::program();
        let runs = lean_vm_core::cpu::execute(&program, &w, public)
            .is_ok_and(|r| r.unconstrained_reads.is_empty());
        if !runs {
            assert!(
                econ::sofi_step_unsigned(&i).is_err(),
                "{row}: the program refuses a step the reference accepts"
            );
            eprintln!("TOKEN {row}: the step program refuses it");
            seen.push(format!("{row}: step program"));
            continue;
        }
        let owed = stream::read(i.successor).ok().map(|summary| {
            let signed = stream::signed(&summary, &i.genesis, &i.device);
            vault_step::facts::sofi_successor(
                &step.successor.addr,
                &step.successor.c_dsm_plus,
                &step.successor.operation_digest,
                &key,
                &signed,
                &step.step_values,
            )
        });
        let read = stream::sofi_successor_fact(i.successor, &i.genesis, &i.device, &key);
        assert!(
            read.is_none() || owed.is_none() || read != owed,
            "{row}: the read's fact is the owed one"
        );
        eprintln!(
            "TOKEN {row}: the step program states it; its successor's fact is not the owed one"
        );
        seen.push(format!("{row}: successor another fact than the owed one"));
    }
    eprintln!("TOKEN refused SoFi steps: {seen:#?}");
    assert_eq!(
        seen,
        [
            "r_setup_twice: does not decode",
            "r_setup_foreign: successor another fact than the owed one",
            "r_setup_position: successor another fact than the owed one",
            "r_setup_root: successor another fact than the owed one",
            "r_vault_root: step program",
            "r_vault_amounts: does not decode",
            "r_vault_position: successor another fact than the owed one",
            "r_vault_policy: does not decode",
            "r_vault_pair: does not decode",
            "r_vault_owner: successor another fact than the owed one",
            "r_vault_funding: does not decode",
            "r_vault_unordered: does not decode",
            "r_vault_nontransferable: does not decode",
            "r_escrow_reserve_b: step program",
            "r_escrow_terms: does not decode",
            "r_escrow_token: step program",
        ],
        "the refused rows"
    );
}
