//! Research build: SoFi setups, market vault creations and escrow vault creations DSM Core made and judged from a
//! receiver's kept state (`research/reserve_vectors/vectors/sofi_range.bin`, its `setup`, `vault` and `escrow`
//! rows): the reference (`econ::sofi_step`) accepts every one Core accepted and refuses every one Core refused, and
//! states of each accepted creation the vault Core's producer recorded.

use vault_step::econ::{self, SofiKind, StepInputs};

const SOFI: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_range.bin");

type Fields = std::collections::BTreeMap<&'static str, &'static [u8]>;

fn d32(bytes: &[u8]) -> [u8; 32] {
    bytes.try_into().expect("32 bytes")
}

pub fn inputs(f: &Fields, row: &str) -> StepInputs<'static> {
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

/// The SoFi rows: name, kind, verdict.
pub fn sofi_rows(f: &Fields) -> Vec<(String, String, String)> {
    std::str::from_utf8(f["rows"])
        .expect("row names")
        .split(',')
        .filter(|r| matches!(f[format!("{r}_kind").as_str()], b"setup" | b"vault" | b"escrow"))
        .map(|r| {
            let text = |n: &str| String::from_utf8(f[format!("{r}_{n}").as_str()].to_vec()).expect("text");
            (r.to_string(), text("kind"), text("verdict"))
        })
        .collect()
}

/// Every SoFi row: the reference's verdict is Core's; of an accepted creation, the vault and genesis root are the
/// ones Core's producer recorded, and of an accepted setup its vault.
#[test]
fn the_reference_decides_every_sofi_step_as_core_does() {
    let f = econ::vector_fields(SOFI).expect("the SoFi vector");
    let (mut accepted, mut refused) = (Vec::new(), Vec::new());
    for (row, kind, verdict) in sofi_rows(&f) {
        let i = inputs(&f, &row);
        match econ::sofi_step(&i) {
            Ok(step) => {
                assert_eq!(verdict, "accepted", "{row}: the reference accepts what Core refused");
                let s = &step.semantic;
                let want = match kind.as_str() {
                    "setup" => SofiKind::Setup,
                    "vault" => SofiKind::Vault,
                    _ => SofiKind::Escrow,
                };
                assert_eq!(s.kind, want, "{row}: the kind");
                assert_eq!(step.step_values, step.values.x, "{row}: the step's values digest is not the one its read states");
                assert_eq!(&step.witness.root[..], f[format!("{row}_root").as_str()], "{row}: the root");
                if let Some(v) = f.get(format!("{row}_vault_id").as_str()) {
                    assert_eq!(&s.vault_id[..], *v, "{row}: the vault");
                }
                if let Some(r) = f.get(format!("{row}_genesis_root").as_str()) {
                    assert_eq!(&s.root[..], *r, "{row}: the genesis root");
                }
                eprintln!("SOFI {row} ({kind}): accepted, {} mutations, values {:02x?}", step.witness.mutations.len(), &step.values.x[..4]);
                accepted.push(row);
            }
            Err(why) => {
                assert_ne!(verdict, "accepted", "{row}: the reference refuses what Core accepted: {}", why.0);
                eprintln!("SOFI {row} ({kind}): refused, {} (Core: {verdict})", why.0);
                refused.push(row);
            }
        }
    }
    assert_eq!(accepted, ["a3", "a4", "a5", "a6", "b2", "b3", "x_setup_sig", "x_vault_sig"], "the accepted rows");
    assert_eq!(refused.len(), 16, "the refused rows: {refused:?}");
}

fn program() -> &'static isa::Program {
    static P: std::sync::OnceLock<isa::Program> = std::sync::OnceLock::new();
    P.get_or_init(|| {
        // `SOFI_DUMP=path`: the composed source, to read an execution fault's line against.
        if let Ok(path) = std::env::var("SOFI_DUMP") {
            std::fs::write(path, vault_step::econ_sofi_program::source()).expect("write SOFI_DUMP");
        }
        vault_step::econ_sofi_program::program()
    })
}

/// The program run on hints: its cycles, or its refusal.
fn run(witness: &vault_step::program::Witness, public: [primitives::field::F128; 2]) -> Result<usize, String> {
    let r = lean_vm_core::cpu::execute(program(), witness, public).map_err(|e| format!("{e:?}"))?;
    if !r.unconstrained_reads.is_empty() {
        return Err(format!("{} cells read before anything wrote them", r.unconstrained_reads.len()));
    }
    Ok(r.cycles)
}

/// Every accepted SoFi step: the program states the reference's statement. Every step Core refused whose objects
/// decode, the reference's checks skipped: the program refuses it when the reference's write-set checks refuse it;
/// when it runs on a step the reference refuses, the values digest X it states is not the one the successor read
/// states of the head (the head's owner, position or root is not the step's), so the fact it owes is one no
/// successor evidence proves (`sofi_range`); otherwise the refusal is a signature's.
#[test]
fn the_sofi_program_states_every_accepted_step_and_no_refused_one() {
    let f = econ::vector_fields(SOFI).expect("the SoFi vector");
    let (mut proven, mut unbound) = (Vec::new(), Vec::new());
    for (row, kind, verdict) in sofi_rows(&f) {
        let i = inputs(&f, &row);
        if verdict == "accepted" {
            let step = econ::sofi_step_unsigned(&i).expect("accepted");
            let (w, public) = vault_step::econ_sofi_program::sofi_hints(&step, i.position_prev, &i.root_prev, i.witness);
            let cycles = run(&w, public).unwrap_or_else(|e| panic!("{row}: {}", &e[..e.len().min(400)]));
            eprintln!("SOFI-STEP {row} ({kind}): cycles {cycles}");
            proven.push(row);
            continue;
        }
        match econ::sofi_step_decoded(&i) {
            Err(e) => eprintln!("SOFI-STEP {row} ({kind}): does not decode ({}): the program has no shape for it", e.0),
            Ok(step) => {
                let refused_here = econ::sofi_step_unsigned(&i).is_err();
                let r = std::panic::catch_unwind(|| {
                    let (w, public) = vault_step::econ_sofi_program::sofi_hints(&step, i.position_prev, &i.root_prev, i.witness);
                    run(&w, public)
                });
                match r {
                    Ok(Ok(_)) => {
                        let other = step.step_values != step.values.x;
                        assert!(!refused_here || other, "{row}: the program states a step the reference refuses, its X the read's");
                        if refused_here {
                            unbound.push(row.clone());
                        }
                        let said = if refused_here { "its X is not the read's: the owed fact is unprovable" } else { "the step holds; refused by a signature" };
                        eprintln!("SOFI-STEP {row} ({kind}): {said} ({verdict})");
                    }
                    Ok(Err(e)) => {
                        assert!(refused_here, "{row}: the program refuses a step the reference accepts: {}", &e[..e.len().min(300)]);
                        eprintln!("SOFI-STEP {row} ({kind}): refused by the program: {}", &e[..e.len().min(200)]);
                    }
                    Err(_) => {
                        assert!(refused_here, "{row}: no hints for a step the reference accepts");
                        eprintln!("SOFI-STEP {row} ({kind}): its objects state no hints the program could take");
                    }
                }
            }
        }
    }
    assert_eq!(proven, ["a3", "a4", "a5", "a6", "b2", "b3", "x_setup_sig", "x_vault_sig"]);
    // Exactly these refused steps does the program state (their X not the read's): any other it states fails here.
    // `sofi_range::no_refused_sofi_step_has_a_proof` names each and shows its successor proves another fact.
    assert_eq!(
        unbound,
        ["r_setup_foreign", "r_setup_position", "r_setup_root", "r_vault_position", "r_vault_owner"],
        "the refused steps the program states"
    );
}

/// A relationship leaf already present (Core: "a setup inserts a relationship leaf from zero; it never replaces
/// one"): the program reads the record from absent only, so a setup's hints with that witness's bytes
/// (`r_setup_twice`, a second setup of a6's vault at A's position 7) fail. The setup's own hints are x_setup_sig's,
/// a setup at the same position.
#[test]
fn a_replaced_relationship_leaf_is_refused_by_the_program() {
    let f = econ::vector_fields(SOFI).expect("the SoFi vector");
    let good = inputs(&f, "x_setup_sig");
    let step = econ::sofi_step_unsigned(&good).expect("accepted");
    let bad = f["r_setup_twice_witness"];
    let (w, public) = vault_step::econ_sofi_program::sofi_hints(&step, good.position_prev, &good.root_prev, bad);
    let e = run(&w, public).expect_err("the program reads a replaced relationship leaf");
    eprintln!("SOFI-STEP r_setup_twice: {}", &e[..e.len().min(300)]);
}
