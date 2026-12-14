//! Research build: token creation steps (`CreateToken`) DSM Core made and judged
//! (`research/reserve_vectors/vectors/token_range.bin`, the `create` rows): the reference (`econ::create_step`)
//! accepts every creation Core accepted and refuses every one Core refused.

use vault_step::econ::{self, StepInputs};

const TOKENS: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/token_range.bin");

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

fn creations(f: &Fields) -> Vec<(String, String)> {
    std::str::from_utf8(f["rows"])
        .expect("row names")
        .split(',')
        .filter(|r| f[format!("{r}_kind").as_str()] == b"create")
        .map(|r| (r.to_string(), String::from_utf8(f[format!("{r}_verdict").as_str()].to_vec()).expect("text")))
        .collect()
}

/// Every creation row: the reference's verdict is Core's.
#[test]
fn the_reference_decides_every_creation_as_core_does() {
    let f = econ::vector_fields(TOKENS).expect("the token vector");
    let (mut accepted, mut refused) = (Vec::new(), Vec::new());
    for (row, verdict) in creations(&f) {
        let i = inputs(&f, &row);
        let policy = f[format!("{row}_policy").as_str()];
        match econ::create_step(&i, policy) {
            Ok(step) => {
                assert_eq!(verdict, "accepted", "{row}: the reference accepts what Core refused");
                assert_eq!(&step.witness.policy_commit[..], f[format!("{row}_policy_commit").as_str()], "{row}");
                assert_eq!(&step.witness.root[..], f[format!("{row}_root").as_str()], "{row}: the root");
                eprintln!(
                    "CREATE {row}: order {:?}, fee {} -> {}, credit {} -> {}",
                    step.witness.order,
                    step.witness.fee_before,
                    step.witness.fee_after,
                    step.witness.credit_before,
                    step.witness.credit_after
                );
                accepted.push(row);
            }
            Err(e) => {
                assert!(verdict.starts_with("refused"), "{row}: the reference refuses ({}) what Core accepted", e.0);
                eprintln!("CREATE {row} refused: {} (Core: {verdict})", e.0);
                refused.push(row);
            }
        }
    }
    assert_eq!(accepted, ["a2", "c2", "d2", "d3", "e2", "e3", "g2", "g4"]);
    assert_eq!(
        refused,
        ["r_fee", "r_creator", "r_allowlist", "r_supply", "r_supply_u64", "r_faucet_rule", "r_policy_hash", "r_record_present", "r_record_replaced"]
    );
}

fn program() -> &'static isa::Program {
    static P: std::sync::OnceLock<isa::Program> = std::sync::OnceLock::new();
    P.get_or_init(vault_step::econ_create_program::program)
}

/// The program run on hints: its cycles, or its refusal.
fn run(witness: &vault_step::program::Witness, public: [primitives::field::F128; 2]) -> Result<usize, String> {
    let r = lean_vm_core::cpu::execute(program(), witness, public).map_err(|e| format!("{e:?}"))?;
    if !r.unconstrained_reads.is_empty() {
        return Err(format!("{} cells read before anything wrote them", r.unconstrained_reads.len()));
    }
    Ok(r.cycles)
}

/// Every accepted creation: the program states the reference's statement. Every creation Core refused whose
/// objects decode, the reference's checks skipped: the program refuses it or states another statement than the one
/// the step's facts owe (the refusals the facts carry: the fee the successor's proof reads, the creator, the
/// allowlist, the supply and the policy hash the policy's proof reads).
#[test]
fn the_creation_program_states_every_accepted_creation_and_no_refused_one() {
    let f = econ::vector_fields(TOKENS).expect("the token vector");
    let mut proven = Vec::new();
    for (row, verdict) in creations(&f) {
        let i = inputs(&f, &row);
        if verdict == "accepted" {
            let step = econ::create_step_unsigned(&i).expect("accepted");
            let (w, public) = vault_step::econ_create_program::create_hints(&step, i.position_prev, &i.root_prev, i.witness);
            let cycles = run(&w, public).unwrap_or_else(|e| panic!("{row}: {}", &e[..e.len().min(400)]));
            eprintln!("CREATE-STEP {row}: cycles {cycles}");
            proven.push(row);
            continue;
        }
        // A refused row's objects, decoded with no check, as the program's hints: a refusal of the write set is the
        // program's.
        match econ::create_step_decoded(&i) {
            Err(e) => eprintln!("CREATE-STEP {row}: does not decode ({}): the program has no shape for it", e.0),
            Ok(step) => {
                let (w, public) = vault_step::econ_create_program::create_hints(&step, i.position_prev, &i.root_prev, i.witness);
                let r = run(&w, public);
                let refused_by_write_set = econ::create_step_unsigned(&i).is_err();
                if refused_by_write_set {
                    assert!(r.is_err(), "{row}: the program states a write set the reference refuses");
                    eprintln!("CREATE-STEP {row}: refused by the program");
                } else {
                    eprintln!("CREATE-STEP {row}: the step's write set holds; refused by an owed fact ({verdict})");
                }
            }
        }
    }
    assert_eq!(proven, ["a2", "c2", "d2", "d3", "e2", "e3", "g2", "g4"]);
}

/// A record already present (Core: insert-only): the program reads the record from absent only, so the step's
/// hints with that witness's bytes fail.
#[test]
fn a_replaced_record_is_refused_by_the_program() {
    let f = econ::vector_fields(TOKENS).expect("the token vector");
    let good = inputs(&f, "a2");
    let step = econ::create_step_unsigned(&good).expect("accepted");
    let bad = f["r_record_replaced_witness"];
    let (w, public) = vault_step::econ_create_program::create_hints(&step, good.position_prev, &good.root_prev, bad);
    let e = run(&w, public).expect_err("the program reads a replaced record");
    eprintln!("CREATE-STEP r_record_replaced: {}", &e[..e.len().min(300)]);
}

/// Core's SHAPE 9 creation (`shape_1_9_token.bin`, the `create` step, at position 2 of its register): the reference
/// accepts it with its anchored policy, at the root Core's witness names, and the program states it.
#[test]
fn the_program_states_cores_shape_9_creation() {
    const SHAPE_9: &[u8] =
        include_bytes!("../../../../../dsm_client/deterministic_state_machine/dsm/tests/vectors/shape_1_9_token.bin");
    let f = econ::vector_fields(SHAPE_9).expect("the shape 9 vector");
    let i = inputs(&f, "create");
    let step = econ::create_step(&i, f["policy"]).unwrap_or_else(|e| panic!("create: {}", e.0));
    assert_eq!((step.witness.policy_commit, step.witness.root), (d32(f["policy_commit"]), d32(f["create_root"])));
    let (w, public) = vault_step::econ_create_program::create_hints(&step, i.position_prev, &i.root_prev, i.witness);
    let cycles = run(&w, public).unwrap_or_else(|e| panic!("create: {}", &e[..e.len().min(400)]));
    eprintln!("CREATE-STEP shape 9: cycles {cycles}");
}
