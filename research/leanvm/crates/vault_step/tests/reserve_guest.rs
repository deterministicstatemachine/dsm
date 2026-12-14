//! Research build: the reserve-lineage carry's guest functions run alone (`guests/econ_final.py`, no node), on Core's
//! releases of the reserve's lineage (`research/reserve_vectors`):
//!
//! - the release leaf (`fx_release`) states F_rel' of the releases at generations 1, 2 and 3 and positions 1 and 2,
//!   the fact the reference states, which names the parent root, generation and position it read; a release whose
//!   generation is zero (which Core's decoding refuses) is refused;
//! - `rs_bound`: n is a generation the reserve has exactly when n ≤ 800,000,000, and the remaining supply it writes
//!   is S − 10,000 n.

use lean_vm_core::cpu::execute;
use primitives::field::F128;
use std::sync::OnceLock;
use vault_step::econ::vector_fields;
use vault_step::econ_final_program as efp;
use vault_step::program::{Witness, cells};

const VECTOR: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/reserve_lineage.bin");

fn program_with(main: &str) -> isa::Program {
    let all = efp::source();
    let at = all.rfind("\ndef main():").expect("the finality program's main");
    let source = format!("{}\n{main}", &all[..at]);
    let ast = zkdsl_compiler::parse_with_replacements(&source, &efp::placeholders()).expect("the program parses");
    isa::Program::from(zkdsl_compiler::compile(&ast))
}

const TABS: &str = "    tabs = StackBuf(TAB_CELLS)\n    assert addr(tabs) == TAB\n    sx_tab_fill0(tabs)\n    sx_tab_fill123(tabs)\n";

fn run(p: &isa::Program, w: &Witness, public: [F128; 2]) -> Result<usize, String> {
    execute(p, w, public).map(|e| e.unconstrained_reads.len()).map_err(|e| {
        let e = format!("{e:?}");
        e[..e.len().min(200)].to_string()
    })
}

fn release_program() -> &'static isa::Program {
    static P: OnceLock<isa::Program> = OnceLock::new();
    P.get_or_init(|| {
        program_with(&format!("def main():\n{TABS}    f = fx_release()\n    pub = GEN ** 0\n    pub[1] = f[0]\n    pub[GEN] = f[1]\n    return\n"))
    })
}

/// rs_bound over the hinted n, publishing n and the remaining supply's eight bytes as it wrote them (big-endian, at
/// byte 92 of the state's message) read back as a value.
fn bound_program() -> &'static isa::Program {
    static P: OnceLock<isa::Program> = OnceLock::new();
    P.get_or_init(|| {
        program_with(&format!(
            "def main():\n{TABS}    xm = HeapBuf(172)\n    n = hint_witness(\"t_n\")\n    en = rs_bound(n, xm)\n    \
             rv = 0\n    for k in unroll(0, 8):\n        rv = rv + xm[GEN ** (92 + k)] * GEN ** (8 * (7 - k))\n    \
             pub = GEN ** 0\n    pub[1] = n\n    pub[GEN] = rv\n    return\n"
        ))
    })
}

fn bound_hints(n: u64, t: u64, r: u64) -> Witness {
    vec![
        ("t_n".to_string(), vec![vec![F128::new(n, 0)]]),
        ("rs_t".to_string(), vec![vec![F128::new(t, 0)]]),
        ("rs_r".to_string(), vec![vec![F128::new(r, 0)]]),
    ]
}

const S: u64 = 8_000_000_000_000;
const LAST: u64 = 800_000_000;

#[test]
fn rs_bound_holds_exactly_the_generations_the_reserve_has() {
    let p = bound_program();
    for n in [1u64, 2, 3, 127, 128, 65_536, LAST - 1, LAST] {
        let r = S - 10_000 * n;
        assert_eq!(run(p, &bound_hints(n, LAST - n, r), [F128::new(n, 0), F128::new(r, 0)]), Ok(0), "n = {n}");
        // Another remaining supply, or another t, is refused.
        assert!(run(p, &bound_hints(n, LAST - n, r ^ 1), [F128::new(n, 0), F128::new(r ^ 1, 0)]).is_err(), "n = {n}, r ^ 1");
        assert!(run(p, &bound_hints(n, (LAST - n) ^ 1, r), [F128::new(n, 0), F128::new(r, 0)]).is_err(), "n = {n}, t ^ 1");
    }
    // Past the supply no t below 2^64 adds up, wrapping or not, and no r does either.
    for n in [LAST + 1, LAST + 2, u64::MAX] {
        for t in [LAST.wrapping_sub(n), 0, u64::MAX] {
            let r = S.wrapping_sub(10_000u64.wrapping_mul(n));
            assert!(run(p, &bound_hints(n, t, r), [F128::new(n, 0), F128::new(r, 0)]).is_err(), "n = {n}, t = {t}");
        }
    }
}

/// The releases of the lineage vector at generations 1, 2 and 3 (positions 1, 1, 1 and 2): Core decodes and verifies
/// each, the reference states its fact, and the leaf states the same fact, reading no unwritten cell.
#[test]
fn the_release_leaf_states_the_fact_of_every_generation() {
    let f = vector_fields(VECTOR).expect("named fields");
    for row in ["g1", "g2", "g3c", "g3"] {
        let e = f[format!("{row}_release").as_str()];
        let fact = efp::release_fact_of(e).unwrap_or_else(|| panic!("{row}: Core's release has a fact"));
        assert_eq!(fact, efp::release_fact_unchecked(e), "{row}");
        let read = vault_step::reserve::release_read(e).expect("a release");
        assert_eq!(fact, vault_step::facts::release(&read), "{row}: the fact names what the release holds");
        assert_eq!(run(release_program(), &efp::release_hints(e), cells(&fact)), Ok(0), "{row}");
        let mut other = fact;
        other[0] ^= 1;
        assert!(run(release_program(), &efp::release_hints(e), cells(&other)).is_err(), "{row}: another fact");
    }
}

/// `e` changed by `change`, then signed again under a test key: the claimant's key and the entry's AK replaced by it,
/// the recipient device recomputed, both signatures made again (as `zz_review_facts_hash.rs` does).
fn signed_again(e: &[u8], seed: u8, change: impl Fn(&mut Vec<u8>)) -> Vec<u8> {
    use dsm_sphincs::{SphincsVariant, generate_keypair_from_seed, sphincs_sign};
    use vault_step::econ::{TAG_DEVID, TAG_DIRECTORY_ENTRY, TAG_RELEASE_SIGN};
    use vault_step::reference::h;
    let mut e = e.to_vec();
    let kp = generate_keypair_from_seed(SphincsVariant::SPX256f, &[seed; 32]).expect("a key pair");
    let pk: [u8; vault_step::spx::PK_BYTES] = kp.public_key.clone().try_into().expect("64 bytes");
    change(&mut e);
    e[221..285].copy_from_slice(&pk);
    e[397..461].copy_from_slice(&pk);
    let device = h(TAG_DEVID, &[&pk, &e[287..319]]);
    e[113..145].copy_from_slice(&device);
    e[363..395].copy_from_slice(&device);
    let sig = vault_step::spx::SIG_BYTES;
    let entry_sig = sphincs_sign(&kp.secret_key, &h(TAG_DIRECTORY_ENTRY, &[&e[327..102_148]])).expect("a signature");
    e[efp::RELEASE_ENTRY_SIG_AT..efp::RELEASE_ENTRY_SIG_AT + sig].copy_from_slice(&entry_sig);
    let release_sig = sphincs_sign(&kp.secret_key, &h(TAG_RELEASE_SIGN, &[&e[4..152_008]])).expect("a signature");
    e[efp::RELEASE_SIG_AT..efp::RELEASE_SIG_AT + sig].copy_from_slice(&release_sig);
    e
}

/// A release whose generation byte or position byte is zero, or past one varint byte: Core's decoding refuses a zero
/// written out and the leaf has no layout for a longer varint. Signed again under a test key, so both signatures
/// verify: the reference has no fact, and the leaf refuses the bytes. The same release signed again with its
/// generation 5 and position 9 has both.
#[test]
fn the_release_leaf_refuses_a_zero_or_long_generation_and_position() {
    let f = vector_fields(VECTOR).expect("named fields");
    let e = f["g2_release"].to_vec();
    let x = signed_again(&e, 11, |x| {
        x[efp::RELEASE_GENERATION_AT] = 5;
        x[efp::RELEASE_POSITION_AT] = 9;
    });
    let fact = efp::release_fact_of(&x).expect("Core's checks accept it");
    assert_eq!(run(release_program(), &efp::release_hints(&x), cells(&fact)), Ok(0), "generation 5, position 9");
    for (at, b) in [(efp::RELEASE_GENERATION_AT, 0u8), (efp::RELEASE_POSITION_AT, 0), (efp::RELEASE_GENERATION_AT, 0x81), (efp::RELEASE_POSITION_AT, 0x80)] {
        let x = signed_again(&e, 13, |x| x[at] = b);
        assert_eq!(efp::release_fact_of(&x), None, "byte {at} = {b}");
        let fact = efp::release_fact_unchecked(&x);
        assert!(run(release_program(), &efp::release_hints(&x), cells(&fact)).is_err(), "byte {at} = {b}");
    }
}
