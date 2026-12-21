//! Research build: the reserve step's guest functions run alone (`guests/econ_final.py`, no node):
//!
//! - `rs_bound`: n is a generation the reserve has exactly when n ≤ 800,000,000, and the remaining supply it writes
//!   is S − 10,000 n;
//! - `fx_reserve_fact`: the facts node's F_res names each field of a claim one by one, and a carry differing in any
//!   one of them has another fact.
//!
//! The release itself is read in the reserve step's one proof by `guests/rel_seg.py` (tests/release_segments.rs).

use lean_vm_core::cpu::execute;
use primitives::field::F128;
use std::sync::OnceLock;
use vault_step::econ_final_program as efp;
use vault_step::program::{Witness, cells};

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

/// fx_reserve_fact over the hinted cells of a statement, publishing the fact it states.
fn reserve_fact_program() -> &'static isa::Program {
    static P: OnceLock<isa::Program> = OnceLock::new();
    P.get_or_init(|| {
        program_with(
            "def main():\n    rc = HeapBuf(38)\n    hint_witness(rc[0:38], \"t_rc\")\n    rq = HeapBuf(20)\n    \
             f = fx_reserve_fact(rc, rq)\n    pub = GEN ** 0\n    pub[1] = f[0]\n    pub[GEN] = f[1]\n    return\n",
        )
    })
}

fn reserve_fact_run(slot: &efp::Slot, fact: &[u8; 32]) -> Result<usize, String> {
    run(reserve_fact_program(), &vec![("t_rc".to_string(), vec![slot.to_vec()])], cells(fact))
}

/// The facts node's F_res names each field of a claim one by one (`fx_reserve_fact`): for a carry, the fact the guest
/// states from its cells is `reserve::claim_fact`'s, and a carry that differs from it in any one field F_res names
/// (the release's address, the generation, the set, the recipient's genesis and device, the position, the operation
/// digest, either half of the claimant's key) has another fact, so the claim that owes the first carry's F_res is not
/// discharged by it. The fields F_res does not name are the carry's own, bound by its proof, and leave the fact as it
/// is. A statement of another kind, or a carry still owing, has no fact. The generation is a value: at 200 (a varint
/// of two bytes in a release) the facts node states its own fact, and refuses the fact of generation 5.
#[test]
fn the_facts_node_names_every_field_of_the_claim_in_f_res() {
    use vault_step::reserve::{self as rv, Carry};
    let mut key = [0u8; vault_step::spx::PK_BYTES];
    for (i, b) in key.iter_mut().enumerate() {
        *b = 100 + i as u8;
    }
    let base = Carry {
        generation: 5,
        storage_set_id: [1; 32],
        root: [2; 32],
        digest: [3; 32],
        step: [4; 32],
        step_prev: [5; 32],
        recipient_genesis: [6; 32],
        recipient_device: [7; 32],
        operation_digest: [8; 32],
        position: 3,
        key,
        authority: [10; 32],
        parent: [11; 32],
        owed: [0; 32],
        history: [12; 32],
    };
    let fact = rv::claim_fact(&base).expect("a carry owing nothing");
    assert_eq!(reserve_fact_run(&base.slot(), &fact), Ok(0), "the guest states the reference's fact");
    let mut other = fact;
    other[0] ^= 1;
    assert!(reserve_fact_run(&base.slot(), &other).is_err(), "another fact");
    let flip = |mut d: [u8; 32]| {
        d[31] ^= 1;
        d
    };
    let named: Vec<(&str, Carry)> = vec![
        ("the release's address", Carry { step: flip(base.step), ..base }),
        ("the generation", Carry { generation: 6, ..base }),
        ("the generation 200, a varint of two bytes", Carry { generation: 200, ..base }),
        ("the set", Carry { storage_set_id: flip(base.storage_set_id), ..base }),
        ("the recipient's genesis", Carry { recipient_genesis: flip(base.recipient_genesis), ..base }),
        ("the recipient's device", Carry { recipient_device: flip(base.recipient_device), ..base }),
        ("the position", Carry { position: 4, ..base }),
        ("the operation digest", Carry { operation_digest: flip(base.operation_digest), ..base }),
        ("the key's first half", Carry { key: { let mut k = key; k[0] ^= 1; k }, ..base }),
        ("the key's second half", Carry { key: { let mut k = key; k[63] ^= 1; k }, ..base }),
    ];
    for (what, c) in &named {
        let own = rv::claim_fact(c).expect("a carry owing nothing");
        assert_ne!(own, fact, "{what}: another fact");
        assert_eq!(reserve_fact_run(&c.slot(), &own), Ok(0), "{what}: the guest states the reference's fact");
        assert!(reserve_fact_run(&c.slot(), &fact).is_err(), "{what}: not the first carry's fact");
    }
    let unnamed: Vec<(&str, Carry)> = vec![
        ("X_g", Carry { root: flip(base.root), ..base }),
        ("d_g", Carry { digest: flip(base.digest), ..base }),
        ("step_{g-1}", Carry { step_prev: flip(base.step_prev), ..base }),
        ("the entry's authority fact", Carry { authority: flip(base.authority), ..base }),
        ("the parent's statement", Carry { parent: flip(base.parent), ..base }),
        ("the history root", Carry { history: flip(base.history), ..base }),
    ];
    for (what, c) in &unnamed {
        assert_eq!(rv::claim_fact(c), Ok(fact), "{what}");
        assert_eq!(reserve_fact_run(&c.slot(), &fact), Ok(0), "{what}");
    }
    // A register carry's mark (3) with the same cells, and a carry still owing: no fact.
    assert!(reserve_fact_run(&efp::slot(3, base.generation, &base.digests()), &fact).is_err(), "mark 3");
    let owing = Carry { owed: [1; 32], ..base };
    assert!(rv::claim_fact(&owing).is_err());
    assert!(reserve_fact_run(&owing.slot(), &fact).is_err(), "a carry still owing");
}
