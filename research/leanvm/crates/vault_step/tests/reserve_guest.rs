//! Research build: the reserve-lineage carry's guest functions run alone (`guests/econ_final.py`, no node), on Core's
//! releases of the reserve's lineage (`research/reserve_vectors`):
//!
//! - the release leaf (`fx_release`) states F_rel' of the releases at generations 1, 2 and 3 and positions 1 and 2,
//!   the fact the reference states, which names the parent root, generation and position it read; it reads every
//!   varint width Core's encoding gives the generation and the position, one byte to ten (1, 127, 128, 16,383,
//!   16,384, 2^64 − 1), in every one of its hundred layouts; it refuses a generation or position of zero, a varint that is not minimal or past 2^64, and
//!   a layout the prover names that is not the bytes';
//! - `rs_bound`: n is a generation the reserve has exactly when n ≤ 800,000,000, and the remaining supply it writes
//!   is S − 10,000 n;
//! - `fx_reserve_fact`: the facts node's F_res names each field of a claim one by one, and a carry differing in any
//!   one of them has another fact;
//! - `efp::release_fact`: a release without a fact says why (a bad signature, in no layout of the leaf's, not a
//!   release).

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

/// Core's varint of a `uint64` (as `prost` writes it).
fn varint(mut v: u64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let b = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(b);
            return out;
        }
        out.push(b | 0x80);
    }
}

/// `e`, a release of one-byte varints, with the bytes `generation` and `position` written in place of its
/// generation's and position's, every later byte moved and the body's length written again, then signed again under
/// a test key: the claimant's key and the entry's AK replaced by it, the recipient device recomputed, both signatures
/// made again over the moved bytes, where the new layout places them.
fn relaid(e: &[u8], seed: u8, generation: &[u8], position: &[u8]) -> Vec<u8> {
    use dsm_sphincs::{SphincsVariant, generate_keypair_from_seed, sphincs_sign};
    use vault_step::econ::{TAG_DEVID, TAG_DIRECTORY_ENTRY, TAG_RELEASE_SIGN};
    use vault_step::reference::h;
    assert_eq!(efp::ReleaseLayout::of(e), Some(efp::ReleaseLayout::NARROWEST), "a release of one-byte varints");
    let kp = generate_keypair_from_seed(SphincsVariant::SPX256f, &[seed; 32]).expect("a key pair");
    let pk: [u8; vault_step::spx::PK_BYTES] = kp.public_key.clone().try_into().expect("64 bytes");
    let mut n = e.to_vec();
    n[221..285].copy_from_slice(&pk);
    n[397..461].copy_from_slice(&pk);
    let device = h(TAG_DEVID, &[&pk, &n[287..319]]);
    n[113..145].copy_from_slice(&device);
    n[363..395].copy_from_slice(&device);
    let body = [&n[4..73], generation, &n[74..146], position, &n[147..152_008]].concat();
    assert_eq!((varint(152_004), varint(body.len() as u64).len()), (n[1..4].to_vec(), 3), "the body's length, three bytes");
    let mut out = [&n[..1], &varint(body.len() as u64), &body, &n[152_008..]].concat();
    let k = generation.len() + position.len() - 2;
    let sig = vault_step::spx::SIG_BYTES;
    let entry_sig = sphincs_sign(&kp.secret_key, &h(TAG_DIRECTORY_ENTRY, &[&out[327 + k..102_148 + k]])).expect("a signature");
    out[102_152 + k..102_152 + k + sig].copy_from_slice(&entry_sig);
    let release_sig = sphincs_sign(&kp.secret_key, &h(TAG_RELEASE_SIGN, &[&out[4..152_008 + k]])).expect("a signature");
    out[152_012 + k..152_012 + k + sig].copy_from_slice(&release_sig);
    out
}

/// The leaf reads every width Core's encoding gives a generation and a position, one byte to ten: releases at
/// generation and position 1, 127, 128, 16,383, 16,384 and 2^64 − 1 (the ten-byte varint), and with the two widths
/// apart (one byte and ten, ten and one, two and nine). Each is in the layout of its widths, Core's checks accept it,
/// the reference's fact names the values it holds, and the leaf states that fact, reading no unwritten cell; another
/// fact is refused.
#[test]
fn the_release_leaf_reads_every_varint_width() {
    let f = vector_fields(VECTOR).expect("named fields");
    let e = f["g2_release"];
    let mut pairs: Vec<(u64, u64)> = [1u64, 127, 128, 16_383, 16_384, u64::MAX].into_iter().map(|v| (v, v)).collect();
    pairs.extend([(1, u64::MAX), (u64::MAX, 1), (200, 1 << 62)]);
    for (i, (g, p)) in pairs.into_iter().enumerate() {
        let x = relaid(e, 20 + i as u8, &varint(g), &varint(p));
        let layout = efp::ReleaseLayout::of(&x).expect("a layout");
        assert_eq!(layout, efp::ReleaseLayout::of_values(g, p), "generation {g}, position {p}");
        let fact = efp::release_fact_of(&x).unwrap_or_else(|| panic!("generation {g}, position {p}: Core's checks accept it"));
        assert_eq!(fact, efp::release_fact_unchecked(&x), "generation {g}, position {p}");
        let read = vault_step::reserve::release_read(&x).expect("a release");
        assert_eq!((read.generation, read.position), (g, p));
        assert_eq!(fact, vault_step::facts::release(&read), "generation {g}, position {p}: the fact names what it holds");
        let w = efp::release_hints(&x);
        assert_eq!(run(release_program(), &w, cells(&fact)), Ok(0), "generation {g}, position {p} ({layout:?})");
        let mut other = fact;
        other[0] ^= 1;
        assert!(run(release_program(), &w, cells(&other)).is_err(), "generation {g}, position {p}: another fact");
    }
}

/// Every layout the leaf has (one for each pair of widths, ten by ten, and so every shift of the tail from 0 to 18):
/// a release whose generation is the least value of its width (1, 128, 16,384, ..., 2^63) and whose position is the
/// greatest of its (127, 16,383, ..., 2^64 − 1), signed again under a test key. Core's checks accept each, the leaf
/// states the reference's fact reading no unwritten cell, and refuses another.
#[test]
fn the_release_leaf_reads_every_layout() {
    let f = vector_fields(VECTOR).expect("named fields");
    let e = f["g2_release"];
    let least = |w: usize| 1u64 << (7 * (w - 1));
    let greatest = |w: usize| if w == efp::VARINT_WIDTH_MAX { u64::MAX } else { (1u64 << (7 * w)) - 1 };
    let mut shifts = std::collections::BTreeSet::new();
    for layout in efp::ReleaseLayout::all() {
        let (g, p) = (least(layout.generation_width), greatest(layout.position_width));
        let x = relaid(e, 60 + (layout.index() % 7) as u8, &varint(g), &varint(p));
        assert_eq!(efp::ReleaseLayout::of(&x), Some(layout), "generation {g}, position {p}");
        let fact = efp::release_fact_of(&x).unwrap_or_else(|| panic!("{layout:?}: Core's checks accept it"));
        assert_eq!(fact, efp::release_fact_unchecked(&x), "{layout:?}");
        let w = efp::release_hints(&x);
        assert_eq!(run(release_program(), &w, cells(&fact)), Ok(0), "{layout:?}");
        let mut other = fact;
        other[31] ^= 1;
        assert!(run(release_program(), &w, cells(&other)).is_err(), "{layout:?}: another fact");
        shifts.insert(layout.shift());
    }
    assert_eq!(shifts.len(), efp::ReleaseLayout::SHIFT_MAX + 1, "every shift");
}

/// What the leaf refuses of the varints, each signed again under a test key so both signatures verify: a zero
/// generation or position written out (Core's decoding refuses it); a varint that is not minimal (5 as two bytes,
/// the last zero), which Core's re-encoding refuses; a ten-byte varint whose last byte is 2 (past 2^64), which
/// `prost` refuses; and a layout the prover names that is not the bytes' (a two-byte generation and one-byte position
/// read as a one-byte generation and a two-byte position, and the other way round: the same length). The reference
/// has no fact for the first three, and the leaf refuses each, whatever it is asked to state.
#[test]
fn the_release_leaf_refuses_a_zero_long_or_misread_varint() {
    let f = vector_fields(VECTOR).expect("named fields");
    let e = f["g2_release"];
    let mut past = varint(u64::MAX);
    past[9] = 2;
    for (what, g, p) in [
        ("generation 0", vec![0u8], vec![1u8]),
        ("position 0", vec![2], vec![0]),
        ("generation 5 as two bytes", vec![0x85, 0x00], vec![1]),
        ("position 5 as two bytes", vec![2], vec![0x85, 0x00]),
        ("a generation past 2^64", past.clone(), vec![1]),
        ("a position past 2^64", vec![2], past.clone()),
    ] {
        let x = relaid(e, 30, &g, &p);
        assert_eq!(efp::release_fact_of(&x), None, "{what}");
        let fact = efp::release_fact_unchecked(&x);
        assert!(run(release_program(), &efp::release_hints(&x), cells(&fact)).is_err(), "{what}");
    }
    for (g, p, lie) in [(300u64, 2u64, (1usize, 2usize)), (2, 300, (2, 1))] {
        let x = relaid(e, 31, &varint(g), &varint(p));
        let fact = efp::release_fact_of(&x).expect("Core's checks accept it");
        assert_eq!(run(release_program(), &efp::release_hints(&x), cells(&fact)), Ok(0), "generation {g}, position {p}");
        let lie = efp::ReleaseLayout { generation_width: lie.0, position_width: lie.1 };
        assert!(run(release_program(), &efp::release_hints_as(&x, lie), cells(&fact)).is_err(), "{g}, {p} read as {lie:?}");
    }
}

/// Why a release has no fact, each check its own reason (`efp::release_fact`): a flipped byte in either signature is
/// a bad signature, not a layout; a ten-byte generation whose last byte is 2 (which Core refuses, and the reference
/// with it) and bytes Core does not decode are not a release. The release at generation 800,000,000 (a five-byte varint) has a fact, and the leaf states it.
#[test]
fn a_release_without_a_fact_says_why() {
    let f = vector_fields(VECTOR).expect("named fields");
    let e = f["g1_release"];
    assert_eq!(efp::release_fact(e).ok(), efp::release_fact_of(e), "the same fact");
    assert!(efp::release_fact(e).is_ok(), "Core's release at generation 1");
    for (what, at) in [("the release's", efp::RELEASE_SIG_AT + 100), ("the entry's", efp::RELEASE_ENTRY_SIG_AT + 100)] {
        let mut x = e.to_vec();
        x[at] ^= 1;
        assert!(vault_step::econ::release(&x).is_ok(), "{what} signature flipped: it still decodes");
        assert_eq!(efp::release_fact(&x), Err(efp::ReleaseRefused::SignatureInvalid), "{what} signature flipped");
        assert_eq!(efp::release_fact_of(&x), None, "{what} signature flipped");
    }
    let mut past = varint(u64::MAX);
    past[9] = 2;
    let x = relaid(e, 32, &past, &[1]);
    // The reference refuses a tenth byte above 1, as prost does (`econ::varint`), so it is not a release at all.
    assert!(vault_step::econ::release(&x).is_err(), "the reference refuses a tenth byte of 2, as Core does");
    assert_eq!(efp::release_fact(&x), Err(efp::ReleaseRefused::NotARelease), "a generation past 2^64");
    let long = f["at_800m_release"];
    assert_eq!(efp::ReleaseLayout::of(long), Some(efp::ReleaseLayout { generation_width: 5, position_width: 1 }));
    let fact = efp::release_fact(long).expect("the release at 800,000,000 has a fact");
    assert_eq!(fact, efp::release_fact_unchecked(long));
    assert_eq!(run(release_program(), &efp::release_hints(long), cells(&fact)), Ok(0), "generation 800,000,000");
    assert_eq!(efp::release_fact(&e[..1000]), Err(efp::ReleaseRefused::NotARelease), "the first 1,000 bytes");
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
