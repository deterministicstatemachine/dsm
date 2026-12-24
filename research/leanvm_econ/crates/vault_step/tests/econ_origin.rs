//! Where a trade's vaults came from (`guests/econ_origin.py`), run alone against the reference
//! (`vault_step::econ_origin`): the first trade in a vault takes the vault's creation from its owner's carry, a later
//! one from the trade it extends, and from nothing else.
mod common;

use common::{refused, run, stream};
use isa::Program;
use primitives::field::F128;
use vault_step::econ_origin::{Creation, Origins, origins_cells, parts, placeholders, trade_digest};
use vault_step::history;
use vault_step::program::{Witness, cells};
use vault_step::reference::D32;

/// The compressions the origin's functions are written over, its functions, and `main`.
fn program(main: &str) -> Program {
    let (over, _) = history::SOURCE.split_once("# ======================================================================== history: main").expect("the history's functions");
    let (head, compressions) = over.split_once("# ======================================================================== history: functions").expect("the history's constants");
    let (constants, functions) = parts();
    let mut given = history::placeholders();
    given.extend(placeholders());
    let ast = zkdsl_compiler::parse_with_replacements(&[head, &constants, compressions, &functions, main].concat(), &given)
        .expect("the program parses");
    Program::from(zkdsl_compiler::compile(&ast))
}

/// A vault's first trade: publishes the creation that `or_carry`, a child's carry, states of the genesis root `or_root`.
const FIRST: &str = "
def main():
    ec = HeapBuf(38)
    hint_witness(ec[0:38], \"or_carry\")
    r = HeapBuf(2)
    hint_witness(r[0:2], \"or_root\")
    out = HeapBuf(2)
    or_creation(ec, r[1], r[GEN], out)
    pub = GEN ** 0
    pub[1] = out[1]
    pub[GEN] = out[GEN]
    return
";

/// A vault's later trade: publishes the creation the vault in slot `or_slot` of the child's carry had.
const LATER: &str = "
def main():
    ec = HeapBuf(38)
    hint_witness(ec[0:38], \"or_carry\")
    xs = hint_witness(\"or_slot\")
    out = HeapBuf(2)
    or_extended(ec, xs, out)
    pub = GEN ** 0
    pub[1] = out[1]
    pub[GEN] = out[GEN]
    return
";

fn d(k: u8) -> D32 {
    std::array::from_fn(|i| k.wrapping_mul(31).wrapping_add(i as u8))
}

fn creation() -> Creation {
    Creation { network: d(1), genesis: d(2), device: d(3), position: 7, claim: d(4), root_prev: d(5) }
}

/// The carry at `c`'s position that owes nothing and states `origin`: the cells the origin's functions read, and
/// others in the cells they do not.
fn carry(c: &Creation, origin: &D32) -> Vec<F128> {
    let mut v: Vec<F128> = (0..38u128).map(|i| F128::from(1000 + i)).collect();
    let mut put = |at: usize, value: &D32| v[at..at + 2].copy_from_slice(&cells(value));
    put(2, &c.network);
    put(4, &c.genesis);
    put(6, &c.device);
    put(8, &c.root_prev);
    put(30, &c.claim);
    put(36, origin);
    v[0] = F128::from(3);
    v[1] = vault_step::econ_final_program::position_cell(c.position);
    v[32] = F128::from(0);
    v[33] = F128::from(0);
    v
}

#[test]
fn a_first_trade_takes_the_creation_from_the_owners_carry_alone() {
    let p = program(FIRST);
    let (c, root) = (creation(), d(9));
    let public = cells(&c.digest());
    let honest: Witness =
        vec![("or_carry".to_string(), vec![carry(&c, &root)]), ("or_root".to_string(), vec![cells(&root).to_vec()])];
    run(&p, &honest, public).expect("the creation");

    let lie = |what: &str, at: usize, value: u128| {
        let mut witness = honest.clone();
        stream(&mut witness, "or_carry")[0][at] = F128::from(value);
        refused(&p, what, &witness, public);
    };
    lie("a step, not a carry", 0, 2);
    lie("a reserve's carry", 0, 8);
    lie("a carry that owes a credit's source", 32, 1);
    lie("a carry that owes a credit's source, its second cell", 33, 1);
    lie("the carry of a step that created no vault", 36, 0);
    lie("a carry that states half of the genesis root", 37, 0);

    // A made-up vault: the genesis root its prover wrote down, over the carry of another vault's creation.
    let mut witness = honest.clone();
    stream(&mut witness, "or_root")[0] = cells(&d(10)).to_vec();
    refused(&p, "a vault this carry did not create", &witness, public);
    // A trade's carry states a digest in the same cells, never a genesis root.
    let mut witness = honest.clone();
    stream(&mut witness, "or_carry")[0] = carry(&c, &trade_digest(&[c.digest(), [0u8; 32]]));
    refused(&p, "a trade's carry as a creation's", &witness, public);
    // The digest names this creation: another owner, position, claim or root before is another's.
    for (what, other) in [
        ("another network", Creation { network: d(20), ..c }),
        ("another owner", Creation { genesis: d(20), ..c }),
        ("another device", Creation { device: d(20), ..c }),
        ("another position", Creation { position: 8, ..c }),
        ("another claim", Creation { claim: d(20), ..c }),
        ("another root before", Creation { root_prev: d(20), ..c }),
    ] {
        refused(&p, what, &honest, cells(&other.digest()));
    }
}

#[test]
fn a_later_trade_takes_the_creation_from_the_trade_it_extends() {
    let p = program(LATER);
    let origins: Origins = [d(11), d(12)];
    let of_slot = |slot: u32, opened: &Origins, stated: &D32| -> Witness {
        vec![
            ("or_carry".to_string(), vec![carry(&creation(), stated)]),
            ("or_slot".to_string(), vec![vec![F128::from(primitives::field::g_pow(slot as usize))]]),
            ("or_opened".to_string(), vec![origins_cells(opened)]),
        ]
    };
    let stated = trade_digest(&origins);
    for slot in 0..2u32 {
        let witness = of_slot(slot, &origins, &stated);
        run(&p, &witness, cells(&origins[slot as usize])).unwrap_or_else(|e| panic!("slot {slot}: {e}"));
        refused(&p, "the other vault's creation", &witness, cells(&origins[1 - slot as usize]));
    }
    // An opening the trade's carry does not state.
    let forged: Origins = [d(13), origins[1]];
    refused(&p, "a creation the trade does not state", &of_slot(0, &forged, &stated), cells(&forged[0]));
    let swapped: Origins = [origins[1], origins[0]];
    refused(&p, "the creations in the other order", &of_slot(0, &swapped, &stated), cells(&swapped[0]));
    // A child that is no trade: a creation's carry states a genesis root there, and any other step zeros.
    refused(&p, "a creation's carry as a trade's", &of_slot(0, &origins, &d(9)), cells(&origins[0]));
    refused(&p, "a carry of no trade", &of_slot(0, &origins, &[0u8; 32]), cells(&origins[0]));
}
