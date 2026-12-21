//! Research build: resolved SoFi positions (DSM Core's `sofi::lineage::derive_resolved`) proven through the economic
//! node, each in its one proof (`EconomicWork::Resolved`, `guests/econ_resolved.py`) over the register's carry before
//! it (`research/reserve_vectors/vectors/sofi_resolved.bin`, register B of `sofi_range.bin` after b3):
//!
//! - `r1`: a realized swap at 4 over b3's carry (a single-root parent, its claim's bytes hashed both ways);
//! - `r2`: a realized swap at 5 over r1's carry (a conditional parent, named by r1's claim entry);
//! - `r3`: a void position at 6 over r2's carry: the root stays r2's;
//! - `d7`: a payment at 7 over r3's carry, its claim naming r3's C_q;
//! - `r4`: a realized escrow release at 8 over d7's carry (a single-root parent);
//! - `m1`: a realized route of two legs at 9 over r4's carry (a conditional parent).
//!
//! The proof reads no settlement (Core's when the position is current), so a close is the same proof as a release or
//! a one-leg swap over its parent: the vector's close (`c1`) is A's, whose carries this register test does not build,
//! and is run in the interpreter by `vault_step/tests/sofi_resolved.rs`. Refused before proving: a position over a
//! carry that is not its parent (none among the children). The program's own refusals (another root for the stated
//! outcome, another parent, a tampered C_q) are `vault_step/tests/sofi_resolved.rs`.
//!
//! `TOKEN` lines: each proof's committed words with the margin under the gate, and its time.

include!("common/sofi_register.rs");

use aggregation::{EconomicResolved, PARENT_MISSING};
use vault_step::econ_resolved_program::Resolved;

const TOKENS: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_range.bin");
const RESOLVED: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_resolved.bin");
const RELEASES: [&str; 2] = ["a1", "b1"];

fn resolved<'a>(f: &Fields, row: &str) -> Resolved<'a> {
    Resolved {
        held: field(f, row, "held"),
        parent_envelope: f.get(format!("{row}_parent").as_str()).copied(),
        realized: field(f, row, "outcome") == b"realized",
    }
}

#[test]
fn register_b_is_carried_through_its_resolved_positions() {
    let tokens = econ::vector_fields(TOKENS).expect("the SoFi vector");
    let f = econ::vector_fields(RESOLVED).expect("the resolved vector");
    let carries = carried_in(&tokens, &RELEASES, &["b1", "b2", "b3"], &[]);
    let mut history = vault_step::history::Fixed::default();
    for (_, c) in &carries {
        history.append(&entry_of(c.0.economic.as_ref().expect("a carry")));
    }
    let b3 = carries.last().expect("b3's carry").1.clone();
    let mut worst = Worst::default();
    let t = std::time::Instant::now();

    let mut parent = b3;
    for row in ["r1", "r2", "r3", "d7", "r4", "m1"] {
        if row == "d7" {
            let (pay, at) = payment(&f, "d7", &history);
            let k = work(&mut worst, "d7: the payment after the void position", std::slice::from_ref(&parent), EconomicWork::Transition(&pay));
            let c = k.0.economic.expect("the carry");
            assert_eq!((c.kind, c.position, c.root, c.owed), (EconomicKind::Carry, at, d32(field(&f, "d7", "root")), [0; 32]), "d7: the carry");
            history.append(&entry_of(&c));
            parent = k;
            continue;
        }
        let kind = std::str::from_utf8(field(&f, row, "settlement_kind")).expect("words");
        let p = u64::from_be_bytes(field(&f, row, "position_prev").try_into().expect("a position"));
        let w = EconomicResolved { resolved: resolved(&f, row), history: history.siblings(p + 1) };
        if row == "r2" {
            // r2 over b3's carry: no child is its parent.
            let wrong = carries.last().expect("b3's carry").1.clone();
            match aggregate_economic_work::<StableProver>(std::slice::from_ref(&wrong), 1, EconomicWork::Resolved(&w)) {
                Err(aggregation::AggregateError::InvalidInput(why)) => assert_eq!(why, PARENT_MISSING, "r2 over b3"),
                other => panic!("r2 over b3: {:?}", other.map(|_| "a proof")),
            }
        }
        let k = work(&mut worst, &format!("{row}: the resolved position ({kind})"), std::slice::from_ref(&parent), EconomicWork::Resolved(&w));
        let c = k.0.economic.expect("the carry");
        assert_eq!(
            (c.kind, c.position, c.root, c.claim, c.owed),
            (EconomicKind::Carry, p + 1, d32(field(&f, row, "root")), d32(field(&f, row, "claim_entry")), [0; 32]),
            "{row}: the carry"
        );
        history.append(&entry_of(&c));
        parent = k;
    }
    summary(&worst, "register B's resolved positions", t);
}
