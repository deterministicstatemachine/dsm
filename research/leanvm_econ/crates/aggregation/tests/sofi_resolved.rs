//! Research build: resolved SoFi positions (DSM Core's `sofi::lineage::derive_resolved`) proven through the economic
//! node, each in its one proof (`EconomicWork::Resolved`, `guests/econ_resolved.py`) over the register's carry before
//! it (`research/reserve_vectors/vectors/sofi_resolved.bin`, register B of `sofi_range.bin` after b3):
//!
//! - `r1`: a realized swap at 4 over b3's carry, the vault's first step (no vault chain before it);
//! - `r2`: a realized swap at 5 over r1's proof, which is both its parent carry and its vault's chain;
//! - `r3`: a void position at 6 over r2's carry: it proves no vault step and the root stays r2's;
//! - `d7`: a payment at 7 over r3's carry, its claim naming r3's C_q; `b4`: a setup at 8 with a second market vault;
//! - `r4`: a realized escrow release at 9 over b4's carry;
//! - `m1`: a realized route through two vaults at 10: r4's carry its parent, r2's proof its first vault's chain, its
//!   second vault's first step.
//!
//! Each realized position is one proof of the trader's place and of the trade's vault steps, which it states as the
//! vaults' chains. The vector's close (`c1`) is A's, whose carries this register test does not build, and is run in the
//! interpreter by `vault_step/tests/sofi_resolved.rs`, as are the program's own refusals. Refused before proving here: a
//! position over a carry that is not its parent, and a trade's vault step over no chain of its vault.
//!
//! `the_shapes_of_a_trade` measures the proof at each number of earlier proofs it can need.
//!
//! `TOKEN` lines: each proof's committed words with the margin under the gate, and its time.

include!("common/sofi_register.rs");
include!("../../vault_step/tests/common/sofi_trade.rs");

use aggregation::{EconomicResolved, PARENT_MISSING};
use vault_step::econ_resolved_program::Resolved;

const TOKENS: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_range.bin");
const RESOLVED: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_resolved.bin");
const RELEASES: [&str; 2] = ["a1", "b1"];

fn resolved<'a>(f: &Fields, row: &str, trade: &'a TradeRow) -> Resolved<'a> {
    Resolved {
        held: field(f, row, "held"),
        parent_envelope: f.get(format!("{row}_parent").as_str()).copied(),
        trade: (field(f, row, "outcome") == b"realized").then(|| trade.trade()),
    }
}

/// Register B's proofs by row, and its history before each row.
struct Lineage {
    f: Fields,
    proofs: Vec<(&'static str, Proven)>,
    history: vault_step::history::Fixed,
    worst: Worst,
}

impl Lineage {
    /// B's carries through b3.
    fn to_b3() -> Self {
        let tokens = econ::vector_fields(TOKENS).expect("the SoFi vector");
        let f = econ::vector_fields(RESOLVED).expect("the resolved vector");
        let carries = carried_in(&tokens, &RELEASES, &["b1", "b2", "b3"], &[]);
        let mut history = vault_step::history::Fixed::default();
        for (_, c) in &carries {
            history.append(&entry_of(c.0.economic.as_ref().expect("a carry")));
        }
        Self { f, proofs: vec![("b3", carries.last().expect("b3's carry").1.clone())], history, worst: Worst::default() }
    }

    fn of(&self, row: &str) -> Proven {
        self.proofs.iter().find(|(r, _)| *r == row).unwrap_or_else(|| panic!("no proof of {row}")).1.clone()
    }

    fn position(&self, row: &str) -> u64 {
        u64::from_be_bytes(field(&self.f, row, "position_prev").try_into().expect("a position"))
    }

    /// The resolved row's proof over `children`, checked to state what Core installed; not kept.
    fn prove(&mut self, what: &str, row: &str, children: &[Proven]) -> Proven {
        let (p, trade) = (self.position(row), trade_row(&self.f, row));
        let w = EconomicResolved { resolved: resolved(&self.f, row, &trade), history: self.history.siblings(p + 1) };
        let k = work(&mut self.worst, &format!("{row}: {what}"), children, EconomicWork::Resolved(&w));
        let c = k.0.economic.expect("the carry");
        assert_eq!(
            (c.kind, c.position, c.root, c.claim, c.owed),
            (EconomicKind::Carry, p + 1, d32(field(&self.f, row, "root")), d32(field(&self.f, row, "claim_entry")), [0; 32]),
            "{row}: the carry"
        );
        let chains = &k.0.claims.vaults;
        let steps: &[_] = w.resolved.trade.map_or(&[], |t| t.steps);
        assert_eq!(chains.len(), steps.len(), "{row}: a chain a vault step");
        for (chain, (witness, r_prev)) in chains.iter().zip(steps) {
            let public = vault_step::reference::step(witness, r_prev).expect("the step");
            assert_eq!((chain.vault_id, chain.r_last, chain.generation), (public.vault_id, public.r_next, public.generation), "{row}");
        }
        // Each chain names the proof it goes on from, or its vault's root where it starts.
        for (chain, (_, r_prev)) in chains.iter().zip(steps) {
            let before = children.iter().find(|c| c.0.claims.vaults.iter().any(|v| (v.vault_id, v.r_last) == (chain.vault_id, *r_prev)));
            let (parent, first) = before.map_or((*r_prev, *r_prev), |c| {
                let was = c.0.claims.vaults.iter().find(|v| v.vault_id == chain.vault_id).expect("the vault's chain");
                (c.1.commitment_economic(&c.0), was.r_first)
            });
            assert_eq!((chain.parent, chain.r_first), (parent, first), "{row}: the vault's chain");
        }
        // The proof is of these chains and this carry alone.
        if !chains.is_empty() {
            let mut other = k.0.clone();
            other.claims.vaults[0].r_last[0] ^= 1;
            assert!(!k.1.verify_economic(&other), "{row}: another vault root verified");
            let mut none = k.0.clone();
            none.claims.vaults.clear();
            assert!(!k.1.verify_economic(&none), "{row}: verified with no vault chain");
        }
        let mut richer = k.0.clone();
        richer.economic = Some(aggregation::EconomicStatement { root: [7; 32], ..c });
        assert!(!k.1.verify_economic(&richer), "{row}: another root verified");
        k
    }

    fn keep(&mut self, row: &'static str, k: Proven) {
        self.history.append(&entry_of(&k.0.economic.expect("the carry")));
        self.proofs.push((row, k));
    }

    fn refused(&self, row: &str, children: &[Proven], why: &str) {
        let (p, trade) = (self.position(row), trade_row(&self.f, row));
        let w = EconomicResolved { resolved: resolved(&self.f, row, &trade), history: self.history.siblings(p + 1) };
        match aggregate_economic_work::<StableProver>(children, 1, EconomicWork::Resolved(&w)) {
            Err(aggregation::AggregateError::InvalidInput(said)) => assert_eq!(said, why, "{row}"),
            other => panic!("{row}: {:?}", other.map(|_| "a proof")),
        }
    }
}

const NO_CHAIN: &str = "a vault chain starts at the vault's generation 0";

#[test]
fn register_b_is_carried_through_its_resolved_positions() {
    let mut b = Lineage::to_b3();
    let t = std::time::Instant::now();
    let r1 = b.prove("a swap, its vault's first", "r1", &[b.of("b3")]);
    b.keep("r1", r1);
    // r2 over b3's carry: no child is its parent, nor its vault's chain.
    b.refused("r2", &[b.of("b3")], NO_CHAIN);
    let r2 = b.prove("a swap, one proof its parent and its vault's chain", "r2", &[b.of("r1")]);
    b.keep("r2", r2);
    let r3 = b.prove("a void position", "r3", &[b.of("r2")]);
    b.keep("r3", r3);
    let (pay, _) = payment(&b.f, "d7", &b.history);
    let r3 = b.of("r3");
    let d7 = work(&mut b.worst, "d7: the payment after the void position", &[r3], EconomicWork::Transition(&pay));
    b.keep("d7", d7);
    let d7 = b.of("d7");
    let (b4, _) = sofi(&mut b.worst, &b.f, "b4", &d7, b.history.clone());
    b.keep("b4", b4);
    let r4 = b.prove("an escrow release", "r4", &[b.of("b4")]);
    b.keep("r4", r4);
    // The route without its first vault's chain, and without its parent carry.
    b.refused("m1", &[b.of("r4")], NO_CHAIN);
    b.refused("m1", &[b.of("r2")], PARENT_MISSING);
    b.prove("a route through two vaults", "m1", &[b.of("r4"), b.of("r2")]);
    // The most a trade can need: a proof before it for the trader and for each of its two vaults (the third here is one
    // the route does not read, verified as every child is).
    b.prove("a route through two vaults, three earlier proofs", "m1", &[b.of("r4"), b.of("r2"), b.of("b4")]);
    summary(&b.worst, "register B's resolved positions", t);
}

/// The proof of a one-vault trade over one and two earlier proofs. The second here is one the trade does not read: the
/// node verifies every child alike, so it costs what another trader's proof of the vault's chain does.
#[test]
fn the_shapes_of_a_trade() {
    let mut b = Lineage::to_b3();
    let t = std::time::Instant::now();
    b.prove("one vault, one earlier proof", "r1", &[b.of("b3")]);
    b.prove("one vault, two earlier proofs", "r1", &[b.of("b3"), b.of("b3")]);
    summary(&b.worst, "the shapes of a trade", t);
}
