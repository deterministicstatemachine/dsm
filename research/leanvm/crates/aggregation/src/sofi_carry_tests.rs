//! Research build: the SoFi conditional carry's refusals, each from a constraint of the program, never from the
//! node's own checks: the reference's comparisons are skipped (`sofi::CARRY_UNCHECKED`) and the hints are built from
//! the facts as they are, so a carry that the reference refuses is put to the guest, which must refuse it too.
//! Rows of `reserve_vectors/vectors/sofi_route.bin`, as `tests/sofi_carry.rs`.
#![allow(dead_code)]
use crate as aggregation;
use crate::AggregateError;
use crate::sofi::{CARRY_UNCHECKED, CarryFactsWork, CarryWork, SofiWork, aggregate_sofi_work};

include!("../tests/common/sofi_carry_rows.rs");

/// The carry of `fw`'s facts node over `kids` and the setups' run, the reference's comparisons skipped: `Ok` only if
/// the program proves it.
fn unchecked<T>(f: impl FnOnce() -> Result<T, AggregateError>) -> Result<T, AggregateError> {
    CARRY_UNCHECKED.set(true);
    let out = f();
    CARRY_UNCHECKED.set(false);
    out
}

const ROUTE_TRADER: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_route_trader.bin");
const KEYED_TRADER: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_route_keyed_trader.bin");

/// Each refusal over T's `k_route` (`sofi_route_keyed_trader.bin`, T's register proven by V2, P at T's position 4) and
/// its real parent (T's carry at 4, the first values node's second child), every node's reference checks skipped; and
/// `m_shared_setup` (the fixture trader, Core: conformance Invalid), its chain over the same parent child.
#[test]
fn a_carry_the_reference_refuses_is_refused_by_the_program() {
    use crate::sofi::with_trader_parent;
    StableProver::init();
    let f = vector_fields(VECTOR).expect("the vector's fields");
    let o = vector_fields(ROUTE_TRADER).expect("the trader's vector");
    let carries = route_trader_carries(&o);
    let k4 = carries["t4"].clone();
    let s4 = k4.0.economic.expect("T's carry at 4");
    let rp = real_parent_of(&o, &carries, &["t1", "t2", "t3", "t4"]);
    let fk = vector_fields(KEYED_TRADER).expect("the keyed routes vector");
    let (cr, xr, sr, parent, [c_run, x_run, s_run], _) = runs_with(&fk, "k_route", Some(&rp));
    let (cr2, xr2, sr2, parent2, [c_run2, x_run2, s_run2], _) = runs(&f, "m_shared_setup");
    let facts = |c: &cp::Resolved, x: &xp::Resolved, kids: [Proven; 2]| {
        let fw = CarryFactsWork { claim: c, exercise: x, children: [0, 1] };
        let (claims, proof, _) = unchecked(|| aggregate_sofi_work::<StableProver>(&kids, SofiWork::CarryFacts(&fw)))?;
        Ok::<Proven, AggregateError>((claims, proof))
    };
    let mut refused = vec![];

    // F_claim of one position, the exercise of another: the exercise's F is not the claim's.
    assert_eq!(ca::check_pair(&cr, &xr2), Err("the exercise's F or P is not the claim's"));
    assert!(matches!(facts(&cr, &xr2, [c_run.clone(), x_run2.clone()]), Err(AggregateError::ProvingFailed)), "mixed facts");
    refused.push("the exercise's F or P is not the claim's");

    let pair = facts(&cr, &xr, [c_run.clone(), x_run.clone()]).expect("m_route's facts prove");
    let pair2 = facts(&cr2, &xr2, [c_run2.clone(), x_run2.clone()]).expect("m_shared_setup's facts prove");
    let creations = (0..cr.legs.len())
        .map(|i| {
            let row = std::str::from_utf8(fk[format!("k_route_creation_row{i}").as_str()]).unwrap();
            real_creation_of(&o, &carries, row, fk[format!("k_route_creation_head{i}").as_str()])
        })
        .collect();
    let vs = ca::Vaults { pinned: pinned_set(), creations };
    let vs2 = vaults(&cr2);
    // The legs' creations chain, every node's reference checks skipped, the first values node over T's carry at 4 as
    // the trader's parent child: the chain's end, or the first refusal.
    let chain_of = |s: &sp::Resolved, v: &ca::Vaults, run: Proven| {
        with_trader_parent(1, s4, || {
            let w = crate::sofi::CarryChainWork { setups: s, vaults: v, leg: 0, child: 0 };
            let (c, p, _) = unchecked(|| aggregate_sofi_work::<StableProver>(&[run, k4.clone()], SofiWork::CarryValues(&w)))?;
            let mut at = (c, p);
            for leg in 0..v.creations.len() {
                for statement in [false, true] {
                    if leg == 0 && !statement {
                        continue;
                    }
                    at = unchecked(|| chain_node(s, v, leg, statement, at.clone()))?.0;
                }
            }
            Ok::<Proven, AggregateError>(at)
        })
    };
    let vn = chain_of(&sr, &vs, s_run.clone()).expect("m_route's chain proves");
    let vn2 = chain_of(&sr2, &vs2, s_run2.clone()).expect("m_shared_setup's chain proves");
    let carry_with = |c: &cp::Resolved, x: &xp::Resolved, s: &sp::Resolved, v: &ca::Vaults, p: &Parent, kids: [Proven; 2]| {
        let w = CarryWork { claim: c, exercise: x, setups: s, vaults: v, parent: p, realized: true, children: [0, 1] };
        with_trader_parent(1, s4, || unchecked(|| aggregate_sofi_work::<StableProver>(&kids, SofiWork::Carry(&w))))
    };
    let carry = |c: &cp::Resolved, x: &xp::Resolved, s: &sp::Resolved, p: &Parent, kids: [Proven; 2]| {
        let v = if std::ptr::eq(s, &sr2) { &vs2 } else { &vs };
        carry_with(c, x, s, v, p, kids)
    };

    // An Invalid position (conformance Invalid by item 7, Core's m_shared_setup): no carry.
    assert_eq!(ca::check(&cr2, &xr2, &sr2, &vs2, &parent2, true), Err("an Invalid position has no carry"));
    assert!(matches!(carry(&cr2, &xr2, &sr2, &parent2, [pair2.clone(), vn2.clone()]), Err(AggregateError::ProvingFailed)));
    refused.push("an Invalid position has no carry");

    // The setups of another position (the fixture trader's m_shared_setup) beside this one's facts.
    let why = ca::check(&cr, &xr, &sr2, &vs, &parent, true).unwrap_err();
    assert!(matches!(carry(&cr, &xr, &sr2, &parent, [pair.clone(), vn2.clone()]), Err(AggregateError::ProvingFailed)));
    eprintln!("CAF another position's setups: {why}");
    refused.push(why);

    // A parent whose history is not the one the setups were read under.
    let mut other = parent.clone();
    other.history = [0x77; 32];
    assert_eq!(ca::check(&cr, &xr, &sr, &vs, &other, true), Err("the parent's history is not the one the setups were read under"));
    assert!(matches!(carry(&cr, &xr, &sr, &other, [pair.clone(), vn.clone()]), Err(AggregateError::ProvingFailed)));
    refused.push("the parent's history is not the one the setups were read under");

    // An authority fact of another key.
    let mut other = parent.clone();
    other.authority.key[0] ^= 1;
    assert_eq!(ca::check(&cr, &xr, &sr, &vs, &other, true), Err("the authority fact is not of F's key for this register"));
    assert!(matches!(carry(&cr, &xr, &sr, &other, [pair.clone(), vn.clone()]), Err(AggregateError::ProvingFailed)));
    refused.push("the authority fact is not of F's key for this register");

    // An authority fact naming the network by the register's pinned set (the setups' network) rather than by its name:
    // Core's authority evidence names the network by name (`AuthorityFacts::network_id`, held to the network verified).
    let mut other = parent.clone();
    other.authority.network = sr.trader.network;
    assert_eq!(ca::check(&cr, &xr, &sr, &vs, &other, true), Err("the authority fact is not of F's key for this register"));
    assert!(matches!(carry(&cr, &xr, &sr, &other, [pair.clone(), vn.clone()]), Err(AggregateError::ProvingFailed)));
    refused.push("the authority fact is not of F's key for this register");

    // Leaf q already written under the parent's history (the siblings of another position).
    let mut other = parent.clone();
    other.siblings[0] = [0x55; 32];
    assert_eq!(ca::check(&cr, &xr, &sr, &vs, &other, true), Err("leaf q is not empty under the parent's history"));
    assert!(matches!(carry(&cr, &xr, &sr, &other, [pair.clone(), vn.clone()]), Err(AggregateError::ProvingFailed)));
    refused.push("leaf q is not empty under the parent's history");

    // A leg's vault bound to a creation Core refuses at genesis acceptance (the creation step proves each: it does not
    // check generation, status or storage set): the leg's values node is refused. The first leg's creation replaced
    // (its values node the one over the trader's parent).
    let j0 = 0;
    for (row, why) in [
        ("c_generation", "the vault's genesis is not generation zero (Core: NotGenerationZero)"),
        ("c_paused", "the vault's genesis is not active (Core: NotActive)"),
        ("c_other_set", "the vault's genesis is not pinned to the network's set (Core: NotThePinnedSet)"),
    ] {
        let (bad, verdict) = creation(row);
        eprintln!("CAF {row}: Core's genesis verdict {verdict}");
        let mut v = vs.clone();
        v.creations[j0] = bad;
        assert_eq!(ca::check(&cr, &xr, &sr, &v, &parent, true), Err(why), "{row}");
        assert_eq!(ca::check_creation(&v.creations[j0], &v.pinned), Err(why), "{row}");
        assert!(matches!(chain_of(&sr, &v, s_run.clone()), Err(AggregateError::ProvingFailed)), "{row}");
        refused.push(why);
    }
    // Another vault's creation at the leg: the chain proves (it is a creation Core accepted), and the carry, comparing
    // P's legs with the chain's vaults, is refused.
    let (other, _) = creation("c_route1");
    let mut v = vs.clone();
    v.creations[j0] = other;
    assert_eq!(ca::check(&cr, &xr, &sr, &v, &parent, true), Err("a leg's vault is not its creation's"));
    let wrong = chain_of(&sr, &v, s_run.clone()).expect("a chain of creations Core accepted proves");
    assert!(matches!(carry_with(&cr, &xr, &sr, &v, &parent, [pair.clone(), wrong]), Err(AggregateError::ProvingFailed)));
    refused.push("a leg's vault is not its creation's");
    // A creation whose X is not laid out as the creation step lays it (its state's owner not X's): the program takes
    // the state's owner from X's own cells, so the T it opens is not this one's; the reference refuses it by name.
    let mut v = vs.clone();
    v.creations[j0].body[220] ^= 1;
    assert_eq!(ca::check(&cr, &xr, &sr, &v, &parent, true), Err("X is not laid out as a creation's values"));

    // And the honest carry over the same children proves.
    assert!(carry(&cr, &xr, &sr, &parent, [pair, vn]).is_ok(), "T's k_route's carry over its parent proves");
    assert_eq!(
        refused,
        [
            "the exercise's F or P is not the claim's",
            "an Invalid position has no carry",
            "the fetch is not of P's trader",
            "the parent's history is not the one the setups were read under",
            "the authority fact is not of F's key for this register",
            "the authority fact is not of F's key for this register",
            "leaf q is not empty under the parent's history",
            "the vault's genesis is not generation zero (Core: NotGenerationZero)",
            "the vault's genesis is not active (Core: NotActive)",
            "the vault's genesis is not pinned to the network's set (Core: NotThePinnedSet)",
            "a leg's vault is not its creation's",
        ]
    );
}

const DUEL: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_duel.bin");
const DUEL_START: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_duel_start.bin");
const DUEL_ROUTE: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_duel_route.bin");

/// A two-child node's gate (settled: in the 2^20 memory bin, its words at least 1.5M under 2^24 at the bound).
fn pair_gate(name: &str, st: &Stats, ms: u128) {
    eprintln!(
        "S1C {name:28}: memory={} committed={} margin={} prove_ms={ms}",
        st.memory_used,
        st.total_committed,
        GATE - st.total_committed
    );
    assert!(st.memory_used <= 1 << 20, "{name}: {} memory cells, past 2^20", st.memory_used);
    assert!(st.total_committed <= WORDS_GATE, "{name}: {} words, past 1.5M under 2^24", st.total_committed);
}

fn s1c_node(kids: Vec<Proven>, work: SofiWork<'_>, forged: bool) -> Result<(Proven, Stats, u128), AggregateError> {
    let t = std::time::Instant::now();
    let run = || aggregate_sofi_work::<StableProver>(&kids, work);
    let (claims, proof, st) = if forged { unchecked(run)? } else { run()? };
    assert!(proof.verify_sofi(&claims));
    Ok(((claims, proof), st, t.elapsed().as_millis()))
}

/// S1c end to end over the legs' creations chain (`reserve_vectors/vectors/sofi_duel_route.bin`, Core-built): a computed
/// escrow leg (the base game's vault `b`, or vault `x` at the cell `sofi_duel.bin`'s `x_cell` names) is done only
/// through its binding (mark 34) over its consumer (mark 36) over its duel pair (mark 35) and F_terms (mark 26). The
/// honest legs prove for each label Core's `standing_for` gives (a Start and a match result: `a-wins`, `b-wins`; a
/// Withdraw: `void`), each node reported and held under its gate, and the leg's statement node (mark 33) takes the
/// binding. `x_cell`, `r_cell` and `w_cell` (Core: `NotThisCell` at the vault's cells) and the other refusals are each
/// refused by a constraint, the hints forged, so no statement node, and no carry, is made from them.
#[test]
fn a_computed_leg_is_done_only_through_its_consumer() {
    StableProver::init();
    let f = vector_fields(VECTOR).expect("the vector's fields");
    let (_cr, _xr, sr, _parent, [_, _, s_run], _) = runs(&f, "m_route");
    // m_route's trader is a fixture (no register the economic engine proves): its routes have no carry. The legs'
    // nodes are measured with T's carry at 4 as the first values node's parent child (which it must verify).
    let pk = measuring_parent();
    let ps = pk.0.economic.expect("T's carry");
    let with_parent = |f: &dyn Fn() -> Result<(Proven, ca::Vaults), AggregateError>| crate::sofi::with_trader_parent(1, ps, || f());
    let duel = vector_fields(DUEL).expect("sofi_duel.bin");
    let start = vector_fields(DUEL_START).expect("sofi_duel_start.bin");
    let route = vector_fields(DUEL_ROUTE).expect("sofi_duel_route.bin");
    assert_eq!(route["pinned_set"], pinned_set(), "one pinned set");
    // Core's verdicts at each vault's cells.
    let verdict = |v: &str, row: &str| String::from_utf8_lossy(route[format!("{v}_{row}_verdict").as_str()]).into_owned();
    for (v, row, want) in [
        ("b", "s_base", "accepted: start"),
        ("b", "w_a", "accepted: withdraw"),
        ("b", "e_equiv_a", "accepted: b-wins"),
        ("b", "e_equiv_b", "accepted: a-wins"),
        ("b", "r_cell", "refused: NotThisCell"),
        ("b", "w_cell", "refused: NotThisCell"),
        ("x", "x_cell", "refused: NotThisCell"),
    ] {
        assert_eq!(verdict(v, row), want, "Core at vault {v}'s cell: {row}");
    }
    let occupant = |row: &str| -> &'static [u8] {
        duel.get(format!("{row}_bytes").as_str()).or_else(|| start.get(format!("{row}_bytes").as_str())).copied().expect("a duel row")
    };
    let mut runs_d = std::collections::BTreeMap::new();
    for row in ["s_base", "w_a", "r_cell", "w_cell", "e_equiv_a", "e_equiv_b", "x_cell"] {
        let (r, _, p) = crate::sofi::duel::<StableProver>(occupant(row)).expect("the duel piece proves the occupant");
        runs_d.insert(row, (r, p.run().clone()));
    }
    let leg = |v: &str| {
        let head = route[format!("{v}_head").as_str()];
        let vault: D32 = route[format!("{v}_vault").as_str()].try_into().expect("32");
        assert_eq!(route[format!("{v}_creation_verdict").as_str()], b"accepted");
        let c = ca::Creation::of_head(head, creation_rest(&vault));
        assert!(c.computed());
        assert_eq!(ca::check_creation(&c, &pinned_set()), Ok(()));
        c
    };
    let terms_runs = std::cell::RefCell::new(std::collections::BTreeMap::new());
    let terms_of = |v: &str, label: &'static [u8]| {
        terms_runs
            .borrow_mut()
            .entry((v.to_string(), label))
            .or_insert_with(|| {
                let m = vault_step::sofi_terms_program::read_bytes(route[format!("{v}_terms").as_str()]);
                let (r, _, p) = crate::sofi::terms::<StableProver>(&m, label).expect("the terms piece proves");
                assert_eq!(r.k_verdict.as_slice(), route[format!("{v}_match").as_str()], "the proven K_match is Core's");
                (r, p.run().clone())
            })
            .clone()
    };
    // The leg's chain through its consumer: the duel pair, the consumer, the values node, the binding, the statement
    // node. `forged` skips the reference's checks (the hints built from the facts as they are).
    let leg_chain = |name: &str, v: &str, st: &str, mt: Option<&str>, label: &'static [u8], forged: bool| {
        let (sres, srun) = runs_d[st].clone();
        let mres = mt.map(|m| runs_d[m].clone());
        let (tres, trun) = terms_of(v, label);
        let consumer = ca::Consumer { start: sres, matched: mres.as_ref().map(|m| m.0.clone()), terms: tres };
        let mut cr = leg(v);
        cr.consumer = Some(consumer.clone());
        let vs = ca::Vaults { pinned: pinned_set(), creations: vec![cr] };
        let mut kids = vec![srun];
        kids.extend(mres.map(|m| m.1));
        let pw = crate::sofi::DuelPairWork { consumer: &consumer, children: (0, mt.map(|_| 1)) };
        let (pair, st1, ms) = s1c_node(kids, SofiWork::DuelPair(&pw), forged)?;
        if mt.is_some() { pair_gate(&format!("{name} duel pair"), &st1, ms) } else { chain_gate(name, "duel pair", &st1, ms) }
        let cw = crate::sofi::ConsumerWork { consumer: &consumer, children: [0, 1] };
        let (cons, st2, ms) = s1c_node(vec![pair, trun], SofiWork::Consumer(&cw), forged)?;
        pair_gate(&format!("{name} consumer"), &st2, ms);
        let (values, _, _) = values_over(name, &sr, &vs, s_run.clone(), &pk)?;
        let bw = crate::sofi::CarryBindWork { setups: &sr, vaults: &vs, leg: 0, children: [0, 1] };
        let (bind, st4, ms) = s1c_node(vec![values, cons], SofiWork::CarryBind(&bw), forged)?;
        pair_gate(&format!("{name} binding"), &st4, ms);
        let (stmt, st5, ms) = if forged { unchecked(|| chain_node(&sr, &vs, 0, true, bind))? } else { chain_node(&sr, &vs, 0, true, bind)? };
        chain_gate(name, "statement 0", &st5, ms);
        let want = ca::statement_cells(&sr.fact(), [sr.trader.z, sr.trader.al], &vs, 0);
        let (p1, p2) = ca::links([sr.trader.z, sr.trader.al], &vs.creations);
        assert_eq!(&want[26..30], &[sr.trader.z, sr.trader.al, p1, p2], "{name}: the links the chain carries");
        Ok::<(Proven, ca::Vaults), AggregateError>((stmt, vs))
    };

    // The honest legs, one for each label.
    for (name, st, mt, label) in [
        ("b start + e_equiv_a", "s_base", Some("e_equiv_a"), ca::LABEL_B),
        ("b start + e_equiv_b", "s_base", Some("e_equiv_b"), ca::LABEL_A),
        ("b withdraw", "w_a", None, ca::LABEL_VOID),
    ] {
        let (end, vs) = with_parent(&|| leg_chain(name, "b", st, mt, label, false)).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(end.0.economic.map(|e| e.kind), Some(crate::EconomicKind::SofiCarryStatement));
        assert_eq!(ca::check_bind(&vs.creations[0]), Ok(label), "{name}");
    }
    // The terms queried at another outcome than the duel's label (a release on `a-wins` after `e_equiv_a`, b-wins):
    // Core reads the release's verdict lost (`ComputedCellRead::standing_for`, rung 5: Void), so the consumer states
    // both, the duel's label in the outcome element (E64) and the terms (Dc) queried at the release's outcome. The
    // branch is the ladder's: Realized over a label that is not the release's outcome is refused at its discharge
    // (`sofi_trader_tests::void_rows_by_a_trader_with_a_proven_register_discharge_by_cores_rule`, ld_disch).
    {
        let name = "another label";
        let (end, vs) = with_parent(&|| leg_chain(name, "b", "s_base", Some("e_equiv_a"), ca::LABEL_A, false)).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(end.0.economic.map(|e| e.kind), Some(crate::EconomicKind::SofiCarryStatement));
        assert_eq!(ca::check_bind(&vs.creations[0]), Ok(ca::LABEL_B), "{name}: the duel's label, the terms queried at a-wins");
    }

    // Each refusal: the reference names it, and the program, its hints forged, proves nothing from it.
    let mut refused = vec![];
    let consumer = |st: &str, mt: Option<&str>, v: &str, label: &'static [u8]| {
        let mut cr = leg(v);
        cr.consumer = Some(ca::Consumer {
            start: runs_d[st].0.clone(),
            matched: mt.map(|m| runs_d[m].0.clone()),
            terms: terms_of(v, label).0,
        });
        cr
    };
    for (what, v, st, mt, label, why) in [
        // x_cell (Core: NotThisCell at vault x's match cell): the base game's result at x's cell, after the base
        // game's Start; the pair names the base game's K_match, the terms x's.
        ("x_cell", "x", "s_base", Some("x_cell"), ca::LABEL_B, "the duel facts name another match than the vault's terms (Core: NotThisCell)"),
        // r_cell (Core: NotThisCell at vault b's start cell): another match's Start beside b's result.
        ("r_cell", "b", "r_cell", Some("e_equiv_a"), ca::LABEL_B, "the match cell's fact names another match than the Start (Core: NotThisMatch)"),
        // w_cell (Core: NotThisCell at vault b's start cell): another match's Withdraw.
        ("w_cell", "b", "w_cell", None, ca::LABEL_VOID, "the duel facts name another match than the vault's terms (Core: NotThisCell)"),
        // x_cell alone, read as the start cell's fact: no match fact counts without a Start.
        ("x_cell without a Start", "b", "x_cell", Some("e_equiv_a"), ca::LABEL_B, "no match fact counts without a Start (Core: MatchReadBeforeStart)"),
    ] {
        let cr = consumer(st, mt, v, label);
        assert_eq!(ca::check_bind(&cr), Err(why), "{what}");
        let out = with_parent(&|| leg_chain(what, v, st, mt, label, true));
        assert!(matches!(out, Err(AggregateError::ProvingFailed)), "{what}: no statement node: {:?}", out.err());
        refused.push(why);
    }
    // A statement node over a computed leg's values node, no binding: refused while the consumer is owed.
    let vs = ca::Vaults { pinned: pinned_set(), creations: vec![leg("b")] };
    assert_eq!(ca::check_bind(&vs.creations[0]), Err("a computed escrow leg without its consumer"));
    let out = with_parent(&|| {
        let (values, _, _) = values_over("no binding", &sr, &vs, s_run.clone(), &pk).expect("the values node proves, owing its consumer");
        unchecked(|| chain_node(&sr, &vs, 0, true, values)).map(|(p, _, _)| (p, vs.clone()))
    });
    assert!(matches!(out, Err(AggregateError::ProvingFailed)));
    // Without the trader's parent child the first values node is refused (`pq_on == 1`).
    assert!(matches!(chain_node(&sr, &vs, 0, false, s_run.clone()), Err(AggregateError::ProvingFailed)), "values 0 without a parent");
    refused.push("a computed escrow leg without its consumer");
    assert_eq!(
        refused,
        [
            "the duel facts name another match than the vault's terms (Core: NotThisCell)",
            "the match cell's fact names another match than the Start (Core: NotThisMatch)",
            "the duel facts name another match than the vault's terms (Core: NotThisCell)",
            "no match fact counts without a Start (Core: MatchReadBeforeStart)",
            "a computed escrow leg without its consumer",
        ]
    );
}

const OWNER_COMPUTED: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_route_owner_computed.bin");
const RELEASE_KEYED: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_release_keyed.bin");

/// The keyed owner's register through its computed escrow vaults (`sofi_route_owner_computed.bin`), proven by the
/// economic engine.
#[allow(dead_code, unused_imports)]
mod register {
    use crate as aggregation;
    include!("../tests/common/sofi_register.rs");
}

/// Item 2: Core-realized Release routes over register O's computed escrow vault (`sofi_release_keyed.bin`, one leg),
/// by a fixture trader (no proven register, so no carry: the chain proves over T's carry at 4 as the parent child, the
/// carry is refused by constraint; the same releases by T carry and discharge in `sofi_trader_tests`).
/// O is proven by V2 from its faucet claim through both computed escrow creations (`o6`, `o7`) to carries owing
/// nothing; each leg's T is the real creation step's and equals the anchors of O's carry after it. For each outcome
/// (`a-wins`, `b-wins`, void after a Withdraw, and `b-wins` by `x_cell`'s bytes), the three runs, the carry's facts
/// node and the leg's chain through its consumer (values node, duel pair, consumer over F_terms, binding, statement
/// node) prove. Core's three refusals (`r_x_cell` over o7; `r_r_cell`, `r_w_cell` over o6; Core: NotThisCell,
/// resolution `invalid: FactsIncomplete(StorageNotFinal)`) are each refused by a constraint, the hints forged: no
/// statement node.
#[test]
fn a_keyed_owners_computed_release_proves_its_carry_through_the_consumer() {
    StableProver::init();
    let t0 = std::time::Instant::now();
    let o = vector_fields(OWNER_COMPUTED).expect("the owner's vector");
    let rows = ["o1", "o2", "o3", "o4", "o5", "o6", "o7"];
    assert_eq!(std::str::from_utf8(o["rows"]).unwrap(), rows.join(","));
    let carries: std::collections::BTreeMap<String, Proven> = register::carried_in(&o, &["o1"], &rows, &[]).into_iter().collect();
    let real = |row: &str, head: &[u8]| -> ca::Creation {
        let i = register::inputs(&o, row);
        let step = vault_step::econ::sofi_step(&i).unwrap_or_else(|e| panic!("{row}: the step: {}", e.0));
        let (m, sc) = (&step.manifest, &step.successor);
        let rest = [
            i.root_prev,
            step.witness.root,
            m.addr,
            sc.operation_digest,
            sc.c_dsm_plus,
            step.sign_digest,
            m.successor_addr,
            m.authority_position,
            m.authority_addr,
            m.witness_addr,
        ];
        let cr = ca::Creation::of_head(head, rest);
        assert_eq!(cr.values(), step.step_values, "{row}: X is the step's");
        assert_eq!(cr.statement(), vault_step::econ_sofi_program::sofi_statement(&step, &i.root_prev), "{row}: T is the step's");
        let k = carries[row].0.economic.expect("the owner's carry");
        assert_eq!((k.kind, k.owed), (crate::EconomicKind::Carry, [0; 32]), "{row}: a carry owing nothing");
        assert_eq!(k.anchors, cr.statement(), "{row}: T is the anchors of the owner's carry after the creation");
        assert!(cr.computed(), "{row}: a computed escrow vault");
        assert_eq!(ca::check_creation(&cr, &pinned_set()), Ok(()), "{row}");
        cr
    };
    let f = vector_fields(RELEASE_KEYED).expect("the release routes vector");
    let names = ["r_a_wins", "r_b_wins", "r_void", "r_b_wins_x", "r_x_cell", "r_r_cell", "r_w_cell"];
    assert_eq!(std::str::from_utf8(f["rows"]).unwrap(), names.join(","));
    // Core's verdicts on the duel occupants at each vault's cells: o6 is at the base game's cells, o7 at x_cell's Y.
    for (v, row, want) in [
        ("o6", "s_base", "accepted: start"),
        ("o6", "w_a", "accepted: withdraw"),
        ("o6", "r_cell", "refused: NotThisCell"),
        ("o6", "w_cell", "refused: NotThisCell"),
        ("o6", "e_equiv_a", "accepted: b-wins"),
        ("o6", "e_equiv_b", "accepted: a-wins"),
        ("o6", "x_cell", "accepted: b-wins"),
        ("o7", "s_base", "refused: NotThisCell"),
        ("o7", "x_cell", "refused: NotThisCell"),
    ] {
        assert_eq!(f[format!("{v}_occupant_{row}_verdict").as_str()], want.as_bytes(), "Core at {v}'s cells: {row}");
    }
    let duel = vector_fields(DUEL).expect("sofi_duel.bin");
    let start = vector_fields(DUEL_START).expect("sofi_duel_start.bin");
    let occupant = |row: &str| -> &'static [u8] {
        duel.get(format!("{row}_bytes").as_str()).or_else(|| start.get(format!("{row}_bytes").as_str())).copied().expect("a duel row")
    };
    let mut runs_d = std::collections::BTreeMap::new();
    for row in ["s_base", "w_a", "r_cell", "w_cell", "e_equiv_a", "e_equiv_b", "x_cell"] {
        let (r, _, p) = crate::sofi::duel::<StableProver>(occupant(row)).expect("the duel piece proves the occupant");
        runs_d.insert(row, (r, p.run().clone()));
    }
    let pinned: D32 = o["storage_set_id"].try_into().expect("32");
    assert_eq!(pinned, pinned_set(), "the network's pinned set");
    // These routes' trader is a fixture (G [0x11; 32], no register the economic engine proves): no carry. The chain is
    // measured with T's carry at 4 as the first values node's parent child; the carry, comparing it with the fixture
    // trader's parent, is refused by constraint. The same releases by T over its real parent prove their carries and
    // discharge (`sofi_trader_tests`, `sofi_release_trader.bin`), with this test's assertions on the carry.
    let pk = measuring_parent();
    let ps = pk.0.economic.expect("T's carry");
    let mut worst_all = 0;
    let mut refused = vec![];
    let mut no_carry = vec![];
    for name in names {
        let g = |k: &str| f[format!("{name}_{k}").as_str()];
        let verdict = String::from_utf8_lossy(g("verdict")).into_owned();
        let realized = verdict == "realized";
        let vault_row = std::str::from_utf8(g("creation_row0")).unwrap();
        let label: &'static [u8] = match g("label") {
            b"a-wins" => ca::LABEL_A,
            b"b-wins" => ca::LABEL_B,
            b"void" => ca::LABEL_VOID,
            other => panic!("{name}: label {other:?}"),
        };
        let st = std::str::from_utf8(g("start_row")).unwrap();
        let mt = f.get(format!("{name}_match_row").as_str()).map(|m| std::str::from_utf8(m).unwrap());
        let (cr, xr, sr, parent, [claim_run, exercise_run, setups_run], worst) = runs(&f, name);
        worst_all = worst_all.max(worst);
        assert_eq!(cr.legs.len(), 1, "{name}: one leg");
        // The leg's vault: O's real creation, and the consumer of its duel facts and terms.
        let mut creation = real(vault_row, g("creation_head0"));
        let (sres, srun) = runs_d[st].clone();
        let mres = mt.map(|m| runs_d[m].clone());
        let m = vault_step::sofi_terms_program::read_bytes(o[format!("{vault_row}_terms").as_str()]);
        let (tres, _, tp) = crate::sofi::terms::<StableProver>(&m, label).expect("the terms piece proves");
        assert_eq!(tres.k_verdict.as_slice(), f[format!("{vault_row}_match").as_str()], "{name}: the proven K_match is Core's");
        let consumer = ca::Consumer { start: sres, matched: mres.as_ref().map(|m| m.0.clone()), terms: tres };
        creation.consumer = Some(consumer.clone());
        let vs = ca::Vaults { pinned, creations: vec![creation] };
        // The chain through the consumer; for a refused row the reference's checks are skipped.
        let forged = !realized;
        let chain_end = || -> Result<Proven, AggregateError> { crate::sofi::with_trader_parent(1, ps, || {
            let mut kids = vec![srun.clone()];
            kids.extend(mres.as_ref().map(|m| m.1.clone()));
            let pw = crate::sofi::DuelPairWork { consumer: &consumer, children: (0, mt.map(|_| 1)) };
            let (pair, st1, ms) = s1c_node(kids, SofiWork::DuelPair(&pw), forged)?;
            if mt.is_some() { pair_gate(&format!("{name} duel pair"), &st1, ms) } else { chain_gate(name, "duel pair", &st1, ms) }
            let cw = crate::sofi::ConsumerWork { consumer: &consumer, children: [0, 1] };
            let (cons, st2, ms) = s1c_node(vec![pair, tp.run().clone()], SofiWork::Consumer(&cw), forged)?;
            pair_gate(&format!("{name} consumer"), &st2, ms);
            let (values, _, _) = values_over(name, &sr, &vs, setups_run.clone(), &pk)?;
            let bw = crate::sofi::CarryBindWork { setups: &sr, vaults: &vs, leg: 0, children: [0, 1] };
            let (bind, st4, ms) = s1c_node(vec![values, cons], SofiWork::CarryBind(&bw), forged)?;
            pair_gate(&format!("{name} binding"), &st4, ms);
            let (stmt, st5, ms) = if forged { unchecked(|| chain_node(&sr, &vs, 0, true, bind))? } else { chain_node(&sr, &vs, 0, true, bind)? };
            chain_gate(name, "statement 0", &st5, ms);
            Ok(stmt)
        })};
        if !realized {
            assert_eq!(verdict, "invalid: FactsIncomplete(StorageNotFinal)", "{name}: Core's verdict");
            let why = ca::check_bind(&vs.creations[0]).expect_err("the reference refuses the consumer");
            assert_eq!(ca::check(&cr, &xr, &sr, &vs, &parent, true).err(), Some(why), "{name}: the carry's reference refuses it");
            let out = chain_end();
            assert!(matches!(out, Err(AggregateError::ProvingFailed)), "{name}: no statement node: {:?}", out.err());
            eprintln!("REL {name:12} refused by constraint, no carry ({why}; Core {verdict})");
            refused.push(why);
            continue;
        }
        assert_eq!(ca::check_bind(&vs.creations[0]), Ok(label), "{name}");
        let end = chain_end().unwrap_or_else(|e| panic!("{name}: the chain: {e}"));
        assert_eq!(end.0.economic.map(|e| e.kind), Some(crate::EconomicKind::SofiCarryStatement));
        // The carry's facts and the carry.
        let fw = CarryFactsWork { claim: &cr, exercise: &xr, children: [0, 1] };
        let t = std::time::Instant::now();
        let (fclaims, fproof, fs) = aggregate_sofi_work::<StableProver>(&[claim_run, exercise_run], SofiWork::CarryFacts(&fw))
            .unwrap_or_else(|err| panic!("{name}: the carry's facts: {err}"));
        assert!(fproof.verify_sofi(&fclaims), "{name}: the carry's facts verify");
        assert!(fs.total_committed < GATE, "{name}: the facts node's words");
        worst_all = worst_all.max(fs.total_committed);
        eprintln!("REL {name:12} facts: committed={} prove_ms={} memory={} margin={}", fs.total_committed, t.elapsed().as_millis(), fs.memory_used, GATE - fs.total_committed);
        let work = CarryWork { claim: &cr, exercise: &xr, setups: &sr, vaults: &vs, parent: &parent, realized: true, children: [0, 1] };
        let out = crate::sofi::with_trader_parent(1, ps, || unchecked(|| aggregate_sofi_work::<StableProver>(&[(fclaims, fproof), end], SofiWork::Carry(&work))));
        assert!(matches!(out, Err(AggregateError::ProvingFailed)), "{name}: a fixture trader's carry: {:?}", out.err());
        eprintln!("REL {name:12} no carry: a fixture trader; the carry over another register's parent child is refused by constraint");
        no_carry.push(name);
    }
    assert_eq!(no_carry, ["r_a_wins", "r_b_wins", "r_void", "r_b_wins_x"]);
    assert_eq!(
        refused,
        [
            "the duel facts name another match than the vault's terms (Core: NotThisCell)",
            "the match cell's fact names another match than the Start (Core: NotThisMatch)",
            "the duel facts name another match than the vault's terms (Core: NotThisCell)",
        ]
    );
    eprintln!("REL worst at the bound: {worst_all}, under 2^24 by {}; {} s in all", GATE.saturating_sub(worst_all), t0.elapsed().as_secs());
}
