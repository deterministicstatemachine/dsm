//! The SoFi ladder's reference (`sofi_ladder_program`) over the Core-built ladder rows by the routes' trader T over its
//! real register (`sofi_ladder_trader.bin`) and the second trader U (`sofi_ladder_trader_u.bin`), whose positions'
//! cells Core kept (`sofi_cell_*.bin`): for each realized row, the facts the pieces state (F_val, F_rv, each F_ws, each
//! F_obj, F_tp or ERA per token, the signed leg's F_terms, F_bal, the computed leg's F_terms through Dc) and every
//! cell the position relies on, read Final (F_cell, mark 42), discharge the carry to owing nothing; the same facts
//! under an exercise whose parent bit is clear, or with a fact or a cell left out, do not; an attempt above zero needs
//! its own attempt cell and leaves AttemptLive owed. A fixture trader's rows keep no cells: their carries never
//! discharge.
include!("common/sofi_ladder_rows.rs");

use vault_step::econ::Refused;
use vault_step::sofi_cell_program::Finality;
use vault_step::sofi_refusal_program as rf;

const CELLS: &str = "the cells the position relies on are not those proven final (F_cell)";

/// The pinned set of the network T's and U's registers are on.
fn pinned() -> D32 {
    vector_fields(OWNER_TRADER_ESCROW).expect("T's vector")["storage_set_id"].try_into().expect("32")
}

/// The row's run with its cells replaced by `cells`.
fn run_cells(r: &Row, carry: &ca::Carry, cells: &[Finality]) -> Result<ca::Carry, &'static str> {
    let mut s = ld::head(&ld::Head { carry, claim: &r.claim, exercise: &r.exercise, val: &r.val, dc_terms: r.dc_terms.as_ref(), needs: &r.needs })?;
    for (i, _) in &r.ingests {
        s = ld::apply(&s, i)?;
    }
    for f in cells {
        s = ld::apply(&s, &Ingest::Cell(f.clone()))?;
    }
    ld::discharge(carry, &s)
}

/// The row's run with its cells replaced by `cells`, each refusal `(j, f)` taken just before cell `j`, in order.
fn run_refusals(r: &Row, carry: &ca::Carry, cells: &[Finality], refusals: &[(usize, rf::Refusal)]) -> Result<ca::Carry, &'static str> {
    let mut s = ld::head(&ld::Head { carry, claim: &r.claim, exercise: &r.exercise, val: &r.val, dc_terms: r.dc_terms.as_ref(), needs: &r.needs })?;
    for (i, _) in &r.ingests {
        s = ld::apply(&s, i)?;
    }
    for (j, f) in cells.iter().enumerate() {
        for (_, x) in refusals.iter().filter(|(at, _)| *at == j) {
            s = ld::apply(&s, &Ingest::Refusal(x.clone()))?;
        }
        s = ld::apply(&s, &Ingest::Cell(f.clone()))?;
    }
    ld::discharge(carry, &s)
}

fn finals(r: &Row) -> Vec<Finality> {
    r.cells.iter().map(|(f, _)| f.clone()).collect()
}

fn rows() -> Vec<(String, Row)> {
    let mut out: Vec<(String, Row)> = TRADER_ROWS.iter().map(|n| (n.to_string(), row_trader(n))).collect();
    out.push(("U k_route".to_string(), row_trader_u("k_route")));
    out
}

#[test]
fn every_trader_row_discharges_through_its_cells() {
    let lt = vector_fields(LADDER_TRADER).expect("the ladder vector");
    for (name, r) in rows() {
        let k = carry_of(&r);
        assert_eq!(k.network, pinned(), "{name}: every cell is routed over the network's pinned set");
        let need = ld::required_cells(&ld::Head { carry: &k, claim: &r.claim, exercise: &r.exercise, val: &r.val, dc_terms: r.dc_terms.as_ref(), needs: &r.needs })
            .expect("the cells");
        assert_eq!(need.len(), r.cells.len(), "{name}: every cell Core read is required, and no other");
        for (f, _) in &r.cells {
            let kind = ld::cell_kind(&f.namespace).expect("a kind");
            let value = (!ld::TIED_KINDS.contains(&kind)).then_some(f.value_id);
            assert!(need.contains(&ld::Need { kind, key: f.key, seed: f.seed, value }), "{name}: {} is required", String::from_utf8_lossy(&f.namespace));
        }
        let out = run(&r, &k).unwrap_or_else(|why| panic!("{name}: {why}"));
        assert_eq!(out.owed, [0; 32], "{name}: owes nothing");
        let cs = finals(&r);
        eprintln!("LD {name:16} {} facts and {} cells after the head: owes nothing", r.ingests.len(), cs.len());

        // Busy leaders: Core's busy readings each owe their refused copy (its id and head). With its refusal (its
        // kind's recognizer refuses it at its leading bytes) taken just before the cell, the carry discharges; with it
        // left out, it does not.
        assert_eq!(r.busy.len(), cs.len(), "{name}: a busy reading per cell");
        for (j, b) in r.busy.iter().enumerate() {
            let fb = sc::reading(b).expect("Core reads the busy leader Final");
            assert_eq!(fb.refused_owed.len(), 1, "{name}: busy cell {j} owes its refused copy");
            assert_eq!(Finality { refused_owed: vec![], ..fb.clone() }, cs[j], "{name}: busy cell {j} is the honest one's");
            let kind = ld::cell_kind(&fb.namespace).expect("a kind");
            let owed = rf::owed_values(b).expect("the leader's route");
            assert_eq!(owed.len(), 1, "{name}: busy cell {j}, one owed value");
            let refusal = rf::refused(kind, &owed[0]).expect("Core's refused copy is refused at its leading bytes");
            assert_eq!(refusal.owed, fb.refused_owed[0], "{name}: busy cell {j}, the refusal is of the owed copy");
            let mut c = cs.clone();
            c[j] = fb.clone();
            assert_eq!(run_cells(&r, &k, &c).err(), Some("F_cell owes refusals"), "{name}: busy cell {j}, owing");
            let refusals = |at: usize, fs: Vec<rf::Refusal>| -> Vec<(usize, rf::Refusal)> { fs.into_iter().map(|f| (at, f)).collect() };
            assert_eq!(
                run_refusals(&r, &k, &c, &refusals(j, vec![refusal.clone()])).map(|o| o.owed),
                Ok([0; 32]),
                "{name}: busy cell {j}, its refusal taken"
            );
            // The refusal taken before another cell, or twice, or of another kind: refused.
            let other = (j + 1) % c.len();
            assert_eq!(run_refusals(&r, &k, &c, &refusals(other, vec![refusal.clone()])).err(), Some("F_cell owes refusals"), "{name}: busy cell {j}, its refusal before another cell");
            assert_eq!(
                run_refusals(&r, &k, &c, &refusals(j, vec![refusal.clone(), refusal.clone()])).err(),
                Some("F_cell owes refusals"),
                "{name}: busy cell {j}, its refusal twice"
            );
            let wrong = rf::Refusal { kind: (kind + 1) % 6, ..refusal.clone() };
            assert_eq!(run_refusals(&r, &k, &c, &refusals(j, vec![wrong])).err(), Some("a refusal taken is of another cell kind"), "{name}: busy cell {j}, a refusal of another kind");
            // A head named wrongly: the copy's id with another head its kind refuses; with its kind's own head (the
            // head of the value Core accepts there), or the head of Core's value, is no refusal at all.
            let mut named = refusal.clone();
            named.owed.head = vec![0x44, 0x44];
            assert_eq!(run_refusals(&r, &k, &c, &refusals(j, vec![named])).err(), Some("F_cell owes refusals"), "{name}: busy cell {j}, another head named");
            let headed = Refused("the value begins with a head the kind's recognizer reads on");
            for h in rf::HEADS[usize::from(kind)] {
                let mut forged = refusal.clone();
                forged.owed.head = h.to_vec();
                assert_eq!(run_refusals(&r, &k, &c, &refusals(j, vec![forged])).err(), Some(headed.0), "{name}: busy cell {j}, a head of its kind's");
            }
            assert_eq!(rf::refused(kind, &b.value).err(), Some(headed), "{name}: busy cell {j}, its value");
            // A refusal offered as the cell's value: the refused copy's reading as the cell's, owing nothing, does not
            // discharge, the refusal taken or not.
            let mut c2 = cs.clone();
            c2[j] = Finality { value_id: refusal.owed.id, refused_owed: vec![], ..fb.clone() };
            assert_eq!(run_cells(&r, &k, &c2).err(), Some(CELLS), "{name}: busy cell {j}, the refused value as the cell's");
            assert_eq!(run_refusals(&r, &k, &c2, &refusals(j, vec![refusal.clone()])).err(), Some("F_cell owes refusals"), "{name}: busy cell {j}, the refused value as the cell's, its refusal taken");
        }
        let unowed: Vec<Finality> = r.busy.iter().map(|b| sc::reading(&busy_unowed(b)).expect("the reference reads it Final")).collect();
        assert_eq!(unowed, cs, "{name}: busy leaders owing nothing read as the honest ones");
        assert_eq!(run_cells(&r, &k, &unowed).map(|o| o.owed), Ok([0; 32]), "{name}: busy cells owing nothing discharge");
        // Every busy cell at once, each with its refusal.
        let all: Vec<Finality> = r.busy.iter().map(|b| sc::reading(b).expect("Final")).collect();
        let rs: Vec<(usize, rf::Refusal)> = r
            .busy
            .iter()
            .enumerate()
            .map(|(j, b)| (j, rf::refused(ld::cell_kind(&b.namespace).expect("a kind"), &rf::owed_values(b).expect("route")[0]).expect("refused")))
            .collect();
        assert_eq!(run_refusals(&r, &k, &all, &rs).map(|o| o.owed), Ok([0; 32]), "{name}: every cell busy, each refusal taken");

        // A cell left out.
        for drop in 0..cs.len() {
            let mut c = cs.clone();
            c.remove(drop);
            assert_eq!(run_cells(&r, &k, &c).err(), Some(CELLS), "{name}: cell {drop} left out");
        }
        // A cell of another key, of another set, of another seed; another claim at K_root.
        let mut c = cs.clone();
        c[1].key[0] ^= 1;
        assert_eq!(run_cells(&r, &k, &c).err(), Some(CELLS), "{name}: another key");
        let mut c = cs.clone();
        c[0].set_id[0] ^= 1;
        assert_eq!(run_cells(&r, &k, &c).err(), Some(CELLS), "{name}: another set");
        let mut c = cs.clone();
        c[0].seed[0] ^= 1;
        assert_eq!(run_cells(&r, &k, &c).err(), Some(CELLS), "{name}: another seed");
        let ri = cs.iter().position(|f| ld::cell_kind(&f.namespace) == Some(ld::CELL_ROOT)).expect("the root cell");
        let mut c = cs.clone();
        c[ri].value_id[0] ^= 1;
        assert_eq!(run_cells(&r, &k, &c).err(), Some(CELLS), "{name}: another claim at K_root");
        // Another namespace: the root cell's reading stated as the fulfillment cell's.
        let mut c = cs.clone();
        c[ri].namespace = ld::CELL_NAMESPACES[ld::CELL_FULFILLMENT as usize].to_vec();
        assert_eq!(run_cells(&r, &k, &c).err(), Some(CELLS), "{name}: another namespace");
        // A namespace of no kind, a refusal owed.
        let mut c = cs.clone();
        c[ri].namespace = b"DSM/sofi/no-such-cell/v1".to_vec();
        assert_eq!(run_cells(&r, &k, &c).err(), Some("F_cell is of no cell kind the ladder reads"), "{name}");
        let mut c = cs.clone();
        c[ri].refused_owed.push(vault_step::sofi_cell_program::Owed { id: [9; 32], head: vec![] });
        assert_eq!(run_cells(&r, &k, &c).err(), Some("F_cell owes refusals"), "{name}");
        // A cell taken twice.
        let mut c = cs.clone();
        c.push(cs[0].clone());
        assert_eq!(run_cells(&r, &k, &c).err(), Some(CELLS), "{name}: a cell twice");
        // The fulfillment cell holds F's envelope, whose id F_claim states (the tie): another envelope at K_ful, F_claim
        // left out or taken twice, do not discharge; F_claim of another claim is refused at its ingest.
        let fi = cs.iter().position(|f| ld::cell_kind(&f.namespace) == Some(ld::CELL_FULFILLMENT)).expect("the fulfillment cell");
        assert_eq!(cs[fi].value_id, r.claim.envelope_id, "{name}: K_ful holds F's envelope (Core's cell)");
        let mut c = cs.clone();
        c[fi].value_id[0] ^= 1;
        assert_eq!(run_cells(&r, &k, &c).err(), Some(CELLS), "{name}: another envelope at K_ful");
        let ci = r.ingests.iter().position(|(i, _)| matches!(i, Ingest::Claim(_))).expect("F_claim's ingest");
        let mut rn = r.clone();
        rn.ingests.remove(ci);
        assert_eq!(run(&rn, &k).err(), Some(CELLS), "{name}: F_claim left out");
        let mut r2 = r.clone();
        r2.ingests.insert(ci, r.ingests[ci].clone());
        assert_eq!(run(&r2, &k).err(), Some(CELLS), "{name}: F_claim taken twice");
        let mut ro = r.clone();
        if let Ingest::Claim(f) = &mut ro.ingests[ci].0 {
            f.claim_id[0] ^= 1;
        }
        assert_eq!(run(&ro, &k).err(), Some("F_claim is not the carry's claim"), "{name}: another claim's F_claim");

        // An attempt above zero: the leg's attempt cell is K^(1); with a reading of it the carry owes AttemptLive's
        // H(KAL || owed), never zero; with K^(0)'s reading, no discharge.
        let mut r1 = r.clone();
        r1.claim.attempts.iter_mut().find(|a| a.0 == r.claim.legs[0].vault_id).expect("leg 0's attempt").1 = 1;
        let att = ld::leg_attempts(&r1.claim).expect("each leg's attempt");
        r1.claim.attempts_digest = ld::attempts_digest(&r1.claim, &att);
        let k1 = carry_of(&r1);
        assert_eq!(run(&r1, &k1).err(), Some(CELLS), "{name}: K^(0)'s reading for an attempt at 1");
        let l0 = &r.claim.legs[0];
        let mut c1 = cs.clone();
        let ai = c1.iter().position(|f| f.key == ld::attempt_key(&l0.vault_id, &l0.parent_root, 0)).expect("leg 0's attempt cell");
        c1[ai].key = ld::attempt_key(&l0.vault_id, &l0.parent_root, 1);
        let o1 = run_cells(&r1, &k1, &c1).expect("the ladder runs").owed;
        assert_eq!(o1, ld::kal(&k1.owed), "{name}: AttemptLive");
        assert_ne!(o1, [0; 32], "{name}: AttemptLive");
        // F's attempts digest not over P's legs: no head.
        let mut r4 = r.clone();
        r4.claim.attempts_digest[0] ^= 1;
        assert_eq!(run(&r4, &carry_of(&r4)).err(), Some("F's attempts are not over P's legs (Core: conformance item 4)"), "{name}");
        // The exercise's parent bit clear (Core: ParentReferenceNotInClosure): F_val's FP_op is no longer P*'s.
        let mut r2 = r.clone();
        r2.exercise.parent_in_closure = false;
        let k2 = carry_of(&r2);
        assert_eq!(run(&r2, &k2).err(), Some("F_val's operation is not P's and P(E)'s (FP_op)"), "{name}: bit 0");
        // ... and F_val made with the member bit clear is not Valid (T's rows only: U's ladder vector is its own).
        if !name.starts_with('U') {
            let op = vp::op_of(lt[format!("{name}_in").as_str()], false).unwrap();
            let ev = vp::ev_of(lt[format!("{name}_ev").as_str()]).unwrap();
            r2.val = vp::walk(&op, &ev, &r2.claim.fulfillment_id, None).1;
            assert_eq!(r2.val.outcome, vp::Outcome::Invalid(5), "{name}: ParentReferenceNotInClosure");
            assert_eq!(run(&r2, &k2).err(), Some("F_val is not Valid"), "{name}: bit 0, F_val's own");
        }
        // A fact left out: no discharge.
        for drop in 0..r.ingests.len() {
            let mut r3 = r.clone();
            r3.ingests.remove(drop);
            assert!(run(&r3, &k).is_err(), "{name}: fact {drop} left out");
        }
    }
}

/// The computed leg's cells: after a Withdraw (r_void) the match cell is not required, and a match cell taken there
/// (r_a_wins', the same vault's match cell) is refused; a head over other start or match ids than E64's is refused.
#[test]
fn the_computed_legs_start_and_match_cells() {
    let rv = row_trader("r_void");
    let ra = row_trader("r_a_wins");
    let kv = carry_of(&rv);
    assert_eq!(rv.needs.duel.map(|d| d.1), Some(None), "r_void: a Withdraw, no match id");
    let m = ra.cells.iter().find(|(f, _)| ld::cell_kind(&f.namespace) == Some(ld::CELL_MATCH)).expect("r_a_wins' match cell").0.clone();
    let mut c = finals(&rv);
    assert!(run_cells(&rv, &kv, &c).is_ok());
    c.push(m);
    assert_eq!(run_cells(&rv, &kv, &c).err(), Some(CELLS), "r_void: a match cell after a Withdraw");
    let ka = carry_of(&ra);
    let mut rx = ra.clone();
    rx.needs.duel = rx.needs.duel.map(|(s, m)| ([s[0] ^ 1; 32], m));
    assert_eq!(run(&rx, &ka).err(), Some("the start and match cells are not the carry's (E64)"));
    let mut ry = ra.clone();
    ry.needs.duel = ry.needs.duel.map(|(s, _)| (s, None));
    assert_eq!(run(&ry, &ka).err(), Some("the start and match cells are not the carry's (E64)"));
}

/// A fixture trader's rows keep no cells: the facts alone do not discharge their carries.
#[test]
fn a_fixture_traders_rows_never_discharge() {
    for name in LADDER_ROWS.iter().chain(SIGNED_ROWS.iter()) {
        let r = row(name);
        assert!(r.cells.is_empty());
        assert_eq!(run(&r, &carry_of(&r)).err(), Some(CELLS), "{name}");
    }
}

/// The signed escrow leg by T (`sofi_release_trader.bin` over o8): o10's terms in place of o8's are refused at their
/// ingest (their K_verdict not the carry's Dv); a carry stating o10's Dv has no head while the verdict cell named is
/// o8's, and with o10's named o8's terms are refused at their ingest; o8's terms queried at the other outcome are
/// refused at their ingest.
#[test]
fn each_signed_release_discharges_through_the_terms_arm() {
    let o = vector_fields(OWNER_TRADER_ESCROW).expect("the owner's vector");
    for name in ["s_a_win", "s_b_win"] {
        let r = row_trader(name);
        assert!(r.dc_terms.is_none(), "{name}: no computed leg");
        let k = carry_of(&r);
        assert_eq!(k.dc, [0; 32], "{name}");
        let out = run(&r, &k).unwrap_or_else(|why| panic!("{name}: {why}"));
        assert_eq!(out.owed, [0; 32], "{name}: owes nothing");
        let ti = r.ingests.iter().position(|(i, _)| matches!(i, Ingest::Terms { .. })).expect("the terms' ingest");
        let (Ingest::Terms { vault, .. }, Src::Terms(_, label)) = r.ingests[ti].clone() else { unreachable!() };
        let f10 = tp::resolve(&tp::read_bytes(o["o10_terms"]), &label).expect("o10's terms");
        assert_ne!(k.verdict, [0; 32], "{name}: the carry's Dv");
        let dv = "the carry's verdict digest (Dv) is not the signed terms' K_verdict and query";
        let mut r10 = r.clone();
        r10.ingests[ti].0 = Ingest::Terms { f: f10.clone(), vault, bal: true };
        assert_eq!(run(&r10, &k).err(), Some(dv), "{name}: o10's terms");
        let k10 = vault_step::sofi_carry_program::Carry { verdict: vault_step::sofi_ladder_program::verdict_digest(&f10), ..k.clone() };
        assert_eq!(run(&r, &k10).err(), Some("the verdict cell is not the carry's (Dv)"), "{name}: a carry stating o10's Dv");
        let mut rh = r.clone();
        rh.needs.signed = Some(f10.clone());
        assert_eq!(run(&rh, &k10).err(), Some(dv), "{name}: a carry stating o10's Dv, o8's terms");
        let other: &[u8] = if label.as_slice() == b"a-win" { b"b-win" } else { b"a-win" };
        let mut ro = r.clone();
        ro.ingests[ti].0 = Ingest::Terms { f: tp::resolve(&tp::read_bytes(o["o8_terms"]), other).expect("o8's terms"), vault, bal: true };
        assert_eq!(run(&ro, &k).err(), Some("the release's outcome is not the terms' query"), "{name}: the other outcome");
        // The verdict left out, or taken twice: a signed escrow leg's carry is not discharged.
        let vi = r.ingests.iter().position(|(i, _)| matches!(i, Ingest::Verdict(_))).expect("the verdict's ingest");
        let taken = "a signed escrow leg's verdict is taken once";
        let mut rn = r.clone();
        rn.ingests.remove(vi);
        assert_eq!(run(&rn, &k).err(), Some(taken), "{name}: the verdict left out");
        let mut r2 = r.clone();
        r2.ingests.push(r.ingests[vi].clone());
        assert_eq!(run(&r2, &k).err(), Some(taken), "{name}: the verdict taken twice");
        // The verdict cell holds the verdict F_verdict states (the tie): another value at K_verdict does not discharge,
        // nor s_wrong_signer's verdict cell (Core final at s_a_win's K_verdict, its verdict by the wrong signer).
        let cs = finals(&r);
        let vc = cs.iter().position(|f| ld::cell_kind(&f.namespace) == Some(ld::CELL_VERDICT)).expect("the verdict cell");
        let mut c = cs.clone();
        c[vc].value_id[0] ^= 1;
        assert_eq!(run_cells(&r, &k, &c).err(), Some(CELLS), "{name}: another value at the verdict cell");
        let fc = vector_fields(CELLS_RELEASE_TRADER).expect("the release cells");
        let ws = sc::reading(&sc::vector_reading(&fc, "s_wrong_signer_c0", "honest").expect("s_wrong_signer's verdict cell")).expect("Core reads it Final");
        assert_eq!((ws.key, ld::cell_kind(&ws.namespace)), (cs[vc].key, Some(ld::CELL_VERDICT)), "{name}: s_wrong_signer's verdict cell is at K_verdict");
        assert_ne!(ws.value_id, cs[vc].value_id, "{name}: other bytes");
        let mut c = cs.clone();
        c[vc] = ws;
        assert_eq!(run_cells(&r, &k, &c).err(), Some(CELLS), "{name}: s_wrong_signer's verdict cell");
        // The other release's verdict (the other outcome): its K_verdict and outcome are not the carry's Dv.
        let (Ingest::Verdict(v), Src::Verdict(..)) = r.ingests[vi].clone() else { unreachable!() };
        let other_name = if name == "s_a_win" { "s_b_win" } else { "s_a_win" };
        let (Ingest::Verdict(vo), _) = row_trader(other_name).ingests[vi].clone() else { unreachable!() };
        assert_eq!(vo.k_verdict, v.k_verdict, "{name}: one vault's verdict cell");
        assert_ne!(vo.outcome, v.outcome, "{name}: the other outcome");
        let mut rv = r.clone();
        rv.ingests[vi].0 = Ingest::Verdict(vo);
        let dvv = "the carry's verdict digest (Dv) is not the verdict's K_verdict and outcome";
        assert_eq!(run(&rv, &k).err(), Some(dvv), "{name}: the other release's verdict");
        eprintln!("LD {name:16} {} facts after the head: owes nothing; o10's terms, the other query, the other verdict, none and two refused", r.ingests.len());
    }
}

/// Void by Core's rule (`resolve_position`, dsm/src/sofi/resolution.rs 603-637) over T's real register
/// (`sofi_void_trader.bin`): the branch the carry states is opened from its owed digest and held to the facts.
/// - `s_a_win_void` (o8's verdict cell final on `b-win`, the release `a-win`: `VerdictStanding::Lost`, rung 5): its Void
///   carry (the void root) discharges owing nothing; a carry stating Realized over the same facts is refused.
/// - every row Core realizes: a carry stating Void over its facts is refused (nothing lost).
/// - the lost verdict taken as a verdict on the release's outcome, and a verdict on the release's outcome taken as
///   lost: refused at the verdict's ingest.
/// - `s_a_win_key_lost` (the attempt key final on `s_b_win`'s exercise, rung 5 by a reserved key lost): no carry on
///   either branch (the attempt cell is not this exercise's; the ladder has no arm reading another operation's
///   exercise at the key).
/// - `r_a_wins_match_lost` (o7's match cell final on `e_equiv_a`, b-wins) and `r_a_wins_withdrawn` (o7's start cell
///   final on the Withdraw `w_a`, void), the release `a-wins` (computed, `VerdictStanding::Lost`, rung 5): each Void
///   carry discharges owing nothing at the void root; Realized over the same facts is refused at the discharge; the
///   lost bit claimed clear, and the duel's label claimed to be the release's outcome, are refused at the head (the
///   bit by its comparison with Dc's query, the label by E64).
/// - every computed row Core realizes: its lost bit claimed set is refused at the head.
#[test]
fn void_rows_discharge_by_cores_rule_and_the_wrong_branch_does_not() {
    let fv = vector_fields(VOID_TRADER).expect("the Void vector");
    assert_eq!(std::str::from_utf8(fv["rows"]).unwrap(), "s_a_win_void,s_a_win_key_lost,r_a_wins_match_lost,r_a_wins_withdrawn");
    for row in ["s_a_win_void", "s_a_win_key_lost", "r_a_wins_match_lost", "r_a_wins_withdrawn"] {
        assert_eq!(fv[format!("{row}_verdict").as_str()], b"void", "{row}: Core's verdict");
    }
    let realize_lost = "a carry stating Realized over a verdict lost (Core: Void, rung 5)";
    let void_nothing = "a carry stating Void with nothing lost (Core: Realized at rung 3, or no position)";
    for name in VOID_ROWS.iter().copied().filter(|n| n.starts_with("s_")) {
        let r = row_void(name);
        let kv = carry_branch(&r, false);
        assert_eq!(kv.network, pinned(), "{name}: the pinned set");
        let out = run(&r, &kv).unwrap_or_else(|why| panic!("{name}: the Void carry: {why}"));
        assert_eq!((out.owed, out.root, out.root_prev), ([0; 32], r.claim.void_root, r.claim.void_root), "{name}: Void owes nothing at the void root");
        assert_eq!(run(&r, &carry_branch(&r, true)).err(), Some(realize_lost), "{name}: Realized over Void's facts");
        // The lost verdict taken as one on the release's outcome.
        let vi = r.ingests.iter().position(|(i, _)| matches!(i, Ingest::VerdictLost { .. })).expect("the lost verdict");
        let Ingest::VerdictLost { f, .. } = r.ingests[vi].0.clone() else { unreachable!() };
        let mut rf = r.clone();
        rf.ingests[vi].0 = Ingest::Verdict(f);
        assert_eq!(run(&rf, &kv).err(), Some("the carry's verdict digest (Dv) is not the verdict's K_verdict and outcome"), "{name}: the lost verdict as Final");
        eprintln!("LD {name:16} Void: owes nothing at the void root; Realized over its facts refused; its verdict as Final refused");
    }
    for name in TRADER_ROWS {
        let r = row_trader(name);
        assert_eq!(run(&r, &carry_branch(&r, false)).err(), Some(void_nothing), "{name}: Void over Realized facts");
        if let Some(vi) = r.ingests.iter().position(|(i, _)| matches!(i, Ingest::Verdict(_))) {
            let Ingest::Verdict(f) = r.ingests[vi].0.clone() else { unreachable!() };
            let ti = r.ingests.iter().position(|(i, _)| matches!(i, Ingest::Terms { .. })).expect("the terms");
            let Ingest::Terms { f: t, .. } = &r.ingests[ti].0 else { unreachable!() };
            let mut rl = r.clone();
            rl.ingests[vi].0 = Ingest::VerdictLost { f, release: t.fact_cells()[10..15].to_vec() };
            assert_eq!(run(&rl, &carry_branch(&r, false)).err(), Some("a verdict lost on the release's own outcome"), "{name}: its verdict as lost");
        }
    }
    for name in VOID_ROWS.iter().copied().filter(|n| n.starts_with("r_")) {
        let r = row_void(name);
        assert_ne!(r.needs.label.as_deref(), Some(&b"a-wins"[..]), "{name}: the duel decides another label than the release's");
        let kv = carry_branch(&r, false);
        assert_eq!(kv.network, pinned(), "{name}: the pinned set");
        let out = run(&r, &kv).unwrap_or_else(|why| panic!("{name}: the Void carry: {why}"));
        assert_eq!((out.owed, out.root, out.root_prev), ([0; 32], r.claim.void_root, r.claim.void_root), "{name}: Void owes nothing at the void root");
        assert_eq!(run(&r, &carry_branch(&r, true)).err(), Some(realize_lost), "{name}: Realized over Void's facts");
        let mut rf = r.clone();
        rf.needs.claim_lost = Some(false);
        assert_eq!(run(&rf, &kv).err(), Some("a computed verdict lost read as not lost (its label is not the release's outcome)"), "{name}: lost claimed clear");
        let mut rl = r.clone();
        rl.needs.label = Some(b"a-wins".to_vec());
        assert_eq!(run(&rl, &kv).err(), Some("the start and match cells are not the carry's (E64)"), "{name}: the release's outcome claimed as the duel's label");
        eprintln!("LD {name:20} Void: owes nothing at the void root; Realized refused; lost claimed clear refused; label claimed refused");
    }
    for name in ["r_a_wins", "r_b_wins", "r_void", "r_b_wins_x"] {
        let r = row_trader(name);
        let mut rf = r.clone();
        rf.needs.claim_lost = Some(true);
        assert_eq!(run(&rf, &carry_branch(&r, false)).err(), Some("a computed verdict read as lost on the release's own outcome"), "{name}: lost claimed set");
    }
    let u = row_trader_u("k_route");
    assert_eq!(run(&u, &carry_branch(&u, false)).err(), Some(void_nothing), "U k_route: Void over Realized facts");
    let kl = row_void("s_a_win_key_lost");
    for realized in [true, false] {
        assert_eq!(run(&kl, &carry_branch(&kl, realized)).err(), Some(CELLS), "s_a_win_key_lost: realized {realized}");
    }
    eprintln!("LD Void over every Realized row refused; s_a_win_key_lost: no carry either way");
}
