//! The SoFi ladder's reference (`sofi_ladder_program`) over the Core-built ladder rows by the routes' trader T over its
//! real register (`sofi_ladder_trader.bin`), the second trader U (`sofi_ladder_trader_u.bin`) and the fixture traders
//! (`sofi_ladder.bin`, `sofi_ladder_signed.bin`): for each realized row, the facts the pieces state (F_val, F_rv, each
//! F_ws, each F_obj, F_tp or ERA per token, the signed leg's F_terms and F_verdict, F_bal) discharge the carry to
//! owing nothing; the same facts under an exercise whose parent bit is clear, or with a fact left out, do not; an
//! attempt above zero leaves AttemptLive owed. The cells' finality is Core's live read when the step is made.
include!("common/sofi_ladder_rows.rs");

fn rows() -> Vec<(String, Row)> {
    let mut out: Vec<(String, Row)> = TRADER_ROWS.iter().map(|n| (n.to_string(), row_trader(n))).collect();
    out.push(("U k_route".to_string(), row_trader_u("k_route")));
    out
}

#[test]
fn every_row_discharges() {
    let lt = vector_fields(LADDER_TRADER).expect("the ladder vector");
    let mut all = rows();
    all.extend(LADDER_ROWS.iter().chain(SIGNED_ROWS.iter()).map(|n| (format!("fixture {n}"), row(n))));
    for (name, r) in all {
        let k = carry_of(&r);
        let out = run(&r, &k).unwrap_or_else(|why| panic!("{name}: {why}"));
        assert_eq!(out.owed, [0; 32], "{name}: owes nothing");
        eprintln!("LD {name:24} {} facts after the head: owes nothing", r.ingests.len());
        if name.starts_with("fixture") {
            continue;
        }
        // An attempt above zero: the carry owes AttemptLive's H(KAL || owed), never zero.
        let mut r1 = r.clone();
        r1.claim.attempts.iter_mut().find(|a| a.0 == r.claim.legs[0].vault_id).expect("leg 0's attempt").1 = 1;
        let att = ld::leg_attempts(&r1.claim).expect("each leg's attempt");
        r1.claim.attempts_digest = ld::attempts_digest(&r1.claim, &att);
        let k1 = carry_of(&r1);
        let o1 = run(&r1, &k1).expect("the ladder runs").owed;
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

/// The signed escrow leg by T (`sofi_release_trader.bin` over o8): o10's terms in place of o8's are refused at their
/// ingest (their K_verdict not the carry's Dv); a carry stating o10's Dv has no head while the verdict cell named is
/// o8's terms; o8's terms queried at the other outcome are refused at their ingest; the verdict left out or taken
/// twice, and the other release's verdict, are refused.
#[test]
fn each_signed_release_discharges_through_the_terms_arm() {
    let o = vector_fields(OWNER_TRADER_ESCROW).expect("the owner's vector");
    for name in ["s_a_win", "s_b_win"] {
        let r = row_trader(name);
        let k = carry_of(&r);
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
        assert_eq!(run(&r, &k10).err(), Some(dv), "{name}: a carry stating o10's Dv, o8's terms");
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
/// - `s_a_win_void` (o8's verdict on `b-win`, the release `a-win`: `VerdictStanding::Lost`, rung 5): its Void carry
///   (the void root) discharges owing nothing; a carry stating Realized over the same facts is refused.
/// - every row Core realizes: a carry stating Void over its facts is refused (nothing lost).
/// - the lost verdict taken as a verdict on the release's outcome, and a verdict on the release's outcome taken as
///   lost: refused at the verdict's ingest; a second verdict after the lost one: refused.
#[test]
fn void_rows_discharge_by_cores_rule_and_the_wrong_branch_does_not() {
    let fv = vector_fields(VOID_TRADER).expect("the Void vector");
    assert_eq!(fv["s_a_win_void_verdict"], b"void", "s_a_win_void: Core's verdict");
    let realize_lost = "a carry stating Realized over a verdict lost (Core: Void, rung 5)";
    let void_nothing = "a carry stating Void with nothing lost (Core: Realized at rung 3, or no position)";
    let taken = "a signed escrow leg's verdict is taken once";
    for name in VOID_ROWS {
        let r = row_void(name);
        let kv = carry_branch(&r, false);
        let out = run(&r, &kv).unwrap_or_else(|why| panic!("{name}: the Void carry: {why}"));
        assert_eq!((out.owed, out.root, out.root_prev), ([0; 32], r.claim.void_root, r.claim.void_root), "{name}: Void owes nothing at the void root");
        assert_eq!(run(&r, &carry_branch(&r, true)).err(), Some(realize_lost), "{name}: Realized over Void's facts");
        // The lost verdict taken as one on the release's outcome.
        let vi = r.ingests.iter().position(|(i, _)| matches!(i, Ingest::VerdictLost { .. })).expect("the lost verdict");
        let Ingest::VerdictLost { f, .. } = r.ingests[vi].0.clone() else { unreachable!() };
        let mut rf = r.clone();
        rf.ingests[vi].0 = Ingest::Verdict(f);
        assert_eq!(run(&rf, &kv).err(), Some("the carry's verdict digest (Dv) is not the verdict's K_verdict and outcome"), "{name}: the lost verdict as Final");
        // The lost verdict taken twice (a lost bit toggled back): refused.
        let mut r2 = r.clone();
        r2.ingests.insert(vi, r.ingests[vi].clone());
        assert_eq!(run(&r2, &kv).err(), Some(taken), "{name}: the lost verdict twice");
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
    let u = row_trader_u("k_route");
    assert_eq!(run(&u, &carry_branch(&u, false)).err(), Some(void_nothing), "U k_route: Void over Realized facts");
    eprintln!("LD Void over every Realized row refused");
}
