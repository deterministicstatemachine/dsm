//! The SoFi ladder's reference (`sofi_ladder_program`) over the Core-built ladder rows (`sofi_ladder.bin`): for each of
//! k_route, k_route_closure and the four realized releases, the facts the pieces state (F_val, F_rv, each F_ws, each
//! F_obj, F_tp or ERA per token, F_bal, and the computed leg's F_terms through Dc) discharge the carry to owing
//! nothing; the same facts under an exercise whose parent bit is clear, or with an attempt above zero, do not.
include!("common/sofi_ladder_rows.rs");


#[test]
fn every_ladder_row_discharges_its_carry_to_owing_nothing() {
    for name in LADDER_ROWS {
        let r = row(name);
        let k = carry_of(&r);
        let out = run(&r, &k).unwrap_or_else(|why| panic!("{name}: {why}"));
        assert_eq!(out.owed, [0; 32], "{name}: owes nothing");
        eprintln!("LD {name:16} {} facts after the head: owes nothing", r.ingests.len());

        // Every attempt above zero: owed H(KAL || owed), never zero.
        let mut r1 = row(name);
        r1.claim.attempts[0].1 = 1;
        let att = ld::leg_attempts(&r1.claim).expect("each leg's attempt");
        r1.claim.attempts_digest = ld::attempts_digest(&r1.claim, &att);
        let k1 = carry_of(&r1);
        let o1 = run(&r1, &k1).expect("the ladder runs").owed;
        assert_eq!(o1, ld::kal(&k1.owed), "{name}: AttemptLive");
        assert_ne!(o1, [0; 32], "{name}: AttemptLive");
        // F's attempts digest not over P's legs: no head.
        let mut r4 = row(name);
        r4.claim.attempts_digest[0] ^= 1;
        assert_eq!(run(&r4, &carry_of(&r4)).err(), Some("F's attempts are not over P's legs (Core: conformance item 4)"), "{name}");
        // The exercise's parent bit clear (Core: ParentReferenceNotInClosure): F_val's FP_op is no longer P*'s.
        let mut r2 = row(name);
        r2.exercise.parent_in_closure = false;
        let k2 = carry_of(&r2);
        assert_eq!(run(&r2, &k2).err(), Some("F_val's operation is not P's and P(E)'s (FP_op)"), "{name}: bit 0");
        // ... and F_val made with the member bit clear is not Valid.
        let op = vp::op_of(vector_fields(LADDER).unwrap()[format!("{name}_in").as_str()], false).unwrap();
        let ev = vp::ev_of(vector_fields(LADDER).unwrap()[format!("{name}_ev").as_str()]).unwrap();
        r2.val = vp::walk(&op, &ev, &r2.claim.fulfillment_id, None).1;
        assert_eq!(r2.val.outcome, vp::Outcome::Invalid(5), "{name}: ParentReferenceNotInClosure");
        assert_eq!(run(&r2, &k2).err(), Some("F_val is not Valid"), "{name}: bit 0, F_val's own");
        // A fact left out, or one taken twice: no discharge.
        for drop in 0..r.ingests.len() {
            let mut r3 = row(name);
            r3.ingests.remove(drop);
            assert!(run(&r3, &k).is_err(), "{name}: fact {drop} left out");
        }
    }
}

/// The signed escrow leg (`sofi_release_signed.bin`, `sofi_ladder_signed.bin`): each release Core realizes over O's
/// signed escrow vault o6 discharges its carry through the signed terms arm (F_terms of o6's terms queried at the
/// release's outcome, taken by F_bal); o7's terms in their place (a-win decided by 0xE3, not 0xE1: another address
/// and K_verdict) are refused at their ingest, their K_verdict not the carry's Dv; a carry stating o7's Dv has o6's
/// terms refused there; and o6's terms queried at the other outcome are refused at their ingest.
#[test]
fn each_signed_release_discharges_through_the_terms_arm() {
    let o = vector_fields(OWNER_SIGNED).expect("the owner's vector");
    for name in SIGNED_ROWS {
        let r = row(name);
        assert!(r.dc_terms.is_none(), "{name}: no computed leg");
        let k = carry_of(&r);
        assert_eq!(k.dc, [0; 32], "{name}");
        let out = run(&r, &k).unwrap_or_else(|why| panic!("{name}: {why}"));
        assert_eq!(out.owed, [0; 32], "{name}: owes nothing");
        let ti = r.ingests.iter().position(|(i, _)| matches!(i, Ingest::Terms { .. })).expect("the terms' ingest");
        let (Ingest::Terms { vault, .. }, Src::Terms(_, label)) = r.ingests[ti].clone() else { unreachable!() };
        let mut r7 = r.clone();
        let f7 = tp::resolve(&tp::read_bytes(o["o7_terms"]), &label).expect("o7's terms");
        assert_ne!(k.verdict, [0; 32], "{name}: the carry's Dv");
        let k7 = vault_step::sofi_carry_program::Carry { verdict: vault_step::sofi_ladder_program::verdict_digest(&f7), ..k.clone() };
        r7.ingests[ti].0 = Ingest::Terms { f: f7, vault, bal: true };
        let dv = "the carry's verdict digest (Dv) is not the signed terms' K_verdict and query";
        assert_eq!(run(&r7, &k).err(), Some(dv), "{name}: o7's terms");
        assert_eq!(run(&r, &k7).err(), Some(dv), "{name}: a carry stating o7's Dv");
        let other: &[u8] = if label.as_slice() == b"a-win" { b"b-win" } else { b"a-win" };
        let mut ro = r.clone();
        ro.ingests[ti].0 = Ingest::Terms { f: tp::resolve(&tp::read_bytes(o["o6_terms"]), other).expect("o6's terms"), vault, bal: true };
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
        let (Ingest::Verdict(vo), _) = row(other_name).ingests[vi].clone() else { unreachable!() };
        assert_eq!(vo.k_verdict, v.k_verdict, "{name}: one vault's verdict cell");
        assert_ne!(vo.outcome, v.outcome, "{name}: the other outcome");
        let mut rv = r.clone();
        rv.ingests[vi].0 = Ingest::Verdict(vo);
        let dvv = "the carry's verdict digest (Dv) is not the verdict's K_verdict and outcome";
        assert_eq!(run(&rv, &k).err(), Some(dvv), "{name}: the other release's verdict");
        eprintln!("LD {name:16} {} facts after the head: owes nothing; o7's terms, the other query, the other verdict, none and two refused", r.ingests.len());
    }
}
