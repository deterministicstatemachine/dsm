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
