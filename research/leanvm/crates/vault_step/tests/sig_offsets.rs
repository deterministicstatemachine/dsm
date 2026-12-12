//! Where each signature a program verifies sits in its evidence: the leaves and the merge verify a signature in the
//! bytes they hash, from these offsets (`econ_final_program::*_SIG_AT`), so the offsets are pinned here against
//! Core's own vectors.
use vault_step::econ::*;
use vault_step::econ_final_program as efp;

const DEBIT: &[u8] =
    include_bytes!("../../../../../dsm_client/deterministic_state_machine/dsm/tests/vectors/economic_debit_step.bin");

fn at(whole: &[u8], part: &[u8]) -> usize {
    let (w, p) = (whole.as_ptr() as usize, part.as_ptr() as usize);
    assert!(p >= w && p + part.len() <= w + whole.len(), "the signature lies in the evidence");
    assert_eq!(part.len(), vault_step::spx::SIG_BYTES, "a whole SPX256f signature");
    p - w
}

#[test]
fn each_signature_sits_where_its_program_reads_it() {
    let f = vector_fields(DEBIT).expect("the vector");
    let [a, _] = vector_steps(&f).expect("two steps");
    let step = debit_step_unsigned(&a).expect("Core's step at 2");
    assert_eq!(at(a.claim, step.owed[0].signature), efp::CLAIM_SIG_AT, "the claim's");
    assert_eq!(at(a.authority, step.owed[1].signature), efp::AUTHORITY_SIG_AT[0], "the delegation's");
    assert_eq!(at(a.authority, step.owed[2].signature), efp::AUTHORITY_SIG_AT[1], "the transition's");
    assert_eq!(at(a.successor, step.owed[3].signature), efp::SUCCESSOR_SIG_AT, "the device's successor signature");
    let (i, release) = vector_first(&f).expect("position 1");
    let fs = faucet_step_unsigned(&i, release).ok().expect("Core's faucet claim");
    assert_eq!(at(i.claim, fs.owed[0].signature), efp::CLAIM_SIG_AT, "a faucet claim's");
    assert_eq!(at(i.successor, fs.owed[3].signature), efp::FAUCET_SUCCESSOR_SIG_AT, "a faucet claim's successor");
    assert_eq!(at(release, fs.owed[4].signature), efp::RELEASE_SIG_AT, "the release's");
    assert_eq!(at(release, fs.owed[5].signature), efp::RELEASE_ENTRY_SIG_AT, "the release's entry's");
}
