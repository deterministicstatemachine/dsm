//! Research build: the release leaf proves every varint width Core's encoding gives a release's generation and
//! recipient position, through the node the reserve-lineage carry proves its release leaf with (`reserve::extend`'s
//! first proof, a facts node holding the release): releases at generation and position 1, 127, 128, 16,383, 16,384,
//! 2^63 and 2^64 − 1 (one byte to ten), signed again under a test key, and Core's release at generation 800,000,000
//! (five bytes) as its vector holds it. Each proof verifies and states the reference's fact; the cost is printed for
//! each (cycles, committed words, the time to prove) and stays under 2^24 committed words. A release Core refuses
//! (a generation past 2^64) is refused by the leaf and by `reserve::extend` before anything is proven.
//!
//! `RELEASE` lines: value, widths, cycles, committed words, prove ms, verified.

use aggregation::{AggregateError, EconomicFacts, EconomicWork, aggregate_economic_work, guest_of, reserve};
use claims::GuestVersion;
use isa::Prover;
use lean_vm_core::StableProver;
use vault_step::econ;
use vault_step::econ_final_program as efp;

const VECTOR: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/reserve_lineage.bin");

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

fn release_facts(envelope: &[u8]) -> EconomicFacts {
    EconomicFacts {
        kids: vec![],
        authority: None,
        successor: None,
        credit_successor: None,
        faucet_successor: None,
        release: Some(envelope.to_vec()),
        release_head: Some(0),
        source: None,
        successor_run: None,
        reserve: None,
    }
}

/// The release's head (mark 9) over `envelope`, then its leaf over the head: each proven, verified and under 2^24
/// committed words, the leaf's list the reference's fact alone; the larger of their committed words, and the time to
/// prove both.
fn leaf(what: &str, envelope: &[u8]) -> (usize, usize, u128) {
    let fact = efp::release_fact(envelope).unwrap_or_else(|e| panic!("{what}: Core's checks accept it ({e:?})"));
    let layout = efp::ReleaseLayout::of(envelope).expect("a layout");
    let t = std::time::Instant::now();
    let (hc, hp, hs) = aggregate_economic_work::<StableProver>(&[], 1, EconomicWork::ReleaseHead(envelope))
        .unwrap_or_else(|e| panic!("{what}: the head: {e:?}"));
    let head_ms = t.elapsed().as_millis();
    assert!(hp.verify_economic(&hc), "{what}: the head's proof verifies");
    let t = std::time::Instant::now();
    let (claims, proof, stats) =
        aggregate_economic_work::<StableProver>(&[(hc, hp)], 1, EconomicWork::Facts(&release_facts(envelope)))
            .unwrap_or_else(|e| panic!("{what}: the leaf: {e:?}"));
    let ms = t.elapsed().as_millis();
    let verified = proof.verify_economic(&claims);
    eprintln!(
        "RELEASE {what}: widths ({}, {}) head cycles={} rows={:?} committed={} prove_ms={head_ms}; leaf cycles={} rows={:?} committed={} prove_ms={ms} verified={verified}",
        layout.generation_width,
        layout.position_width,
        hs.cycles,
        hs.table_heights,
        hs.total_committed,
        stats.cycles,
        stats.table_heights,
        stats.total_committed
    );
    assert!(verified, "{what}: the proof verifies");
    let list = vault_step::facts::append(&vault_step::facts::empty(), &fact);
    assert_eq!(claims.economic.expect("a facts node's statement").network, list, "{what}: its list is the fact alone");
    assert!(hs.total_committed < 1 << 24, "{what}: the head: {} committed words", hs.total_committed);
    assert!(stats.total_committed < 1 << 24, "{what}: the leaf: {} committed words", stats.total_committed);
    (hs.cycles + stats.cycles, hs.total_committed.max(stats.total_committed), head_ms + ms)
}

#[test]
fn the_release_leaf_proves_every_varint_width() {
    StableProver::init();
    let p = guest_of(GuestVersion::V2);
    eprintln!("RELEASE program: {} instructions, {} with the pad", p.code_len(), p.prog.len());
    let f = econ::vector_fields(VECTOR).expect("named fields");
    let e = f["g2_release"];
    let mut worst = 0;
    for (i, v) in [1u64, 127, 128, 16_383, 16_384, 1 << 63, u64::MAX].into_iter().enumerate() {
        let x = relaid(e, 40 + i as u8, &varint(v), &varint(v));
        let (_, committed, _) = leaf(&format!("generation and position {v}"), &x);
        worst = worst.max(committed);
    }
    let (_, committed, _) = leaf("Core's release at generation 800,000,000", f["at_800m_release"]);
    worst = worst.max(committed);
    eprintln!("RELEASE most committed words: {worst}, under 2^24 by {}", (1 << 24) - worst);
}

/// A release Core refuses, its generation a ten-byte varint whose last byte is 2 (past 2^64): its head (which reads
/// the varints) has no proof, and `reserve::extend` says it is in no layout of the leaf's before anything is proven.
#[test]
fn a_release_past_two_to_the_sixty_four_has_no_leaf() {
    StableProver::init();
    let f = econ::vector_fields(VECTOR).expect("named fields");
    let mut past = varint(u64::MAX);
    past[9] = 2;
    let x = relaid(f["g1_release"], 50, &past, &[1]);
    assert_eq!(efp::release_fact(&x), Err(efp::ReleaseRefused::NotTheLayout));
    let out = aggregate_economic_work::<StableProver>(&[], 1, EconomicWork::ReleaseHead(&x));
    assert_eq!(out.err(), Some(AggregateError::ProvingFailed), "the head refuses it");
    let siblings = vault_step::history::Fixed::default().siblings(1);
    assert!(matches!(reserve::extend::<StableProver>(None, &x, &siblings), Err(reserve::ReserveError::NotTheLayout)));
}
