//! The computed-escrow reference (`vault_step::sofi_duel_program::resolve`) against Core's verdict on every row of
//! `research/reserve_vectors/vectors/sofi_duel.bin` (Core's `match_occupant` under the production registry), and its
//! duel port against the `wildstate-duel` crate's own rules on random matches, state by state.

use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use vault_step::econ::vector_fields;
use vault_step::sofi_duel_program::{play_turns, resolve, PROGRAM};
use wildstate_duel::{CreatureStateV1, DuelMoveV1, DuelSetupV2, DuelSide, DuelTurnV1};

const VECTOR: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_duel.bin");

#[test]
fn sofi_duel_reference_gives_cores_verdict_on_every_row() {
    let f = vector_fields(VECTOR).expect("the vector's fields");
    let rows = std::str::from_utf8(f["rows"]).expect("names");
    let (mut accepted, mut refused) = (0, 0);
    for row in rows.split(',') {
        let bytes = f[format!("{row}_bytes").as_str()];
        let cell: [u8; 32] = f[format!("{row}_cell").as_str()].try_into().expect("a cell");
        let verdict = std::str::from_utf8(f[format!("{row}_verdict").as_str()]).expect("a verdict");
        let ours = match resolve(bytes) {
            Ok(r) if r.match_cell == cell => format!("accepted: {}", String::from_utf8_lossy(r.label())),
            Ok(_) => "refused: another cell".to_string(),
            Err(e) => format!("refused: {e}"),
        };
        if verdict.starts_with("accepted") {
            assert_eq!(ours, verdict, "{row}");
            accepted += 1;
        } else {
            assert!(ours.starts_with("refused"), "{row}: Core {verdict}, the reference {ours}");
            refused += 1;
        }
    }
    eprintln!("{accepted} accepted rows and {refused} refused rows agree with Core");
    assert!(accepted > 60 && refused > 30);
}

#[test]
fn sofi_duel_program_is_wildstate_duel_v1() {
    assert_eq!(PROGRAM, wildstate_duel::program_hash());
}

fn creature(rng: &mut StdRng, tag: u32) -> CreatureStateV1 {
    let species = rng.random_range(0..7u8);
    let xp = if rng.random_bool(0.3) { 0 } else { rng.random_range(0..260u32) };
    let born = CreatureStateV1::birth([0; 32], species).expect("born");
    let level = wildstate_duel::TABLES.level(xp);
    let max_hp = wildstate_duel::TABLES.max_hp(xp);
    let def = wildstate_duel::TABLES.species_def(species).expect("a species");
    let charges = def.moves.iter().map(|m| rng.random_range(0..=wildstate_duel::TABLES.max_charges(m, level))).collect();
    let mut anchor = [0x41; 32];
    anchor[..4].copy_from_slice(&tag.to_be_bytes());
    let hp = if rng.random_bool(0.5) { max_hp } else { rng.random_range(1..=max_hp) };
    let _ = born;
    CreatureStateV1::new(anchor, species, xp, hp, charges).expect("a creature")
}

fn side(rng: &mut StdRng, at: u32) -> DuelSide {
    let n = rng.random_range(1..=3u32);
    DuelSide {
        genesis: [at as u8; 32],
        device_id: [at as u8 ^ 0xFF; 32],
        session_public_key: (0..rng.random_range(1..80usize)).map(|_| rng.random()).collect(),
        poultice: rng.random_range(0..3),
        tonic: rng.random_range(0..3),
        team: (0..n).map(|i| creature(rng, at * 8 + i)).collect(),
    }
}

/// A move opening: in a quiet match (to reach the cap) mostly a pass.
fn opened_move(rng: &mut StdRng, quiet: bool) -> Vec<u8> {
    if quiet && rng.random_bool(0.97) {
        return DuelMoveV1::Pass.encode();
    }
    match rng.random_range(0..100u32) {
        0..=59 => DuelMoveV1::Move { index: rng.random_range(0..5) }.encode(),
        60..=79 => DuelMoveV1::Item { item: rng.random_range(0..3), team_index: rng.random_range(0..4) }.encode(),
        80..=89 => DuelMoveV1::Pass.encode(),
        90 => DuelMoveV1::Resign.encode(),
        _ => {
            let mut m = DuelMoveV1::Move { index: rng.random_range(0..4) }.encode();
            let at = rng.random_range(0..m.len());
            m[at] ^= 1 << rng.random_range(0..8);
            m
        }
    }
}

#[test]
fn sofi_duel_port_plays_as_the_crate_on_random_matches() {
    let mut rng = StdRng::seed_from_u64(0x5d0e1);
    let mut decided = [0u32; 4];
    for game in 0..3000u32 {
        let (ra, rb): ([u8; 32], [u8; 32]) = (rng.random(), rng.random());
        let setup = DuelSetupV2::new(
            PROGRAM,
            rng.random(),
            60,
            wildstate_duel::start_commitment(&ra),
            wildstate_duel::start_commitment(&rb),
            side(&mut rng, 2 * game + 1),
            side(&mut rng, 2 * game + 2),
        )
        .expect("a setup")
        .encode();
        let mut state = wildstate_duel::start(&setup, &ra, &rb).expect("the crate starts it");
        let mut turns: Vec<[Vec<u8>; 2]> = Vec::new();
        let mut states = vec![state.encode()];
        while state.winner().is_none() {
            let quiet = game % 8 == 0;
            let t = [opened_move(&mut rng, quiet), opened_move(&mut rng, quiet)];
            state = wildstate_duel::step(
                &state,
                &DuelTurnV1 { a: DuelMoveV1::played(&t[0]), b: DuelMoveV1::played(&t[1]) },
            )
            .expect("a turn");
            states.push(state.encode());
            turns.push(t);
        }
        decided[usize::from(state.winner().expect("decided").end.code())] += 1;
        let refs: Vec<[&[u8]; 2]> = turns.iter().map(|t| [&t[0][..], &t[1][..]]).collect();
        let ours = play_turns(&setup, &[ra, rb], &refs).expect("the port starts it");
        assert_eq!(ours, states, "game {game}");
        // A turn after the end is refused by both.
        let mut more = refs.clone();
        more.push([&turns[0][0][..], &turns[0][1][..]]);
        assert!(play_turns(&setup, &[ra, rb], &more).is_err(), "game {game}");
        // A setup with one byte changed: both refuse it, or both start the same match.
        let mut bent = setup.clone();
        let at = rng.random_range(0..bent.len());
        bent[at] ^= 1 << rng.random_range(0..8);
        let crate_start = wildstate_duel::start(&bent, &ra, &rb).map(|s| s.encode());
        let port_start = play_turns(&bent, &[ra, rb], &[]).map(|s| s[0].clone());
        match (crate_start, port_start) {
            (Ok(a), Ok(b)) => assert_eq!(a, b, "game {game}: byte {at}"),
            (Err(_), Err(_)) => {}
            (a, b) => panic!("game {game}: byte {at}: the crate {a:?}, the port {b:?}"),
        }
    }
    eprintln!("decided by knockouts, resign, HP, tiebreak: {decided:?}");
    assert!(decided.iter().all(|n| *n > 0));
}
