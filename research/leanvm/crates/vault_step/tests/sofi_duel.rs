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

const TURN_MAIN: &str = r#"
def main():
    kb = sd_consts()
    n = hint_witness("t_n")
    for ig in mul_range(1, n):
        d = HeapBuf(SD_W)
        e = HeapBuf(SD_W)
        x = HeapBuf(SD_W)
        ma = HeapBuf(3)
        mb = HeapBuf(3)
        hint_witness(d[0:SD_W], "t_d")
        hint_witness(ma[0:3], "t_ma")
        hint_witness(mb[0:3], "t_mb")
        hint_witness(x[0:SD_W], "t_x")
        r = sd_turn(kb, d, e, ma, mb)
        for i in unroll(0, SD_W):
            assert e[GEN ** i] == x[GEN ** i]
    return
"#;

/// Random matches' turns, as the reference plays them (`turn_cases`).
fn random_turn_cases(games: u32, seed: u64) -> Vec<vault_step::sofi_duel_program::TurnCase> {
    let mut rng = StdRng::seed_from_u64(seed);
    let mut out = Vec::new();
    for game in 0..games {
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
        let quiet = game % 8 == 0;
        let mut turns: Vec<[Vec<u8>; 2]> = Vec::new();
        let mut state = wildstate_duel::start(&setup, &ra, &rb).expect("the crate starts it");
        while state.winner().is_none() {
            let t = [opened_move(&mut rng, quiet), opened_move(&mut rng, quiet)];
            state = wildstate_duel::step(&state, &DuelTurnV1 { a: DuelMoveV1::played(&t[0]), b: DuelMoveV1::played(&t[1]) })
                .expect("a turn");
            turns.push(t);
        }
        let refs: Vec<[&[u8]; 2]> = turns.iter().map(|t| [&t[0][..], &t[1][..]]).collect();
        out.extend(vault_step::sofi_duel_program::turn_cases(&setup, &[ra, rb], &refs).expect("the port plays it"));
    }
    out
}

fn run_turns(program: &isa::Program, cases: &[vault_step::sofi_duel_program::TurnCase]) -> Result<usize, String> {
    use primitives::field::F128;
    let mut w: std::collections::BTreeMap<String, Vec<Vec<F128>>> = Default::default();
    w.insert("t_n".into(), vec![vec![vault_step::program::gp(cases.len() as u64)]]);
    for (d, ma, mb, x) in cases {
        w.entry("t_d".into()).or_default().push(d.clone());
        w.entry("t_ma".into()).or_default().push(ma.to_vec());
        w.entry("t_mb".into()).or_default().push(mb.to_vec());
        w.entry("t_x".into()).or_default().push(x.clone());
    }
    let witness: Vec<(String, Vec<Vec<F128>>)> = w.into_iter().collect();
    let run = lean_vm_core::cpu::execute(program, &witness, [F128::new(0, 0); 2]).map_err(|e| format!("{e:?}"))?;
    if !run.unconstrained_reads.is_empty() {
        return Err(format!("{} cells read before anything wrote them", run.unconstrained_reads.len()));
    }
    Ok(run.cycles)
}

#[test]
fn sofi_duel_turn_in_the_program_is_the_reference_turn() {
    if let Ok(path) = std::env::var("SD_DUMP") {
        std::fs::write(path, vault_step::sofi_duel_program::source_with(TURN_MAIN).0).expect("the dump");
    }
    let program = vault_step::sofi_duel_program::program_with(TURN_MAIN);
    let one = random_turn_cases(1, 7);
    let base = run_turns(&program, &one[..0]).expect("no turn");
    let c1 = run_turns(&program, &one[..1]).expect("one turn");
    eprintln!("the turn: {} cycles", c1 - base);
    let cases = random_turn_cases(400, 0x7e57);
    // Each case alone first while it fails, to name the one that does.
    if let Err(e) = run_turns(&program, &cases) {
        for (i, c) in cases.iter().enumerate() {
            if let Err(e1) = run_turns(&program, std::slice::from_ref(c)) {
                panic!("turn case {i} (turn {:?}, moves {:?} {:?}): {e1}", c.0[3], c.1, c.2);
            }
        }
        panic!("{e}");
    }
    eprintln!("{} turns of 400 random matches played by the program as the reference plays them", cases.len());
}

/// What the turn adds to a program that holds the shared functions (the release segment program's source, as
/// `tests/sofi_size.rs` measures the SoFi pieces): `cargo test --release -p vault_step --test sofi_duel sofi_duel_turn_size -- --nocapture`.
#[test]
fn sofi_duel_turn_size() {
    let len = |main: &str| {
        let (src, map) = vault_step::sofi_duel_program::source_with(main);
        let ast = zkdsl_compiler::parse_with_replacements(&src, &map).expect("parses");
        zkdsl_compiler::compile(&ast.without_unreachable()).code_len()
    };
    let base = len("\ndef main():\n    w = HeapBuf(8)\n    rr_statement(w)\n    return\n");
    let with = len(&TURN_MAIN.replace("def main():\n", "def main():\n    w = HeapBuf(8)\n    rr_statement(w)\n"));
    eprintln!("the duel's turn adds {} instructions (base {base}, with it {with})", with - base);
    assert!(with > base);
    let seg = len("\ndef main():\n    w = HeapBuf(8)\n    rr_statement(w)\n    o = HeapBuf(8)\n    dq_statement(o)\n    return\n");
    eprintln!("the occupant's read in segments adds {} instructions (base {base}, with it {seg})", seg - base);
    assert!(seg > with);
}

// ── the occupant's read in segments ─────────────────────────────────────────────────────────────────────────────

use primitives::field::F128;
use std::sync::OnceLock;
use vault_step::sofi_duel_program::{Plan, Streams, statement};

const SEG_MAIN: &str = r#"
def main():
    w = HeapBuf(8)
    o = HeapBuf(8)
    hint_witness(w[0:8], "t_io")
    dq_statement(o)
    for i in unroll(0, 8):
        assert o[GEN ** i] == w[GEN ** i]
    return
"#;

fn seg_program() -> &'static isa::Program {
    static P: OnceLock<isa::Program> = OnceLock::new();
    P.get_or_init(|| {
        // SD_DUMP names a file the program's source is written to (the lines an ExecError's site names).
        if let Ok(path) = std::env::var("SD_DUMP") {
            std::fs::write(path, vault_step::sofi_duel_program::source_with(SEG_MAIN).0).expect("the dump");
        }
        vault_step::sofi_duel_program::program_with(SEG_MAIN)
    })
}

fn run_segment(o: &[u8], plan: &Plan, k: usize, io: [F128; 8]) -> Result<usize, String> {
    let mut w = Streams::default();
    plan.hints(o, k, &mut w);
    let mut w = w.into_entries();
    w.insert("t_io".to_string(), vec![io.to_vec()]);
    let witness: Vec<(String, Vec<Vec<F128>>)> = w.into_iter().collect();
    let run = lean_vm_core::cpu::execute(seg_program(), &witness, [F128::new(0, 0); 2]).map_err(|e| format!("{e:?}"))?;
    if !run.unconstrained_reads.is_empty() {
        return Err(format!("{} cells read before anything wrote them", run.unconstrained_reads.len()));
    }
    Ok(run.cycles)
}

fn seg_rows() -> Vec<(String, &'static [u8], [u8; 32], bool)> {
    rows_of(VECTOR)
}

fn rows_of(vector: &'static [u8]) -> Vec<(String, &'static [u8], [u8; 32], bool)> {
    let f = vector_fields(vector).expect("the vector's fields");
    let only: Option<Vec<String>> = std::env::var("SD_ROWS").ok().map(|v| v.split(',').map(str::to_string).collect());
    std::str::from_utf8(f["rows"])
        .expect("names")
        .split(',')
        .filter(|n| only.as_ref().is_none_or(|o| o.iter().any(|x| x == n)))
        .map(|row| {
            let bytes = f[format!("{row}_bytes").as_str()];
            let cell: [u8; 32] = f[format!("{row}_cell").as_str()].try_into().expect("a cell");
            let verdict = f[format!("{row}_verdict").as_str()];
            (row.to_string(), bytes, cell, verdict.starts_with(b"accepted"))
        })
        .collect()
}

/// Every accepted row read in the planner's segments, each from the digest of the state the previous one ends in,
/// the last stating the reference's fact; the fact names the row's cell. `SD_ROWS` (comma separated) restricts
/// the rows run.
#[test]
fn sofi_duel_every_accepted_occupant_is_read_in_segments() {
    read_accepted(seg_rows(), |k| k);
}

/// The cell an occupant's `K_match` names, as the vector keys it: the match cell itself, or its start cell.
type CellOf = fn([u8; 32]) -> [u8; 32];

fn read_accepted(rows: Vec<(String, &'static [u8], [u8; 32], bool)>, cell_of: CellOf) {
    let mut n = 0;
    for (row, o, cell, accepted) in rows {
        if !accepted {
            continue;
        }
        let r = resolve(o).expect("accepted");
        assert_eq!(cell_of(r.match_cell), cell, "{row}");
        let fact = r.fact();
        let plan = Plan::planned(o);
        let t = std::time::Instant::now();
        let mut cycles = vec![];
        for k in 0..plan.segments.len() {
            let (from, to) = plan.digests(k, &fact);
            let io = statement(k == 0, k + 1 == plan.segments.len(), &from, &to);
            cycles.push(run_segment(o, &plan, k, io).unwrap_or_else(|e| panic!("{row} segment {k}: {e}")));
        }
        eprintln!("{row}: {} segments, most cycles {}, {:?}", cycles.len(), cycles.iter().max().unwrap(), t.elapsed());
        n += 1;
    }
    eprintln!("{n} accepted occupants read in segments");
}

/// The plan of each refused row, where the planner can make one (the read to its end, the reference's fact hinted
/// as Core would have it accept), is refused by the program in some segment. The one row Core refuses for the cell
/// alone (an occupant of another match's cell, `NotThisCell`) is read to a fact naming that other cell: the fact's
/// reader holds `K_match` to the vault's.
#[test]
fn sofi_duel_every_refused_occupant_is_refused_by_the_program() {
    refused_by_the_program(seg_rows(), |k| k);
}

fn refused_by_the_program(rows: Vec<(String, &'static [u8], [u8; 32], bool)>, cell_of: CellOf) {
    let mut n = 0;
    for (row, o, cell, accepted) in rows {
        if accepted {
            continue;
        }
        if let Ok(r) = resolve(o) {
            assert_ne!(cell_of(r.match_cell), cell, "{row}");
            let plan = Plan::planned(o);
            let fact = r.fact();
            for k in 0..plan.segments.len() {
                let (from, to) = plan.digests(k, &fact);
                let io = statement(k == 0, k + 1 == plan.segments.len(), &from, &to);
                run_segment(o, &plan, k, io).unwrap_or_else(|e| panic!("{row} segment {k}: {e}"));
            }
            eprintln!("{row}: read to a fact naming another cell than the row's");
            n += 1;
            continue;
        }
        let plan = std::panic::catch_unwind(|| Plan::planned(o));
        let Ok(plan) = plan else {
            eprintln!("{row}: no plan reaches the end");
            n += 1;
            continue;
        };
        let fact = resolve(o).map(|r| r.fact()).unwrap_or([0; 32]);
        let refused = (0..plan.segments.len()).any(|k| {
            let (from, to) = plan.digests(k, &fact);
            let io = statement(k == 0, k + 1 == plan.segments.len(), &from, &to);
            std::panic::catch_unwind(|| run_segment(o, &plan, k, io)).map_or(true, |r| r.is_err())
        });
        assert!(refused, "{row}: every segment ran");
        n += 1;
    }
    eprintln!("{n} refused occupants have no run");
}


// ── the start cell ──────────────────────────────────────────────────────────────────────────────────────────────

const START_VECTOR: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_duel_start.bin");

/// The reference against Core's `start_occupant` at the start cell on every row of `sofi_duel_start.bin`: it accepts
/// what Core accepts, with Core's label, `K_start` the start cell of the `K_match` it names.
#[test]
fn sofi_duel_start_reference_gives_cores_verdict_on_every_row() {
    let (mut accepted, mut refused) = (0, 0);
    let f = vector_fields(START_VECTOR).expect("the vector's fields");
    for (row, o, cell, ok) in rows_of(START_VECTOR) {
        let verdict = std::str::from_utf8(f[format!("{row}_verdict").as_str()]).expect("a verdict");
        let ours = match resolve(o) {
            Ok(r) if vault_step::sofi_duel_program::start_cell(&r.match_cell) == cell => {
                format!("accepted: {}", String::from_utf8_lossy(r.label()))
            }
            Ok(_) => "refused: another cell".to_string(),
            Err(e) => format!("refused: {e}"),
        };
        if ok {
            assert_eq!(ours, verdict, "{row}");
            accepted += 1;
        } else {
            assert!(ours.starts_with("refused"), "{row}: Core {verdict}, the reference {ours}");
            refused += 1;
        }
    }
    eprintln!("{accepted} accepted start rows and {refused} refused start rows agree with Core");
    assert!(accepted >= 8 && refused >= 25);
}

/// Every Start and Withdraw Core accepts read in the planner's segments to F_duel; every one it refuses refused by
/// the program (`r_cell`, `w_cell`: read to a fact naming the other match's cell, as `x_cell`).
#[test]
fn sofi_duel_every_start_occupant_is_read_or_refused_as_core_does() {
    let cell_of: CellOf = |k| vault_step::sofi_duel_program::start_cell(&k);
    read_accepted(rows_of(START_VECTOR), cell_of);
    refused_by_the_program(rows_of(START_VECTOR), cell_of);
}
