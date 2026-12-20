//! Research build: escrow verdicts at their verdict cell (F_verdict, mark 43) proven through the third program's node
//! (`aggregation::sofi::verdict`), each SPX256f signature verified in the proof that holds its bytes.
//!
//! The rows are `reserve_vectors/vectors/sofi_verdict.bin` (one, four and Core's largest table) and the signed
//! releases of `sofi_release_trader.bin` (s_a_win, s_b_win, s_wrong_signer at o8's verdict cell), each with Core's
//! `verdict_occupying`. Every accepted verdict is proven as an SDK proves it: the run of its segments (the first
//! alone; each signature's alone and joined to the run before it; any other over the run before it). Each proof is
//! held at least 1,500,000 words under 2^24, a signature's at Core's signature bound (16,830 WOTS chain steps), and
//! under 2^20 memory cells. Every verdict Core refuses has no proof; read as if authoritative, the program refuses it.
//!
//! `VD_ROWS=a,b` proves only those rows.

use aggregation::sofi::Part;
use isa::{Prover, Stats};
use lean_vm_core::StableProver;
use vault_step::econ::vector_fields;
use vault_step::reference::D32;
use vault_step::sofi_verdict_program::{self as vd, Plan};

const VERDICTS: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_verdict.bin");
const RELEASES: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_release_trader.bin");

const STEP_BOUND: u32 = 16_830;
const GATE: usize = 1 << 24;
const MARGIN: usize = 1_500_000;
const MEMORY_GATE: usize = 1 << 20;

fn committed_of(memory: usize, rows: [usize; 7]) -> usize {
    let l = lean_vm_core::cpu::layout_of(19, memory.next_power_of_two().trailing_zeros() as usize, rows);
    l.placements.iter().filter(|p| p.n_vars != usize::MAX).map(|p| 1usize << p.n_vars).sum()
}

fn steps_and_d15(key: &[u8; 64], signed: &D32, signature: &[u8]) -> (u32, u32) {
    let walk = vault_step::spx::walk(key, signed, signature);
    let (mut message, mut steps, mut d15) = (walk.fors_pk, 0, 0);
    for root in &walk.roots {
        let digits = vault_step::spx::wots_digits(&message);
        steps += digits.iter().map(|d| 15 - d).sum::<u32>();
        d15 += digits.iter().filter(|&&d| d == 15).count() as u32;
        message = *root;
    }
    (steps, d15)
}

/// A proof's words, at the signature bound when its segment verifies signature `j`.
fn words(r: &vd::Resolved, plan: &Plan, k: usize, s: &Stats) -> (usize, bool) {
    if !plan.signs(k) {
        return (s.total_committed, false);
    }
    let j = (0..k).filter(|&i| plan.signs(i)).count();
    let (_, key, sig) = &r.decoded.signatures[j];
    let key: [u8; 64] = key.as_slice().try_into().expect("64");
    let m = vd::statement(&r.k_verdict, &r.outcome);
    let (steps, d15) = steps_and_d15(&key, &m, sig);
    let mut rows = s.table_heights;
    rows[6] += (STEP_BOUND - steps) as usize;
    rows[4] += d15 as usize;
    rows[1] -= 2 * d15 as usize;
    let jump = committed_of(s.memory_used, rows);
    rows[1] += 2 * 1088;
    (jump.max(committed_of(s.memory_used, rows)), true)
}

struct Row {
    name: String,
    bytes: Vec<u8>,
    cell: D32,
    core: String,
}

fn rows() -> Vec<Row> {
    let mut out = Vec::new();
    let f = vector_fields(VERDICTS).expect("the vector's fields");
    for n in std::str::from_utf8(f["rows"]).unwrap().split(',') {
        out.push(Row {
            name: n.to_string(),
            bytes: f[format!("{n}_bytes").as_str()].to_vec(),
            cell: f[format!("{n}_cell").as_str()].try_into().expect("32"),
            core: String::from_utf8_lossy(f[format!("{n}_core").as_str()]).to_string(),
        });
    }
    let r = vector_fields(RELEASES).expect("the releases' fields");
    let cell: D32 = r["o8_verdict_cell"].try_into().expect("32");
    for n in ["s_a_win", "s_b_win", "s_wrong_signer"] {
        out.push(Row {
            name: n.to_string(),
            bytes: r[format!("{n}_verdict_bytes").as_str()].to_vec(),
            cell,
            core: String::from_utf8_lossy(r[format!("{n}_verdict_occupying").as_str()]).to_string(),
        });
    }
    out
}

#[test]
fn every_verdict_core_accepts_is_proven_and_every_verdict_it_refuses_is_not() {
    StableProver::init();
    let only: Option<Vec<String>> = std::env::var("VD_ROWS").ok().map(|v| v.split(',').map(str::to_string).collect());
    let mut worst_all = (0, String::new());
    for row in rows().into_iter().filter(|r| only.as_ref().is_none_or(|o| o.contains(&r.name))) {
        let name = &row.name;
        let proven = aggregation::sofi::verdict::<StableProver>(&row.bytes, &row.cell);
        if !row.core.starts_with("accepted") {
            assert!(matches!(proven, Err(aggregation::AggregateError::InvalidInput(_))), "{name}: no proof of a verdict Core refuses");
            eprintln!("VD {name:16} refused before proving, as Core refuses it: {}", row.core);
            continue;
        }
        let (r, plan, p) = proven.unwrap_or_else(|e| panic!("{name}: {e}"));
        let run_ms: u128 = p.stats.iter().map(|(_, ms)| ms).sum();
        let (mut worst, mut worst_at, mut sigs, mut mem) = (0, Part::Extends(0), 0, 0);
        for (k, ((claims, proof), (s, ms))) in p.proofs.iter().zip(&p.stats).enumerate() {
            let part = p.parts[k];
            assert!(proof.verify_sofi(claims), "{name} {part:?} verifies");
            assert!(!proof.verify_economic(claims), "{name} {part:?}: the second program's verifier refuses it");
            let (w, sig) = match part {
                Part::Extends(i) | Part::Alone(i) => words(&r, &plan, i, s),
                Part::Join(_) => (s.total_committed, false),
            };
            eprintln!(
                "VD {name:16} {part:?}: committed={} bound={w} margin={} sig={sig} prove_ms={ms} cycles={} memory={}",
                s.total_committed,
                GATE - w,
                s.cycles,
                s.memory_used
            );
            assert!(w + MARGIN <= GATE, "{name} {part:?}: {w} committed words at the bound, margin under 1,500,000");
            assert!(s.memory_used < MEMORY_GATE, "{name} {part:?}: memory {}", s.memory_used);
            sigs += usize::from(sig);
            mem = mem.max(s.memory_used);
            if w > worst {
                (worst, worst_at) = (w, part);
            }
        }
        assert_eq!(sigs, r.decoded.signatures.len(), "{name}: each signature in a segment of its own");
        let run = p.run().0.economic.expect("a run's statement");
        assert_eq!(run.kind, aggregation::EconomicKind::SofiVerdictSegment);
        assert_eq!((run.device[0], run.device[16]), (1, 1), "{name}: the run is the whole verdict");
        assert_eq!(run.network, vd::Image::start().digest(), "{name}: from the verdict's start");
        assert_eq!(run.genesis, r.fact(), "{name}: the run ends at F_verdict");
        eprintln!(
            "VD {name:16} {} proofs, worst {worst} at the bound ({worst_at:?}), margin {}, memory {mem}, {run_ms} ms",
            p.proofs.len(),
            GATE - worst
        );
        if worst > worst_all.0 {
            worst_all = (worst, name.clone());
        }
    }
    eprintln!("VD worst of all rows: {} ({}), margin {}", worst_all.0, worst_all.1, GATE - worst_all.0);
}

/// What the node's tracing writes (the executor's fault when a proof fails), captured.
#[derive(Clone, Default)]
struct Captured(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Captured {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Captured {
    type Writer = Captured;
    fn make_writer(&'a self) -> Captured {
        self.clone()
    }
}

/// Read as if authoritative (the prover's hints all from the bytes as they stand), each refused verdict has no run:
/// a segment's node fails at the program's constraint.
#[test]
fn every_refused_verdict_read_as_authoritative_is_refused_by_the_program() {
    StableProver::init();
    let all = rows();
    let row = |n: &str| all.iter().find(|r| r.name == n).expect("a row");
    let claimed = |r: &Row, outcome: &[u8]| -> D32 {
        let d = vd::decode(&r.bytes).expect("it decodes");
        vd::Resolved { entry_id: vault_step::fact::entry_digest(&r.bytes), k_verdict: vd::cell_of(&d), outcome: outcome.to_vec(), entry: 0, decoded: d }.fact()
    };
    for (n, outcome, at) in [
        ("s_wrong_signer", &b"a-win"[..], "vd_sig"),
        ("v_wrong_signer", b"a-win", "vd_sig"),
        ("v_other_bytes", b"a-win", "sx_verify_digest"),
        ("v_not_in_table", b"a-win", "vd_out"),
        ("v_four_short", b"a-win", "vd_out"),
    ] {
        let r = row(n);
        let log = Captured::default();
        let guard = tracing_subscriber::util::SubscriberInitExt::set_default(
            tracing_subscriber::fmt().with_ansi(false).with_env_filter("aggregation=debug").with_writer(log.clone()).finish(),
        );
        let got = aggregation::sofi::verdict_claimed::<StableProver>(&r.bytes, outcome, claimed(r, outcome));
        let e = match got {
            Ok(_) => panic!("{n}: a refused verdict was proven"),
            Err(e) => format!("{e}"),
        };
        drop(guard);
        let traced = String::from_utf8_lossy(&log.0.lock().unwrap()).to_string();
        let fault = traced.lines().find(|l| l.contains("proving failed")).unwrap_or("").to_string();
        let e = format!("{e}: {fault}");
        eprintln!("VD {n:16} refused by the program: {e}");
        assert!(e.contains(at), "{n}: refused in {at}: {e}");
    }
}
