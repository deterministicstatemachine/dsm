//! The SoFi exercise reader (`guests/sofi_exercise.py`), run by the interpreter on Core's own exercises
//! (`research/reserve_vectors/vectors/sofi_resolution.bin`, which `reserve_vectors/tests/sofi_resolution_vectors.rs`
//! writes with Core's verdicts).
//!
//! - The reference (`sofi_exercise_program::resolve`, then `Resolved::binds` against the position's claim) accepts
//!   every exercise Core recognizes, and refuses every exercise Core refuses for what this piece reads; the rows Core
//!   refuses for what other pieces read are named, with the piece that refuses them.
//! - Every accepted exercise is read in the planner's segments, each from the digest of the state the previous one ends
//!   in, the last stating the reference's fact; a changed byte, a changed handed-over state and a segment marked last
//!   that does not end the read are refused. Every exercise the reader refuses is refused by the program too.
//!
//! - The operation the reader states (FP_op over piece 4's `Op::elements` tags 3 to 9, the cores' products piece 5
//!   compares, whether P's parent reference is in the closure) is over P(E) as Core reads it
//!   (`vectors/sofi_exercise_op.bin`), on every exercise of the vectors that carry them; `s_no_parent`
//!   (`vectors/sofi_parent_ref.bin`) is a position whose parent reference is not in its closure (Core: Invalid,
//!   `ParentReferenceNotInClosure`), read with the bit 0, and the bit 0 on `s_swap` is refused.
//!
//! - The exercise's arms the other vectors leave out (`vectors/sofi_exercise_arms.bin`, each made by Core with Core's
//!   verdict): T° that does not fold (`a_not_fold`, Core: `CoreDoesNotFold`), read with the fold bit 0; closes and
//!   releases (Valid and Invalid, a release's outcome of 4 and of 40 bytes), each read in segments and its operation
//!   compared with Core's.
//!
//! `EX_ROWS` (comma separated) restricts the rows run.
use std::sync::OnceLock;

use lean_vm_core::cpu::execute;
use primitives::field::F128;
use vault_step::econ::vector_fields;
use vault_step::reference::D32;
use vault_step::sofi_claim_program as cp;
use vault_step::sofi_exercise_program::{self as ex, Image, Plan, Streams, arm, program_with, statement};

const VECTOR: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_resolution.bin");
const PARENT_REF: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_parent_ref.bin");
const OPS: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_exercise_op.bin");
const ARMS: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/sofi_exercise_arms.bin");
/// The vectors `OPS` names (`{vector}:{row}`), as `sofi_exercise_operations_as_core_reads_them` reads them.
const EXERCISE_VECTORS: [(&str, &[u8]); 7] = [
    ("sofi_resolution", VECTOR),
    ("sofi_parent_ref", PARENT_REF),
    ("sofi_setups", include_bytes!("../../../../reserve_vectors/vectors/sofi_setups.bin")),
    ("sofi_route", include_bytes!("../../../../reserve_vectors/vectors/sofi_route.bin")),
    ("sofi_pre_balance", include_bytes!("../../../../reserve_vectors/vectors/sofi_pre_balance.bin")),
    ("sofi_dlv_fold", include_bytes!("../../../../reserve_vectors/vectors/sofi_dlv_fold.bin")),
    ("sofi_balance", include_bytes!("../../../../reserve_vectors/vectors/sofi_balance.bin")),
];

const MAIN: &str = r#"
def main():
    w = HeapBuf(8)
    o = HeapBuf(8)
    hint_witness(w[0:8], "t_io")
    ex_statement(o)
    for i in unroll(0, 8):
        assert o[GEN ** i] == w[GEN ** i]
    return
"#;

fn program() -> &'static isa::Program {
    static P: OnceLock<isa::Program> = OnceLock::new();
    P.get_or_init(|| {
        // EX_DUMP names a file the program's source is written to (the lines an ExecError's site names).
        if let Ok(path) = std::env::var("EX_DUMP") {
            std::fs::write(path, ex::source_with(MAIN).0).expect("the dump");
        }
        program_with(MAIN)
    })
}

struct Row {
    name: String,
    exercise: &'static [u8],
    /// The claim it is bound against; none for the void row's held exercise (trader B's, whose claim is not in the
    /// vector): it is read alone.
    claim: Option<&'static [u8]>,
    recognized: bool,
    verdict: String,
}

/// Every exercise of the vector: each row's, and the void row's held exercise. A row without a claim of its own (the
/// exercise refusal rows, all built from `s_swap`'s exercise) is bound against `s_swap`'s claim.
fn rows() -> Vec<Row> {
    let only: Option<Vec<String>> = std::env::var("EX_ROWS").ok().map(|v| v.split(',').map(str::to_string).collect());
    let mut out = vec![];
    let base = vector_fields(VECTOR).expect("the vector's fields");
    for vector in [VECTOR, PARENT_REF] {
    let f = vector_fields(vector).expect("the vector's fields");
    let names = std::str::from_utf8(f["rows"]).expect("names").split(',').map(str::to_string);
    for name in names.filter(|n| only.as_ref().is_none_or(|o| o.contains(n))) {
        let g = |k: &str| -> Option<&'static [u8]> { f.get(format!("{name}_{k}").as_str()).copied() };
        let claim = Some(g("claim").unwrap_or(base["s_swap_claim"]));
        out.push(Row {
            exercise: g("exercise").expect("an exercise"),
            claim,
            recognized: g("recognized") == Some(b"yes"),
            verdict: String::from_utf8_lossy(g("verdict").unwrap_or(b"")).to_string(),
            name: name.clone(),
        });
        if let Some(held) = g("held_exercise") {
            out.push(Row { exercise: held, claim: None, recognized: true, verdict: "held".into(), name: format!("{name}_held") });
        }
    }
    }
    out
}

/// Core's reading of P(E) (`{vector}:{row}_op`, piece 4's `{row}_in` from B's branch byte on, each core with its
/// entries) as the reader's [`ex::OpView`].
fn core_operation(b: &[u8]) -> ex::OpView {
    struct R<'a>(&'a [u8], usize);
    impl R<'_> {
        fn take(&mut self, n: usize) -> &[u8] {
            self.1 += n;
            &self.0[self.1 - n..self.1]
        }
        fn d(&mut self) -> D32 {
            self.take(32).try_into().expect("32")
        }
        fn u64(&mut self) -> u64 {
            u64::from_be_bytes(self.take(8).try_into().expect("8"))
        }
        fn u32(&mut self) -> usize {
            u32::from_be_bytes(self.take(4).try_into().expect("4")) as usize
        }
        fn b(&mut self) -> u8 {
            self.take(1)[0]
        }
        fn leg(&mut self) -> ex::OpLeg {
            ex::OpLeg { vault: self.d(), parent: self.d(), setup: self.d() }
        }
        fn entries(&mut self) -> Vec<ex::OpEntry> {
            (0..self.u32())
                .map(|_| match self.b() {
                    0 => ex::OpEntry::Mutation { key: self.d(), pre: self.d(), post: self.d() },
                    1 => ex::OpEntry::Read { key: self.d(), value: self.d() },
                    _ => ex::OpEntry::Relationship { genesis: self.d(), device: self.d(), vault: self.d(), base: self.d() },
                })
                .collect()
        }
    }
    let mut r = R(b, 0);
    let body = match r.b() {
        0 => {
            let (token_in, amount_in, token_out, exact_out) = (r.d(), r.u64(), r.d(), r.u64());
            let hops = (0..r.u32())
                .map(|_| ex::OpHop { leg: r.leg(), token_in: r.d(), amount_in: r.u64(), token_out: r.d(), amount_out: r.u64() })
                .collect();
            let trader_ref = r.d();
            let core_refs = (0..r.u32()).map(|_| r.d()).collect();
            ex::OpBody::Swap { token_in, amount_in, token_out, exact_out, hops, trader_ref, core_refs }
        }
        1 => ex::OpBody::Close {
            leg: r.leg(),
            activated: r.b() == 1,
            reserve_a: r.u64(),
            reserve_b: r.u64(),
            trader_ref: r.d(),
            core_ref: r.d(),
        },
        _ => {
            let (leg, cell) = (r.leg(), r.d());
            let n = r.u32();
            let outcome = r.take(n).to_vec();
            ex::OpBody::Release { leg, cell, outcome, amount: r.u64(), trader_ref: r.d(), core_ref: r.d() }
        }
    };
    let (t_genesis, t_device, t_position, t_pre_root) = (r.d(), r.d(), r.u64(), r.d());
    let entries = r.entries();
    let t_digest = r.d();
    let fold = if r.b() == 1 { Some(r.d()) } else { None };
    let cores = (0..r.u32())
        .map(|_| ex::OpCore {
            vault: r.d(),
            pre_root: r.d(),
            genesis: r.d(),
            device: r.d(),
            base: r.d(),
            digest: r.d(),
            entries: r.entries(),
        })
        .collect();
    let named = (0..r.u32()).map(|_| r.d()).collect();
    assert_eq!(r.1, b.len(), "Core's operation read to its end");
    ex::OpView { body, t_genesis, t_device, t_position, t_pre_root, entries, t_digest, fold, cores, named }
}

/// What this piece leaves to another (by row): the piece that refuses it.
fn other_piece(name: &str) -> Option<&'static str> {
    match name {
        "x_proof" => Some("acceptance's b3 check_records on the exercise the carry names"),
        _ => None,
    }
}

#[derive(Debug)]
struct Cost {
    cycles: usize,
    memory: usize,
    rows: [usize; 7],
}

fn run_entries(w: Streams, io: [F128; 8]) -> Result<Cost, String> {
    run_map(w.into_entries(), io)
}

fn run_map(mut w: std::collections::BTreeMap<String, Vec<Vec<F128>>>, io: [F128; 8]) -> Result<Cost, String> {
    w.insert("t_io".to_string(), vec![io.to_vec()]);
    let witness: Vec<(String, Vec<Vec<F128>>)> = w.into_iter().collect();
    let run = execute(program(), &witness, [F128::new(0, 0); 2]).map_err(|e| format!("{e:?}"))?;
    if !run.unconstrained_reads.is_empty() {
        return Err(format!("{} cells read before anything wrote them", run.unconstrained_reads.len()));
    }
    Ok(Cost { cycles: run.cycles, memory: run.mem.len(), rows: run.rows() })
}

fn hints(e: &[u8], r: Option<&ex::Resolved>, plan: &Plan, k: usize) -> Streams {
    let mut w = Streams::default();
    plan.hints(e, r, k, &mut w);
    w
}

fn run_plan(e: &[u8], r: Option<&ex::Resolved>, plan: &Plan, fact: &D32) -> Result<Vec<Cost>, String> {
    (0..plan.segments.len())
        .map(|k| {
            let (from, to) = plan.digests(k, fact);
            let (first, last) = (k == 0, k + 1 == plan.segments.len());
            run_entries(hints(e, r, plan, k), statement(first, last, &from, &to)).map_err(|x| format!("segment {k}: {x}"))
        })
        .collect()
}

/// The read to its end without checks, and what it would state (the setup refs hinted from `r`, zero without it),
/// its fingerprints' challenge and weight F's identity's.
fn image_resolved(e: &[u8], r: Option<&ex::Resolved>) -> Option<ex::Resolved> {
    let (z, al) = ex::challenge(e);
    let mut s = Image::start_with(z, al);
    let mut n = 0;
    while s.at != arm::DONE && n < 1 << 20 {
        let p = s.p;
        if s.step(e, r, None, None).is_none() || (s.p < p) || s.p > e.len() as u64 {
            return None;
        }
        n += 1;
    }
    s.resolved()
}

#[test]
fn the_reference_agrees_with_core_on_every_exercise() {
    for r in rows() {
        let claim = r.claim.map(|c| cp::resolve(c).expect("the row's claim is one Core accepts"));
        let got = ex::resolve(r.exercise).and_then(|x| match &claim {
            Some(c) => x.binds(c).map(|()| x),
            None => Ok(x),
        });
        eprintln!("EX {:18} recognized={} reader={:?} core={}", r.name, r.recognized, got.as_ref().err(), r.verdict);
        match other_piece(&r.name) {
            Some(piece) => assert!(got.is_ok(), "{}: Core refuses it for what {piece} reads; this piece reads it", r.name),
            None => assert_eq!(got.is_ok(), r.recognized, "{}: the reader and Core ({})", r.name, r.verdict),
        }
        if let Ok(x) = got {
            assert_eq!(x.exercise_id, vault_step::reference::h(vault_step::econ::TAG_CELL_ENTRY, &[r.exercise]));
            assert_eq!(image_resolved(r.exercise, Some(&x)).map(|i| i.fact()), Some(x.fact()), "{}: the image states the fact", r.name);
            // The closure setups' fingerprint: a factor for each leg naming a setup the closure carries (none for a
            // carried setup no leg names, s_closure_unnamed_setup's).
            let named = ex::closure_objects(r.exercise)
                .unwrap_or_default()
                .iter()
                .filter_map(|o| ex::setup_object(o))
                .map(|rho| ex::setup_multiplicity(&x.legs, &rho))
                .sum::<u64>();
            assert_eq!(x.setups_fingerprint == F128::new(1, 0), named == 0, "{}: {named} legs name a closure setup", r.name);
            if r.name == "s_closure_unnamed_setup" || r.name == "s_closure_setup" {
                assert_eq!(named, u64::from(r.name == "s_closure_setup"), "{}", r.name);
            }
        }
    }
}

#[test]
fn the_start_image_is_the_start_digest_the_program_holds() {
    assert_eq!(Image::start().cells().len(), ex::STATE_CELLS);
    assert!(ex::placeholders().contains_key("EX_START0_PLACEHOLDER"));
}

#[test]
fn every_exercise_the_reader_accepts_is_read_in_segments() {
    for r in rows() {
        let Ok(x) = ex::resolve(r.exercise) else { continue };
        let plan = Plan::planned(r.exercise, &x);
        let t = std::time::Instant::now();
        let costs = run_plan(r.exercise, Some(&x), &plan, &x.fact()).unwrap_or_else(|e| panic!("{}: {e}", r.name));
        let max = costs.iter().map(|c| c.cycles).max().unwrap_or(0);
        let sig = (0..plan.segments.len()).find(|&k| plan.signs(k));
        eprintln!(
            "EX {:18} bytes={} segments={} signature_in={sig:?} cycles_max={max} memory_max={} run_ms={}",
            r.name,
            r.exercise.len(),
            plan.segments.len(),
            costs.iter().map(|c| c.memory).max().unwrap_or(0),
            t.elapsed().as_millis()
        );
        for (k, c) in costs.iter().enumerate() {
            eprintln!("EX {:18}   segment {k}: p {}..{} steps {} cost {c:?}", r.name, plan.segments[k].from.p, plan.segments[k].to.p, plan.segments[k].steps.len());
            if std::env::var_os("EX_STEPS").is_some() {
                eprintln!("EX {:18}     steps {:?}", r.name, plan.segments[k].steps.iter().map(|t| (t.arm, t.take)).collect::<Vec<_>>());
            }
        }
    }
}

#[test]
fn a_changed_byte_a_changed_state_and_an_early_last_are_refused() {
    let r = rows().into_iter().find(|r| r.name == "s_swap").expect("s_swap");
    let x = ex::resolve(r.exercise).expect("accepted");
    let plan = Plan::planned(r.exercise, &x);
    let fact = x.fact();
    // A changed byte in F's body: the fact names another F (and its signature no longer verifies).
    let mut e = r.exercise.to_vec();
    e[40] ^= 1;
    assert!(run_plan(&e, Some(&x), &plan, &fact).is_err(), "a changed byte");
    // The second segment from another state than the first ends in.
    if plan.segments.len() > 1 {
        let (from, to) = plan.digests(1, &fact);
        let mut bad = from;
        bad[0] ^= 1;
        let last = plan.segments.len() == 2;
        assert!(run_entries(hints(r.exercise, Some(&x), &plan, 1), statement(false, last, &bad, &to)).is_err(), "another state");
        // The first segment marked last.
        let (f0, _) = plan.digests(0, &fact);
        assert!(run_entries(hints(r.exercise, Some(&x), &plan, 0), statement(true, true, &f0, &fact)).is_err(), "an early last");
    }
}

#[test]
fn every_exercise_the_reader_refuses_the_program_refuses() {
    for r in rows() {
        let Err(why) = ex::resolve(r.exercise) else { continue };
        let real = vault_step::reference::h(vault_step::econ::TAG_CELL_ENTRY, &[r.exercise]);
        // The setup refs hinted are the row's claim's legs', as an honest prover's would be: the program is to refuse
        // the exercise for what it reads, not for setup refs it was never given.
        let legs = r.claim.map(|c| cp::resolve(c).expect("the row's claim").legs).unwrap_or_default();
        let Some(mut image) = image_resolved(r.exercise, None) else {
            eprintln!("EX {:18} refused ({why}); the read does not reach an end", r.name);
            continue;
        };
        image.legs = legs;
        let image = image_resolved(r.exercise, Some(&image)).map(|mut i| {
            i.legs = image.legs.clone();
            i
        });
        let Some(image) = image else { continue };
        let cuts = ex::planned_cuts(r.exercise, &image, &ex::BUDGET);
        let plan = Plan::new_with(r.exercise, Some(&image), &cuts);
        let ran = run_plan(r.exercise, Some(&image), &plan, &image.fact());
        match ran {
            Err(e) => eprintln!("EX {:18} refused ({why}); the program refuses it: {e}", r.name),
            Ok(_) if why == "a closure conditional claim F_claim refuses" => {
                // The program states the claim's cell-entry id among the conditional claims; the carry names F_claim's
                // reading of that claim, and F_claim refuses these bytes, so no fact names it.
                let objects = ex::closure_objects(r.exercise).expect("the exercise's closure objects");
                let refused: Vec<D32> = objects
                    .iter()
                    .filter(|o| cp::resolve(o).is_err())
                    .map(|o| vault_step::reference::h(vault_step::econ::TAG_CELL_ENTRY, &[o]))
                    .collect();
                assert!(!refused.is_empty(), "{}: a closure claim F_claim refuses", r.name);
                eprintln!("EX {:18} refused ({why}); the program states the claim's id, which no F_claim fact names", r.name);
            }
            Ok(_) => {
                assert_ne!(image.exercise_id, real, "{}: the program states this exercise, which the reader refuses ({why})", r.name);
                eprintln!("EX {:18} refused ({why}); the program states only another exercise's id", r.name);
            }
        }
    }
}

#[test]
fn the_operation_and_the_parent_bit_are_over_p_e_as_core_reads_it() {
    let ops = vector_fields(OPS).expect("the operations' fields");
    let (mut compared, mut refused) = (vec![], vec![]);
    for key in std::str::from_utf8(ops["rows"]).expect("names").split(',') {
        let (vector, row) = key.split_once(':').expect("vector:row");
        let fields = vector_fields(EXERCISE_VECTORS.iter().find(|(n, _)| *n == vector).expect("a vector").1).expect("fields");
        let exercise = fields[format!("{row}_exercise").as_str()];
        let Ok(x) = ex::resolve(exercise) else {
            refused.push(key.to_string());
            continue;
        };
        let core = core_operation(ops[format!("{key}_op").as_str()]);
        assert_eq!(x.operation.as_ref(), Some(&core), "{key}: P(E)'s operation");
        let (z, al) = ex::challenge(exercise);
        assert_eq!(x.fp_op, ex::fingerprint(z, &core.elements(al)), "{key}: FP_op");
        assert_eq!(x.core_products, ex::cells_digest(&core.core_products(z, al)), "{key}: the cores' products");
        assert_eq!(&[u8::from(x.parent_in_closure)][..], ops[format!("{key}_pin").as_str()], "{key}: the parent bit");
        compared.push(key.to_string());
    }
    eprintln!("EX compared {} operations with Core's: {compared:?}; the reader refuses {refused:?}", compared.len());
    // The rows the reader refuses: the resolution vector's exercises changed in one place, each refused for it.
    assert_eq!(
        refused,
        [
            "sofi_resolution:x_claim_object",
            "sofi_resolution:x_closure",
            "sofi_resolution:x_e",
            "sofi_resolution:x_records_count",
            "sofi_resolution:x_setup_sig",
            "sofi_resolution:x_sig",
            "sofi_resolution:x_witness_count",
            "sofi_resolution:x_witness_vault"
        ]
    );
    let no_parent = ex::resolve(PARENT_REF_EXERCISE()).expect("s_no_parent is read");
    assert!(!no_parent.parent_in_closure, "s_no_parent: its parent reference is not in its closure");
}

#[allow(non_snake_case)]
fn PARENT_REF_EXERCISE() -> &'static [u8] {
    vector_fields(PARENT_REF).expect("fields")["s_no_parent_exercise"]
}

#[test]
fn the_parent_bit_0_on_an_exercise_whose_closure_carries_it_is_refused() {
    // s_swap's closure carries P's parent reference; a prover stating it is not there (the bit 0, the reference's
    // encoding, its kind and an insertion index among the references) is refused by the closure's strict order: the
    // reference at that index is the parent's own, not above it. Each insertion index is tried.
    let r = rows().into_iter().find(|r| r.name == "s_swap").expect("s_swap");
    let x = ex::resolve(r.exercise).expect("accepted");
    assert!(x.parent_in_closure);
    let plan = Plan::planned(r.exercise, &x);
    let fact = x.fact();
    let k = (0..plan.segments.len()).find(|&k| plan.segments[k].steps.iter().any(|t| t.arm == arm::CLOSURE_INDEX)).expect("the closure index's segment");
    let (from, to) = plan.digests(k, &fact);
    let io = statement(k == 0, k + 1 == plan.segments.len(), &from, &to);
    let honest = hints(r.exercise, Some(&x), &plan, k).into_entries();
    assert!(run_map(honest.clone(), io).is_ok(), "the honest segment");
    // The references and P's parent reference as the reader holds them after the closure index.
    let mut s = plan.segments[k].from.clone();
    while s.at != arm::CLOSURE_INDEX {
        s.step(r.exercise, Some(&x), None, None);
    }
    let pending = s.p;
    s.step(r.exercise, Some(&x), None, None);
    assert!(s.p > pending);
    let refs = s.refs.clone();
    let pref = refs.iter().find(|rf| *blake3::hash(&rf.encoding).as_bytes() == x.parent_reference).expect("the parent's reference").encoding.clone();
    let pk = u64::from(pref[1] - 0x3D);
    for ix in 0..=refs.len() {
        let mut w = honest.clone();
        w.insert("ex_mb".into(), vec![vec![F128::new(0, 0)]]);
        w.remove("ex_jp");
        let mut pb = vec![F128::new(0, 0)];
        pb.extend(vault_step::successor_seg_program::byte_cells(&pref));
        pb.resize(10, F128::new(0, 0));
        w.insert("ex_pb".into(), vec![pb]);
        w.insert("ex_pk".into(), vec![vec![vault_step::program::gp(pk)]]);
        w.insert("ex_ix".into(), vec![vec![vault_step::program::gp(ix as u64)]]);
        // The comparisons an honest prover would hint: the first difference of the contents (none where equal: the
        // content's length, past what the order admits).
        for at in [ix.checked_sub(1), (ix < refs.len()).then_some(ix)].into_iter().flatten() {
            if u64::from(refs[at].kind) == pk {
                let (a, b) = (&refs[at].content, &pref[4..]);
                let j = (0..a.len().min(b.len())).find(|&j| a[j] != b[j]).unwrap_or(a.len().min(b.len())) as u64;
                w.entry("ex_jc".into()).or_default().push(vec![vault_step::program::gp(j / 16)]);
                w.entry("ex_jb".into()).or_default().push(vec![vault_step::program::gp(j % 16)]);
            }
        }
        let err = run_map(w, io).expect_err("the bit 0 is refused");
        eprintln!("EX the bit 0 at insertion index {ix}: {err}");
    }
}

/// Every row of the arms' vector: its name, exercise, claim, Core's verdict, whether Core recognizes it (with its
/// records), P(E)'s operation as Core reads it and the parent's membership.
fn arms() -> Vec<(String, &'static [u8], &'static [u8], String, bool, &'static [u8], &'static [u8])> {
    let only: Option<Vec<String>> = std::env::var("EX_ROWS").ok().map(|v| v.split(',').map(str::to_string).collect());
    let f = vector_fields(ARMS).expect("the arms' fields");
    std::str::from_utf8(f["rows"])
        .expect("names")
        .split(',')
        .filter(|n| only.as_ref().is_none_or(|o| o.iter().any(|x| x == n)))
        .map(|n| {
            let g = |k: &str| f[format!("{n}_{k}").as_str()];
            (n.to_string(), g("exercise"), g("claim"), String::from_utf8_lossy(g("verdict")).to_string(), g("recognized") == b"yes", g("op"), g("pin"))
        })
        .collect()
}

#[test]
fn the_arms_core_reaches_are_read_as_core_reads_them() {
    let rows = arms();
    assert_eq!(
        rows.iter().map(|r| r.0.as_str()).collect::<Vec<_>>(),
        ["a_not_fold", "a_close", "a_close_not_owner", "a_close_reserves", "a_release", "a_release_amount", "a_release_long", "a_release_void"]
            .into_iter()
            .filter(|n| std::env::var("EX_ROWS").map_or(true, |o| o.split(',').any(|x| x == *n)))
            .collect::<Vec<_>>()
    );
    for (name, e, claim, verdict, recognized, op, pin) in rows {
        let c = cp::resolve(claim).expect("the row's claim is one Core accepts");
        let x = ex::resolve(e).unwrap_or_else(|why| panic!("{name}: the reader refuses it ({why}); Core: {verdict}"));
        x.binds(&c).unwrap_or_else(|why| panic!("{name}: {why}"));
        assert_eq!(x.records > 0, recognized, "{name}: Core recognizes it exactly when it carries its records");
        assert_eq!(image_resolved(e, Some(&x)).map(|i| i.fact()), Some(x.fact()), "{name}: the image states the fact");
        let core = core_operation(op);
        assert_eq!(x.operation.as_ref(), Some(&core), "{name}: P(E)'s operation");
        let (z, al) = ex::challenge(e);
        assert_eq!(x.fp_op, ex::fingerprint(z, &core.elements(al)), "{name}: FP_op");
        assert_eq!(x.core_products, ex::cells_digest(&core.core_products(z, al)), "{name}: the cores' products");
        assert_eq!(&[u8::from(x.parent_in_closure)][..], pin, "{name}: the parent bit");
        // T°'s fold: Core's realize_root refuses exactly a_not_fold's; the reader states the bit 0 and the root zero.
        assert_eq!(core.fold.is_none(), name == "a_not_fold", "{name}: Core's fold");
        assert_eq!(core.fold.is_none(), verdict.contains("CoreDoesNotFold"), "{name}: Core's verdict {verdict}");
        if core.fold.is_none() {
            assert_eq!(x.realize_root, [0; 32], "{name}: the realize root stated zero");
        } else {
            assert_eq!(Some(x.realize_root), core.fold, "{name}: the realize root");
        }
        eprintln!("EX {name:18} records={} fold={} core={verdict}", x.records, core.fold.is_some());
    }
}

#[test]
fn the_arms_are_read_in_segments() {
    for (name, e, _, verdict, ..) in arms() {
        let x = ex::resolve(e).expect("accepted");
        let plan = Plan::planned(e, &x);
        let costs = run_plan(e, Some(&x), &plan, &x.fact()).unwrap_or_else(|why| panic!("{name}: {why}"));
        eprintln!(
            "EX {name:18} bytes={} segments={} cycles_max={} memory_max={} core={verdict}",
            e.len(),
            plan.segments.len(),
            costs.iter().map(|c| c.cycles).max().unwrap_or(0),
            costs.iter().map(|c| c.memory).max().unwrap_or(0)
        );
    }
}

#[test]
fn the_fold_bit_1_on_t_that_does_not_fold_is_refused() {
    // a_not_fold's first T° entry's own path folds its pre leaf to another root: a prover stating it folds (ex_dok 1,
    // with the updated path an honest prover of a folding T° would give) is refused by the pre-root's constraint.
    let (_, e, ..) = arms().into_iter().find(|r| r.0 == "a_not_fold").expect("a_not_fold");
    let x = ex::resolve(e).expect("accepted");
    let plan = Plan::planned(e, &x);
    let fact = x.fact();
    let zero = F128::new(0, 0);
    let k = (0..plan.segments.len())
        .find(|&k| hints(e, Some(&x), &plan, k).into_entries().get("ex_dok").is_some_and(|d| d.iter().any(|v| v[0] == zero)))
        .expect("the segment of the entry that does not fold");
    let (from, to) = plan.digests(k, &fact);
    let io = statement(k == 0, k + 1 == plan.segments.len(), &from, &to);
    let honest = hints(e, Some(&x), &plan, k).into_entries();
    // The entry that does not fold is T°'s first: no updated path is hinted before it in its segment.
    assert!(honest.get("sf_upd").is_none_or(|u| u.is_empty()) || plan.segments[k].from.trader.as_ref().is_none_or(|t| t.image.entry == 0));
    assert!(run_map(honest.clone(), io).is_ok(), "the honest segment");
    let mut w = honest;
    let doks = w.get_mut("ex_dok").expect("the fold bits");
    let at = doks.iter().position(|v| v[0] == F128::new(0, 0)).expect("the entry that does not fold");
    doks[at] = vec![F128::new(1, 0)];
    // Its ex_dsl becomes its sf_upd (zeros: no updated path makes the pre leaf fold to a root it does not fold to).
    let dsl = w.get_mut("ex_dsl").expect("the differing cell");
    dsl.remove(0);
    w.entry("sf_upd".into()).or_default().insert(0, vec![F128::new(0, 0); 512]);
    let err = run_map(w, io).expect_err("the bit 1 is refused");
    eprintln!("EX the fold bit 1 on a_not_fold: {err}");
}
