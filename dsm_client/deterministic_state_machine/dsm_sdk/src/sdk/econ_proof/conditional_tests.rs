// SPDX-License-Identifier: MIT OR Apache-2.0

//! The conditional carry made by this module's prover ([`super::conditional`]) over Core-built objects, and the
//! trader's payment over it: the routes' trader T (`sofi_route_trader_escrow.bin`: O o1..o6, T t1..t7, each accepted
//! by Core) proven by this module's engine to its carry at P (t7), T's signed escrow release s_a_win over O's vault o8
//! (`sofi_release_trader.bin`, Core's verdict Realized; its ladder inputs `sofi_ladder_trader.bin`) proven to a
//! conditional carry owing nothing, published in Core's record and verified by Core; then T's payment after it
//! (`sofi_after_resolved.bin` `s_a_win_pay`, Core-accepted) proven by the second program over that carry as its
//! conditional parent, and verified by Core as a carry at q + 1 extending it. And s_a_win_void, the same release with
//! o8's verdict cell holding the verdict on another outcome (`sofi_void_trader.bin`, Core's verdict Void), proven to a
//! conditional carry owing nothing at C_q's void root.

use super::conditional::{self, ConditionalInputs, LadderObjects, Leg, SignedLeg};
use super::engine::{self, Node, RawCredit, RawStep, Recorder, D32};
use super::history;
use econ_vault_step as vs;
use std::collections::BTreeMap;

const TRADER: &[u8] = include_bytes!("../../../../../../research/leanvm_econ/vectors/sofi_route_trader_escrow.bin");
const RELEASES: &[u8] = include_bytes!("../../../../../../research/leanvm_econ/vectors/sofi_release_trader.bin");
const LADDER: &[u8] = include_bytes!("../../../../../../research/leanvm_econ/vectors/sofi_ladder_trader.bin");
const AFTER: &[u8] = include_bytes!("../../../../../../research/leanvm_econ/vectors/sofi_after_resolved.bin");
const VOID: &[u8] = include_bytes!("../../../../../../research/leanvm_econ/vectors/sofi_void_trader.bin");

type Fields = BTreeMap<&'static str, &'static [u8]>;

fn fields(v: &'static [u8]) -> Fields {
    vs::econ::vector_fields(v).expect("Core's vector")
}

fn field(f: &Fields, row: &str, name: &str) -> &'static [u8] {
    match f.get(format!("{row}_{name}").as_str()) {
        Some(v) => v,
        None => panic!("no {row}_{name}"),
    }
}

fn d32(b: &[u8]) -> D32 {
    b.try_into().expect("32 bytes")
}

fn u64_of(b: &[u8]) -> u64 {
    u64::from_be_bytes(b.try_into().expect("8 bytes"))
}

fn row(f: &Fields, r: &str) -> RawStep {
    RawStep {
        network: f["network"].to_vec(),
        genesis: d32(field(f, r, "genesis")),
        device: d32(field(f, r, "device")),
        position_prev: u64_of(field(f, r, "position_prev")),
        root_prev: d32(field(f, r, "root_prev")),
        claim: field(f, r, "claim").to_vec(),
        manifest: field(f, r, "manifest").to_vec(),
        witness: field(f, r, "witness").to_vec(),
        successor: field(f, r, "successor").to_vec(),
        authority: field(f, r, "authority").to_vec(),
    }
}

fn statement(n: &Node) -> econ_aggregation::EconomicStatement {
    n.0.economic.expect("a statement")
}

fn record_of(n: &Node) -> Vec<u8> {
    super::bind::encode_carry(n).expect("the carry encodes")
}

/// O's o1..o6 and T's t1..t7 (`sofi_route_trader_escrow.bin`), each proven by this module's engine from the carry
/// before it: the faucet claims from the reserve's lineage carries (o1's RC_1, t1's RC_2 extending it), O's token
/// creations, vaults and transfer to T, T's credit of it and its five setups. T's carries by row, and T's history
/// witness after each.
fn trader_carries() -> (BTreeMap<String, Node>, Vec<D32>) {
    let f = fields(TRADER);
    let next = |w: &[D32], k: &Node| history::next(w, &history::entry_of(&statement(k))).expect("the next witness");
    let mut rec = Recorder::new("route trader registers".into());
    let rc1 = engine::extend_reserve(None, field(&f, "o1", "release"), &history::first(), &mut rec).expect("RC_1");
    let rc_siblings = history::next(&history::first(), &engine::reserve_carry_of(&rc1).expect("RC_1's carry").entry())
        .expect("RC_2's witness");
    let rc2 = engine::extend_reserve(Some(&rc1), field(&f, "t1", "release"), &rc_siblings, &mut rec).expect("RC_2");
    let register = |rows: &[&str], first_rc: &Node, carries: &mut BTreeMap<String, Node>, rec: &mut Recorder| -> Vec<D32> {
        let first = row(&f, rows[0]);
        let mut carry =
            engine::prove_faucet(&first, field(&f, rows[0], "release"), first_rc, None, &history::first(), rec).expect("K_1");
        let mut witness = history::first();
        carries.insert(rows[0].to_string(), carry.clone());
        for r in &rows[1..] {
            witness = next(&witness, &carry);
            let raw = row(&f, r);
            carry = match field(&f, r, "kind") {
                b"create" => engine::prove_create(&raw, field(&f, r, "policy"), Some(&carry), &witness, rec),
                b"vault" | b"escrow" | b"setup" => engine::prove_sofi(&raw, Some(&carry), &witness, rec),
                b"debit" => engine::prove_debit(&raw, &carry, &witness, rec),
                b"credit" => {
                    let payer = std::str::from_utf8(field(&f, r, "payer")).expect("a payer row");
                    let source = carries[payer].clone();
                    let own = RawCredit {
                        genesis: raw.genesis,
                        device: raw.device,
                        position_prev: raw.position_prev,
                        root_prev: raw.root_prev,
                        claim: raw.claim,
                        manifest: raw.manifest,
                        witness: raw.witness,
                        successor: raw.successor,
                        authority: raw.authority,
                    };
                    engine::prove_credit(&own, &row(&f, payer), || Ok(source), Some(&carry), &witness, rec)
                }
                other => panic!("{r}: a {:?} row", String::from_utf8_lossy(other)),
            }
            .expect("the row's carry");
            let s = statement(&carry);
            assert_eq!((s.position, s.root), (raw.position_prev + 1, d32(field(&f, r, "root"))), "{r}: the carry owes nothing at Core's root");
            assert_eq!(s.owed, D32::default(), "{r}: a carry owing nothing");
            carries.insert(r.to_string(), carry.clone());
        }
        next(&witness, &carry)
    };
    let mut carries = BTreeMap::new();
    register(&["o1", "o2", "o3", "o4", "o5", "o6"], &rc1, &mut carries, &mut rec);
    let after_t7 = register(&["t1", "t2", "t3", "t4", "t5", "t6", "t7"], &rc2, &mut carries, &mut rec);
    (carries, after_t7)
}

/// The owner's creation step statement fields T holds besides G, D, the position and X, from O's step at `r`.
fn creation_rest(f: &Fields, r: &str) -> [D32; 10] {
    let raw = row(f, r);
    let i = raw.inputs().expect("the inputs");
    let step = vs::econ::sofi_step(&i).expect("O's creation step");
    let (m, sc) = (&step.manifest, &step.successor);
    [i.root_prev, step.witness.root, m.addr, sc.operation_digest, sc.c_dsm_plus, step.sign_digest, m.successor_addr, m.authority_position, m.authority_addr, m.witness_addr]
}

/// What T's device keeps as it writes t1..t7, as the job keeps it: the witness for its next merge, and the siblings of
/// the leaf each setup names (the position before it) from the setup on, brought up to date with every later position written (`history::track`). Checked here
/// against T's whole history tree, built for the test alone.
fn kept_siblings(carries: &BTreeMap<String, Node>, o: &Fields) -> (Vec<D32>, BTreeMap<u64, Vec<D32>>) {
    let t = ["t1", "t2", "t3", "t4", "t5", "t6", "t7"];
    let mut witness = history::first();
    let mut before = history::first();
    let mut kept: BTreeMap<u64, Vec<D32>> = BTreeMap::new();
    let mut whole = vs::history::Fixed::default();
    for r in t {
        let entry = history::entry_of(&statement(&carries[r]));
        let path = history::path(&witness, &entry).expect("the path");
        for (at, siblings) in kept.iter_mut() {
            history::track(siblings, *at, entry.position, &path);
        }
        // A setup names the position before it: that leaf's siblings, from the witness its own merge used.
        if field(o, r, "kind") == b"setup" {
            let named = entry.position - 1;
            let mut siblings = before.clone();
            history::track(&mut siblings, named, entry.position, &path);
            kept.insert(named, siblings);
        }
        before = witness.clone();
        witness = history::next(&witness, &entry).expect("the next witness");
        whole.append(&entry);
    }
    assert!(!kept.is_empty(), "T keeps its setups");
    assert_eq!(whole.root(), statement(&carries["t7"]).history, "the carry at P states T's history");
    for (at, siblings) in &kept {
        assert_eq!(siblings, &whole.siblings(*at), "the kept siblings of the setup at {at} are its siblings at P");
    }
    assert_eq!(witness, whole.siblings(8), "the witness for q is leaf q's siblings at P");
    (witness, kept)
}

/// A signed release's inputs as T holds them (`name` of `routes`, its ladder objects in `ladder`): the claim at
/// K_root(q), the exercise, each leg's setup and creation, the siblings T's device kept (no earlier entry read), its authority
/// at P and its carry there, the ladder's objects, o8's terms and the verdict holding o8's verdict cell.
fn signed_inputs(carries: &BTreeMap<String, Node>, name: &str, fr: &Fields, fl: &Fields) -> ConditionalInputs {
    let o = fields(TRADER);
    let (parent_siblings, kept) = kept_siblings(carries, &o);
    let legs = u32::from_be_bytes(field(fr, name, "legs").try_into().expect("a u32")) as usize;
    let legs = (0..legs)
        .map(|i| {
            let vault_row = std::str::from_utf8(field(fr, name, &format!("creation_row{i}"))).expect("a row").to_string();
            Leg {
                setup: field(fr, name, &format!("setup{i}")).to_vec(),
                setup_position: u64_of(field(fr, name, &format!("setup_pos{i}"))),
                setup_claim: field(fr, name, &format!("setup_claim{i}")).to_vec(),
                setup_siblings: kept[&u64_of(field(fr, name, &format!("setup_pos{i}")))].clone(),
                closure: name.starts_with("k_route_closure"),
                creation_head: field(fr, name, &format!("creation_head{i}")).to_vec(),
                creation_rest: creation_rest(&o, &vault_row),
            }
        })
        .collect();
    let t7 = row(&o, "t7");
    let authority =
        conditional::authority_of(&t7.authority, &t7.genesis, &t7.device, &d32(field(&o, "t7", "authority_position"))).expect("T's authority");
    let vault_row = std::str::from_utf8(field(fr, name, "creation_row0")).expect("a row");
    ConditionalInputs {
        claim: field(fr, name, "claim").to_vec(),
        exercise: field(fr, name, "exercise").to_vec(),
        pinned: d32(o["storage_set_id"]),
        parent_siblings,
        authority,
        parent: carries["t7"].clone(),
        legs,
        ladder: LadderObjects {
            input: field(fl, name, "in").to_vec(),
            evidence: field(fl, name, "ev").to_vec(),
            member: field(fl, name, "member") == [1],
            ws: field(fl, name, "ws").to_vec(),
            objs: field(fl, name, "objs").to_vec(),
            tpols: field(fl, name, "tpols").to_vec(),
            signed: Some(SignedLeg {
                terms: field(&o, vault_row, "terms").to_vec(),
                verdict: field(fr, name, "verdict_bytes").to_vec(),
                verdict_cell: d32(field(fr, vault_row, "verdict_cell")),
            }),
        },
        realized: field(fr, name, "verdict") == b"realized",
    }
}

/// s_a_win's inputs (`sofi_release_trader.bin`, `sofi_ladder_trader.bin`).
fn s_a_win_inputs(carries: &BTreeMap<String, Node>) -> ConditionalInputs {
    let fr = fields(RELEASES);
    assert_eq!(field(&fr, "s_a_win", "verdict"), b"realized", "Core resolves s_a_win Realized");
    signed_inputs(carries, "s_a_win", &fr, &fields(LADDER))
}

/// T's signed escrow release s_a_win proven to a conditional carry owing nothing, in Core's record, verified by Core;
/// T's payment after it proven over it as its conditional parent and verified by Core; the refusals by name.
#[test]
fn a_resolved_position_is_carried_and_the_payment_after_it_extends_its_carry() {
    use dsm::economic::payer_carry::{verified_carry, verified_conditional_carry, CarryRefusal};
    engine::init().expect("the engines");
    let (carries, after_t7) = trader_carries();
    let c = s_a_win_inputs(&carries);
    let t0 = std::time::Instant::now();
    let mut rec = Recorder::new("conditional position=8".into());
    let (discharged, witness) = conditional::prove_conditional(&c, &mut rec).expect("the conditional carry");
    let proving_ms = t0.elapsed().as_millis();
    let peak_kb = rec.stages.iter().filter_map(|s| s.peak_rss_kb).max();
    let most_words = rec.stages.iter().map(|s| s.committed_words).max();
    let d = statement(&discharged);
    assert_eq!((d.kind, d.owed), (econ_aggregation::EconomicKind::SofiCarry, D32::default()), "a conditional carry owing nothing");
    assert!(conditional::verify_v3(&discharged), "a proof of the third program");
    let t7 = statement(&carries["t7"]);
    assert_eq!((d.genesis, d.device, d.position, d.root_prev), (t7.genesis, t7.device, t7.position + 1, t7.root), "q follows T's carry at P");
    let record = conditional::encode_record(&discharged, &witness).expect("the record");
    let cap = dsm::storage_object::MAX_IMMUTABLE_PAYLOAD_BYTES;
    eprintln!(
        "CONDITIONAL s_a_win: {} stages, record {} bytes (cap {cap}), {proving_ms} ms proving, peak {peak_kb:?} KiB, most words {most_words:?}",
        rec.stages.len(),
        record.len()
    );
    for st in &rec.stages {
        eprintln!("CONDITIONAL proof: {:<34} cycles {:>9} words {:>9}", st.stage, st.cycles, st.committed_words);
    }
    assert!(record.len() <= cap, "the record fits under the node's cap");
    let (decoded, w) = conditional::decode_record(&record).expect("the record decodes");
    assert_eq!((statement(&decoded), w), (d, witness), "the record decodes to the carry and W");
    let (s, cw) = verified_conditional_carry(&record, &d.genesis, &d.device, d.position).expect("Core verifies the record");
    assert_eq!((s.position, s.root, cw.pinned_set), (d.position, d.root, c.pinned), "Core reads the carry and W");
    assert_eq!(cw.digest(), d.witness, "W's preimage is the carry's W");

    // Refused by Core, each by name: another position, a tampered proof, a V2 record in its place.
    assert_eq!(
        verified_conditional_carry(&record, &d.genesis, &d.device, d.position + 1).expect_err("another position"),
        CarryRefusal::OtherPosition { carry: d.position, debit: d.position + 1 }
    );
    let mut tampered = record.clone();
    let at = tampered.len() - 200;
    tampered[at] ^= 1;
    match verified_conditional_carry(&tampered, &d.genesis, &d.device, d.position) {
        Err(CarryRefusal::DoesNotVerify | CarryRefusal::NotACarryRecord(_)) => {}
        other => panic!("a tampered record is refused, not {other:?}"),
    }
    assert!(matches!(
        verified_conditional_carry(&record_of(&carries["t7"]), &d.genesis, &d.device, d.position),
        Err(CarryRefusal::NotACarryRecord(_))
    ));
    // Void over s_a_win's facts (its verdict is on the release's outcome): refused by name before anything is proven.
    let void = ConditionalInputs { realized: !c.realized, ..c.clone() };
    let refused = conditional::prove_conditional(&void, &mut Recorder::new("void".into())).expect_err("no void carry");
    assert_eq!(refused, "q resolved Void, which the third program proves only from a signed escrow verdict on another outcome");

    // T's payment after q, over the discharged carry as its conditional parent.
    let fa = fields(AFTER);
    let pay = row(&fa, "s_a_win_pay");
    assert_eq!((pay.position_prev, pay.root_prev), (d.position, d.root), "the payment extends q's selected root");
    let q_claim = vs::sofi_claim_program::resolve(field(&fa, "s_a_win_pay", "q_claim")).expect("the claim at K_root(q)");
    assert_eq!(d.claim, q_claim.claim_id, "the carry names the claim Core read at K_root(q)");
    let w = history::next(&after_t7, &history::entry_of(&d)).expect("the witness after q");
    let mut rec = Recorder::new("payer position=9".into());
    let paid = engine::prove_debit(&pay, &discharged, &w, &mut rec).expect("the payment over the conditional carry");
    let p = statement(&paid);
    assert_eq!((p.position, p.root_prev, p.claim_prev, p.owed), (d.position + 1, d.root, d.claim, D32::default()));
    let carried = verified_carry(&record_of(&paid), &d.genesis, &d.device, d.position + 1).expect("Core verifies the payment's carry");
    assert_eq!((carried.root_prev, carried.claim_prev, carried.root), (d.root, d.claim, d32(field(&fa, "s_a_win_pay", "root"))));
    // The same payment over T's carry at P in the conditional carry's place: refused by the step.
    let w7 = history::next(&after_t7, &history::entry_of(&d)).expect("the witness");
    engine::prove_debit(&pay, &carries["t7"], &w7, &mut Recorder::new("payer over P".into())).expect_err("the payment over T's carry at P");
}

/// s_a_win_void: T's release of o8 along a-win, o8's verdict cell holding the verdict on b-win (`sofi_void_trader.bin`,
/// Core's verdict Void at rung 5, the verdict lost), proven to a conditional carry owing nothing at C_q's void root, in
/// Core's record, verified by Core. Realized over its facts is refused by name before anything is proven.
#[test]
fn a_signed_escrow_position_resolved_void_is_carried_at_its_void_root() {
    use dsm::economic::payer_carry::verified_conditional_carry;
    engine::init().expect("the engines");
    let (carries, _) = trader_carries();
    let fv = fields(VOID);
    let name = "s_a_win_void";
    assert_eq!(field(&fv, name, "verdict"), b"void", "Core resolves s_a_win_void Void");
    let c = signed_inputs(&carries, name, &fv, &fv);
    let held = vs::sofi_claim_program::resolve(&c.claim).expect("the claim at K_root(q)");
    let t0 = std::time::Instant::now();
    let mut rec = Recorder::new("conditional void position=8".into());
    let (discharged, witness) = conditional::prove_conditional(&c, &mut rec).expect("the Void conditional carry");
    let proving_ms = t0.elapsed().as_millis();
    let d = statement(&discharged);
    assert_eq!((d.kind, d.owed), (econ_aggregation::EconomicKind::SofiCarry, D32::default()), "a conditional carry owing nothing");
    assert!(conditional::verify_v3(&discharged), "a proof of the third program");
    assert_eq!((d.root_prev, d.root), (held.void_root, held.void_root), "Void: from C_q's void root to its void root");
    let record = conditional::encode_record(&discharged, &witness).expect("the record");
    eprintln!("CONDITIONAL {name}: {} stages, record {} bytes, {proving_ms} ms proving", rec.stages.len(), record.len());
    assert!(record.len() <= dsm::storage_object::MAX_IMMUTABLE_PAYLOAD_BYTES, "the record fits under the node's cap");
    let (s, cw) = verified_conditional_carry(&record, &d.genesis, &d.device, d.position).expect("Core verifies the record");
    assert_eq!((s.position, s.root, cw.digest()), (d.position, held.void_root, d.witness), "Core reads the Void carry and W");

    let realized = ConditionalInputs { realized: !c.realized, ..c.clone() };
    let refused = conditional::prove_conditional(&realized, &mut Recorder::new("realized".into())).expect_err("no realized carry");
    assert_eq!(refused, "q resolved Realized over a signed escrow verdict on another outcome");
}
