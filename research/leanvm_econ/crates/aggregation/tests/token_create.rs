//! Research build: token creation (DSM Core's `CreateToken`) proven through the economic node, on the creations Core
//! made and judged (`research/reserve_vectors/vectors/token_range.bin`), and a created token's register carried
//! through its creation to its moves.
//!
//! Every transition is one proof (`EconomicWork::Transition`, `guest.rs` `ec_transition`): the step over the
//! register's carry before it, the merge of the claim registered for it, its successor evidence read in one segment
//! and the facts its merge lists, closed in one trace. A creation's proof keeps the economic predicates (its write
//! set, the supply credited, the root, the creation's identity and uniqueness, the protocol's fee in its successor
//! read); its anchored policy is not parsed, nor the device's signatures verified, nor its authority read: Core
//! checks those natively for the current claim (owner, 2026-12-21). A credit's proof takes the payer's carry at its
//! debit as a second child; a faucet claim's takes RC_g.
//!
//! `TOKEN` lines: what each proof is, its committed words with the margin under the gate, and its time.
//!
//! - `register_a_…`: a1 faucet, a2 creation (Core's SHAPE 9 policy shape), a3 transfer, a4 burn of the token, a5 a6
//!   transfer and burn of the native token.
//! - `register_g_…`: g carried from its faucet claim (generation 7, over F's generation 6) through g2, its send at
//!   the store's cap (g3) refused before proving.
//! - `register_b_…`: b carried through its credits of a's debits (b2 of the created token, b3 of the native one),
//!   a's carry at each debit the source child.
//! - `registers_c_d_and_e_…`: c (197,923-byte policy, created; its send refused), d (policies at the cap and 998,369
//!   bytes, created; the send of the second at the cap refused), e (two small creations in a row).
//! - Refused creations: which predicate refuses each (`no_refused_creation_has_a_proof`).

use aggregation::{
    AggregateProof, EconomicClaims, EconomicKind, EconomicStepKind, EconomicTransition, EconomicWork, aggregate_economic_work,
};
use isa::{Prover, Stats};
use lean_vm_core::StableProver;
use vault_step::econ::{self, StepInputs};
use vault_step::econ_final_program as efp;

type D32 = [u8; 32];
type Fields = std::collections::BTreeMap<&'static str, &'static [u8]>;
type Proven = (EconomicClaims, AggregateProof);

const TOKENS: &[u8] = include_bytes!("../../../../reserve_vectors/vectors/token_range.bin");
/// A transition's one proof's trace: 2^25 (owner, 2026-12-21: "one 2^25 proof"; the gate is the phone's memory).
const GATE: usize = 1 << 25;

fn fields() -> Fields {
    econ::vector_fields(TOKENS).expect("a vector of named fields")
}

fn d32(bytes: &[u8]) -> D32 {
    bytes.try_into().expect("32 bytes")
}

fn field(f: &Fields, row: &str, name: &str) -> &'static [u8] {
    f.get(format!("{row}_{name}").as_str()).copied().unwrap_or_else(|| panic!("no {row}_{name}"))
}

fn inputs(f: &Fields, row: &str) -> StepInputs<'static> {
    StepInputs {
        network: f["network"],
        storage_set_id: d32(f["storage_set_id"]),
        genesis: d32(field(f, row, "genesis")),
        device: d32(field(f, row, "device")),
        position_prev: u64::from_be_bytes(field(f, row, "position_prev").try_into().expect("a position")),
        root_prev: d32(field(f, row, "root_prev")),
        claim: field(f, row, "claim"),
        manifest: field(f, row, "manifest"),
        witness: field(f, row, "witness"),
        successor: field(f, row, "successor"),
        authority: field(f, row, "authority"),
    }
}

fn entry_of(c: &aggregation::EconomicStatement) -> vault_step::history::Entry {
    vault_step::history::Entry { network: c.network, genesis: c.genesis, device: c.device, position: c.position, claim: c.claim, root: c.root }
}

/// The worst words of every proof printed, for the row's summary.
#[derive(Default)]
struct Worst(usize, usize, u128);

impl Worst {
    fn take(&mut self, what: &str, s: &Stats, ms: u128) {
        assert!(s.total_committed < GATE, "{what}: {} committed words", s.total_committed);
        eprintln!(
            "TOKEN {what}: committed={} (2^{:.2}) margin={} prove_ms={ms} memory={}",
            s.total_committed,
            (s.total_committed as f64).log2(),
            GATE - s.total_committed,
            s.memory_used
        );
        self.0 = self.0.max(s.total_committed);
        self.1 += 1;
        self.2 += ms;
    }
}

fn work(worst: &mut Worst, what: &str, children: &[Proven], w: EconomicWork<'_>) -> Proven {
    let t = std::time::Instant::now();
    let (claims, proof, stats) = aggregate_economic_work::<StableProver>(children, 1, w).unwrap_or_else(|e| panic!("{what}: {e}"));
    assert!(proof.verify_economic(&claims), "{what}: the proof verifies");
    worst.take(what, &stats, t.elapsed().as_millis());
    (claims, proof)
}

/// The faucet releases of the vector's registers in the reserve's order (generations 1 to 7): F's faucet claim (f1,
/// generation 6) is written after the vector's rows, as fields not named in its row list.
const RELEASES: [&str; 7] = ["a1", "b1", "c1", "d1", "e1", "f1", "g1"];

/// The reserve lineage's carry RC_g for the faucet claim `row`'s release (generation g): RC_1 from R_0, each later
/// carry extending the one before it (`reserve::extend`, one proof each), through the releases of the registers
/// before it.
fn reserve_carry(f: &Fields, row: &str, release: &[u8]) -> Proven {
    let mut history = vault_step::history::Fixed::default();
    let mut parent: Option<Proven> = None;
    for (g, r) in RELEASES.iter().enumerate() {
        let (x, _) = aggregation::reserve::extend::<StableProver>(parent.as_ref(), field(f, r, "release"), &history.siblings(g as u64 + 1))
            .unwrap_or_else(|e| panic!("{row}: RC_{} ({r}): {e:?}", g + 1));
        let c = aggregation::reserve::verify(&x.0, &x.1).expect("RC verifies");
        assert_eq!(c.generation, g as u64 + 1, "{r}: its generation");
        if *r == row {
            assert_eq!(field(f, r, "release"), release, "{row}: its release");
            return x;
        }
        history.append(&c.entry());
        parent = Some(x);
    }
    panic!("{row}: no release of the reserve's lineage")
}

/// A faucet claim at position 1 in its one proof, RC_g its source child: K_1, owing nothing.
fn faucet_carry(worst: &mut Worst, f: &Fields, row: &str, first: &StepInputs<'_>, release: &[u8]) -> (Proven, vault_step::history::Fixed, D32) {
    let faucet = econ::faucet_step(first, release).unwrap_or_else(|e| panic!("{row}: the step reference: {}", e.0));
    let rc = reserve_carry(f, row, release);
    let mut history = vault_step::history::Fixed::default();
    let t = EconomicTransition {
        owed: efp::Owed::of_faucet(&faucet),
        step: EconomicStepKind::Faucet(faucet.clone()),
        position_prev: 0,
        root_prev: first.root_prev,
        claim: first.claim,
        history: history.siblings(1),
        successor: first.successor,
        source: Some(0),
    };
    let k1 = work(worst, &format!("{row}: the faucet claim"), &[rc], EconomicWork::Transition(&t));
    let s1 = k1.0.economic.expect("K_1");
    assert_eq!((s1.kind, s1.position, s1.owed), (EconomicKind::Carry, 1, [0; 32]), "{row}: K_1");
    history.append(&entry_of(&s1));
    (k1, history, faucet.witness.root)
}

/// A creation in its one proof over the register's carry before it: its carry owing nothing, and the history after.
fn creation(worst: &mut Worst, f: &Fields, row: &str, parent: &Proven, mut history: vault_step::history::Fixed) -> (Proven, vault_step::history::Fixed) {
    let i = inputs(f, row);
    let policy = field(f, row, "policy");
    let step = econ::create_step(&i, policy).unwrap_or_else(|e| panic!("{row}: the step reference: {}", e.0));
    let at = i.position_prev + 1;
    let root = step.witness.root;
    let t = EconomicTransition {
        owed: efp::Owed::of_create(&step),
        step: EconomicStepKind::Create(step, i.witness),
        position_prev: i.position_prev,
        root_prev: i.root_prev,
        claim: i.claim,
        history: history.siblings(at),
        successor: i.successor,
        source: None,
    };
    let k = work(worst, &format!("{row}: the creation"), std::slice::from_ref(parent), EconomicWork::Transition(&t));
    let sk = k.0.economic.expect("the carry");
    assert_eq!((sk.kind, sk.position, sk.root, sk.owed), (EconomicKind::Carry, at, root, [0; 32]), "{row}: the carry");
    history.append(&entry_of(&sk));
    (k, history)
}

/// A debit (a transfer or a burn) of the register's in its one proof's input, over the carry before it.
fn payment<'a>(f: &Fields, row: &str, history: &vault_step::history::Fixed) -> (EconomicTransition<'a>, u64) {
    let i = inputs(f, row);
    let step = econ::debit_step(&i).unwrap_or_else(|e| panic!("{row}: the step reference: {}", e.0));
    let at = i.position_prev + 1;
    let payment = EconomicTransition {
        owed: efp::Owed::of(&step),
        step: EconomicStepKind::Debit(step),
        position_prev: i.position_prev,
        root_prev: i.root_prev,
        claim: i.claim,
        history: history.siblings(at),
        successor: i.successor,
        source: None,
    };
    (payment, at)
}

fn debit(worst: &mut Worst, f: &Fields, row: &str, parent: &Proven, mut history: vault_step::history::Fixed) -> (Proven, vault_step::history::Fixed) {
    let (p, at) = payment(f, row, &history);
    let root = match &p.step {
        EconomicStepKind::Debit(d) => d.witness.root,
        _ => unreachable!("a debit"),
    };
    let k = work(worst, &format!("{row}: the payment"), std::slice::from_ref(parent), EconomicWork::Transition(&p));
    let sk = k.0.economic.expect("the carry");
    assert_eq!((sk.kind, sk.position, sk.root, sk.owed), (EconomicKind::Carry, at, root, [0; 32]), "{row}: the carry");
    history.append(&entry_of(&sk));
    (k, history)
}

fn summary(worst: &Worst, what: &str, t: std::time::Instant) {
    eprintln!(
        "TOKEN {what}: {} proofs, worst {} committed words, margin {}, {} ms proving, {} ms in all",
        worst.1,
        worst.0,
        GATE - worst.0,
        worst.2,
        t.elapsed().as_millis()
    );
}

/// A register's rows in order from its faucet claim: K_1, then each creation, transfer, burn or credit in its one
/// proof over the carry before it, each step's root before the last carry's. A credit's source is its payer's carry
/// at the debit, looked up in `payers` (the carries of registers carried before). Answers every row's carry.
fn carried(rows: &[&str], payers: &[(String, Proven)]) -> Vec<(String, Proven)> {
    carried_then(rows, payers, None)
}

/// [`carried`], then the debit `refused` over the last carry: refused before proving, its evidence hashing more than
/// one segment holds.
fn carried_then(rows: &[&str], payers: &[(String, Proven)], refused: Option<&str>) -> Vec<(String, Proven)> {
    StableProver::init();
    let f = fields();
    let t = std::time::Instant::now();
    let mut all = Worst::default();
    let first = inputs(&f, rows[0]);
    let (mut carry, mut history, mut root) = faucet_carry(&mut all, &f, rows[0], &first, field(&f, rows[0], "release"));
    summary(&all, &format!("{} (the faucet claim, K_1)", rows[0]), t);
    let mut out = vec![(rows[0].to_string(), carry.clone())];
    for row in &rows[1..] {
        let i = inputs(&f, row);
        assert_eq!(i.root_prev, root, "{row} extends the carry before it");
        let kind = std::str::from_utf8(field(&f, row, "kind")).expect("a kind");
        let mut w = Worst::default();
        let tr = std::time::Instant::now();
        (carry, history) = match kind {
            "create" => creation(&mut w, &f, row, &carry, history),
            "debit" | "burn" => debit(&mut w, &f, row, &carry, history),
            "credit" => {
                let payer = std::str::from_utf8(field(&f, row, "payer")).expect("a payer row");
                let source = &payers.iter().find(|(r, _)| r == payer).unwrap_or_else(|| panic!("{row}: {payer}'s carry")).1;
                credit(&mut w, &f, row, &carry, history, source)
            }
            other => panic!("{row}: a {other} row"),
        };
        let k = carry.0.economic.expect("the carry");
        assert_eq!(k.position, i.position_prev + 1, "{row}");
        root = k.root;
        summary(&w, &format!("{row} (a {kind})"), tr);
        all.0 = all.0.max(w.0);
        all.1 += w.1;
        all.2 += w.2;
        out.push((row.to_string(), carry.clone()));
    }
    summary(&all, &format!("register {}", &rows[0][..rows[0].len() - 1]), t);
    if let Some(row) = refused {
        let i = inputs(&f, row);
        assert_eq!(i.root_prev, root, "{row} extends the carry before it");
        let (p, _) = payment(&f, row, &history);
        assert_eq!(
            aggregate_economic_work::<StableProver>(std::slice::from_ref(&carry), 1, EconomicWork::Transition(&p)).err(),
            Some(aggregation::AggregateError::InvalidInput(aggregation::PAST_ONE_SEGMENT)),
            "{row}: {} bytes of successor evidence",
            i.successor.len()
        );
        let sp = vault_step::successor_seg_program::hashed(i.successor, &vault_step::successor_seg_program::Plan::transition(i.successor))[0];
        eprintln!(
            "TOKEN {row}: refused, its {} bytes of successor evidence, {sp} bytes hashed (one segment holds {})",
            i.successor.len(),
            vault_step::successor_seg_program::BUDGET.single
        );
    }
    out
}

fn register(rows: &[&str]) {
    carried(rows, &[]);
}

/// A credit's program inputs from its row: the register before it, its own evidence, manifest and witness, and the
/// payer's debit (its row `{row}_payer`), whose register before the debit holds the payer's terms.
fn credit_inputs<'a>(f: &Fields, row: &str, payer_inputs: &StepInputs<'a>, payer: &'a econ::DebitStep<'a>) -> vault_step::econ_program::CreditInputs<'a> {
    let i = inputs(f, row);
    let (manifest, acceptance_addr) = econ::faucet_manifest(i.manifest).expect("the credit's manifest");
    let witness = econ::credit_witness(i.witness).expect("the credit's witness");
    let (embedded_parent, c_dsm_plus) = econ::successor_pair(i.successor).expect("the credit's evidence");
    let (authority, _) = econ::authority(i.authority, &i.genesis, &i.device, &manifest.authority_position).expect("the credit's authority");
    vault_step::econ_program::CreditInputs {
        genesis: i.genesis,
        device: i.device,
        storage_set_id: i.storage_set_id,
        position_prev: i.position_prev,
        root_prev: i.root_prev,
        c_dsm_plus,
        embedded_parent,
        manifest,
        acceptance_addr,
        witness,
        amount: payer.successor.amount,
        payer,
        payer_position_prev: payer_inputs.position_prev,
        payer_root_prev: payer_inputs.root_prev,
        authority,
    }
}

/// A credit (of any token) in its one proof over the register's carry before it, the payer's carry at its debit the
/// source child: its carry owing nothing, and the history after.
fn credit(
    worst: &mut Worst,
    f: &Fields,
    row: &str,
    parent: &Proven,
    mut history: vault_step::history::Fixed,
    source: &Proven,
) -> (Proven, vault_step::history::Fixed) {
    let i = inputs(f, row);
    let payer_row = std::str::from_utf8(field(f, row, "payer")).expect("a payer row");
    let pi = inputs(f, payer_row);
    let payer = econ::debit_step(&pi).unwrap_or_else(|e| panic!("{row}: the payer's debit {payer_row}: {}", e.0));
    let c = credit_inputs(f, row, &pi, &payer);
    let at = i.position_prev + 1;
    let root = c.witness.root;
    let ps = source.0.economic.expect("the payer's carry");
    assert_eq!((ps.kind, ps.position, ps.owed), (EconomicKind::Carry, pi.position_prev + 1, [0; 32]), "{row}: the source is the payer's carry at its debit");
    let t = EconomicTransition {
        owed: efp::Owed::of_credit(&c).unwrap_or_else(|e| panic!("{row}: the credit's owed values: {}", e.0)),
        step: EconomicStepKind::Credit(c),
        position_prev: i.position_prev,
        root_prev: i.root_prev,
        claim: i.claim,
        history: history.siblings(at),
        successor: i.successor,
        source: Some(1),
    };
    let kd = work(worst, &format!("{row}: the credit ({payer_row}'s carry the source)"), &[parent.clone(), source.clone()], EconomicWork::Transition(&t));
    let sk = kd.0.economic.expect("the carry");
    assert_eq!((sk.kind, sk.position, sk.root, sk.owed), (EconomicKind::Carry, at, root, [0; 32]), "{row}: the carry");
    history.append(&entry_of(&sk));
    (kd, history)
}

/// Register `a`: K_1 from its faucet claim, its creation of a token (Core's SHAPE 9 policy shape, 113 bytes), a
/// transfer of the token, a burn of it, then a transfer and a burn of the native token: every carry after K_1
/// passes through the creation.
#[test]
fn register_a_is_carried_through_its_creation_a_send_and_a_burn() {
    register(&["a1", "a2", "a3", "a4", "a5", "a6"]);
}

/// Register `b`, carried from its faucet claim through its credits of register `a`'s debits, each with `a`'s carry at
/// the debit as the source fact: b2 credits a3's 25 of the token `a` created (a credit of a device-created token, onto
/// no balance of it), b3 a5's 10 of the native token (onto the faucet's balance). `a` is carried first, through its
/// creation, to a5.
#[test]
fn register_b_credits_the_created_token_with_as_carry_as_the_source() {
    let a = carried(&["a1", "a2", "a3", "a4", "a5"], &[]);
    carried(&["b1", "b2", "b3"], &a);
}

/// Register `g`, carried from its faucet claim (the reserve's generation 7, extending F's generation 6): g2 creates a
/// key-heavy token (998,369 policy bytes, sixteen signer keys). g3 sends 10 of it at the store's cap (successor
/// evidence of exactly 1,048,576 bytes carrying that policy): one segment does not hold it, and it is refused before
/// proving. g4 (a creation over g3) is not carried.
#[test]
fn register_g_is_carried_through_its_key_heavy_creation_and_the_payment_refuses_its_send_at_the_cap() {
    carried_then(&["g1", "g2"], &[], Some("g3"));
}

/// Registers `c`, `d` and `e` (`TOKEN_REGISTERS`, default all three): a 197,923-byte policy created, its send (c3,
/// carrying the policy) refused; a policy at the cap created, a second token of 998,369 bytes created, its send at
/// the cap (d4) refused (d); two small creations in a row (e).
#[test]
fn registers_c_d_and_e_are_carried_through_their_creations() {
    let which = std::env::var("TOKEN_REGISTERS").unwrap_or_else(|_| "c,d,e".to_string());
    for r in which.split(',') {
        match r {
            "c" => drop(carried_then(&["c1", "c2"], &[], Some("c3"))),
            "d" => drop(carried_then(&["d1", "d2", "d3"], &[], Some("d4"))),
            "e" => register(&["e1", "e2", "e3"]),
            other => panic!("no register {other}"),
        }
    }
}

/// Every creation Core refused, and the predicate that refuses it. The reference (`econ::create_step`, Core's) refuses
/// each. A refusal of the creation's anchored policy (its creator, supply, allowlist, faucet rule, policy hash) is
/// Core's native check of the current claim: the one proof does not parse the policy (owner, 2026-12-21: "Yes, drop
/// them"). A refusal of the step's write set (a record already present or replaced) or of its objects' decoding (a
/// fee other than the protocol's) is the one proof's (`vault_step`'s `token_create_steps` and
/// `token_create_segments`).
#[test]
fn no_refused_creation_has_a_proof() {
    let f = fields();
    let rows: Vec<&str> = std::str::from_utf8(f["rows"]).expect("row names").split(',').collect();
    let mut seen = Vec::new();
    for row in rows.into_iter().filter(|r| field(&f, r, "kind") == b"create" && field(&f, r, "verdict") != b"accepted") {
        let i = inputs(&f, row);
        let policy = field(&f, row, "policy");
        assert!(econ::create_step(&i, policy).is_err(), "{row}: the reference accepts a creation Core refused");
        let said = if econ::create_step_decoded(&i).is_err() {
            "its objects do not decode: the one proof"
        } else if econ::create_step_unsigned(&i).is_err() {
            "its write set: the one proof"
        } else {
            "its policy: Core's native check"
        };
        eprintln!("TOKEN {row}: refused by {said}");
        seen.push(format!("{row}: {said}"));
    }
    assert_eq!(
        seen,
        [
            "r_fee: its objects do not decode: the one proof",
            "r_creator: its policy: Core's native check",
            "r_allowlist: its policy: Core's native check",
            "r_supply: its policy: Core's native check",
            "r_supply_u64: its policy: Core's native check",
            "r_faucet_rule: its policy: Core's native check",
            "r_policy_hash: its policy: Core's native check",
            "r_record_present: its write set: the one proof",
            "r_record_replaced: its objects do not decode: the one proof",
        ],
        "every refused creation row"
    );
}
