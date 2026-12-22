// Used by tests/sofi_range.rs: a register's steps of a vector in sofi_range.bin's layout, each transition in its one
// proof (`EconomicWork::Transition`) over the carry before it.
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

/// A transition's one proof's trace: 2^25 (owner, 2026-12-21: "one 2^25 proof"; the gate is the phone's memory).
const GATE: usize = 1 << 25;

fn d32(bytes: &[u8]) -> D32 {
    bytes.try_into().expect("32 bytes")
}

pub fn field(f: &Fields, row: &str, name: &str) -> &'static [u8] {
    f.get(format!("{row}_{name}").as_str()).copied().unwrap_or_else(|| panic!("no {row}_{name}"))
}

pub fn inputs(f: &Fields, row: &str) -> StepInputs<'static> {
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
        let rows: Vec<String> = Stats::TABLES.iter().zip(s.table_heights).map(|(t, n)| format!("{t} {n}")).collect();
        eprintln!("TOKEN   rows: {}", rows.join(", "));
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

/// The reserve lineage's carry RC_g for the faucet claim `row`'s release (generation g): RC_1 from R_0, each later
/// carry extending the one before it (`reserve::extend`, one proof each), through the releases of the registers
/// before it.
fn reserve_carry(f: &Fields, releases: &[&str], row: &str, release: &[u8]) -> Proven {
    let mut history = vault_step::history::Fixed::default();
    let mut parent: Option<Proven> = None;
    for (g, r) in releases.iter().enumerate() {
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
fn faucet_carry(worst: &mut Worst, f: &Fields, releases: &[&str], row: &str, first: &StepInputs<'_>, release: &[u8]) -> (Proven, vault_step::history::Fixed, D32) {
    let faucet = econ::faucet_step(first, release).unwrap_or_else(|e| panic!("{row}: the step reference: {}", e.0));
    let rc = reserve_carry(f, releases, row, release);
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

/// A SoFi step (a setup, a market vault creation or an escrow vault creation) in its one proof over the register's
/// carry before it: its carry owing nothing, and the history after.
fn sofi(worst: &mut Worst, f: &Fields, row: &str, parent: &Proven, mut history: vault_step::history::Fixed) -> (Proven, vault_step::history::Fixed) {
    let i = inputs(f, row);
    let step = econ::sofi_step(&i).unwrap_or_else(|e| panic!("{row}: the step reference: {}", e.0));
    let at = i.position_prev + 1;
    let root = step.witness.root;
    let t = EconomicTransition {
        owed: efp::Owed::of_sofi(&step),
        step: EconomicStepKind::Sofi(step, i.witness),
        position_prev: i.position_prev,
        root_prev: i.root_prev,
        claim: i.claim,
        history: history.siblings(at),
        successor: i.successor,
        source: None,
    };
    let k = work(worst, &format!("{row}: the SoFi step"), std::slice::from_ref(parent), EconomicWork::Transition(&t));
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

/// A register's rows of the vector `f` in order from its faucet claim: K_1, then each creation or SoFi step in its one
/// proof over the carry before it, at the root Core's witness names. `releases`: the vector's faucet
/// releases in the reserve's order. `then`: rows each proven from the last carry (alternative steps at the same
/// position). Answers every row's carry.
pub fn carried_in(f: &Fields, releases: &[&str], rows: &[&str], then: &[&str]) -> Vec<(String, Proven)> {
    carried_with(f, releases, rows, then, &[])
}

/// [`carried_in`], with debits (`debit` rows) and credits (`credit` rows) too: a credit's source is its payer's carry at
/// the debit (its row `{row}_payer`), looked up in `payers` (the carries of registers carried before).
pub fn carried_with(f: &Fields, releases: &[&str], rows: &[&str], then: &[&str], payers: &[(String, Proven)]) -> Vec<(String, Proven)> {
    StableProver::init();
    let f = f.clone();
    let t = std::time::Instant::now();
    let mut all = Worst::default();
    let first = inputs(&f, rows[0]);
    let (mut carry, mut history, mut root) = faucet_carry(&mut all, &f, releases, rows[0], &first, field(&f, rows[0], "release"));
    summary(&all, &format!("{} (the faucet claim, K_1)", rows[0]), t);
    let mut out = vec![(rows[0].to_string(), carry.clone())];
    let step = |all: &mut Worst, row: &str, carry: &Proven, history: vault_step::history::Fixed, root: D32| {
        let i = inputs(&f, row);
        assert_eq!(i.root_prev, root, "{row} extends the carry before it");
        let kind = std::str::from_utf8(field(&f, row, "kind")).expect("a kind").to_string();
        let mut w = Worst::default();
        let tr = std::time::Instant::now();
        let (next, history) = match kind.as_str() {
            "create" => creation(&mut w, &f, row, carry, history),
            "vault" | "escrow" | "setup" => sofi(&mut w, &f, row, carry, history),
            "debit" => debit(&mut w, &f, row, carry, history),
            "credit" => {
                let payer = std::str::from_utf8(field(&f, row, "payer")).expect("a payer row");
                let source = &payers.iter().find(|(r, _)| r == payer).unwrap_or_else(|| panic!("{row}: {payer}'s carry")).1;
                credit(&mut w, &f, row, carry, history, source)
            }
            other => panic!("{row}: a {other} row"),
        };
        let k = next.0.economic.expect("the carry");
        assert_eq!(k.position, i.position_prev + 1, "{row}");
        summary(&w, &format!("{row} (a {kind})"), tr);
        all.0 = all.0.max(w.0);
        all.1 += w.1;
        all.2 += w.2;
        (next, history, k.root)
    };
    for row in &rows[1..] {
        (carry, history, root) = step(&mut all, row, &carry, history, root);
        out.push((row.to_string(), carry.clone()));
    }
    for row in then {
        let (alt, _, _) = step(&mut all, row, &carry, history.clone(), root);
        out.push((row.to_string(), alt));
    }
    summary(&all, &format!("register {}", &rows[0][..rows[0].len() - 1]), t);
    out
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

